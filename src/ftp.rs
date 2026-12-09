//! FTP and FTPS with a profile's TLS fingerprint.
//!
//! FTP is not an HTTP protocol, but its control and data channels can both sit
//! inside TLS (RFC 4217), and the ClientHello is exactly the one a browser
//! sends when it visits an `https://` page. This module implements the
//! downloading half of FTP (`USER`, `PASS`, `TYPE`, `CWD`, `EPSV`/`PASV`,
//! `RETR`, `QUIT`) with the record layer driven by
//! [`TlsProfile`](crate::raw_tls::TlsProfile) rather than the system TLS stack.
//!
//! `ftp://` is plain FTP (no TLS, so no fingerprint); `ftps://` is implicit
//! TLS on both channels; `ftpes://` (also `ftps-explicit://`) is explicit TLS,
//! where the plain-text greeting comes first and `AUTH TLS` upgrades the
//! control channel.
//!
//! ```no_run
//! use rust_curl_impersonate::{ftp::FtpClient, Profile};
//!
//! # async fn run() -> rust_curl_impersonate::Result<()> {
//! let profile = Profile::find("chrome150").unwrap();
//! let ftp = FtpClient::from_url(profile, "ftps://files.example.com/readme.txt")?;
//! let bytes = ftp.get().await?;
//! # Ok(()) }
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::raw_tls::{RawTlsStream, TlsProfile};

/// One FTP exchange: where to connect, with which credentials.
#[derive(Clone)]
pub struct FtpClient {
    tls: Option<TlsProfile>,
    host: String,
    port: u16,
    /// The URL's scheme decides whether the data channel is TLS.
    secure_data: bool,
    explicit: bool,
    user: String,
    password: String,
    path: String,
    /// The name the certificate is checked against and the SNI sent. Defaults
    /// to `host`; a test or a private CA uses the certificate's own name.
    sni: Option<String>,
    timeout: Duration,
}

/// A reply from the control channel: a status code and its message lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpReply {
    pub code: u16,
    pub text: String,
}

/// Whether this module speaks the scheme.
pub fn is_ftp_scheme(scheme: &str) -> bool {
    matches!(scheme, "ftp" | "ftps" | "ftps-explicit" | "ftpes")
}

impl FtpClient {
    /// The SNI / certificate name: the caller's override, else the host.
    fn tls_name(&self) -> &str {
        self.sni.as_deref().unwrap_or(&self.host)
    }

    /// Parse `ftp://[user[:pass]@]host[:port]/path`, or the TLS schemes
    /// `ftps://` (implicit) and `ftpes://` / `ftps-explicit://`.
    pub fn from_url(profile: crate::Profile, url: &str) -> crate::Result<Self> {
        let ParsedFtpUrl {
            secure,
            explicit,
            host,
            port,
            user,
            password,
            path,
        } = split_url(url)?;
        let tls = if secure { Some(TlsProfile::from_profile(profile)?) } else { None };
        Ok(Self {
            tls,
            host,
            port,
            secure_data: secure,
            explicit,
            user: user.unwrap_or_else(|| "anonymous".to_string()),
            password: password.unwrap_or_else(|| "anonymous".to_string()),
            path,
            sni: None,
            timeout: Duration::from_secs(30),
        })
    }

    /// Trust these extra roots as well as the system ones (a private CA, a
    /// self-signed test server). Applies to the control and data channels.
    pub fn with_cert_store(mut self, store: wreq::tls::trust::CertStore) -> crate::Result<Self> {
        if let Some(tls) = self.tls.take() {
            self.tls = Some(tls.with_cert_store(store)?);
        }
        Ok(self)
    }

    /// Verify the certificate and send the SNI for this name instead of the
    /// URL's host (a self-signed test server whose certificate names a host
    /// the socket was not opened to).
    pub fn sni(mut self, name: &str) -> Self {
        self.sni = Some(name.to_string());
        self
    }

    /// Override credentials the URL did not carry.
    pub fn credentials(mut self, user: &str, password: &str) -> Self {
        self.user = user.to_string();
        self.password = password.to_string();
        self
    }

    /// The socket timeout (default 30 s), for every command and transfer.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Download the URL's path with one data connection (`RETR`).
    pub async fn get(self) -> crate::Result<Vec<u8>> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.get_inner())
            .await
            .map_err(|_| wreq::Error::builder(format!("FTP transfer exceeded {timeout:?}")))?
    }

    async fn get_inner(self) -> crate::Result<Vec<u8>> {
        let tcp = tokio::time::timeout(self.timeout, TcpStream::connect((self.host.as_str(), self.port)))
            .await
            .map_err(|_| wreq::Error::builder("FTP control connect timed out"))?
            .map_err(|error| wreq::Error::builder(format!("FTP control connect: {error}")))?;

        let mut control = Channel::new(Box::new(tcp));

        // Implicit TLS wraps the control channel before the greeting; explicit
        // TLS reads the greeting plain, then upgrades after `AUTH TLS`.
        if let Some(tls) = &self.tls {
            if !self.explicit {
                let stream = take_stream(control);
                let tls = tls.connect(self.tls_name(), stream).await?;
                control = Channel::new(Box::new(tls));
            }
        }

        let greeting = control.reply().await?;
        if greeting.code != 220 {
            return Err(wreq::Error::builder(format!(
                "the FTP server greeted with {}: {}",
                greeting.code, greeting.text
            )));
        }

        if self.explicit {
            let auth = control.command("AUTH TLS").await?;
            if auth.code != 234 && auth.code != 200 {
                return Err(wreq::Error::builder(format!("the server refused AUTH TLS: {}", auth.text)));
            }
            let stream = take_stream(control);
            let tls = self.tls.as_ref().expect("explicit TLS has a profile").connect(self.tls_name(), stream).await?;
            control = Channel::new(Box::new(tls));
        }

        let user = control.command(&format!("USER {}", self.user)).await?;
        if user.code != 230 {
            control.command(&format!("PASS {}", self.password)).await?;
        }
        control.command("TYPE I").await?;

        // RFC 1738: the URL path is a file path, so the directory is a CWD
        // and the file name is the RETR argument.
        let directory = directory_of(&self.path);
        if !directory.is_empty() {
            control.command(&format!("CWD {directory}")).await?;
        }

        // The passive data socket is opened first, then RETR is acknowledged
        // with 150. Only after that does the server accept the data connection
        // (and, for FTPS, its TLS handshake), so the handshake waits for the
        // 150 rather than blocking the server.
        let data = open_data(&mut control, &self).await?;
        let retr = control.command(&format!("RETR {}", file_name(&self.path))).await?;
        if retr.code != 150 && retr.code != 125 {
            return Err(wreq::Error::builder(format!("RETR was not accepted: {}", retr.text)));
        }
        let data = data.handshake(&self).await?;
        let mut bytes = Vec::new();
        let mut data = data.into_reader();
        data.read_to_end(&mut bytes).await.map_err(|error| wreq::Error::builder(format!("FTP data read: {error}")))?;
        // The 226/250 closing reply follows the transfer.
        let closing = control.reply().await?;
        if closing.code / 100 != 2 {
            return Err(wreq::Error::builder(format!(
                "the transfer did not complete cleanly: {}",
                closing.text
            )));
        }
        let _ = control.command("QUIT").await;
        Ok(bytes)
    }
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// A control channel. The stream is one object that reads and writes; a
/// partially consumed line is carried in `pending` so a reply split across
/// commands is never lost.
struct Channel {
    stream: Box<dyn AsyncReadWrite>,
    pending: String,
}

impl Channel {
    fn new(stream: Box<dyn AsyncReadWrite>) -> Self {
        Self {
            stream,
            pending: String::new(),
        }
    }

    async fn reply(&mut self) -> crate::Result<FtpReply> {
        read_reply(&mut self.stream, &mut self.pending).await
    }

    async fn command(&mut self, line: &str) -> crate::Result<FtpReply> {
        write_line(&mut self.stream, line).await?;
        let r = self.reply().await?;
        Ok(r)
    }
}

/// A data channel: the passive socket, plain or TLS.
enum DataChannel {
    /// The TCP socket; a TLS handshake follows once RETR is acknowledged.
    Pending(TcpStream),
    Plain(TcpStream),
    Tls(RawTlsStream<TcpStream>),
}

impl DataChannel {
    /// Wrap the socket in TLS if the profile asks for a secure data channel.
    async fn handshake(self, config: &FtpClient) -> crate::Result<Self> {
        match self {
            DataChannel::Pending(tcp) => match (&config.tls, config.secure_data) {
                (Some(tls), true) => Ok(DataChannel::Tls(tls.connect(config.tls_name(), tcp).await?)),
                _ => Ok(DataChannel::Plain(tcp)),
            },
            other => Ok(other),
        }
    }

    fn into_reader(self) -> Box<dyn AsyncReadWrite> {
        match self {
            DataChannel::Pending(tcp) | DataChannel::Plain(tcp) => Box::new(tcp),
            DataChannel::Tls(stream) => Box::new(stream),
        }
    }
}

fn take_stream(channel: Channel) -> Box<dyn AsyncReadWrite> {
    channel.stream
}

/// Ask for passive mode (`EPSV`, falling back to `PASV`), then connect.
async fn open_data(control: &mut Channel, config: &FtpClient) -> crate::Result<DataChannel> {
    let (address, extended) = match control.command("EPSV").await {
        Ok(reply) if reply.code == 229 => {
            // EPSV gives the port only; the address is the control host.
            let port = parse_epsv(&reply.text)?;
            (resolve_data_addr(&config.host, port).await?, true)
        }
        _ => match control.command("PASV").await {
            Ok(reply) if reply.code == 227 => (parse_pasv(&reply.text, &config.host)?, false),
            Ok(reply) => {
                return Err(wreq::Error::builder(format!(
                    "the server would not enter passive mode: {}",
                    reply.text
                )))
            }
            Err(error) => return Err(error),
        },
    };
    let tcp = tokio::time::timeout(config.timeout, TcpStream::connect(address))
        .await
        .map_err(|_| wreq::Error::builder("FTP data connect timed out"))?
        .map_err(|error| wreq::Error::builder(format!("FTP data connect on {address}: {error}")))?;
    let _ = extended;
    Ok(DataChannel::Pending(tcp))
}

/// EPSV only names a port; the data connection goes to the same host as the
/// control channel, resolved once.
async fn resolve_data_addr(host: &str, port: u16) -> crate::Result<SocketAddr> {
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| wreq::Error::builder(format!("FTP data address {host}:{port}: {error}")))?
        .next()
        .ok_or_else(|| wreq::Error::builder(format!("{host} resolved to no address")))
}

async fn read_reply<R: AsyncRead + Unpin>(stream: &mut R, pending: &mut String) -> crate::Result<FtpReply> {
    let mut text = String::new();
    let mut code_sent = None;
    let mut buf = [0u8; 1024];
    loop {
        let line = next_line(stream, pending, &mut buf).await?;
        if line.is_empty() {
            return Err(wreq::Error::builder("the FTP server closed the control channel"));
        }
        let code = line.get(0..3).and_then(|code| code.parse::<u16>().ok());
        let continuation = line.get(3..4) == Some("-");
        let ends = line.get(3..4) == Some(" ");
        text.push_str(&line);
        text.push('\n');
        if let Some(code) = code {
            if code_sent.is_none() && continuation {
                code_sent = Some(code);
            }
            let done = match code_sent {
                Some(open) => code == open && ends,
                None => ends,
            };
            if done {
                return Ok(FtpReply { code, text });
            }
        }
    }
}

/// The next complete line, reading more into `pending` when the current buffer
/// has no newline yet.
async fn next_line<R: AsyncRead + Unpin>(stream: &mut R, pending: &mut String, buf: &mut [u8; 1024]) -> crate::Result<String> {
    loop {
        if let Some(newline) = pending.find('\n') {
            let line: String = pending.drain(..=newline).collect();
            return Ok(line.trim_end_matches(['\r', '\n']).to_string());
        }
        let read = stream.read(buf).await.map_err(|error| wreq::Error::builder(format!("FTP control read: {error}")))?;
        if read == 0 {
            return Ok(String::new());
        }
        pending.push_str(std::str::from_utf8(&buf[..read]).map_err(|error| wreq::Error::builder(format!("FTP reply not UTF-8: {error}")))?);
    }
}

async fn write_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &str) -> crate::Result<()> {
    let bytes = format!("{line}\r\n");
    writer.write_all(bytes.as_bytes()).await.map_err(|error| wreq::Error::builder(format!("FTP control write: {error}")))?;
    writer.flush().await.map_err(|error| wreq::Error::builder(format!("FTP control flush: {error}")))?;
    Ok(())
}

/// `229 Entering Extended Passive Mode (|||6446|)`
fn parse_epsv(text: &str) -> crate::Result<u16> {
    let open = text.find("(|||").ok_or_else(|| wreq::Error::builder(format!("EPSV reply not understood: {text}")))?;
    let rest = &text[open + 4..];
    let close = rest.find('|').ok_or_else(|| wreq::Error::builder(format!("EPSV reply not understood: {text}")))?;
    let port = rest[..close].parse::<u16>().map_err(|_| wreq::Error::builder(format!("EPSV reply not understood: {text}")))?;
    Ok(port)
}

/// `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`
fn parse_pasv(text: &str, host: &str) -> crate::Result<SocketAddr> {
    let open = text.find('(').ok_or_else(|| wreq::Error::builder(format!("PASV reply not understood: {text}")))?;
    let inner = text[open + 1..].split(')').next().ok_or_else(|| wreq::Error::builder(format!("PASV reply not understood: {text}")))?;
    let parts: Vec<u16> = inner.split(',').filter_map(|part| part.trim().parse().ok()).collect();
    if parts.len() != 6 {
        return Err(wreq::Error::builder(format!("PASV reply not understood: {text}")));
    }
    let port = parts[4] * 256 + parts[5];
    // The server's advertised host is often unusable behind NAT; curl keeps
    // the address only when it is reachable and otherwise uses the control
    // host. The control host is the reliable choice here.
    let ip: std::net::IpAddr = host.parse().unwrap_or(std::net::IpAddr::from([0; 4]));
    Ok(SocketAddr::new(ip, port))
}

/// The pieces a parsed FTP URL yields.
struct ParsedFtpUrl {
    secure: bool,
    explicit: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
    path: String,
}

fn split_url(url: &str) -> crate::Result<ParsedFtpUrl> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| wreq::Error::builder(format!("not a URL: {url}")))?;
    let scheme = scheme.to_ascii_lowercase();
    if !is_ftp_scheme(&scheme) {
        return Err(wreq::Error::builder(format!("not an FTP URL: {url}")));
    }
    let secure = matches!(scheme.as_str(), "ftps" | "ftpes" | "ftps-explicit");
    let explicit = matches!(scheme.as_str(), "ftpes" | "ftps-explicit");
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(authority, path)| (authority, path));
    let path = format!("/{path}");
    let (credentials, host_port) = authority.rsplit_once('@').map_or((None, authority), |(credentials, host)| (Some(credentials), host));
    let (user, password) = match credentials {
        Some(credentials) => credentials.split_once(':').map_or((Some(credentials.to_string()), None), |(user, password)| {
            (Some(user.to_string()), Some(password.to_string()))
        }),
        None => (None, None),
    };
    let (host, port) = host_port
        .rsplit_once(':')
        .filter(|(_, port)| port.parse::<u16>().is_ok())
        .map_or((host_port, 21u16), |(host, port)| (host, port.parse::<u16>().unwrap_or(21)));
    Ok(ParsedFtpUrl {
        secure,
        explicit,
        host: host.to_string(),
        port,
        user,
        password,
        path,
    })
}

/// The directory part of an FTP path, without its leading slash; empty for a
/// path in the home directory.
fn directory_of(path: &str) -> String {
    let trimmed = path.trim_start_matches('/');
    match trimmed.rfind('/') {
        Some(index) => trimmed[..index].to_string(),
        None => String::new(),
    }
}

fn file_name(path: &str) -> String {
    path.rsplit('/').next().filter(|name| !name.is_empty()).unwrap_or("/").to_string()
}
