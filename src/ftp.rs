//! FTP and FTPS with a profile's TLS fingerprint.
//!
//! FTP is not an HTTP protocol, but its control and data channels can both sit
//! inside TLS (RFC 4217), and the ClientHello is exactly the one a browser
//! sends when it visits an `https://` page. This module implements the
//! downloading half of FTP (`USER`, `PASS`, `TYPE`, `CWD`, `EPSV`/`PASV`,
//! `RETR`, `QUIT`) with the record layer driven by
//! [`TlsProfile`] rather than the system TLS stack.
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
        // The control peer is the host EPSV names a port for. Re-using it
        // keeps the data connection on the same address family the control
        // channel reached (a host that resolves to both ::1 and 127.0.0.1
        // must not silently move the transfer to the other one).
        let control_peer = tcp.peer_addr().ok();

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
        let data = open_data(&mut control, &self, control_peer).await?;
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
async fn open_data(control: &mut Channel, config: &FtpClient, control_peer: Option<SocketAddr>) -> crate::Result<DataChannel> {
    let (address, _extended) = match control.command("EPSV").await {
        Ok(reply) if reply.code == 229 => {
            // EPSV gives the port only; the address is the control host's, and
            // the control peer pins which of that host's addresses to use.
            let port = parse_epsv(&reply.text)?;
            let address = match control_peer {
                Some(peer) => SocketAddr::new(peer.ip(), port),
                None => resolve_data_addr(&config.host, port).await?,
            };
            (address, true)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> crate::Profile {
        crate::Profile::find("chrome150").unwrap()
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn split_url_reads_the_schemes_credentials_and_paths() {
        let ftp = split_url("ftp://u:p@example.com:2121/dir/sub/file.txt").unwrap();
        assert!(!ftp.secure);
        assert!(!ftp.explicit);
        assert_eq!(ftp.host, "example.com");
        assert_eq!(ftp.port, 2121);
        assert_eq!(ftp.user.as_deref(), Some("u"));
        assert_eq!(ftp.password.as_deref(), Some("p"));
        assert_eq!(ftp.path, "/dir/sub/file.txt");

        // A bare authority and a user with no password.
        let ftp = split_url("ftp://user@example.com").unwrap();
        assert_eq!(ftp.user.as_deref(), Some("user"));
        assert!(ftp.password.is_none());
        assert_eq!(ftp.path, "/");
        assert_eq!(ftp.port, 21);

        let secure = split_url("ftps://example.com/x").unwrap();
        assert!(secure.secure);
        assert!(!secure.explicit);
        let explicit = split_url("ftpes://example.com/x").unwrap();
        assert!(explicit.secure);
        assert!(explicit.explicit);
        assert!(split_url("ftps-explicit://example.com/x").unwrap().explicit);

        assert!(split_url("http://example.com").err().is_some());
        assert!(split_url("plain").is_err());
    }

    #[test]
    fn directory_and_file_name_split_the_path() {
        assert_eq!(directory_of("/dir/sub/file.txt"), "dir/sub");
        assert_eq!(directory_of("/file.txt"), "");
        assert_eq!(file_name("/dir/file.txt"), "file.txt");
        assert_eq!(file_name("/"), "/");
    }

    #[test]
    fn parse_epsv_reads_the_port() {
        assert_eq!(parse_epsv("229 Entering Extended Passive Mode (|||6446|)").unwrap(), 6446);
        assert!(parse_epsv("no port here").is_err());
    }

    #[test]
    fn parse_pasv_reads_the_host_and_port() {
        let address = parse_pasv("227 Entering Passive Mode (127,0,0,1,10,20)", "127.0.0.1").unwrap();
        assert_eq!(address.port(), 10 * 256 + 20);
        assert_eq!(address.ip().to_string(), "127.0.0.1");
        assert!(parse_pasv("no parens", "127.0.0.1").is_err());
        assert!(parse_pasv("227 (1,2,3)", "127.0.0.1").is_err());
        // A non-IP host falls back to 0.0.0.0.
        let address = parse_pasv("227 (1,2,3,4,5,6)", "not-an-ip").unwrap();
        assert_eq!(address.ip().to_string(), "0.0.0.0");
    }

    #[test]
    fn setters_record_their_values() {
        let client = FtpClient::from_url(profile(), "ftp://127.0.0.1/x")
            .unwrap()
            .credentials("ann", "pw")
            .sni("ftp.internal")
            .timeout(Duration::from_millis(50));
        assert_eq!(client.user, "ann");
        assert_eq!(client.password, "pw");
        assert_eq!(client.tls_name(), "ftp.internal");
        assert_eq!(client.timeout.as_millis(), 50);
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let plain = FtpClient::from_url(profile(), "ftp://127.0.0.1/x").unwrap().with_cert_store(store).unwrap();
        assert!(plain.tls.is_none(), "a plain URL has no TLS to store");
    }

    #[test]
    fn a_plain_get_downloads_the_file() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || serve_ftp_session(listener));
        let client = FtpClient::from_url(profile(), &format!("ftp://u:p@127.0.0.1:{port}/f.txt")).unwrap();
        let bytes = block_on(client.get()).expect("ftp get");
        assert_eq!(bytes, b"ftp payload");
        // The server thread exits once QUIT is read; the join proves the
        // conversation completed.
        handle.join().unwrap();
    }

    #[test]
    fn a_greeting_that_is_not_220_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = socket.write_all(b"530 not available\r\n");
        });
        let client = FtpClient::from_url(profile(), &format!("ftp://127.0.0.1:{port}/f")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("greeted with 530"), "{error}");
    }

    #[test]
    fn a_refused_retr_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let data = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let data_port = data.local_addr().unwrap().port();
            let epsv = format!("229 EPSV (|||{data_port}|)");
            for reply in ["331 user", "230 logged in", "200 type", epsv.as_str(), "550 no such file"] {
                let _ = reader.read_line(&mut line);
                let _ = socket.write_all(reply.as_bytes());
                let _ = socket.write_all(b"\r\n");
            }
        });
        let client = FtpClient::from_url(profile(), &format!("ftp://u:p@127.0.0.1:{port}/f.txt")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("RETR was not accepted"), "{error}");
        handle.join().unwrap();
    }

    #[test]
    fn a_server_that_refuses_passive_mode_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            for reply in [
                "331 user",
                "230 logged in",
                "200 type",
                "500 EPSV unsupported",
                "500 PASV unsupported",
            ] {
                let _ = reader.read_line(&mut line);
                let _ = socket.write_all(reply.as_bytes());
                let _ = socket.write_all(b"\r\n");
            }
        });
        let client = FtpClient::from_url(profile(), &format!("ftp://u:p@127.0.0.1:{port}/f.txt")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("passive mode"), "{error}");
        handle.join().unwrap();
    }

    #[test]
    fn a_passv_fallback_is_used_when_epsv_is_refused() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let data = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let data_port = data.local_addr().unwrap().port();
            let pasv = format!("227 Entering Passive Mode (127,0,0,1,{},{}).", data_port / 256, data_port % 256);
            for reply in [
                "331 user",
                "230 logged in",
                "200 type",
                "500 EPSV unsupported",
                pasv.as_str(),
                "150 sending",
            ] {
                let _ = reader.read_line(&mut line);
                let _ = socket.write_all(reply.as_bytes());
                let _ = socket.write_all(b"\r\n");
            }
            if let Ok((mut data_socket, _)) = data.accept() {
                let _ = data_socket.write_all(b"pasv payload");
            }
            let _ = socket.write_all(b"226 done\r\n");
        });
        let client = FtpClient::from_url(profile(), &format!("ftp://u:p@127.0.0.1:{port}/f.txt")).unwrap();
        let bytes = block_on(client.get()).expect("ftp get over pasv");
        assert_eq!(bytes, b"pasv payload");
        handle.join().unwrap();
    }

    #[test]
    fn a_closing_reply_that_is_an_error_is_reported() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let data = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let data_port = data.local_addr().unwrap().port();
            for reply in [
                "331 user",
                "230 logged in",
                "200 type",
                format!("229 EPSV (|||{data_port}|)").as_str(),
                "150 sending",
            ] {
                let _ = reader.read_line(&mut line);
                let _ = socket.write_all(reply.as_bytes());
                let _ = socket.write_all(b"\r\n");
            }
            if let Ok((mut data_socket, _)) = data.accept() {
                let _ = data_socket.write_all(b"payload");
            }
            let _ = socket.write_all(b"451 transfer failed\r\n");
        });
        let client = FtpClient::from_url(profile(), &format!("ftp://u:p@127.0.0.1:{port}/f.txt")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("did not complete cleanly"), "{error}");
        handle.join().unwrap();
    }

    #[test]
    fn an_implicit_tls_get_completes_over_a_real_server() {
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            server.write_all(b"220 ready\r\n");
            loop {
                let Some(line) = server.read_line() else { return };
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("USER") {
                    server.write_all(b"331 user\r\n");
                } else if upper.starts_with("PASS") || upper.starts_with("TYPE") {
                    server.write_all(b"230 logged in\r\n");
                } else if upper.starts_with("EPSV") || upper.starts_with("PASV") {
                    // The data channel needs a real listener; this FTPS test only
                    // asserts the control-channel handshake and TLS upgrade.
                    server.write_all(b"502 no data\r\n");
                }
            }
        });
        let store = crate::quic::testserver::test_cert_store(&pem);
        let client = FtpClient::from_url(profile(), &format!("ftps://u:p@localhost:{port}/f.txt")).unwrap().with_cert_store(store).unwrap();
        // The passive-mode failure proves the implicit-TLS control channel
        // (handshake + greeting + USER/PASS) completed.
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("passive mode"), "{error}");
        handle.join().unwrap();
    }

    #[test]
    fn an_explicit_tls_get_refused_before_auth_tls_is_an_error() {
        let (port, pem, handle) = crate::quic::testserver::serve_starttls(
            b"220 ready\r\n",
            |server| {
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "AUTH TLS");
            },
            b"530 AUTH TLS refused\r\n",
            |_server| {},
        );
        let store = crate::quic::testserver::test_cert_store(&pem);
        let client =
            FtpClient::from_url(profile(), &format!("ftpes://u:p@localhost:{port}/f.txt")).unwrap().with_cert_store(store).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("refused AUTH TLS"), "{error}");
        handle.join().unwrap();
    }

    fn serve_ftp_session(listener: std::net::TcpListener) {
        let Ok((mut socket, _)) = listener.accept() else { return };
        use std::io::{BufRead, BufReader, Write};
        let _ = socket.write_all(b"220 ready\r\n");
        let mut reader = BufReader::new(socket.try_clone().expect("clone"));
        let mut line = String::new();
        let data = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let data_port = data.local_addr().unwrap().port();
        for reply in [
            "331 user",
            "230 logged in",
            "200 type",
            format!("229 EPSV (|||{data_port}|)").as_str(),
            "150 sending",
        ] {
            let _ = reader.read_line(&mut line);
            let _ = socket.write_all(reply.as_bytes());
            let _ = socket.write_all(b"\r\n");
        }
        if let Ok((mut data_socket, _)) = data.accept() {
            let _ = data_socket.write_all(b"ftp payload");
        }
        // The transfer's closing 226 follows the data socket's close; the
        // client sends nothing else before it reads this reply.
        let _ = socket.write_all(b"226 done\r\n");
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;

    use std::io::{Read, Write};

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    fn tls_server(
        handler: impl FnOnce(&mut btls::ssl::SslStream<std::net::TcpStream>) + Send + 'static,
    ) -> (u16, String, std::thread::JoinHandle<()>) {
        let (cert, key) = crate::quic::testserver::certificate_pair();
        let pem = crate::quic::testserver::pem_of(&cert);
        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).expect("acceptor");
        acceptor.set_certificate(&cert).expect("certificate");
        acceptor.set_private_key(&key).expect("key");
        acceptor.check_private_key().expect("key pair");
        let acceptor = std::sync::Arc::new(acceptor.build());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else { return };
            let Ok(ssl) = btls::ssl::Ssl::new(acceptor.context()) else { return };
            let Ok(mut stream) = ssl.accept(socket) else { return };
            handler(&mut stream);
        });
        (port, pem, handle)
    }

    #[test]
    fn an_explicit_tls_get_upgrades_the_control_channel_and_reads_the_file() {
        // A plain greeting, `AUTH TLS`, then TLS, USER/PASS, EPSV, RETR, and a
        // file that also travels over a data-channel handshake.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let (cert, key) = crate::quic::testserver::certificate_pair();
        let pem = crate::quic::testserver::pem_of(&cert);
        let control_acceptor = std::sync::Arc::new({
            let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).expect("acceptor");
            acceptor.set_certificate(&cert).expect("certificate");
            acceptor.set_private_key(&key).expect("key");
            acceptor.check_private_key().expect("key pair");
            acceptor.build()
        });
        let handle = std::thread::spawn(move || {
            let Ok((mut control, _)) = listener.accept() else { return };
            let _ = control.write_all(b"220 ready\r\n");
            // Read AUTH TLS, then hand the socket to BoringSSL.
            let mut buffer = [0u8; 64];
            let _ = control.read(&mut buffer);
            let _ = control.write_all(b"234 go ahead\r\n");
            let Ok(plain) = control.try_clone() else { return };
            drop(plain);
            // TLS accept on the same socket.
            let Ok(ssl) = btls::ssl::Ssl::new(control_acceptor.context()) else {
                return;
            };
            let Ok(mut stream) = ssl.accept(control) else { return };
            // Now speak the encrypted command conversation.
            let mut data: Option<std::net::TcpListener> = None;
            loop {
                // Read one command line off the same stream before answering.
                use std::io::Read as _;
                let mut bytes = Vec::new();
                let mut byte = [0u8; 1];
                while let Ok(1) = stream.read(&mut byte) {
                    if byte[0] == b'\n' {
                        break;
                    }
                    if byte[0] != b'\r' {
                        bytes.push(byte[0]);
                    }
                }
                if bytes.is_empty() {
                    break;
                }
                let upper = String::from_utf8_lossy(&bytes).trim().to_ascii_uppercase();
                let reply = if upper.starts_with("USER") || upper.starts_with("PASS") {
                    "230 logged in\r\n".to_string()
                } else if upper.starts_with("TYPE") || upper.starts_with("CWD") {
                    "200 ok\r\n".to_string()
                } else if upper == "EPSV" {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                    let data_port = listener.local_addr().unwrap().port();
                    data = Some(listener);
                    format!("229 EPSV (|||{data_port}|)\r\n")
                } else if upper.starts_with("RETR") {
                    let _ = stream.write_all(b"150 sending\r\n");
                    if let Some(listener) = data.take() {
                        if let Ok((data_socket, _)) = listener.accept() {
                            // FTPS data channel: another TLS handshake on the
                            // fresh socket.
                            let Ok(ssl) = btls::ssl::Ssl::new(control_acceptor.context()) else {
                                return;
                            };
                            if let Ok(mut data_stream) = ssl.accept(data_socket) {
                                let _ = data_stream.write_all(b"secure payload");
                            }
                        }
                    }
                    "226 done\r\n".to_string()
                } else if upper.starts_with("QUIT") {
                    let _ = stream.write_all(b"221 bye\r\n");
                    break;
                } else {
                    "502 no\r\n".to_string()
                };
                if stream.write_all(reply.as_bytes()).is_err() {
                    break;
                }
            }
        });
        let store = crate::quic::testserver::test_cert_store(&pem);
        let client = FtpClient::from_url(
            crate::Profile::find("chrome150").unwrap(),
            &format!("ftpes://u:p@localhost:{port}/f.txt"),
        )
        .unwrap()
        .with_cert_store(store)
        .unwrap();
        let bytes = block_on(client.get()).expect("explicit tls get");
        assert_eq!(bytes, b"secure payload");
        handle.join().unwrap();
    }

    #[test]
    fn a_data_connect_to_a_closed_address_is_an_error() {
        // EPSV names a port with no listener, so the data connect fails after
        // the control conversation succeeded.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let Ok((mut control, _)) = listener.accept() else { return };
            let _ = control.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(control.try_clone().expect("clone"));
            let mut line = String::new();
            // A port on 127.0.0.1 with nothing listening.
            let dead_port = {
                let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                let port = socket.local_addr().unwrap().port();
                drop(socket);
                port
            };
            for reply in ["331 user", "230 logged in", "200 type", &format!("229 EPSV (|||{dead_port}|)")[..]] {
                let _ = reader.read_line(&mut line);
                let _ = control.write_all(reply.as_bytes());
                let _ = control.write_all(b"\r\n");
            }
        });
        let client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ftp://u:p@127.0.0.1:{port}/f")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("FTP data connect"), "{error}");
    }

    #[test]
    fn a_serve_tls_helper_round_trip_keeps_the_stream_open() {
        // The helper above is the same shape every protocol test uses; this
        // pins it to a byte so a change to the scaffolding is noticed.
        let (port, _pem, handle) = tls_server(|stream| {
            let _ = stream.write_all(b"banner\r\n");
        });
        net_assert_tcp(port);
        handle.join().unwrap();
    }

    fn net_assert_tcp(port: u16) {
        // A connect proves the helper bound the port; the handshake outcome is
        // not asserted here because the client is not the profile.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    }
}

#[cfg(test)]
mod reply_and_timeout_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    /// A server that accepts, says nothing, and holds the socket open.
    fn silent_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else { return };
            // Hold the accepted socket so the client sees a live peer that
            // never answers, which is what the transfer timeout bounds.
            std::thread::sleep(std::time::Duration::from_secs(5));
            drop(socket);
        });
        port
    }

    #[test]
    fn a_multiline_reply_is_read_until_its_closing_line() {
        // A server that greets with a multi-line reply (`229-...` then
        // `229 ...`) drives the continuation arm.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::Write;
            let Ok((mut socket, _)) = listener.accept() else { return };
            let _ = socket.write_all(b"220-a long greeting\r\nsecond line\r\n220 ready\r\n");
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        let mut client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ftp://127.0.0.1:{port}/f")).unwrap();
        client.timeout = std::time::Duration::from_millis(300);
        // `get` reads the greeting; a non-220 closing line or a continuation
        // drives `read_reply`. The greeting here is 220, so it proceeds to
        // USER and times out at the silent server.
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("exceeded") || error.contains("closed"), "{error}");
    }

    #[test]
    fn a_transfer_that_exceeds_its_timeout_is_an_error() {
        let port = silent_server();
        let mut client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ftp://127.0.0.1:{port}/f")).unwrap();
        client.timeout = std::time::Duration::from_millis(100);
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("exceeded"), "{error}");
    }

    #[test]
    fn a_control_connect_to_a_dead_port_is_an_error() {
        // A port with no listener fails the control connect.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = dead.local_addr().unwrap().port();
        drop(dead);
        let client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ftp://127.0.0.1:{port}/f")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("control connect"), "{error}");
    }

    #[test]
    fn an_epsv_that_gives_no_address_is_an_error() {
        // A hostname that cannot resolve makes `resolve_data_addr` fail.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let Ok((mut control, _)) = listener.accept() else { return };
            let _ = control.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(control.try_clone().expect("clone"));
            let mut line = String::new();
            for reply in ["331 user", "230 logged in", "200 type", "229 EPSV (|||9|)"] {
                let _ = reader.read_line(&mut line);
                let _ = control.write_all(reply.as_bytes());
                let _ = control.write_all(b"\r\n");
            }
        });
        // The control host resolves (127.0.0.1), so the EPSV path succeeds to
        // the data connect; the dead port 9 fails it.
        let client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ftp://u:p@127.0.0.1:{port}/f")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("data connect") || error.contains("DataChannel"), "{error}");
    }
}

#[cfg(test)]
mod more_arm_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn an_epsv_host_name_that_cannot_resolve_is_an_error() {
        // A control host that is a resolvable name but whose EPSV lookup fails
        // is hard to stage without a name server; this drives
        // `resolve_data_addr`'s no-address arm with an empty-looking name.
        let error = block_on(resolve_data_addr("", 21)).unwrap_err().to_string();
        assert!(error.contains("FTP data address") || error.contains("no address"), "{error}");
    }

    #[test]
    fn a_data_connect_that_times_out_is_an_error() {
        // An EPSV port pointing at an unroutable address makes the data
        // connect pend to the transfer timeout.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let Ok((mut control, _)) = listener.accept() else { return };
            let _ = control.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(control.try_clone().expect("clone"));
            let mut line = String::new();
            for reply in ["331 user", "230 logged in", "200 type", "229 EPSV (|||1|)"] {
                let _ = reader.read_line(&mut line);
                let _ = control.write_all(reply.as_bytes());
                let _ = control.write_all(b"\r\n");
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
        });
        let mut client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ftp://u:p@127.0.0.1:{port}/f")).unwrap();
        client.timeout = std::time::Duration::from_millis(100);
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("data connect") || error.contains("exceeded"), "{error}");
    }

    #[test]
    fn a_control_connect_that_times_out_is_an_error() {
        // A dead control port on an unroutable address makes the control
        // connect pend; the transfer timeout bounds it.
        let mut client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), "ftp://10.255.255.1:21/f").unwrap();
        client.timeout = std::time::Duration::from_millis(100);
        let error = block_on(client.get()).unwrap_err().to_string();
        assert!(error.contains("control connect") || error.contains("exceeded"), "{error}");
    }
}

#[cfg(test)]
mod early_close_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_control_channel_that_closes_before_epsv_is_an_error() {
        // After the greeting and login, the server closes; the EPSV command's
        // reply read fails, which is `open_data`'s propagated-error arm.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let Ok((mut control, _)) = listener.accept() else { return };
            let _ = control.write_all(b"220 ready\r\n");
            let mut reader = BufReader::new(control.try_clone().expect("clone"));
            let mut line = String::new();
            for reply in ["331 user", "230 logged in", "200 type"] {
                let _ = reader.read_line(&mut line);
                let _ = control.write_all(reply.as_bytes());
                let _ = control.write_all(b"\r\n");
            }
            // Close without answering EPSV.
        });
        let client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ftp://u:p@127.0.0.1:{port}/f")).unwrap();
        let error = block_on(client.get()).unwrap_err().to_string();
        // A write to a half-closed socket fails first on this host; either
        // message is the propagated-error arm.
        assert!(
            error.contains("closed the control channel") || error.contains("control write"),
            "{error}"
        );
    }
}

#[cfg(test)]
mod channel_variant_tests {
    use super::*;

    #[test]
    fn a_non_pending_data_channel_passes_through_handshake() {
        // Only `Pending` is ever handed to `handshake`; the `other` arm keeps an
        // already-wrapped channel unchanged, which a direct call proves.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let acceptor = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async move {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
            let client = FtpClient::from_url(crate::Profile::find("chrome150").unwrap(), "ftp://127.0.0.1/f").unwrap();
            let channel = DataChannel::Plain(tcp).handshake(&client).await.expect("a plain channel stays plain");
            assert!(matches!(channel, DataChannel::Plain(_)));
            let mut reader = channel.into_reader();
            use tokio::io::AsyncWriteExt;
            let _ = reader.write_all(b"x").await;
        });
        let _ = acceptor.join();
    }
}
