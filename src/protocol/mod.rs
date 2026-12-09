//! TLS-bearing protocols that are not HTTP.
//!
//! The fingerprint is a TLS record-layer property: the ClientHello a profile
//! sends is the same whatever the application protocol above it. This module
//! collects the protocols whose commands a sending/fetching client actually
//! needs, so a crawler can reach them with the same browser fingerprint:
//!
//! | Module | Schemes | TLS form |
//! |---|---|---|
//! | [`smtp`] | `smtp://`, `smtps://` | STARTTLS / implicit |
//! | [`mail`] | `imap://`, `imaps://`, `pop3://`, `pop3s://` | STARTTLS / implicit |
//! | [`ldap`] | `ldap://`, `ldaps://` | StartTLS / implicit |
//! | [`mqtt`] | `mqtt://`, `mqtts://` | implicit |
//! | [`rtsp`] | `rtsp://`, `rtsps://` | implicit |
//!
//! FTP and FTPS live in [`crate::ftp`] (it needs a control/data pair); its
//! building blocks are [`LineChannel`] and [`Stream`] from here.
//!
//! What is *not* here is by protocol, not by omission: SCP/SFTP speak SSH (a
//! different handshake), TFTP is UDP, `file://` reads local bytes, and DICT,
//! Gopher, telnet and RTMP have no standard TLS form to carry the hello.

pub mod ldap;
pub mod mail;
pub mod mqtt;
pub mod rtsp;
pub mod smtp;

pub use ldap::LdapClient;
pub use mail::MailClient;
pub use mqtt::MqttClient;
pub use rtsp::RtspClient;
pub use smtp::SmtpClient;

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::raw_tls::{RawTlsStream, TlsProfile};

/// A stream that may or may not be inside TLS, keeping the concrete socket so
/// `STARTTLS` can lift the plain one out.
pub enum Stream {
    Plain(TcpStream),
    Tls(RawTlsStream<TcpStream>),
}

impl Stream {
    /// Drive the profile's handshake now. A plain stream is upgraded; a stream
    /// already inside TLS is returned unchanged.
    pub async fn starttls(self, tls: &TlsProfile, sni: &str) -> crate::Result<Stream> {
        match self {
            Stream::Plain(tcp) => Ok(Stream::Tls(tls.connect(sni, tcp).await?)),
            Stream::Tls(stream) => Ok(Stream::Tls(stream)),
        }
    }

    pub async fn write_line(&mut self, line: &str, line_ending: &str) -> crate::Result<()> {
        let text = format!("{line}{line_ending}");
        self.write_all(text.as_bytes()).await
    }

    pub async fn write_all(&mut self, bytes: &[u8]) -> crate::Result<()> {
        let result = match self {
            Stream::Plain(tcp) => tcp.write_all(bytes).await,
            Stream::Tls(stream) => stream.write_all(bytes).await,
        };
        result.map_err(|error| wreq::Error::builder(format!("write: {error}")))?;
        self.flush().await
    }

    pub async fn flush(&mut self) -> crate::Result<()> {
        let result = match self {
            Stream::Plain(tcp) => tcp.flush().await,
            Stream::Tls(stream) => stream.flush().await,
        };
        result.map_err(|error| wreq::Error::builder(format!("flush: {error}")))
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(tcp) => tcp.read(buf).await,
            Stream::Tls(stream) => stream.read(buf).await,
        }
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            Stream::Plain(tcp) => AsyncReadExt::read_exact(tcp, buf).await.map(|_| ()),
            Stream::Tls(stream) => AsyncReadExt::read_exact(stream, buf).await.map(|_| ()),
        }
    }
}

use tokio::io::{AsyncReadExt, AsyncWriteExt};

impl AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_read(cx, buf),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_write(cx, buf),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_flush(cx),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_shutdown(cx),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Connect to `host:port`.
pub async fn connect_tcp(host: &str, port: u16, timeout: Duration) -> crate::Result<TcpStream> {
    tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| wreq::Error::builder(format!("{host}:{port} connect timed out")))?
        .map_err(|error| wreq::Error::builder(format!("{host}:{port} connect: {error}")))
}

/// A line-oriented conversation: a stream plus a buffer so a reply that spans
/// two reads is not lost between commands.
pub struct LineChannel {
    stream: Stream,
    pending: String,
    line_ending: &'static str,
}

impl LineChannel {
    pub fn new(stream: Stream, line_ending: &'static str) -> Self {
        Self {
            stream,
            pending: String::new(),
            line_ending,
        }
    }

    /// Upgrade the channel to TLS, keeping any bytes buffered so far.
    pub async fn starttls(self, tls: &TlsProfile, sni: &str) -> crate::Result<Self> {
        let Self {
            stream,
            pending,
            line_ending,
        } = self;
        if !pending.is_empty() {
            return Err(wreq::Error::builder(format!("unread bytes before STARTTLS: {pending:?}")));
        }
        let stream = stream.starttls(tls, sni).await?;
        Ok(Self {
            stream,
            pending,
            line_ending,
        })
    }

    /// The next line without its terminator, or an error when the peer closed.
    pub async fn read_line(&mut self) -> crate::Result<String> {
        let mut buf = [0u8; 4096];
        loop {
            if let Some(newline) = self.pending.find('\n') {
                let line: String = self.pending.drain(..=newline).collect();
                return Ok(line.trim_end_matches(['\r', '\n']).to_string());
            }
            let read = self.stream.read(&mut buf).await.map_err(|error| wreq::Error::builder(format!("read: {error}")))?;
            if read == 0 {
                return Err(wreq::Error::builder(format!("the peer closed the connection: {:?}", self.pending)));
            }
            self.pending.push_str(
                std::str::from_utf8(&buf[..read]).map_err(|error| wreq::Error::builder(format!("the reply is not UTF-8: {error}")))?,
            );
        }
    }

    /// Write one line with the channel's ending.
    pub async fn write_line(&mut self, line: &str) -> crate::Result<()> {
        self.stream.write_line(line, self.line_ending).await
    }

    /// Send a command and read one reply line.
    pub async fn command(&mut self, line: &str) -> crate::Result<String> {
        self.write_line(line).await?;
        self.read_line().await
    }

    /// Write bytes verbatim (a message body, a binary frame), then flush.
    pub async fn write_raw(&mut self, bytes: &[u8]) -> crate::Result<()> {
        self.stream.write_all(bytes).await
    }

    /// The bytes buffered past the last line (a binary prefix, usually).
    pub fn take_pending(&mut self) -> String {
        std::mem::take(&mut self.pending)
    }

    /// The stream itself, for a protocol that needs the socket directly.
    pub fn stream_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }
}

/// A reply status, the part a caller writes assertions against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub code: u16,
    pub text: String,
}

/// Parse an SMTP/IMAP/FTP-style `NNN text` reply line.
pub fn status(line: &str) -> crate::Result<Status> {
    let code = line
        .get(0..3)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| wreq::Error::builder(format!("not a status line: {line:?}")))?;
    Ok(Status {
        code,
        text: line.get(4..).unwrap_or("").to_string(),
    })
}

/// Whether a URL scheme names one of the protocols this module speaks.
pub fn is_non_http_scheme(scheme: &str) -> bool {
    crate::ftp::is_ftp_scheme(scheme)
        || smtp::is_smtp_scheme(scheme)
        || mail::is_mail_scheme(scheme)
        || ldap::is_ldap_scheme(scheme)
        || mqtt::is_mqtt_scheme(scheme)
        || rtsp::is_rtsp_scheme(scheme)
}
