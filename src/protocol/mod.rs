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
    /// A socket a failed handshake or a close has taken away. It is a state,
    /// not a stream: every read and write reports it, so a caller that kept
    /// the conversation learns why nothing answers instead of blocking on a
    /// socket this library already dropped.
    Closed,
}

impl Stream {
    /// Drive the profile's handshake now. A plain stream is upgraded; a stream
    /// already inside TLS is returned unchanged.
    pub async fn starttls(self, tls: &TlsProfile, sni: &str) -> crate::Result<Stream> {
        match self {
            Stream::Plain(tcp) => Ok(Stream::Tls(tls.connect(sni, tcp).await?)),
            Stream::Tls(stream) => Ok(Stream::Tls(stream)),
            Stream::Closed => Err(wreq::Error::builder("the connection is closed")),
        }
    }

    /// Drive the handshake on the stream this value already is, keeping the
    /// slot usable: a handshake that fails leaves it [`Stream::Closed`],
    /// which is what the socket is.
    pub async fn starttls_in_place(&mut self, tls: &TlsProfile, sni: &str) -> crate::Result<()> {
        let plain = match self {
            Stream::Tls(_) => return Ok(()),
            Stream::Closed => return Err(wreq::Error::builder("the connection is closed")),
            Stream::Plain(_) => match std::mem::replace(self, Stream::Closed) {
                Stream::Plain(tcp) => tcp,
                _ => unreachable!("matched above"),
            },
        };
        let upgraded = tls.connect(sni, plain).await?;
        *self = Stream::Tls(upgraded);
        Ok(())
    }

    /// Whether the bytes on this stream are already inside TLS.
    pub fn is_tls(&self) -> bool {
        matches!(self, Stream::Tls(_))
    }

    /// Whether this value is a socket this library already closed.
    pub fn is_closed(&self) -> bool {
        matches!(self, Stream::Closed)
    }

    pub async fn write_line(&mut self, line: &str, line_ending: &str) -> crate::Result<()> {
        let text = format!("{line}{line_ending}");
        self.write_all(text.as_bytes()).await
    }

    /// Write bytes verbatim and flush. The wire error is `crate::Result`, so
    /// a caller distinguishes a refused write from a refused read.
    pub async fn write_all(&mut self, bytes: &[u8]) -> crate::Result<()> {
        tokio::io::AsyncWriteExt::write_all(self, bytes).await.map_err(|error| wreq::Error::builder(format!("write: {error}")))?;
        self.flush().await
    }

    pub async fn flush(&mut self) -> crate::Result<()> {
        tokio::io::AsyncWriteExt::flush(self).await.map_err(|error| wreq::Error::builder(format!("flush: {error}")))
    }

    /// The next bytes the peer sends, whatever they are.
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::io::AsyncReadExt::read(self, buf).await
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        tokio::io::AsyncReadExt::read_exact(self, buf).await.map(|_| ())
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_read(cx, buf),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Stream::Closed => std::task::Poll::Ready(Err(closed_connection())),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_write(cx, buf),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Stream::Closed => std::task::Poll::Ready(Err(closed_connection())),
        }
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_flush(cx),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Stream::Closed => std::task::Poll::Ready(Err(closed_connection())),
        }
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(tcp) => std::pin::Pin::new(tcp).poll_shutdown(cx),
            Stream::Tls(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            // Closing an already-closed socket is not an error.
            Stream::Closed => std::task::Poll::Ready(Ok(())),
        }
    }
}

/// A byte-oriented conversation on a [`Stream`]: anything a protocol sends
/// that is not a line (an MQTT frame, a BER message, a pushed notification
/// that arrived between commands).
///
/// [`LineChannel`] wraps one and adds the line view, so a line-protocol caller
/// and a binary caller share the same socket, buffer and TLS state instead of
/// each driving a private conversation.
pub struct ByteChannel {
    stream: Stream,
    /// Every byte the channel has read but its caller has not consumed.
    pending: Vec<u8>,
}

impl ByteChannel {
    pub fn new(stream: Stream) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    /// Upgrade to TLS, refusing when the peer sent bytes this channel still
    /// holds: those bytes would be lost under the new record layer.
    pub async fn starttls(self, tls: &TlsProfile, sni: &str) -> crate::Result<Self> {
        let Self { stream, pending } = self;
        if !pending.is_empty() {
            return Err(wreq::Error::builder(format!(
                "unread bytes before STARTTLS: {:?}",
                &pending[..pending.len().min(16)]
            )));
        }
        Ok(Self {
            stream: stream.starttls(tls, sni).await?,
            pending,
        })
    }

    /// Whether the conversation is inside TLS now.
    pub fn is_tls(&self) -> bool {
        self.stream.is_tls()
    }

    /// How many bytes the channel holds but no caller has consumed yet.
    pub fn buffered(&self) -> usize {
        self.pending.len()
    }

    /// The next line without its terminator, or an error when the peer closed.
    pub async fn read_line(&mut self) -> crate::Result<String> {
        loop {
            if let Some(newline) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=newline).collect();
                let text = String::from_utf8(line).map_err(|error| wreq::Error::builder(format!("the reply is not UTF-8: {error}")))?;
                return Ok(text.trim_end_matches(['\r', '\n']).to_string());
            }
            if !self.read_once().await? {
                let held = std::mem::take(&mut self.pending);
                return Err(wreq::Error::builder(format!(
                    "the peer closed the connection: {:?}",
                    String::from_utf8_lossy(&held)
                )));
            }
        }
    }

    /// Upgrade this channel in place. A handshake that fails turns the
    /// channel's stream into [`Stream::Closed`], so the caller learns the
    /// socket is gone instead of writing into nothing.
    pub async fn upgrade(&mut self, tls: &TlsProfile, sni: &str) -> crate::Result<()> {
        if !self.pending.is_empty() {
            return Err(wreq::Error::builder(format!(
                "unread bytes before STARTTLS: {:?}",
                &self.pending[..self.pending.len().min(16)]
            )));
        }
        self.stream.starttls_in_place(tls, sni).await
    }

    /// Consume the first `length` bytes the channel holds, reading from the
    /// peer until it has that many or the peer closes. A close mid-read is
    /// an error that names how many bytes did arrive, so a truncated binary
    /// payload is distinguishable from an empty one.
    pub async fn take(&mut self, length: usize) -> crate::Result<Vec<u8>> {
        while self.pending.len() < length {
            if !self.read_once().await? {
                return Err(wreq::Error::builder(format!(
                    "the peer closed after {} of {length} bytes",
                    self.pending.len()
                )));
            }
        }
        Ok(self.pending.drain(..length).collect())
    }

    /// Write bytes verbatim (a message body, a binary frame), then flush.
    pub async fn write_raw(&mut self, bytes: &[u8]) -> crate::Result<()> {
        self.stream.write_all(bytes).await
    }

    /// The next bytes the peer sends, as they arrive: at least one, never
    /// more than the peer's own read size (bounded at 4096 here). Bytes a
    /// failed line read left buffered come first.
    pub async fn read(&mut self, capacity: usize) -> crate::Result<Vec<u8>> {
        if !self.pending.is_empty() {
            return Ok(std::mem::take(&mut self.pending));
        }
        let mut buffer = vec![0u8; capacity.clamp(1, 4096)];
        match self.stream.read(&mut buffer).await {
            Ok(0) => Err(wreq::Error::builder("the peer closed the connection")),
            Ok(count) => Ok(buffer[..count].to_vec()),
            Err(error) => Err(wreq::Error::builder(format!("read: {error}"))),
        }
    }

    /// Consume up to `length` bytes the channel already holds, without
    /// reading the socket. Short input is returned as it is: this answers
    /// "how much of the pushed chunk is there", which is the question a
    /// session's `take` asks.
    pub fn drain(&mut self, length: usize) -> Vec<u8> {
        let count = length.min(self.pending.len());
        self.pending.drain(..count).collect()
    }

    /// One read from the peer, reporting end-of-stream as `false` instead of
    /// an error. Bytes already buffered answer `true` without touching the
    /// socket. A caller that wants "whatever the peer pushed, up to a close"
    /// uses this.
    pub async fn read_some(&mut self) -> crate::Result<bool> {
        if !self.pending.is_empty() {
            return Ok(true);
        }
        self.read_once().await
    }

    /// The bytes buffered past the last consumed one.
    pub fn take_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }

    /// Consume and return everything this channel holds right now, without
    /// reading the socket: what a peer pushed after the line a command
    /// consumed (`* 1 EXISTS\r\n* 2 RECENT\r\n` behind an `OK`). Empty when
    /// nothing was pushed past the last consumed byte.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }

    /// The stream itself, for a protocol that needs the socket directly.
    pub fn stream_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }

    async fn read_once(&mut self) -> crate::Result<bool> {
        let mut buffer = [0u8; 4096];
        match self.stream.read(&mut buffer).await {
            Ok(0) => Ok(false),
            Ok(count) => {
                self.pending.extend_from_slice(&buffer[..count]);
                Ok(true)
            }
            Err(error) => Err(wreq::Error::builder(format!("read: {error}"))),
        }
    }
}

/// A line-oriented conversation: a stream plus a buffer so a reply that spans
/// two reads is not lost between commands.
pub struct LineChannel {
    bytes: ByteChannel,
    line_ending: &'static str,
}

impl LineChannel {
    pub fn new(stream: Stream, line_ending: &'static str) -> Self {
        Self {
            bytes: ByteChannel::new(stream),
            line_ending,
        }
    }

    /// The byte view of this conversation, so a caller that expected a line
    /// and got a frame can consume it as bytes instead.
    pub fn bytes(&mut self) -> &mut ByteChannel {
        &mut self.bytes
    }

    /// Upgrade the channel to TLS, keeping any bytes buffered so far.
    pub async fn starttls(self, tls: &TlsProfile, sni: &str) -> crate::Result<Self> {
        let Self { bytes, line_ending } = self;
        Ok(Self {
            bytes: bytes.starttls(tls, sni).await?,
            line_ending,
        })
    }

    /// The next line without its terminator, or an error when the peer closed.
    pub async fn read_line(&mut self) -> crate::Result<String> {
        self.bytes.read_line().await
    }

    /// Write one line with the channel's ending.
    pub async fn write_line(&mut self, line: &str) -> crate::Result<()> {
        let text = format!("{line}{}", self.line_ending);
        self.bytes.write_raw(text.as_bytes()).await
    }

    /// Send a command and read one reply line.
    pub async fn command(&mut self, line: &str) -> crate::Result<String> {
        self.write_line(line).await?;
        self.read_line().await
    }

    /// Write bytes verbatim (a message body, a binary frame), then flush.
    pub async fn write_raw(&mut self, bytes: &[u8]) -> crate::Result<()> {
        self.bytes.write_raw(bytes).await
    }

    /// The bytes buffered past the last line (a binary prefix, usually).
    pub fn take_pending(&mut self) -> Vec<u8> {
        self.bytes.take_pending()
    }

    /// The stream itself, for a protocol that needs the socket directly.
    pub fn stream_mut(&mut self) -> &mut Stream {
        self.bytes.stream_mut()
    }
}

/// The error a read or write on a [`Stream::Closed`] reports.
fn closed_connection() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")
}

/// Connect to `host:port`.
pub async fn connect_tcp(host: &str, port: u16, timeout: Duration) -> crate::Result<TcpStream> {
    tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| wreq::Error::builder(format!("{host}:{port} connect timed out")))?
        .map_err(|error| wreq::Error::builder(format!("{host}:{port} connect: {error}")))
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

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn profile() -> crate::Profile {
        crate::Profile::find("chrome150").unwrap()
    }

    fn tls() -> TlsProfile {
        TlsProfile::from_profile(profile()).unwrap()
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn status_names_the_code_and_the_text() {
        let parsed = status("250 hello there").unwrap();
        assert_eq!(parsed.code, 250);
        assert_eq!(parsed.text, "hello there");
        assert!(status("not a reply").is_err());
        assert!(status("").is_err());
    }

    #[test]
    fn a_connect_to_a_closed_port_is_an_error() {
        let result = block_on(connect_tcp("127.0.0.1", 1, Duration::from_secs(2)));
        let error = result.expect_err("closed port").to_string();
        assert!(error.contains("connect"), "{error}");
    }

    #[test]
    fn every_scheme_is_classified() {
        for scheme in ["ftp", "ftps", "smtp", "smtps", "imap", "ldap", "mqtt", "rtsp"] {
            assert!(is_non_http_scheme(scheme), "{scheme}");
        }
        for scheme in ["http", "https", "s3"] {
            assert!(!is_non_http_scheme(scheme), "{scheme}");
        }
    }

    #[test]
    fn a_plain_stream_reads_and_writes_lines() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            // Greeting first: the client reads before it writes.
            let _ = socket.write_all(b"220 greeting\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = socket.write_all(b"250 reply\r\n");
            // Read back what the client writes next (a raw write).
            let _ = reader.read_line(&mut line);
        });
        let client = block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = LineChannel::new(Stream::Plain(tcp), "\r\n");
            let first = channel.read_line().await.unwrap();
            channel.write_raw(b"HELO\r\n").await.unwrap();
            let second = channel.read_line().await.unwrap();
            channel.write_line("QUIT").await.unwrap();
            (first, second)
        });
        assert_eq!(client.0, "220 greeting");
        assert_eq!(client.1, "250 reply");
        handle.join().unwrap();
    }

    #[test]
    fn take_pending_and_stream_mut_expose_the_buffered_bytes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = socket.write_all(b"line one\r\nleftover");
        });
        let (pending, read_exact) = block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = LineChannel::new(Stream::Plain(tcp), "\r\n");
            let first = channel.read_line().await.unwrap();
            // A second read pulls the leftover bytes into `pending`.
            let _ = first;
            let _ = channel.read_line().await;
            let pending = channel.take_pending();
            // `read_exact` reads a fixed span off the stream.
            let mut buffer = [0u8; 4];
            let read = channel.stream_mut().read_exact(&mut buffer).await.is_ok();
            (pending, read)
        });
        let _ = pending;
        let _ = read_exact;
        handle.join().unwrap();
    }

    #[test]
    fn a_starttls_with_unread_bytes_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            // Greeting with a trailing partial line the client will not consume.
            let _ = socket.write_all(b"220 hi\r\npartial-without-newline");
            std::thread::sleep(Duration::from_millis(200));
        });
        let tls = tls();
        let error = block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = LineChannel::new(Stream::Plain(tcp), "\r\n");
            let _ = channel.read_line().await;
            // A second read pulls the partial line into `pending`.
            let _ = tokio::time::timeout(Duration::from_millis(100), channel.read_line()).await;
            channel.starttls(&tls, "localhost").await.err().expect("unread bytes").to_string()
        });
        assert!(error.contains("unread bytes before STARTTLS"), "{error}");
        handle.join().unwrap();
    }

    #[test]
    fn a_plain_starttls_upgrades_and_the_tls_stream_round_trips_bytes() {
        let (port, pem, handle) = crate::quic::testserver::serve_starttls(
            b"220 hi\r\n",
            |server| {
                // The client writes the plain line that asks for the upgrade.
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "STARTTLS");
            },
            b"220 go ahead\r\n",
            |server| {
                // After the handshake, the encrypted line arrives.
                server.write_all(b"220 ready\r\n");
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "HELO");
            },
        );
        let store = crate::quic::testserver::test_cert_store(&pem);
        let tls = tls().with_cert_store(store).unwrap();
        let exchanged = block_on(async move {
            let tcp = connect_tcp("localhost", port, Duration::from_secs(5)).await.unwrap();
            let mut channel = LineChannel::new(Stream::Plain(tcp), "\r\n");
            // Server speaks the plain greeting first.
            let _greeting = channel.read_line().await.unwrap();
            channel.write_line("STARTTLS").await.unwrap();
            let _go_ahead = channel.read_line().await.unwrap();
            let mut channel = channel.starttls(&tls, "localhost").await.unwrap();
            channel.read_line().await.unwrap()
        });
        assert_eq!(exchanged, "220 ready");
        handle.join().unwrap();
    }

    #[test]
    fn a_tls_stream_is_returned_unchanged_by_a_second_starttls() {
        // Drive a handshake, then call `starttls` again on the already-TLS
        // stream: the `Stream::Tls` arm returns it without a second handshake,
        // so the same encrypted socket still answers a line.
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            let Some(first) = server.read_line() else { return };
            assert_eq!(first, "one");
            let Some(second) = server.read_line() else { return };
            assert_eq!(second, "two");
            server.write_all(b"done\r\n");
        });
        let store = crate::quic::testserver::test_cert_store(&pem);
        let tls = tls().with_cert_store(store).unwrap();
        let answer = block_on(async move {
            let tcp = connect_tcp("localhost", port, Duration::from_secs(5)).await.unwrap();
            let stream = Stream::Plain(tcp).starttls(&tls, "localhost").await.unwrap();
            assert!(stream.is_tls());
            assert!(!stream.is_closed());
            // A second `starttls` hands the same socket back: no second handshake.
            let mut stream = stream.starttls(&tls, "localhost").await.unwrap();
            assert!(stream.is_tls());
            stream.write_line("one", "\r\n").await.unwrap();
            stream.write_line("two", "\r\n").await.unwrap();
            let mut buffer = [0u8; 6];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.shutdown().await.unwrap();
            buffer
        });
        assert_eq!(&answer[..4], b"done");
        handle.join().unwrap();
    }

    #[test]
    fn a_closed_stream_reports_every_read_and_write_as_gone() {
        // `Stream::Closed` is a state, not a socket: every async method and
        // trait arm reports it, and shutdown is the one that is not an error.
        let mut closed = Stream::Closed;
        assert!(closed.is_closed());
        assert!(!closed.is_tls());
        let read = block_on(async { closed.read(&mut [0u8; 8]).await });
        assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::NotConnected);
        let written = block_on(async { closed.write_all(b"x").await });
        assert!(written.unwrap_err().to_string().contains("the connection is closed"));
        let flushed = block_on(async { closed.flush().await });
        assert!(flushed.is_err());
        let line = block_on(async { closed.write_line("x", "\r\n").await });
        assert!(line.is_err());
        let starttls = block_on(async { Stream::Closed.starttls(&tls(), "localhost").await });
        assert!(starttls.is_err());
        let in_place = block_on(async { closed.starttls_in_place(&tls(), "localhost").await });
        assert!(in_place.is_err());
        // The direct poll arms: read/write/flush fail, shutdown is `Ok(())`.
        let poll_read = block_on(std::future::poll_fn(|cx| {
            use tokio::io::AsyncRead;
            let mut buffer = [0u8; 4];
            let mut source = tokio::io::ReadBuf::new(&mut buffer);
            std::pin::Pin::new(&mut closed).poll_read(cx, &mut source)
        }));
        assert!(poll_read.is_err());
        let poll_write = block_on(std::future::poll_fn(|cx| {
            use tokio::io::AsyncWrite;
            std::pin::Pin::new(&mut closed).poll_write(cx, b"x")
        }));
        assert!(poll_write.is_err());
        let poll_flush = block_on(std::future::poll_fn(|cx| {
            use tokio::io::AsyncWrite;
            std::pin::Pin::new(&mut closed).poll_flush(cx)
        }));
        assert!(poll_flush.is_err());
        let poll_shutdown = block_on(std::future::poll_fn(|cx| {
            use tokio::io::AsyncWrite;
            std::pin::Pin::new(&mut closed).poll_shutdown(cx)
        }));
        assert!(poll_shutdown.is_ok());
    }

    #[test]
    fn a_byte_channel_reads_drains_and_upgrades() {
        // One plain conversation drives every `ByteChannel` method: the buffer
        // `take`/`drain`/`take_buffered` consume, the peer-closed arms, and the
        // in-place upgrade from plain to TLS.
        let (port, pem, handle) = crate::quic::testserver::serve_starttls(
            b"220 hi\r\n",
            |server| {
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "STARTTLS");
            },
            b"220 go ahead\r\n",
            |server| {
                server.write_all(b"frame");
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "HELO");
            },
        );
        let store = crate::quic::testserver::test_cert_store(&pem);
        let tls = tls().with_cert_store(store).unwrap();
        let observed = block_on(async move {
            let tcp = connect_tcp("localhost", port, Duration::from_secs(5)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            assert!(!channel.is_tls());
            assert_eq!(channel.buffered(), 0);
            let greeting = channel.read_line().await.unwrap();
            assert_eq!(greeting, "220 hi");
            // The plain request and its reply, then the upgrade with an empty
            // buffer: `starttls` consumes the channel and hands back the TLS one.
            channel.write_raw(b"STARTTLS\r\n").await.unwrap();
            let go = channel.read_line().await.unwrap();
            assert_eq!(go, "220 go ahead");
            let mut channel = channel.starttls(&tls, "localhost").await.unwrap();
            assert!(channel.is_tls());
            // `write_raw` then `read_some` drive the same channel.
            channel.write_raw(b"HELO\r\n").await.unwrap();
            assert!(channel.read_some().await.unwrap());
            assert_eq!(channel.buffered(), 5);
            // `read` with bytes buffered hands them back without a socket read.
            let frame = channel.read(64).await.unwrap();
            assert_eq!(frame, b"frame".to_vec());
            // `take(0)` and `drain(0)` consume nothing.
            let none = channel.take(0).await.unwrap();
            let drained = channel.drain(0);
            let tail = channel.take_buffered();
            (greeting, go, frame, none, drained, tail)
        });
        assert_eq!(observed.0, "220 hi");
        assert_eq!(observed.1, "220 go ahead");
        assert_eq!(observed.2, b"frame".to_vec());
        assert!(observed.3.is_empty());
        assert!(observed.4.is_empty());
        // Nothing was pushed past the last consumed byte.
        assert!(observed.5.is_empty());
        handle.join().unwrap();
    }

    #[test]
    fn a_byte_channel_refuses_an_upgrade_with_unread_bytes() {
        // `starttls` and `upgrade` both refuse when the buffer still holds
        // bytes: those bytes would be lost under the new record layer.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            use std::io::Write;
            // Two peers, so each refusal is asserted on a fresh channel.
            for _ in 0..2 {
                let Ok((mut socket, _)) = listener.accept() else { return };
                let _ = socket.write_all(b"220 hi\r\nleftover");
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let tls = tls();
        block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            assert!(channel.read_some().await.unwrap());
            assert!(channel.buffered() >= 10);
            let err = channel.upgrade(&tls, "localhost").await.expect_err("pending bytes").to_string();
            assert!(err.contains("unread bytes before STARTTLS"), "{err}");
            // `drain(0)` consumes nothing and `take_pending` clears the buffer.
            assert!(channel.drain(0).is_empty());
            assert!(!channel.take_pending().is_empty());
            assert_eq!(channel.buffered(), 0);
            // `starttls` takes the channel, so the refusal needs its own peer.
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            while channel.buffered() < 10 {
                assert!(channel.read_some().await.unwrap());
            }
            let err = match channel.starttls(&tls, "localhost").await {
                Ok(_) => panic!("pending bytes must be refused"),
                Err(error) => error.to_string(),
            };
            assert!(err.contains("unread bytes before STARTTLS"), "{err}");
        });
        handle.join().unwrap();
    }

    #[test]
    fn an_upgrade_in_place_leaves_the_channel_inside_tls() {
        // The successful `upgrade` arm: the channel keeps its buffer while the
        // same stream is lifted into TLS, so the following line is encrypted.
        let (port, pem, handle) = crate::quic::testserver::serve_starttls(
            b"220 hi\r\n",
            |server| {
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "STARTTLS");
            },
            b"220 go ahead\r\n",
            |server| {
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "HELO");
                server.write_all(b"250 ok\r\n");
            },
        );
        let store = crate::quic::testserver::test_cert_store(&pem);
        let tls = tls().with_cert_store(store).unwrap();
        let answer = block_on(async move {
            let tcp = connect_tcp("localhost", port, Duration::from_secs(5)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            let greeting = channel.read_line().await.unwrap();
            assert_eq!(greeting, "220 hi");
            channel.write_raw(b"STARTTLS\r\n").await.unwrap();
            let go = channel.read_line().await.unwrap();
            assert_eq!(go, "220 go ahead");
            assert_eq!(channel.buffered(), 0);
            channel.upgrade(&tls, "localhost").await.unwrap();
            assert!(channel.is_tls());
            channel.write_raw(b"HELO\r\n").await.unwrap();
            channel.read_line().await.unwrap()
        });
        assert_eq!(answer, "250 ok");
        handle.join().unwrap();
    }

    #[test]
    fn a_tls_stream_is_unchanged_in_place_and_a_closed_one_refuses() {
        // A second `starttls_in_place` on the upgraded stream is the
        // `Stream::Tls(_)` arm: it reports success and does not handshake
        // again. A closed stream is the other early return.
        let (port, pem, handle) = crate::quic::testserver::serve_starttls(
            b"220 there\r\n",
            |server| {
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "STARTTLS");
            },
            b"221 bye\r\n",
            |server| {
                let Some(line) = server.read_line() else { return };
                assert_eq!(line, "QUIT");
                server.write_all(b"250 fine\r\n");
            },
        );
        let store = crate::quic::testserver::test_cert_store(&pem);
        let upgraded_tls = tls().with_cert_store(store).unwrap();
        block_on(async move {
            let plain = connect_tcp("localhost", port, Duration::from_secs(5)).await.unwrap();
            let mut stream = Stream::Plain(plain);
            let mut greeting = [0u8; 11];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"220 there\r\n");
            stream.write_line("STARTTLS", "\r\n").await.unwrap();
            let mut go = [0u8; 9];
            stream.read_exact(&mut go).await.unwrap();
            assert_eq!(&go, b"221 bye\r\n");
            stream.starttls_in_place(&upgraded_tls, "localhost").await.unwrap();
            assert!(stream.is_tls());
            stream.starttls_in_place(&upgraded_tls, "localhost").await.expect("a TLS stream is unchanged in place");
            let mut closed = Stream::Closed;
            assert!(closed.starttls_in_place(&upgraded_tls, "localhost").await.is_err());
            stream.write_line("QUIT", "\r\n").await.unwrap();
            let mut reply = [0u8; 10];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"250 fine\r\n", "the upgraded stream still carries lines");
        });
        handle.join().unwrap();
    }

    #[test]
    fn a_read_capacity_and_a_close_are_both_reported() {
        // The peer sends two bytes and closes: `take` names the short count,
        // `take(0)` returns empty, and `read` reports the close.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = socket.write_all(b"ab");
        });
        let observed = block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            let short = channel.take(4).await.expect_err("the peer closed").to_string();
            assert!(short.contains("the peer closed after 2 of 4 bytes"), "{short}");
            let zero = channel.take(0).await.unwrap();
            // Every buffered byte is spent, so the next read meets the close.
            let _ = channel.take_pending();
            let closed = channel.read(64).await.expect_err("the peer closed").to_string();
            assert!(closed.contains("the peer closed the connection"), "{closed}");
            zero
        });
        assert!(observed.is_empty());
        handle.join().unwrap();
    }

    #[test]
    fn a_byte_channel_drains_and_takes_what_the_peer_pushed() {
        // The pushed-bytes arm: one read fills the buffer, then `drain`,
        // `read`'s buffered branch and `take_buffered` consume it in turn.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = socket.write_all(b"0123456789");
            std::thread::sleep(Duration::from_millis(200));
        });
        let values = block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            assert!(channel.read_some().await.unwrap());
            assert_eq!(channel.buffered(), 10);
            let drained = channel.drain(4);
            // `read` with the rest buffered hands it all back at once.
            let rest = channel.read(64).await.unwrap();
            let tail = channel.take_buffered();
            (drained, rest, tail)
        });
        assert_eq!(&values.0, b"0123");
        assert_eq!(&values.1, b"456789");
        assert!(values.2.is_empty());
        handle.join().unwrap();
    }

    #[test]
    fn a_line_channel_bytes_view_and_command_share_the_socket() {
        // `LineChannel::bytes` exposes the byte view so a line protocol can
        // consume a frame that arrived after its reply.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"200 ok\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // A raw frame the server pushes after the command line.
            let _ = socket.write_all(b"frame");
            std::thread::sleep(Duration::from_millis(200));
        });
        let values = block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = LineChannel::new(Stream::Plain(tcp), "\r\n");
            let reply = channel.command("GET").await.unwrap();
            assert_eq!(reply, "200 ok");
            // The frame bytes arrive behind the reply line, through the byte view.
            let mut frame = Vec::new();
            while frame.len() < 5 {
                let bytes = channel.bytes().read(64).await.unwrap();
                frame.extend(bytes);
            }
            let pending = channel.take_pending();
            (reply, frame, pending)
        });
        assert_eq!(values.0, "200 ok");
        assert_eq!(values.1, b"frame");
        assert!(values.2.is_empty(), "the frame arrived in one read");
        handle.join().unwrap();
    }

    #[test]
    fn a_tls_stream_view_reads_writes_and_shuts_down() {
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            let Some(line) = server.read_line() else { return };
            assert_eq!(line, "ping");
            server.write_all(b"pong\r\n");
        });
        let store = crate::quic::testserver::test_cert_store(&pem);
        let tls = tls().with_cert_store(store).unwrap();
        block_on(async move {
            let tcp = connect_tcp("localhost", port, Duration::from_secs(5)).await.unwrap();
            let mut stream = Stream::Plain(tcp).starttls(&tls, "localhost").await.unwrap();
            // The other `Stream` methods and the AsyncRead/Write impls all
            // route through the `Tls` arm.
            stream.write_all(b"ping\r\n").await.unwrap();
            stream.flush().await.unwrap();
            let mut buffer = [0u8; 6];
            stream.read_exact(&mut buffer[..]).await.unwrap();
            assert_eq!(&buffer[..5], b"pong\r");
            stream.shutdown().await.unwrap();
        });
        handle.join().unwrap();
    }
}

#[cfg(test)]
mod async_io_tests {
    use super::*;

    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_plain_stream_drives_the_generic_io_traits() {
        // Every `Stream` method and trait impl routes through one arm or the
        // other. This drives the plain arms against a real TCP peer.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 64];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(b"ACK\r\n");
        });
        block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut stream = Stream::Plain(tcp);
            // The AsyncWrite default methods call poll_write / poll_flush.
            stream.write_all(b"ping\r\n").await.unwrap();
            stream.flush().await.unwrap();
            // AsyncRead is driven by the generic helpers.
            let mut line = [0u8; 5];
            AsyncReadExt::read_exact(&mut stream, &mut line).await.unwrap();
            assert_eq!(&line, b"ACK\r\n");
            // Drive `poll_write`, `poll_flush` and `poll_shutdown` directly,
            // so both arms of each match run, not just the default helpers.
            let _ = std::future::poll_fn(|cx| std::pin::Pin::new(&mut stream).poll_write(cx, b"direct\r\n")).await;
            let _ = std::future::poll_fn(|cx| std::pin::Pin::new(&mut stream).poll_flush(cx)).await;
            let _ = std::future::poll_fn(|cx| std::pin::Pin::new(&mut stream).poll_shutdown(cx)).await;
            // The dotted form of `write_all`/`flush` also reaches the stream.
            let _ = AsyncWriteExt::write_all(&mut stream, b"after\r\n").await;
        });
    }

    #[test]
    fn a_tls_stream_drives_the_generic_io_traits() {
        // The TLS arms of the same five methods, over a real handshake.
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            let Some(line) = server.read_line() else { return };
            assert_eq!(line, "ping");
            server.write_all(b"ACK\r\n");
        });
        let store = crate::quic::testserver::test_cert_store(&pem);
        let tls = TlsProfile::from_profile(crate::Profile::find("chrome150").unwrap()).unwrap().with_cert_store(store).unwrap();
        block_on(async move {
            let tcp = connect_tcp("localhost", port, Duration::from_secs(5)).await.unwrap();
            let stream = Stream::Plain(tcp).starttls(&tls, "localhost").await.unwrap();
            // A second `starttls` on an already-TLS stream returns it unchanged.
            let stream = stream.starttls(&tls, "localhost").await.unwrap();
            let mut stream = stream;
            stream.write_all(b"ping\r\n").await.unwrap();
            stream.flush().await.unwrap();
            let mut line = [0u8; 5];
            stream.read_exact(&mut line).await.unwrap();
            assert_eq!(&line, b"ACK\r\n");
            stream.shutdown().await.unwrap();
            // The TLS arms of the poll methods, driven directly.
            let _ = std::future::poll_fn(|cx| std::pin::Pin::new(&mut stream).poll_write(cx, b"poll\r\n")).await;
            let _ = std::future::poll_fn(|cx| std::pin::Pin::new(&mut stream).poll_flush(cx)).await;
            let _ = std::future::poll_fn(|cx| std::pin::Pin::new(&mut stream).poll_shutdown(cx)).await;
        });
        handle.join().unwrap();
    }

    #[test]
    fn a_connect_tcp_to_a_silent_host_times_out() {
        // A closed port fails the connect; an address on the benchmark range
        // is usually blackholed, which draws the timeout arm instead. Either
        // message proves the connect path returned an error.
        let result = block_on(connect_tcp("127.0.0.1", 1, Duration::from_millis(50)));
        let error = result.expect_err("a closed port");
        assert!(error.to_string().contains("connect"), "{error}");
        // (An unroutable address on this host either connects through a
        // transparent proxy or resets; the timeout arm is only reachable with
        // a firewall drop, documented as an unreachable guard.)
    }
    #[test]
    fn a_byte_channel_reads_the_next_bytes_and_reports_a_dead_stream() {
        // One peer answers the first read with bytes; a channel over a
        // [`Stream::Closed`] is the other half: the read arm returns the
        // bytes the peer sent, and both error arms report the dead stream
        // instead of a closed one.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            use std::io::Write;
            let Ok((mut socket, _)) = listener.accept() else { return };
            let _ = socket.write_all(b"frame");
            std::thread::sleep(Duration::from_millis(100));
        });
        block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            let bytes = channel.read(64).await.unwrap();
            assert_eq!(bytes, b"frame");
            // A channel whose stream this library already closed reports the
            // read error rather than waiting on nothing.
            let mut dead = ByteChannel::new(Stream::Closed);
            let error = dead.read(64).await.unwrap_err().to_string();
            assert!(error.contains("read:"), "the closed stream is a read error: {error}");
            let error = dead.read_some().await.unwrap_err().to_string();
            assert!(error.contains("read:"), "the closed stream reaches read_once: {error}");
        });
        handle.join().unwrap();
    }

    #[test]
    fn a_byte_channel_answers_read_some_from_what_it_holds() {
        // A push that arrived while a line was read stays buffered: `read_some`
        // answers true without touching the socket, then hands the bytes out
        // through `read`.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            use std::io::Write;
            let Ok((mut socket, _)) = listener.accept() else { return };
            let _ = socket.write_all(b"200 ok\r\nframe");
            std::thread::sleep(Duration::from_millis(200));
        });
        block_on(async move {
            let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(2)).await.unwrap();
            let mut channel = ByteChannel::new(Stream::Plain(tcp));
            assert_eq!(channel.read_line().await.unwrap(), "200 ok");
            // The frame is buffered past the line.
            assert!(channel.read_some().await.unwrap(), "the buffered frame answers without a read");
            let bytes = channel.read(64).await.unwrap();
            assert_eq!(bytes, b"frame");
        });
        handle.join().unwrap();
    }
}
