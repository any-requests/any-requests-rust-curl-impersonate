//! SMTP with a profile's TLS fingerprint (implicit TLS or STARTTLS).
//!
//! `smtp://` is plain text with a `STARTTLS` upgrade; `smtps://` is implicit
//! TLS from the first byte. The handshake carries the profile's ClientHello,
//! so the server sees the same TLS shape it would from an `https://` request.
//!
//! ```no_run
//! use rust_curl_impersonate::{protocol::smtp::SmtpClient, Profile};
//!
//! # async fn run() -> rust_curl_impersonate::Result<()> {
//! let profile = Profile::find("chrome150").unwrap();
//! let reply = SmtpClient::from_url(profile, "smtps://u:p@smtp.example.com:465")?
//!     .message("me@example.com", &["you@example.com"], "hi", "hello")
//!     .send()
//!     .await?;
//! # Ok(()) }
//! ```

use std::time::Duration;

use crate::protocol::{connect_tcp, status, LineChannel, Status, Stream};
use crate::raw_tls::TlsProfile;

/// One SMTP send: where to connect, what to say, who it is from.
#[derive(Clone)]
pub struct SmtpClient {
    tls: Option<TlsProfile>,
    /// `smtp://` upgrades with STARTTLS; `smtps://` is TLS from the start.
    explicit: bool,
    /// `true` sends no TLS at all (a plain server, for protocol tests).
    plain: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
    from: String,
    to: Vec<String>,
    subject: Option<String>,
    body: String,
    timeout: Duration,
    ehlo_name: String,
    sni: Option<String>,
}

/// What the server said at each step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpReply {
    pub greeting: Status,
    pub ehlo: Status,
    pub starttls: Option<Status>,
    pub auth: Option<Status>,
    pub mail: Status,
    pub recipients: Vec<Status>,
    pub data: Status,
    pub final_reply: Status,
}

/// Whether this module speaks the scheme.
pub fn is_smtp_scheme(scheme: &str) -> bool {
    matches!(scheme, "smtp" | "smtps")
}

impl SmtpClient {
    /// Parse `smtp://[user[:pass]@]host[:port]` or `smtps://`. The URL's path
    /// is ignored; `from`/`to` are the envelope addresses.
    pub fn from_url(profile: crate::Profile, url: &str) -> crate::Result<Self> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| wreq::Error::builder(format!("not a URL: {url}")))?;
        let scheme = scheme.to_ascii_lowercase();
        if !is_smtp_scheme(&scheme) {
            return Err(wreq::Error::builder(format!("not an SMTP URL: {url}")));
        }
        let implicit = scheme == "smtps";
        let (authority, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (credentials, host_port) = match authority.rsplit_once('@') {
            Some((credentials, host_port)) => (Some(credentials), host_port),
            None => (None, authority),
        };
        let (user, password) = match credentials {
            Some(credentials) => {
                let (user, password) = credentials.split_once(':').map_or((credentials, ""), |(user, password)| (user, password));
                (
                    Some(user.to_string()),
                    if password.is_empty() { None } else { Some(password.to_string()) },
                )
            }
            None => (None, None),
        };
        let (host, port) = host_port
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or((host_port, if implicit { 465 } else { 25 }), |(host, port)| {
                (host, port.parse().unwrap_or(25))
            });
        Ok(Self {
            tls: Some(TlsProfile::from_profile(profile)?),
            explicit: !implicit,
            plain: false,
            host: host.to_string(),
            port,
            user,
            password,
            from: String::new(),
            to: Vec::new(),
            subject: None,
            body: String::new(),
            timeout: Duration::from_secs(30),
            ehlo_name: "localhost".to_string(),
            sni: None,
        })
    }

    /// The `EHLO` name the server sees.
    pub fn ehlo_name(mut self, name: &str) -> Self {
        self.ehlo_name = name.to_string();
        self
    }

    /// The envelope and the message.
    pub fn message(mut self, from: &str, to: &[&str], subject: &str, body: &str) -> Self {
        self.from = from.to_string();
        self.to = to.iter().map(|s| s.to_string()).collect();
        self.subject = Some(subject.to_string());
        self.body = body.to_string();
        self
    }

    /// Send over a plain socket with no TLS at all (a test server, or a
    /// protocol comparison against the plain port).
    pub fn plain(mut self) -> Self {
        self.plain = true;
        self
    }

    /// The socket timeout (default 30 s).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Verify the certificate and send the SNI for this name instead of the
    /// URL's host.
    pub fn sni(mut self, name: &str) -> Self {
        self.sni = Some(name.to_string());
        self
    }

    /// Trust these extra roots as well as the system ones.
    pub fn with_cert_store(mut self, store: wreq::tls::trust::CertStore) -> crate::Result<Self> {
        if let Some(tls) = self.tls.take() {
            self.tls = Some(tls.with_cert_store(store)?);
        }
        Ok(self)
    }

    fn tls_name(&self) -> &str {
        self.sni.as_deref().unwrap_or(&self.host)
    }

    /// Send one message and return what the server said at each step.
    pub async fn send(self) -> crate::Result<SmtpReply> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.send_inner())
            .await
            .map_err(|_| wreq::Error::builder(format!("SMTP send exceeded {timeout:?}")))?
    }

    async fn send_inner(self) -> crate::Result<SmtpReply> {
        let tcp = connect_tcp(&self.host, self.port, self.timeout).await?;
        let tls = self.tls.as_ref().expect("SMTP always has a TLS profile");
        let sni = self.tls_name();

        // Implicit TLS wraps the socket before the greeting; STARTTLS keeps it
        // plain until the server answers 220.
        let mut channel = if self.plain || self.explicit {
            LineChannel::new(Stream::Plain(tcp), "\r\n")
        } else {
            LineChannel::new(Stream::Plain(tcp).starttls(tls, sni).await?, "\r\n")
        };
        let greeting = reply(&mut channel, "greeting", 220).await?;
        let ehlo = command(&mut channel, &format!("EHLO {}", self.ehlo_name), 250).await?;

        let mut starttls = None;
        if self.explicit && !self.plain {
            if !ehlo.text.to_ascii_uppercase().contains("STARTTLS") {
                return Err(wreq::Error::builder("the server did not offer STARTTLS"));
            }
            starttls = Some(command(&mut channel, "STARTTLS", 220).await?);
            channel = channel.starttls(tls, sni).await?;
            command(&mut channel, &format!("EHLO {}", self.ehlo_name), 250).await?;
        }

        let mut auth = None;
        if let (Some(user), Some(password)) = (self.user.as_ref(), self.password.as_ref()) {
            // `AUTH PLAIN` with base64(user\0user\0pass) is the portable one.
            let plain = base64(format!("\0{user}\0{password}").as_bytes());
            auth = Some(command(&mut channel, &format!("AUTH PLAIN {plain}"), 235).await?);
        }

        let mail = command(&mut channel, &format!("MAIL FROM:<{}>", self.from), 250).await?;
        let mut recipients = Vec::new();
        for recipient in &self.to {
            recipients.push(command(&mut channel, &format!("RCPT TO:<{recipient}>"), 250).await?);
        }
        let data = command(&mut channel, "DATA", 354).await?;
        let body = dot_stuff(&self.body);
        let text = format!(
            "From: {}\r\nTo: {}\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n.",
            self.from,
            self.to.join(", "),
            self.subject.as_deref().unwrap_or("")
        );
        channel.write_raw(text.as_bytes()).await?;
        channel.write_raw(b"\r\n").await?;
        let final_reply = reply(&mut channel, "end of data", 250).await?;
        let _ = channel.command("QUIT").await;
        Ok(SmtpReply {
            greeting,
            ehlo,
            starttls,
            auth,
            mail,
            recipients,
            data,
            final_reply,
        })
    }
}

/// Read a status line, checking the class (SMTP uses 2xx/3xx/4xx/5xx).
async fn reply(channel: &mut LineChannel, what: &str, expect: u16) -> crate::Result<Status> {
    let line = channel.read_line().await?;
    let reply = status(&line)?;
    if reply.code / 100 != expect / 100 {
        return Err(wreq::Error::builder(format!("SMTP {what} got {}: {}", reply.code, reply.text)));
    }
    Ok(reply)
}

/// Send a command and read a status line, checking the class.
async fn command(channel: &mut LineChannel, line: &str, expect: u16) -> crate::Result<Status> {
    let reply = channel.command(line).await?;
    let reply = status(&reply)?;
    if reply.code / 100 != expect / 100 {
        return Err(wreq::Error::builder(format!("SMTP {line:?} got {}: {}", reply.code, reply.text)));
    }
    Ok(reply)
}

/// Dot-stuffing: a body line that starts with `.` gets another `.`.
fn dot_stuff(body: &str) -> String {
    body.lines()
        .map(|line| {
            if line.starts_with('.') {
                format!(".{line}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// RFC 4648 base64 for `AUTH PLAIN` and IMAP's `AUTHENTICATE`.
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (chunk.get(1).copied().unwrap_or(0) as u32) << 8 | chunk.get(2).copied().unwrap_or(0) as u32;
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            // 1 byte yields 2 symbols, 2 bytes 3, 3 bytes 4; the rest is '='.
            if index > chunk.len() {
                out.push('=');
            } else {
                out.push(ALPHABET[((n >> shift) & 0x3f) as usize] as char);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::base64;

    #[test]
    fn base64_matches_rfc4648_padding_rules() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"\0u\0p"), "AHUAcA==");
        assert_eq!(base64(b"\0u:p"), "AHU6cA==");
    }
}
