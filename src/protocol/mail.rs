//! IMAP and POP3 with a profile's TLS fingerprint.
//!
//! Both talk in lines: `A001 NOOP` / `+OK` for POP3, `a001 select inbox`
//! / `* ...` for IMAP. `imap://` and `pop3://` upgrade with STARTTLS;
//! `imaps://` and `pop3s://` are implicit TLS. The ClientHello is whatever the
//! profile sends, so the server's TLS view matches an `https://` request.

use std::time::Duration;

use crate::protocol::{connect_tcp, LineChannel, Status, Stream};

use crate::raw_tls::TlsProfile;

/// One IMAP/POP3 session: connect, optional STARTTLS, optional login, one
/// command, one reply.
#[derive(Clone)]
pub struct MailClient {
    tls: Option<TlsProfile>,
    explicit: bool,
    /// `true` sends no TLS at all (a plain server, for protocol tests).
    plain: bool,
    imap: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
    timeout: Duration,
    sni: Option<String>,
}

/// The lines the server answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailReply {
    /// The greeting line.
    pub greeting: String,
    /// The status reply of the final command.
    pub status: Status,
    /// Every line the final command produced, in order.
    pub lines: Vec<String>,
}

/// Whether this module speaks the scheme.
pub fn is_mail_scheme(scheme: &str) -> bool {
    matches!(scheme, "imap" | "imaps" | "pop3" | "pop3s")
}

impl MailClient {
    /// Parse `imap[s]://` or `pop3[s]://` with `[user[:pass]@]host[:port]`.
    pub fn from_url(profile: crate::Profile, url: &str) -> crate::Result<Self> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| wreq::Error::builder(format!("not a URL: {url}")))?;
        let scheme = scheme.to_ascii_lowercase();
        if !is_mail_scheme(&scheme) {
            return Err(wreq::Error::builder(format!("not an IMAP/POP3 URL: {url}")));
        }
        let imap = scheme.starts_with("imap");
        let implicit = scheme.ends_with('s');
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
        let default_port = if imap {
            if implicit {
                993
            } else {
                143
            }
        } else if implicit {
            995
        } else {
            110
        };
        let (host, port) =
            host_port.rsplit_once(':').filter(|(_, port)| port.parse::<u16>().is_ok()).map_or((host_port, default_port), |(host, port)| {
                (host, port.parse().unwrap_or(default_port))
            });
        Ok(Self {
            tls: Some(TlsProfile::from_profile(profile)?),
            explicit: !implicit,
            plain: false,
            imap,
            host: host.to_string(),
            port,
            user,
            password,
            timeout: Duration::from_secs(30),
            sni: None,
        })
    }

    pub fn sni(mut self, name: &str) -> Self {
        self.sni = Some(name.to_string());
        self
    }

    /// Send over a plain socket with no TLS at all.
    pub fn plain(mut self) -> Self {
        self.plain = true;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_cert_store(mut self, store: wreq::tls::trust::CertStore) -> crate::Result<Self> {
        if let Some(tls) = self.tls.take() {
            self.tls = Some(tls.with_cert_store(store)?);
        }
        Ok(self)
    }

    fn tls_name(&self) -> &str {
        self.sni.as_deref().unwrap_or(&self.host)
    }

    /// Log in, send one command, read its reply. `command` is the protocol
    /// line; for IMAP a tag is generated.
    pub async fn run(self, command: &str) -> crate::Result<MailReply> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.run_inner(command))
            .await
            .map_err(|_| wreq::Error::builder(format!("mail command exceeded {timeout:?}")))?
    }

    async fn run_inner(self, command: &str) -> crate::Result<MailReply> {
        let tcp = connect_tcp(&self.host, self.port, self.timeout).await?;
        let tls = self.tls.as_ref().expect("mail always has a TLS profile");
        let sni = self.tls_name();
        let mut channel = if self.plain || self.explicit {
            LineChannel::new(Stream::Plain(tcp), "\r\n")
        } else {
            LineChannel::new(Stream::Plain(tcp).starttls(tls, sni).await?, "\r\n")
        };
        let greeting = if self.imap {
            read_imap_greeting(&mut channel).await?
        } else {
            let line = channel.read_line().await?;
            if !line.starts_with("+OK") {
                return Err(wreq::Error::builder(format!("POP3 greeting: {line}")));
            }
            line
        };

        if self.explicit && !self.plain {
            let line = channel.command(if self.imap { "a000 STARTTLS" } else { "STLS" }).await?;
            if self.imap && !line.contains("OK") {
                return Err(wreq::Error::builder(format!("IMAP STARTTLS: {line}")));
            }
            if !self.imap && !line.starts_with("+OK") {
                return Err(wreq::Error::builder(format!("POP3 STLS: {line}")));
            }
            channel = channel.starttls(tls, sni).await?;
            if self.imap {
                let _ = channel.read_line().await?; // the tagged OK after STARTTLS
            }
        }

        if let (Some(user), Some(password)) = (self.user.as_ref(), self.password.as_ref()) {
            if self.imap {
                let login = channel.command(&format!("a001 LOGIN {} {}", quote_imap(user), quote_imap(password))).await?;
                if !login.contains("OK") {
                    return Err(wreq::Error::builder(format!("IMAP LOGIN: {login}")));
                }
            } else {
                let user_reply = channel.command(&format!("USER {user}")).await?;
                if !user_reply.starts_with("+OK") {
                    return Err(wreq::Error::builder(format!("POP3 USER: {user_reply}")));
                }
                let pass_reply = channel.command(&format!("PASS {password}")).await?;
                if !pass_reply.starts_with("+OK") {
                    return Err(wreq::Error::builder(format!("POP3 PASS: {pass_reply}")));
                }
            }
        }

        let lines = if self.imap {
            channel.write_line(&format!("a002 {command}")).await?;
            // IMAP sends untagged `*` lines before the tagged reply; read until
            // a line starts with the tag a002.
            let mut lines = Vec::new();
            let tagged = loop {
                let line = channel.read_line().await?;
                let done = line.starts_with("a002 ");
                lines.push(line.clone());
                if done {
                    break line;
                }
            };
            let reply = status_imap(&tagged)?;
            let _ = channel.command("a003 LOGOUT").await;
            MailReply {
                greeting,
                status: reply,
                lines,
            }
        } else {
            let first = channel.command(command).await?;
            let mut lines = vec![first.clone()];
            // POP3's multi-line replies are dotted: `+OK` then lines then `.`.
            if first.starts_with("+OK")
                && command
                    .split_whitespace()
                    .next()
                    .is_some_and(|verb| matches!(verb.to_ascii_uppercase().as_str(), "RETR" | "TOP" | "LIST" | "UIDL"))
            {
                loop {
                    let line = channel.read_line().await?;
                    if line == "." {
                        break;
                    }
                    lines.push(line);
                }
            }
            let reply = Status {
                code: if first.starts_with("+OK") { 200 } else { 500 },
                text: first.get(4..).unwrap_or("").to_string(),
            };
            let _ = channel.command("QUIT").await;
            MailReply {
                greeting,
                status: reply,
                lines,
            }
        };
        Ok(lines)
    }
}

fn status_imap(line: &str) -> crate::Result<Status> {
    // `a002 OK ...` / `a002 NO ...` / `a002 BAD ...`
    let words: Vec<&str> = line.splitn(3, ' ').collect();
    let text = words.get(2).unwrap_or(&"").to_string();
    let code = match words.get(1).map(|w| w.to_ascii_uppercase()).as_deref() {
        Some("OK") => 200,
        Some("NO") => 400,
        Some("BAD") => 500,
        _ => return Err(wreq::Error::builder(format!("IMAP reply: {line}"))),
    };
    Ok(Status { code, text })
}

async fn read_imap_greeting(channel: &mut LineChannel) -> crate::Result<String> {
    let first = channel.read_line().await?;
    if !first.starts_with("* OK") {
        return Err(wreq::Error::builder(format!("IMAP greeting: {first}")));
    }
    Ok(first)
}

fn quote_imap(value: &str) -> String {
    if value.contains([' ', '"', '\\']) {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        value.to_string()
    }
}
