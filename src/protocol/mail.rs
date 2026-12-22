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
    fn a_non_mail_scheme_is_an_error() {
        assert!(MailClient::from_url(profile(), "http://x").err().is_some());
        assert!(MailClient::from_url(profile(), "plain").is_err());
    }

    #[test]
    fn a_url_carries_credentials_and_the_default_ports() {
        // imap: 143 plain, 993 implicit. No credentials.
        let client = MailClient::from_url(profile(), "imap://127.0.0.1").unwrap();
        assert!(client.imap);
        assert!(client.explicit);
        assert_eq!(client.port, 143);
        assert!(client.user.is_none());

        let secure = MailClient::from_url(profile(), "imaps://127.0.0.1").unwrap();
        assert!(!secure.explicit);
        assert_eq!(secure.port, 993);

        // pop3: 110 plain, 995 implicit.
        let pop = MailClient::from_url(profile(), "pop3://127.0.0.1").unwrap();
        assert!(!pop.imap);
        assert_eq!(pop.port, 110);
        let pop_secure = MailClient::from_url(profile(), "pop3s://127.0.0.1").unwrap();
        assert_eq!(pop_secure.port, 995);

        let client = MailClient::from_url(profile(), "imap://u:p@127.0.0.1:1430").unwrap();
        assert_eq!(client.user.as_deref(), Some("u"));
        assert_eq!(client.password.as_deref(), Some("p"));
        assert_eq!(client.port, 1430);
    }

    #[test]
    fn a_quote_imap_escapes_spaces_and_quotes() {
        assert_eq!(quote_imap("plain"), "plain");
        assert_eq!(quote_imap("two words"), "\"two words\"");
        assert_eq!(quote_imap("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_imap("a\\b"), "\"a\\\\b\"");
    }

    #[test]
    fn a_status_imap_reads_ok_no_and_bad() {
        assert_eq!(status_imap("a002 OK done").unwrap().code, 200);
        assert_eq!(status_imap("a002 NO missing").unwrap().code, 400);
        assert_eq!(status_imap("a002 BAD syntax").unwrap().code, 500);
        assert!(status_imap("a002 WHAT").is_err());
    }

    #[test]
    fn a_sni_and_store_are_recorded() {
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let client = MailClient::from_url(profile(), "imaps://127.0.0.1")
            .unwrap()
            .sni("mail.internal")
            .timeout(Duration::from_millis(50))
            .with_cert_store(store)
            .unwrap();
        assert_eq!(client.tls_name(), "mail.internal");
        assert_eq!(client.timeout.as_millis(), 50);
    }

    #[test]
    fn a_pop3_greeting_that_is_not_ok_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = socket.write_all(b"-ERR go away\r\n");
        });
        let client = MailClient::from_url(profile(), &format!("pop3://127.0.0.1:{port}")).unwrap().plain().timeout(Duration::from_secs(5));
        let error = block_on(client.run("NOOP")).unwrap_err().to_string();
        assert!(error.contains("POP3 greeting"), "{error}");
    }

    #[test]
    fn an_imap_greeting_that_is_not_ok_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = socket.write_all(b"* BYE imap\r\n");
        });
        let client = MailClient::from_url(profile(), &format!("imap://127.0.0.1:{port}")).unwrap().plain().timeout(Duration::from_secs(5));
        let error = block_on(client.run("CAPABILITY")).unwrap_err().to_string();
        assert!(error.contains("IMAP greeting"), "{error}");
    }

    #[test]
    fn a_plain_pop3_login_and_retr_runs_the_dotted_reply() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"+OK pop3\r\n");
            let mut reader = BufReader::new(socket);
            for (expected, reply) in [
                ("USER u", "+OK user\r\n"),
                ("PASS p", "+OK pass\r\n"),
                ("RETR 1", "+OK body follows\r\nhello\r\n.\r\n"),
                ("QUIT", "+OK bye\r\n"),
            ] {
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                assert_eq!(line.trim(), expected);
                let _ = reader.get_mut().write_all(reply.as_bytes());
            }
        });
        let client =
            MailClient::from_url(profile(), &format!("pop3://u:p@127.0.0.1:{port}")).unwrap().plain().timeout(Duration::from_secs(5));
        let reply = block_on(client.run("RETR 1")).expect("pop3 retr");
        assert_eq!(reply.status.code, 200);
        assert!(reply.lines.iter().any(|line| line == "hello"), "{:?}", reply.lines);
        handle.join().unwrap();
    }

    #[test]
    fn a_pop3_login_refusal_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"+OK pop3\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = socket.write_all(b"-ERR user refused\r\n");
        });
        let client =
            MailClient::from_url(profile(), &format!("pop3://u:p@127.0.0.1:{port}")).unwrap().plain().timeout(Duration::from_secs(5));
        let error = block_on(client.run("NOOP")).unwrap_err().to_string();
        assert!(error.contains("POP3 USER"), "{error}");
    }

    #[test]
    fn an_imap_login_refusal_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"* OK imap ready\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = socket.write_all(b"a001 NO bad credentials\r\n");
        });
        let client =
            MailClient::from_url(profile(), &format!("imap://u:p@127.0.0.1:{port}")).unwrap().plain().timeout(Duration::from_secs(5));
        let error = block_on(client.run("CAPABILITY")).unwrap_err().to_string();
        assert!(error.contains("IMAP LOGIN"), "{error}");
    }

    #[test]
    fn imap_over_implicit_tls_returns_a_tagged_reply() {
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            server.write_all(b"* OK imap ready\r\n");
            let Some(line) = server.read_line() else { return };
            assert!(line.starts_with("a001 LOGIN"), "{line}");
            server.write_all(b"a001 OK logged in\r\n");
            let Some(line) = server.read_line() else { return };
            assert!(line.starts_with("a002 CAPABILITY"), "{line}");
            server.write_all(b"* CAPABILITY IMAP4rev1\r\na002 OK done\r\n");
            let Some(line) = server.read_line() else { return };
            assert!(line.starts_with("a003 LOGOUT"), "{line}");
        });
        let mut client = MailClient::from_url(profile(), &format!("imaps://u:p@localhost:{port}"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = Duration::from_secs(5);
        let reply = block_on(client.run("CAPABILITY")).expect("imap capability");
        assert_eq!(reply.status.code, 200);
        assert!(reply.lines.iter().any(|line| line.starts_with("*")), "{:?}", reply.lines);
        handle.join().unwrap();
    }

    #[test]
    fn imap_starttls_upgrades_the_plain_conversation() {
        let (port, pem, handle) = crate::quic::testserver::serve_starttls(
            b"* OK imap ready\r\n",
            |server| {
                let Some(line) = server.read_line() else { return };
                assert!(line.starts_with("a000 STARTTLS"), "{line}");
            },
            b"a000 OK begin tls\r\n",
            |server| {
                // The tagged OK that closes STARTTLS arrives after the handshake.
                server.write_all(b"a000 OK begin tls\r\n");
                let Some(line) = server.read_line() else { return };
                assert!(line.starts_with("a002 NOOP"), "{line}");
                server.write_all(b"a002 OK other\r\n");
            },
        );
        let mut client = MailClient::from_url(profile(), &format!("imap://localhost:{port}"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = Duration::from_secs(5);
        let reply = block_on(client.run("NOOP")).expect("imap starttls noop");
        assert_eq!(reply.status.code, 200);
        handle.join().unwrap();
    }

    #[test]
    fn a_pop3_starttls_refusal_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"+OK pop3\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            assert_eq!(line.trim(), "STLS");
            let _ = socket.write_all(b"-ERR STLS not supported\r\n");
        });
        let client = MailClient::from_url(profile(), &format!("pop3://127.0.0.1:{port}")).unwrap().timeout(Duration::from_secs(5));
        let error = block_on(client.run("NOOP")).unwrap_err().to_string();
        assert!(error.contains("POP3 STLS"), "{error}");
    }

    #[test]
    fn an_imap_starttls_refusal_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"* OK imap\r\n");
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            assert!(line.starts_with("a000 STARTTLS"), "{line}");
            let _ = socket.write_all(b"a000 NO cannot\r\n");
        });
        let client = MailClient::from_url(profile(), &format!("imap://127.0.0.1:{port}")).unwrap().timeout(Duration::from_secs(5));
        let error = block_on(client.run("NOOP")).unwrap_err().to_string();
        assert!(error.contains("IMAP STARTTLS"), "{error}");
    }

    #[test]
    fn a_pop3_login_pass_refusal_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let _ = socket.write_all(b"+OK pop3\r\n");
            let mut reader = BufReader::new(socket);
            for (expected, reply) in [("USER u", "+OK user\r\n"), ("PASS p", "-ERR bad password\r\n")] {
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                assert_eq!(line.trim(), expected);
                let _ = reader.get_mut().write_all(reply.as_bytes());
            }
        });
        let client =
            MailClient::from_url(profile(), &format!("pop3://u:p@127.0.0.1:{port}")).unwrap().plain().timeout(Duration::from_secs(5));
        let error = block_on(client.run("NOOP")).unwrap_err().to_string();
        assert!(error.contains("POP3 PASS"), "{error}");
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_silent_server_times_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else { return };
            std::thread::sleep(Duration::from_secs(3));
            drop(socket);
        });
        let client = MailClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("pop3://127.0.0.1:{port}"))
            .unwrap()
            .plain()
            .timeout(Duration::from_millis(100));
        let error = block_on(client.run("NOOP")).unwrap_err().to_string();
        assert!(error.contains("exceeded"), "{error}");
    }
}
