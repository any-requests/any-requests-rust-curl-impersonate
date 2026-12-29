//! LDAP v3 with a profile's TLS fingerprint (implicit LDAPS or StartTLS).
//!
//! LDAP is BER-encoded, not line-based. What this module needs from it is
//! small: a `StartTLS` extended request, then an `anonymous` or `simple` bind,
//! so the TLS handshake the server sees is the profile's ClientHello. The two
//! requests and their replies are hand-encoded BER below.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::protocol::{connect_tcp, Stream};
use crate::raw_tls::TlsProfile;

/// An LDAP session that has already connected and (optionally) started TLS.
pub struct LdapClient {
    tls: Option<TlsProfile>,
    explicit: bool,
    /// `true` sends no TLS at all (a plain server, for protocol tests).
    plain: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
    timeout: Duration,
    sni: Option<String>,
}

/// Whether this module speaks the scheme.
pub fn is_ldap_scheme(scheme: &str) -> bool {
    matches!(scheme, "ldap" | "ldaps")
}

impl LdapClient {
    /// Parse `ldap://` (StartTLS) or `ldaps://` (implicit TLS).
    pub fn from_url(profile: crate::Profile, url: &str) -> crate::Result<Self> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| wreq::Error::builder(format!("not a URL: {url}")))?;
        let scheme = scheme.to_ascii_lowercase();
        if !is_ldap_scheme(&scheme) {
            return Err(wreq::Error::builder(format!("not an LDAP URL: {url}")));
        }
        let implicit = scheme == "ldaps";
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
            .map_or((host_port, if implicit { 636 } else { 389 }), |(host, port)| {
                (host, port.parse().unwrap_or(389))
            });
        Ok(Self {
            tls: Some(TlsProfile::from_profile(profile)?),
            explicit: !implicit,
            plain: false,
            host: host.to_string(),
            port,
            user,
            password,
            timeout: Duration::from_secs(30),
            sni: None,
        })
    }

    /// Talk over a plain socket with no TLS at all.
    pub fn plain(mut self) -> Self {
        self.plain = true;
        self
    }

    pub fn sni(mut self, name: &str) -> Self {
        self.sni = Some(name.to_string());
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

    /// Bind, doing `StartTLS` on `ldap://` before the bind.
    pub async fn bind(self) -> crate::Result<()> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.bind_inner())
            .await
            .map_err(|_| wreq::Error::builder(format!("LDAP bind exceeded {timeout:?}")))?
    }

    async fn bind_inner(self) -> crate::Result<()> {
        let tcp = connect_tcp(&self.host, self.port, self.timeout).await?;
        let tls = self.tls.as_ref().expect("LDAP always has a TLS profile");
        let sni = self.tls_name();
        let mut stream = if self.plain || self.explicit {
            Stream::Plain(tcp)
        } else {
            Stream::Plain(tcp).starttls(tls, sni).await?
        };

        if self.explicit && !self.plain {
            // StartTLS is itself a BER message with message id 1.
            write_ber(&mut stream, &ber_message(1, BER_STARTTLS)).await?;
            read_message(&mut stream).await?;
            stream = stream.starttls(tls, sni).await?;
        }

        let bind = match (self.user.as_ref(), self.password.as_ref()) {
            (Some(user), Some(password)) => ber_bind_simple(user, password),
            _ => ber_bind_anonymous(),
        };
        write_ber(&mut stream, &ber_message(2, &bind)).await?;
        let reply = read_message(&mut stream).await?;
        // A successful bind reply is `30 0c 02 01 02 61 07 0a 01 00 ...`
        // (message id, then BindResponse with resultCode 0).
        let result = ber_result_code(&reply).unwrap_or(u8::MAX);
        if result != 0 {
            return Err(wreq::Error::builder(format!("LDAP bind result {}", result)));
        }
        Ok(())
    }
}

async fn write_ber(stream: &mut Stream, bytes: &[u8]) -> crate::Result<()> {
    let result = match stream {
        Stream::Plain(tcp) => tcp.write_all(bytes).await,
        Stream::Tls(stream) => stream.write_all(bytes).await,
        Stream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")),
    };
    result.map_err(|error| wreq::Error::builder(format!("LDAP write: {error}")))
}

/// Read one BER SEQUENCE (an LDAP message) from the stream, re-assembling a
/// message that arrives in several reads.
async fn read_message<S>(stream: &mut S) -> crate::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.map_err(|error| wreq::Error::builder(format!("LDAP read: {error}")))?;
    if header[0] != 0x30 {
        return Err(wreq::Error::builder(format!("not an LDAP message: {header:?}")));
    }
    let length = match header[1] {
        short if short & 0x80 == 0 => short as usize,
        long => {
            let count = (long & 0x7f) as usize;
            let mut bytes = vec![0u8; count];
            stream.read_exact(&mut bytes).await.map_err(|error| wreq::Error::builder(format!("LDAP length: {error}")))?;
            bytes.iter().fold(0usize, |acc, byte| acc << 8 | *byte as usize)
        }
    };
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.map_err(|error| wreq::Error::builder(format!("LDAP body: {error}")))?;
    let mut full = vec![header[0], header[1]];
    full.extend_from_slice(&body);
    Ok(full)
}

/// `30 L 02 01 id <op>` — an LDAPMessage wrapping an operation.
fn ber_message(id: u8, operation: &[u8]) -> Vec<u8> {
    let mut inner = vec![0x02, 0x01, id];
    inner.extend_from_slice(operation);
    let mut out = vec![0x30];
    out.extend_from_slice(&length(inner.len()));
    out.extend_from_slice(&inner);
    out
}

fn length(value: usize) -> Vec<u8> {
    if value < 0x80 {
        vec![value as u8]
    } else {
        let bytes: Vec<u8> = (0..).take_while(|bit| value >> (bit * 8) != 0).map(|bit| ((value >> (bit * 8)) & 0xff) as u8).collect();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes.into_iter().rev());
        out
    }
}

/// `[APPLICATION 23] ExtendedRequest { requestName "1.3.6.1.4.1.1466.20037" }`
const BER_STARTTLS: &[u8] = &[
    0x77, 0x22, 0x80, 0x1b, 0x1d, b'1', b'.', b'3', b'.', b'6', b'.', b'1', b'.', b'4', b'.', b'1', b'.', b'1', b'4', b'6', b'6', b'.',
    b'2', b'0', b'0', b'3', b'7',
];

fn ber_bind_anonymous() -> Vec<u8> {
    // [APPLICATION 0] BindRequest { version 3, name "", authentication simple "" }
    let mut out = vec![0x60];
    out.extend(length(7));
    out.extend_from_slice(&[0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00]);
    out
}

fn ber_bind_simple(user: &str, password: &str) -> Vec<u8> {
    let mut inner = vec![0x02, 0x01, 0x03]; // version 3
    inner.push(0x04);
    inner.extend(length(user.len()));
    inner.extend_from_slice(user.as_bytes());
    inner.push(0x80);
    inner.extend(length(password.len()));
    inner.extend_from_slice(password.as_bytes());
    let mut out = vec![0x60];
    out.extend(length(inner.len()));
    out.extend(inner);
    out
}

/// The `resultCode` of a BindResponse: find `61` (context [3], the BindResponse
/// op) then the ENUMERATED result code inside it.
fn ber_result_code(message: &[u8]) -> Option<u8> {
    let start = message.iter().position(|byte| *byte == 0x61)?;
    let inner = &message[start + 1..];
    // Simple length here (a bind reply is short).
    let length = *inner.first()?;
    let body = inner.get(1..1 + length as usize)?;
    // ldapResult begins with ENUMERATED resultCode.
    if body.first() == Some(&0x0a) && body.get(1) == Some(&0x01) {
        body.get(2).copied()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    const BIND_OK: &[u8] = &[0x30, 0x0c, 0x02, 0x01, 0x02, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];

    fn profile() -> crate::Profile {
        crate::Profile::find("chrome150").unwrap()
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    /// Read one BER message from a `std::io` reader.
    fn read_ber<R: std::io::Read>(reader: &mut R) -> Vec<u8> {
        let mut header = [0u8; 2];
        reader.read_exact(&mut header).expect("ber header");
        let length = if header[1] & 0x80 == 0 {
            header[1] as usize
        } else {
            let count = (header[1] & 0x7f) as usize;
            let mut extra = vec![0u8; count];
            reader.read_exact(&mut extra).expect("ber length");
            extra.iter().fold(0usize, |acc, byte| acc << 8 | *byte as usize)
        };
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body).expect("ber body");
        let mut full = header.to_vec();
        full.append(&mut body);
        full
    }

    #[test]
    fn a_non_ldap_scheme_is_an_error() {
        let result = LdapClient::from_url(profile(), "http://x");
        assert!(result.err().is_some());
        assert!(LdapClient::from_url(profile(), "plain").is_err());
    }

    #[test]
    fn a_url_carries_credentials_and_the_default_ports() {
        let client = LdapClient::from_url(profile(), "ldap://user@127.0.0.1").unwrap();
        assert_eq!(client.user.as_deref(), Some("user"));
        assert!(client.password.is_none());
        assert_eq!(client.port, 389);
        assert!(client.explicit, "ldap:// is StartTLS");

        let client = LdapClient::from_url(profile(), "ldap://u:p@127.0.0.1:1389").unwrap();
        assert_eq!(client.user.as_deref(), Some("u"));
        assert_eq!(client.password.as_deref(), Some("p"));
        assert_eq!(client.port, 1389);

        let secure = LdapClient::from_url(profile(), "ldaps://127.0.0.1").unwrap();
        assert!(!secure.explicit, "ldaps:// is implicit TLS");
        assert_eq!(secure.port, 636);
    }

    #[test]
    fn a_sni_and_store_are_recorded() {
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let client = LdapClient::from_url(profile(), "ldaps://127.0.0.1").unwrap().sni("ldap.internal").with_cert_store(store).unwrap();
        assert_eq!(client.tls_name(), "ldap.internal");
        assert!(client.tls.is_some());
    }

    #[test]
    fn ber_helpers_encode_the_shapes_ldap_expects() {
        // A short length stays one byte; a length >= 0x80 grows to the long form.
        assert_eq!(length(7), vec![7u8]);
        let long = length(200);
        assert_eq!(long[0], 0x81);
        assert_eq!(*long.last().unwrap(), 200);
        // `BER_STARTTLS` wraps `1.3.6.1.4.1.1466.20037`.
        assert_eq!(BER_STARTTLS[0], 0x77);
        // The anonymous BindRequest and the simple one differ in the auth field.
        let anonymous = ber_bind_anonymous();
        assert_eq!(anonymous[0], 0x60);
        assert!(anonymous.ends_with(&[0x80, 0x00]));
        let simple = ber_bind_simple("cn=x", "pw");
        assert_eq!(simple[0], 0x60);
        assert!(simple.windows(4).any(|window| window == b"cn=x"));
        // A BindResponse with resultCode 0 reads back as 0, and one without
        // the BindResponse op reads back as `None`.
        assert_eq!(ber_result_code(BIND_OK), Some(0));
        assert_eq!(ber_result_code(&[0x30, 0x02, 0x00, 0x00]), None);
    }

    #[test]
    fn bind_over_a_plain_server_reads_a_success_reply() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = read_ber(&mut socket);
            let _ = socket.write_all(BIND_OK);
        });
        let client = LdapClient::from_url(profile(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
        block_on(client.bind()).expect("plain bind");
        handle.join().unwrap();
    }

    #[test]
    fn a_refused_bind_reports_the_result_code() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = read_ber(&mut socket);
            // resultCode 49 (invalidCredentials).
            let _ = socket.write_all(&[0x30, 0x0c, 0x02, 0x01, 0x02, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00]);
        });
        let client = LdapClient::from_url(profile(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
        let error = block_on(client.bind()).unwrap_err().to_string();
        assert!(error.contains("49"), "{error}");
    }

    #[test]
    fn a_message_that_is_not_a_sequence_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::Write;
            let _ = read_ber(&mut socket);
            let _ = socket.write_all(&[0x31, 0x00]);
        });
        let client = LdapClient::from_url(profile(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
        let error = block_on(client.bind()).unwrap_err().to_string();
        assert!(error.contains("not an LDAP message"), "{error}");
    }

    #[test]
    fn bind_over_starttls_upgrades_after_the_extended_request() {
        let (port, pem, handle) = crate::quic::testserver::serve_starttls(
            b"",
            |server| {
                // StartTLS ExtendedRequest, then its response (a BER message).
                let _ = server.read_ber();
            },
            &[0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
            |server| {
                // The simple bind follows the TLS upgrade.
                let _ = server.read_ber();
                server.write_all(BIND_OK);
            },
        );
        let mut client = LdapClient::from_url(profile(), &format!("ldap://u:p@localhost:{port}"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = Duration::from_secs(5);
        block_on(client.bind()).expect("starttls bind");
        handle.join().unwrap();
    }

    #[test]
    fn bind_over_implicit_tls_completes() {
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            let _ = server.read_ber();
            server.write_all(BIND_OK);
        });
        let mut client = LdapClient::from_url(profile(), &format!("ldaps://localhost:{port}"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = Duration::from_secs(5);
        block_on(client.bind()).expect("implicit tls bind");
        handle.join().unwrap();
    }
}

#[cfg(test)]
mod form_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_message_with_a_long_form_length_is_read() {
        // A response whose body is >= 128 bytes takes the long-form length
        // (`0x81 <len>`), the arm `read_message` otherwise skips.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 256];
            let _ = socket.read(&mut buffer);
            // A BindResponse with resultCode 0 and a 130-byte padding body.
            let mut reply = vec![0x30u8, 0x81, 0x82];
            reply.extend_from_slice(&[0x02, 0x01, 0x02, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
            reply.extend_from_slice(&[0u8; 130]);
            let _ = socket.write_all(&reply);
        });
        let client = LdapClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
        block_on(client.bind()).expect("a long-form bind reply");
    }

    #[test]
    fn a_bind_response_with_no_result_code_is_an_error() {
        // `ber_result_code` returning `None` leaves the result at u8::MAX, so
        // the bind fails; this drives that arm.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 256];
            let _ = socket.read(&mut buffer);
            // A message that is not a BindResponse (no 0x61).
            let _ = socket.write_all(&[0x30, 0x02, 0x02, 0x02]);
        });
        let client = LdapClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
        let error = block_on(client.bind()).unwrap_err().to_string();
        assert!(error.contains("LDAP bind result"), "{error}");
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
            std::thread::sleep(std::time::Duration::from_secs(3));
            drop(socket);
        });
        let mut client =
            LdapClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = std::time::Duration::from_millis(100);
        let error = block_on(client.bind()).unwrap_err().to_string();
        assert!(error.contains("exceeded"), "{error}");
    }
}

#[cfg(test)]
mod malformed_result_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_bind_response_without_an_enumerated_result_code_is_an_error() {
        // The BindResponse op (0x61) is present but its body is not an
        // ENUMERATED result code, which `ber_result_code` reports as `None`.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 256];
            let _ = socket.read(&mut buffer);
            // 30 07 02 01 02 61 02 04 03 — a BindResponse whose body is an
            // OCTET STRING, not the ldapResult ENUMERATED.
            let _ = socket.write_all(&[0x30, 0x07, 0x02, 0x01, 0x02, 0x61, 0x02, 0x04, 0x03]);
        });
        let client = LdapClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
        let error = block_on(client.bind()).unwrap_err().to_string();
        assert!(error.contains("LDAP bind result"), "{error}");
    }
}

#[cfg(test)]
mod closed_stream_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_closed_stream_reports_the_ber_write_as_gone() {
        // `write_ber` matches the stream; a `Closed` one names its state.
        let mut closed = Stream::Closed;
        let error = block_on(write_ber(&mut closed, &[0x30, 0x00])).unwrap_err().to_string();
        assert!(
            error.contains("LDAP write") && error.contains("the connection is closed"),
            "{error}"
        );
    }
}
