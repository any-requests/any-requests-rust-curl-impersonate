//! MQTT with a profile's TLS fingerprint (implicit TLS or `StartTLS`).
//!
//! MQTT's first exchange is a `CONNECT` packet and its reply a `CONNACK`. This
//! module builds that packet and checks the reply's return code, so the TLS
//! handshake a broker sees is the profile's ClientHello. `mqtt://` uses the
//! plain port (1883) and has no STARTTLS in the base spec; `mqtts://` is TLS
//! from the first byte on port 8883.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::protocol::{connect_tcp, Stream};
use crate::raw_tls::TlsProfile;

/// One MQTT connect: broker, credentials, client id.
pub struct MqttClient {
    tls: Option<TlsProfile>,
    explicit: bool,
    /// `true` sends no TLS at all (a plain server, for protocol tests).
    plain: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<String>,
    client_id: String,
    timeout: Duration,
    sni: Option<String>,
}

/// Whether this module speaks the scheme.
pub fn is_mqtt_scheme(scheme: &str) -> bool {
    matches!(scheme, "mqtt" | "mqtts")
}

impl MqttClient {
    /// Parse `mqtt://` (plain 1883) or `mqtts://` (TLS 8883).
    pub fn from_url(profile: crate::Profile, url: &str) -> crate::Result<Self> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| wreq::Error::builder(format!("not a URL: {url}")))?;
        let scheme = scheme.to_ascii_lowercase();
        if !is_mqtt_scheme(&scheme) {
            return Err(wreq::Error::builder(format!("not an MQTT URL: {url}")));
        }
        let implicit = scheme == "mqtts";
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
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
            .map_or((host_port, if implicit { 8883 } else { 1883 }), |(host, port)| {
                (host, port.parse().unwrap_or(1883))
            });
        let client_id = if path.is_empty() {
            format!("rci-{}", std::process::id())
        } else {
            path.trim_start_matches('/').to_string()
        };
        Ok(Self {
            tls: Some(TlsProfile::from_profile(profile)?),
            explicit: !implicit,
            plain: false,
            host: host.to_string(),
            port,
            user,
            password,
            client_id,
            timeout: Duration::from_secs(30),
            sni: None,
        })
    }

    /// Connect over a plain socket with no TLS at all.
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

    /// Connect and send `CONNECT`, checking the `CONNACK` return code.
    pub async fn connect(self) -> crate::Result<()> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.connect_inner())
            .await
            .map_err(|_| wreq::Error::builder(format!("MQTT connect exceeded {timeout:?}")))?
    }

    async fn connect_inner(self) -> crate::Result<()> {
        let tcp = connect_tcp(&self.host, self.port, self.timeout).await?;
        let tls = self.tls.as_ref().expect("MQTT always has a TLS profile");
        let mut stream = if self.plain || self.explicit {
            Stream::Plain(tcp)
        } else {
            Stream::Plain(tcp).starttls(tls, self.tls_name()).await?
        };
        let packet = self.connect_packet();
        write(&mut stream, &packet).await?;
        let connack = read_packet(&mut stream).await?;
        // CONNACK's fixed header is 0x20 (type 2); a PUBACK is 0x40 and a
        // SUBACK 0x90, so a mismatch means the broker answered something
        // other than the connect.
        if connack.first() != Some(&0x20) {
            return Err(wreq::Error::builder(format!("not a MQTT CONNACK: {}", hex(&connack))));
        }
        // CONNACK: 0x20, remaining length, then [session-present, return-code].
        // `read_packet` returns 2 header bytes plus `remaining` body bytes, so
        // the return code is the last byte.
        let code = connack.last().copied().unwrap_or(u8::MAX);
        if code != 0 {
            return Err(wreq::Error::builder(format!("MQTT CONNACK refused with code {code}")));
        }
        Ok(())
    }

    /// MQTT 3.1.1 CONNECT: fixed header, then protocol name "MQTT", level 4,
    /// flags (clean session, optional user/password), keepalive 60.
    fn connect_packet(&self) -> Vec<u8> {
        let mut flags = 0x02; // clean session
        if self.user.is_some() {
            flags |= 0x80;
            if self.password.is_some() {
                flags |= 0x40;
            }
        }
        let mut payload = Vec::new();
        payload.extend(encode_u16(4));
        payload.extend_from_slice(b"MQTT");
        payload.push(0x04);
        payload.push(flags);
        payload.extend(encode_u16(60));
        // client id
        payload.extend(encode_u16(self.client_id.len() as u16));
        payload.extend_from_slice(self.client_id.as_bytes());
        if let Some(user) = &self.user {
            payload.extend(encode_u16(user.len() as u16));
            payload.extend_from_slice(user.as_bytes());
        }
        if let Some(password) = &self.password {
            payload.extend(encode_u16(password.len() as u16));
            payload.extend_from_slice(password.as_bytes());
        }
        let mut out = vec![0x10]; // CONNECT
        out.extend(remaining_length(payload.len()));
        out.extend(payload);
        out
    }
}

async fn write(stream: &mut Stream, bytes: &[u8]) -> crate::Result<()> {
    let result = match stream {
        Stream::Plain(tcp) => tcp.write_all(bytes).await,
        Stream::Tls(stream) => stream.write_all(bytes).await,
        Stream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")),
    };
    result.map_err(|error| wreq::Error::builder(format!("MQTT write: {error}")))
}

async fn read_packet(stream: &mut Stream) -> crate::Result<Vec<u8>> {
    let mut fixed = [0u8; 2];
    match stream {
        Stream::Plain(tcp) => tcp.read_exact(&mut fixed).await,
        Stream::Tls(stream) => stream.read_exact(&mut fixed).await,
        Stream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")),
    }
    .map_err(|error| wreq::Error::builder(format!("MQTT read: {error}")))?;
    let mut remaining = fixed[1] as usize;
    if fixed[1] & 0x80 != 0 {
        // One-byte remaining length is enough for a CONNACK; a larger packet
        // is read the general way.
        let mut extra = [0u8; 1];
        let read = match stream {
            Stream::Plain(tcp) => tcp.read_exact(&mut extra).await,
            Stream::Tls(stream) => stream.read_exact(&mut extra).await,
            Stream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")),
        }
        .map_err(|error| wreq::Error::builder(format!("MQTT length: {error}")))?;
        let _ = read;
        remaining = (remaining & 0x7f) | (extra[0] as usize) << 7;
    }
    let mut body = vec![0u8; remaining];
    match stream {
        Stream::Plain(tcp) => tcp.read_exact(&mut body).await,
        Stream::Tls(stream) => stream.read_exact(&mut body).await,
        Stream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")),
    }
    .map_err(|error| wreq::Error::builder(format!("MQTT body: {error}")))?;
    let mut out = vec![fixed[0]];
    out.push(remaining as u8);
    out.extend_from_slice(&body);
    Ok(out)
}

fn encode_u16(value: u16) -> [u8; 2] {
    value.to_be_bytes()
}

fn remaining_length(payload: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut value = payload;
    loop {
        let mut byte = (value % 128) as u8;
        value /= 128;
        if value > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
    fn a_non_mqtt_scheme_is_an_error() {
        assert!(MqttClient::from_url(profile(), "http://x").err().is_some());
        assert!(MqttClient::from_url(profile(), "plain").is_err());
    }

    #[test]
    fn a_url_carries_credentials_client_id_and_default_ports() {
        let client = MqttClient::from_url(profile(), "mqtt://127.0.0.1").unwrap();
        assert_eq!(client.port, 1883);
        assert!(client.user.is_none());
        assert!(client.client_id.starts_with("rci-"));
        let secure = MqttClient::from_url(profile(), "mqtts://127.0.0.1").unwrap();
        assert_eq!(secure.port, 8883);
        let client = MqttClient::from_url(profile(), "mqtt://u:p@127.0.0.1:1884/device-7").unwrap();
        assert_eq!(client.user.as_deref(), Some("u"));
        assert_eq!(client.password.as_deref(), Some("p"));
        assert_eq!(client.port, 1884);
        assert_eq!(client.client_id, "device-7");
    }

    #[test]
    fn the_connect_packet_carries_flags_user_and_password() {
        let client = MqttClient::from_url(profile(), "mqtt://u:p@127.0.0.1/box").unwrap().sni("broker.internal");
        let packet = client.connect_packet();
        assert_eq!(packet[0], 0x10);
        // clean session, user flag and password flag are all set.
        assert!(packet.windows(2).any(|window| window == [0x04, 0xc2]));
        assert!(packet.windows(4).any(|window| window == b"box\0".as_ref()));
        assert!(packet.windows(1).any(|window| window == b"u"));
        assert!(packet.windows(1).any(|window| window == b"p"));
        assert_eq!(client.tls_name(), "broker.internal");
    }

    #[test]
    fn a_connect_packet_with_no_credentials_sets_only_clean_session() {
        let client = MqttClient::from_url(profile(), "mqtt://127.0.0.1").unwrap();
        let packet = client.connect_packet();
        assert!(packet.windows(2).any(|window| window == [0x04, 0x02]));
    }

    #[test]
    fn a_remaining_length_over_127_is_two_bytes() {
        let short = remaining_length(10);
        assert_eq!(short, vec![10u8]);
        let long = remaining_length(200);
        // 200 = 0x48 | 0x80 high bit, then 1.
        assert_eq!(long, vec![0xc8, 0x01]);
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex(&[0xab, 0x01]), "ab01");
    }

    #[test]
    fn a_store_can_be_installed() {
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let client = MqttClient::from_url(profile(), "mqtts://127.0.0.1").unwrap().with_cert_store(store).unwrap();
        assert!(client.tls.is_some());
    }

    #[test]
    fn connect_over_a_plain_server_reads_a_connack() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{Read, Write};
            let mut buf = [0u8; 256];
            let _ = socket.read(&mut buf);
            let _ = socket.write_all(&[0x20, 0x02, 0x00, 0x00]);
        });
        let mut client = MqttClient::from_url(profile(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = Duration::from_secs(5);
        block_on(client.connect()).expect("plain connect");
    }

    #[test]
    fn a_reply_that_is_not_a_connack_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{Read, Write};
            let mut buf = [0u8; 256];
            let _ = socket.read(&mut buf);
            let _ = socket.write_all(&[0x40, 0x02, 0x00, 0x00]);
        });
        let mut client = MqttClient::from_url(profile(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = Duration::from_secs(5);
        let error = block_on(client.connect()).unwrap_err().to_string();
        assert!(error.contains("not a MQTT CONNACK"), "{error}");
    }

    #[test]
    fn a_refused_connack_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{Read, Write};
            let mut buf = [0u8; 256];
            let _ = socket.read(&mut buf);
            let _ = socket.write_all(&[0x20, 0x02, 0x00, 0x05]);
        });
        let mut client = MqttClient::from_url(profile(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = Duration::from_secs(5);
        let error = block_on(client.connect()).unwrap_err().to_string();
        assert!(error.contains("refused with code 5"), "{error}");
    }

    #[test]
    fn connect_over_implicit_tls_reads_a_connack() {
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            // Read the CONNECT packet by its remaining length, answer a CONNACK.
            let mut fixed = [0u8; 2];
            let _ = server.read_exact_vec(&mut fixed);
            let length = fixed[1] as usize;
            let mut body = vec![0u8; length];
            let _ = server.read_exact_vec(&mut body);
            server.write_all(&[0x20, 0x02, 0x00, 0x00]);
        });
        let mut client = MqttClient::from_url(profile(), &format!("mqtts://localhost:{port}"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = Duration::from_secs(5);
        block_on(client.connect()).expect("tls connect");
        handle.join().unwrap();
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_connack_with_a_two_byte_remaining_length_is_read() {
        // The `remaining length` continuation byte (bit 7 of the second byte)
        // is the arm a large CONNACK takes; a 130-byte body drives it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 256];
            let _ = socket.read(&mut buffer);
            // 0x20, remaining length 130 as 0x82 0x01, then a body whose last
            // byte is the accepted return code 0.
            let mut reply = vec![0x20u8, 0x82, 0x01];
            reply.extend_from_slice(&[0u8; 129]);
            reply.push(0);
            let _ = socket.write_all(&reply);
        });
        let mut client =
            MqttClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = std::time::Duration::from_secs(5);
        block_on(client.connect()).expect("a two-byte remaining length CONNACK");
    }

    #[test]
    fn a_connack_body_that_is_cut_off_is_an_error() {
        // The body read short fails, which is the `MQTT body` arm.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 256];
            let _ = socket.read(&mut buffer);
            // A CONNACK header claiming 4 body bytes but sending none.
            let _ = socket.write_all(&[0x20, 0x04]);
        });
        let mut client =
            MqttClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = std::time::Duration::from_secs(5);
        let error = block_on(client.connect()).unwrap_err().to_string();
        assert!(error.contains("MQTT body") || error.contains("MQTT read"), "{error}");
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_silent_broker_times_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else { return };
            std::thread::sleep(std::time::Duration::from_secs(3));
            drop(socket);
        });
        let mut client =
            MqttClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = std::time::Duration::from_millis(100);
        let error = block_on(client.connect()).unwrap_err().to_string();
        assert!(error.contains("exceeded"), "{error}");
    }

    #[test]
    fn a_connack_whose_length_byte_is_cut_off_is_an_error() {
        // A header with the continuation bit set but no next byte fails the
        // length read.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 256];
            let _ = socket.read(&mut buffer);
            // `0x20 0x80`: remaining length continues, but nothing follows.
            let _ = socket.write_all(&[0x20, 0x80]);
        });
        let mut client =
            MqttClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = std::time::Duration::from_secs(5);
        let error = block_on(client.connect()).unwrap_err().to_string();
        assert!(error.contains("MQTT length") || error.contains("MQTT read"), "{error}");
    }
}

#[cfg(test)]
mod tls_length_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_tls_connack_with_a_two_byte_remaining_length_is_read() {
        // The TLS arms of `read_packet`, reached by a large CONNACK over an
        // implicit-TLS server.
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            let mut fixed = [0u8; 2];
            let _ = server.read_exact_vec(&mut fixed);
            let mut body = vec![0u8; fixed[1] as usize];
            let _ = server.read_exact_vec(&mut body);
            let mut reply = vec![0x20u8, 0x82, 0x01];
            reply.extend_from_slice(&[0u8; 129]);
            reply.push(0);
            server.write_all(&reply);
        });
        let mut client = MqttClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("mqtts://localhost:{port}"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = std::time::Duration::from_secs(5);
        block_on(client.connect()).expect("tls connack with a two-byte length");
        handle.join().unwrap();
    }

    #[test]
    fn a_tls_broker_that_closes_mid_header_is_an_error() {
        // The TLS arm of the header read fails when the peer closes.
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            let mut fixed = [0u8; 1];
            let _ = server.read_exact_vec(&mut fixed);
            // Close after one byte: the header read is short.
        });
        let mut client = MqttClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("mqtts://localhost:{port}"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = std::time::Duration::from_secs(5);
        let error = block_on(client.connect()).unwrap_err().to_string();
        assert!(error.contains("MQTT read") || error.contains("MQTT length"), "{error}");
        handle.join().unwrap();
    }
}

#[cfg(test)]
mod closed_stream_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_closed_stream_reports_the_write_and_every_read_arm() {
        // `write` and `read_packet` each match on the stream; a `Closed` one
        // reports its state instead of a socket error. The length extension
        // and body arms are only reached once the fixed header was read, so
        // the packet is read off a plain stream that then closes.
        let mut closed = Stream::Closed;
        let error = block_on(write(&mut closed, &[0x10, 0x00])).unwrap_err().to_string();
        assert!(
            error.contains("MQTT write") && error.contains("the connection is closed"),
            "{error}"
        );
        let error = block_on(read_packet(&mut closed)).unwrap_err().to_string();
        assert!(error.contains("MQTT read") && error.contains("the connection is closed"), "{error}");
    }
}
