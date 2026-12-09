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
    };
    result.map_err(|error| wreq::Error::builder(format!("MQTT write: {error}")))
}

async fn read_packet(stream: &mut Stream) -> crate::Result<Vec<u8>> {
    let mut fixed = [0u8; 2];
    match stream {
        Stream::Plain(tcp) => tcp.read_exact(&mut fixed).await,
        Stream::Tls(stream) => stream.read_exact(&mut fixed).await,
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
        }
        .map_err(|error| wreq::Error::builder(format!("MQTT length: {error}")))?;
        let _ = read;
        remaining = (remaining & 0x7f) | (extra[0] as usize) << 7;
    }
    let mut body = vec![0u8; remaining];
    match stream {
        Stream::Plain(tcp) => tcp.read_exact(&mut body).await,
        Stream::Tls(stream) => stream.read_exact(&mut body).await,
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
