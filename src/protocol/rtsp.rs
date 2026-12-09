//! RTSP with a profile's TLS fingerprint.
//!
//! RTSP is HTTP-shaped: a request line (`OPTIONS rtsp://host/ RTSP/1.0`),
//! headers, a blank line, a status reply. `rtsps://` is TLS from the first
//! byte on port 322; `rtsp://` is plain. This module sends `DESCRIBE` and reads
//! the status line, enough to establish a session over the profile's hello.

use std::time::Duration;

use crate::protocol::{connect_tcp, LineChannel, Stream};
use crate::raw_tls::TlsProfile;

/// One RTSP exchange.
pub struct RtspClient {
    tls: Option<TlsProfile>,
    explicit: bool,
    /// `true` sends no TLS at all (a plain server, for protocol tests).
    plain: bool,
    host: String,
    port: u16,
    url: String,
    timeout: Duration,
    sni: Option<String>,
}

/// Whether this module speaks the scheme.
pub fn is_rtsp_scheme(scheme: &str) -> bool {
    matches!(scheme, "rtsp" | "rtsps")
}

impl RtspClient {
    /// Parse `rtsp://` or `rtsps://`.
    pub fn from_url(profile: crate::Profile, url: &str) -> crate::Result<Self> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| wreq::Error::builder(format!("not a URL: {url}")))?;
        let scheme = scheme.to_ascii_lowercase();
        if !is_rtsp_scheme(&scheme) {
            return Err(wreq::Error::builder(format!("not an RTSP URL: {url}")));
        }
        let implicit = scheme == "rtsps";
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = authority
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or((authority, if implicit { 322 } else { 554 }), |(host, port)| {
                (host, port.parse().unwrap_or(554))
            });
        Ok(Self {
            tls: Some(TlsProfile::from_profile(profile)?),
            explicit: !implicit,
            plain: false,
            host: host.to_string(),
            port,
            url: format!("{scheme}://{authority}/{path}"),
            timeout: Duration::from_secs(30),
            sni: None,
        })
    }

    /// Send over a plain socket with no TLS at all.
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

    /// Send `DESCRIBE` and return the status line (`RTSP/1.0 200 OK`).
    pub async fn describe(self) -> crate::Result<String> {
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.describe_inner())
            .await
            .map_err(|_| wreq::Error::builder(format!("RTSP DESCRIBE exceeded {timeout:?}")))?
    }

    async fn describe_inner(self) -> crate::Result<String> {
        let tcp = connect_tcp(&self.host, self.port, self.timeout).await?;
        let tls = self.tls.as_ref().expect("RTSP always has a TLS profile");
        let stream = if self.plain || self.explicit {
            Stream::Plain(tcp)
        } else {
            Stream::Plain(tcp).starttls(tls, self.tls_name()).await?
        };
        let mut channel = LineChannel::new(stream, "\r\n");
        channel.write_raw(format!("DESCRIBE {} RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n", self.url).as_bytes()).await?;
        let status = channel.read_line().await?;
        // RTSP replies are HTTP-shaped; consume the headers to be polite.
        loop {
            let line = channel.read_line().await?;
            if line.is_empty() {
                break;
            }
        }
        if !status.contains("200") {
            return Err(wreq::Error::builder(format!("RTSP DESCRIBE: {status}")));
        }
        Ok(status)
    }
}
