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
    fn a_non_rtsp_scheme_is_an_error() {
        assert!(RtspClient::from_url(profile(), "rtmp://x").err().is_some());
        assert!(RtspClient::from_url(profile(), "plain").is_err());
    }

    #[test]
    fn a_url_carries_a_sni_and_the_default_ports() {
        let client = RtspClient::from_url(profile(), "rtsp://127.0.0.1/a").unwrap().sni("cam.internal");
        assert_eq!(client.port, 554);
        assert_eq!(client.tls_name(), "cam.internal");
        assert!(client.tls.is_some());
        let secure = RtspClient::from_url(profile(), "rtsps://127.0.0.1:8554/a").unwrap();
        assert_eq!(secure.port, 8554);
    }

    #[test]
    fn a_store_can_be_installed() {
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let client = RtspClient::from_url(profile(), "rtsp://127.0.0.1").unwrap().with_cert_store(store).unwrap();
        assert!(client.tls.is_some());
    }

    #[test]
    fn a_describe_over_a_plain_server_reads_the_status() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            // Read the DESCRIBE request head, then answer headers + a blank line.
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            for _ in 0..4 {
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
            }
            let _ = socket.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n");
            // Keep the socket open so the client does not see an EOF.
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
        });
        let mut client = RtspClient::from_url(profile(), &format!("rtsp://127.0.0.1:{port}/stream")).unwrap().plain();
        client.timeout = Duration::from_secs(5);
        let status = block_on(client.describe()).expect("rtsp describe");
        assert!(status.contains("200"), "{status}");
        handle.join().unwrap();
    }

    #[test]
    fn a_describe_that_is_not_200_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            use std::io::{BufRead, BufReader, Write};
            let mut reader = BufReader::new(socket.try_clone().expect("clone"));
            for _ in 0..4 {
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
            }
            let _ = socket.write_all(b"RTSP/1.0 404 Not Found\r\nCSeq: 1\r\n\r\n");
        });
        let mut client = RtspClient::from_url(profile(), &format!("rtsp://127.0.0.1:{port}/stream")).unwrap().plain();
        client.timeout = Duration::from_secs(5);
        let error = block_on(client.describe()).unwrap_err().to_string();
        assert!(error.contains("404"), "{error}");
    }

    #[test]
    fn a_describe_over_implicit_tls_reads_the_status() {
        let (port, pem, handle) = crate::quic::testserver::serve_tls(|server| {
            for _ in 0..4 {
                let _ = server.read_line();
            }
            server.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
        });
        let mut client = RtspClient::from_url(profile(), &format!("rtsps://localhost:{port}/stream"))
            .unwrap()
            .with_cert_store(crate::quic::testserver::test_cert_store(&pem))
            .unwrap();
        client.timeout = Duration::from_secs(5);
        let status = block_on(client.describe()).expect("rtsp over tls");
        assert!(status.contains("200"), "{status}");
        handle.join().unwrap();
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
        let mut client =
            RtspClient::from_url(crate::Profile::find("chrome150").unwrap(), &format!("rtsp://127.0.0.1:{port}")).unwrap().plain();
        client.timeout = Duration::from_millis(100);
        let error = block_on(client.describe()).unwrap_err().to_string();
        assert!(error.contains("exceeded"), "{error}");
    }
}
