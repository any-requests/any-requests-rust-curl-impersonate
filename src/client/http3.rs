//! One HTTP/3 exchange over the client's QUIC preset.
//!
//! The request builder below the QUIC layer is wreq's, not this path's, so
//! these methods take the method, caller fields, cookies and body explicitly
//! and hand them to [`super::Client::http3_endpoint`].

use std::net::SocketAddr;

use crate::quic::endpoint::{H3Bind, H3Endpoint, H3Response};
use crate::socks;

use super::Client;

impl Client {
    /// Bind the HTTP/3 endpoint this client sends with.
    pub fn http3_endpoint(&self) -> Result<H3Endpoint, String> {
        self.http3_endpoint_with(false, None)
    }

    /// [`Self::http3_endpoint`] with the verification inputs the TCP connector
    /// was built with. The QUIC handshake used to verify unconditionally and
    /// never saw `insecure`/`ca_pem`, so a handle built with `verify=False`
    /// still failed on a self-signed QUIC peer. `insecure` here is the handle's
    /// own switch, and `ca_der` its extra roots. The client's `local_address`
    /// and `read_timeout` ride in `H3Bind`, so every endpoint built here
    /// carries them.
    pub fn http3_endpoint_with(&self, insecure: bool, ca_der: Option<Vec<Vec<u8>>>) -> Result<H3Endpoint, String> {
        let profile = self.prepared.http3().copied().ok_or_else(|| "HTTP/3 is unavailable".to_string())?;
        H3Endpoint::bind_with(
            &profile,
            self.prepared.initial_packet_number(),
            self.h3_bind(insecure, ca_der).ok_or_else(|| "HTTP/3 is unavailable".to_string())?,
        )
    }

    /// The settings an HTTP/3 endpoint takes from this client, exactly as
    /// [`Self::http3_endpoint_with`] passes them.
    ///
    /// Exposed so a caller can see *which* client inputs reach the QUIC
    /// exchange without binding a UDP socket: a request-level option that a
    /// derived client carries is visible here, and the same set is what
    /// `rci_*`'s derived-client switch has to cover. `None` when the preset
    /// has no HTTP/3 profile (there is no exchange to configure).
    pub fn h3_bind(&self, insecure: bool, ca_der: Option<Vec<Vec<u8>>>) -> Option<H3Bind> {
        Some(H3Bind {
            tls: self.prepared.quic_tls().cloned()?,
            transport_parameters: self.prepared.transport_parameters().map(str::to_string),
            cid_profile: self.prepared.cid_profile_override().map(str::to_string),
            settings: self.prepared.http3_settings().map(|settings| settings.to_vec()),
            pseudo_order: self.prepared.http3_pseudo_order().map(str::to_string),
            http3_header_override: self.prepared.http3_headers().map(|pairs| pairs.to_vec()),
            regular_headers: self.prepared.regular_headers().to_vec(),
            header_order: self.prepared.http3_header_order().map(str::to_string),
            split_cookies: self.prepared.splits_cookies(),
            insecure,
            ca_der,
            interface: self.interface_name.clone(),
            local_address: self.local_address,
            read_timeout: self.read_timeout,
        })
    }

    /// Send one HTTP/3 GET with this preset's QUIC profile.
    pub async fn http3_get(&self, addr: SocketAddr, host: &str, path: &str) -> Result<H3Response, String> {
        self.http3_get_via(addr, host, path, None).await
    }

    /// Send one HTTP/3 request with this preset's QUIC profile.
    ///
    /// `headers` are caller header fields over the preset's emulated set: a
    /// matching name replaces it and `None` removes it. `cookies` are already
    /// split `Cookie` values; `http3_cookie_headers` produces them from the
    /// handle's jar.
    #[allow(clippy::too_many_arguments)]
    pub async fn http3_request(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
    ) -> Result<H3Response, String> {
        self.http3_request_via(addr, method, host, path, headers, cookies, body, None).await
    }

    /// Send one HTTP/3 GET through `proxy` when it is given, otherwise through
    /// this client's proxy URL.
    ///
    /// HTTP/3 needs UDP, so only `socks5://` and `socks5h://` proxies can carry
    /// it (UDP ASSOCIATE). An HTTP proxy would otherwise be ignored on this
    /// path, so it is an explicit error. The SOCKS greeting here is no-auth;
    /// credentials in the URL or `proxy_auth` are refused rather than dropped.
    pub async fn http3_get_via(&self, addr: SocketAddr, host: &str, path: &str, proxy: Option<&str>) -> Result<H3Response, String> {
        self.http3_request_via(addr, "GET", host, path, &[], &[], &[], proxy).await
    }

    /// Send one HTTP/3 request and stream its response: `on_head` once with
    /// the response fields, `on_chunk` for every DATA frame as it arrives.
    /// This is what a binding's `stream=True` over HTTP/3 needs.
    #[allow(clippy::too_many_arguments)]
    pub async fn http3_stream_via(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
        proxy: Option<&str>,
        on_head: impl FnMut(Vec<(String, String)>),
        on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        self.http3_stream_via_timeout(
            addr,
            method,
            host,
            path,
            headers,
            cookies,
            body,
            proxy,
            on_head,
            on_chunk,
            self.timeout,
        )
        .await
    }

    /// Send one HTTP/3 request through `proxy` when it is given, otherwise
    /// through this client's proxy URL.
    #[allow(clippy::too_many_arguments)]
    pub async fn http3_request_via(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
        proxy: Option<&str>,
    ) -> Result<H3Response, String> {
        self.http3_request_via_timeout(addr, method, host, path, headers, cookies, body, proxy, self.timeout).await
    }

    /// [`Self::http3_request_via`] with the whole QUIC exchange bounded by
    /// `timeout`, so `timeout_ms` applies to HTTP/3 the way it does to
    /// HTTP/1.1 and /2. The endpoint also carries the client's `insecure` and
    /// `ca_pem`, which the QUIC handshake used to ignore.
    #[allow(clippy::too_many_arguments)]
    pub async fn http3_request_via_timeout(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
        proxy: Option<&str>,
        timeout: Option<std::time::Duration>,
    ) -> Result<H3Response, String> {
        if self.prepared.http3().is_none() {
            return Err("HTTP/3 is unavailable".to_string());
        }
        if let Some(proxy) = proxy.map(str::to_string).or_else(|| self.prepared.proxy_url().map(str::to_string)) {
            if proxy.contains('@') {
                return Err(format!("HTTP/3 over SOCKS5 does not support proxy credentials ({proxy})"));
            }
            if !(proxy.starts_with("socks5://") || proxy.starts_with("socks5h://")) {
                return Err(format!(
                    "HTTP/3 cannot use proxy {proxy}: only socks5:// and socks5h:// carry QUIC (UDP ASSOCIATE)"
                ));
            }
            let proxy_addr = socks::socket_addr(&proxy).ok_or_else(|| format!("SOCKS5 proxy {proxy} needs an IP host"))?;
            let relay = socks::udp_associate(proxy_addr).await?;
            let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.map_err(|error| error.to_string())?;
            let gateway_addr = gateway.local_addr().map_err(|error| error.to_string())?;
            let forward = socks::forward_quic(gateway, relay.address, host.to_string(), addr.port());
            let endpoint = self.http3_endpoint_with(!self.verifies, self.ca_der.clone())?;
            let result = endpoint.request_with_timeout(gateway_addr, method, host, path, headers, cookies, body, timeout).await;
            forward.abort();
            drop(relay);
            return result;
        }
        let endpoint = self.http3_endpoint_with(!self.verifies, self.ca_der.clone())?;
        endpoint.request_with_timeout(addr, method, host, path, headers, cookies, body, timeout).await
    }

    /// [`Self::http3_stream_via`] with the whole exchange bounded by `timeout`.
    #[allow(clippy::too_many_arguments)]
    pub async fn http3_stream_via_timeout(
        &self,
        addr: SocketAddr,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, Option<String>)],
        cookies: &[String],
        body: &[u8],
        proxy: Option<&str>,
        on_head: impl FnMut(Vec<(String, String)>),
        on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), String> {
        if self.prepared.http3().is_none() {
            return Err("HTTP/3 is unavailable".to_string());
        }
        if let Some(proxy) = proxy.map(str::to_string).or_else(|| self.prepared.proxy_url().map(str::to_string)) {
            if proxy.contains('@') {
                return Err(format!("HTTP/3 over SOCKS5 does not support proxy credentials ({proxy})"));
            }
            if !(proxy.starts_with("socks5://") || proxy.starts_with("socks5h://")) {
                return Err(format!(
                    "HTTP/3 cannot use proxy {proxy}: only socks5:// and socks5h:// carry QUIC (UDP ASSOCIATE)"
                ));
            }
            let proxy_addr = socks::socket_addr(&proxy).ok_or_else(|| format!("SOCKS5 proxy {proxy} needs an IP host"))?;
            let relay = socks::udp_associate(proxy_addr).await?;
            let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.map_err(|error| error.to_string())?;
            let gateway_addr = gateway.local_addr().map_err(|error| error.to_string())?;
            let forward = socks::forward_quic(gateway, relay.address, host.to_string(), addr.port());
            let endpoint = self.http3_endpoint_with(!self.verifies, self.ca_der.clone())?;
            let result = endpoint
                .stream_request_with_timeout(gateway_addr, method, host, path, headers, cookies, body, on_head, on_chunk, timeout)
                .await;
            forward.abort();
            drop(relay);
            return result;
        }
        let endpoint = self.http3_endpoint_with(!self.verifies, self.ca_der.clone())?;
        endpoint.stream_request_with_timeout(addr, method, host, path, headers, cookies, body, on_head, on_chunk, timeout).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::profile::Profile;
    use std::sync::Arc;

    fn client(target: &str) -> Client {
        Client::new(Profile::find(target).unwrap()).unwrap()
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_socks_proxy_carries_the_streaming_request() {
        // The direct-entry branch of `http3_stream_via` is covered above; this
        // drives the SOCKS branch: a real UDP ASSOCIATE, a forwarding loop,
        // and the in-process QUIC peer behind it.
        block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running) = crate::quic::testserver::serve_once("via socks").await.unwrap();
            let control = serve_udp_associate(address, "localhost", address.port()).await;
            let client = client("chrome150");
            let proxy = format!("socks5://127.0.0.1:{control}");
            let mut chunks = Vec::new();
            client
                .http3_stream_via(
                    address,
                    "GET",
                    "localhost",
                    "/",
                    &[],
                    &[],
                    &[],
                    Some(proxy.as_str()),
                    |_head| {},
                    |chunk| {
                        chunks.extend_from_slice(chunk);
                        Ok(())
                    },
                )
                .await
                .expect("h3 stream over socks");
            assert_eq!(String::from_utf8_lossy(&chunks), "via socks");
            drop(running);
        });
    }

    /// A SOCKS5 proxy that answers a UDP ASSOCIATE and relays datagrams to
    /// `target`, wrapping replies the way the client's forwarder unwraps them.
    async fn serve_udp_associate(target: std::net::SocketAddr, host: &'static str, port: u16) -> u16 {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let client_peer: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>> = Arc::new(std::sync::Mutex::new(None));
        tokio::spawn({
            let client_peer = Arc::clone(&client_peer);
            async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok((length, from)) = relay.recv_from(&mut buffer).await else {
                        return;
                    };
                    if from == target {
                        // An unwrapped reply from the QUIC peer goes back to the
                        // client wrapped, with the address the client asked for.
                        let gateway = *client_peer.lock().unwrap();
                        if let Some(gateway) = gateway {
                            let packet = crate::socks::udp_datagram(host, port, &buffer[..length]);
                            let _ = relay.send_to(&packet, gateway).await;
                        }
                    } else {
                        // A client datagram (already wrapped by `forward_quic`).
                        *client_peer.lock().unwrap() = Some(from);
                        if let Some(payload) = crate::socks::strip_udp(&buffer[..length]) {
                            let _ = relay.send_to(payload, target).await;
                        }
                    }
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut greeting = [0u8; 3];
            let _ = socket.read_exact(&mut greeting).await;
            let _ = socket.write_all(&[0x05, 0x00]).await;
            let mut request = [0u8; 10];
            let _ = socket.read_exact(&mut request).await;
            let mut reply = vec![0x05, 0x00, 0x00, 0x01];
            reply.extend_from_slice(&[127, 0, 0, 1]);
            reply.extend_from_slice(&relay_addr.port().to_be_bytes());
            let _ = socket.write_all(&reply).await;
            // Keep the control channel open so the association lives.
            let _ = socket.read(&mut [0u8; 1]).await;
        });
        port
    }

    #[test]
    fn a_preset_without_http3_is_an_error_on_both_entries() {
        let client = client("firefox153");
        let address = "127.0.0.1:1".parse().unwrap();
        let error = block_on(client.http3_request_via(address, "GET", "localhost", "/", &[], &[], &[], None)).err().unwrap().to_string();
        assert!(error.contains("HTTP/3 is unavailable"), "{error}");
        let error = block_on(client.http3_stream_via(address, "GET", "localhost", "/", &[], &[], &[], None, |_| {}, |_| Ok(())))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("HTTP/3 is unavailable"), "{error}");
    }

    #[test]
    fn an_http_proxy_is_refused_on_both_entries() {
        let client = client("chrome150");
        let address = "127.0.0.1:1".parse().unwrap();
        let error = block_on(client.http3_request_via(address, "GET", "localhost", "/", &[], &[], &[], Some("http://127.0.0.1:2")))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("HTTP/3 cannot use proxy"), "{error}");
        let error = block_on(client.http3_stream_via(
            address,
            "GET",
            "localhost",
            "/",
            &[],
            &[],
            &[],
            Some("http://127.0.0.1:2"),
            |_| {},
            |_| Ok(()),
        ))
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("HTTP/3 cannot use proxy"), "{error}");
    }

    #[test]
    fn socks_credentials_are_refused_on_both_entries() {
        let client = client("chrome150");
        let address = "127.0.0.1:1".parse().unwrap();
        let error = block_on(client.http3_request_via(address, "GET", "localhost", "/", &[], &[], &[], Some("socks5://u:p@127.0.0.1:2")))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("proxy credentials"), "{error}");
        let error = block_on(client.http3_stream_via(
            address,
            "GET",
            "localhost",
            "/",
            &[],
            &[],
            &[],
            Some("socks5://u:p@127.0.0.1:2"),
            |_| {},
            |_| Ok(()),
        ))
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("proxy credentials"), "{error}");
    }

    #[test]
    fn the_entries_round_trip_against_the_in_process_peer() {
        // Each `serve_once` pushes a self-signed root onto the shared
        // `TEST_ROOTS`, and two peers on one runtime race over it; one server
        // and one runtime drive both entries.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // The in-process QUIC peer keeps a process-wide `TEST_ROOTS` list;
        // clearing it before each peer keeps a parallel test's certificate out.
        runtime.block_on(async {
            let _serial = crate::quic::testserver::serial().await;
            crate::quic::testserver::clear_test_roots();
            let (address, running) = crate::quic::testserver::serve_once("http3 body").await.unwrap();
            let client = client("chrome150");
            let response = client.http3_request_via(address, "GET", "localhost", "/", &[], &[], &[], None).await.expect("h3 request");
            assert_eq!(
                response.headers.iter().find(|(name, _)| name == ":status").map(|(_, value)| value.as_str()),
                Some("200")
            );
            assert_eq!(String::from_utf8_lossy(&response.body), "http3 body");
            drop(running);

            crate::quic::testserver::clear_test_roots();
            let (stream_address, stream_running) = crate::quic::testserver::serve_once("stream body").await.unwrap();
            let mut head_status = None;
            let mut chunks = Vec::new();
            client
                .http3_stream_via(
                    stream_address,
                    "GET",
                    "localhost",
                    "/",
                    &[],
                    &[],
                    &[],
                    None,
                    |head| {
                        head_status = head.iter().find(|(name, _)| name == ":status").map(|(_, value)| value.clone());
                    },
                    |chunk| {
                        chunks.extend_from_slice(chunk);
                        Ok(())
                    },
                )
                .await
                .expect("h3 stream");
            drop(stream_running);
            assert_eq!(head_status.as_deref(), Some("200"));
            assert_eq!(String::from_utf8_lossy(&chunks), "stream body");
        });
    }
}
