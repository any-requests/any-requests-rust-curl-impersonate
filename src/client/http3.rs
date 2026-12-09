//! One HTTP/3 exchange over the client's QUIC preset.
//!
//! The request builder below the QUIC layer is wreq's, not this path's, so
//! these methods take the method, caller fields, cookies and body explicitly
//! and hand them to [`super::Client::http3_endpoint`].

use std::net::SocketAddr;

use crate::quic::endpoint::H3Response;
use crate::socks;

use super::Client;

impl Client {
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
            let endpoint = self.http3_endpoint()?;
            let result = endpoint.stream_request(gateway_addr, method, host, path, headers, cookies, body, on_head, on_chunk).await;
            forward.abort();
            drop(relay);
            return result;
        }
        let endpoint = self.http3_endpoint()?;
        endpoint.stream_request(addr, method, host, path, headers, cookies, body, on_head, on_chunk).await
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
            let endpoint = self.http3_endpoint()?;
            let result = endpoint.request_with(gateway_addr, method, host, path, headers, cookies, body).await;
            forward.abort();
            drop(relay);
            return result;
        }
        let endpoint = self.http3_endpoint()?;
        endpoint.request_with(addr, method, host, path, headers, cookies, body).await
    }
}
