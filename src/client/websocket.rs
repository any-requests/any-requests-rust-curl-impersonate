//! The WebSocket upgrade entry points of a [`super::Client`].
//!
//! They are one job — build the handshake's header list from the preset, the
//! handle's `ws_header` overlay and a connection's own pairs — and live apart
//! from the builder's transport setters so neither file carries the other's
//! lines.

use wreq::IntoUri;

use crate::ws::{self, WebSocketUpgrade, WsError};

use super::Client;

impl Client {
    /// Start a WebSocket upgrade using the TLS fingerprint for `ws` or `wss`.
    pub fn websocket<U: IntoUri>(&self, url: U) -> wreq::ws::WebSocketRequestBuilder {
        self.ws_builder(url)
    }

    /// WebSocket upgrade that offers `permessage-deflate; client_max_window_bits`.
    pub fn websocket_deflate<U: IntoUri>(&self, url: U) -> WebSocketUpgrade {
        self.try_websocket_deflate(url, ws::zlib_is_linked()).expect("zlib is linked")
    }

    /// Same offer as [`Self::websocket_deflate`], but `zlib_linked` false is a
    /// not-built error and does not install the extension header.
    pub fn try_websocket_deflate<U: IntoUri>(&self, url: U, zlib_linked: bool) -> Result<WebSocketUpgrade, WsError> {
        if !zlib_linked {
            return Err(WsError::NotBuilt("permessage-deflate requires zlib and was not offered"));
        }
        let extensions = ws::deflate_headers();
        let headers = self.ws_header_list();
        let inner = self.ws_builder(url).headers(extensions.clone());
        Ok(WebSocketUpgrade {
            inner,
            extensions,
            headers,
        })
    }

    /// The upgrade builder with a per-connection header list laid over the
    /// build-time one, for `rci_websocket_open_with_options`'s own `ws_header`
    /// key.
    ///
    /// The wreq client merges its default headers into a request without
    /// replacing a name the request set, and its `header()` appends, so a
    /// caller that renames one of the preset's headers has to delete it from
    /// the request map first — otherwise the handshake ships two values. The
    /// names the merged list no longer has are recorded as removals, which is
    /// the same switch `RequestBuilder::remove_header` gives a regular request.
    pub fn websocket_with_headers<U: IntoUri>(
        &self,
        url: U,
        headers: &[(String, String)],
        order: Option<&str>,
    ) -> Result<wreq::ws::WebSocketRequestBuilder, String> {
        crate::prepare::Prepared::check_websocket_header_pairs(headers)?;
        let base = self.prepared.websocket_header_list();
        let listed = self.prepared.websocket_header_list_over(headers, order);
        let mut builder = self.ws_builder(url);
        for (name, _) in &base {
            if !listed.iter().any(|(kept, _)| kept.eq_ignore_ascii_case(name)) {
                builder = builder.remove_header(name.as_str());
            }
        }
        for (name, value) in &listed {
            builder = builder.header(name.as_str(), value.as_str());
        }
        Ok(builder)
    }

    fn ws_builder<U: IntoUri>(&self, url: U) -> wreq::ws::WebSocketRequestBuilder {
        match &self.ws_inner {
            Some(client) => client.websocket(url),
            None => self.inner.websocket(url),
        }
    }

    fn ws_header_list(&self) -> Vec<(String, String)> {
        // The override merges over the preset's list (`websocket_header_list`),
        // so a handshake that adds one header keeps the emulated ones.
        self.prepared.websocket_header_list()
    }
}

#[cfg(test)]
mod with_headers_tests {

    /// A TCP server that answers the HTTP/1.1 upgrade and reports the
    /// request text it saw. `Sec-WebSocket-Accept` is deliberately invalid:
    /// the test only reads the offer, not the frame layer.
    async fn upgrade_server() -> (u16, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("one client");
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while let Ok(n) = socket.read(&mut buf).await {
                request.extend_from_slice(&buf[..n]);
                if n == 0 || request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sender.send(String::from_utf8_lossy(&request).into_owned());
            let _ = socket
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid\r\n\r\n",
                )
                .await;
        });
        (port, receiver)
    }

    #[tokio::test]
    async fn a_renamed_preset_header_leaves_the_handshake_with_one_value() {
        // A caller pair replaces the preset's `user-agent`: the merged list
        // drops the preset name, so `websocket_with_headers` removes it from
        // the request map before adding the caller's value (the `remove_header`
        // arm), and the new name is added by the `header` arm.
        let (port, request) = upgrade_server().await;
        let client = crate::Client::new(crate::Profile::find("chrome150").unwrap()).unwrap();
        let headers = vec![
            ("user-agent".to_string(), "lab-agent".to_string()),
            ("x-auth".to_string(), "t".to_string()),
        ];
        let builder = client.websocket_with_headers(format!("ws://127.0.0.1:{port}/"), &headers, None).unwrap();
        let response = builder.send().await.expect("the server answered");
        assert_eq!(response.status(), wreq::StatusCode::SWITCHING_PROTOCOLS);
        let text = request.await.expect("the server saw the request");
        let lower = text.to_ascii_lowercase();
        assert_eq!(lower.matches("user-agent:").count(), 1, "{text}");
        assert!(lower.contains("user-agent: lab-agent"), "{text}");
        assert!(lower.contains("x-auth: t"), "{text}");
        // The preset's other emulated headers are still on the wire.
        assert!(lower.contains("accept-language:"), "{text}");
    }

    #[tokio::test]
    async fn an_ordered_caller_list_is_what_the_handshake_sends() {
        // A caller order reorders the merged list; an illegal pair is the
        // caller-visible error, not a panic.
        let client = crate::Client::new(crate::Profile::find("chrome150").unwrap()).unwrap();
        let bad = vec![("x-ws".to_string(), "one\ntwo".to_string())];
        let error = client.websocket_with_headers("ws://127.0.0.1:1/", &bad, None).err().expect("an illegal value");
        assert!(error.contains("ws_header") && error.contains("value"), "{error}");

        let (port, request) = upgrade_server().await;
        let headers = vec![("x-first".to_string(), "1".to_string())];
        let builder = client.websocket_with_headers(format!("ws://127.0.0.1:{port}/"), &headers, Some("x-first,user-agent")).unwrap();
        let response = builder.send().await.expect("the server answered");
        assert_eq!(response.status(), wreq::StatusCode::SWITCHING_PROTOCOLS);
        let text = request.await.expect("the server saw the request");
        let lower = text.to_ascii_lowercase();
        assert!(lower.contains("x-first: 1"), "{text}");
        // The preset's user-agent is kept (it is in the merged list) and not
        // doubled: the request-level pair carries no `user-agent`.
        assert_eq!(lower.matches("user-agent:").count(), 1, "{text}");
        // The emulation's own headers are still on the wire.
        assert!(lower.contains("sec-ch-ua:"), "{text}");
        assert!(lower.contains("accept-language:"), "{text}");
    }
    #[tokio::test]
    async fn an_emptied_preset_header_is_removed_from_the_handshake() {
        // A caller pair with an empty value removes the preset's name: the
        // merged list no longer has `user-agent`, so the handshake does not
        // carry it (`remove_header` arm), and the preset's other emulated
        // headers are still on the wire.
        let (port, request) = upgrade_server().await;
        let client = crate::Client::new(crate::Profile::find("chrome150").unwrap()).unwrap();
        let headers = vec![("user-agent".to_string(), String::new())];
        let builder = client.websocket_with_headers(format!("ws://127.0.0.1:{port}/"), &headers, None).unwrap();
        let response = builder.send().await.expect("the server answered");
        assert_eq!(response.status(), wreq::StatusCode::SWITCHING_PROTOCOLS);
        let text = request.await.expect("the server saw the request");
        let lower = text.to_ascii_lowercase();
        assert!(!lower.contains("user-agent:"), "the removed header is gone: {text}");
        assert!(lower.contains("accept-language:"), "the rest of the preset is kept: {text}");
    }
}
