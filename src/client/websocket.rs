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
