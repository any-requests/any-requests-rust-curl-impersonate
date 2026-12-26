//! The caller's changes applied on top of a built-in preset.
//!
//! One type, because every entry point (the request path, the WebSocket
//! handshake, the HTTP/3 endpoint) applies the same set of overrides and must
//! agree about what a field means.

/// Caller changes applied on top of a built-in preset.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    /// Name recorded for this client. Defaults to the preset's target.
    pub name: Option<String>,
    /// Headers merged onto the preset. An empty value removes that header.
    pub headers: Vec<(String, String)>,
    /// `false` drops the preset's base headers before the caller headers.
    pub base_headers: Option<bool>,
    /// Comma-separated normal header order.
    pub header_order: Option<String>,
    /// Replacement for the preset's HTTP/2 stream window, when set.
    pub http2_initial_window_size: Option<u32>,
    /// `1:v;2:v` HTTP/2 SETTINGS.
    pub http2_settings: Option<String>,
    /// `WINDOW_UPDATE` connection window.
    pub http2_window_update: Option<u32>,
    /// `STREAMS` max concurrent streams.
    pub http2_streams: Option<u32>,
    /// `NO_PRIORITY`.
    pub http2_no_priority: Option<bool>,
    /// Force HTTP/1.1 even when the profile would negotiate `h2`.
    pub http1_only: Option<bool>,
    /// Force HTTP/2: ALPN `h2` over TLS, h2c prior knowledge over cleartext.
    pub http2_only: Option<bool>,
    /// Pseudo-header letters `m`, `a`, `s`, `p`.
    pub http2_pseudo_order: Option<String>,
    /// `STREAM_EXCLUSIVE`, `0` or `1`.
    pub stream_exclusive: Option<i64>,
    /// `STREAM_WEIGHT` (1..=256): the weight of the outgoing HEADERS stream,
    /// curl_cffi's `extra_fp.http2_stream_weight`.
    pub stream_weight: Option<u16>,
    /// Proxy URL, `http://`, `https://`, or `socks5://`.
    pub proxy_url: Option<String>,
    pub sigalgs: Option<String>,
    pub enable_alps: Option<bool>,
    pub new_alps_codepoint: Option<bool>,
    pub cert_compression: Option<String>,
    pub session_ticket: Option<bool>,
    pub pre_shared_key: Option<bool>,
    pub permute_extensions: Option<bool>,
    pub grease: Option<bool>,
    /// A serialized `ECHConfigList` (DNS `HTTPS` record `ech=`, base64-decoded)
    /// sent with a real Encrypted ClientHello, not just ECH grease.
    pub ech_config: Option<Vec<u8>>,
    pub extension_order: Option<String>,
    pub key_usage_no_check: Option<bool>,
    pub signed_cert_timestamps: Option<bool>,
    pub status_request: Option<bool>,
    pub delegated_credentials: Option<String>,
    pub trust_anchors: Option<String>,
    pub record_size_limit: Option<u16>,
    pub key_shares_limit: Option<usize>,
    /// TLS version floor (`"1.2"`, `"1.3"`), curl_cffi's
    /// `extra_fp.tls_min_version`.
    pub min_tls_version: Option<String>,
    pub http3_pseudo_order: Option<String>,
    pub http3_settings: Option<String>,
    pub http3_curves: Option<String>,
    pub http3_sigalgs: Option<String>,
    pub http3_extension_order: Option<String>,
    pub http3_headers: Option<Vec<(String, String)>>,
    pub http3_header_order: Option<String>,
    pub quic_cid: Option<String>,
    pub initial_packet_number: Option<i64>,
    pub quic_transport_parameters: Option<String>,
    pub form_boundary: Option<String>,
    pub split_cookies: Option<bool>,
    /// A TLS cipher list to install in place of the preset's (JA3-style).
    pub cipher_list: Option<String>,
    /// Key-exchange groups to install in place of the preset's.
    pub curves: Option<String>,
    pub websocket_headers: Option<Vec<(String, String)>>,
    pub websocket_header_order: Option<String>,
    pub websocket_disable_ticket: Option<bool>,
    pub websocket_cert_compression: Option<String>,
    pub proxy_credential_no_reuse: bool,
    pub follow_safe: Option<bool>,
    /// curl_cffi's `discard_cookies`: record `Set-Cookie` but keep no jar.
    pub discard_cookies: Option<bool>,
}
