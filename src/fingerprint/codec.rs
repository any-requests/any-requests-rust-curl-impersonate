//! The HTTP/3 fields a record carries.
//!
//! The cipher list, groups, key shares, SETTINGS and transport parameters a
//! capture saw on a QUIC handshake. The transport reads them through the
//! profile spec; this file owns only the schema.

use serde::{Deserialize, Serialize};

/// HTTP/3 (QUIC) inputs for a record, in the same names
/// [`ProfileSpec`](crate::ProfileSpec) uses.
///
/// Every field is optional: an unset field stays unset rather than being copied
/// from a preset. A record that sets none of them has no HTTP/3 profile. The
/// cipher list falls back to the record's TLS ciphers unless
/// [`Self::ciphers`] supplies one.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Http3Fingerprint {
    /// QUIC key-exchange groups, in ClientHello order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curves: Option<String>,
    /// Groups a key share is generated for on the QUIC handshake. Unset falls
    /// back to the record's TLS key shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_shares: Option<String>,
    /// HTTP/3 SETTINGS, `1:v;6:v` or `GREASE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    /// QUIC initial packet number. `-1` is the Neqo range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_packet_number: Option<i64>,
    /// Signature algorithms for the QUIC ClientHello.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigalgs: Option<String>,
    /// QUIC cipher list. When both this and the record's TLS ciphers
    /// ([`Fingerprint::tls`](crate::fingerprint::Fingerprint::tls)) are unset,
    /// the HTTP/3 profile cannot be built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphers: Option<String>,
    /// QUIC transport parameters in curl-impersonate's `id:value` syntax.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_parameters: Option<String>,
    /// HTTP/3 pseudo-header order, letters `m`, `a`, `s`, `p`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudo_order: Option<String>,
    /// ClientHello extension ids for the QUIC handshake, `0-5-10`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_order: Option<String>,
    /// GREASE values in the QUIC ClientHello.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grease: Option<bool>,
    /// TLS session ticket extension on the QUIC handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ticket: Option<bool>,
    /// BoringSSL's permuted-extension behavior for QUIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permute_extensions: Option<bool>,
    /// Send a GREASE ECH extension on the QUIC handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_grease: Option<bool>,
    /// Send `signed_certificate_timestamp` on the QUIC handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_cert_timestamps: Option<bool>,
    /// Use the newer ALPS code point on the QUIC handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_alps: Option<bool>,
    /// Query OCSP for the origin's certificate over QUIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_stapling: Option<bool>,
    /// Delegated credential signature algorithms for QUIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_credentials: Option<String>,
    /// `record_size_limit` value. `Some(0)` means the extension is not sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_size_limit: Option<u16>,
    /// `zlib`, `brotli`, or `zstd`, separated by commas or colons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_compression: Option<String>,
    /// HTTP/3 header order. Unset keeps the record's regular header order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_order: Option<String>,
    /// HTTP/3 request headers, in send order.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

impl Http3Fingerprint {
    /// Whether any HTTP/3 field is set.
    pub fn wants_http3(&self) -> bool {
        self.curves.is_some()
            || self.key_shares.is_some()
            || self.settings.is_some()
            || self.initial_packet_number.is_some()
            || self.sigalgs.is_some()
            || self.ciphers.is_some()
            || self.transport_parameters.is_some()
            || self.pseudo_order.is_some()
            || self.extension_order.is_some()
            || self.grease.is_some()
            || self.session_ticket.is_some()
            || self.permute_extensions.is_some()
            || self.ech_grease.is_some()
            || self.signed_cert_timestamps.is_some()
            || self.new_alps.is_some()
            || self.ocsp_stapling.is_some()
            || self.delegated_credentials.is_some()
            || self.record_size_limit.is_some()
            || self.cert_compression.is_some()
            || self.header_order.is_some()
            || !self.headers.is_empty()
    }
}
