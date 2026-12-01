//! The data types an HTTP/3 profile is made of.
//!
//! These two types cross module boundaries: the generated preset table
//! produces `Http3Profile` values, `policy` parses SETTINGS strings into
//! `H3Setting`s, and both `fingerprint` and `profile` read them. Defining them
//! here — below every module that uses them — is what keeps
//! `profile` and `fingerprint` from having to import each other.

use wreq::tls::{ExtensionType, KeyShare};

/// One HTTP/3 SETTINGS entry, in the order curl-impersonate sends it.
///
/// `Grease` stands for the literal `GREASE` token, which curl-impersonate turns
/// into a random setting id of the form `0x1f * N + 0x21` with a random value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3Setting {
    /// A setting with a fixed id and value.
    Value(u64, u64),
    /// A GREASE setting whose id and value are chosen per connection.
    Grease,
}

/// The QUIC-only settings of one browser preset.
///
/// curl-impersonate keeps these separate from the TLS and HTTP/2 settings and
/// applies them only after HTTP/3 is negotiated. An empty `key_shares` or
/// `cert_compression` means the preset sets no limit or no compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http3Profile {
    /// TLS GREASE, matching the preset's `tls_grease`.
    pub grease: bool,
    /// Signed certificate timestamps extension.
    pub signed_cert_timestamps: bool,
    /// TLS session ticket extension.
    pub session_ticket: bool,
    /// Key exchange groups for the QUIC ClientHello.
    pub curves: &'static str,
    /// Signature algorithms for the QUIC ClientHello, with ML-DSA names removed.
    pub sigalgs: &'static str,
    /// Cipher list, shared with the TLS preset.
    pub ciphers: &'static str,
    /// BoringSSL's permuted-extension behavior.
    pub permute_extensions: bool,
    /// ECH grease extension.
    pub ech_grease: bool,
    /// Use the new ALPS codepoint.
    pub new_alps: bool,
    /// Delegated credentials signature algorithms, when the preset sets them.
    pub delegated_credentials: Option<&'static str>,
    /// Record size limit. `Some(0)` means the extension is not sent.
    pub record_size_limit: Option<u16>,
    /// ClientHello extension order for the QUIC handshake.
    pub extension_permutation: &'static [ExtensionType],
    /// Key shares, truncated to the preset's `tls_key_shares_limit`.
    pub key_shares: &'static [KeyShare],
    /// Certificate compression algorithms, in preset order.
    pub cert_compression: &'static [&'static str],
    /// HTTP/3 SETTINGS, in preset order.
    pub settings: &'static [H3Setting],
    /// QUIC transport parameters in curl-impersonate's `id:value` syntax.
    pub transport_parameters: &'static str,
    /// Trust-anchor identifiers for extension 51764, sent through
    /// `SSL_set1_requested_trust_anchors`. `None` leaves it off.
    pub trust_anchors: Option<&'static [u8]>,
    /// Connection id length profile, `webkit` or `firefox`.
    pub cid_profile: Option<&'static str>,
    /// Initial packet number. `-1` is Neqo's biased random range 1..=1024.
    pub initial_packet_number: Option<i64>,
    /// HTTP/3 pseudo-header order, letters `m`, `a`, `s`, `p`.
    pub pseudo_order: &'static str,
    /// HTTP/3 header order. `None` keeps the preset's HTTP header order.
    pub header_order: Option<&'static str>,
    /// HTTP/3 request headers. The preset's own `http3_headers` when set, else
    /// the default headers.
    pub headers: &'static [(&'static str, &'static str)],
}
