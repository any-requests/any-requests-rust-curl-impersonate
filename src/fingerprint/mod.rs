//! Fingerprints for non-browser HTTP clients, from loadable providers.
//!
//! The file layout follows the job each piece does: `codec` holds the
//! HTTP/3 fields, `parse` turns preset strings into transport enums,
//! `catalog` resolves and enumerates records, `json` reads and writes them.
//!
//! curl-impersonate's 48 presets cover browsers, Tor and Android's OkHttp. This
//! module adds a data-driven library for the clients and browser builds those
//! presets do not describe: Go's `net/http`, Python (`requests`/`urllib`/
//! `aiohttp`/`httpx`/`http.client`), libcurl with OpenSSL, the JDK's HTTP
//! client, Node.js (`https`/`http2`/`fetch`), Bun, PHP, Wget, Perl LWP, OpenSSL
//! `s_client`, reqwest with rustls, and browser/app profiles captured from
//! Chromium, Firefox, Android and iOS. A record
//! holds the TLS ClientHello, HTTP/2 settings, request headers and, for
//! HTTP/1.1-only clients, the protocol mode. Chrome shuffles its extension
//! list on every connection; that record sets `permute_extensions` and its
//! `extension_order` is the captured set, not a fixed wire order.
//!
//! # Providers
//!
//! The records are not compiled in as one blob. Every record comes from a
//! [`provider::FingerprintProvider`]: the embedded library is
//! [`provider::BuiltinProvider`], and [`provider::register_provider`]
//! adds records from another source — a JSON document, a directory of
//! documents, or a closure that fetches from a record service. `Profile::find`
//! resolves every name across all registered providers without a separate
//! install step. A provider with a higher
//! [`priority`](provider::FingerprintProvider::priority) wins a clash with a
//! lower one, so an application can patch an embedded record at runtime.
//! [`provider::providers`] lists what is registered and what each shadows.
//! [`load_json`] remains for callers that want to register records as installed
//! profiles rather than library records.
//!
//! Some captured bytes cannot be sent by the BoringSSL transport. A record's
//! `deviations` list says which ones: a cipher suite BoringSSL does not
//! implement, an extension it never emits, or a group it does not know. The
//! library keeps the captured value in the record so the gap is visible instead
//! of silently changing the profile.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use wreq::header::{HeaderMap, HeaderName, HeaderValue, OrigHeaderMap};
use wreq::http2::{Http2Options, Priorities, Priority, StreamDependency};
use wreq::tls::{AlpsProtocol, ExtensionType, KeyShare, TlsOptions};

use crate::form::FormBoundary;
use crate::policy;
use crate::profile::{H3Setting, Http3Profile, Profile};

pub mod catalog;
pub mod codec;
pub mod emulation;
pub mod install;
pub mod ja3;
pub mod json;
pub mod parse;
pub mod provider;
pub mod registry;

#[cfg(test)]
mod tests;

pub use catalog::{
    builtin, by_family, by_library, covering_versions, distinct_shapes, entries, entry_for_version, families, find, for_version, libraries,
    names, newest, preset_family, preset_platform, records, versions, LibraryEntry, PoolRule, VersionPool,
};
pub use codec::Http3Fingerprint;
pub use ja3::{akamai, apply_ja3, ja3, Akamai, Ja3};
pub use json::{load_json, load_json_file, parse_json, to_json};

pub use provider::{
    provider_of, providers, refresh_providers, register_provider, register_provider_with_priority, unregister_provider, BuiltinProvider,
    DirProvider, FingerprintProvider, FnProvider, JsonProvider, ProviderInfo, RemoteProvider, PRIORITY_BUILTIN, PRIORITY_CLOUD,
    PRIORITY_USER,
};

/// How closely the transport can reproduce the captured bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Fidelity {
    /// Every captured field is sent unchanged.
    Exact,
    /// A few fields are dropped by the transport; the rest match.
    #[default]
    Close,
    /// Several cipher suites or extensions are missing.
    Partial,
}

/// One non-browser client fingerprint.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Fingerprint {
    /// Name used with `Profile::find`.
    pub name: String,
    /// Coarse family: `go`, `python`, `curl`, `java`, `node`, `chrome`, ...
    #[serde(default)]
    pub family: String,
    /// Human-readable client name.
    #[serde(default)]
    pub client: String,
    /// Client version the capture came from.
    #[serde(default)]
    pub version: String,
    /// `linux`, `windows`, `macos`, `android`, `ios`, or empty when unknown.
    #[serde(default)]
    pub platform: String,
    /// Which request stack the capture came from, when that is known:
    /// `cfnetwork` (NSURLSession and everything built on it), `webkit`
    /// (WKWebView/Safari), `cronet`, or empty for a client without a
    /// meaningful stack distinction.
    #[serde(default)]
    pub library: String,
    /// How the record was captured.
    #[serde(default)]
    pub source: String,
    /// How closely the transport reproduces the capture. `None` for a record
    /// that only renames a preset outside the library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<Fidelity>,
    /// Captured fields the transport cannot send, one sentence each.
    #[serde(default)]
    pub deviations: Vec<String>,
    /// Reuse another profile's wire settings, changing only the metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    /// TLS ClientHello inputs.
    #[serde(default)]
    pub tls: TlsFingerprint,
    /// HTTP/2 settings. `None` for an HTTP/1.1-only client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2: Option<Http2Fingerprint>,
    /// Default request headers, in send order.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Header order when it differs from `headers`. `Host` is never listed:
    /// the transport writes it for each connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_order: Option<String>,
    /// Force HTTP/1.1 even when the ALPN list contains `h2`.
    #[serde(default)]
    pub http1_only: bool,
    /// Multipart boundary style: `webkit`, `firefox`, or unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_boundary: Option<String>,
    /// Whether HTTP/2 splits cookies into one `Cookie` header each. Unset falls
    /// back to the 48 built-in targets' table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_cookies: Option<bool>,
    /// HTTP/3 inputs, mirroring the `http3_*` builders of [`crate::ProfileSpec`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http3: Option<Http3Fingerprint>,
    /// The joined `deviations`, filled after the library is parsed.
    #[serde(skip)]
    pub deviation_text: Option<String>,
}

/// TLS ClientHello inputs in the names the transport uses.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TlsFingerprint {
    /// OpenSSL/BoringSSL cipher names in ClientHello order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphers: Option<String>,
    /// Key-exchange group names in ClientHello order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curves: Option<String>,
    /// Signature algorithm names in ClientHello order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigalgs: Option<String>,
    /// Extension ids joined with `-`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_order: Option<String>,
    /// Groups a key share is generated for, in order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_shares: Option<String>,
    /// ALPN protocols in order, `["h2", "http/1.1"]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
    /// Lowest TLS version, `1.2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// Highest TLS version, `1.3`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
    /// GREASE values in the ClientHello.
    #[serde(default)]
    pub grease: bool,

    /// Keep GREASE out of the cipher list only (some captures do).
    #[serde(default)]
    pub grease_skip_ciphers: bool,

    /// Offer the deprecated NPN extension (13172), as iOS 11/12 Safari did.
    #[serde(default)]
    pub offer_npn: bool,
    /// Shuffle the extension list on every connection, as Chrome does. The
    /// recorded `extension_order` is then the captured set, not the wire order.
    #[serde(default)]
    pub permute_extensions: bool,
    /// Send the `session_ticket` extension.
    #[serde(default)]
    pub session_ticket: bool,
    /// Send `status_request`.
    #[serde(default)]
    pub ocsp_stapling: bool,
    /// Send `signed_certificate_timestamp`.
    #[serde(default)]
    pub signed_cert_timestamps: bool,
    /// Send a GREASE ECH extension.
    #[serde(default)]
    pub ech_grease: bool,
    /// Advertise ALPS for HTTP/2.
    #[serde(default)]
    pub alps: bool,
    /// Use the newer ALPS code point.
    #[serde(default)]
    pub new_alps_codepoint: bool,
    /// Send `renegotiation_info`.
    #[serde(default = "yes")]
    pub renegotiation: bool,
    /// Offer `psk_dhe_ke` in `psk_key_exchange_modes`.
    #[serde(default = "yes")]
    pub psk_dhe_ke: bool,
    /// Keep the supplied TLS 1.3 cipher order.
    #[serde(default = "yes")]
    pub preserve_tls13_cipher_list: bool,
    /// `zlib`, `brotli`, or `zstd`, separated by commas or colons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_compression: Option<String>,
    /// `record_size_limit` value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_size_limit: Option<u16>,
    /// Delegated credential signature algorithms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_credentials: Option<String>,
    /// Hex-encoded trust-anchor identifiers, exactly as carried inside
    /// extension 51764. BoringSSL sends them through
    /// `SSL_set1_requested_trust_anchors`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_anchors: Option<String>,
    /// Value for Chromium's server padding request extension (4832). `None`
    /// does not send the extension; `Some(0)` matches what Chrome sends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_padding_request: Option<u16>,
    /// Signature algorithm code points sent verbatim, in capture order.
    ///
    /// Used instead of [`Self::sigalgs`] when present, so algorithms BoringSSL
    /// has no name for (ML-DSA, GREASE) still reach the extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigalg_codes: Option<Vec<u16>>,
    /// Offer the deprecated ChannelID extension (30032) with an empty payload,
    /// as Chrome 58-70 did.
    #[serde(default)]
    pub channel_id: bool,
    /// Padding extension (21) behaviour, from the capture.
    ///
    /// `None` leaves BoringSSL's size-dependent rule alone (its default).
    /// `Some(Padding::Send { len })` sends the extension with `len` payload
    /// bytes, zero included. `Some(Padding::Omit)` suppresses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding: Option<Padding>,
    /// The capture carries `pre_shared_key` from a resumed session. The record
    /// needs the session cache on to reproduce that ClientHello.
    #[serde(default)]
    pub pre_shared_key: bool,
}

/// What a capture did with the padding extension (21).
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Padding {
    /// The capture carries the extension with this payload length.
    Send { len: usize },
    /// The capture has no padding extension.
    Omit,
}

fn yes() -> bool {
    true
}

impl Default for TlsFingerprint {
    fn default() -> Self {
        Self {
            ciphers: None,
            curves: None,
            sigalgs: None,
            extension_order: None,
            key_shares: None,
            alpn: None,
            min_version: None,
            max_version: None,
            grease: false,
            grease_skip_ciphers: false,
            offer_npn: false,
            permute_extensions: false,
            session_ticket: false,
            ocsp_stapling: false,
            signed_cert_timestamps: false,
            ech_grease: false,
            alps: false,
            new_alps_codepoint: false,
            renegotiation: true,
            psk_dhe_ke: true,
            preserve_tls13_cipher_list: true,
            cert_compression: None,
            record_size_limit: None,
            delegated_credentials: None,
            trust_anchors: None,
            server_padding_request: None,
            sigalg_codes: None,
            channel_id: false,
            padding: None,
            pre_shared_key: false,
        }
    }
}

/// HTTP/2 SETTINGS and connection window.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Http2Fingerprint {
    /// `1:v;2:v` settings in frame order. An empty string sends an empty frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    /// Pseudo-header letters `m`, `a`, `s`, `p`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudo_order: Option<String>,
    /// The `WINDOW_UPDATE` increment on the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_update: Option<u32>,
    /// Initial stream window, when it differs from the transport default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_window_size: Option<u32>,
    /// `NO_RFC7540_PRIORITIES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_priority: Option<bool>,
    /// Standalone PRIORITY frames sent before the first request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub priorities: Vec<PriorityFrame>,
    /// Chrome 113-148 grease the SETTINGS frame with one random id/value
    /// pair. Setting both makes a fresh random pair per connection, the way
    /// the browser does; the exact value is never stable, even for Chrome
    /// itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grease_settings: bool,
}

/// One standalone PRIORITY frame, as captured.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub struct PriorityFrame {
    /// The stream this frame describes.
    pub stream_id: u32,
    /// The stream it depends on.
    pub depends_on: u32,
    /// RFC 7540 weight, 1-256.
    pub weight: u16,
    /// Whether the dependency is exclusive.
    pub exclusive: bool,
}

impl Fingerprint {
    /// A string that is equal for two records that send the same
    /// ClientHello: the cipher list, groups, sigalgs, ALPN and the extension
    /// set. Extension order is left out because Chromium permutes it per
    /// connection, and values BoringSSL cannot send are left out because
    /// they never reach the wire.
    pub fn wire_shape(&self) -> String {
        let mut extensions: Vec<&str> = self.tls.extension_order.as_deref().map(|order| order.split('-').collect()).unwrap_or_default();
        extensions.sort_unstable();
        format!(
            "c={}|g={}|s={}|a={}|e={}",
            self.tls.ciphers.as_deref().unwrap_or(""),
            self.tls.curves.as_deref().unwrap_or(""),
            self.tls.sigalgs.as_deref().unwrap_or(""),
            self.tls.alpn.as_deref().unwrap_or_default().join(","),
            extensions.join(","),
        )
    }

    /// The name this record is selected by.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The preset whose wire bytes are sent. Equal to [`Self::name`] unless the
    /// record extends another one.
    pub fn wire(&self) -> &str {
        self.extends.as_deref().unwrap_or(&self.name)
    }

    /// Whether this record only renames another profile.
    pub fn is_alias(&self) -> bool {
        self.extends.is_some()
    }

    /// Captured fields the transport cannot send, joined with `; `.
    pub fn deviation(&self) -> Option<&str> {
        self.deviation_text.as_deref()
    }

    /// The record's own `deviations` plus what the linked build drops.
    ///
    /// The recorded list names gaps the capture describes. This adds the gap a
    /// particular binary creates: a build against a stock BoringSSL cannot send
    /// extension 4832, an empty ChannelID, or suppress BoringSSL's size-rule
    /// padding, so a record that declares those would otherwise claim `exact`
    /// while sending less than its capture. The vendored `btls-sys` carries the
    /// patch, so the shipped build adds nothing.
    ///
    /// Borrowed when the linked build adds nothing, so the common path hands
    /// back the record's own text without allocating; `None` when there is
    /// nothing to say.
    pub fn deviation_against_linked_build(&self) -> Option<Cow<'_, str>> {
        self.deviation_against_linked_build_for(policy::linked_boringssl_sends_chromium_extensions())
    }

    /// [`Self::deviation_against_linked_build`] with the link-time answer
    /// supplied by the caller, so a test can exercise the stock-build text
    /// without a second BoringSSL.
    pub fn deviation_against_linked_build_for(&self, chrome_extensions: bool) -> Option<Cow<'_, str>> {
        let missing = policy::extensions_not_sendable_for(&self.tls, chrome_extensions);
        match (self.deviation(), missing) {
            (Some(recorded), Some(missing)) => Some(Cow::Owned(format!("{recorded}; {missing}"))),
            (Some(recorded), None) => Some(Cow::Borrowed(recorded)),
            (None, Some(missing)) => Some(Cow::Owned(missing)),
            (None, None) => None,
        }
    }

    /// The ALPN list, or `None` to keep the transport default.
    pub fn alpn(&self) -> Option<&[String]> {
        self.tls.alpn.as_deref()
    }

    /// Whether the client must not negotiate HTTP/2.
    pub fn http1_only(&self) -> bool {
        self.http1_only || self.tls.alpn.as_deref().is_some_and(|alpn| alpn == ["http/1.1"])
    }

    /// The multipart boundary style the record names, when it names one.
    pub fn form_boundary(&self) -> Option<FormBoundary> {
        match self.form_boundary.as_deref() {
            Some("webkit") => Some(FormBoundary::WebKit),
            Some("firefox") => Some(FormBoundary::Firefox),
            _ => None,
        }
    }

    /// Whether HTTP/2 should split cookies, when the record says so.
    pub fn split_cookies(&self) -> Option<bool> {
        self.split_cookies
    }

    /// HTTP/3 profile for this record, or `None` when it carries none.
    ///
    /// An alias delegates to the base profile. The result is not cached, so a
    /// caller can modify its copy without changing the library.
    pub fn http3_profile(&self) -> Result<Option<Http3Profile>, String> {
        if let Some(base) = &self.extends {
            let profile = Profile::find(base).ok_or_else(|| format!("{} extends unknown profile {base}", self.name))?;
            return Ok(profile.http3_profile());
        }
        let Some(http3) = &self.http3 else {
            return Ok(None);
        };
        if !http3.wants_http3() {
            return Ok(None);
        }
        if let Some(value) = http3.initial_packet_number {
            policy::check_initial_packet_number(value)?;
        }
        let ciphers = http3
            .ciphers
            .clone()
            .or_else(|| self.tls.ciphers.clone())
            .ok_or_else(|| "HTTP/3 needs the cipher list the record supplied".to_string())?;
        let sigalgs = match http3.sigalgs.as_deref().or(self.tls.sigalgs.as_deref()) {
            Some(list) => {
                let installed = policy::install_sigalgs(list);
                // The QUIC ClientHello reads these names through the same
                // BoringSSL table as TLS, which drops an unknown one silently.
                if policy::sigalg_codes(&installed).is_none() {
                    return Err(policy::unknown_sigalgs_message(&installed));
                }
                installed
            }
            None => String::new(),
        };
        let curves = http3.curves.as_deref().or(self.tls.curves.as_deref()).unwrap_or("");
        // Key shares are what the QUIC ClientHello actually generates a share
        // for. A record whose `http3` block leaves them unset means "same as the
        // TLS handshake", the way curl-impersonate falls back for http3_curves
        // and http3_sig_hash_algs. Leaving them empty makes BoringSSL send no
        // key share at all, which is not what the captured client does.
        let key_shares: &'static [KeyShare] = match http3.key_shares.as_deref().or(self.tls.key_shares.as_deref()) {
            Some(spec) => Box::leak(parse::key_shares(spec)?.into_boxed_slice()),
            None => &[],
        };
        let settings: &'static [H3Setting] = match http3.settings.as_deref() {
            Some(spec) => Box::leak(policy::http3_settings(spec)?.into_boxed_slice()),
            None => &[],
        };
        // Extension order and certificate compression follow the same rule:
        // the HTTP/3 block wins, otherwise the record's TLS handshake decides.
        // An empty permutation would send the extensions in BoringSSL's order,
        // which is not the captured order.
        let extension_permutation: &'static [ExtensionType] = match http3.extension_order.as_deref().or(self.tls.extension_order.as_deref())
        {
            Some(spec) => Box::leak(policy::extension_types(spec)?.into_boxed_slice()),
            None => &[],
        };
        let cert_compression: &'static [&'static str] = match http3.cert_compression.as_deref().or(self.tls.cert_compression.as_deref()) {
            Some(spec) => {
                let names = policy::cert_compression_names(spec)?;
                let leaked: Vec<&'static str> = names.iter().map(|name| parse::leak(name)).collect();
                Box::leak(leaked.into_boxed_slice())
            }
            None => &[],
        };
        let pseudo_order = match http3.pseudo_order.as_deref() {
            Some(order) => {
                policy::pseudo_letters(order)?;
                parse::leak(order)
            }
            None => "",
        };
        let header_order = http3.header_order.as_deref().map(parse::leak);
        let headers: &'static [(&'static str, &'static str)] = if http3.headers.is_empty() {
            &[]
        } else {
            Box::leak(
                http3.headers.iter().map(|(name, value)| (parse::leak(name), parse::leak(value))).collect::<Vec<_>>().into_boxed_slice(),
            )
        };
        // Every knob falls back to the record's TLS handshake. A `http3` block
        // only has to name what differs, which is how curl-impersonate treats
        // http3_curves / http3_sig_hash_algs / http3_tls_extension_order.
        Ok(Some(Http3Profile {
            grease: http3.grease.unwrap_or(self.tls.grease),
            signed_cert_timestamps: http3.signed_cert_timestamps.unwrap_or(self.tls.signed_cert_timestamps),
            session_ticket: http3.session_ticket.unwrap_or(self.tls.session_ticket),
            curves: parse::leak(curves),
            sigalgs: parse::leak(&sigalgs),
            ciphers: parse::leak(&ciphers),
            permute_extensions: http3.permute_extensions.unwrap_or(self.tls.permute_extensions),
            ech_grease: http3.ech_grease.unwrap_or(self.tls.ech_grease),
            new_alps: http3.new_alps.unwrap_or(self.tls.new_alps_codepoint),
            delegated_credentials: http3.delegated_credentials.as_deref().or(self.tls.delegated_credentials.as_deref()).map(parse::leak),
            record_size_limit: http3.record_size_limit.or(self.tls.record_size_limit),
            extension_permutation,
            key_shares,
            cert_compression,
            settings,
            transport_parameters: match http3.transport_parameters.as_deref() {
                Some(spec) => parse::leak(spec),
                None => "",
            },
            // Trust anchors ride along with the TLS handshake; a QUIC record
            // sends the same extension 51764 Chrome does.
            trust_anchors: match self.tls.trust_anchors.as_deref() {
                Some(hex) => Some(&*Box::leak(policy::trust_anchors_hex(hex)?.into_boxed_slice())),
                None => None,
            },
            cid_profile: None,
            initial_packet_number: http3.initial_packet_number,
            pseudo_order,
            header_order,
            headers,
        }))
    }

    fn tls_options(&self) -> Result<TlsOptions, String> {
        let tls = &self.tls;
        let mut builder = TlsOptions::builder()
            .grease_enabled(tls.grease)
            .permute_extensions(tls.permute_extensions)
            .session_ticket(tls.session_ticket)
            .enable_ocsp_stapling(tls.ocsp_stapling)
            .enable_signed_cert_timestamps(tls.signed_cert_timestamps)
            .enable_ech_grease(tls.ech_grease)
            .alps_use_new_codepoint(tls.new_alps_codepoint)
            .renegotiation(tls.renegotiation)
            .psk_dhe_ke(tls.psk_dhe_ke)
            .preserve_tls13_cipher_list(tls.preserve_tls13_cipher_list);
        if tls.alps {
            builder = builder.alps_protocols([AlpsProtocol::HTTP2]);
        }
        if tls.grease_skip_ciphers {
            // Some captures (Nike's Android app) grease only the key share.
            builder = builder.grease_skip_ciphers(true);
        }
        if tls.offer_npn {
            builder = builder.offer_npn(true);
        }
        if let Some(list) = &tls.ciphers {
            builder = builder.cipher_list(list.clone());
        }
        if let Some(list) = &tls.curves {
            builder = builder.curves_list(list.clone());
        }
        if let Some(codes) = &tls.sigalg_codes {
            // Stock BoringSSL rejects a codepoint it has no table entry for and
            // fails the whole handle; the patched build keeps ML-DSA and GREASE
            // so the capture reaches the wire. Trimming here keeps a stock
            // build working instead of returning an error.
            builder = builder.sigalgs_raw(policy::installable_sigalg_codes(codes));
        } else if let Some(list) = &tls.sigalgs {
            let installed = policy::install_sigalgs(list);
            builder = match policy::sigalg_codes(&installed) {
                Some(codes) => builder.sigalgs_raw(codes),
                None => builder.sigalgs_list(installed),
            };
        }
        // BoringSSL's fixed extension order keeps the listed extensions in
        // place and only shuffles the rest, so it cannot model a client that
        // reshuffles the whole list. When the record sets `permute_extensions`,
        // leave the order to BoringSSL and treat `extension_order` as the
        // captured set.
        if !tls.permute_extensions {
            if let Some(spec) = &tls.extension_order {
                let types = policy::extension_ids(spec)?.into_iter().map(ExtensionType::from).collect::<Vec<_>>();
                builder = builder.extension_permutation(types);
            }
        }
        if let Some(spec) = &tls.key_shares {
            builder = builder.key_shares(parse::key_shares(spec)?);
        }
        if let Some(limit) = tls.record_size_limit {
            builder = builder.record_size_limit(limit);
        }
        if let Some(spec) = &tls.cert_compression {
            builder = builder.certificate_compressors(crate::profile::compress::named_list(spec)?);
        }
        if let Some(list) = &tls.delegated_credentials {
            builder = builder.delegated_credentials(list.clone());
        }
        if let Some(value) = tls.server_padding_request {
            builder = builder.server_padding_request(value);
        }
        if tls.channel_id {
            builder = builder.channel_id_offer(true);
        }
        if let Some(padding) = tls.padding {
            let len = match padding {
                Padding::Send { len } => Some(len),
                Padding::Omit => None,
            };
            builder = builder.force_padding_len(len);
        }
        if tls.pre_shared_key {
            builder = builder.pre_shared_key(true);
        }
        if let Some(hex) = &tls.trust_anchors {
            builder = builder.trust_anchors(policy::trust_anchors_hex(hex)?);
        }
        if let Some(version) = tls.min_version.as_deref() {
            builder = builder.min_tls_version(parse::parse_version(version)?);
        }
        if let Some(version) = tls.max_version.as_deref() {
            builder = builder.max_tls_version(parse::parse_version(version)?);
        }
        if let Some(protocols) = &tls.alpn {
            builder = builder.alpn_protocols(protocols.iter().map(|name| parse::alpn(name)).collect::<Result<Vec<_>, _>>()?);
        }
        Ok(builder.build())
    }

    fn header_map(&self) -> Result<(HeaderMap, OrigHeaderMap), String> {
        let pairs = match self.header_order.as_deref() {
            Some(order) => policy::order_headers(&self.headers, order),
            None => self.headers.clone(),
        };
        let mut headers = HeaderMap::new();
        let mut order = OrigHeaderMap::new();
        for (name, value) in &pairs {
            let header_name = HeaderName::try_from(name.as_str()).map_err(|error| error.to_string())?;
            let header_value = HeaderValue::try_from(value.as_str()).map_err(|error| error.to_string())?;
            headers.append(header_name, header_value);
            order.insert(name.clone());
        }
        Ok((headers, order))
    }

    /// Check the parts that do not depend on a network connection.
    ///
    /// Cipher, curve and signature-algorithm names are not checked here: the
    /// handshake resolves them through BoringSSL. `wire_check` does that.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("fingerprint name is empty".to_string());
        }
        if let Some(base) = &self.extends {
            if Profile::find(base).is_none() {
                return Err(format!("{} extends unknown profile {base}", self.name));
            }
            return Ok(());
        }
        self.emulation().map(|_| ())
    }

    /// Check what only the transport can reject: a cipher, curve or signature
    /// list with a name BoringSSL does not know builds a client that fails on
    /// its first request instead of at registration. Building one client per
    /// distinct record cost is what makes a bad document fail where a caller
    /// expects it — when it is loaded, not on first use.
    pub fn wire_check(&self) -> Result<(), String> {
        if self.extends.is_some() {
            return Ok(());
        }
        let emulation = self.emulation()?;
        wreq::Client::builder().emulation(emulation).build().map(|_| ()).map_err(|error| format!("{}: {error}", self.name))
    }
}

impl Http2Fingerprint {
    fn options(&self) -> Result<Http2Options, String> {
        let mut http2 = Http2Options::builder().build();
        match self.settings.as_deref() {
            Some("") => {
                // The transport always writes SETTINGS_INITIAL_WINDOW_SIZE.
                // The protocol default is the least visible value.
                http2.initial_window_size = 65_535;
            }
            Some(spec) => crate::prepare::apply_http2_settings(&mut http2, spec)?,
            None => {}
        }
        if let Some(order) = self.pseudo_order.as_deref() {
            http2.headers_pseudo_order = Some(crate::prepare::pseudo_order(order)?);
        }
        if let Some(increment) = self.window_update {
            // The transport emits `target - 65535` as the increment.
            http2.initial_conn_window_size = increment.saturating_add(65_535);
        } else {
            // 65535 is the initial connection window, so no WINDOW_UPDATE is
            // written, matching a capture that has none.
            http2.initial_conn_window_size = 65_535;
        }
        if let Some(size) = self.initial_window_size {
            http2.initial_window_size = size;
        }
        if let Some(disabled) = self.no_priority {
            http2.no_rfc7540_priorities = Some(disabled);
        }
        if !self.priorities.is_empty() {
            // Send the captured PRIORITY frames as part of the connection
            // preface - they are the Akamai fingerprint's third segment.
            let mut builder = Priorities::builder();
            for frame in &self.priorities {
                // The capture reports the decoded weight (1-256) while the
                // wire stores it as weight-1, so subtract before handing it
                // to the frame.
                let weight = u8::try_from(frame.weight.saturating_sub(1)).unwrap_or(0);
                builder = builder.push(Priority::new(
                    frame.stream_id.into(),
                    StreamDependency::new(frame.depends_on.into(), weight, frame.exclusive),
                ));
            }
            // A PRIORITY frame claims a stream id. h2 starts the first
            // request at the next odd id, so a capture whose ids are 3..13
            // needs the request to start at 15.
            let highest = self.priorities.iter().map(|frame| frame.stream_id).max().unwrap_or(0);
            http2.initial_stream_id = Some(highest.saturating_add(2));
            http2.priorities = Some(builder.build());
        }
        if self.grease_settings {
            // One random 16-bit id outside the RFC's set, with a random
            // 32-bit value - what Chrome 113-148 send.
            let mut bytes = [0u8; 6];
            getrandom::fill(&mut bytes).map_err(|error| error.to_string())?;
            let id = u16::from_be_bytes([bytes[0], bytes[1]]) | 0x0001;
            let value = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
            let setting = wreq::http2::Setting::from_id(id, value);
            if let Some(setting) = setting {
                http2.experimental_settings = Some(wreq::http2::ExperimentalSettings::builder().push(setting).build());
                // `Settings::for_each` only emits an unknown id that also
                // appears in the order, so the order is rebuilt from the
                // preset plus this id.
                let mut order = wreq::http2::SettingsOrder::builder();
                let pairs = policy::setting_pairs(self.settings.as_deref().unwrap_or("")).unwrap_or_default();
                for pair in pairs {
                    if let Some(known) = crate::prepare::setting_id(pair.id) {
                        order = order.push(known);
                    }
                }
                http2.settings_order = Some(order.push(id.into()).build());
            }
        }
        Ok(http2)
    }
}
