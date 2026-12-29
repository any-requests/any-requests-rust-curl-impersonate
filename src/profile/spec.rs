//! A caller-supplied impersonation record.
//!
//! A Chrome version, including one this tree has never captured, is the TLS
//! ClientHello, HTTP/2 settings, headers, and optional HTTP/3 inputs the caller
//! supplies. [`ProfileSpec::install`] keeps that record under the caller's name.
//! Fields left unset stay unset. The generated preset table is not edited.
//!
//! Chrome 150, 151, and 152 stay the captured presets. A later Chrome, including
//! whatever is current on the Stable channel, is another record under a new name.
//! BoringSSL still drops `mldsa44`, `mldsa65`, and `mldsa87`, and rejects a cipher
//! list that contains no TLS 1.2 suite. This record also cannot put HTTP/3 key
//! shares, a QUIC connection-id profile, HTTP/3 headers, a TLS pre-shared-key
//! flag, TLS version bounds, or an HTTP/2 stream dependency on the handshake.
//! Those stay unset instead of being copied from a built-in preset.

use wreq::header::{HeaderMap, HeaderName, HeaderValue, OrigHeaderMap};
use wreq::http2::Http2Options;
use wreq::tls::{AlpsProtocol, ExtensionType, TlsOptions};
use wreq::Emulation;

use super::{compress, H3Setting, Http3Profile, Profile, TARGETS};
use crate::policy;

/// TLS, HTTP/2, header, and optional HTTP/3 inputs for one new target.
///
/// Install it with [`Self::install`]. The same name can be selected again with
/// [`Profile::find`]. Built-in names are rejected, so Chrome 150 through 152
/// keep the settings they already have.
#[derive(Debug, Clone)]
pub struct ProfileSpec {
    name: String,
    cipher_list: Option<String>,
    curves: Option<String>,
    sigalgs: Option<String>,
    grease: Option<bool>,
    permute_extensions: Option<bool>,
    session_ticket: Option<bool>,
    ech_grease: Option<bool>,
    alps: Option<bool>,
    new_alps_codepoint: Option<bool>,
    cert_compression: Option<String>,
    extension_order: Option<String>,
    record_size_limit: Option<u16>,
    signed_cert_timestamps: Option<bool>,
    ocsp_stapling: Option<bool>,
    delegated_credentials: Option<String>,
    preserve_tls13_cipher_list: Option<bool>,
    http2_settings: Option<String>,
    http2_pseudo_order: Option<String>,
    http2_window_update: Option<u32>,
    http2_initial_window_size: Option<u32>,
    http2_streams: Option<u32>,
    http2_no_priority: Option<bool>,
    headers: Vec<(String, String)>,
    header_order: Option<String>,
    http3_curves: Option<String>,
    http3_settings: Option<String>,
    initial_packet_number: Option<i64>,
    http3_sigalgs: Option<String>,
    http3_ciphers: Option<String>,
    http3_transport_parameters: Option<String>,
    http3_pseudo_order: Option<String>,
    http3_extension_order: Option<String>,
    http3_grease: Option<bool>,
    http3_session_ticket: Option<bool>,
    http3_permute_extensions: Option<bool>,
    http3_ech_grease: Option<bool>,
    http3_signed_cert_timestamps: Option<bool>,
    http3_new_alps: Option<bool>,
    http3_delegated_credentials: Option<String>,
    http3_record_size_limit: Option<u16>,
    http3_cert_compression: Option<String>,
}

impl ProfileSpec {
    /// Start a record for `name`. `name` must not be a built-in target.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            cipher_list: None,
            curves: None,
            sigalgs: None,
            grease: None,
            permute_extensions: None,
            session_ticket: None,
            ech_grease: None,
            alps: None,
            new_alps_codepoint: None,
            cert_compression: None,
            extension_order: None,
            record_size_limit: None,
            signed_cert_timestamps: None,
            ocsp_stapling: None,
            delegated_credentials: None,
            preserve_tls13_cipher_list: None,
            http2_settings: None,
            http2_pseudo_order: None,
            http2_window_update: None,
            http2_initial_window_size: None,
            http2_streams: None,
            http2_no_priority: None,
            headers: Vec::new(),
            header_order: None,
            http3_curves: None,
            http3_settings: None,
            initial_packet_number: None,
            http3_sigalgs: None,
            http3_ciphers: None,
            http3_transport_parameters: None,
            http3_pseudo_order: None,
            http3_extension_order: None,
            http3_grease: None,
            http3_session_ticket: None,
            http3_permute_extensions: None,
            http3_ech_grease: None,
            http3_signed_cert_timestamps: None,
            http3_new_alps: None,
            http3_delegated_credentials: None,
            http3_record_size_limit: None,
            http3_cert_compression: None,
        }
    }

    /// Cipher list, in the order the ClientHello should advertise.
    pub fn cipher_list(mut self, list: impl Into<String>) -> Self {
        self.cipher_list = Some(list.into());
        self
    }

    /// Key-exchange groups for the TCP ClientHello.
    pub fn curves(mut self, list: impl Into<String>) -> Self {
        self.curves = Some(list.into());
        self
    }

    /// Signature algorithms. `mldsa44`, `mldsa65`, and `mldsa87` are dropped
    /// when the list is installed. Every other name is kept.
    pub fn sigalgs(mut self, list: impl Into<String>) -> Self {
        self.sigalgs = Some(list.into());
        self
    }

    pub fn grease(mut self, enabled: bool) -> Self {
        self.grease = Some(enabled);
        self
    }

    pub fn permute_extensions(mut self, enabled: bool) -> Self {
        self.permute_extensions = Some(enabled);
        self
    }

    pub fn session_ticket(mut self, enabled: bool) -> Self {
        self.session_ticket = Some(enabled);
        self
    }

    pub fn ech_grease(mut self, enabled: bool) -> Self {
        self.ech_grease = Some(enabled);
        self
    }

    /// ALPS for HTTP/2. `false` leaves the extension unset.
    pub fn alps(mut self, enabled: bool) -> Self {
        self.alps = Some(enabled);
        self
    }

    pub fn new_alps_codepoint(mut self, enabled: bool) -> Self {
        self.new_alps_codepoint = Some(enabled);
        self
    }

    /// `zlib`, `brotli`, or `zstd`, separated by commas or colons.
    pub fn cert_compression(mut self, spec: impl Into<String>) -> Self {
        self.cert_compression = Some(spec.into());
        self
    }

    /// ClientHello extension ids, `0-5-10`.
    pub fn extension_order(mut self, spec: impl Into<String>) -> Self {
        self.extension_order = Some(spec.into());
        self
    }

    pub fn record_size_limit(mut self, limit: u16) -> Self {
        self.record_size_limit = Some(limit);
        self
    }

    pub fn signed_cert_timestamps(mut self, enabled: bool) -> Self {
        self.signed_cert_timestamps = Some(enabled);
        self
    }

    pub fn ocsp_stapling(mut self, enabled: bool) -> Self {
        self.ocsp_stapling = Some(enabled);
        self
    }

    pub fn delegated_credentials(mut self, list: impl Into<String>) -> Self {
        self.delegated_credentials = Some(list.into());
        self
    }

    /// BoringSSL keeps the supplied TLS 1.3 cipher order only when this is set.
    /// A cipher list sets it unless the caller passes `false`.
    pub fn preserve_tls13_cipher_list(mut self, enabled: bool) -> Self {
        self.preserve_tls13_cipher_list = Some(enabled);
        self
    }

    /// `1:v;2:v` HTTP/2 SETTINGS. This is the only SETTINGS frame content written.
    pub fn http2_settings(mut self, spec: impl Into<String>) -> Self {
        self.http2_settings = Some(spec.into());
        self
    }

    /// Pseudo-header letters `m`, `a`, `s`, `p`. Leave this unset to send no order.
    pub fn http2_pseudo_order(mut self, order: impl Into<String>) -> Self {
        self.http2_pseudo_order = Some(order.into());
        self
    }

    pub fn http2_window_update(mut self, size: u32) -> Self {
        self.http2_window_update = Some(size);
        self
    }

    pub fn http2_initial_window_size(mut self, size: u32) -> Self {
        self.http2_initial_window_size = Some(size);
        self
    }

    pub fn http2_streams(mut self, streams: u32) -> Self {
        self.http2_streams = Some(streams);
        self
    }

    pub fn http2_no_priority(mut self, disabled: bool) -> Self {
        self.http2_no_priority = Some(disabled);
        self
    }

    /// Append one default header. Order is the order of these calls, unless
    /// [`Self::header_order`] says otherwise.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Comma-separated header names. Unset keeps the order of [`Self::header`].
    pub fn header_order(mut self, order: impl Into<String>) -> Self {
        self.header_order = Some(order.into());
        self
    }

    /// QUIC key-exchange groups. Setting any HTTP/3 field installs an HTTP/3 profile.
    pub fn http3_curves(mut self, curves: impl Into<String>) -> Self {
        self.http3_curves = Some(curves.into());
        self
    }

    /// HTTP/3 SETTINGS, `1:v;6:v` or `GREASE`.
    pub fn http3_settings(mut self, spec: impl Into<String>) -> Self {
        self.http3_settings = Some(spec.into());
        self
    }

    /// QUIC initial packet number. `-1` is the Neqo range. Any other accepted
    /// value is that packet number.
    pub fn initial_packet_number(mut self, value: i64) -> Self {
        self.initial_packet_number = Some(value);
        self
    }

    pub fn http3_sigalgs(mut self, list: impl Into<String>) -> Self {
        self.http3_sigalgs = Some(list.into());
        self
    }

    /// QUIC cipher list. When HTTP/3 is set and this is not, the TCP cipher list
    /// is used. No other cipher list is invented.
    pub fn http3_ciphers(mut self, list: impl Into<String>) -> Self {
        self.http3_ciphers = Some(list.into());
        self
    }

    pub fn http3_transport_parameters(mut self, spec: impl Into<String>) -> Self {
        self.http3_transport_parameters = Some(spec.into());
        self
    }

    pub fn http3_pseudo_order(mut self, order: impl Into<String>) -> Self {
        self.http3_pseudo_order = Some(order.into());
        self
    }

    pub fn http3_extension_order(mut self, spec: impl Into<String>) -> Self {
        self.http3_extension_order = Some(spec.into());
        self
    }

    pub fn http3_grease(mut self, enabled: bool) -> Self {
        self.http3_grease = Some(enabled);
        self
    }

    pub fn http3_session_ticket(mut self, enabled: bool) -> Self {
        self.http3_session_ticket = Some(enabled);
        self
    }

    pub fn http3_permute_extensions(mut self, enabled: bool) -> Self {
        self.http3_permute_extensions = Some(enabled);
        self
    }

    pub fn http3_ech_grease(mut self, enabled: bool) -> Self {
        self.http3_ech_grease = Some(enabled);
        self
    }

    pub fn http3_signed_cert_timestamps(mut self, enabled: bool) -> Self {
        self.http3_signed_cert_timestamps = Some(enabled);
        self
    }

    pub fn http3_new_alps(mut self, enabled: bool) -> Self {
        self.http3_new_alps = Some(enabled);
        self
    }

    pub fn http3_delegated_credentials(mut self, list: impl Into<String>) -> Self {
        self.http3_delegated_credentials = Some(list.into());
        self
    }

    pub fn http3_record_size_limit(mut self, limit: u16) -> Self {
        self.http3_record_size_limit = Some(limit);
        self
    }

    pub fn http3_cert_compression(mut self, spec: impl Into<String>) -> Self {
        self.http3_cert_compression = Some(spec.into());
        self
    }

    /// Register this record under its name and return the profile that selects it.
    ///
    /// The generated preset table is left as it is. A later [`Profile::find`] of
    /// the same name returns this record. [`ClientBuilder`](crate::ClientBuilder)
    /// overrides then replace single fields on a copy.
    pub fn install(self) -> Result<Profile, String> {
        if self.name.is_empty() {
            return Err("registered target name is empty".to_string());
        }
        if TARGETS.iter().any(|known| *known == self.name) {
            return Err(format!("{} is already a built-in target", self.name));
        }
        let emulation = self.emulation()?;
        let http3 = self.http3_profile()?;
        let http3_status_request = http3.as_ref().map(|_| self.ocsp_stapling.unwrap_or(false));
        let meta = super::StoredMeta {
            family: crate::fingerprint::preset_family(&self.name),
            platform: crate::fingerprint::preset_platform(&self.name),
            ..super::StoredMeta::default()
        };
        super::insert_spec(&self.name, emulation, http3, http3_status_request, meta)
    }

    /// Whether this record carries an HTTP/3 profile.
    ///
    /// The same rule [`Self::install`] applies, so the reply a caller gets
    /// before installing and the record it gets after agree.
    pub fn has_http3(&self) -> bool {
        self.wants_http3()
    }

    fn emulation(&self) -> Result<Emulation, String> {
        let tls = self.tls_options()?;
        let http2 = self.http2_options()?;
        let (headers, order) = self.headers()?;
        let mut builder = Emulation::builder().tls_options(tls);
        if let Some(http2) = http2 {
            builder = builder.http2_options(http2);
        }
        if !headers.is_empty() {
            builder = builder.headers(headers).orig_headers(order);
        }
        Ok(builder.build(wreq::Group::new(self.name.clone())))
    }

    fn tls_options(&self) -> Result<TlsOptions, String> {
        let mut tls = TlsOptions::builder();
        if let Some(list) = &self.cipher_list {
            tls = tls.cipher_list(list.clone());
        }
        // BoringSSL reorders TLS 1.3 ciphers unless this is set, so a supplied
        // cipher list would not be the list the handshake sends.
        match self.preserve_tls13_cipher_list {
            Some(enabled) => tls = tls.preserve_tls13_cipher_list(enabled),
            None if self.cipher_list.is_some() => tls = tls.preserve_tls13_cipher_list(true),
            None => {}
        }
        if let Some(list) = &self.curves {
            tls = tls.curves_list(list.clone());
        }
        if let Some(list) = &self.sigalgs {
            let installed = policy::install_sigalgs(list);
            tls = match policy::sigalg_codes(&installed) {
                Some(codes) => tls.sigalgs_raw(codes),
                // `SSL_CTX_set1_sigalgs_list` silently drops a name it does not
                // know, and an all-unknown list then sends nothing at all — a
                // handshake with no signature algorithms, which is not the
                // record the caller asked for. Reject it here so the mistake
                // surfaces at install time, the same way a fingerprint's
                // `wire_check` rejects it.
                None => return Err(policy::unknown_sigalgs_message(&installed)),
            };
        }
        if let Some(enabled) = self.grease {
            tls = tls.grease_enabled(enabled);
        }
        if let Some(enabled) = self.permute_extensions {
            tls = tls.permute_extensions(enabled);
        }
        if let Some(enabled) = self.session_ticket {
            tls = tls.session_ticket(enabled);
        }
        if let Some(enabled) = self.ech_grease {
            tls = tls.enable_ech_grease(enabled);
        }
        if self.alps == Some(true) {
            tls = tls.alps_protocols([AlpsProtocol::HTTP2]);
        }
        if let Some(enabled) = self.new_alps_codepoint {
            tls = tls.alps_use_new_codepoint(enabled);
        }
        if let Some(spec) = &self.cert_compression {
            tls = tls.certificate_compressors(compress::named_list(spec)?);
        }
        if let Some(spec) = &self.extension_order {
            let types = policy::extension_types(spec)?;
            tls = tls.extension_permutation(types);
        }
        if let Some(limit) = self.record_size_limit {
            tls = tls.record_size_limit(limit);
        }
        if let Some(enabled) = self.signed_cert_timestamps {
            tls = tls.enable_signed_cert_timestamps(enabled);
        }
        if let Some(enabled) = self.ocsp_stapling {
            tls = tls.enable_ocsp_stapling(enabled);
        }
        if let Some(list) = &self.delegated_credentials {
            tls = tls.delegated_credentials(list.clone());
        }
        Ok(tls.build())
    }

    fn http2_options(&self) -> Result<Option<Http2Options>, String> {
        let set = self.http2_settings.is_some()
            || self.http2_pseudo_order.is_some()
            || self.http2_window_update.is_some()
            || self.http2_initial_window_size.is_some()
            || self.http2_streams.is_some()
            || self.http2_no_priority.is_some();
        if !set {
            return Ok(None);
        }
        let mut http2 = Http2Options::builder().build();
        self.http2_settings.as_deref().map_or(Ok(()), |spec| crate::prepare::apply_http2_settings(&mut http2, spec))?;
        if let Some(order) = self.http2_pseudo_order.as_deref() {
            http2.headers_pseudo_order = Some(crate::prepare::pseudo_order(order)?);
        }
        if let Some(size) = self.http2_window_update {
            http2.initial_conn_window_size = size;
        }
        if let Some(size) = self.http2_initial_window_size {
            http2.initial_window_size = size;
        }
        if let Some(streams) = self.http2_streams {
            http2.max_concurrent_streams = Some(streams);
        }
        if let Some(disabled) = self.http2_no_priority {
            http2.no_rfc7540_priorities = Some(disabled);
        }
        Ok(Some(http2))
    }

    fn headers(&self) -> Result<(HeaderMap, OrigHeaderMap), String> {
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

    fn http3_profile(&self) -> Result<Option<Http3Profile>, String> {
        if !self.wants_http3() {
            return Ok(None);
        }
        if let Some(value) = self.initial_packet_number {
            policy::check_initial_packet_number(value)?;
        }
        let ciphers = self
            .http3_ciphers
            .clone()
            .or_else(|| self.cipher_list.clone())
            .ok_or_else(|| "HTTP/3 needs the cipher list the caller supplied".to_string())?;
        let sigalgs = match self.http3_sigalgs.as_deref() {
            Some(list) => policy::install_sigalgs(list),
            None => String::new(),
        };
        let settings: &'static [H3Setting] = match self.http3_settings.as_deref() {
            Some(spec) => Box::leak(policy::http3_settings(spec)?.into_boxed_slice()),
            None => &[],
        };
        let extension_permutation: &'static [ExtensionType] = match self.http3_extension_order.as_deref() {
            Some(spec) => Box::leak(policy::extension_types(spec)?.into_boxed_slice()),
            None => &[],
        };
        let cert_compression: &'static [&'static str] = match self.http3_cert_compression.as_deref() {
            Some(spec) => {
                let names = policy::cert_compression_names(spec)?;
                let leaked: Vec<&'static str> = names.iter().map(|name| leak(name)).collect();
                Box::leak(leaked.into_boxed_slice())
            }
            None => &[],
        };
        let pseudo_order = match self.http3_pseudo_order.as_deref() {
            Some(order) => {
                policy::pseudo_letters(order)?;
                leak(order)
            }
            None => "",
        };
        Ok(Some(Http3Profile {
            grease: self.http3_grease.unwrap_or(false),
            signed_cert_timestamps: self.http3_signed_cert_timestamps.unwrap_or(false),
            session_ticket: self.http3_session_ticket.unwrap_or(false),
            curves: leak(self.http3_curves.as_deref().unwrap_or("")),
            sigalgs: leak(&sigalgs),
            ciphers: leak(&ciphers),
            permute_extensions: self.http3_permute_extensions.unwrap_or(false),
            ech_grease: self.http3_ech_grease.unwrap_or(false),
            new_alps: self.http3_new_alps.unwrap_or(false),
            delegated_credentials: self.http3_delegated_credentials.as_deref().map(leak),
            record_size_limit: self.http3_record_size_limit,
            extension_permutation,
            key_shares: &[],
            cert_compression,
            settings,
            transport_parameters: match self.http3_transport_parameters.as_deref() {
                Some(spec) => leak(spec),
                None => "",
            },
            trust_anchors: None,
            cid_profile: None,
            initial_packet_number: self.initial_packet_number,
            pseudo_order,
            header_order: None,
            headers: &[],
        }))
    }

    fn wants_http3(&self) -> bool {
        self.http3_curves.is_some()
            || self.http3_settings.is_some()
            || self.initial_packet_number.is_some()
            || self.http3_sigalgs.is_some()
            || self.http3_ciphers.is_some()
            || self.http3_transport_parameters.is_some()
            || self.http3_pseudo_order.is_some()
            || self.http3_extension_order.is_some()
            || self.http3_grease.is_some()
            || self.http3_session_ticket.is_some()
            || self.http3_permute_extensions.is_some()
            || self.http3_ech_grease.is_some()
            || self.http3_signed_cert_timestamps.is_some()
            || self.http3_new_alps.is_some()
            || self.http3_delegated_credentials.is_some()
            || self.http3_record_size_limit.is_some()
            || self.http3_cert_compression.is_some()
    }
}

fn leak(text: &str) -> &'static str {
    Box::leak(text.to_string().into_boxed_str())
}

/// Every key [`ProfileSpec::from_json`] reads, in builder order.
///
/// The list is the same one [`ProfileSpec::from_json`]'s unknown-key error
/// prints and the one `rci.h` repeats above `rci_profile_install`, so a
/// binding's document validator and this reader agree on what a field is.
/// The test `every_declared_key_is_a_key_the_reader_reads` holds that: a key
/// added here but never consumed fails before it can reach a header.
pub const SPEC_FIELDS: &[&str] = &[
    "name",
    "cipher_list",
    "curves",
    "sigalgs",
    "grease",
    "permute_extensions",
    "session_ticket",
    "ech_grease",
    "alps",
    "new_alps_codepoint",
    "cert_compression",
    "extension_order",
    "record_size_limit",
    "signed_cert_timestamps",
    "ocsp_stapling",
    "delegated_credentials",
    "preserve_tls13_cipher_list",
    "http2_settings",
    "http2_pseudo_order",
    "http2_window_update",
    "http2_initial_window_size",
    "http2_streams",
    "http2_no_priority",
    "headers",
    "header_order",
    "http3_curves",
    "http3_settings",
    "initial_packet_number",
    "http3_sigalgs",
    "http3_ciphers",
    "http3_transport_parameters",
    "http3_pseudo_order",
    "http3_extension_order",
    "http3_grease",
    "http3_session_ticket",
    "http3_permute_extensions",
    "http3_ech_grease",
    "http3_signed_cert_timestamps",
    "http3_new_alps",
    "http3_delegated_credentials",
    "http3_record_size_limit",
    "http3_cert_compression",
];

impl ProfileSpec {
    /// The record a JSON document describes.
    ///
    /// This is the one mapping a non-Rust caller needs: every builder field is
    /// a key of the same name, so a Chrome version this tree never captured
    /// can be installed from Python, Java or Node without a Rust call site.
    /// An unknown key is an error rather than ignored, because a typo would
    /// otherwise install a record quieter than the caller wrote.
    ///
    /// ```text
    /// {"name":"chrome153","cipher_list":"...","curves":"X25519:P-256",
    ///  "grease":true,"headers":[{"name":"user-agent","value":"..."}]}
    /// ```
    pub fn from_json(document: &str) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_str(document).map_err(|error| format!("profile document is not JSON: {error}"))?;
        let object = value.as_object().ok_or_else(|| "a profile document must be a JSON object".to_string())?;
        for key in object.keys() {
            if !SPEC_FIELDS.contains(&key.as_str()) {
                return Err(format!("unknown profile field {key}; the ones this ABI reads are {SPEC_FIELDS:?}"));
            }
        }
        let name =
            object.get("name").and_then(|value| value.as_str()).ok_or_else(|| "a profile document needs a string `name`".to_string())?;
        let mut spec = ProfileSpec::new(name);
        // One line per builder field: the key, the reader for its JSON type,
        // and the builder method it lands on. The reader is where a wrong type
        // becomes the error that names the key.
        spec = apply(object, "cipher_list", spec, string_of, |spec, value| spec.cipher_list(value))?;
        spec = apply(object, "curves", spec, string_of, |spec, value| spec.curves(value))?;
        spec = apply(object, "sigalgs", spec, string_of, |spec, value| spec.sigalgs(value))?;
        spec = apply(object, "grease", spec, bool_of, |spec, value| spec.grease(value))?;
        spec = apply(object, "permute_extensions", spec, bool_of, |spec, value| {
            spec.permute_extensions(value)
        })?;
        spec = apply(object, "session_ticket", spec, bool_of, |spec, value| spec.session_ticket(value))?;
        spec = apply(object, "ech_grease", spec, bool_of, |spec, value| spec.ech_grease(value))?;
        spec = apply(object, "alps", spec, bool_of, |spec, value| spec.alps(value))?;
        spec = apply(object, "new_alps_codepoint", spec, bool_of, |spec, value| {
            spec.new_alps_codepoint(value)
        })?;
        spec = apply(object, "cert_compression", spec, string_of, |spec, value| {
            spec.cert_compression(value)
        })?;
        spec = apply(object, "extension_order", spec, string_of, |spec, value| {
            spec.extension_order(value)
        })?;
        spec = apply(object, "record_size_limit", spec, u16_of, |spec, value| {
            spec.record_size_limit(value)
        })?;
        spec = apply(object, "signed_cert_timestamps", spec, bool_of, |spec, value| {
            spec.signed_cert_timestamps(value)
        })?;
        spec = apply(object, "ocsp_stapling", spec, bool_of, |spec, value| spec.ocsp_stapling(value))?;
        spec = apply(object, "delegated_credentials", spec, string_of, |spec, value| {
            spec.delegated_credentials(value)
        })?;
        spec = apply(object, "preserve_tls13_cipher_list", spec, bool_of, |spec, value| {
            spec.preserve_tls13_cipher_list(value)
        })?;
        spec = apply(object, "http2_settings", spec, string_of, |spec, value| spec.http2_settings(value))?;
        spec = apply(object, "http2_pseudo_order", spec, string_of, |spec, value| {
            spec.http2_pseudo_order(value)
        })?;
        spec = apply(object, "http2_window_update", spec, u32_of, |spec, value| {
            spec.http2_window_update(value)
        })?;
        spec = apply(object, "http2_initial_window_size", spec, u32_of, |spec, value| {
            spec.http2_initial_window_size(value)
        })?;
        spec = apply(object, "http2_streams", spec, u32_of, |spec, value| spec.http2_streams(value))?;
        spec = apply(object, "http2_no_priority", spec, bool_of, |spec, value| {
            spec.http2_no_priority(value)
        })?;
        for (name, value) in header_fields(object)? {
            spec = spec.header(name, value);
        }
        spec = apply(object, "header_order", spec, string_of, |spec, value| spec.header_order(value))?;
        spec = apply(object, "http3_curves", spec, string_of, |spec, value| spec.http3_curves(value))?;
        spec = apply(object, "http3_settings", spec, string_of, |spec, value| spec.http3_settings(value))?;
        spec = apply(object, "initial_packet_number", spec, i64_of, |spec, value| {
            spec.initial_packet_number(value)
        })?;
        spec = apply(object, "http3_sigalgs", spec, string_of, |spec, value| spec.http3_sigalgs(value))?;
        spec = apply(object, "http3_ciphers", spec, string_of, |spec, value| spec.http3_ciphers(value))?;
        spec = apply(object, "http3_transport_parameters", spec, string_of, |spec, value| {
            spec.http3_transport_parameters(value)
        })?;
        spec = apply(object, "http3_pseudo_order", spec, string_of, |spec, value| {
            spec.http3_pseudo_order(value)
        })?;
        spec = apply(object, "http3_extension_order", spec, string_of, |spec, value| {
            spec.http3_extension_order(value)
        })?;
        spec = apply(object, "http3_grease", spec, bool_of, |spec, value| spec.http3_grease(value))?;
        spec = apply(object, "http3_session_ticket", spec, bool_of, |spec, value| {
            spec.http3_session_ticket(value)
        })?;
        spec = apply(object, "http3_permute_extensions", spec, bool_of, |spec, value| {
            spec.http3_permute_extensions(value)
        })?;
        spec = apply(object, "http3_ech_grease", spec, bool_of, |spec, value| {
            spec.http3_ech_grease(value)
        })?;
        spec = apply(object, "http3_signed_cert_timestamps", spec, bool_of, |spec, value| {
            spec.http3_signed_cert_timestamps(value)
        })?;
        spec = apply(object, "http3_new_alps", spec, bool_of, |spec, value| spec.http3_new_alps(value))?;
        spec = apply(object, "http3_delegated_credentials", spec, string_of, |spec, value| {
            spec.http3_delegated_credentials(value)
        })?;
        spec = apply(object, "http3_record_size_limit", spec, u16_of, |spec, value| {
            spec.http3_record_size_limit(value)
        })?;
        spec = apply(object, "http3_cert_compression", spec, string_of, |spec, value| {
            spec.http3_cert_compression(value)
        })?;
        Ok(spec)
    }
}

/// One key of a profile document, applied through its builder method.
///
/// A key that is absent or `null` leaves the field unset; a key of the wrong
/// JSON type is an error naming the key, which is what keeps the reply honest
/// about a document the caller typo'd.
fn apply<T>(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    spec: ProfileSpec,
    read: fn(&str, &serde_json::Value) -> Result<T, String>,
    build: impl Fn(ProfileSpec, T) -> ProfileSpec,
) -> Result<ProfileSpec, String> {
    let Some(value) = object.get(key).filter(|value| !value.is_null()) else {
        return Ok(spec);
    };
    Ok(build(spec, read(key, value)?))
}

fn string_of(key: &str, value: &serde_json::Value) -> Result<String, String> {
    value.as_str().map(str::to_string).ok_or_else(|| format!("`{key}` must be a string"))
}

fn bool_of(key: &str, value: &serde_json::Value) -> Result<bool, String> {
    value.as_bool().ok_or_else(|| format!("`{key}` must be a boolean"))
}

fn u16_of(key: &str, value: &serde_json::Value) -> Result<u16, String> {
    let number = value.as_u64().ok_or_else(|| format!("`{key}` must be an unsigned integer"))?;
    u16::try_from(number).map_err(|_| format!("`{key}` must fit in 16 bits"))
}

fn u32_of(key: &str, value: &serde_json::Value) -> Result<u32, String> {
    let number = value.as_u64().ok_or_else(|| format!("`{key}` must be an unsigned integer"))?;
    u32::try_from(number).map_err(|_| format!("`{key}` must fit in 32 bits"))
}

fn i64_of(key: &str, value: &serde_json::Value) -> Result<i64, String> {
    value.as_i64().ok_or_else(|| format!("`{key}` must be an integer"))
}

/// Default headers, as `[{"name":"...","value":"..."}, ...]` or the shorter
/// `{"name":"value", ...}` object. An absent key is no headers; an empty
/// array is an empty header list, which is what a caller wrote.
fn header_fields(object: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<(String, String)>, String> {
    let Some(value) = object.get("headers").filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let mut headers = Vec::new();
    if let Some(entries) = value.as_array() {
        for entry in entries {
            let pair = entry.as_object().ok_or_else(|| "each `headers` entry must be an object".to_string())?;
            let name = pair
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "each `headers` entry needs a string `name`".to_string())?;
            let value = pair
                .get("value")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "each `headers` entry needs a string `value`".to_string())?;
            headers.push((name.to_string(), value.to_string()));
        }
        return Ok(headers);
    }
    let pairs = value.as_object().ok_or_else(|| "`headers` must be an array or an object".to_string())?;
    for (name, value) in pairs {
        let text = value.as_str().ok_or_else(|| format!("header `{name}` must be a string"))?;
        headers.push((name.clone(), text.to_string()));
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cipher list BoringSSL accepts (TLS 1.2 suite included).
    const CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";

    fn every_field(name: &str) -> ProfileSpec {
        ProfileSpec::new(name)
            .cipher_list(CIPHERS)
            .curves("X25519:P-256")
            .sigalgs("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256")
            .grease(true)
            .permute_extensions(true)
            .session_ticket(true)
            .ech_grease(true)
            .alps(true)
            .new_alps_codepoint(true)
            .cert_compression("zlib,zstd")
            .extension_order("0-5-10")
            .record_size_limit(16385)
            .signed_cert_timestamps(true)
            .ocsp_stapling(true)
            .delegated_credentials("ecdsa_secp256r1_sha256")
            .preserve_tls13_cipher_list(true)
            .http2_settings("1:8192;2:0;3:7;4:8;5:9;6:10;8:1;9:1")
            .http2_pseudo_order("mpas")
            .http2_window_update(1_000_000)
            .http2_initial_window_size(999)
            .http2_streams(11)
            .http2_no_priority(true)
            .header("x-lab", "1")
            .header_order("x-lab")
            .http3_curves("X25519")
            .http3_settings("1:9;6:3;GREASE")
            .initial_packet_number(17)
            .http3_sigalgs("mldsa44:rsa_pss_rsae_sha256")
            .http3_ciphers(CIPHERS)
            .http3_transport_parameters("1:30000")
            .http3_pseudo_order("m,a,s,p")
            .http3_extension_order("0-5-10")
            .http3_grease(true)
            .http3_session_ticket(true)
            .http3_permute_extensions(true)
            .http3_ech_grease(true)
            .http3_signed_cert_timestamps(true)
            .http3_new_alps(true)
            .http3_delegated_credentials("ecdsa_secp256r1_sha256")
            .http3_record_size_limit(16385)
            .http3_cert_compression("zlib")
    }

    #[test]
    fn every_builder_field_lands_on_the_emulation_and_the_http3_profile() {
        let profile = every_field("lab-spec-every-field").install().unwrap();
        assert_eq!(profile.target(), "lab-spec-every-field");
        // A name outside the preset table infers the generic browser family.
        assert_eq!(profile.family(), "browser");
        // http3("...") is the generated table only, so a spec record is not in it.
        assert!(super::super::http3("lab-spec-every-field").is_none());

        let client = crate::Client::new(profile).unwrap();
        let tls = client.prepared().emulation().tls_options.as_ref().unwrap();
        assert_eq!(tls.curves_list.as_deref(), Some("X25519:P-256"));
        assert_eq!(tls.grease_enabled, Some(true));
        assert_eq!(tls.permute_extensions, Some(true));
        assert!(tls.session_ticket);
        assert!(tls.enable_ech_grease);
        assert!(tls.alps_use_new_codepoint);
        assert!(tls.alps_protocols.is_some());
        assert_eq!(tls.record_size_limit, Some(16385));
        assert!(tls.enable_signed_cert_timestamps);
        assert!(tls.enable_ocsp_stapling);
        assert_eq!(tls.delegated_credentials.as_deref(), Some("ecdsa_secp256r1_sha256"));
        assert_eq!(tls.sigalgs_raw.as_deref(), Some(&[0x0403u16, 0x0804][..]));
        let compressors = tls.certificate_compressors.as_ref().unwrap();
        assert_eq!(compressors.len(), 2);
        assert_eq!(tls.extension_permutation.as_ref().unwrap().len(), 3);

        let http2 = client.prepared().emulation().http2_options.as_ref().unwrap();
        assert_eq!(http2.header_table_size, Some(8192));
        assert_eq!(http2.initial_window_size, 999);
        assert_eq!(http2.initial_conn_window_size, 1_000_000);
        assert_eq!(http2.max_concurrent_streams, Some(11));
        assert_eq!(http2.no_rfc7540_priorities, Some(true));
        // `PseudoOrder` appends the pseudo ids the spec left unnamed.
        assert!(client.prepared().pseudo_order().unwrap().len() >= 4);
        assert_eq!(client.prepared().regular_headers(), &[("x-lab".to_string(), "1".to_string())][..]);

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let endpoint = runtime.block_on(async { client.http3_endpoint().unwrap() });
        let quic = endpoint.quic_tls();
        assert_eq!(quic.curves, "X25519");
        assert_eq!(quic.ciphers, CIPHERS);
        assert_eq!(quic.sigalgs_codes.as_deref(), Some(&[0x0904u16, 0x0804][..]));
        assert_eq!(quic.extension_permutation.len(), 3);
        assert!(quic.grease);
        assert!(quic.session_ticket);
        assert!(quic.permute_extensions);
        assert!(quic.ech_grease);
        assert!(quic.signed_cert_timestamps);
        assert!(quic.alps && quic.new_alps);
        assert!(quic.status_request, "ocsp_stapling defaults true here");
        assert_eq!(quic.record_size_limit, Some(16385));
        assert_eq!(quic.delegated_credentials.as_deref(), Some("ecdsa_secp256r1_sha256"));
        assert_eq!(quic.cert_compression, vec!["zlib".to_string()]);
        assert_eq!(endpoint.initial_packet_number(), Some(17));
        assert!(endpoint.transport_parameters().contains("30000"));
        assert_eq!(endpoint.profile().pseudo_order, "m,a,s,p");
        assert_eq!(
            endpoint.settings_for_send(),
            &[H3Setting::Value(1, 9), H3Setting::Value(6, 3), H3Setting::Grease]
        );
    }

    #[test]
    fn a_signature_name_without_a_code_point_is_rejected_at_install() {
        // BoringSSL's `SSL_CTX_set1_sigalgs_list` silently drops a name it
        // cannot resolve, so an unchecked list would install fine and send a
        // shorter list (or none at all) on the wire. The install must fail the
        // same way a fingerprint's `wire_check` does.
        let error = ProfileSpec::new("lab-spec-bad-sig")
            .cipher_list(CIPHERS)
            .sigalgs("ecdsa_secp256r1_sha256:not_a_real_sigalg")
            .install()
            .expect_err("an unknown signature algorithm is rejected");
        assert!(error.contains("not_a_real_sigalg"), "{error}");
        // A list of names BoringSSL does know still installs.
        assert!(ProfileSpec::new("lab-spec-good-sig").cipher_list(CIPHERS).sigalgs("ecdsa_secp256r1_sha256").install().is_ok());
    }

    #[test]
    fn installing_a_built_in_shape_is_rejected_without_a_name() {
        assert!(ProfileSpec::new("").install().is_err());
        assert!(ProfileSpec::new("chrome150").install().is_err());
        // Installed twice, the second install is an error.
        let first = ProfileSpec::new("lab-spec-twice").cipher_list(CIPHERS).header("x", "1").install().unwrap();
        assert_eq!(first.name(), "lab-spec-twice");
        assert!(ProfileSpec::new("lab-spec-twice").cipher_list(CIPHERS).install().is_err());
    }

    #[test]
    fn a_spec_without_a_cipher_reaches_the_handshake_unset() {
        let profile = ProfileSpec::new("lab-spec-bare").install().unwrap();
        let client = crate::Client::new(profile).unwrap();
        let tls = client.prepared().emulation().tls_options.as_ref().unwrap();
        assert!(tls.cipher_list.is_none());
        assert!(tls.curves_list.is_none());
        assert!(tls.sigalgs_list.is_none());
        assert_eq!(tls.grease_enabled, None);
        assert_eq!(tls.permute_extensions, None);
        assert!(client.prepared().http3().is_none());
    }

    #[test]
    fn http3_needs_a_cipher_and_a_packet_number_in_range() {
        // A spec that asks for HTTP/3 without a cipher list cannot build.
        assert!(ProfileSpec::new("lab-spec-no-cipher").http3_curves("X25519").install().is_err());
        // A packet number outside the accepted range is an error.
        assert!(ProfileSpec::new("lab-spec-bad-pn").cipher_list(CIPHERS).initial_packet_number(-2).install().is_err());
        // A bad HTTP/3 setting list is rejected.
        assert!(ProfileSpec::new("lab-spec-bad-settings").cipher_list(CIPHERS).http3_settings("1:x").install().is_err());
        // A bad pseudo-header order is rejected.
        assert!(ProfileSpec::new("lab-spec-bad-order").cipher_list(CIPHERS).http3_pseudo_order("zz").install().is_err());
        // A bad extension order is rejected.
        assert!(ProfileSpec::new("lab-spec-bad-ext").cipher_list(CIPHERS).extension_order("0-x").install().is_err());
        // A bad certificate compression is rejected.
        assert!(ProfileSpec::new("lab-spec-bad-compression").cipher_list(CIPHERS).cert_compression("lzma").install().is_err());
    }

    #[test]
    fn a_bad_header_name_or_value_is_an_install_error() {
        assert!(ProfileSpec::new("lab-spec-bad-header").cipher_list(CIPHERS).header("bad name", "1").install().is_err());
    }

    #[test]
    fn http3_ciphers_fall_back_to_the_tcp_cipher_list() {
        // Binding the endpoint needs a tokio runtime, so the work runs on its
        // own current-thread runtime like an application would.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let profile = ProfileSpec::new("lab-spec-fallback-ciphers").cipher_list(CIPHERS).http3_curves("X25519").install().unwrap();
        let client = crate::Client::new(profile).unwrap();
        let endpoint = runtime.block_on(async { client.http3_endpoint().unwrap() });
        assert_eq!(endpoint.quic_tls().ciphers, CIPHERS);
    }

    #[test]
    fn an_empty_sigalgs_list_becomes_an_empty_install() {
        let profile = ProfileSpec::new("lab-spec-empty-sigalgs").cipher_list(CIPHERS).sigalgs("").install().unwrap();
        let client = crate::Client::new(profile).unwrap();
        let tls = client.prepared().emulation().tls_options.as_ref().unwrap();
        // An empty list is a name list with no entries, which the transport
        // installs as an empty raw list.
        assert_eq!(tls.sigalgs_raw.as_deref(), Some(&[][..]));
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;

    const CIPHERS: &str = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256";

    #[test]
    fn an_http2_setting_list_that_cannot_be_parsed_is_an_install_error() {
        // `http2_settings` with a token that has no value fails inside
        // `apply_http2_settings`, which is reached through `http2_options`.
        assert!(ProfileSpec::new("lab-spec-empty-http2-settings").cipher_list(CIPHERS).http2_settings("").install().is_err());
    }
}

#[cfg(test)]
mod json_tests {
    use super::*;

    const CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";

    fn every_field_document(name: &str) -> String {
        format!(
            r#"{{"name":"{name}",
            "cipher_list":"{CIPHERS}",
            "curves":"X25519:P-256",
            "sigalgs":"ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256",
            "grease":true,"permute_extensions":true,"session_ticket":true,"ech_grease":true,
            "alps":true,"new_alps_codepoint":true,
            "cert_compression":"zlib,zstd","extension_order":"0-5-10",
            "record_size_limit":16385,"signed_cert_timestamps":true,"ocsp_stapling":true,
            "delegated_credentials":"ecdsa_secp256r1_sha256","preserve_tls13_cipher_list":true,
            "http2_settings":"1:8192;2:0;3:7;4:8;5:9;6:10;8:1;9:1",
            "http2_pseudo_order":"mpas","http2_window_update":1000000,
            "http2_initial_window_size":999,"http2_streams":11,"http2_no_priority":true,
            "headers":[{{"name":"x-lab","value":"1"}}],"header_order":"x-lab",
            "http3_curves":"X25519","http3_settings":"1:9;6:3;GREASE",
            "initial_packet_number":17,"http3_sigalgs":"mldsa44:rsa_pss_rsae_sha256",
            "http3_ciphers":"{CIPHERS}","http3_transport_parameters":"1:30000",
            "http3_pseudo_order":"m,a,s,p","http3_extension_order":"0-5-10",
            "http3_grease":true,"http3_session_ticket":true,"http3_permute_extensions":true,
            "http3_ech_grease":true,"http3_signed_cert_timestamps":true,"http3_new_alps":true,
            "http3_delegated_credentials":"ecdsa_secp256r1_sha256",
            "http3_record_size_limit":16385,"http3_cert_compression":"zlib"}}"#
        )
    }

    #[test]
    fn a_json_document_reaches_every_builder_field() {
        let spec = ProfileSpec::from_json(&every_field_document("lab-json-every-field")).expect("the document parses");
        // The same spec the builder chain in `tests` makes, so every field is
        // compared against a record this crate already proves lands on the wire.
        let profile = spec.install().expect("a full document installs");
        assert_eq!(profile.target(), "lab-json-every-field");
        assert_eq!(profile.family(), "browser");
        let client = crate::Client::new(profile).expect("the record builds a client");
        let tls = client.prepared().emulation().tls_options.as_ref().unwrap();
        assert_eq!(tls.curves_list.as_deref(), Some("X25519:P-256"));
        assert_eq!(tls.grease_enabled, Some(true));
        assert!(tls.session_ticket);
        assert!(tls.enable_ech_grease);
        // HTTP/3: the document set HTTP/3 fields, so an endpoint exists.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let endpoint = runtime.block_on(async { client.http3_endpoint().expect("an HTTP/3 record has an endpoint") });
        assert_eq!(endpoint.quic_tls().ciphers, CIPHERS);
        assert!(client.prepared().headers_for(true).iter().any(|(name, value)| name == "x-lab" && value == "1"));
    }

    /// `SPEC_FIELDS` is what `rci.h` lists and what the unknown-key error
    /// prints, so it cannot drift from what the reader consumes: every key in
    /// it must be read (`[]` is the wrong JSON type for all but `headers`,
    /// so each read key answers with an error naming it), and the list holds
    /// no duplicate.
    #[test]
    fn every_declared_key_is_a_key_the_reader_reads() {
        let mut declared: Vec<&str> = SPEC_FIELDS.to_vec();
        declared.sort_unstable();
        declared.dedup();
        assert_eq!(declared.len(), SPEC_FIELDS.len(), "SPEC_FIELDS holds a duplicate: {SPEC_FIELDS:?}");
        for key in SPEC_FIELDS.iter().copied().filter(|key| *key != "name") {
            let document = if key == "headers" {
                r#"{"name":"lab-json-declared","headers":[{"name":"x-a"}]}"#.to_string()
            } else {
                format!(r#"{{"name":"lab-json-declared","{key}":[]}}"#)
            };
            let error = ProfileSpec::from_json(&document).expect_err("a wrongly typed field is an error");
            assert!(error.contains(key), "`{key}` is declared but not read: {error}");
        }
    }

    #[test]
    fn an_object_headers_form_is_the_same_as_the_array() {
        let array = ProfileSpec::from_json(
            r#"{"name":"lab-json-headers-array","headers":[{"name":"x-a","value":"1"},{"name":"x-b","value":"2"}]}"#,
        )
        .expect("the array form parses");
        let object = ProfileSpec::from_json(r#"{"name":"lab-json-headers-object","headers":{"x-a":"1","x-b":"2"}}"#)
            .expect("the object form parses");
        // Both reach the same header list; install them under their own names
        // so the order is what each document wrote.
        let a = array.install().expect("the array record installs");
        let b = object.install().expect("the object record installs");
        let headers_a = crate::Client::new(a).unwrap().prepared().headers_for(false);
        let headers_b = crate::Client::new(b).unwrap().prepared().headers_for(false);
        for (name, value) in [("x-a", "1"), ("x-b", "2")] {
            assert!(headers_a.iter().any(|(n, v)| n == name && v == value), "{name}: {headers_a:?}");
            assert!(headers_b.iter().any(|(n, v)| n == name && v == value), "{name}: {headers_b:?}");
        }
    }

    #[test]
    fn an_unknown_key_is_an_error_rather_than_ignored() {
        let error = ProfileSpec::from_json(r#"{"name":"lab-json-typo","cipher_lsit":"x"}"#).unwrap_err();
        assert!(error.contains("unknown profile field cipher_lsit"), "{error}");
    }

    #[test]
    fn a_missing_name_or_a_wrong_type_is_an_error() {
        assert!(ProfileSpec::from_json("{}").unwrap_err().contains("string `name`"));
        assert!(ProfileSpec::from_json("[]").unwrap_err().contains("JSON object"));
        assert!(ProfileSpec::from_json("not json").unwrap_err().contains("not JSON"));
        let error = ProfileSpec::from_json(r#"{"name":"lab-json-type","cipher_list":7}"#).unwrap_err();
        assert!(error.contains("`cipher_list` must be a string"), "{error}");
        let error = ProfileSpec::from_json(r#"{"name":"lab-json-type","grease":"yes"}"#).unwrap_err();
        assert!(error.contains("`grease` must be a boolean"), "{error}");
        let error = ProfileSpec::from_json(r#"{"name":"lab-json-type","record_size_limit":70000}"#).unwrap_err();
        assert!(error.contains("`record_size_limit` must fit in 16 bits"), "{error}");
        let error = ProfileSpec::from_json(r#"{"name":"lab-json-type","headers":[{"name":"x"}]}"#).unwrap_err();
        assert!(error.contains("`value`"), "{error}");
        let error = ProfileSpec::from_json(r#"{"name":"lab-json-type","headers":[{"value":"v"}]}"#).unwrap_err();
        assert!(error.contains("string `name`"), "{error}");
    }

    #[test]
    fn a_spec_reports_whether_it_wants_http3() {
        // `has_http3` is the pre-install answer; it must agree with `install`
        // on every spec, so a record with any HTTP/3 field answers true and
        // one without answers false.
        let plain = ProfileSpec::new("lab-spec-no-http3").cipher_list(CIPHERS);
        assert!(!plain.has_http3());
        let plain = plain.install().unwrap();
        assert!(!plain.has_http3(), "the installed record agrees");
        let quic = ProfileSpec::new("lab-spec-http3").cipher_list(CIPHERS).http3_curves("X25519");
        assert!(quic.has_http3());
    }

    #[test]
    fn a_null_field_is_unset_not_an_error() {
        let spec =
            ProfileSpec::from_json(r#"{"name":"lab-json-null","grease":null,"cipher_list":null}"#).expect("a null field reads as unset");
        spec.install().expect("a record with no cipher list installs");
    }

    #[test]
    fn a_built_in_name_is_refused_at_install() {
        let error = ProfileSpec::from_json(r#"{"name":"chrome150","cipher_list":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}"#)
            .expect("the document parses")
            .install()
            .unwrap_err();
        assert!(error.contains("already a built-in target"), "{error}");
    }
}
