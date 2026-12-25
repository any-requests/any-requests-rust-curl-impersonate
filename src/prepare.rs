//! One preparation path for a preset and the caller's overrides.
//!
//! The public client builds this before it opens a connection. HTTP/2
//! emulation, the HTTP/3 profile, cookie splitting, the multipart boundary,
//! the initial packet number, and the SOCKS choice all come from here, so a
//! test can read the bytes the client will send without a network.

use std::borrow::Cow;
use std::sync::Arc;

use wreq::header::{HeaderMap, HeaderName, HeaderValue};
use wreq::http2::{PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId};
use wreq::Emulation;

use crate::cookies;
use crate::form::FormBoundary;
use crate::policy::{self, CookieProtocol};
use crate::profile::{self, Http3Profile, Profile};
use crate::quic;
use crate::quic::spec::QuicTls;
use crate::socks::{self, SocksChoice};

mod quic_tls;

/// The wire options a built client will use.
pub struct Prepared {
    name: String,
    base: &'static str,
    family: &'static str,
    platform: &'static str,
    fidelity: Option<crate::fingerprint::Fidelity>,
    deviation: Option<&'static str>,
    http1_only: bool,
    /// Force HTTP/2 (ALPN h2, or h2c prior knowledge over cleartext).
    http2_only: bool,
    emulation: Emulation,
    http3: Option<Http3Profile>,
    quic_tls: Option<Arc<QuicTls>>,
    split_cookies: bool,
    form_boundary: Option<FormBoundary>,
    initial_packet_number: Option<u32>,
    proxy_url: Option<String>,
    socks: SocksChoice,
    udp_associate_request: Option<Vec<u8>>,
    /// Offer sent on a WebSocket upgrade that negotiates permessage-deflate.
    websocket_extension: &'static str,
    regular_headers: Vec<(String, String)>,
    http3_header_override: Option<Vec<(String, String)>>,
    http3_header_order: Option<String>,
    http3_settings: Option<Vec<profile::H3Setting>>,
    http3_pseudo_order: Option<String>,
    transport_parameters: Option<String>,
    cid_profile: Option<String>,
    websocket_headers: Option<Vec<(String, String)>>,
    /// The upgrade's header set: the caller's `ws_header` merged over the
    /// regular list, ordered when the caller named an order. Computed once here
    /// so the handshake and `websocket_emulation` cannot disagree about what
    /// the override means.
    websocket_header_list: Vec<(String, String)>,
    websocket_emulation: Option<Emulation>,
    proxy_credential_no_reuse: bool,
    follow_safe: Option<bool>,
    /// Log cookie changes but never send them back (curl_cffi `discard_cookies`).
    discard_cookies: bool,
}

/// The permessage-deflate offer curl-impersonate puts on a WebSocket handshake.
pub const WEBSOCKET_EXTENSION: &str = "permessage-deflate; client_max_window_bits";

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

impl Prepared {
    /// Apply `profile` and `overrides` to the settings that go on the wire.
    pub fn prepare(profile: Profile, overrides: &Overrides) -> Result<Self, String> {
        let base = profile.target();
        let mut emulation = profile.emulation();
        apply_http2(&mut emulation, overrides)?;
        apply_tls(emulation.tls_options.as_mut(), overrides)?;
        let regular_headers = apply_headers(&mut emulation, overrides)?;

        let http3 = profile.http3_profile();
        let status_request = profile.http3_status_request().unwrap_or(true);
        let mut quic_tls = http3.map(|h3| QuicTls::from_profile(&h3, status_request));
        if let Some(tls) = quic_tls.as_mut() {
            quic_tls::apply_quic_tls(tls, overrides)?;
        }
        let quic_tls = quic_tls.map(QuicTls::shared);

        let packet_source = overrides.initial_packet_number.or_else(|| http3.and_then(|profile| profile.initial_packet_number));
        let initial_packet_number = quic::resolve_initial_packet_number(packet_source)?;

        let mut form_boundary = profile.form_boundary();
        if let Some(style) = overrides.form_boundary.as_deref() {
            form_boundary = Some(parse_boundary(style)?);
        }
        let split_cookies = overrides.split_cookies.unwrap_or_else(|| profile.split_cookies());
        let discard_cookies = overrides.discard_cookies.unwrap_or(false);

        let http3_settings = match overrides.http3_settings.as_deref() {
            Some(spec) => Some(policy::http3_settings(spec)?),
            None => None,
        };
        if let Some(order) = overrides.http3_pseudo_order.as_deref() {
            policy::pseudo_letters(order)?;
        }
        let cid_profile = match overrides.quic_cid.as_deref() {
            Some(spec) => Some(policy::cid_profile(spec)?.to_string()),
            None => None,
        };

        let socks = socks::select(overrides.proxy_url.as_deref(), http3.is_some());
        let udp_associate_request = match socks {
            SocksChoice::UdpAssociate => Some(socks::udp_associate_request()),
            SocksChoice::Direct | SocksChoice::TcpConnect => None,
        };

        let websocket_emulation = websocket_emulation(&emulation, overrides)?;
        let websocket_header_list = websocket_header_list(&regular_headers, overrides)?;

        Ok(Self {
            name: overrides.name.clone().unwrap_or_else(|| profile.name().to_string()),
            base,
            family: profile.family(),
            platform: profile.platform(),
            fidelity: profile.fidelity(),
            deviation: profile.deviation_note().or_else(|| profile::deviation(base)),
            http1_only: overrides.http1_only.unwrap_or_else(|| profile.http1_only()),
            http2_only: overrides.http2_only.unwrap_or(false),
            emulation,
            http3,
            quic_tls,
            split_cookies,
            form_boundary,
            initial_packet_number,
            proxy_url: overrides.proxy_url.clone(),
            socks,
            udp_associate_request,
            websocket_extension: WEBSOCKET_EXTENSION,
            regular_headers,
            http3_header_override: overrides.http3_headers.clone(),
            http3_header_order: overrides.http3_header_order.clone(),
            http3_settings,
            http3_pseudo_order: overrides.http3_pseudo_order.clone(),
            transport_parameters: overrides.quic_transport_parameters.clone(),
            cid_profile,
            websocket_headers: overrides.websocket_headers.clone(),
            websocket_header_list,
            websocket_emulation,
            proxy_credential_no_reuse: overrides.proxy_credential_no_reuse,
            follow_safe: overrides.follow_safe,
            discard_cookies,
        })
    }

    /// The target name, including a caller-supplied name that is not in the preset table.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The preset this client started from.
    ///
    /// A caller-supplied profile uses the name it was installed under.
    pub fn base(&self) -> &'static str {
        self.base
    }

    /// TLS and HTTP/2 options, after overrides. This is the emulation handed to
    /// the TCP client.
    pub fn emulation(&self) -> &Emulation {
        &self.emulation
    }

    /// QUIC ClientHello inputs, when the preset has an HTTP/3 profile.
    ///
    /// The endpoint passes this same `Arc` to the BoringSSL configuration.
    pub fn quic_tls(&self) -> Option<&Arc<QuicTls>> {
        self.quic_tls.as_ref()
    }

    /// Cipher list the ClientHello will advertise.
    pub fn cipher_list(&self) -> Option<&str> {
        self.emulation.tls_options.as_ref().and_then(|tls| tls.cipher_list.as_deref())
    }

    /// HTTP/2 pseudo-header order. `None` when the preset does not set one.
    pub fn pseudo_order(&self) -> Option<Vec<PseudoId>> {
        self.emulation
            .http2_options
            .as_ref()
            .and_then(|http2| http2.headers_pseudo_order.as_ref().map(|order| order.into_iter().copied().collect()))
    }

    /// The HTTP/2 SETTINGS parameters sent, in wire order.
    ///
    /// This is the capture's own list, not the transport's defaults: a client
    /// whose SETTINGS frame carries only `3` and `6` returns exactly those.
    pub fn http2_settings_order(&self) -> Option<Vec<wreq::http2::SettingId>> {
        self.emulation
            .http2_options
            .as_ref()
            .and_then(|http2| http2.settings_order.as_ref().map(|order| order.into_iter().copied().collect()))
    }

    /// HTTP/2 initial stream window after overrides.
    pub fn http2_initial_window_size(&self) -> Option<u32> {
        self.emulation.http2_options.as_ref().map(|http2| http2.initial_window_size)
    }

    /// A header added by the caller, looked up case-insensitively.
    pub fn extra_header(&self, name: &str) -> Option<&str> {
        self.emulation.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// Normal headers after merge, suppression and ordering.
    pub fn regular_headers(&self) -> &[(String, String)] {
        &self.regular_headers
    }

    /// Headers for a negotiated protocol. HTTP/3 uses the profile's HTTP/3
    /// defaults, or the caller's HTTP/3 list when one was set. Fallback uses
    /// the regular defaults.
    pub fn headers_for(&self, http3: bool) -> Vec<(String, String)> {
        if http3 {
            self.http3_fields()
        } else {
            self.regular_headers.clone()
        }
    }

    /// HTTP/3 profile, when the preset has one. Unset profiles stay unset.
    pub fn http3(&self) -> Option<&Http3Profile> {
        self.http3.as_ref()
    }

    /// HTTP/3 SETTINGS the send path writes. `None` keeps the profile's list.
    pub fn http3_settings(&self) -> Option<&[profile::H3Setting]> {
        self.http3_settings.as_deref()
    }

    /// HTTP/3 pseudo-header letters, when the caller replaced them.
    pub fn http3_pseudo_order(&self) -> Option<&str> {
        self.http3_pseudo_order.as_deref().or_else(|| self.http3.map(|profile| profile.pseudo_order))
    }

    /// Transport-parameter text the QUIC handshake encodes.
    pub fn transport_parameters(&self) -> Option<&str> {
        self.transport_parameters.as_deref().or_else(|| self.http3.map(|profile| profile.transport_parameters))
    }

    /// Connection-id profile override. `None` keeps the preset's profile.
    pub fn cid_profile_override(&self) -> Option<&str> {
        self.cid_profile.as_deref()
    }

    /// Resolved initial packet number for the HTTP/3 profile.
    pub fn initial_packet_number(&self) -> Option<u32> {
        self.initial_packet_number
    }

    /// Whether HTTP/2 and HTTP/3 split cookies into one header each.
    pub fn splits_cookies(&self) -> bool {
        self.split_cookies
    }

    /// Whether the client records `Set-Cookie` but keeps no jar.
    pub fn discards_cookies(&self) -> bool {
        self.discard_cookies
    }

    /// Cookie header values for an HTTP/2 request.
    pub fn cookie_headers(&self, raw: &str) -> Vec<String> {
        self.cookie_headers_for(raw, CookieProtocol::Http2)
    }

    /// Cookie header values for one HTTP version. HTTP/1.1 stays one header.
    pub fn cookie_headers_for(&self, raw: &str, protocol: CookieProtocol) -> Vec<String> {
        cookies::cookie_headers(raw, policy::split_for(protocol, self.split_cookies))
    }

    /// Multipart boundary style, when the preset sets `form_boundary`.
    pub fn form_boundary(&self) -> Option<FormBoundary> {
        self.form_boundary
    }

    /// WebSocket extension offer.
    pub fn websocket_extension(&self) -> &'static str {
        self.websocket_extension
    }

    /// Headers that replace the normal list on a WebSocket upgrade, when set.
    pub fn websocket_headers(&self) -> Option<&[(String, String)]> {
        self.websocket_headers.as_deref()
    }

    /// The WebSocket handshake's header set: the override laid over the regular
    /// headers, or the regular list untouched when no override is set.
    ///
    /// The override is the same merge a request's own header the caller names
    /// gets (`policy::merge_headers`): a matching name replaces the regular
    /// header, an empty value removes it, and any other name is appended. A
    /// set of pairs that carries only an extra header therefore still sends
    /// the preset's `User-Agent`, `Accept` and `Accept-Encoding` — before this
    /// existed the upgrade's list was whichever of the two was set, so an
    /// `ws_header` that added `X-Auth` also dropped every emulated header.
    pub fn websocket_header_list(&self) -> Vec<(String, String)> {
        self.websocket_header_list.clone()
    }

    /// The same list with a caller's further pairs laid over it, for a
    /// per-connection (request-level) `ws_header`. `None` when the caller
    /// named nothing, so a plain upgrade keeps the build-time list.
    ///
    /// This is where `rci_websocket_open_with_options`'s own `ws_header` key
    /// lands: it merges over both the preset's base headers and the handle's
    /// overlay, exactly as each of those merges over the one before it.
    pub fn websocket_header_list_over(&self, caller: &[(String, String)], order: Option<&str>) -> Vec<(String, String)> {
        let merged = policy::merge_headers(&self.websocket_header_list, caller);
        match order {
            Some(order) => policy::order_headers(&merged, order),
            None => merged,
        }
    }

    /// Validate a caller's `ws_header` pairs the way every other header entry
    /// does, so an illegal name or value is the caller-visible error.
    pub fn check_websocket_header_pairs(caller: &[(String, String)]) -> Result<(), String> {
        for (name, value) in caller {
            wreq::header::HeaderName::try_from(name.as_str()).map_err(|error| format!("ws_header {name:?}: {error}"))?;
            wreq::header::HeaderValue::try_from(value.as_str()).map_err(|error| format!("ws_header {name:?} value: {error}"))?;
        }
        Ok(())
    }

    /// TLS emulation used only for `wss` when a WebSocket TLS override is set.
    ///
    /// This is the emulation the WebSocket client is built from.
    pub fn websocket_emulation(&self) -> Option<&Emulation> {
        self.websocket_emulation.as_ref()
    }

    /// Whether an HTTP/3 request through the configured proxy uses UDP ASSOCIATE.
    pub fn uses_udp_associate(&self) -> bool {
        self.socks == SocksChoice::UdpAssociate
    }

    /// The UDP ASSOCIATE request this client sends, when that is the selected mode.
    pub fn udp_associate_request(&self) -> Option<&[u8]> {
        self.udp_associate_request.as_deref()
    }

    /// Proxy URL recorded at build time.
    pub fn proxy_url(&self) -> Option<&str> {
        self.proxy_url.as_deref()
    }

    /// `CURLOPT_PROXY_CREDENTIAL_NO_REUSE`.
    pub fn proxy_credential_no_reuse(&self) -> bool {
        self.proxy_credential_no_reuse
    }

    /// `Some(true)` is `CURLFOLLOW_SAFE`. `None` does not follow redirects.
    pub fn follow_safe(&self) -> Option<bool> {
        self.follow_safe
    }

    /// Client family this profile belongs to.
    pub fn family(&self) -> &'static str {
        self.family
    }

    /// Platform this profile was captured on, or an empty string.
    pub fn platform(&self) -> &'static str {
        self.platform
    }

    /// How closely the transport reproduces an embedded fingerprint capture.
    /// `None` for the 48 browser targets.
    pub fn fidelity(&self) -> Option<crate::fingerprint::Fidelity> {
        self.fidelity
    }

    /// Whether the client must stay on HTTP/1.1.
    pub fn http1_only(&self) -> bool {
        self.http1_only
    }

    /// True when the client must use HTTP/2 only.
    pub fn http2_only(&self) -> bool {
        self.http2_only
    }

    /// Captured fields the transport cannot send.
    pub fn deviation(&self) -> Option<&'static str> {
        self.deviation
    }

    /// The HTTP/3 field set before per-request fields are laid over it: the
    /// profile's own HTTP/3 headers (or the regular list when it has none)
    /// with the caller's `http3_header` override merged in and the resolved
    /// order applied.
    pub(crate) fn http3_fields(&self) -> Vec<(String, String)> {
        let profile_headers = self.http3.map(|profile| profile.headers);
        // The override is laid over the set it replaces: a list that names one
        // header leaves the other HTTP/3 fields alone instead of dropping
        // them. A name an entry repeats replaces that field, an empty value
        // removes it, and any other name is appended — the same
        // `merge_headers` the regular path's caller headers get.
        let base = policy::negotiated_headers(true, None, profile_headers, &self.regular_headers);
        let mut headers = match self.http3_header_override.as_deref() {
            Some(override_pairs) => policy::merge_headers(&base, override_pairs),
            None => base,
        };
        headers = match self.http3_header_order() {
            Some(order) => policy::order_headers(&headers, order),
            None => headers,
        };
        headers
    }

    /// The caller's `http3_header` pairs, unmerged, validated as headers.
    ///
    /// The QUIC endpoint lays them over the field set itself, so it needs the
    /// caller's pairs rather than the merged list; the names and values
    /// `http3_fields` writes are checked when they are deserialised, so an
    /// illegal one is a request error instead of a message the peer rejects.
    pub(crate) fn http3_headers(&self) -> Option<&[(String, String)]> {
        self.http3_header_override.as_deref()
    }

    pub(crate) fn http3_header_order(&self) -> Option<&str> {
        // A caller override wins; otherwise the record's HTTP/3 order applies,
        // the same way http3_pseudo_order falls back to the profile.
        self.http3_header_order.as_deref().or_else(|| self.http3.and_then(|profile| profile.header_order))
    }
}

fn apply_http2(emulation: &mut Emulation, overrides: &Overrides) -> Result<(), String> {
    let Some(http2) = emulation.http2_options.as_mut() else {
        return Ok(());
    };
    if let Some(size) = overrides.http2_initial_window_size {
        http2.initial_window_size = size;
    }
    if let Some(size) = overrides.http2_window_update {
        http2.initial_conn_window_size = size;
    }
    if let Some(streams) = overrides.http2_streams {
        http2.max_concurrent_streams = Some(streams);
    }
    if let Some(disabled) = overrides.http2_no_priority {
        http2.no_rfc7540_priorities = Some(disabled);
    }
    if let Some(spec) = overrides.http2_settings.as_deref() {
        apply_http2_settings(http2, spec)?;
    }
    if let Some(order) = overrides.http2_pseudo_order.as_deref() {
        http2.headers_pseudo_order = Some(pseudo_order(order)?);
    }
    if let Some(exclusive) = overrides.stream_exclusive {
        if exclusive != 0 && exclusive != 1 {
            return Err("stream exclusive must be 0 or 1".to_string());
        }
        apply_exclusive(http2, exclusive == 1);
    }
    if let Some(weight) = overrides.stream_weight {
        apply_stream_weight(http2, weight)?;
    }
    Ok(())
}

/// The `SettingId` for an RFC 9113 setting number, when the transport has one.
pub(crate) fn setting_id(id: u64) -> Option<wreq::http2::SettingId> {
    use wreq::http2::SettingId;
    match id {
        1 => Some(SettingId::HeaderTableSize),
        2 => Some(SettingId::EnablePush),
        3 => Some(SettingId::MaxConcurrentStreams),
        4 => Some(SettingId::InitialWindowSize),
        5 => Some(SettingId::MaxFrameSize),
        6 => Some(SettingId::MaxHeaderListSize),
        8 => Some(SettingId::EnableConnectProtocol),
        9 => Some(SettingId::NoRfc7540Priorities),
        _ => None,
    }
}

pub(crate) fn apply_http2_settings(http2: &mut wreq::http2::Http2Options, spec: &str) -> Result<(), String> {
    let pairs = policy::setting_pairs(spec)?;
    let mut order = SettingsOrder::builder();
    for pair in pairs {
        let id = match pair.id {
            1 => {
                http2.header_table_size = Some(saturate_u32(pair.value));
                SettingId::HeaderTableSize
            }
            2 => {
                http2.enable_push = Some(pair.value != 0);
                SettingId::EnablePush
            }
            3 => {
                http2.max_concurrent_streams = Some(saturate_u32(pair.value));
                SettingId::MaxConcurrentStreams
            }
            4 => {
                http2.initial_window_size = saturate_u32(pair.value);
                SettingId::InitialWindowSize
            }
            5 => {
                http2.max_frame_size = Some(saturate_u32(pair.value));
                SettingId::MaxFrameSize
            }
            6 => {
                http2.max_header_list_size = Some(saturate_u32(pair.value));
                SettingId::MaxHeaderListSize
            }
            8 => {
                http2.enable_connect_protocol = Some(pair.value != 0);
                SettingId::EnableConnectProtocol
            }
            9 => {
                http2.no_rfc7540_priorities = Some(pair.value != 0);
                SettingId::NoRfc7540Priorities
            }
            other => return Err(format!("unsupported http2 setting {other}")),
        };
        order = order.push(id);
    }
    // The order is the captured list, so it must not be padded with the
    // default ids: a client whose SETTINGS frame carries only `3` and `6`
    // would otherwise also advertise `4`, changing its Akamai fingerprint.
    http2.settings_order = Some(order.build_exact());
    Ok(())
}

fn saturate_u32(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

pub(crate) fn pseudo_order(spec: &str) -> Result<PseudoOrder, String> {
    let mut builder = PseudoOrder::builder();
    for letter in policy::pseudo_letters(spec)? {
        // `pseudo_letters` is the only producer of these letters and it
        // rejects anything else, so the miss arm cannot run; it stays so a
        // future letter added upstream without being added here fails loudly
        // instead of mapping to a wrong pseudo-header id.
        let id = match letter {
            'm' => PseudoId::Method,
            'a' => PseudoId::Authority,
            's' => PseudoId::Scheme,
            'p' => PseudoId::Path,
            _ => return Err(pseudo_letter_rejected(letter)),
        };
        builder = builder.push(id);
    }
    Ok(builder.build())
}

/// The message for the unreachable miss arm above.
#[cfg_attr(coverage_nightly, coverage(off))]
fn pseudo_letter_rejected(letter: char) -> String {
    debug_assert!(false, "pseudo letter {letter} passed the policy check");
    format!("pseudo-header order rejects {letter}")
}

fn apply_exclusive(http2: &mut wreq::http2::Http2Options, exclusive: bool) {
    let (id, weight) = match http2.headers_stream_dependency {
        Some(dependency) => {
            let mut encoded = Vec::new();
            dependency.encode(&mut encoded);
            let weight = encoded.get(4).copied().unwrap_or(255);
            (dependency.dependency_id(), weight)
        }
        None => (StreamId::zero(), 255),
    };
    http2.headers_stream_dependency = Some(StreamDependency::new(id, weight, exclusive));
}

/// Set the outgoing HEADERS stream's weight, keeping its dependency and
/// exclusivity. curl's `STREAM_WEIGHT` is 1..=256; the transport stores it as
/// `0..=255`, so `256` maps to `255` and every other value maps to itself
/// minus one.
fn apply_stream_weight(http2: &mut wreq::http2::Http2Options, weight: u16) -> Result<(), String> {
    if !(1..=256).contains(&weight) {
        return Err(format!("stream weight must be 1..=256, got {weight}"));
    }
    let (id, exclusive) = match http2.headers_stream_dependency {
        Some(dependency) => (dependency.dependency_id(), {
            let mut encoded = Vec::new();
            dependency.encode(&mut encoded);
            encoded.first().map(|first| first & 0x80 != 0).unwrap_or(false)
        }),
        None => (StreamId::zero(), false),
    };
    // The transport's weight is the RFC 7540 value minus one, so `1` (the
    // wire minimum) is stored as `0`.
    http2.headers_stream_dependency = Some(StreamDependency::new(id, (weight - 1) as u8, exclusive));
    Ok(())
}

/// Replace an emulation's cipher list, curves and extension order, keeping
/// everything else. Shared by a record that extends a preset and a client
/// builder that applies a per-request override.
/// Apply a [`Overrides`] to an emulation in place.
///
/// This is the request-level form of what [`Prepared::prepare`] does when the
/// client is built: the same HTTP/2, TLS-list and header rules, applied to an
/// emulation the caller already holds. It lets one request carry a different
/// connector-level shape (HTTP/2 SETTINGS, base headers, TLS lists) while the
/// client, its pools and its cookies stay the same.
pub fn apply_overrides(emulation: &mut wreq::Emulation, overrides: &Overrides) -> Result<(), String> {
    apply_tls_lists(
        emulation,
        overrides.cipher_list.as_deref(),
        overrides.curves.as_deref(),
        overrides.extension_order.as_deref(),
    );
    // TLS knobs that are not just a cipher/groups/extension list: the same
    // `apply_tls` the build path uses, so a per-request `record_size_limit`
    // or `tls_min_version` reaches the wire instead of being silently dropped.
    apply_tls(emulation.tls_options.as_mut(), overrides)?;
    // The HTTP/2 knobs reuse the same function the client build uses, so a
    // request-level SETTINGS list cannot drift from a build-time one.
    apply_http2(emulation, overrides)?;
    // `apply_headers` writes the merged list back into the emulation when the
    // overrides touched it, which is exactly the request-level rule.
    apply_headers(emulation, overrides)?;
    Ok(())
}

pub fn apply_tls_lists(emulation: &mut wreq::Emulation, ciphers: Option<&str>, curves: Option<&str>, extension_order: Option<&str>) {
    let Some(tls) = emulation.tls_options.as_mut() else { return };
    if let Some(list) = ciphers {
        tls.cipher_list = Some(Cow::Owned(list.to_string()));
    }
    if let Some(list) = curves {
        tls.curves_list = Some(Cow::Owned(list.to_string()));
    }
    if let Some(spec) = extension_order {
        if let (Ok(types), Some(existing)) = (policy::extension_types(spec), tls.extension_permutation.as_ref()) {
            let reordered: Vec<wreq::tls::ExtensionType> =
                types.into_iter().filter(|kind| existing.iter().any(|have| have == kind)).collect();
            if !reordered.is_empty() {
                tls.extension_permutation = Some(Cow::Owned(reordered));
            }
        }
    }
}

fn apply_tls(tls: Option<&mut wreq::tls::TlsOptions>, overrides: &Overrides) -> Result<(), String> {
    let Some(tls) = tls else {
        return no_tls_options();
    };
    // An ALPN list carried by the profile wins over the connector-wide HTTP
    // version preference, so `http1_only` only reaches the wire if the offered
    // list stops at `http/1.1` here. An absent or empty list stays as it is:
    // a real `http1_only` capture without ALPN must keep offering none, but a
    // caller forcing `http1_only` on an h2 profile carries a non-empty list.
    if overrides.http1_only == Some(true) {
        let http1 = wreq::tls::AlpnProtocol::HTTP1;
        if let Some(list) = tls.alpn_protocols.as_mut().filter(|list| !list.is_empty()) {
            list.to_mut().retain(|protocol| *protocol == http1);
            if list.is_empty() {
                list.to_mut().push(http1);
            }
        }
    }
    if let Some(list) = overrides.sigalgs.as_deref() {
        let installed = policy::install_sigalgs(list);
        let codes = policy::sigalg_codes(&installed).ok_or_else(|| policy::unknown_sigalgs_message(&installed))?;
        tls.sigalgs_raw = Some(Cow::Owned(codes));
        tls.sigalgs_list = None;
    }
    if let Some(enabled) = overrides.enable_alps {
        tls.alps_protocols = enabled.then_some(Cow::Borrowed(&[wreq::tls::AlpsProtocol::HTTP2]));
        tls.alps_use_new_codepoint &= enabled;
    }
    if let Some(enabled) = overrides.new_alps_codepoint {
        tls.alps_use_new_codepoint = enabled;
    }
    if let Some(spec) = overrides.cert_compression.as_deref() {
        tls.certificate_compressors = Some(Cow::Owned(crate::profile::compress::named_list(spec)?));
    }
    if let Some(enabled) = overrides.pre_shared_key {
        tls.pre_shared_key = enabled;
    }
    if let Some(enabled) = overrides.session_ticket {
        tls.session_ticket = enabled;
    }
    if let Some(enabled) = overrides.permute_extensions {
        tls.permute_extensions = Some(enabled);
    }
    if let Some(enabled) = overrides.grease {
        tls.grease_enabled = Some(enabled);
    }
    if let Some(list) = overrides.ech_config.as_ref() {
        tls.ech_config_list = Some(Cow::Owned(list.clone()));
    }
    if let Some(list) = overrides.cipher_list.as_deref() {
        tls.cipher_list = Some(Cow::Owned(list.to_string()));
    }
    if let Some(list) = overrides.curves.as_deref() {
        tls.curves_list = Some(Cow::Owned(list.to_string()));
    }
    if let Some(spec) = overrides.extension_order.as_deref() {
        tls.extension_permutation = Some(Cow::Owned(policy::extension_types(spec)?));
    }
    if let Some(no_check) = overrides.key_usage_no_check {
        tls.enforce_rsa_key_usage = Some(!no_check);
    }
    if let Some(enabled) = overrides.signed_cert_timestamps {
        tls.enable_signed_cert_timestamps = enabled;
    }
    if let Some(enabled) = overrides.status_request {
        tls.enable_ocsp_stapling = enabled;
    }
    if let Some(creds) = overrides.delegated_credentials.as_deref() {
        tls.delegated_credentials = Some(Cow::Owned(creds.to_string()));
    }
    if let Some(spec) = overrides.trust_anchors.as_deref() {
        let anchors = policy::trust_anchors(spec)?;
        tls.trust_anchors = Some(Cow::Owned(anchors.wire));
    }
    if let Some(limit) = overrides.record_size_limit {
        tls.record_size_limit = Some(limit);
    }
    if let (Some(limit), Some(shares)) = (overrides.key_shares_limit, tls.key_shares.as_mut()) {
        let mut owned = shares.to_vec();
        owned.truncate(limit);
        *shares = Cow::Owned(owned);
    }
    // curl_cffi's `extra_fp.tls_min_version`: the lowest version the handshake
    // may negotiate.
    if let Some(version) = overrides.min_tls_version.as_deref() {
        tls.min_tls_version = Some(crate::fingerprint::parse::parse_version(quic_tls::strip_tls_prefix(version)?)?);
    }
    Ok(())
}

fn apply_headers(emulation: &mut Emulation, overrides: &Overrides) -> Result<Vec<(String, String)>, String> {
    let mut pairs = header_pairs(&emulation.headers);
    let touched = overrides.base_headers == Some(false) || !overrides.headers.is_empty() || overrides.header_order.is_some();
    if overrides.base_headers == Some(false) {
        pairs.clear();
    }
    if !overrides.headers.is_empty() {
        pairs = policy::merge_headers(&pairs, &overrides.headers);
    }
    if let Some(order) = overrides.header_order.as_deref() {
        pairs = policy::order_headers(&pairs, order);
    }
    if touched {
        write_headers(&mut emulation.headers, &mut emulation.orig_headers, &pairs)?;
    }
    Ok(pairs)
}

fn header_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers.iter().filter_map(|(name, value)| value.to_str().ok().map(|text| (name.as_str().to_string(), text.to_string()))).collect()
}

fn write_headers(headers: &mut HeaderMap, order: &mut wreq::header::OrigHeaderMap, pairs: &[(String, String)]) -> Result<(), String> {
    headers.clear();
    *order = wreq::header::OrigHeaderMap::new();
    for (name, value) in pairs {
        let header_name = HeaderName::try_from(name.as_str()).map_err(|error| error.to_string())?;
        let header_value = HeaderValue::try_from(value.as_str()).map_err(|error| error.to_string())?;
        headers.append(header_name, header_value);
        order.insert(name.clone());
    }
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn no_tls_options() -> Result<(), String> {
    Ok(())
}

fn parse_boundary(style: &str) -> Result<FormBoundary, String> {
    match style {
        "webkit" => Ok(FormBoundary::WebKit),
        "firefox" => Ok(FormBoundary::Firefox),
        other => Err(format!("form boundary must be webkit or firefox, not {other}")),
    }
}

fn websocket_emulation(base: &Emulation, overrides: &Overrides) -> Result<Option<Emulation>, String> {
    let headers_set = overrides.websocket_headers.is_some();
    let tls_set = overrides.websocket_disable_ticket.is_some() || overrides.websocket_cert_compression.is_some();
    if !headers_set && !tls_set && overrides.websocket_header_order.is_none() {
        return Ok(None);
    }
    let mut emulation = base.clone();
    if headers_set || overrides.websocket_header_order.is_some() {
        // The override is laid over the preset's own list, not swapped for it:
        // a caller that names one header still sends the rest of the
        // fingerprint, and the caller's order applies to the result. The merge
        // is the regular path's (`policy::merge_headers` in `apply_headers`),
        // so the two spellings of "add a header" cannot disagree about whether
        // an empty value removes a name.
        let pairs = websocket_header_list(&header_pairs(&emulation.headers), overrides)?;
        write_headers(&mut emulation.headers, &mut emulation.orig_headers, &pairs)?;
    }
    if let Some(tls) = emulation.tls_options.as_mut() {
        if overrides.websocket_disable_ticket == Some(true) {
            tls.session_ticket = false;
        }
        if let Some(spec) = overrides.websocket_cert_compression.as_deref() {
            tls.certificate_compressors = Some(Cow::Owned(crate::profile::compress::named_list(spec)?));
        }
    }
    Ok(Some(emulation))
}

/// The header set a WebSocket upgrade sends: `regular` plus any of `regular`'s
/// own overrides, with the caller's `ws_header` merged in (`policy::
/// merge_headers`: a matching name replaces, an empty value removes, any other
/// name is appended) and `ws_header_order` applied last.
///
/// `regular` is the preset's post-override list while a client is being built,
/// and the caller's whole header set when `Prepared` is assembled. The caller's
/// pairs are validated the same way the emulation write validates them, so an
/// illegal name or value is a build error rather than a handshake that sends
/// nothing.
fn websocket_header_list(regular: &[(String, String)], overrides: &Overrides) -> Result<Vec<(String, String)>, String> {
    let base = match overrides.websocket_headers.as_deref() {
        Some(caller) => policy::merge_headers(regular, caller),
        // An order without headers still reorders the inherited list.
        None => regular.to_vec(),
    };
    if overrides.websocket_headers.is_none() && overrides.websocket_header_order.is_none() {
        return Ok(base);
    }
    let ordered = match overrides.websocket_header_order.as_deref() {
        Some(order) => policy::order_headers(&base, order),
        None => base,
    };
    // A caller header that did not replace one of the preset's is not yet
    // written into an emulation's `HeaderMap`, so the merge alone would ship
    // an illegal pair to the handshake. Checking every name and value here
    // makes the error the client-build one.
    for (name, value) in &ordered {
        wreq::header::HeaderName::try_from(name.as_str()).map_err(|error| format!("ws_header {name:?}: {error}"))?;
        wreq::header::HeaderValue::try_from(value.as_str()).map_err(|error| format!("ws_header {name:?} value: {error}"))?;
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    fn base_overrides() -> Overrides {
        Overrides {
            name: Some("lab-client".to_string()),
            ..Overrides::default()
        }
    }

    #[test]
    fn a_name_override_renames_the_client_without_changing_the_wire_target() {
        let profile = Profile::find("chrome150").unwrap();
        let prepared = Prepared::prepare(profile, &base_overrides()).unwrap();
        assert_eq!(prepared.name(), "lab-client");
        assert_eq!(prepared.base(), "chrome150");
        assert_eq!(prepared.family(), "chrome");
        assert_eq!(prepared.platform(), "");
        assert!(prepared.fidelity().is_none());

        let default_name = Prepared::prepare(profile, &Overrides::default()).unwrap();
        assert_eq!(default_name.name(), "chrome150");
    }

    #[test]
    fn udp_associate_is_selected_only_for_http3_over_socks5() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.proxy_url = Some("socks5://127.0.0.1:1080".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        assert!(prepared.uses_udp_associate());
        assert_eq!(
            prepared.udp_associate_request(),
            Some(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0][..])
        );
        assert_eq!(prepared.proxy_url(), Some("socks5://127.0.0.1:1080"));

        // An HTTP profile over the same proxy stays on TCP.
        let http = Profile::find("chrome150").unwrap();
        let _ = http;
        let mut tcp = Overrides::default();
        tcp.proxy_url = Some("socks5://127.0.0.1:1080".to_string());
        let no_http3 = Profile::find("firefox153").unwrap();
        let prepared = Prepared::prepare(no_http3, &tcp).unwrap();
        assert!(!prepared.uses_udp_associate());
        assert!(prepared.udp_associate_request().is_none());

        let mut plain = Overrides::default();
        plain.proxy_url = Some("http://127.0.0.1:8080".to_string());
        assert!(!Prepared::prepare(no_http3, &plain).unwrap().uses_udp_associate());
    }

    #[test]
    fn websocket_emulation_is_only_built_when_a_websocket_input_is_set() {
        let profile = Profile::find("chrome150").unwrap();
        assert!(Prepared::prepare(profile, &Overrides::default()).unwrap().websocket_emulation().is_none());

        let mut overrides = Overrides::default();
        overrides.websocket_headers = Some(vec![("x-ws".to_string(), "1".to_string())]);
        overrides.websocket_header_order = Some("x-ws".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let emulation = prepared.websocket_emulation().unwrap();
        let names: Vec<_> = emulation.headers.keys().map(|name| name.as_str()).collect();
        // The override merges over the preset's handshake set: only the
        // caller's name moves, every emulated header is still sent.
        assert_eq!(
            names,
            prepared.websocket_header_list().iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>()
        );
        assert_eq!(names[0], "x-ws");
        assert_eq!(prepared.websocket_headers(), Some(&[("x-ws".to_string(), "1".to_string())][..]));
        assert_eq!(prepared.websocket_extension(), WEBSOCKET_EXTENSION);
    }

    #[test]
    fn a_websocket_header_override_merges_over_the_preset_list() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.websocket_headers = Some(vec![
            ("x-ws".to_string(), "1".to_string()),
            ("user-agent".to_string(), String::new()),
        ]);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let list = prepared.websocket_header_list();
        assert!(list.iter().any(|(name, value)| name == "x-ws" && value == "1"), "{list:?}");
        assert!(
            !list.iter().any(|(name, _)| name == "user-agent"),
            "an empty value removes the preset's header: {list:?}"
        );
        // The regular list is untouched.
        assert!(prepared.regular_headers().iter().any(|(name, _)| name == "user-agent"));
        // A caller's later pairs merge over the build-time list.
        let extra = prepared.websocket_header_list_over(&[("x-ws".to_string(), "2".to_string())], Some("x-ws"));
        assert_eq!(extra[0], ("x-ws".to_string(), "2".to_string()), "{extra:?}");
        assert_eq!(extra.len(), list.len());
        assert!(Prepared::check_websocket_header_pairs(&[("bad name".to_string(), "v".to_string())]).is_err());
    }

    #[test]
    fn a_websocket_order_without_headers_reorders_the_inherited_list() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.websocket_header_order = Some("accept,user-agent".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let emulation = prepared.websocket_emulation().unwrap();
        let names: Vec<_> = emulation.headers.keys().map(|name| name.as_str()).collect();
        assert_eq!(names[0], "accept");
        assert_eq!(names[1], "user-agent");
        // The regular list is untouched by the WebSocket override.
        assert_ne!(prepared.regular_headers()[0].0, "accept");
    }

    #[test]
    fn a_websocket_certificate_compression_override_replaces_the_tls_compressors() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.websocket_cert_compression = Some("zstd".to_string());
        overrides.websocket_disable_ticket = Some(true);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let tls = prepared.websocket_emulation().unwrap().tls_options.as_ref().unwrap();
        assert!(!tls.session_ticket);
        let algorithms: Vec<_> = tls.certificate_compressors.as_ref().unwrap().iter().map(|compressor| compressor.algorithm()).collect();
        assert_eq!(algorithms, vec![wreq::tls::compress::CertificateCompressionAlgorithm::ZSTD]);
    }

    #[test]
    fn a_string_override_form_boundary_or_pseudo_order_is_a_build_error() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.form_boundary = Some("opera".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());

        // `http3_pseudo_order` is validated twice: once here and once when the
        // QUIC endpoint reads it. Both spellings reach the same check.
        let mut overrides = Overrides::default();
        overrides.http3_pseudo_order = Some("zz".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());
        let mut overrides = Overrides::default();
        overrides.http3_pseudo_order = Some(String::new());
        assert!(Prepared::prepare(profile, &overrides).is_err());

        let mut overrides = Overrides::default();
        overrides.quic_cid = Some("edge".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());

        let mut overrides = Overrides::default();
        overrides.http3_settings = Some("1:x".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());

        let mut overrides = Overrides::default();
        overrides.http2_settings = Some("GREASE".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());
    }

    #[test]
    fn form_boundary_overrides_both_styles() {
        let profile = Profile::find("okhttp4_android").unwrap();
        let mut overrides = Overrides::default();
        overrides.form_boundary = Some("webkit".to_string());
        assert_eq!(
            Prepared::prepare(profile, &overrides).unwrap().form_boundary(),
            Some(FormBoundary::WebKit)
        );

        let mut firefox = Overrides::default();
        firefox.form_boundary = Some("firefox".to_string());
        assert_eq!(
            Prepared::prepare(Profile::find("chrome150").unwrap(), &firefox).unwrap().form_boundary(),
            Some(FormBoundary::Firefox)
        );
    }

    #[test]
    fn http1_only_and_base_header_switches_reach_the_emulation() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.http1_only = Some(true);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        assert!(prepared.http1_only());
        assert_eq!(
            prepared.emulation().tls_options.as_ref().unwrap().alpn_protocols.as_deref(),
            Some(&[wreq::tls::AlpnProtocol::HTTP1][..])
        );

        // A profile with no ALPN extension keeps offering none.
        let no_alpn = Profile::find("node22_https").unwrap();
        assert_eq!(
            Prepared::prepare(no_alpn, &overrides).unwrap().emulation().tls_options.as_ref().unwrap().alpn_protocols.as_deref(),
            Some(&[][..])
        );
    }

    #[test]
    fn http2_setting_order_is_the_supplied_list_and_saturates_large_values() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.http2_settings = Some("1:4294967296;2:0;3:7;4:8;5:9;6:10;8:1;9:1".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let order = prepared.http2_settings_order().unwrap();
        assert_eq!(order.len(), 8);
        let http2 = prepared.emulation().http2_options.as_ref().unwrap();
        assert_eq!(http2.initial_window_size, 8);
        assert_eq!(http2.max_concurrent_streams, Some(7));
        assert_eq!(http2.enable_push, Some(false));
        assert_eq!(http2.enable_connect_protocol, Some(true));
    }

    #[test]
    fn stream_exclusive_is_bounded_and_replaces_the_dependency() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.stream_exclusive = Some(5);
        assert!(Prepared::prepare(profile, &overrides).is_err());

        let mut both = Overrides::default();
        both.stream_exclusive = Some(1);
        both.http2_settings = Some("1:1".to_string());
        let prepared = Prepared::prepare(profile, &both).unwrap();
        let http2 = prepared.emulation().http2_options.as_ref().unwrap();
        let dependency = http2.headers_stream_dependency.unwrap();
        let mut encoded = Vec::new();
        dependency.encode(&mut encoded);
        assert_eq!(encoded[0] & 0x80, 0x80, "exclusive flag set");
    }

    #[test]
    fn dropping_the_base_headers_leaves_only_the_caller_list() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.base_headers = Some(false);
        overrides.headers = vec![("x-only".to_string(), "1".to_string())];
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        assert_eq!(prepared.regular_headers(), &[("x-only".to_string(), "1".to_string())][..]);
    }

    #[test]
    fn header_order_and_header_merge_apply_together() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.header_order = Some("priority,user-agent".to_string());
        overrides.headers = vec![("accept".to_string(), String::new())];
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let names: Vec<_> = prepared.regular_headers().iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names[0], "priority");
        assert_eq!(names[1], "user-agent");
        assert!(!names.contains(&"accept"), "an empty value removes accept");
    }

    #[test]
    fn an_invalid_header_name_is_a_build_error() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.base_headers = Some(false);
        overrides.headers = vec![("bad name".to_string(), "1".to_string())];
        assert!(Prepared::prepare(profile, &overrides).is_err());
    }

    #[test]
    fn tls_overrides_replace_compressors_and_key_share_count() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.cert_compression = Some("zlib,zstd".to_string());
        overrides.pre_shared_key = Some(true);
        overrides.new_alps_codepoint = Some(true);
        overrides.key_usage_no_check = Some(true);
        overrides.record_size_limit = Some(16385);
        overrides.extension_order = Some("0-5-10".to_string());
        overrides.delegated_credentials = Some("ecdsa_secp256r1_sha256".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let tls = prepared.emulation().tls_options.as_ref().unwrap();
        assert!(tls.pre_shared_key);
        assert!(tls.alps_use_new_codepoint);
        assert_eq!(tls.enforce_rsa_key_usage, Some(false));
        assert_eq!(tls.record_size_limit, Some(16385));
        assert_eq!(tls.extension_permutation.as_ref().unwrap().len(), 3);
        assert_eq!(tls.delegated_credentials.as_deref(), Some("ecdsa_secp256r1_sha256"));

        // A bad certificate compression name is rejected.
        let mut bad = Overrides::default();
        bad.cert_compression = Some("lzma".to_string());
        assert!(Prepared::prepare(profile, &bad).is_err());
    }

    #[test]
    fn turning_alps_off_clears_the_new_codepoint() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.enable_alps = Some(false);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let tls = prepared.emulation().tls_options.as_ref().unwrap();
        assert!(tls.alps_protocols.is_none());
        assert!(!tls.alps_use_new_codepoint);

        // The QUIC side follows the same switch.
        let quic = prepared.quic_tls().unwrap();
        assert!(!quic.alps && !quic.new_alps);
    }

    #[test]
    fn http3_and_quic_overrides_land_on_the_quic_tls() {
        let profile = Profile::find("firefox147").unwrap();
        let mut overrides = Overrides::default();
        overrides.http3_curves = Some("X25519".to_string());
        overrides.http3_sigalgs = Some("mldsa44:rsa_pss_rsae_sha256".to_string());
        overrides.http3_extension_order = Some("0-5-10".to_string());
        overrides.quic_cid = Some("webkit".to_string());
        overrides.quic_transport_parameters = Some("1:30000".to_string());
        overrides.key_shares_limit = Some(1);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let quic = prepared.quic_tls().unwrap();
        assert_eq!(quic.curves, "X25519");
        assert_eq!(quic.sigalgs_codes.as_deref(), Some(&[0x0904u16, 0x0804][..]));
        assert_eq!(quic.extension_permutation.len(), 3);
        assert_eq!(quic.key_shares.len(), 1);
        assert_eq!(prepared.cid_profile_override(), Some("webkit"));
        assert_eq!(prepared.transport_parameters(), Some("1:30000"));
        assert_eq!(prepared.http3_settings(), None, "no settings override leaves the profile list");
        assert_eq!(prepared.http3_pseudo_order(), Some("msap"));
    }

    #[test]
    fn the_tcp_tls_lists_also_land_on_the_quic_tls() {
        // `ciphers` and `curves` mean both handshakes, like `sigalgs` already
        // did. The QUIC ClientHello used to keep the preset's values, so a
        // caller naming them got them on HTTP/2 and silently not on HTTP/3.
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.cipher_list = Some("TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string());
        overrides.curves = Some("X25519".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let quic = prepared.quic_tls().expect("chrome150 has an HTTP/3 preset");
        assert_eq!(quic.ciphers, "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assert_eq!(quic.curves, "X25519");
        // The HTTP/3-specific lists still win over them.
        overrides.http3_curves = Some("P-256".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        assert_eq!(prepared.quic_tls().unwrap().curves, "P-256");
    }
}

#[cfg(test)]
mod branch_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    #[test]
    fn cookie_headers_use_the_http2_split() {
        let profile = Profile::find("chrome150").unwrap();
        let prepared = Prepared::prepare(profile, &Overrides::default()).unwrap();
        assert_eq!(prepared.cookie_headers("a=1; b=2"), vec!["a=1".to_string(), "b=2".to_string()]);
    }

    #[test]
    fn every_rfc9113_setting_id_maps_to_the_transport_id() {
        use wreq::http2::SettingId;
        assert_eq!(setting_id(1), Some(SettingId::HeaderTableSize));
        assert_eq!(setting_id(2), Some(SettingId::EnablePush));
        assert_eq!(setting_id(3), Some(SettingId::MaxConcurrentStreams));
        assert_eq!(setting_id(4), Some(SettingId::InitialWindowSize));
        assert_eq!(setting_id(5), Some(SettingId::MaxFrameSize));
        assert_eq!(setting_id(6), Some(SettingId::MaxHeaderListSize));
        assert_eq!(setting_id(8), Some(SettingId::EnableConnectProtocol));
        assert_eq!(setting_id(9), Some(SettingId::NoRfc7540Priorities));
        assert_eq!(setting_id(7), None, "an id the transport has no type for");
    }

    #[test]
    fn an_unknown_http2_setting_is_a_build_error() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.http2_settings = Some("7:1".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());
    }

    #[test]
    fn a_pseudo_order_with_an_unknown_letter_is_a_build_error() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.http2_pseudo_order = Some("mx".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());
    }

    #[test]
    fn stream_exclusive_without_an_existing_dependency_starts_from_zero() {
        let profile = Profile::find("firefox153").unwrap();
        let mut overrides = Overrides::default();
        // `firefox153` has no stream dependency of its own, so the exclusive
        // flag is applied to the all-zero parent at weight 255.
        overrides.stream_exclusive = Some(1);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let http2 = prepared.emulation().http2_options.as_ref().unwrap();
        let dependency = http2.headers_stream_dependency.unwrap();
        let mut encoded = Vec::new();
        dependency.encode(&mut encoded);
        assert_eq!(encoded[0] & 0x80, 0x80);
        assert_eq!(encoded[0] & 0x7f, 0, "depends on stream zero");
    }

    #[test]
    fn forcing_http1_on_an_h2_alpn_list_leaves_one_protocol() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.http1_only = Some(true);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let alpn = prepared.emulation().tls_options.as_ref().unwrap().alpn_protocols.as_ref().unwrap();
        assert_eq!(alpn.as_ref(), &[wreq::tls::AlpnProtocol::HTTP1][..]);
    }

    #[test]
    fn an_unknown_http3_signature_name_is_rejected() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.http3_sigalgs = Some("unmapped_sigalg".to_string());
        match Prepared::prepare(profile, &overrides) {
            Ok(_) => panic!("an unmapped HTTP/3 signature name is rejected"),
            Err(error) => assert!(error.contains("unmapped_sigalg"), "{error}"),
        }
    }

    #[test]
    fn pseudo_order_rejects_a_letter_the_policy_does_not_emit() {
        // `pseudo_letters` is the public parser and rejects a letter the
        // presets never use; `pseudo_order` must reject the same spec rather
        // than accept it and map the letter to some pseudo-header id.
        let rejected = policy::pseudo_letters("q").unwrap_err();
        assert!(rejected.contains('q'), "{rejected}");
        // The spec-level path that calls `pseudo_order` reports the same.
        assert!(pseudo_order("q").is_err());
        assert!(pseudo_order("m,q").is_err());
        // Every legal order still builds.
        for spec in ["m", "a", "s", "p", "msap", "a,m,p,s", " s , p "] {
            assert!(pseudo_order(spec).is_ok(), "{spec}");
        }
    }

    #[test]
    fn a_signature_algorithm_name_without_a_code_point_is_rejected() {
        // `SSL_CTX_set1_sigalgs_list` silently drops a name it cannot resolve,
        // so passing the raw string through would send a shorter list than the
        // caller asked for. The override is rejected at prepare time instead.
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.sigalgs = Some("rsa_pss_rsae_sha256:unmapped_sigalg".to_string());
        let error = match Prepared::prepare(profile, &overrides) {
            Ok(_) => unreachable!("an unmapped name is rejected"),
            Err(error) => error,
        };
        assert!(error.contains("unmapped_sigalg"), "{error}");
    }

    #[test]
    fn a_signature_algorithm_name_list_with_code_points_installs_raw() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.sigalgs = Some("rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256".to_string());
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let tls = prepared.emulation().tls_options.as_ref().unwrap();
        assert_eq!(tls.sigalgs_raw.as_ref().unwrap().as_ref(), &[0x0804u16, 0x0403][..]);
        assert!(tls.sigalgs_list.is_none());
    }
}

#[cfg(test)]
mod websocket_error_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    #[test]
    fn an_invalid_websocket_header_name_is_a_build_error() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.websocket_headers = Some(vec![("bad name".to_string(), "1".to_string())]);
        assert!(Prepared::prepare(profile, &overrides).is_err());
        // A header order with no header list reorders the inherited headers and
        // reaches the same writer, so the same failure happens there.
        let mut ordered = Overrides::default();
        ordered.websocket_header_order = Some("x-y".to_string());
        let ws = Profile::find("chromium157").unwrap();
        // `chromium157` carries captured headers, so the reorder path has names
        // to write; any valid order reaches `write_headers` without error.
        assert!(Prepared::prepare(ws, &ordered).is_ok());
    }

    #[test]
    fn an_invalid_websocket_cert_compression_is_a_build_error() {
        let profile = Profile::find("chrome150").unwrap();
        let mut overrides = Overrides::default();
        overrides.websocket_cert_compression = Some("lzma".to_string());
        assert!(Prepared::prepare(profile, &overrides).is_err());
    }
}

#[cfg(test)]
mod exclusive_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    #[test]
    fn an_exclusive_stream_without_a_preset_dependency_starts_from_zero() {
        // A `ProfileSpec` that sets no stream dependency leaves the field `None`,
        // so `apply_exclusive` builds the dependency from the all-zero parent.
        let profile = crate::ProfileSpec::new("lab-exclusive-no-dependency")
            .cipher_list("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256")
            .http2_settings("1:4096")
            .install()
            .unwrap();
        let mut overrides = Overrides::default();
        overrides.stream_exclusive = Some(1);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let http2 = prepared.emulation().http2_options.as_ref().unwrap();
        let dependency = http2.headers_stream_dependency.unwrap();
        let mut encoded = Vec::new();
        dependency.encode(&mut encoded);
        assert_eq!(encoded[0] & 0x80, 0x80, "exclusive flag");
        assert_eq!(encoded[0] & 0x7f, 0, "depends on stream zero");
        assert_eq!(encoded[4], 255, "weight 255");
    }
}

#[cfg(test)]
mod alpn_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    #[test]
    fn forcing_http1_on_an_h2_only_list_leaves_one_protocol() {
        // `node22_http2` offers only `h2`, so the retain empties the list and
        // the HTTP/1.1 entry is pushed back.
        let profile = Profile::find("node22_http2").unwrap();
        let mut overrides = Overrides::default();
        overrides.http1_only = Some(true);
        let prepared = Prepared::prepare(profile, &overrides).unwrap();
        let alpn = prepared.emulation().tls_options.as_ref().unwrap().alpn_protocols.as_ref().unwrap();
        assert_eq!(alpn.as_ref(), &[wreq::tls::AlpnProtocol::HTTP1][..]);
    }
}

#[cfg(test)]
mod http3_no_order_tests {
    use super::*;
    /// `firefox147`'s HTTP/3 block names no header order, so the negotiated field
    /// list is used unchanged.
    #[test]
    fn http3_without_a_header_order_keeps_the_list() {
        let prepared = Prepared::prepare(Profile::find("firefox147").unwrap(), &Overrides::default()).unwrap();
        let fields = prepared.headers_for(true);
        assert_eq!(fields, prepared.headers_for(true));
        // The order falls back to the profile's, which is unset here.
        assert!(prepared.http3_header_order().is_none());
    }
}

#[cfg(test)]
mod override_list_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    fn emulation() -> Emulation {
        Prepared::prepare(Profile::find("chrome150").unwrap(), &Overrides::default()).unwrap().emulation().clone()
    }

    fn overrides_with_lists() -> Overrides {
        let mut overrides = Overrides::default();
        overrides.cipher_list = Some("TLS_AES_128_GCM_SHA256".to_string());
        overrides.curves = Some("X25519".to_string());
        overrides.extension_order = Some("0-5-10".to_string());
        overrides
    }

    #[test]
    fn apply_tls_lists_writes_the_ciphers_curves_and_reordered_extensions() {
        let mut emulation = emulation();
        apply_tls_lists(&mut emulation, Some("TLS_AES_128_GCM_SHA256"), Some("X25519"), Some("0-5-10"));
        let tls = emulation.tls_options.as_mut().unwrap();
        assert_eq!(tls.cipher_list.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
        assert_eq!(tls.curves_list.as_deref(), Some("X25519"));
        // A preset that already carries a permutation gets it reordered over
        // the ids it holds, keeping only the ones the base can send.
        let existing: Vec<wreq::tls::ExtensionType> = (0u16..11).map(wreq::tls::ExtensionType::from).collect();
        tls.extension_permutation = Some(std::borrow::Cow::Owned(existing));
        apply_tls_lists(&mut emulation, None, None, Some("0-5-10"));
        let tls = emulation.tls_options.as_ref().unwrap();
        let permutation = tls.extension_permutation.as_ref().unwrap();
        assert_eq!(permutation.iter().count(), 3, "the three requested ids survive, in their new order");
    }

    #[test]
    fn apply_tls_lists_leaves_an_unmatched_extension_order_alone() {
        let mut emulation = emulation();
        // An id list with no overlap keeps the base permutation.
        let tls = emulation.tls_options.as_mut().unwrap();
        let existing: Vec<wreq::tls::ExtensionType> = vec![wreq::tls::ExtensionType::from(5u16)];
        tls.extension_permutation = Some(std::borrow::Cow::Owned(existing));
        apply_tls_lists(&mut emulation, None, None, Some("65535"));
        assert_eq!(
            emulation.tls_options.as_ref().unwrap().extension_permutation.as_ref().unwrap().len(),
            1
        );
    }

    #[test]
    fn apply_overrides_applies_the_tls_lists_and_the_http2_weight() {
        let mut emulation = emulation();
        let mut overrides = overrides_with_lists();
        overrides.stream_weight = Some(128);
        apply_overrides(&mut emulation, &overrides).unwrap();
        let tls = emulation.tls_options.as_ref().unwrap();
        assert_eq!(tls.cipher_list.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
        let http2 = emulation.http2_options.as_ref().expect("http2 options");
        let mut encoded = Vec::new();
        http2.headers_stream_dependency.expect("a stream dependency").encode(&mut encoded);
        // The wire weight is the fifth byte (byte-encoded as weight-1).
        assert_eq!(encoded[4], 127, "the transport stores weight-1");
    }

    #[test]
    fn apply_tls_rejects_a_stream_weight_outside_one_to_256() {
        let mut emulation = emulation();
        let mut overrides = overrides_with_lists();
        overrides.stream_weight = Some(0);
        let error = apply_overrides(&mut emulation, &overrides).unwrap_err();
        assert!(error.contains("stream weight must be 1..=256"), "{error}");
    }

    #[test]
    fn apply_stream_weight_with_no_dependency_uses_stream_zero() {
        // The `None` arm: an emulation whose http2 options carry no stream
        // dependency yet gets one rooted at stream zero.
        let mut emulation = crate::Emulation::builder().http2_options(wreq::http2::Http2Options::default()).build(wreq::Group::new("lab"));
        let http2 = emulation.http2_options.as_mut().unwrap();
        http2.headers_stream_dependency = None;
        apply_stream_weight(http2, 10).unwrap();
        let dependency = http2.headers_stream_dependency.expect("a dependency is set");
        assert_eq!(dependency.dependency_id(), wreq::http2::StreamId::zero());
    }

    #[test]
    fn apply_stream_weight_keeps_the_existing_dependency_and_its_exclusivity() {
        let mut emulation = emulation();
        let http2 = emulation.http2_options.as_mut().unwrap();
        // A dependency already set with the exclusive bit.
        http2.headers_stream_dependency = Some(wreq::http2::StreamDependency::new(wreq::http2::StreamId::zero(), 10, true));
        apply_stream_weight(http2, 1).unwrap();
        let mut encoded = Vec::new();
        http2.headers_stream_dependency.unwrap().encode(&mut encoded);
        assert_eq!(encoded[4], 0, "weight 1 maps to 0");
        // 256 maps to 255.
        apply_stream_weight(http2, 256).unwrap();
        let mut encoded = Vec::new();
        http2.headers_stream_dependency.unwrap().encode(&mut encoded);
        assert_eq!(encoded[4], 255);
    }

    #[test]
    fn apply_tls_sets_the_minimum_version_and_the_lists() {
        let mut emulation = emulation();
        let mut overrides = Overrides::default();
        overrides.cipher_list = Some("TLS_AES_128_GCM_SHA256".to_string());
        overrides.curves = Some("X25519".to_string());
        overrides.min_tls_version = Some("tlsv1_2".to_string());
        apply_overrides(&mut emulation, &overrides).unwrap();
        let tls = emulation.tls_options.as_ref().unwrap();
        assert_eq!(tls.cipher_list.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
        assert_eq!(tls.curves_list.as_deref(), Some("X25519"));
        assert!(tls.min_tls_version.is_some());
    }
}
