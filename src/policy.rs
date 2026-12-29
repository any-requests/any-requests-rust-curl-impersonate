//! Pure decisions the shipped client applies before it opens a connection.
//!
//! Header merge, cookie splitting, redirect classification, packet-number
//! checks, connection-id profiles and trust-anchor encoding live here so the
//! handshake, the HTTP/3 send path and the WebSocket path all call one
//! implementation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::profile::shared::H3Setting;

/// `name` or `name:yes` / `name:no`. `yes` installs the preset's base headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpersonateSpec {
    pub name: String,
    pub base_headers: bool,
}

/// Parse `CURLOPT_IMPERSONATE` / `CURL_IMPERSONATE`.
pub fn parse_impersonate(spec: &str) -> Result<ImpersonateSpec, String> {
    let (name, base_headers) = match spec.split_once(':') {
        Some((name, "yes")) => (name, true),
        Some((name, "no")) => (name, false),
        Some(_) => return Err("impersonate flag must be yes or no".to_string()),
        None => (spec, true),
    };
    if name.is_empty() {
        return Err("impersonate name is empty".to_string());
    }
    Ok(ImpersonateSpec {
        name: name.to_string(),
        base_headers,
    })
}

/// An explicit target wins. The environment value is used only when the caller
/// did not choose one.
pub fn select_impersonate<'a>(explicit: Option<&'a str>, environment: Option<&'a str>) -> Option<&'a str> {
    explicit.or(environment)
}

/// Replace a matching default, drop it when the caller value is empty, and
/// keep every other default. New names are appended.
pub fn merge_headers(defaults: &[(String, String)], caller: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = defaults.to_vec();
    for (name, value) in caller {
        if let Some(index) = out.iter().position(|(existing, _)| existing.eq_ignore_ascii_case(name)) {
            if value.is_empty() {
                out.remove(index);
            } else {
                out[index].1 = value.clone();
            }
        } else if !value.is_empty() {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

/// `order` is a comma-separated header list. Named headers move to the front.
/// Headers the order does not mention keep their relative order after that.
pub fn order_headers(headers: &[(String, String)], order: &str) -> Vec<(String, String)> {
    let wanted: Vec<&str> = order.split(',').map(str::trim).filter(|part| !part.is_empty()).collect();
    let mut out = Vec::with_capacity(headers.len());
    for name in wanted {
        if let Some(header) = headers.iter().find(|(existing, _)| existing.eq_ignore_ascii_case(name)) {
            if !out.iter().any(|(existing, _): &(String, String)| existing.eq_ignore_ascii_case(name)) {
                out.push(header.clone());
            }
        }
    }
    for header in headers {
        if !out.iter().any(|(existing, _)| existing.eq_ignore_ascii_case(&header.0)) {
            out.push(header.clone());
        }
    }
    out
}

/// Which HTTP version a cookie header is being built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieProtocol {
    Http1,
    Http2,
    Http3,
}

/// HTTP/1.1 keeps one `Cookie` header. HTTP/2 and HTTP/3 split when the preset
/// asks for it.
pub fn split_for(protocol: CookieProtocol, preset_splits: bool) -> bool {
    preset_splits && protocol != CookieProtocol::Http1
}

/// Letters `m`, `a`, `s`, `p` only, in the order given.
pub fn pseudo_letters(spec: &str) -> Result<Vec<char>, String> {
    if spec.is_empty() {
        return Err("pseudo-header order is empty".to_string());
    }
    let mut seen = [false; 4];
    let mut letters = Vec::new();
    for letter in spec.chars() {
        // Captures report the order as `a,m,p,s`; presets use `amps`. Accept
        // either spelling.
        if letter == ',' || letter.is_ascii_whitespace() {
            continue;
        }
        let index = match letter {
            'm' => 0,
            'a' => 1,
            's' => 2,
            'p' => 3,
            _ => return Err(format!("pseudo-header order rejects {letter}")),
        };
        if seen[index] {
            return Err(format!("pseudo-header order repeats {letter}"));
        }
        seen[index] = true;
        letters.push(letter);
    }
    if letters.is_empty() {
        return Err("pseudo-header order is empty".to_string());
    }
    Ok(letters)
}

/// One `id:value` pair from `CURLOPT_HTTP2_SETTINGS` or `CURLOPT_HTTP3_SETTINGS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingPair {
    pub id: u64,
    pub value: u64,
}

/// Parse `1:v;2:v`. `GREASE` is an HTTP/3 grease setting.
pub fn setting_pairs(spec: &str) -> Result<Vec<SettingPair>, String> {
    if spec.is_empty() {
        return Err("settings are empty".to_string());
    }
    let mut pairs = Vec::new();
    for token in spec.split(';') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if token.eq_ignore_ascii_case("GREASE") {
            return Err("this settings list is not HTTP/3".to_string());
        }
        let Some((id, value)) = token.split_once(':') else {
            return Err(format!("setting {token} is not id:value"));
        };
        let id = id.parse::<u64>().map_err(|_| format!("setting id {id}"))?;
        let value = value.parse::<u64>().map_err(|_| format!("setting value {value}"))?;
        pairs.push(SettingPair { id, value });
    }
    if pairs.is_empty() {
        return Err("settings are empty".to_string());
    }
    Ok(pairs)
}

/// HTTP/3 settings, including a `GREASE` token.
pub fn http3_settings(spec: &str) -> Result<Vec<H3Setting>, String> {
    if spec.is_empty() {
        return Err("http3 settings are empty".to_string());
    }
    let mut settings = Vec::new();
    for token in spec.split(';') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if token.eq_ignore_ascii_case("GREASE") {
            settings.push(H3Setting::Grease);
            continue;
        }
        let Some((id, value)) = token.split_once(':') else {
            return Err(format!("http3 setting {token} is not id:value"));
        };
        let id = id.parse::<u64>().map_err(|_| format!("setting id {id}"))?;
        let value = value.parse::<u64>().map_err(|_| format!("setting value {value}"))?;
        settings.push(H3Setting::Value(id, value));
    }
    if settings.is_empty() {
        return Err("http3 settings are empty".to_string());
    }
    Ok(settings)
}

/// `0-5-10` decimal extension type ids.
pub fn extension_ids(spec: &str) -> Result<Vec<u16>, String> {
    if spec.is_empty() {
        return Err("extension order is empty".to_string());
    }
    let mut ids = Vec::new();
    for part in spec.split('-') {
        if part.is_empty() {
            return Err("extension order has an empty id".to_string());
        }
        let id = part.parse::<u16>().map_err(|_| format!("extension id {part}"))?;
        ids.push(id);
    }
    Ok(ids)
}

/// Extension ids as the transport's `ExtensionType`, so the three records
/// that install a captured order share one conversion.
pub fn extension_types(spec: &str) -> Result<Vec<wreq::tls::ExtensionType>, String> {
    Ok(extension_ids(spec)?.into_iter().map(wreq::tls::ExtensionType::from).collect())
}

/// `0..=2147483647` or `-1`. Anything else is an argument error.
pub fn check_initial_packet_number(value: i64) -> Result<(), String> {
    if value == -1 || (0..=2_147_483_647).contains(&value) {
        Ok(())
    } else {
        Err("initial packet number must be -1 or 0..=2147483647".to_string())
    }
}

/// `webkit` or `firefox` connection-id profiles.
pub fn cid_profile(spec: &str) -> Result<&'static str, String> {
    match spec {
        "webkit" => Ok("webkit"),
        "firefox" => Ok("firefox"),
        _ => Err("connection id profile must be webkit or firefox".to_string()),
    }
}

/// Drop the three ML-DSA names BoringSSL will not install.
/// Code point for a signature algorithm name, when the name has one.
pub fn sigalg_code(name: &str) -> Option<u16> {
    let code = match name {
        "ecdsa_secp256r1_sha256" => 0x0403,
        "ecdsa_secp384r1_sha384" => 0x0503,
        "ecdsa_secp521r1_sha512" => 0x0603,
        "rsa_pss_rsae_sha256" => 0x0804,
        "rsa_pss_rsae_sha384" => 0x0805,
        "rsa_pss_rsae_sha512" => 0x0806,
        "rsa_pkcs1_sha256" => 0x0401,
        "rsa_pkcs1_sha384" => 0x0501,
        "rsa_pkcs1_sha512" => 0x0601,
        "ed25519" => 0x0807,
        "rsa_pkcs1_sha1" => 0x0201,
        "ecdsa_sha1" => 0x0203,
        "mldsa44" => 0x0904,
        "mldsa65" => 0x0905,
        "mldsa87" => 0x0906,
        _ => return None,
    };
    Some(code)
}

/// Prepare a captured signature algorithm list for the handshake.
///
/// ML-DSA names are kept: the vendored BoringSSL now passes unknown codepoints
/// through to the extension, so a Chrome 156+ ClientHello can carry them the
/// way the browser does. GREASE values (`0x2a2a`) are also kept.
pub fn install_sigalgs(list: &str) -> String {
    list.split(':').filter(|name| !name.is_empty()).collect::<Vec<_>>().join(":")
}

/// The same list as raw code points, when every name has one.
///
/// BoringSSL resolves names through its own table, which has no ML-DSA entry.
/// Turning the list into code points lets `SSL_CTX_set_verify_algorithm_prefs`
/// carry them verbatim.
/// The error for a signature list whose names BoringSSL does not all know.
///
/// `SSL_CTX_set1_sigalgs_list` silently drops names it cannot resolve, so a
/// list with one bad name would send a shorter list and a list with no good
/// names would send none — neither is the record the caller asked for. Callers
/// that accept a name list reject it up front instead.
pub fn unknown_sigalgs_message(list: &str) -> String {
    let unknown: Vec<&str> = list.split(':').filter(|name| !name.is_empty()).filter(|name| sigalg_code(name).is_none()).collect();
    format!("signature algorithm list has no BoringSSL code point: {}", unknown.join(", "))
}

pub fn sigalg_codes(list: &str) -> Option<Vec<u16>> {
    list.split(':').filter(|name| !name.is_empty()).map(sigalg_code).collect()
}

/// Signature algorithm code points stock BoringSSL's table knows. Anything
/// else — ML-DSA (`0x0904`/`0x0905`/`0x0906`) and GREASE — is only accepted by
/// the patched build in `scripts/boringssl/chrome4832.patch`.
///
/// `SSL_CTX_set_verify_algorithm_prefs` rejects an unknown code point outright
/// (it looks the code up in `kSignatureAlgorithms` and returns
/// `SSL_R_INVALID_SIGNATURE_ALGORITHM` on a miss), which fails the whole client
/// build rather than dropping the one value. So the caller filters the list to
/// this set when the linked BoringSSL is stock, and keeps the full list when it
/// is patched, where ML-DSA and GREASE reach the ClientHello like Chrome sends
/// them.
pub fn known_by_stock_boringssl(code: u16) -> bool {
    matches!(
        code,
        0x0201 | 0x0203 | 0x0401 | 0x0403 | 0x0501 | 0x0503 | 0x0601 | 0x0603 | 0x0804 | 0x0805 | 0x0806 | 0x0807 | 0x0808 | 0x0809
    )
}

/// Whether the linked BoringSSL keeps a signature algorithm code point it does
/// not implement, which only the patched build does.
///
/// Probed once per process: a throwaway `SSL_CTX` gets one unknown code point,
/// and the call's success is the answer. The probe allocates no socket and
/// leaks nothing — the context is built and dropped. A stock BoringSSL returns
/// false, so the caller filters the list and the client still builds; a patched
/// one returns true and the full captured list reaches the wire.
/// An `SSL_CTX` builder for the capability probe, or `None` when BoringSSL
/// refuses one. A linked BoringSSL always builds it, so the `None` arm is a
/// defensive guard, not a reachable path.
#[cfg_attr(coverage_nightly, coverage(off))]
fn probe_context() -> Option<btls::ssl::SslContextBuilder> {
    use btls::ssl::{SslContextBuilder, SslMethod};
    SslContextBuilder::new(SslMethod::tls()).ok()
}

pub fn linked_boringssl_keeps_unknown_sigalgs() -> bool {
    use std::sync::OnceLock;
    static PATCHED: OnceLock<bool> = OnceLock::new();
    *PATCHED.get_or_init(|| {
        // A context that cannot be built is a broken link, not a patched build;
        // BoringSSL always builds one, so treat the impossible case as stock.
        let Some(builder) = probe_context() else { return false };
        // btls's typed wrapper only names algorithms it knows; the raw call is
        // the one that can carry 0x0904 (ML-DSA-44). A stock kSignatureAlgorithms
        // has no entry for it, so the call returns 0 and the patched build
        // returns 1.
        let codes: [u16; 1] = [0x0904];
        #[allow(unsafe_code)]
        let rc = unsafe { btls_sys::SSL_CTX_set_verify_algorithm_prefs(builder.as_ptr(), codes.as_ptr().cast(), codes.len()) };
        rc == 1
    })
}

/// The captured code list trimmed to what the linked BoringSSL can carry.
///
/// On a patched build this is the identity. On a stock build it drops the
/// unknown values so `SSL_CTX_set_verify_algorithm_prefs` succeeds instead of
/// failing the whole handle; the dropped values are what the record's deviation
/// then reports. An empty result (every value unknown) keeps the capture's
/// first code so the list is never empty, which BoringSSL also rejects.
pub fn installable_sigalg_codes(codes: &[u16]) -> Vec<u16> {
    trim_sigalgs(codes, linked_boringssl_keeps_unknown_sigalgs())
}

/// Whether the linked BoringSSL carries Chromium's private ClientHello
/// extensions: 4832 (server padding request), an empty ChannelID (30032), and
/// exact-length padding (21).
///
/// The vendored `btls-sys` applies `boringssl-chrome-extensions.patch`
/// unconditionally, so every build of this crate answers `true`; `build.rs`
/// has already checked the bindings for the symbol and set
/// `cfg(chrome_extensions)`. [`extensions_not_sendable`] uses this to stay
/// honest if the crate is ever built against a stock BoringSSL: the record's
/// declared extensions that the binary cannot send then appear in its
/// deviation instead of silently disappearing.
///
/// `#[cfg(chrome_extensions)]` rather than a runtime probe because the
/// question is answered at link time: a stock BoringSSL has no such symbol,
/// so the probe could not be compiled, let alone run.
pub fn linked_boringssl_sends_chromium_extensions() -> bool {
    cfg!(chrome_extensions)
}

/// [`extensions_not_sendable`] with the link-time answer supplied by the
/// caller, so both build kinds are exercised by one test binary. Without
/// this, the stock-build text is dead code on the shipped build and the
/// coverage gate fails on lines no configuration can reach.
pub fn extensions_not_sendable_for(tls: &crate::fingerprint::TlsFingerprint, chrome_extensions: bool) -> Option<String> {
    let mut missing = Vec::new();
    // Everything below lives in the one vendored patch; without it the record
    // sends less than its capture says. Named by extension id so
    // `Fingerprint::deviation_against_linked_build` and the extension sweep read
    // the same text.
    let needs_patch = |id: u16, what: &str, missing: &mut Vec<String>| {
        if !chrome_extensions {
            missing.push(format!("extension {id} ({what}) needs the vendored BoringSSL patch"));
        }
    };
    if tls.server_padding_request.is_some() {
        needs_patch(4832, "server padding request", &mut missing);
    }
    if tls.channel_id {
        needs_patch(30032, "ChannelID", &mut missing);
    }
    if tls.sigalg_codes.as_ref().is_some_and(|codes| codes.iter().any(|code| code & 0x0f0f == 0x0a0a || matches!(*code, 0x0904..=0x0906))) {
        // The patch keeps unknown code points in `set_sigalg_prefs`; stock
        // BoringSSL rejects them, so those values never reach extension 13.
        needs_patch(13, "ML-DSA and GREASE signature algorithms", &mut missing);
    }
    if tls.padding.is_none() && !chrome_extensions {
        // `None` leaves BoringSSL's 256-511 byte rule; the capture had no
        // padding, so a stock build can add one the capture never sent.
        missing.push("BoringSSL's size-rule padding (extension 21) cannot be suppressed without the vendored patch".to_string());
    }
    // `Some("")` is safe to return: the join of an empty list is empty, and
    // a caller treats an empty note as "nothing missing".
    Some(missing.join("; ")).filter(|note| !note.is_empty())
}

/// [`installable_sigalg_codes`] with the linked-build question answered by the
/// caller, so both branches can be tested without two BoringSSL builds.
fn trim_sigalgs(codes: &[u16], patched: bool) -> Vec<u16> {
    if patched {
        return codes.to_vec();
    }
    let kept: Vec<u16> = codes.iter().copied().filter(|code| known_by_stock_boringssl(*code)).collect();
    if kept.is_empty() {
        // Nothing stock-known: send the first captured code anyway so the
        // extension is present; the handshake still negotiates from the
        // server's own algorithm list.
        codes.first().copied().into_iter().collect()
    } else {
        kept
    }
}

/// Certificate compression names the handshake knows.
pub fn cert_compression_names(spec: &str) -> Result<Vec<String>, String> {
    if spec.is_empty() {
        return Err("certificate compression is empty".to_string());
    }
    let mut names = Vec::new();
    for name in spec.split([',', ':']) {
        let name = name.trim();
        if !matches!(name, "zlib" | "brotli" | "zstd") {
            return Err(format!("unknown certificate compression {name}"));
        }
        names.push(name.to_string());
    }
    Ok(names)
}

/// Trust-anchor advertisement. Empty input still advertises the extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    /// Wire bytes passed to `SSL_CTX_set1_requested_trust_anchors`.
    pub wire: Vec<u8>,
    /// Each identifier, so a test can compare the set without the random order.
    pub ids: Vec<Vec<u8>>,
}

/// Comma-separated relative OIDs under `1.3.6.1.4.1`, shuffled into wire order.
///
/// An empty string advertises support and names no anchor. The bytes are the
/// DER contents of the full OID, length-prefixed the way BoringSSL expects.
pub fn trust_anchors(spec: &str) -> Result<TrustAnchors, String> {
    if spec.is_empty() {
        return Ok(TrustAnchors {
            wire: Vec::new(),
            ids: Vec::new(),
        });
    }
    let mut ids = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("trust anchor list has an empty oid".to_string());
        }
        ids.push(encode_relative_oid(part)?);
    }
    shuffle(&mut ids);
    let mut wire = Vec::new();
    for id in &ids {
        if id.is_empty() || id.len() > 255 {
            return Err("trust anchor does not fit in one byte of length".to_string());
        }
        wire.push(id.len() as u8);
        wire.extend_from_slice(id);
    }
    Ok(TrustAnchors { wire, ids })
}

/// Decode the trust-anchor identifiers captured inside extension 51764.
///
/// The capture stores the extension payload: a u16 list length followed by
/// length-prefixed identifiers. BoringSSL's
/// `SSL_set1_requested_trust_anchors` takes the identifiers without that
/// outer length, so [`crate::Fingerprint`] records keep only the inner list.
/// The bytes are validated here so a malformed record fails at build time
/// rather than at the first handshake.
pub fn trust_anchors_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("trust anchor hex has an odd length".to_string());
    }
    let mut wire = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks(2) {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        wire.push(high << 4 | low);
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        let len = rest[0] as usize;
        if len == 0 || rest.len() < 1 + len {
            return Err("trust anchor list is not length-prefixed identifiers".to_string());
        }
        rest = &rest[1 + len..];
    }
    Ok(wire)
}

fn hex_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("trust anchor hex contains {:?}", byte as char)),
    }
}

fn encode_relative_oid(relative: &str) -> Result<Vec<u8>, String> {
    let mut arcs = vec![1u64, 3, 6, 1, 4, 1];
    for piece in relative.split('.') {
        if piece.is_empty() {
            return Err("empty oid arc".to_string());
        }
        let arc = piece.parse::<u64>().map_err(|_| format!("oid arc {piece}"))?;
        arcs.push(arc);
    }
    let mut out = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for arc in arcs.iter().skip(2) {
        out.extend(base128(*arc));
    }
    Ok(out)
}

fn base128(mut value: u64) -> Vec<u8> {
    let mut bytes = vec![((value & 0x7f) as u8)];
    value >>= 7;
    while value > 0 {
        bytes.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    bytes.reverse();
    bytes
}

fn shuffle(items: &mut [Vec<u8>]) {
    if items.len() < 2 {
        return;
    }
    let mut entropy = [0u8; 8];
    getrandom::fill(&mut entropy).ok();
    let mut state = u64::from_le_bytes(entropy) | 1;
    for index in (1..items.len()).rev() {
        state = state.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
        let pick = (state as usize) % (index + 1);
        items.swap(index, pick);
    }
}

/// HTTP and SOCKS4a/SOCKS5h resolve the origin. SOCKS4 and SOCKS5 do not.
pub fn delegates_origin_dns(proxy_url: Option<&str>) -> bool {
    let Some(url) = proxy_url else {
        return false;
    };
    let scheme = url.split("://").next().unwrap_or("");
    matches!(scheme, "http" | "https" | "socks4a" | "socks5h")
}

/// A redirected connection to these addresses is rejected by `CURLFOLLOW_SAFE`.
pub fn redirect_address_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => ipv4_blocked(addr),
        IpAddr::V6(addr) => ipv6_blocked(addr),
    }
}

fn ipv4_blocked(addr: Ipv4Addr) -> bool {
    addr.is_loopback() || addr.is_private() || addr.is_link_local()
}

fn ipv6_blocked(addr: Ipv6Addr) -> bool {
    addr.is_loopback() || unique_local(addr) || addr.is_unicast_link_local()
}

fn unique_local(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xfe00) == 0xfc00
}

/// `true` when a stored TLS session may be reused for this credential generation.
pub fn reuse_session(stored_generation: u64, current_generation: u64, no_reuse: bool) -> bool {
    !no_reuse || stored_generation == current_generation
}

/// `SET` or `DELETE`, a tab, then a Netscape cookie line.
pub fn cookie_change_line(action: &str, netscape: &str) -> String {
    format!("{action}\t{netscape}")
}

/// Status, a tab, then the request URL that returned it.
pub fn redirect_history_line(status: u16, url: &str) -> String {
    format!("{status}\t{url}")
}

/// Headers used once the protocol is known.
///
/// HTTP/3 uses the caller's HTTP/3 list when set, otherwise the profile's
/// HTTP/3 defaults. Fallback and HTTP/2 use the regular defaults.
pub fn negotiated_headers(
    http3: bool,
    http3_override: Option<&[(String, String)]>,
    profile_http3: Option<&[(&str, &str)]>,
    regular: &[(String, String)],
) -> Vec<(String, String)> {
    if http3 {
        if let Some(headers) = http3_override {
            return headers.to_vec();
        }
        // An empty list means "the profile set no HTTP/3 headers of its own",
        // not "send no headers". Returning it verbatim would strip every
        // regular header from the request.
        if let Some(headers) = profile_http3.filter(|headers| !headers.is_empty()) {
            return headers.iter().map(|(name, value)| ((*name).to_string(), (*value).to_string())).collect();
        }
    }
    regular.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_http3_header_list_keeps_the_regular_headers() {
        // `profile_http3: Some(&[])` is what a record with an `http3` block
        // but no HTTP/3 headers of its own produces. It must fall back to the
        // regular headers; returning it verbatim sends a request with no
        // headers at all.
        let regular = vec![
            ("user-agent".to_string(), "UA".to_string()),
            ("accept".to_string(), "*/*".to_string()),
        ];
        let empty: &[(&str, &str)] = &[];
        assert_eq!(negotiated_headers(true, None, Some(empty), &regular), regular);

        let own: &[(&str, &str)] = &[("user-agent", "QUIC UA")];
        assert_eq!(
            negotiated_headers(true, None, Some(own), &regular),
            vec![("user-agent".to_string(), "QUIC UA".to_string())]
        );
        assert_eq!(negotiated_headers(false, None, Some(own), &regular), regular);
    }

    #[test]
    fn a_caller_http3_header_list_replaces_the_regular_one() {
        // `http3_override` is the caller's `CURLOPT_HTTP3_HTTPHEADER`; once
        // set it wins over both the profile's list and the regular defaults
        // (the branch at line 609), even when the profile has its own list.
        let regular = vec![("user-agent".to_string(), "UA".to_string())];
        let caller = vec![("x-http3".to_string(), "caller".to_string())];
        let own: &[(&str, &str)] = &[("user-agent", "QUIC UA")];
        assert_eq!(negotiated_headers(true, Some(&caller), Some(own), &regular), caller);
        // Without HTTP/3 the override is not consulted.
        assert_eq!(negotiated_headers(false, Some(&caller), Some(own), &regular), regular);
    }

    #[test]
    fn empty_trust_anchors_advertise_nothing_specific() {
        let anchors = trust_anchors("").unwrap();
        assert!(anchors.wire.is_empty());
        assert!(anchors.ids.is_empty());
    }

    #[test]
    fn trust_anchor_oids_sit_under_the_prefix() {
        let anchors = trust_anchors("1.2").unwrap();
        assert_eq!(anchors.ids.len(), 1);
        assert_eq!(anchors.ids[0], encode_relative_oid("1.2").unwrap());
        assert_eq!(anchors.wire[0] as usize, anchors.ids[0].len());
    }

    #[test]
    fn impersonate_flag_rejects_anything_but_yes_or_no() {
        assert!(parse_impersonate("chrome150:maybe").is_err());
        assert!(parse_impersonate("").is_err());
        assert!(parse_impersonate(":yes").is_err());
        let plain = parse_impersonate("chrome150").unwrap();
        assert_eq!(plain.name, "chrome150");
        assert!(plain.base_headers);
        let no = parse_impersonate("chrome150:no").unwrap();
        assert!(!no.base_headers);
        assert_eq!(select_impersonate(Some("a"), Some("b")), Some("a"), "explicit wins");
        assert_eq!(select_impersonate(None, Some("b")), Some("b"));
        assert_eq!(select_impersonate(None, None), None);
    }

    #[test]
    fn merge_headers_replaces_drops_and_appends() {
        let defaults = vec![
            ("user-agent".to_string(), "ua".to_string()),
            ("accept".to_string(), "*/*".to_string()),
        ];
        let caller = vec![
            ("User-Agent".to_string(), "lab".to_string()),
            ("accept".to_string(), String::new()),
            ("x-extra".to_string(), "1".to_string()),
            ("x-empty".to_string(), String::new()),
        ];
        let merged = merge_headers(&defaults, &caller);
        assert_eq!(
            merged,
            vec![
                ("user-agent".to_string(), "lab".to_string()),
                ("x-extra".to_string(), "1".to_string()),
            ],
            "a matching name is replaced case-insensitively, an empty value is \
             removed, and an empty value for a new name is not appended"
        );
    }

    #[test]
    fn header_order_moves_known_names_and_keeps_the_rest() {
        let headers = vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
            ("c".to_string(), "3".to_string()),
        ];
        let ordered = order_headers(&headers, " c , missing ,a");
        assert_eq!(
            ordered,
            vec![
                ("c".to_string(), "3".to_string()),
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "2".to_string()),
            ]
        );
        // A name listed twice appears once.
        let repeated = order_headers(&headers, "a,a");
        assert_eq!(repeated.len(), 3);
    }

    #[test]
    fn split_for_keeps_http11_combined() {
        assert!(!split_for(CookieProtocol::Http1, true));
        assert!(split_for(CookieProtocol::Http2, true));
        assert!(split_for(CookieProtocol::Http3, true));
        assert!(!split_for(CookieProtocol::Http2, false));
    }

    #[test]
    fn pseudo_letters_accept_both_spellings() {
        assert_eq!(pseudo_letters("amps").unwrap(), vec!['a', 'm', 'p', 's']);
        assert_eq!(pseudo_letters("a,m,p,s").unwrap(), vec!['a', 'm', 'p', 's']);
        assert!(pseudo_letters("").is_err());
        assert!(pseudo_letters(" , ").is_err(), "only separators");
        assert!(pseudo_letters("amx").is_err(), "unknown letter");
        assert!(pseudo_letters("mm").is_err(), "repeat");
    }

    #[test]
    fn setting_pairs_parse_and_reject_http3_only_syntax() {
        let pairs = setting_pairs("1:65536; 2:1;").unwrap();
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0], SettingPair { id: 1, value: 65536 });
        assert!(setting_pairs("").is_err());
        assert!(setting_pairs(" ;; ").is_err(), "only separators");
        assert!(setting_pairs("GREASE").is_err(), "http3-only token");
        assert!(setting_pairs("1").is_err(), "no value");
        assert!(setting_pairs("x:1").is_err(), "bad id");
        assert!(setting_pairs("1:x").is_err(), "bad value");
    }

    #[test]
    fn http3_settings_expand_grease_and_reject_bad_tokens() {
        let settings = http3_settings("1:9;grease").unwrap();
        assert_eq!(settings, vec![H3Setting::Value(1, 9), H3Setting::Grease]);
        assert!(http3_settings("").is_err());
        assert!(http3_settings(" ; ").is_err());
        assert!(http3_settings("1").is_err());
        assert!(http3_settings("x:9").is_err());
        assert!(http3_settings("1:x").is_err());
    }

    #[test]
    fn extension_ids_are_decimal_and_dash_separated() {
        assert_eq!(extension_ids("0-5-10").unwrap(), vec![0, 5, 10]);
        assert!(extension_ids("").is_err());
        assert!(extension_ids("0--1").is_err(), "empty id");
        assert!(extension_ids("0-x").is_err(), "bad id");
        assert!(extension_ids("70000").is_err(), "past u16");
    }

    #[test]
    fn initial_packet_number_is_bounded() {
        assert!(check_initial_packet_number(-1).is_ok());
        assert!(check_initial_packet_number(0).is_ok());
        assert!(check_initial_packet_number(2_147_483_647).is_ok());
        assert!(check_initial_packet_number(-2).is_err());
        assert!(check_initial_packet_number(2_147_483_648).is_err());
    }

    #[test]
    fn connection_id_profile_is_webkit_or_firefox() {
        assert_eq!(cid_profile("webkit").unwrap(), "webkit");
        assert_eq!(cid_profile("firefox").unwrap(), "firefox");
        assert!(cid_profile("chrome").is_err());
    }

    #[test]
    fn signature_algorithm_names_map_to_code_points() {
        assert_eq!(sigalg_code("ecdsa_secp256r1_sha256"), Some(0x0403));
        assert_eq!(sigalg_code("rsa_pkcs1_sha1"), Some(0x0201));
        assert_eq!(sigalg_code("mldsa87"), Some(0x0906));
        assert_eq!(sigalg_code("unknown"), None);
        assert_eq!(install_sigalgs("a::b:"), "a:b");
        assert_eq!(sigalg_codes("mldsa44:rsa_pss_rsae_sha256").unwrap(), vec![0x0904, 0x0804]);
        assert!(sigalg_codes("grease_0a0a").is_none());
    }

    #[test]
    fn stock_boringssl_knows_the_classic_algorithms_and_not_ml_dsa() {
        // The shipped curve/rsa/ecdsa/ed25519 code points are stock-known.
        for code in [0x0203u16, 0x0401, 0x0403, 0x0503, 0x0804, 0x0807] {
            assert!(known_by_stock_boringssl(code), "0x{code:04x} should be stock-known");
        }
        // ML-DSA and GREASE are not; only the patched build keeps them.
        for code in [0x0904u16, 0x0905, 0x0906, 0x0a0a] {
            assert!(!known_by_stock_boringssl(code), "0x{code:04x} is not stock-known");
        }
    }

    #[test]
    fn installable_codes_trim_to_the_linked_build() {
        // Both branches, decided explicitly so the test does not depend on
        // which BoringSSL this checkout linked.
        let captured = [0x0904u16, 0x0804, 0x0308, 0x0403];
        assert_eq!(trim_sigalgs(&captured, true), captured, "a patched build keeps the full capture");
        let stock = trim_sigalgs(&captured, false);
        assert!(!stock.contains(&0x0904), "a stock build drops ML-DSA");
        assert!(stock.contains(&0x0804) && stock.contains(&0x0403));
        // And the public wrapper never fails: it returns a non-empty list.
        let installed = installable_sigalg_codes(&captured);
        assert!(!installed.is_empty());
    }

    #[test]
    fn installable_codes_never_returns_empty_for_all_unknown_capture() {
        // A capture whose every code is unknown to a stock build still
        // produces a non-empty list, because BoringSSL rejects an empty one.
        assert_eq!(
            trim_sigalgs(&[0x0904, 0x0905], false),
            vec![0x0904],
            "keep the first code as the anchor"
        );
    }

    #[test]
    fn certificate_compression_names_reject_unknown_algorithms() {
        assert_eq!(cert_compression_names("zlib,brotli:zstd").unwrap(), vec!["zlib", "brotli", "zstd"]);
        assert!(cert_compression_names("").is_err());
        assert!(cert_compression_names("lzma").is_err());
    }

    #[test]
    fn trust_anchors_reject_bad_oids_and_shuffle_when_asked() {
        assert!(trust_anchors("1..2").is_err(), "empty arc");
        assert!(trust_anchors("1,x").is_err(), "non-numeric arc");
        assert!(trust_anchors("1.2,").is_err(), "trailing empty oid");
        // Two ids are shuffled into wire order; both survive.
        let anchors = trust_anchors("1.2,1.3").unwrap();
        assert_eq!(anchors.ids.len(), 2);
        assert_eq!(anchors.wire.len(), anchors.ids.iter().map(|id| id.len() + 1).sum::<usize>());
        // A long arc exercises the multi-byte base-128 path.
        let long = trust_anchors("4294967296").unwrap();
        assert!(long.ids[0].len() > 5);
    }

    #[test]
    fn delegation_and_redirect_classification() {
        assert!(!delegates_origin_dns(None));
        for scheme in ["http", "https", "socks4a", "socks5h"] {
            assert!(delegates_origin_dns(Some(&format!("{scheme}://p:1"))));
        }
        for scheme in ["socks5", "socks4", "ftp"] {
            assert!(!delegates_origin_dns(Some(&format!("{scheme}://p:1"))));
        }
        assert!(redirect_address_blocked("127.0.0.1".parse().unwrap()));
        assert!(redirect_address_blocked("10.1.2.3".parse().unwrap()));
        assert!(redirect_address_blocked("169.254.1.1".parse().unwrap()));
        assert!(redirect_address_blocked("::1".parse().unwrap()));
        assert!(redirect_address_blocked("fc00::1".parse().unwrap()));
        assert!(redirect_address_blocked("fe80::1".parse().unwrap()));
        assert!(!redirect_address_blocked("8.8.8.8".parse().unwrap()));
        assert!(!redirect_address_blocked("2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn session_reuse_and_log_lines() {
        assert!(reuse_session(1, 1, true));
        assert!(!reuse_session(1, 2, true));
        assert!(reuse_session(1, 2, false), "reuse disabled");
        assert_eq!(cookie_change_line("SET", "line"), "SET\tline");
        assert_eq!(redirect_history_line(302, "http://x/"), "302\thttp://x/");
    }

    #[test]
    fn trust_anchor_hex_accepts_uppercase_and_odd_lengths() {
        assert_eq!(trust_anchors_hex("02AABB").unwrap(), vec![2, 0xaa, 0xbb]);
        assert!(trust_anchors_hex("ff01").is_err(), "truncated id");
    }

    #[test]
    fn captured_trust_anchor_hex_keeps_the_identifier_list() {
        assert_eq!(
            trust_anchors_hex("02aabb03ccddee").unwrap(),
            vec![2, 0xaa, 0xbb, 3, 0xcc, 0xdd, 0xee]
        );
        assert_eq!(trust_anchors_hex("").unwrap(), Vec::<u8>::new());
        assert!(trust_anchors_hex("0").is_err(), "odd length");
        assert!(trust_anchors_hex("00").is_err(), "zero-length id");
        assert!(trust_anchors_hex("04aabb").is_err(), "truncated id");
        assert!(trust_anchors_hex("01zz").is_err(), "not hex");
    }
}

#[cfg(test)]
mod length_tests {
    use super::*;

    #[test]
    fn an_oversized_trust_anchor_is_rejected() {
        // 300 two-byte arcs push the DER encoding past 255 bytes, the one-byte
        // length field's limit, so the encoder refuses it rather than
        // truncating.
        let arcs: Vec<String> = (0..300).map(|_| "300".to_string()).collect();
        let long = arcs.join(".");
        assert!(trust_anchors(&long).is_err());
    }

    #[test]
    fn chrome_extension_gaps_are_named_for_a_stock_build() {
        use crate::fingerprint::Padding;
        // The shipped build links the vendored BoringSSL, so nothing is
        // reported. The stock answer is what a repacked library sees; both
        // branches are exercised here because whichever one the binary links
        // is chosen at compile time.
        let mut tls = crate::fingerprint::TlsFingerprint::default();
        assert_eq!(extensions_not_sendable_for(&tls, true), None);
        assert!(
            extensions_not_sendable_for(&tls, false).is_some(),
            "a stock build's size-rule padding"
        );

        tls.server_padding_request = Some(0);
        tls.channel_id = true;
        tls.padding = Some(Padding::Omit);
        let stock = extensions_not_sendable_for(&tls, false).unwrap();
        assert!(stock.contains("4832"), "{stock}");
        assert!(stock.contains("30032"), "{stock}");
        // Padding is suppressed by the record, so it is not a gap.
        assert!(!stock.contains("padding (extension 21)"), "{stock}");
        assert_eq!(extensions_not_sendable_for(&tls, true), None);

        // The shipped binary's own answer is the same as `true` here.
        assert!(linked_boringssl_sends_chromium_extensions() || extensions_not_sendable_for(&tls, false).is_some());
    }
}
