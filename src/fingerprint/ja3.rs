//! Turning curl_cffi-style `ja3:` / `akamai:` strings into wire settings.
//!
//! curl_cffi lets a caller bring a fingerprint the library has no capture for:
//!
//! ```text
//! ja3    = "771,4865-4866-4867-49195,0-23-65281-10,29-23,0-1-2"
//! akamai = "1:65536;2:0;4:6291456|15663105|m,a,s,p"
//! ```
//!
//! The JA3 string is `version,ciphers,extensions,groups,point_formats` with
//! every list dash-separated; the Akamai string is
//! `settings|window_update|pseudo_order`. This parses both into the same
//! fields a record carries, so a C caller can install a fingerprint that no
//! capture describes.
//!
//! Numeric ids are accepted as they are; names are resolved through the tables
//! below (the BoringSSL cipher, group and signature-algorithm names). An
//! unresolved **cipher** or **group** name is an error: passing it through
//! would make the handshake fail on its first use with an opaque BoringSSL
//! message, and a caller should learn that here.
//!
//! The tables cover the suites and groups BoringSSL can send. They are a
//! curated subset, not the whole IANA registry, because a name the transport
//! cannot install has no useful parsing outcome.

use super::TlsFingerprint;

/// A JA3 string, as the fields it describes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ja3 {
    /// TLS version byte from the first element (informational; the record's
    /// `min_version`/`max_version` are what the handshake uses).
    pub version: Option<u16>,
    /// Cipher ids in the order listed.
    pub ciphers: Vec<u16>,
    /// Extension ids in the order listed.
    pub extensions: Vec<u16>,
    /// Named group ids in the order listed.
    pub groups: Vec<u16>,
    /// EC point format ids in the order listed.
    pub point_formats: Vec<u16>,
}

/// Parse a JA3 string, resolving names through the tables.
pub fn ja3(spec: &str) -> Result<Ja3, String> {
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.len() != 5 {
        return Err(format!(
            "ja3 needs 5 comma-separated fields (version,ciphers,extensions,groups,point_formats), got {}",
            parts.len()
        ));
    }
    let version = number(parts[0]);
    Ok(Ja3 {
        version,
        ciphers: list(parts[1], cipher_id)?,
        extensions: list(parts[2], |token| {
            token.parse::<u16>().map_err(|_| format!("extension `{token}` is not a number"))
        })?,
        groups: list(parts[3], group_id)?,
        point_formats: list(parts[4], |token| {
            token.parse::<u16>().map_err(|_| format!("point format `{token}` is not a number"))
        })?,
    })
}

/// One dash-separated list, each token decoded by `lookup`.
fn list(spec: &str, lookup: impl Fn(&str) -> Result<u16, String>) -> Result<Vec<u16>, String> {
    spec.split('-').filter(|token| !token.is_empty()).map(lookup).collect()
}

fn number(token: &str) -> Option<u16> {
    let token = token.trim();
    if let Some(hex) = token.strip_prefix("0x").or_else(|| token.strip_prefix("0X")) {
        return u16::from_str_radix(hex, 16).ok();
    }
    token.parse().ok()
}

/// A cipher token: a decimal/hex id, or a BoringSSL cipher name.
fn cipher_id(token: &str) -> Result<u16, String> {
    if let Some(number) = number(token) {
        return Ok(number);
    }
    CIPHER_NAMES.iter().find(|(_, name)| *name == token).map(|(id, _)| *id).ok_or_else(|| format!("unknown TLS cipher `{token}`"))
}

/// A supported-group token: a decimal/hex id, or a BoringSSL group name.
fn group_id(token: &str) -> Result<u16, String> {
    if let Some(number) = number(token) {
        return Ok(number);
    }
    GROUP_NAMES.iter().find(|(_, name)| *name == token).map(|(id, _)| *id).ok_or_else(|| format!("unknown TLS group `{token}`"))
}

/// The Akamai h2 fingerprint, as the fields it describes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Akamai {
    /// `id:value` setting pairs in frame order.
    pub settings: Vec<(u32, u32)>,
    /// The connection `WINDOW_UPDATE` increment.
    pub window_update: u32,
    /// Pseudo-header letters.
    pub pseudo_order: String,
}

/// Parse `settings|window_update|pseudo_order` (the third field optional).
pub fn akamai(spec: &str) -> Result<Akamai, String> {
    let parts: Vec<&str> = spec.split('|').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!(
            "akamai needs settings|window_update[|pseudo_order], got {} fields",
            parts.len()
        ));
    }
    let mut settings = Vec::new();
    for pair in parts[0].split(';').filter(|part| !part.is_empty()) {
        let (id, value) = pair.split_once(':').ok_or_else(|| format!("setting `{pair}` is not id:value"))?;
        let id = id.trim().parse::<u32>().map_err(|_| format!("setting id `{id}` is not a number"))?;
        let value = value.trim().parse::<u32>().map_err(|_| format!("setting value `{value}` is not a number"))?;
        settings.push((id, value));
    }
    let window_update = parts[1].trim().parse::<u32>().map_err(|_| format!("window update `{}` is not a number", parts[1]))?;
    let pseudo_order = parts.get(2).map(|order| order.trim().to_string()).unwrap_or_default();
    // Both `masp` and `m,a,s,p` spellings are accepted.
    let letters = pseudo_order.replace(',', "");
    if !letters.is_empty() && !letters.chars().all(|letter| matches!(letter, 'm' | 'a' | 's' | 'p')) {
        return Err(format!("pseudo order `{pseudo_order}` has a letter other than m/a/s/p"));
    }
    Ok(Akamai {
        settings,
        window_update,
        pseudo_order,
    })
}

/// Apply a JA3 to the TLS fields of a record.
///
/// The cipher, group and extension **order** is what a JA3 pins; the record's
/// other fields (ALPN, GREASE, the TLS version bounds) are left as built.
pub fn apply_ja3(tls: &mut TlsFingerprint, parsed: &Ja3) {
    tls.ciphers = Some(names_to_list(&parsed.ciphers, CIPHER_NAMES));
    tls.curves = Some(names_to_list(&parsed.groups, GROUP_NAMES));
    tls.extension_order = Some(parsed.extensions.iter().map(u16::to_string).collect::<Vec<_>>().join("-"));
    if let Some(version) = parsed.version {
        // JA3's version byte is the highest offered version: 772 is TLS 1.3.
        if version >= 772 {
            tls.min_version = Some("1.2".to_string());
            tls.max_version = Some("1.3".to_string());
        } else if version >= 771 {
            tls.min_version = Some("1.2".to_string());
            tls.max_version = Some("1.2".to_string());
        }
    }
}

fn names_to_list(ids: &[u16], table: &[(u16, &str)]) -> String {
    ids.iter()
        .map(|id| table.iter().find(|(code, _)| *code == *id).map(|(_, name)| *name).unwrap_or_else(|| ""))
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>()
        .join(":")
}

/// BoringSSL cipher names (`ssl/ssl_cipher.cc`), the subset the transport can send.
pub const CIPHER_NAMES: &[(u16, &str)] = &[
    (4865, "TLS_AES_128_GCM_SHA256"),
    (4866, "TLS_AES_256_GCM_SHA384"),
    (4867, "TLS_CHACHA20_POLY1305_SHA256"),
    (49195, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (49199, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (49196, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (49200, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (52393, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (52392, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (49171, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (49172, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (49161, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (49162, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (156, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (157, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (47, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (53, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (10, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (50, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"),
    (51, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (56, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"),
    (57, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (60, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (61, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (158, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (159, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (49187, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (49188, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (49191, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (49192, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (49202, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (49204, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
];

/// BoringSSL named groups (`ssl/ssl_key_share.cc`).
pub const GROUP_NAMES: &[(u16, &str)] = &[
    (23, "P-256"),
    (24, "P-384"),
    (25, "P-521"),
    (29, "X25519"),
    (4588, "X25519MLKEM768"),
    (256, "ffdhe2048"),
    (257, "ffdhe3072"),
    (25497, "X25519Kyber768Draft00"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_numeric_ja3_parses_into_ids() {
        let parsed = ja3("771,4865-49195-49199,0-23-65281-10-11,29-23,0").unwrap();
        assert_eq!(parsed.version, Some(771));
        assert_eq!(parsed.ciphers, vec![4865, 49195, 49199]);
        assert_eq!(parsed.extensions, vec![0, 23, 65281, 10, 11]);
        assert_eq!(parsed.groups, vec![29, 23]);
        assert_eq!(parsed.point_formats, vec![0]);
    }

    #[test]
    fn names_resolve_and_a_bad_name_is_an_error() {
        let named = ja3("772,TLS_AES_128_GCM_SHA256-TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,0-16,29-X25519,0").unwrap();
        assert_eq!(named.ciphers, vec![4865, 49199]);
        assert_eq!(named.groups, vec![29, 29]);
        let bad = ja3("772,TLS_NOT_A_CIPHER,0-16,29,0").unwrap_err();
        assert!(bad.contains("unknown TLS cipher"), "{bad}");
        let hex = ja3("772,0x1301,0-16,0x001d,0").unwrap();
        assert_eq!(hex.ciphers, vec![0x1301]);
        assert_eq!(hex.groups, vec![0x001d]);
    }

    #[test]
    fn a_ja3_wrong_field_count_is_reported() {
        assert!(ja3("771,4865,0").unwrap_err().contains("5 comma-separated fields"));
    }

    #[test]
    fn an_akamai_string_parses_into_settings_and_a_pseudo_order() {
        let parsed = akamai("1:65536;2:0;4:6291456;6:262144|15663105|m,a,s,p").unwrap();
        assert_eq!(parsed.settings, vec![(1, 65536), (2, 0), (4, 6291456), (6, 262144)]);
        assert_eq!(parsed.window_update, 15663105);
        assert_eq!(parsed.pseudo_order, "m,a,s,p");
        // The pseudo order is optional.
        let no_order = akamai("1:65536|0").unwrap();
        assert_eq!(no_order.pseudo_order, "");
        assert!(akamai("1:65536|0|x,a,s").unwrap_err().contains("m/a/s/p"));
        assert!(akamai("1:65536").unwrap_err().contains("settings|window_update"));
        assert!(akamai("nope:1|0").unwrap_err().contains("not a number"));
    }

    #[test]
    fn applying_a_ja3_sets_the_order_and_the_version_bounds() {
        let mut tls = TlsFingerprint::default();
        let parsed = ja3("772,4865-49199,0-23-65281-10-11,29-23,0").unwrap();
        apply_ja3(&mut tls, &parsed);
        assert_eq!(
            tls.ciphers.as_deref(),
            Some("TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        );
        assert_eq!(tls.curves.as_deref(), Some("X25519:P-256"));
        assert_eq!(tls.extension_order.as_deref(), Some("0-23-65281-10-11"));
        assert_eq!((tls.min_version.as_deref(), tls.max_version.as_deref()), (Some("1.2"), Some("1.3")));

        // A TLS 1.2-only JA3 caps the version.
        let mut tls12 = TlsFingerprint::default();
        let parsed = ja3("771,49199,0-23,23,0").unwrap();
        apply_ja3(&mut tls12, &parsed);
        assert_eq!(tls12.max_version.as_deref(), Some("1.2"));
    }
}
