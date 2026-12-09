//! Preset strings to the transport's own enums.
//!
//! A capture names its ALPN protocols, TLS version bounds and key-exchange
//! groups as strings; BoringSSL takes typed enums. This file is the only place
//! that mapping lives, so a new group or protocol is added here rather than in
//! every caller.
//!
//! Extension types and certificate compressors are parsed by `policy` and
//! `profile::compress` directly — one implementation each, no forwarding
//! wrapper in between.

use wreq::tls::{AlpnProtocol, KeyShare, TlsVersion};

/// Leak one string so a derived value can live as long as a `StoredMeta`.
///
/// Used where a lookup (a record's deviation against the linked build) has to
/// become `&'static str` because the stored metadata outlives the call. The
/// values are one per installed record, taken at registration.
pub fn leak(value: &str) -> &'static str {
    Box::leak(value.to_string().into_boxed_str())
}

pub(crate) fn alpn(name: &str) -> Result<AlpnProtocol, String> {
    match name {
        "h2" => Ok(AlpnProtocol::HTTP2),
        "http/1.1" => Ok(AlpnProtocol::HTTP1),
        "h3" => Ok(AlpnProtocol::HTTP3),
        other => Err(format!("unsupported ALPN protocol {other}")),
    }
}

pub(crate) fn parse_version(version: &str) -> Result<TlsVersion, String> {
    match version {
        "1.0" => Ok(TlsVersion::TLS_1_0),
        "1.1" => Ok(TlsVersion::TLS_1_1),
        "1.2" => Ok(TlsVersion::TLS_1_2),
        "1.3" => Ok(TlsVersion::TLS_1_3),
        other => Err(format!("unsupported TLS version {other}")),
    }
}

pub(crate) fn key_shares(spec: &str) -> Result<Vec<KeyShare>, String> {
    let mut shares = Vec::new();
    for name in spec.split(':') {
        if name.is_empty() {
            continue;
        }
        let share = match name {
            "P-256" | "P256" => KeyShare::P256,
            "P-384" | "P384" => KeyShare::P384,
            "P-521" | "P521" => KeyShare::P521,
            "X25519" => KeyShare::X25519,
            "X25519MLKEM768" => KeyShare::X25519_MLKEM768,
            "X25519Kyber768Draft00" => KeyShare::X25519_KYBER768_DRAFT00,
            "P256Kyber768Draft00" => KeyShare::P256_KYBER768_DRAFT00,
            "MLKEM1024" => KeyShare::MLKEM1024,
            "ffdhe2048" | "dhe2048" => KeyShare::FFDHE2048,
            "ffdhe3072" | "dhe3072" => KeyShare::FFDHE3072,
            other => return Err(format!("unsupported key share group {other}")),
        };
        shares.push(share);
    }
    Ok(shares)
}
