//! The parts of `prepare` that only the HTTP/3 handshake needs: the TLS
//! overrides that map onto QUIC transport TLS (rather than wreq's
//! `TlsOptions`) and curl_cffi's version spellings.

use crate::policy;
use crate::quic::spec::QuicTls;

use super::Overrides;

/// Accept curl_cffi's spellings (`"tlsv1_2"`, `"TLSv1.3"`, `"1.2"`, ...) as
/// well as the library's own (`"1.2"`), so an `extra_fp` dict maps onto one
/// parser.
pub(super) fn strip_tls_prefix(version: &str) -> Result<&'static str, String> {
    match version.trim().to_ascii_lowercase().as_str() {
        "1" | "1.0" | "tlsv1" | "tlsv1.0" | "tlsv1_0" => Ok("1.0"),
        "1.1" | "tlsv1.1" | "tlsv1_1" => Ok("1.1"),
        "1.2" | "tlsv1.2" | "tlsv1_2" => Ok("1.2"),
        "1.3" | "tlsv1.3" | "tlsv1_3" => Ok("1.3"),
        other => Err(format!("unsupported TLS version {other}")),
    }
}

pub(super) fn apply_quic_tls(tls: &mut QuicTls, overrides: &Overrides) -> Result<(), String> {
    // `sigalgs` applies to both handshakes unless `http3_sigalgs` overrides it;
    // `apply_tls` has already validated that list, because it runs first and
    // fails the whole prepare on an unmapped name. Only the HTTP/3-specific
    // list needs the same check here.
    if let Some(list) = overrides.sigalgs.as_deref() {
        tls.sigalgs_codes = policy::sigalg_codes(&policy::install_sigalgs(list));
        tls.sigalgs = policy::install_sigalgs(list);
    }
    if let Some(enabled) = overrides.enable_alps {
        tls.alps = enabled;
        tls.new_alps &= enabled;
    }
    if let Some(enabled) = overrides.new_alps_codepoint {
        tls.new_alps = enabled;
    }
    if let Some(spec) = overrides.cert_compression.as_deref() {
        tls.cert_compression = policy::cert_compression_names(spec)?;
    }
    if let Some(list) = overrides.ech_config.as_ref() {
        // The other-host branch of `QuicTls`: `apply_tls` already decoded and
        // validated this list for the TCP handshake, so the QUIC ClientHello
        // offers the same real ECH instead of falling back to grease.
        tls.ech_config_list = Some(list.clone());
    }
    if let Some(enabled) = overrides.session_ticket {
        tls.session_ticket = enabled;
    }
    if let Some(enabled) = overrides.permute_extensions {
        tls.permute_extensions = enabled;
    }
    if let Some(enabled) = overrides.grease {
        tls.grease = enabled;
    }
    if let Some(spec) = overrides.extension_order.as_deref() {
        tls.extension_permutation = policy::extension_types(spec)?;
    }
    if let Some(no_check) = overrides.key_usage_no_check {
        tls.enforce_rsa_key_usage = Some(!no_check);
    }
    if let Some(enabled) = overrides.signed_cert_timestamps {
        tls.signed_cert_timestamps = enabled;
    }
    if let Some(enabled) = overrides.status_request {
        tls.status_request = enabled;
    }
    if let Some(creds) = overrides.delegated_credentials.as_deref() {
        tls.delegated_credentials = Some(creds.to_string());
    }
    if let Some(spec) = overrides.trust_anchors.as_deref() {
        tls.trust_anchors = Some(policy::trust_anchors(spec)?.wire);
    }
    if let Some(limit) = overrides.record_size_limit {
        tls.record_size_limit = Some(limit);
    }
    if let Some(limit) = overrides.key_shares_limit {
        tls.limit_key_shares(limit);
    }
    // The TCP lists reach the QUIC ClientHello too: a caller who names
    // `ciphers`/`curves` means both handshakes, exactly as `sigalgs` above
    // already does. Without these two the override was accepted and then
    // dropped on the HTTP/3 path.
    if let Some(list) = overrides.cipher_list.as_deref() {
        tls.ciphers = list.to_string();
    }
    if let Some(list) = overrides.curves.as_deref() {
        tls.curves = list.to_string();
    }
    // HTTP/3-only inputs replace the TCP values on this path.
    if let Some(curves) = overrides.http3_curves.as_deref() {
        tls.curves = curves.to_string();
    }
    if let Some(list) = overrides.http3_sigalgs.as_deref() {
        let installed = policy::install_sigalgs(list);
        if policy::sigalg_codes(&installed).is_none() {
            return Err(policy::unknown_sigalgs_message(&installed));
        }
        tls.sigalgs_codes = policy::sigalg_codes(&installed);
        tls.sigalgs = installed;
    }
    if let Some(spec) = overrides.http3_extension_order.as_deref() {
        tls.extension_permutation = policy::extension_types(spec)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tls_version_spelling_maps_to_the_wire_name() {
        for spelling in ["1", "1.0", "TLSv1", "tlsv1.0", "tlsv1_0", " TLSv1 "] {
            assert_eq!(strip_tls_prefix(spelling).unwrap(), "1.0", "{spelling}");
        }
        assert_eq!(strip_tls_prefix("1.1").unwrap(), "1.1");
        assert_eq!(strip_tls_prefix("TLSv1_2").unwrap(), "1.2");
        assert_eq!(strip_tls_prefix("tlsv1.3").unwrap(), "1.3");
        assert!(strip_tls_prefix("SSLV3").is_err());
    }
}
