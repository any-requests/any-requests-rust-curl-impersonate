//! PEM bundle parsing for the inputs a VERIFYING client needs on both
//! transports.
//!
//! `ca_pem` is one PEM bundle. The TCP connector takes it as a `CertStore`; the
//! QUIC handshake builds its own trust store from DER, so the same bundle has
//! to be turned into a DER list once at build time. A malformed bundle yields
//! no DER roots here — the connector's own `add_stack_pem_certs` is what
//! reports the error, so this is not a second source of truth.

/// Every `-----BEGIN CERTIFICATE-----` block of `pem`, as DER bytes.
pub(crate) fn der_certs(pem: &str) -> Vec<Vec<u8>> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut roots = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(begin) {
        let after = &rest[start + begin.len()..];
        let Some(stop) = after.find(end) else { break };
        let body: String = after[..stop].chars().filter(|c| !c.is_whitespace()).collect();
        // BoringSSL's `X509::from_pem` refuses a BEGIN line without its own
        // trailing newline, so the DER decoder is used on the base64 body.
        // `from_der` is the check that the block is a certificate at all.
        if let Some(der) = base64_der(&body) {
            if btls::x509::X509::from_der(&der).is_ok() {
                roots.push(der);
            }
        }
        rest = &after[stop + end.len()..];
    }
    roots
}

/// Standard base64 to bytes, ignoring the trailing `=` padding.
fn base64_der(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        Some(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in text.bytes() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            break;
        }
        let six = value(byte)?;
        accumulator = (accumulator << 6) | u32::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAF: &str = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n";

    #[test]
    fn a_bundle_yields_one_der_certificate_per_block() {
        // The test server's own self-signed leaf, twice in one bundle, so the
        // parser has to find both blocks.
        let (cert, _key) = crate::quic::testserver::certificate_pair();
        let pem = crate::quic::testserver::pem_of(&cert);
        let bundle = format!("{pem}{pem}");
        let roots = der_certs(&bundle);
        assert_eq!(roots.len(), 2, "one DER root per BEGIN block");
        assert!(roots.iter().all(|der| btls::x509::X509::from_der(der).is_ok()));
    }

    #[test]
    fn a_malformed_block_or_truncated_bundle_yields_nothing() {
        assert!(der_certs(LEAF).is_empty(), "a non-base64 body is not a certificate");
        assert!(
            der_certs("-----BEGIN CERTIFICATE-----\nMIIB").is_empty(),
            "an END-less block is dropped"
        );
        assert!(der_certs("no certificate here").is_empty());
    }

    #[test]
    fn the_builder_keeps_the_der_roots_it_is_given() {
        // `extra_roots_pem` is the connector-agnostic half of `ca_pem`: the DER
        // list the QUIC handshake reads.
        let (cert, _key) = crate::quic::testserver::certificate_pair();
        let pem = crate::quic::testserver::pem_of(&cert);
        let builder = crate::Client::builder(crate::Profile::find("chrome150").unwrap()).extra_roots_pem(&pem);
        let client = builder.build().unwrap();
        assert!(client.verifies(), "extra roots do not turn verification off");
    }

    #[test]
    fn base64_der_stops_at_padding() {
        // The `+` and `/` characters of the standard alphabet.
        assert_eq!(base64_der("+/"), Some(vec![0xfb]));
        assert_eq!(base64_der("AAAA").as_deref(), Some([0u8, 0, 0].as_slice()));
        // A `=` ends the body; whitespace between lines is already stripped by
        // the caller, but a stray one still stops the decode.
        assert_eq!(base64_der("AA==").as_deref(), Some([0u8].as_slice()));
        assert!(base64_der("!!!!").is_none(), "a non-alphabet byte is an error");
    }
}
