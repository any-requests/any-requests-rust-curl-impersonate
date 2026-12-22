//! Building the transport options a record describes.
//!
//! `emulation` is the join between this module and `wreq`: it reads the TLS,
//! HTTP/2 and header fields and hands back one `Emulation`. It sits in its own
//! file because it is the only `Fingerprint` method that reads the profile
//! module's types — keeping it here lets `catalog`, `codec`, `json` and `parse`
//! stay free of that dependency, which is what keeps the module graph acyclic
//! as `scripts/check_structure.py` asserts.

use super::Fingerprint;
use super::Http2Fingerprint;
use crate::profile::Profile;
use wreq::Emulation;

/// Replace the base emulation's cipher list, curves and extension order with
/// the ones the record names.
fn apply_tls_lists(emulation: &mut Emulation, tls: &super::TlsFingerprint) {
    let Some(options) = emulation.tls_options.as_mut() else { return };
    if let Some(list) = tls.ciphers.as_deref() {
        options.cipher_list = Some(std::borrow::Cow::Owned(list.to_string()));
    }
    if let Some(list) = tls.curves.as_deref() {
        options.curves_list = Some(std::borrow::Cow::Owned(list.to_string()));
    }
    // Only the *order* of the base's own extensions is rewritten: a record's
    // extension list in JA3 form names ids, and the engine has to keep using
    // the set the base profile carries (which BoringSSL can send).
    if let Some(spec) = tls.extension_order.as_deref() {
        if let (Ok(types), Some(existing)) = (crate::policy::extension_types(spec), options.extension_permutation.as_ref()) {
            let reordered: Vec<wreq::tls::ExtensionType> =
                types.into_iter().filter(|kind| existing.iter().any(|have| have == kind)).collect();
            if !reordered.is_empty() {
                options.extension_permutation = Some(std::borrow::Cow::Owned(reordered));
            }
        }
    }
}

impl Fingerprint {
    /// Build the wire options for this record.
    ///
    /// An alias delegates to the base profile. The result is not cached, so a
    /// caller can modify its copy without changing the library.
    pub fn emulation(&self) -> Result<Emulation, String> {
        if let Some(base) = &self.extends {
            let profile = Profile::find(base).ok_or_else(|| format!("{} extends unknown profile {base}", self.name))?;
            let mut emulation = profile.emulation();
            // A record that extends a preset still carries its own TLS lists:
            // that is how a JA3-style record changes the ClientHello while
            // keeping the base browser's protocol shape.
            apply_tls_lists(&mut emulation, &self.tls);
            return Ok(emulation);
        }
        let tls = self.tls_options()?;
        let http2 = self.http2.as_ref().map(Http2Fingerprint::options).transpose()?;
        let (headers, order) = self.header_map()?;
        let mut builder = Emulation::builder().tls_options(tls);
        if let Some(http2) = http2 {
            builder = builder.http2_options(http2);
        }
        if !headers.is_empty() {
            builder = builder.headers(headers).orig_headers(order);
        }
        Ok(builder.build(wreq::Group::new(self.name.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::profile::Profile;

    #[test]
    fn a_records_tls_lists_are_applied_over_its_base() {
        // A record that extends `chrome150` but names its own ciphers, curves
        // and extension order changes the base's ClientHello through this path.
        let mut record = Fingerprint {
            name: "lab-client".to_string(),
            ..Default::default()
        };
        record.extends = Some("chrome150".to_string());
        record.tls.ciphers = Some("TLS_AES_128_GCM_SHA256".to_string());
        record.tls.curves = Some("X25519".to_string());
        // The base has no captured permutation here, so the order is ignored;
        // with one it reorders. Assert the record's ciphers reach the output.
        record.tls.extension_order = Some("0-5-10".to_string());
        let emulation = record.emulation().unwrap();
        let tls = emulation.tls_options.as_ref().expect("tls options");
        assert_eq!(tls.cipher_list.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
        assert_eq!(tls.curves_list.as_deref(), Some("X25519"));
    }

    #[test]
    fn a_records_extension_order_reorders_a_base_that_has_one() {
        // The reorder branch needs a base emulation that already carries an
        // extension order. `chrome150` does not, so build one by hand and run
        // the same helper on it.
        let mut emulation = wreq::Emulation::builder().tls_options(wreq::tls::TlsOptions::builder().build()).build(wreq::Group::new("lab"));
        let tls = emulation.tls_options.as_mut().unwrap();
        let existing: Vec<wreq::tls::ExtensionType> = (0u16..11).map(wreq::tls::ExtensionType::from).collect();
        tls.extension_permutation = Some(std::borrow::Cow::Owned(existing));
        let fingerprint = crate::fingerprint::TlsFingerprint {
            extension_order: Some("0-5-10".to_string()),
            ..Default::default()
        };
        apply_tls_lists(&mut emulation, &fingerprint);
        let permutation = emulation.tls_options.as_ref().unwrap().extension_permutation.as_ref().unwrap();
        assert_eq!(permutation.len(), 3, "the three ids survive reordered");
    }

    #[test]
    fn a_record_with_only_a_cipher_list_leaves_the_curves_alone() {
        let base = Profile::find("chrome150").unwrap().emulation().tls_options.as_ref().unwrap().curves_list.clone();
        let mut record = Fingerprint {
            name: "lab-client".to_string(),
            ..Default::default()
        };
        record.extends = Some("chrome150".to_string());
        record.tls.ciphers = Some("TLS_AES_128_GCM_SHA256".to_string());
        let emulation = record.emulation().unwrap();
        assert_eq!(emulation.tls_options.as_ref().unwrap().curves_list, base);
    }
}
