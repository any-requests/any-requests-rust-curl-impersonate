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
