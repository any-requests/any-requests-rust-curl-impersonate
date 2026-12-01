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

impl Fingerprint {
    /// Build the wire options for this record.
    ///
    /// An alias delegates to the base profile. The result is not cached, so a
    /// caller can modify its copy without changing the library.
    pub fn emulation(&self) -> Result<Emulation, String> {
        if let Some(base) = &self.extends {
            let profile = Profile::find(base).ok_or_else(|| format!("{} extends unknown profile {base}", self.name))?;
            return Ok(profile.emulation());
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
