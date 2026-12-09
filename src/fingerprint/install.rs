//! Turning a record into a selectable target.
//!
//! A record has a name and the bytes it sends. `install` builds the emulation
//! from those bytes and registers the result so
//! [`Profile::find`](crate::Profile::find) can resolve it. It lives in its own
//! file because registration is the one operation that mutates crate-wide
//! state: every other method on [`Fingerprint`] only reads.

use super::parse;
use super::{find, Fingerprint};
use crate::profile::Profile;

impl Fingerprint {
    /// Register this record under its name.
    ///
    /// The built-in library and the 48 curl-impersonate targets keep their
    /// names. [`Profile::find`] returns the new profile afterwards.
    pub fn install(self) -> Result<Profile, String> {
        if self.name.is_empty() {
            return Err("fingerprint name is empty".to_string());
        }
        if crate::profile::TARGETS.contains(&self.name.as_str()) {
            return Err(format!("{} is already a built-in target", self.name));
        }
        if find(&self.name).is_some() {
            return Err(format!("{} is already in the fingerprint library", self.name));
        }
        if let Some(base) = &self.extends {
            let profile = Profile::find(base).ok_or_else(|| format!("{} extends unknown profile {base}", self.name))?;
            let meta = crate::profile::StoredMeta {
                family: parse::leak(&self.family),
                platform: parse::leak(&self.platform),
                fidelity: self.fidelity,
                deviation: profile.deviation_note(),
                http1_only: profile.http1_only() || self.http1_only(),
                form_boundary: profile.form_boundary(),
                split_cookies: Some(profile.split_cookies()),
            };
            return crate::profile::insert_spec(
                &self.name,
                profile.emulation(),
                profile.http3_profile(),
                profile.http3_status_request(),
                meta,
            );
        }
        let emulation = self.emulation()?;
        let http3 = self.http3_profile()?;
        let http3_status_request = http3.as_ref().map(|_| self.http3.as_ref().and_then(|http3| http3.ocsp_stapling).unwrap_or(false));
        let meta = crate::profile::StoredMeta {
            family: parse::leak(&self.family),
            platform: parse::leak(&self.platform),
            fidelity: self.fidelity,
            deviation: self.deviation_against_linked_build().as_deref().map(parse::leak),
            http1_only: self.http1_only(),
            form_boundary: self.form_boundary(),
            split_cookies: self.split_cookies,
        };
        crate::profile::insert_spec(&self.name, emulation, http3, http3_status_request, meta)
    }
}
