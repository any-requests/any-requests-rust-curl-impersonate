//! Reading and writing records as JSON.
//!
//! The schema a record service and a hand-written file both use. Keeping it in
//! one file means the provider layer, the `load_json` helpers and the release
//! tooling all read the same shape.

use serde::Deserialize;

use crate::profile::Profile;

use super::Fingerprint;

/// Parse a JSON document containing one record or a list of records.
pub fn parse_json(text: &str) -> Result<Vec<Fingerprint>, String> {
    #[derive(Deserialize)]
    struct Document {
        fingerprints: Vec<Fingerprint>,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        List(Vec<Fingerprint>),
        // Boxed: `Fingerprint` is ~1 KB and the enum is a one-shot parse
        // result, so an inline `One` would make every `List`/`Named` value pay
        // for it.
        One(Box<Fingerprint>),
        Named(Document),
    }

    let mut records = match serde_json::from_str::<Input>(text).map_err(|error| error.to_string())? {
        Input::List(records) => records,
        Input::One(record) => vec![*record],
        Input::Named(document) => document.fingerprints,
    };
    for record in &mut records {
        if !record.deviations.is_empty() {
            record.deviation_text = Some(record.deviations.join("; "));
        }
    }
    Ok(records)
}

/// Parse a JSON document and register every record.
///
/// Returns the profiles in the same order as the document. A record whose name
/// already resolves is rejected before anything is changed.
pub fn load_json(text: &str) -> Result<Vec<Profile>, String> {
    let records = parse_json(text)?;
    if records.is_empty() {
        return Err("fingerprint document is empty".to_string());
    }
    let mut seen = Vec::new();
    for record in &records {
        if seen.contains(&record.name) {
            return Err(format!("{} appears twice in the document", record.name));
        }
        // Check every name and every wire input before installing anything.
        record.validate()?;
        // `validate` stops at BoringSSL; this builds the client a caller
        // would, so a bad cipher, curve or signature name fails here.
        record.wire_check()?;
        if Profile::find(&record.name).is_some() {
            return Err(format!("{} is already registered", record.name));
        }
        seen.push(record.name.clone());
    }
    let mut profiles = Vec::with_capacity(records.len());
    for record in records {
        profiles.push(record.install()?);
    }
    Ok(profiles)
}

/// Read a JSON document from disk and register every record.
pub fn load_json_file(path: impl AsRef<std::path::Path>) -> Result<Vec<Profile>, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    load_json(&text)
}

/// Serialize records back to JSON.
pub fn to_json(records: &[Fingerprint]) -> Result<String, String> {
    serde_json::to_string_pretty(records).map_err(|error| error.to_string())
}
