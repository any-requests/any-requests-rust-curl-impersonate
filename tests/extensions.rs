//! Every record's ClientHello, extension by extension, against its capture.
//!
//! The per-record wire tests check a handful of records. This one opens a local
//! TCP listener for **every** captured record in the library and compares the
//! extension ids that reached the wire with the ids in the capture the record
//! was built from. The capture is the source of truth: it is what the real
//! browser or runtime sent, and it is stored in `tools/capture/raw/` beside the
//! record's `source`.
//!
//! Why a full sweep: a Chrome release can add an extension no test names (4832
//! in Chrome 153, 51764 in Chrome 152), and a build can lose the capability to
//! send one (the vendored BoringSSL patch not applied). Both showed up as one
//! missing id in one record's JA4 and nothing else, so a spot check cannot find
//! them and a released binary carried the gap. Here every record, every
//! extension, every build.
//!
//! Three differences are legitimate and are allowed by name:
//!
//! * an id the record's `deviations` explains (a cipher, group or extension
//!   BoringSSL cannot send, e.g. 22 encrypt_then_mac, 50 sigalgs_cert);
//! * extension 41 `pre_shared_key`, which only a resumed connection carries —
//!   the first connection has no cached ticket;
//! * extension 21 `padding`, which the transport adds by its own size rule when
//!   the record leaves padding unset.
//!
//! Anything else is a record that does not reproduce its capture, and the
//! test names the record and the extension id.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rust_curl_impersonate::fingerprint::{self, Padding};
use rust_curl_impersonate::{Client, Profile};

/// `tools/capture/raw/`, resolved from the integration-test binary's location.
fn raw_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("capture").join("raw")
}

/// The capture file a record names in its `source`, when it names one.
fn capture_path(record: &fingerprint::Fingerprint) -> Option<PathBuf> {
    let source = record.source.as_str();
    let at = source.find("tools/capture/raw/")?;
    let rest = &source[at + "tools/capture/raw/".len()..];
    let name: String = rest.chars().take_while(|c| !c.is_whitespace() && *c != ',' && *c != ';').map(|c| c.to_string()).collect();
    let path = raw_dir().join(&name);
    path.is_file().then_some(path)
}

/// The extension id a tls.peet.ws extension label names, or `None` for GREASE.
fn label_id(label: &str) -> Option<u16> {
    if label.contains("GREASE") {
        return None;
    }
    if let Some(at) = label.rfind('(') {
        let inside = label[at + 1..].trim_end_matches(')');
        if let Some(tail) = inside.strip_prefix("0x") {
            return u16::from_str_radix(tail.trim_start_matches("0X"), 16).ok();
        }
        if let Ok(id) = inside.parse() {
            return Some(id);
        }
    }
    if let Some(tail) = label.strip_prefix("Unknown extension ") {
        let tail = tail.trim();
        if let Some(hex) = tail.strip_prefix("0x") {
            return u16::from_str_radix(hex, 16).ok();
        }
        if let Ok(id) = tail.parse() {
            return Some(id);
        }
    }
    None
}

/// Extension ids in a capture JSON document.
fn capture_extension_ids(path: &Path) -> Vec<u16> {
    let text = std::fs::read_to_string(path).expect("capture readable");
    let document: serde_json::Value = serde_json::from_str(&text).expect("capture is JSON");
    let mut ids = Vec::new();
    for entry in document["tls"]["extensions"].as_array().expect("extensions array") {
        if let Some(label) = entry["name"].as_str() {
            if let Some(id) = label_id(label) {
                ids.push(id);
            }
        }
    }
    ids
}

/// Read the first TLS record off a local socket and return its ClientHello body.
async fn read_hello(client: &Client) -> Vec<u8> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = [0u8; 5];
        tokio::io::AsyncReadExt::read_exact(&mut socket, &mut head).await.unwrap();
        assert_eq!(head[0], 0x16, "not a handshake record: {:02x?}", head);
        let length = u16::from_be_bytes([head[3], head[4]]) as usize;
        let mut body = vec![0u8; length];
        tokio::io::AsyncReadExt::read_exact(&mut socket, &mut body).await.unwrap();
        body
    });
    let url = format!("https://localhost:{port}/");
    let _ = tokio::time::timeout(Duration::from_secs(3), client.get(&url).send()).await;
    server.await.unwrap()
}

/// The extension ids in a captured ClientHello body, per RFC 8446 4.1.2.
fn extension_ids(record: &[u8]) -> Vec<u16> {
    assert_eq!(record[0], 1, "not a ClientHello: {:02x?}", &record[..8]);
    let hello = &record[4..];
    let mut pos = 2 + 32;
    pos += 1 + hello[pos] as usize; // session id
    let size = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2 + size; // cipher suites
    pos += 1 + hello[pos] as usize; // compression methods
    let total = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;
    let end = pos + total;
    let mut ids = Vec::new();
    while pos + 4 <= end {
        let kind = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        ids.push(kind);
        pos += 4 + len;
    }
    ids
}

fn is_grease(id: u16) -> bool {
    id & 0x0f0f == 0x0a0a
}

/// Extensions the shipped build must send for these records, whatever the
/// record's deviations say.
///
/// The sweep allows a missing id when the record explains it, which is right
/// for an id BoringSSL has no writer for (22, 49, 50). But the four ids below
/// *are* writable — by the one vendored patch — and a record that claims them
/// exists only because they go out. If the patch falls out of the build, the
/// deviation would start explaining them and the sweep would pass over a real
/// regression. These rows keep it from passing: a missing id that is on this
/// list is a failure even when a deviation names it.
///
/// The list is data, not a duplicate of the records: each row is a record name
/// and the id it requires, and it is checked against the record so a record
/// that stops declaring the id fails here rather than silently losing a row.
const REQUIRED_EXTENSIONS: &[(&str, u16)] = &[
    // Chrome 153-160 and chromium157 carry Chromium's server padding request.
    ("chrome153", 4832),
    ("chrome154", 4832),
    ("chrome155", 4832),
    ("chrome158", 4832),
    ("chrome159", 4832),
    ("chrome160", 4832),
    ("chrome161", 4832),
    ("chromium157", 4832),
    // Chrome 58-70 and the 360 browser send the deprecated ChannelID.
    ("utls_chrome58", 30032),
    ("utls_chrome62", 30032),
    ("utls_chrome70", 30032),
    ("utls_360_11_0", 30032),
    // The draft trust-anchor extension. Chrome 142 and later CFT captures
    // carry it, so every record that declares it must send it.
    ("chrome142_cft", 51764),
    ("chrome143", 51764),
    ("chrome145_cft", 51764),
    ("chrome147", 51764),
    ("chrome148", 51764),
    ("chrome149", 51764),
    ("chrome151_cft", 51764),
    ("chrome153", 51764),
    ("chrome154", 51764),
    ("chrome155", 51764),
    ("chrome158", 51764),
    ("chrome159", 51764),
    ("chrome160", 51764),
    ("chrome161", 51764),
    ("chromium156", 51764),
    ("chromium157", 51764),
    ("tlsclient_chrome146", 51764),
    ("tlsclient_chrome152", 51764),
];

/// Whether this record declares `id` in its captured extension order.
fn declares(record: &fingerprint::Fingerprint, id: u16) -> bool {
    record.tls.extension_order.as_deref().unwrap_or("").split('-').any(|part| part.parse::<u16>() == Ok(id))
}

#[tokio::test(flavor = "multi_thread")]
async fn every_record_reproduces_its_captures_extension_set() {
    let mut checked = 0;
    let mut skipped = 0;
    let mut problems = Vec::new();
    for name in fingerprint::names() {
        let Some(profile) = Profile::find(name) else { continue };
        let Some(record) = profile.fingerprint() else { continue };
        // An alias sends its base's wire bytes; the base is the record to check.
        if record.extends.is_some() {
            skipped += 1;
            continue;
        }
        // A record that cannot build is a gap the sweep reports, not a panic:
        // on a build without the vendored patch the unknown signature
        // code points fail the whole handle, and the message should name the
        // record so the reader knows which one.
        let client = match Client::new(profile) {
            Ok(client) => client,
            Err(error) => {
                problems.push(format!("{name}: client build failed: {error}"));
                continue;
            }
        };
        let body = read_hello(&client).await;
        let wire: Vec<u16> = extension_ids(&body);
        let Some(capture) = capture_path(record) else {
            skipped += 1;
            continue;
        };
        let captured = capture_extension_ids(&capture);

        let missing: Vec<u16> = captured
            .iter()
            .copied()
            .filter(|id| !is_grease(*id))
            .filter(|id| !wire.contains(id))
            // 41 rides on a cached ticket; the first connection never has one.
            .filter(|id| !(*id == 41 && record.tls.pre_shared_key))
            // 21 is BoringSSL's size rule when the record leaves padding unset,
            // and the capture's own 21 may or may not be reproduced byte for
            // byte depending on the hello length.
            .filter(|id| *id != 21 || matches!(record.tls.padding, Some(Padding::Send { .. })))
            // An id the record's deviations already explain is a known gap.
            .filter(|id| !explained_by_deviation(record, *id))
            .collect();
        // An id on REQUIRED_EXTENSIONS must be on the wire even if a deviation
        // explains it: the point of those rows is that the shipped build can
        // send them. A record that no longer declares its row fails too.
        let required: Vec<u16> = REQUIRED_EXTENSIONS.iter().filter(|(row, _)| *row == name).map(|(_, id)| *id).collect();
        for id in required.iter().copied() {
            if !declares(record, id) {
                problems.push(format!("{name}: record no longer declares required extension {id}"));
            }
            if !wire.contains(&id) {
                problems.push(format!("{name}: required extension {id} is not on the wire"));
            }
        }
        let required_missing: Vec<u16> = required.into_iter().filter(|id| !wire.contains(id)).collect();
        let missing: Vec<u16> = missing.into_iter().filter(|id| !required_missing.contains(id)).collect();

        if !missing.is_empty() {
            problems.push(format!(
                "{name}: capture has {missing:?} but the wire does not; deviations {:?}",
                record.deviation()
            ));
        }
        let extra: Vec<u16> = wire
            .iter()
            .copied()
            .filter(|id| !is_grease(*id))
            .filter(|id| !captured.contains(id))
            .filter(|id| !(*id == 21 && record.tls.padding.is_none()))
            .filter(|id| !(*id == 23 && record.deviation().is_some_and(|note| note.contains("extended_master_secret"))))
            .collect();
        if !extra.is_empty() {
            problems.push(format!(
                "{name}: wire sends {extra:?} that the capture does not; deviations {:?}",
                record.deviation()
            ));
        }
        checked += 1;
    }
    assert!(checked >= 230, "expected the whole library, checked {checked}, skipped {skipped}");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Whether the record's `deviations` names extension `id` as a gap.
///
/// The notes list ids as `captured extension 22 (encrypt_then_mac), 49
/// (post_handshake_auth)` — a prose list, so the ids are read out of the clause
/// that starts with `captured extension` rather than by substring matching
/// (`extension 49` would miss the second id).
fn explained_by_deviation(record: &fingerprint::Fingerprint, id: u16) -> bool {
    let Some(note) = record.deviation() else { return false };
    note.split(';').any(|clause| {
        let at = match clause.find("captured extension") {
            Some(at) => at,
            None => return clause.contains(&format!("extension {id} (")) || clause.ends_with(&format!("extension {id}")),
        };
        clause[at..].split(|c: char| !c.is_ascii_digit()).filter_map(|part| part.parse::<u16>().ok()).any(|parsed| parsed == id)
    })
}

/// `REQUIRED_EXTENSIONS` must name exactly the records that declare those ids.
/// A new Chrome record that carries 4832/30032/51764 but is not listed here
/// would let the patch fall out of the build unnoticed for that record.
#[test]
fn required_extension_list_covers_every_declaring_record() {
    let mut listed: Vec<(String, u16)> = Vec::new();
    for (name, id) in REQUIRED_EXTENSIONS {
        listed.push((name.to_string(), *id));
    }
    let mut declared: Vec<(String, u16)> = Vec::new();
    for name in fingerprint::names() {
        let Some(record) = Profile::find(name).and_then(|profile| profile.fingerprint()) else {
            continue;
        };
        if record.extends.is_some() {
            continue;
        }
        for id in [4832u16, 30032, 51764] {
            if declares(record, id) {
                declared.push((name.to_string(), id));
            }
        }
    }
    listed.sort();
    declared.sort();
    assert_eq!(
        listed, declared,
        "REQUIRED_EXTENSIONS drifted from the records: a record declaring 4832/30032/51764 is not listed"
    );
}
