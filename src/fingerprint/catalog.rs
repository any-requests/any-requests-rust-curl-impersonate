//! Record lookup: the built-in library, the registry, and version pools.
//!
//! Which records exist and how a caller enumerates them. Providers supply
//! records (see [`super::provider`]); this file resolves a name, walks a
//! library's versions, and builds a pool. None of it touches the wire.

use std::sync::OnceLock;

use super::json::parse_json;
use super::registry;
use super::Fingerprint;

/// The embedded library. Regenerate with `tools/gen_fingerprints.py`.
const BUILTIN_JSON: &str = include_str!("builtin.json");

/// Every fingerprint embedded in this crate, in file order.
///
/// This is the built-in provider's records only. [`records`] adds the records
/// every other registered provider supplies.
pub fn builtin() -> &'static [Fingerprint] {
    static LIBRARY: OnceLock<&'static [Fingerprint]> = OnceLock::new();
    LIBRARY.get_or_init(|| Box::leak(parse_builtin().expect("built-in fingerprint JSON").into_boxed_slice()))
}

/// Parse the embedded library.
pub(crate) fn parse_builtin() -> Result<Vec<Fingerprint>, String> {
    parse_json(BUILTIN_JSON)
}

/// Every record from every registered provider, in first-provider order.
///
/// When two providers supply a record with the same name, the higher-priority
/// one wins and takes the name's position. The embedded library comes first,
/// so the built-in names keep their order.
pub fn records() -> &'static [&'static Fingerprint] {
    &registry::snapshot().records
}

/// Resolve one fingerprint by name, across every registered provider.
pub fn find(name: &str) -> Option<&'static Fingerprint> {
    registry::snapshot().index.get(name).copied()
}

/// Every resolvable fingerprint's name, in [`records`] order.
pub fn names() -> Vec<&'static str> {
    records().iter().map(|record| record.name.as_str()).collect()
}

/// Every family that has at least one record, in [`records`] order.
pub fn families() -> Vec<&'static str> {
    let mut families = Vec::new();
    for record in records() {
        if !record.family.is_empty() && !families.contains(&record.family.as_str()) {
            families.push(record.family.as_str());
        }
    }
    families
}

/// Records in one family, in [`records`] order.
pub fn by_family(family: &str) -> impl Iterator<Item = &'static Fingerprint> + '_ {
    records().iter().copied().filter(move |record| record.family == family)
}

/// Safari presets and the library/version each one represents.
///
/// The 48 curl-impersonate presets are not capture records, but they are real
/// browser profiles and they include Safari 26.0 and 27.0 - newer than any
/// capture taken here. The enumeration layer has to expose them or a caller
/// could not name the newest Safari at all.
const SAFARI_PRESETS: &[(&str, &str, &str)] = &[
    // (target, library, version)
    ("safari153", "webkit-macos", "15.3"),
    ("safari155", "webkit-macos", "15.5"),
    ("safari170", "webkit-macos", "17.0"),
    ("safari172_ios", "webkit", "17.2"),
    ("safari180", "webkit-macos", "18.0"),
    ("safari180_ios", "webkit", "18.0"),
    ("safari184", "webkit-macos", "18.4"),
    ("safari184_ios", "webkit", "18.4"),
    ("safari260", "webkit-macos", "26.0"),
    ("safari2601", "webkit-macos", "26.0.1"),
    ("safari260_ios", "webkit", "26.0"),
    ("safari270", "webkit-macos", "27.0"),
    ("safari270_ios", "webkit", "27.0"),
];

/// Every request-library name the library distinguishes, in record order.
///
/// The list is the enumeration a caller filters by; a record without a
/// `library` field is one whose stack is not meaningful (a command-line
/// client, a runtime without a platform TLS stack).
pub fn libraries() -> Vec<&'static str> {
    let mut found = Vec::new();
    for record in records() {
        if !record.library.is_empty() && !found.contains(&record.library.as_str()) {
            found.push(record.library.as_str());
        }
    }
    found
}

/// One enumerable entry: either a capture record or a preset that stands in
/// for a browser version no capture was taken at.
#[derive(Debug, Clone, Copy)]
pub enum LibraryEntry {
    /// A capture record from the fingerprint library.
    Capture(&'static Fingerprint),
    /// A curl-impersonate preset, given by the name `Profile::find` accepts.
    Preset(&'static str),
}

impl LibraryEntry {
    /// The name `Profile::find` accepts.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Capture(record) => record.name(),
            Self::Preset(target) => target,
        }
    }

    /// The version this entry represents.
    pub fn version(&self) -> &'static str {
        match self {
            Self::Capture(record) => record.version.as_str(),
            Self::Preset(target) => {
                SAFARI_PRESETS.iter().find(|(name, _, _)| *name == *target).map(|(_, _, version)| *version).unwrap_or("")
            }
        }
    }

    /// The library this entry belongs to.
    pub fn library(&self) -> &'static str {
        match self {
            Self::Capture(record) => record.library.as_str(),
            Self::Preset(target) => {
                SAFARI_PRESETS.iter().find(|(name, _, _)| *name == *target).map(|(_, library, _)| *library).unwrap_or("")
            }
        }
    }
}

/// Every entry of one library: its captures plus its presets, newest first.
///
/// The presets matter for Safari: curl-impersonate ships 26.0 and 27.0,
/// which are newer than every capture in this repository, so leaving them
/// out would make "the newest version" unreachable.
pub fn entries(library: &str) -> Vec<LibraryEntry> {
    let mut found: Vec<LibraryEntry> = by_library(library).map(LibraryEntry::Capture).collect();
    found.extend(
        SAFARI_PRESETS
            .iter()
            .filter(|(_, preset_library, _)| *preset_library == library)
            .map(|(target, _, _)| LibraryEntry::Preset(target)),
    );
    found.sort_by(|left, right| compare_versions(right.version(), left.version()));
    found
}

/// Records that came from one request library, in record order.
pub fn by_library(library: &str) -> impl Iterator<Item = &'static Fingerprint> + '_ {
    records().iter().copied().filter(move |record| record.library == library)
}

/// Every version a library was captured at, newest first.
///
/// Versions are compared as dot-separated numbers, so `"26.0"` sorts ahead
/// of `"18.5"` and `"15.10"` ahead of `"15.9"`.
///
/// An empty result means the library's captures name no version, not that it
/// has no records: `cfnetwork` is built from app profiles that upstream files
/// with `Version: "1"` and whose requests only carry
/// `CFNetwork/1474 Darwin/23.0.0`. Address those libraries by shape with
/// [`distinct_shapes`] or a [`VersionPool`].
pub fn versions(library: &str) -> Vec<&'static str> {
    let mut found: Vec<&'static str> =
        by_library(library).map(|record| record.version.as_str()).filter(|version| !version.is_empty()).collect();
    found.sort_by(|left, right| compare_versions(right, left));
    found.dedup();
    found
}

/// The record whose capture covers `version` of `library`.
///
/// A version is covered when the library has a capture at that version, or
/// when it has captures on both sides of it whose ClientHello is the same
/// shape - Safari 15.5 through 18.0 send one ClientHello, so a lookup for
/// 16.2 returns that shape (with the newest covered version named in
/// [`covering_versions`]).
pub fn for_version(library: &str, version: &str) -> Option<&'static Fingerprint> {
    if let Some(exact) = by_library(library).find(|record| record.version == version) {
        return Some(exact);
    }
    // Walk every capture, not just the distinct shapes: two records that
    // share a shape can bracket a version even though the shape list has
    // already collapsed them into one entry.
    let mut records: Vec<&'static Fingerprint> = by_library(library).collect();
    records.sort_by(|left, right| compare_versions(&left.version, &right.version));
    let mut older: Option<&'static Fingerprint> = None;
    let mut newer: Option<&'static Fingerprint> = None;
    for record in records.iter() {
        match compare_versions(&record.version, version) {
            std::cmp::Ordering::Less => older = Some(record),
            std::cmp::Ordering::Greater => {
                if newer.is_none() {
                    newer = Some(record);
                }
            }
            std::cmp::Ordering::Equal => return Some(record),
        }
    }
    match (older, newer) {
        // Both neighbours exist: they bracket the version, so it is covered
        // only when both sides send the same shape (Safari 15.5-18.0 do).
        (Some(older_record), Some(newer_record)) => {
            if older_record.wire_shape() == newer_record.wire_shape() {
                Some(newer_record)
            } else {
                None
            }
        }
        // Below the oldest capture: the oldest shape is the closest answer.
        (None, Some(newer_record)) => Some(newer_record),
        // Above the newest: the newest shape is the closest answer.
        (Some(older_record), None) => Some(older_record),
        (None, None) => None,
    }
}

/// The entry (capture or preset) that covers `version`, newest preset included.
///
/// Prefer this over [`for_version`] when the caller may name a Safari version
/// newer than any capture: the presets carry Safari 26.0 and 27.0.
pub fn entry_for_version(library: &str, version: &str) -> Option<LibraryEntry> {
    if let Some(exact) = entries(library).into_iter().find(|entry| entry.version() == version) {
        return Some(exact);
    }
    // `entries` sorts newest first. Walk it and keep the smallest entry that
    // is still at or above `version`: that is the nearest one above.
    let all = entries(library);
    let mut nearest_above: Option<LibraryEntry> = None;
    let mut largest_below: Option<LibraryEntry> = None;
    for entry in &all {
        match compare_versions(entry.version(), version) {
            std::cmp::Ordering::Greater => nearest_above = Some(*entry),
            std::cmp::Ordering::Less => {
                if largest_below.is_none() {
                    largest_below = Some(*entry);
                }
            }
            std::cmp::Ordering::Equal => return Some(*entry),
        }
    }
    // Above the newest entry (nothing below either): the newest is the
    // closest thing the library can name.
    nearest_above.or(largest_below)
}

/// The captured versions that share `version`'s ClientHello, oldest first.
///
/// Returns just the exact version when its shape is unique. A caller that
/// asks for 16.2 learns that 15.5-18.0 are the captures behind that shape.
pub fn covering_versions(library: &str, version: &str) -> Vec<&'static str> {
    let Some(record) = for_version(library, version) else {
        return Vec::new();
    };
    let shape = record.wire_shape();
    let mut found: Vec<&'static str> = by_library(library)
        .filter(|candidate| candidate.wire_shape() == shape)
        .map(|candidate| candidate.version.as_str())
        .filter(|candidate| !candidate.is_empty())
        .collect();
    found.sort_by(|left, right| compare_versions(left, right));
    found.dedup();
    found
}

/// The newest record for a library.
pub fn newest(library: &str) -> Option<&'static Fingerprint> {
    by_library(library).max_by(|left, right| compare_versions(&left.version, &right.version))
}

/// One record per distinct wire fingerprint in a library, newest first.
///
/// Several versions often send byte-identical ClientHellos (Safari 15.5
/// through 18.0 are one fingerprint), so a version pool that randomly picks
/// a record would weight those years by how many captures happened to be
/// taken. This returns the distinct shapes instead, which is what a
/// version pool wants when the point is "look like some version of this
/// library" rather than "look like the specific version I named".
pub fn distinct_shapes(library: &str) -> Vec<&'static Fingerprint> {
    // Sort newest first, then keep the first of each shape, so the
    // representative of a shape shared by several releases is their newest
    // (Safari 15.5-18.0 share one shape; 18.0 is the right name for it).
    let mut records: Vec<&'static Fingerprint> = by_library(library).collect();
    records.sort_by(|left, right| compare_versions(&right.version, &left.version));
    distinct_shapes_of(records)
}

/// The OS random source, and the seam a test uses to fake a failed draw.
pub(crate) trait Rng {
    fn bytes(&mut self) -> Option<[u8; 8]>;
}

struct SystemRng;

impl Rng for SystemRng {
    fn bytes(&mut self) -> Option<[u8; 8]> {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).ok().map(|()| bytes)
    }
}

/// One candidate chosen by a random draw, falling back to the first candidate
/// when the source is unavailable so `pick` stays total.
pub(crate) fn pick_by_rng(candidates: &[LibraryEntry], rng: &mut impl Rng) -> Option<LibraryEntry> {
    let Some(bytes) = rng.bytes() else {
        return candidates.first().copied();
    };
    let index = u64::from_be_bytes(bytes) % candidates.len() as u64;
    candidates.get(index as usize).copied()
}

/// Compare two version strings numerically, component by component.
pub(crate) fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let mut left_parts = left.split('.');
    let mut right_parts = right.split('.');
    loop {
        match (left_parts.next(), right_parts.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(a), Some(b)) => {
                let a_num: u64 = a.parse().unwrap_or(0);
                let b_num: u64 = b.parse().unwrap_or(0);
                match a_num.cmp(&b_num) {
                    std::cmp::Ordering::Equal => continue,
                    other => return other,
                }
            }
        }
    }
}

/// A rule for picking one record out of a library's versions.
///
/// The enumeration layer is name-based: `Client::new(pool.pick()?)` after a
/// `VersionPool` chooses. Supported rules cover the common cases without
/// pulling in a random-number dependency at the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PoolRule {
    /// Uniform over the distinct wire shapes, so years that reuse one
    /// ClientHello do not outweigh the others.
    #[default]
    RandomShape,
    /// Uniform over every captured record, so every captured version is
    /// equally likely.
    RandomVersion,
    /// The newest captured version.
    Newest,
    /// A version picked by `Selector` rather than by chance.
    Fixed,
}

/// A pool of records for one library, optionally narrowed to a version range.
///
/// ```
/// use rust_curl_impersonate::fingerprint::{self, PoolRule, VersionPool};
/// let pool = VersionPool::for_library("webkit")
///     .with_rule(PoolRule::RandomShape)
///     .at_least("15.0");
/// if let Some(record) = pool.pick() {
///     let _ = record.name();
/// }
/// ```
#[derive(Debug, Clone)]
pub struct VersionPool {
    library: String,
    rule: PoolRule,
    minimum: Option<String>,
    maximum: Option<String>,
}

impl VersionPool {
    /// A pool over one library's records.
    pub fn for_library(library: impl Into<String>) -> Self {
        Self {
            library: library.into(),
            rule: PoolRule::RandomShape,
            minimum: None,
            maximum: None,
        }
    }

    /// Restricts the pool to versions at or above `version`.
    pub fn at_least(mut self, version: impl Into<String>) -> Self {
        self.minimum = Some(version.into());
        self
    }

    /// Restricts the pool to versions at or below `version`.
    pub fn at_most(mut self, version: impl Into<String>) -> Self {
        self.maximum = Some(version.into());
        self
    }

    /// The rule this pool applies.
    pub fn rule(&self) -> PoolRule {
        self.rule
    }

    /// Chooses the rule.
    pub fn with_rule(mut self, rule: PoolRule) -> Self {
        self.rule = rule;
        self
    }

    /// The library this pool draws from.
    pub fn library(&self) -> &str {
        &self.library
    }

    /// Every entry the pool can return, newest first.
    ///
    /// Presets are included, so a pool over `webkit` offers Safari 27.0 even
    /// though no capture of it exists.
    pub fn candidates(&self) -> Vec<LibraryEntry> {
        let mut found: Vec<LibraryEntry> = entries(&self.library).into_iter().filter(|entry| self.in_range(entry.version())).collect();
        if self.rule == PoolRule::RandomShape {
            found = self.distinct_shapes(found);
        }
        found
    }

    /// One entry chosen by the rule, or the newest when the rule is fixed.
    pub fn pick(&self) -> Option<LibraryEntry> {
        let candidates = self.candidates();
        if candidates.is_empty() {
            return None;
        }
        match self.rule {
            PoolRule::Newest | PoolRule::Fixed => candidates.first().copied(),
            PoolRule::RandomShape | PoolRule::RandomVersion => pick_by_rng(&candidates, &mut SystemRng),
        }
    }

    /// Keep one entry per distinct ClientHello, newest first.
    fn distinct_shapes(&self, candidates: Vec<LibraryEntry>) -> Vec<LibraryEntry> {
        let mut seen: Vec<String> = Vec::new();
        let mut shapes = Vec::new();
        for entry in candidates {
            let shape = match entry {
                LibraryEntry::Capture(record) => record.wire_shape(),
                LibraryEntry::Preset(target) => format!("preset:{target}"),
            };
            if seen.contains(&shape) {
                continue;
            }
            seen.push(shape);
            shapes.push(entry);
        }
        shapes
    }

    fn in_range(&self, version: &str) -> bool {
        if let Some(minimum) = self.minimum.as_deref() {
            if compare_versions(version, minimum) == std::cmp::Ordering::Less {
                return false;
            }
        }
        if let Some(maximum) = self.maximum.as_deref() {
            if compare_versions(version, maximum) == std::cmp::Ordering::Greater {
                return false;
            }
        }
        true
    }
}

/// Distinct wire shapes out of an already sorted record list.
fn distinct_shapes_of(records: Vec<&'static Fingerprint>) -> Vec<&'static Fingerprint> {
    let mut seen = Vec::new();
    let mut shapes = Vec::new();
    for record in records {
        let shape = record.wire_shape();
        if seen.contains(&shape) {
            continue;
        }
        seen.push(shape);
        shapes.push(record);
    }
    shapes
}

/// Inferred family for one of the 48 curl-impersonate targets.
pub fn preset_family(name: &str) -> &'static str {
    if name.starts_with("chrome") || name.starts_with("edge") {
        "chrome"
    } else if name.starts_with("firefox") {
        "firefox"
    } else if name.starts_with("safari") {
        "safari"
    } else if name.starts_with("okhttp") {
        "okhttp"
    } else if name.starts_with("tor") {
        "tor"
    } else {
        "browser"
    }
}

/// Inferred platform for one of the 48 curl-impersonate targets.
pub fn preset_platform(name: &str) -> &'static str {
    if name.ends_with("_android") {
        "android"
    } else if name.ends_with("_ios") {
        "ios"
    } else if name.ends_with("_macos") {
        "macos"
    } else {
        ""
    }
}
