//! One OSV record (an archive entry), parsed defensively. Only the fields
//! matching needs are kept (`karst_vulndb::Advisory`); everything else is skipped unread.
//!
//! What protects the parse:
//! - the zip reader bounds each entry's size before it is inflated (`MAX_ENTRY_BYTES`);
//! - `serde_json` refuses invalid UTF-8, duplicate fields and nesting deeper than 128 levels,
//!   and the record's shape is fixed (typed fields, not a generic JSON value); fields Karst
//!   doesn't read are skipped without being built;
//! - every list is read through [`Capped`], which stops the parse at the item after its cap, so
//!   a 32 MiB entry of a million `{}` items builds at most the cap's worth of structs, never
//!   the million;
//! - every string length and list count is checked against the store's caps
//!   (`karst_vulndb::advisory_problem`) before a record is kept.
//!
//! A record that fails any of this is [`Parsed::Unparsed`], with the reason: the archive's
//! builder counts it, never drops it silently, and never stops the update for it. It also
//! reads the IDs such an entry names, when it can ([`entry_ids`]), so a query can tell
//! whether the entry could have been one of its records.

use std::fmt;
use std::marker::PhantomData;

use karst_base::package::normalize_name;
use karst_vulndb::{
    Advisory, Affected, AffectedRange, MAX_ADVISORY_ID_BYTES, MAX_AFFECTED, MAX_ALIASES,
    MAX_EVENTS, MAX_RANGES, MAX_RECORD_ITEMS, MAX_SEVERITIES, MAX_SUMMARY_BYTES, MAX_VERSIONS,
    RangeEvent, Severity, parts_problem,
};
use serde::Deserialize;
use serde::de::{Deserializer, Error as _, SeqAccess, Visitor};

use crate::target::Target;

thread_local! {
    /// List items built so far in the record being parsed, every list together: [`parse`]
    /// resets it, and each [`Capped`] list counts into it, so a record can't build more than
    /// `MAX_RECORD_ITEMS` items however its lists divide them (16,384 affected packages of
    /// 8,192 versions each would otherwise be within every per-list cap).
    static RAW_ITEMS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a [`Capped`] list's error says, so [`parse`] can tell a cap from malformed JSON.
pub(crate) const CAP_MARKER: &str = "karst: a list longer than its cap";

/// A list of at most `N` items. Deserializing it stops at the first item past `N`: at most
/// `N + 1` items are ever built, whatever the input lists.
#[derive(Debug)]
pub(crate) struct Capped<T, const N: usize>(pub(crate) Vec<T>);

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Capped<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Items<T, const N: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Items<T, N> {
            type Value = Capped<T, N>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {N} items")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // The hint is the input's claim: never trusted past the cap, nor for much.
                let hint = seq.size_hint().unwrap_or(0).min(N).min(1024);
                let mut items = Vec::with_capacity(hint);
                while let Some(item) = seq.next_element()? {
                    let total = RAW_ITEMS.with(|n| {
                        n.set(n.get().saturating_add(1));
                        n.get()
                    });
                    if items.len() == N || total > MAX_RECORD_ITEMS {
                        return Err(A::Error::custom(CAP_MARKER));
                    }
                    items.push(item);
                }
                Ok(Capped(items))
            }
        }

        deserializer.deserialize_seq(Items(PhantomData))
    }
}

/// Resets the per-document item count [`Capped`] lists share: before any parse that uses them.
pub(crate) fn reset_items() {
    RAW_ITEMS.with(|n| n.set(0));
}

/// The items of an optional capped list (absent or `null` is empty).
fn items<T, const N: usize>(list: Option<Capped<T, N>>) -> Vec<T> {
    list.map_or_else(Vec::new, |c| c.0)
}

#[derive(Debug, Deserialize)]
struct RawRecord {
    id: String,
    #[serde(default)]
    modified: Option<String>,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Option<Capped<String, { MAX_ALIASES }>>,
    #[serde(default)]
    upstream: Option<Capped<String, { MAX_ALIASES }>>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    severity: Option<Capped<RawSeverity, { MAX_SEVERITIES }>>,
    #[serde(default)]
    affected: Option<Capped<RawAffected, { MAX_AFFECTED }>>,
}

#[derive(Debug, Deserialize)]
struct RawSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

#[derive(Debug, Deserialize)]
struct RawAffected {
    #[serde(default)]
    package: Option<RawPackage>,
    #[serde(default)]
    ranges: Option<Capped<RawRange, { MAX_RANGES }>>,
    #[serde(default)]
    versions: Option<Capped<String, { MAX_VERSIONS }>>,
}

#[derive(Debug, Deserialize)]
struct RawPackage {
    #[serde(default)]
    ecosystem: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    purl: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Option<Capped<RawEvent, { MAX_EVENTS }>>,
}

#[derive(Debug, Deserialize)]
struct RawEvent {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    last_affected: Option<String>,
    #[serde(default)]
    limit: Option<String>,
}

/// A parsed record: one [`Advisory`] per table it belongs in, holding only that table's
/// affected packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Every field but `affected` (which is empty here): one copy, shared by every table the
    /// record goes to (`karst_vulndb::SharedHead`).
    pub head: Advisory,
    /// `(index into the targets given, the affected packages that table keeps)`, in target
    /// order. Each affected package belongs to at most one target, so it is moved here, never
    /// copied. Empty when no affected package is in any target.
    pub tables: Vec<(usize, Vec<Affected>)>,
}

impl Record {
    pub fn id(&self) -> &str {
        &self.head.id
    }

    pub fn modified(&self) -> &str {
        &self.head.modified
    }
}

/// What one archive entry gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Record(Record),
    /// Not a usable record, and why.
    Unparsed(&'static str),
}

pub const NOT_JSON: &str = "not a JSON OSV record (malformed, invalid UTF-8, too deeply nested, \
                            or a field of the wrong type)";
pub const NO_MODIFIED: &str = "no modified time";
pub const TOO_MANY_ITEMS: &str = "a list longer than Karst's cap for it";
pub const BAD_EVENT: &str = "a range event without exactly one of introduced, fixed, \
                             last_affected or limit";

/// Only the IDs of a record: what [`entry_ids`] reads.
#[derive(Debug, Deserialize)]
struct RawIds {
    id: String,
    #[serde(default)]
    aliases: Option<Capped<String, { MAX_ALIASES }>>,
    #[serde(default)]
    upstream: Option<Capped<String, { MAX_ALIASES }>>,
}

/// Every ID an entry names, its own, its aliases and its upstream IDs: the keys a table
/// would have indexed it under (`karst_vulndb::VulnTable::by_id_limited`), so a query whose
/// searched IDs include none of them could not have found the record had it parsed. Read
/// for an entry [`parse`] refused, with the same parser's protections; every other field is
/// skipped unread. `None` when the IDs themselves can't be read whole: not JSON, no `id`, a
/// list past its cap, or an ID or alias empty, longer than `MAX_ADVISORY_ID_BYTES`, or with a
/// control character (which JSON would escape to six bytes each, so the manifest's IDs stay
/// within `MAX_UNPARSED_IDS` times that cap).
pub fn entry_ids(bytes: &[u8]) -> Option<Vec<String>> {
    reset_items();
    let raw: RawIds = serde_json::from_slice(bytes).ok()?;
    let aliases = items(raw.aliases);
    let upstream = items(raw.upstream);
    if aliases.len().saturating_add(upstream.len()) > MAX_ALIASES {
        return None;
    }
    let mut ids = Vec::with_capacity(1 + aliases.len() + upstream.len());
    ids.push(raw.id);
    ids.extend(aliases);
    ids.extend(upstream);
    if ids.iter().any(|id| {
        id.is_empty() || id.len() > MAX_ADVISORY_ID_BYTES || id.chars().any(char::is_control)
    }) {
        return None;
    }
    ids.sort();
    ids.dedup();
    Some(ids)
}

/// Only a record's ID: what [`entry_id`] reads.
#[derive(Debug, Deserialize)]
struct RawId {
    id: String,
}

/// Only a record's `modified`: what [`entry_modified`] reads. Apart from [`RawId`], so a
/// `modified` of the wrong type never hides the record's ID.
#[derive(Debug, Deserialize)]
struct RawModified {
    modified: String,
}

/// A record's `modified` time as an instant, every other field skipped unread: `None` when
/// the record or its time can't be read. An incremental update refuses a fetched record older
/// than the listing said it is.
pub fn entry_modified(bytes: &[u8]) -> Option<crate::delta::Instant> {
    let raw = serde_json::from_slice::<RawModified>(bytes).ok()?;
    crate::build::rfc3339(&raw.modified)
}

/// A record's own `id`, every other field skipped unread: `None` when it isn't a JSON
/// object with a string `id`. An incremental update checks that a record fetched as
/// `<ID>.json` says it is that ID.
pub fn entry_id(bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<RawId>(bytes).ok().map(|r| r.id)
}

/// Parses one entry for `targets` (all from the entry's archive).
pub fn parse(bytes: &[u8], targets: &[Target]) -> Parsed {
    RAW_ITEMS.with(|n| n.set(0));
    let raw: RawRecord = match serde_json::from_slice(bytes) {
        Ok(raw) => raw,
        Err(e) if e.to_string().contains(CAP_MARKER) => return Parsed::Unparsed(TOO_MANY_ITEMS),
        Err(_) => return Parsed::Unparsed(NOT_JSON),
    };
    match reduce(raw, targets) {
        Ok(record) => Parsed::Record(record),
        Err(why) => Parsed::Unparsed(why),
    }
}

fn reduce(raw: RawRecord, targets: &[Target]) -> Result<Record, &'static str> {
    let modified = raw.modified.ok_or(NO_MODIFIED)?;
    let aliases = items(raw.aliases);
    let upstream = items(raw.upstream);
    // The counts first: cheap, and they bound everything below.
    if aliases.len().saturating_add(upstream.len()) > MAX_ALIASES {
        return Err("too many aliases");
    }
    let affected = items(raw.affected);
    if affected.len() > MAX_AFFECTED {
        return Err("too many affected packages");
    }
    let summary = raw.summary.map(|s| truncate(s, MAX_SUMMARY_BYTES));
    let severity: Vec<Severity> = items(raw.severity)
        .into_iter()
        .map(|s| Severity {
            kind: s.kind,
            score: s.score,
        })
        .collect();
    let head = Advisory {
        id: raw.id,
        modified,
        withdrawn: raw.withdrawn,
        aliases,
        upstream,
        summary,
        severity,
        affected: Vec::new(),
    };
    // Checked even when no table keeps it: the ID is what deduplication compares.
    if let Some(why) = parts_problem(&head, &[]) {
        return Err(why);
    }
    let mut tables: Vec<(usize, Vec<Affected>)> = Vec::new();
    for entry in affected {
        let Some(package) = entry.package else {
            continue;
        };
        let (Some(ecosystem), Some(name)) = (package.ecosystem, package.name) else {
            continue;
        };
        // Targets have distinct keys, and `holds` matches one release's spellings only, so an
        // affected package belongs to at most one target.
        let Some((i, target)) = targets
            .iter()
            .enumerate()
            .find(|(_, t)| t.holds(&ecosystem))
        else {
            continue;
        };
        let ranges = items(entry.ranges)
            .into_iter()
            .map(range)
            .collect::<Result<Vec<_>, _>>()?;
        let kept = Affected {
            ecosystem,
            key: normalize_name(&target.ecosystem(), &name),
            name,
            purl: package.purl,
            versions: items(entry.versions),
            ranges,
        };
        match tables.iter_mut().find(|(t, _)| *t == i) {
            Some((_, list)) => list.push(kept),
            None => tables.push((i, vec![kept])),
        }
    }
    tables.sort_by_key(|(i, _)| *i);
    for (_, affected) in &tables {
        if let Some(why) = parts_problem(&head, affected) {
            return Err(why);
        }
    }
    Ok(Record { head, tables })
}

fn range(raw: RawRange) -> Result<AffectedRange, &'static str> {
    let events = items(raw.events)
        .into_iter()
        .map(
            |e| match (e.introduced, e.fixed, e.last_affected, e.limit) {
                (Some(v), None, None, None) => Ok(RangeEvent::Introduced(v)),
                (None, Some(v), None, None) => Ok(RangeEvent::Fixed(v)),
                (None, None, Some(v), None) => Ok(RangeEvent::LastAffected(v)),
                (None, None, None, Some(v)) => Ok(RangeEvent::Limit(v)),
                _ => Err(BAD_EVENT),
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    Ok(AffectedRange {
        kind: raw.kind,
        events,
    })
}

/// `text` cut to at most `max` bytes, at a character boundary.
/// `text` cut to at most `max` bytes at a character boundary. A cut string is reallocated to
/// its new length, so what is retained (and charged by length) never keeps the original
/// allocation.
pub(crate) fn truncate(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.shrink_to_fit();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_cut_string_keeps_no_more_than_its_cut_length() {
        let cut = truncate("x".repeat(1 << 20), 1024);
        assert_eq!(cut.len(), 1024);
        // shrink_to_fit may leave a little slack, never the original megabyte.
        assert!(cut.capacity() < 4096, "{}", cut.capacity());
        let short = truncate("short".to_owned(), 1024);
        assert_eq!(short, "short");
    }

    #[test]
    fn an_entry_past_a_cap_still_gives_its_ids() {
        let events: Vec<_> = (0..MAX_EVENTS + 1)
            .map(|i| json!({"introduced": i.to_string()}))
            .collect();
        let entry = json!({
            "id": "PYSEC-2011-32",
            "modified": "2026-07-09T16:11:00Z",
            "aliases": ["CVE-2011-1948", "GHSA-x"],
            "upstream": ["CVE-2011-1948"],
            "affected": [{"package": {"ecosystem": "PyPI", "name": "plone"},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]
        })
        .to_string();
        assert_eq!(
            parse(entry.as_bytes(), &targets(&["PyPI"])),
            Parsed::Unparsed(TOO_MANY_ITEMS)
        );
        assert_eq!(
            entry_ids(entry.as_bytes()),
            Some(vec![
                "CVE-2011-1948".to_owned(),
                "GHSA-x".to_owned(),
                "PYSEC-2011-32".to_owned()
            ])
        );
    }

    #[test]
    fn ids_that_cant_be_read_whole_give_none() {
        let long = "C".repeat(MAX_ADVISORY_ID_BYTES + 1);
        for entry in [
            "not JSON".to_owned(),
            json!({"modified": "2026-01-01T00:00:00Z"}).to_string(),
            json!({"id": ""}).to_string(),
            json!({"id": long}).to_string(),
            json!({"id": "A", "aliases": [""]}).to_string(),
            json!({"id": "A", "upstream": [long]}).to_string(),
            json!({"id": "A", "aliases": vec!["CVE-1"; MAX_ALIASES + 1]}).to_string(),
            json!({"id": "A", "aliases": vec!["CVE-1"; MAX_ALIASES / 2 + 1],
                   "upstream": vec!["CVE-2"; MAX_ALIASES / 2 + 1]})
            .to_string(),
            json!({"id": "A", "aliases": [1]}).to_string(),
            json!({"id": "A", "aliases": ["CVE-\u{1}"]}).to_string(),
            json!({"id": "A\u{7f}"}).to_string(),
        ] {
            assert_eq!(entry_ids(entry.as_bytes()), None, "{entry:.80}");
        }
    }

    fn targets(names: &[&str]) -> Vec<Target> {
        names.iter().filter_map(|n| Target::parse(n).ok()).collect()
    }

    fn record(parsed: Parsed) -> Option<Record> {
        match parsed {
            Parsed::Record(record) => Some(record),
            Parsed::Unparsed(_) => None,
        }
    }

    fn unparsed(bytes: &[u8]) -> Option<&'static str> {
        match parse(bytes, &targets(&["PyPI"])) {
            Parsed::Unparsed(why) => Some(why),
            Parsed::Record(_) => None,
        }
    }

    fn pypi(name: &str) -> serde_json::Value {
        json!({
            "id": "GHSA-xxxx-yyyy-zzzz",
            "modified": "2026-11-01T00:00:00Z",
            "aliases": ["CVE-2026-0001", "PYSEC-2026-1"],
            "summary": "Remote code execution",
            "details": "long text Karst never keeps",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}],
            "affected": [{
                "package": {"ecosystem": "PyPI", "name": name, "purl": "pkg:pypi/requests"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "2.32.0"}
                ]}, {"type": "GIT", "repo": "https://example.invalid/r", "events": [
                    {"introduced": "abc"}, {"limit": "def"}
                ]}],
                "versions": ["2.31.0"],
                "database_specific": {"source": "x"}
            }],
            "references": [{"type": "WEB", "url": "https://example.invalid"}]
        })
    }

    #[test]
    fn a_record_keeps_what_matching_needs() -> Result<(), String> {
        let bytes = pypi("Requests_Lib").to_string();
        let parsed = record(parse(bytes.as_bytes(), &targets(&["PyPI"]))).ok_or("unparsed")?;
        assert_eq!(parsed.id(), "GHSA-xxxx-yyyy-zzzz");
        let [(0, kept)] = parsed.tables.as_slice() else {
            return Err(format!("{:?}", parsed.tables));
        };
        let head = &parsed.head;
        assert_eq!(head.aliases, ["CVE-2026-0001", "PYSEC-2026-1"]);
        assert_eq!(head.summary.as_deref(), Some("Remote code execution"));
        assert_eq!(head.severity.len(), 1);
        assert!(head.affected.is_empty());
        let [affected] = kept.as_slice() else {
            return Err("one affected package".to_owned());
        };
        // Keyed as the dependency index keys PyPI names (PEP 503).
        assert_eq!(affected.name, "Requests_Lib");
        assert_eq!(affected.key, "requests-lib");
        assert_eq!(affected.versions, ["2.31.0"]);
        assert_eq!(
            affected.ranges.first().map(|r| r.events.clone()),
            Some(vec![
                RangeEvent::Introduced("0".to_owned()),
                RangeEvent::Fixed("2.32.0".to_owned())
            ])
        );
        assert_eq!(affected.ranges.get(1).map(|r| r.kind.as_str()), Some("GIT"));
        Ok(())
    }

    #[test]
    fn a_distribution_record_is_split_by_release() -> Result<(), String> {
        let bytes = json!({
            "id": "USN-1-1",
            "modified": "2026-11-01T00:00:00Z",
            "upstream": ["CVE-2026-0002"],
            "affected": [
                {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "openssl"},
                 "versions": ["3.0.2-0ubuntu1"]},
                {"package": {"ecosystem": "Ubuntu:Pro:22.04:LTS", "name": "openssl"}},
                {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"}},
                {"package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "openssl"}}
            ]
        })
        .to_string();
        let parsed = record(parse(
            bytes.as_bytes(),
            &targets(&["Ubuntu:22.04", "Ubuntu:24.04", "Ubuntu:18.04"]),
        ))
        .ok_or("unparsed")?;
        let kept: Vec<(usize, Vec<&str>)> = parsed
            .tables
            .iter()
            .map(|(i, a)| (*i, a.iter().map(|p| p.ecosystem.as_str()).collect()))
            .collect();
        assert_eq!(
            kept,
            [(0, vec!["Ubuntu:22.04:LTS"]), (1, vec!["Ubuntu:24.04:LTS"])]
        );
        // The head is one copy, whatever the number of tables.
        assert_eq!(parsed.head.upstream, ["CVE-2026-0002"]);
        Ok(())
    }

    #[test]
    fn a_record_for_no_target_parses_but_keeps_nothing() -> Result<(), String> {
        let bytes = pypi("requests").to_string();
        let parsed = record(parse(bytes.as_bytes(), &targets(&["npm"]))).ok_or("unparsed")?;
        assert!(parsed.tables.is_empty());
        Ok(())
    }

    #[test]
    fn hostile_records_are_unparsed_with_a_reason() {
        // Not JSON, not an object, the wrong types, no ID.
        for bytes in [
            &b""[..],
            b"{",
            b"[]",
            b"null",
            br#"{"id": 5, "modified": "x"}"#,
            br#"{"modified": "x"}"#,
            br#"{"id": "A", "modified": "x", "affected": {"package": 1}}"#,
            br#"{"id": "A", "modified": "x", "aliases": [1]}"#,
        ] {
            assert_eq!(unparsed(bytes), Some(NOT_JSON), "{bytes:?}");
        }
        // Invalid UTF-8 inside a string.
        assert_eq!(
            unparsed(b"{\"id\": \"A\xff\xfe\", \"modified\": \"x\"}"),
            Some(NOT_JSON)
        );
        // A field given twice.
        assert_eq!(
            unparsed(br#"{"id": "A", "id": "B", "modified": "x"}"#),
            Some(NOT_JSON)
        );
        // Deep nesting where Karst reads a list: refused, not a stack overflow.
        let deep = format!(
            "{{\"id\": \"A\", \"modified\": \"x\", \"aliases\": {}{}}}",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert_eq!(unparsed(deep.as_bytes()), Some(NOT_JSON));
        // In a field Karst never reads, serde_json skips it iteratively (no recursion), so it
        // costs one byte of state per level and the record still parses.
        let ignored = format!(
            "{{\"id\": \"A\", \"modified\": \"x\", \"details\": {}{}}}",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert_eq!(unparsed(ignored.as_bytes()), None);
        assert_eq!(unparsed(br#"{"id": "A"}"#), Some(NO_MODIFIED));
    }

    #[test]
    fn oversized_fields_are_unparsed_not_truncated() {
        let mut long_id = pypi("requests");
        long_id["id"] = json!("G".repeat(1_000));
        assert!(unparsed(long_id.to_string().as_bytes()).is_some());

        let mut long_name = pypi("requests");
        long_name["affected"][0]["package"]["name"] = json!("n".repeat(5_000));
        assert!(unparsed(long_name.to_string().as_bytes()).is_some());

        let mut many_aliases = pypi("requests");
        many_aliases["aliases"] = json!(vec!["CVE-1"; MAX_ALIASES + 1]);
        assert_eq!(
            unparsed(many_aliases.to_string().as_bytes()),
            Some(TOO_MANY_ITEMS)
        );
        // Aliases and upstream IDs together, each list under its own cap.
        let mut both = pypi("requests");
        both["aliases"] = json!(vec!["CVE-1"; MAX_ALIASES / 2 + 1]);
        both["upstream"] = json!(vec!["CVE-2"; MAX_ALIASES / 2 + 1]);
        assert_eq!(
            unparsed(both.to_string().as_bytes()),
            Some("too many aliases")
        );

        let mut long_version = pypi("requests");
        long_version["affected"][0]["versions"] = json!(["9".repeat(10_000)]);
        assert!(unparsed(long_version.to_string().as_bytes()).is_some());

        let mut bad_event = pypi("requests");
        bad_event["affected"][0]["ranges"][0]["events"] =
            json!([{"introduced": "0", "fixed": "1"}]);
        assert_eq!(unparsed(bad_event.to_string().as_bytes()), Some(BAD_EVENT));
        bad_event["affected"][0]["ranges"][0]["events"] = json!([{}]);
        assert_eq!(unparsed(bad_event.to_string().as_bytes()), Some(BAD_EVENT));
    }

    #[test]
    fn a_long_summary_is_cut_at_a_character_boundary() -> Result<(), String> {
        let mut long = pypi("requests");
        long["summary"] = json!("é".repeat(MAX_SUMMARY_BYTES));
        let parsed =
            record(parse(long.to_string().as_bytes(), &targets(&["PyPI"]))).ok_or("unparsed")?;
        let summary = parsed.head.summary.clone().unwrap_or_default();
        assert!(summary.len() <= MAX_SUMMARY_BYTES && summary.len() >= MAX_SUMMARY_BYTES - 1);
        assert!(summary.chars().all(|c| c == 'é'));
        Ok(())
    }

    #[test]
    fn unknown_fields_and_null_lists_are_accepted() -> Result<(), String> {
        let bytes = br#"{"id": "A", "modified": "x", "aliases": null, "affected": null,
                         "schema_version": "1.7.0", "future_field": {"a": [1, 2]}}"#;
        let parsed = record(parse(bytes, &targets(&["PyPI"]))).ok_or("unparsed")?;
        assert_eq!(parsed.id(), "A");
        assert!(parsed.tables.is_empty());
        Ok(())
    }

    thread_local! {
        static BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Counts how many are built.
    struct Counted;

    impl<'de> Deserialize<'de> for Counted {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            serde::de::IgnoredAny::deserialize(deserializer)?;
            BUILT.with(|b| b.set(b.get() + 1));
            Ok(Counted)
        }
    }

    #[test]
    fn a_capped_list_stops_at_the_item_after_its_cap() {
        let million = format!("[{}{{}}]", "{},".repeat(999_999));
        BUILT.with(|b| b.set(0));
        let result = serde_json::from_str::<Capped<Counted, 10>>(&million);
        assert!(result.is_err_and(|e| e.to_string().contains(CAP_MARKER)));
        assert_eq!(BUILT.with(std::cell::Cell::get), 11);
        let ten = format!("[{}{{}}]", "{},".repeat(9));
        assert_eq!(
            serde_json::from_str::<Capped<Counted, 10>>(&ten)
                .map(|c| c.0.len())
                .ok(),
            Some(10)
        );
    }

    #[test]
    fn a_million_empty_affected_packages_are_refused_at_the_cap() {
        let bytes = format!(
            "{{\"id\": \"A\", \"modified\": \"x\", \"affected\": [{}{{}}]}}",
            "{},".repeat(999_999)
        );
        assert!(bytes.len() < 4 << 20);
        assert_eq!(unparsed(bytes.as_bytes()), Some(TOO_MANY_ITEMS));
        // Under the cap, the same shape parses (each `{}` names no package, so none is kept).
        let fine = format!(
            "{{\"id\": \"A\", \"modified\": \"x\", \"affected\": [{}{{}}]}}",
            "{},".repeat(MAX_AFFECTED - 1)
        );
        assert_eq!(unparsed(fine.as_bytes()), None);
    }

    #[test]
    fn lists_within_their_own_caps_but_too_many_together_are_refused() {
        // 20 affected packages of 8,000 versions: each list within its cap, 160,020 together.
        let versions = format!("[{}\"1\"]", "\"1\",".repeat(7_999));
        let package = format!(
            "{{\"package\": {{\"ecosystem\": \"PyPI\", \"name\": \"p\"}}, \"versions\": {versions}}}"
        );
        let affected = vec![package; 20].join(",");
        let bytes = format!("{{\"id\": \"A\", \"modified\": \"x\", \"affected\": [{affected}]}}");
        assert_eq!(unparsed(bytes.as_bytes()), Some(TOO_MANY_ITEMS));
        // And the count starts again for the next record.
        assert_eq!(
            unparsed(br#"{"id": "B", "modified": "x", "aliases": ["C"]}"#),
            None
        );
    }
}
