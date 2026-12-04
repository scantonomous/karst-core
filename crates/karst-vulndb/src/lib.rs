//! The local vulnerability database `karst db update` writes and `karst query cve` reads:
//! OSV advisories, reduced to the fields matching needs, one table per
//! OSV ecosystem Karst evaluates.
//!
//! ```text
//! <store>/osv/current                   the published database's directory name; moved last
//! <store>/osv/previous                  the one `current` named before the last update
//! <store>/osv/db-<stamp>/manifest.json  what was fetched, when, from where, and what is missing
//! <store>/osv/db-<stamp>/<target>.osv   one table per target ecosystem (`Debian:12`, `PyPI`)
//! <store>/osv/.partial-<db name>/       an update in progress; renamed into place when complete
//! <store>/osv/lock                      one update at a time
//! ```
//!
//! An update builds everything in its `.partial-` directory, syncs it, renames it into place
//! and only then moves `current`, so a failed or interrupted update leaves the previous
//! database exactly as it was. Once `current` has moved the update is published: anything that
//! fails after that (a sync, removing an old database) is a warning, never a failure.
//! Directories are `0700` and files `0600`. Nothing in the database comes from a
//! snapshot: it is public advisory data, and an update needs only the ecosystems' names.
//!
//! **Concurrent readers.** A reader resolves `current` once ([`VulnDbDir::open`]) and then
//! opens tables from that directory. Publishing keeps the database `current` named before the
//! swap (recorded in `previous`) and removes only older ones, so a reader that resolved
//! `current` just before an update still finds its tables. Its directory is removed by the
//! update after that one: a reader should not hold a [`VulnDb`] across two updates.
//!
//! **Table format** (`<target>.osv`): the framing and hostile-input discipline of `files.karst`
//! (`karst_base::format`): magic `KARSTOSV`, format version 1, six sections. Index keys are string
//! references (a u32 index into the string table); every other string is inline in its record
//! (a u32 length and its bytes, or `NONE` alone for an absent optional). A list is a u32 count
//! and its items.
//! 1. strings: sorted, deduplicated byte strings: the index keys, the target and the archive.
//! 2. record offsets: count u32, then each record's start in section 3, strictly increasing
//!    from 0; each record ends where the next starts, the last at the section's end.
//! 3. records, sorted and unique by ID: id, modified, withdrawn, summary, aliases (a list),
//!    upstream (a list), severities (count, then kind and score), affected (count, then each:
//!    ecosystem, name, key, purl, versions (a list), ranges (count, then each: kind, events
//!    (count, then event kind u32 — 0 introduced, 1 fixed, 2 last affected, 3 limit — and
//!    value))).
//! 4. IDs: count u32, then (string, record) pairs sorted and unique: every record's ID, aliases
//!    and upstream IDs, so a CVE finds the distribution advisories that name it.
//! 5. packages: count u32, then (key, record) pairs sorted and unique: each affected package's
//!    key, the name normalized as the dependency index normalizes it (`normalize_name`).
//! 6. meta: the table's target ecosystem and the OSV archive it came from (string references).
//!
//! Since the string table is sorted, comparing string indexes compares bytes, so a lookup is a
//! binary search of the string table and one of an index. A table is read whole, checked
//! (framing, every section's SHA-256, the string table, the offsets and both indexes) at open,
//! and each record is decoded, with every length and cap checked, only when a lookup returns
//! it. Tables are written by [`TableWriter`] with bounded memory (`table.rs`).
#![deny(clippy::wildcard_enum_match_arm)]

mod budget;
mod error;
mod files;
mod table;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use karst_base::Timestamp;
use serde::{Deserialize, Serialize};

pub use budget::{Charge, DEFAULT_UPDATE_BUDGET, MemoryBudget};
pub use table::{
    SharedHead, TableLimits, TableSummary, TableWriter, VulnTable, file_sha256, write_table,
};

use crate::files::{
    DIR_MODE, FILE_MODE, create_dir, create_new_dir, io, read_json, sorted_entries, sync_dir,
    write_new,
};
pub use error::VulnDbError;
use karst_base::format::Framing;

const FILE: &str = "vulnerability table";

const FRAMING: Framing = Framing {
    magic: *b"KARSTOSV",
    version: 1,
    sections: 6,
    name: FILE,
};

/// The manifest's own format version: a reader refuses any other.
pub const VULN_DB_FORMAT: u32 = 1;

// ---- caps --------------------------------------------------------------------------------------
//
// OSV records are hostile input. The caps below bound what one record may hold
// after parsing; a record past any of them is not stored (the parser counts it as unparsed),
// never cut short, so a stored record is always the whole record. Observed maxima come from
// OSV's archives on 2026-11-16: the largest entries of the Ubuntu, Debian, npm, Red Hat, Wolfi,
// PyPI, Maven, Go and Alpine archives, plus 15 random entries of each.

/// An advisory ID or alias. Observed: 28 bytes (`UBUNTU-CVE-2026-126410` is 22).
pub const MAX_ADVISORY_ID_BYTES: usize = 256;
/// Aliases plus upstream IDs of one record. Observed: 6,996 upstream CVEs (`USN-9025-1`, a
/// kernel notice). Every one is an index key, held in memory while the table is built.
pub const MAX_ALIASES: usize = 16_384;
/// A summary, in bytes: longer ones are cut at a character boundary (it is display text, and
/// matching never reads it). Observed: 443.
pub const MAX_SUMMARY_BYTES: usize = 1024;
/// Severity entries of one record. Observed: 3.
pub const MAX_SEVERITIES: usize = 16;
/// A severity's type or score (a CVSS vector). Observed: 174.
pub const MAX_SEVERITY_BYTES: usize = 512;
/// Affected packages of one record, before keeping only the table's ecosystem. Observed:
/// 3,894 in an archive Karst downloads (`RHSA-2023:3661`); 6,590 in a Chainguard record.
pub const MAX_AFFECTED: usize = 16_384;
/// Ranges of one affected package. Observed: 2.
pub const MAX_RANGES: usize = 16;
/// Events of one range. Observed: 78 (`PYSEC-2011-32`, 2026-11-17; 6 elsewhere). Raised from
/// 64, which refused that record: [`MAX_RECORD_ITEMS`] still bounds a record's events in all.
pub const MAX_EVENTS: usize = 1024;
/// Listed versions of one affected package. Observed: 2,765 (`GHSA-cmjc-qp7j-xgwr`).
pub const MAX_VERSIONS: usize = 8_192;
/// Every list item one record holds, as [`record_items`] counts them: aliases, upstream IDs,
/// severities, affected packages, and their versions, ranges and range events. Bounds what
/// parsing and decoding one record costs whatever the per-list caps allow. Observed: 26,360
/// (a Chainguard record, all ecosystems); 15,577 in an archive Karst downloads.
pub const MAX_RECORD_ITEMS: usize = 1 << 17;
/// An ecosystem string. Observed: 39 (`Red Hat:enterprise_linux:9::appstream`-like).
pub const MAX_ECOSYSTEM_BYTES: usize = 128;
/// A package name: the dependency index's cap.
pub const MAX_NAME_BYTES: usize = karst_base::artifact::MAX_PACKAGE_NAME_BYTES;
/// A purl: the dependency index's cap.
pub const MAX_PURL_BYTES: usize = karst_base::artifact::MAX_PURL_BYTES;
/// A version, or a range event's value (a version or a git commit): the store's version cap.
pub const MAX_VERSION_BYTES: usize = karst_base::artifact::MAX_PACKAGE_VERSION_BYTES;
/// A timestamp as OSV writes it (RFC 3339). Observed: 27.
pub const MAX_TIMESTAMP_BYTES: usize = 64;
/// A range's type (`SEMVER`, `ECOSYSTEM`, `GIT`). Observed: 9.
pub const MAX_RANGE_KIND_BYTES: usize = 32;
/// The most a table file may hold. Measured tables are far smaller; a table past this is
/// refused when written, and when read.
pub const MAX_TABLE_BYTES: u64 = 1 << 30;

// ---- records -----------------------------------------------------------------------------------

/// One OSV advisory, reduced to what matching needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Advisory {
    pub id: String,
    /// `modified`, as OSV wrote it.
    pub modified: String,
    /// `withdrawn`, when the advisory was withdrawn: it no longer applies.
    pub withdrawn: Option<String>,
    /// OSV's `aliases`: the same vulnerability under other IDs.
    pub aliases: Vec<String>,
    /// OSV's `upstream`: the IDs a distribution advisory is about (Debian, Ubuntu, Alpine and
    /// Red Hat records name their CVEs here, not in `aliases`).
    pub upstream: Vec<String>,
    /// At most [`MAX_SUMMARY_BYTES`].
    pub summary: Option<String>,
    pub severity: Vec<Severity>,
    /// Only the affected packages in the table's ecosystem.
    pub affected: Vec<Affected>,
}

/// A severity entry: `CVSS_V3`, `CVSS_V4`, `Ubuntu`, ... and its score or vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Severity {
    pub kind: String,
    pub score: String,
}

/// One affected package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Affected {
    /// The ecosystem as the record names it (`Ubuntu:22.04:LTS`).
    pub ecosystem: String,
    /// The name as the record gives it (a Debian or Ubuntu source package, a Maven
    /// `group:artifact`).
    pub name: String,
    /// The name normalized as the dependency index normalizes it: the lookup key.
    pub key: String,
    pub purl: Option<String>,
    /// Versions listed as affected.
    pub versions: Vec<String>,
    pub ranges: Vec<AffectedRange>,
}

/// An affected range: its type and its events, in the record's order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AffectedRange {
    /// `SEMVER`, `ECOSYSTEM`, `GIT`, or another type the record names.
    pub kind: String,
    pub events: Vec<RangeEvent>,
}

/// One event of a range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "event", content = "value")]
pub enum RangeEvent {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

impl RangeEvent {
    pub fn value(&self) -> &str {
        match self {
            Self::Introduced(v) | Self::Fixed(v) | Self::LastAffected(v) | Self::Limit(v) => v,
        }
    }

    fn code(&self) -> u32 {
        match self {
            Self::Introduced(_) => 0,
            Self::Fixed(_) => 1,
            Self::LastAffected(_) => 2,
            Self::Limit(_) => 3,
        }
    }
}

/// The list items of a record, the one count both the writer ([`advisory_problem`]) and the
/// reader check against [`MAX_RECORD_ITEMS`], so every record the writer accepts reads back:
/// aliases, upstream IDs, severities, affected packages, and each one's versions, ranges and
/// events.
pub fn record_items(a: &Advisory) -> usize {
    parts_items(a, &a.affected)
}

/// [`record_items`] for a record given as its head (every field but `affected`, which is
/// ignored) and the affected packages one table keeps.
pub fn parts_items(head: &Advisory, affected: &[Affected]) -> usize {
    let mut items = head
        .aliases
        .len()
        .saturating_add(head.upstream.len())
        .saturating_add(head.severity.len())
        .saturating_add(affected.len());
    for p in affected {
        items = items
            .saturating_add(p.versions.len())
            .saturating_add(p.ranges.len());
        for r in &p.ranges {
            items = items.saturating_add(r.events.len());
        }
    }
    items
}

/// Why an advisory can't be stored: the first cap it passes. The parser checks with this
/// before handing a record over, so the writer never refuses one the parser kept.
pub fn advisory_problem(a: &Advisory) -> Option<&'static str> {
    parts_problem(a, &a.affected)
}

/// [`advisory_problem`] for a record given as its head (every field but `affected`, which is
/// ignored) and the affected packages one table keeps: what a writer checks when a record's
/// head is shared by several tables.
pub fn parts_problem(a: &Advisory, affected: &[Affected]) -> Option<&'static str> {
    let over = |s: &str, cap: usize| s.len() > cap;
    if a.id.is_empty() || over(&a.id, MAX_ADVISORY_ID_BYTES) {
        return Some("the ID is empty or too long");
    }
    if over(&a.modified, MAX_TIMESTAMP_BYTES)
        || a.withdrawn
            .as_deref()
            .is_some_and(|w| over(w, MAX_TIMESTAMP_BYTES))
    {
        return Some("a timestamp is too long");
    }
    if a.aliases.len().saturating_add(a.upstream.len()) > MAX_ALIASES {
        return Some("too many aliases");
    }
    if a.aliases
        .iter()
        .chain(&a.upstream)
        .any(|s| s.is_empty() || over(s, MAX_ADVISORY_ID_BYTES))
    {
        return Some("an alias is empty or too long");
    }
    if a.summary
        .as_deref()
        .is_some_and(|s| over(s, MAX_SUMMARY_BYTES))
    {
        return Some("the summary is too long");
    }
    if a.severity.len() > MAX_SEVERITIES
        || a.severity
            .iter()
            .any(|s| over(&s.kind, MAX_SEVERITY_BYTES) || over(&s.score, MAX_SEVERITY_BYTES))
    {
        return Some("too many or too long severities");
    }
    if affected.len() > MAX_AFFECTED {
        return Some("too many affected packages");
    }
    for p in affected {
        if p.ecosystem.is_empty() || over(&p.ecosystem, MAX_ECOSYSTEM_BYTES) {
            return Some("an affected package's ecosystem is empty or too long");
        }
        if p.name.is_empty()
            || p.key.is_empty()
            || over(&p.name, MAX_NAME_BYTES)
            || over(&p.key, MAX_NAME_BYTES)
        {
            return Some("an affected package's name is empty or too long");
        }
        if p.purl.as_deref().is_some_and(|u| over(u, MAX_PURL_BYTES)) {
            return Some("an affected package's purl is too long");
        }
        if p.versions.len() > MAX_VERSIONS || p.versions.iter().any(|v| over(v, MAX_VERSION_BYTES))
        {
            return Some("too many or too long affected versions");
        }
        if p.ranges.len() > MAX_RANGES {
            return Some("too many ranges");
        }
        for r in &p.ranges {
            if r.kind.is_empty() || over(&r.kind, MAX_RANGE_KIND_BYTES) {
                return Some("a range's type is empty or too long");
            }
            if r.events.len() > MAX_EVENTS
                || r.events.iter().any(|e| over(e.value(), MAX_VERSION_BYTES))
            {
                return Some("too many or too long range events");
            }
        }
    }
    if parts_items(a, affected) > MAX_RECORD_ITEMS {
        return Some("the record holds too many items");
    }
    None
}

// ---- the manifest ------------------------------------------------------------------------------

/// What one database holds and where it came from: `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnDbManifest {
    /// [`VULN_DB_FORMAT`].
    pub format: u32,
    /// The Karst that wrote it.
    pub karst_version: String,
    /// When the update finished. `query cve` flags a database older than a day.
    pub updated_at: Timestamp,
    /// Every archive downloaded.
    pub archives: Vec<ArchiveRecord>,
    /// Every table, one per target ecosystem.
    pub tables: Vec<TableRecord>,
    /// What was asked for and has no table: never "no advisories", always "cannot evaluate".
    pub gaps: Vec<DbGap>,
    /// Every Amazon Linux repository read for advisories (Amazon Linux is not in OSV; its
    /// tables come from these). Absent in databases written before Karst read them.
    #[serde(default)]
    pub amazon: Vec<YumRepoRecord>,
    /// The newest signature time verified for each signed repository (`<table> <repo>`, for
    /// example `Amazon Linux:2023 core`), carried from update to update whatever each one
    /// fetched: an update that skips Amazon Linux mustn't drop the floor a later one is held
    /// to, or an older signed snapshot could come back.
    #[serde(default)]
    pub signature_floors: BTreeMap<String, u32>,
}

/// The key of a repository in [`VulnDbManifest::signature_floors`].
pub fn signature_floor_key(table: &str, repo: &str) -> String {
    format!("{table} {repo}")
}

impl VulnDbManifest {
    /// Every source of the database with entries Karst couldn't use: OSV archives and Amazon
    /// repositories, as (name, unparsed count), whatever the entries name. `query cve`'s clean
    /// condition reads [`Self::unparsed_sources_for`] instead.
    pub fn unparsed_sources(&self) -> Vec<(String, u64)> {
        let osv = self
            .archives
            .iter()
            .map(|a| (format!("OSV {} archive", a.name), a.unparsed_total()));
        let amazon = self.amazon.iter().map(|r| {
            (
                format!("{} {} repository", r.table, r.repo),
                r.unparsed_total(),
            )
        });
        osv.chain(amazon).filter(|(_, n)| *n > 0).collect()
    }

    /// The sources whose unusable entries may hold a record a search for `ids` would have
    /// found: one with an unidentified entry, or with an entry naming one of `ids` (exactly,
    /// as a table's index compares them). An entry naming none of `ids` couldn't have been
    /// found by that search, so it is left out. Amazon Linux repositories don't keep IDs:
    /// every unusable advisory of theirs is unidentified.
    pub fn unparsed_sources_for(&self, ids: &[String]) -> Vec<UnparsedSource> {
        let osv = self.archives.iter().map(|a| {
            let unparsed = a.unparsed_total();
            let (unidentified, named) = match &a.unparsed_ids {
                None => (unparsed, Vec::new()),
                Some(known) => (
                    known.unidentified.min(unparsed),
                    ids.iter()
                        .filter(|id| known.ids.contains(id))
                        .cloned()
                        .collect(),
                ),
            };
            UnparsedSource {
                name: format!("OSV {} archive", a.name),
                unparsed,
                unidentified,
                named,
            }
        });
        let amazon = self.amazon.iter().map(|r| UnparsedSource {
            name: format!("{} {} repository", r.table, r.repo),
            unparsed: r.unparsed_total(),
            unidentified: r.unparsed_total(),
            named: Vec::new(),
        });
        osv.chain(amazon)
            .filter(|s| s.unparsed > 0 && (s.unidentified > 0 || !s.named.is_empty()))
            .collect()
    }
}

/// What a [`YumRepoRecord`] says about signatures: Karst has no OpenPGP verifier, so none is
/// checked, and the record says so rather than staying silent.
pub const SIGNATURE_NOT_VERIFIED: &str = "not verified: Amazon publishes no signature for this \
     repository's repomd.xml (Amazon Linux 2); trust rests on TLS to cdn.amazonlinux.com and on \
     repomd.xml's SHA-256 of updateinfo.xml.gz, compressed and decompressed, both checked";

/// What a [`YumRepoRecord`] says when its `repomd.xml` signature was checked (Amazon Linux
/// 2023), followed by the verifying key's fingerprint.
pub const SIGNATURE_VERIFIED: &str = "verified: repomd.xml's detached OpenPGP signature (RSA, \
     SHA-256) checked against Karst's pinned key, and no older than the previous update's; \
     updateinfo.xml.gz then checked against repomd.xml's SHA-256, compressed and decompressed";

/// One Amazon Linux yum repository's advisories (`repodata/updateinfo.xml.gz`), as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YumRepoRecord {
    /// The table its advisories went into: `Amazon Linux:2`.
    pub table: String,
    /// Which repository: `core`, `extras/kernel-5.10`, `kernel-livepatch`.
    pub repo: String,
    /// The mirror list asked, and the repository URL it named.
    pub mirror_list: String,
    pub mirror: String,
    /// When `repomd.xml` was fetched.
    pub fetched_at: Timestamp,
    /// `repomd.xml`'s `<revision>`, as written.
    pub revision: Option<String>,
    /// `repomd.xml`'s own size and SHA-256 (lowercase hex), as downloaded.
    pub repomd_bytes: u64,
    pub repomd_sha256: String,
    /// The `updateinfo` entry, or `None` when the repository lists none (it has never had an
    /// advisory: an empty statement, which only a complete `repomd.xml` can make).
    pub updateinfo: Option<UpdateinfoRecord>,
    /// Whether `repomd.xml`'s signature was verified ([`SIGNATURE_VERIFIED`]); `false` where
    /// Amazon publishes none ([`SIGNATURE_NOT_VERIFIED`]).
    pub signature_verified: bool,
    pub signature: String,
    /// Security advisories read (`<update type="security">`).
    pub advisories: u64,
    /// Of those, the ones kept in the table: an ID another repository of the release also
    /// lists is kept once, with the later `updated` time.
    pub kept: u64,
    /// Updates that aren't security advisories (bug fixes, enhancements), by type: skipped.
    pub skipped: BTreeMap<String, u64>,
    /// Security advisories that aren't usable, by reason. Each is counted, never dropped
    /// silently; any makes `query cve` unclean.
    pub unparsed: BTreeMap<String, u64>,
    /// The first few unusable advisories' IDs, escaped.
    pub unparsed_examples: Vec<String>,
    /// When the verified `repomd.xml` signature was made (seconds since the epoch): a later
    /// update refuses an older one, so a replayed, older but genuinely signed snapshot can't
    /// roll the repository's advisories back. `None` when no signature was checked.
    #[serde(default)]
    pub signature_created: Option<u32>,
}

impl YumRepoRecord {
    pub fn unparsed_total(&self) -> u64 {
        self.unparsed.values().sum()
    }
}

/// A repository's `updateinfo.xml.gz`, checked against `repomd.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateinfoRecord {
    pub url: String,
    /// `repomd.xml`'s `<timestamp>` for it, as written.
    pub timestamp: Option<String>,
    /// The download's size and SHA-256, equal to `repomd.xml`'s `<size>` and `<checksum>`.
    pub bytes: u64,
    pub sha256: String,
    /// Decompressed: equal to `<open-size>` and `<open-checksum>`.
    pub open_bytes: u64,
    pub open_sha256: String,
}

/// One downloaded OSV archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRecord {
    /// OSV's ecosystem directory: `Debian`, `PyPI`.
    pub name: String,
    /// What was fetched.
    pub url: String,
    /// When the download finished.
    pub fetched_at: Timestamp,
    /// The archive's size and SHA-256 (lowercase hex), as downloaded.
    pub bytes: u64,
    pub sha256: String,
    /// What the server said identifies this version of the object, when it said it.
    pub etag: Option<String>,
    /// Google Cloud Storage's object generation (`x-goog-generation`).
    pub generation: Option<String>,
    pub last_modified: Option<String>,
    /// Entries in the archive, and the bytes inflated from them.
    pub entries: u64,
    pub inflated_bytes: u64,
    /// Entries that are not a usable OSV record, by reason. Each is counted, never dropped
    /// silently: a table built from an archive with unparsed entries may be missing advisories.
    pub unparsed: BTreeMap<String, u64>,
    /// The first few unparsed entries' names, escaped, for diagnosis.
    pub unparsed_examples: Vec<String>,
    /// Records whose `modified` is not an RFC 3339 time. They are kept; only choosing between
    /// two copies of one ID needs the time, and then a parseable time wins.
    #[serde(default)]
    pub bad_modified: u64,
    /// Which IDs the unparsed entries name, so a query can tell whether one could have been
    /// its record. `None` in a database written before Karst kept them: every unparsed entry
    /// is then unidentified, and may hold a record of any advisory.
    #[serde(default)]
    pub unparsed_ids: Option<UnparsedIds>,
    /// The archive as kept for incremental updates: the `all.zip` the tables were built from
    /// (this download, or an earlier one when `delta` is set) and its index. `None` when
    /// none is kept.
    #[serde(default)]
    pub base: Option<BaseRecord>,
    /// Set when this update fetched only what changed since `base` (OSV's listing, then each
    /// changed record); the fields above then describe the base's download.
    #[serde(default)]
    pub delta: Option<DeltaRecord>,
}

/// An archive kept in the database's `base/` directory for incremental updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseRecord {
    /// The `all.zip` and its index, file names in `base/` ([`is_base_file`]).
    pub zip: String,
    pub index: String,
    /// When the zip was downloaded: an update older than `MAX_BASE_AGE` downloads anew.
    pub fetched_at: Timestamp,
    /// Lowercase hex SHA-256 of each file, checked before an update reuses them.
    pub zip_sha256: String,
    pub index_sha256: String,
    /// The bytes the zip's entries inflate to: with an incremental update's changed records,
    /// checked against the archive's inflated cap before any table is started.
    pub inflated_bytes: u64,
}

/// What an incremental update fetched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaRecord {
    /// OSV's listing of every record's modified time (`modified_id.csv`), as downloaded.
    pub listing_url: String,
    pub listing_fetched_at: Timestamp,
    pub listing_bytes: u64,
    pub listing_sha256: String,
    /// Records fetched because they are new or changed since the base, and base records
    /// left out because the listing no longer has them.
    pub changed: u64,
    pub removed: u64,
    /// The newest `modified` time the listing gave, as seconds and nanoseconds: a later
    /// listing older than this is a stale response, which would undo what this update
    /// published, so the next update downloads in full instead.
    pub listing_newest: (i64, u32),
    /// What this update published for each ID (`karst_osv::delta::Published`), a file in
    /// `base/` with its hash: the next update refuses any listing or record older than it.
    pub published: String,
    pub published_sha256: String,
}

/// Whether `name` is a file name Karst writes in `base/`: 1 to 64 ASCII letters, digits, `.`,
/// `_` and `-`, not starting with `.`.
pub fn is_base_file(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `path` is a regular file itself, not a symlink to one.
fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

/// Whether `path` is a directory itself, not a symlink to one.
fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

/// The directory of a database holding its bases.
pub const BASE_DIR: &str = "base";

/// How [`VulnDbUpdate::keep_base`] puts a file in the update's `base/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepBase {
    /// A file in the update's scratch directory (a fresh download): moved.
    Move,
    /// The current database's base: hard-linked (copied when linking fails), so the current
    /// database keeps its own.
    Link,
}

/// The IDs an archive's unparsed entries name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnparsedIds {
    /// Each entry's ID, aliases and upstream IDs, sorted, without repeats: at most
    /// [`MAX_UNPARSED_IDS`]. Searched linearly, so an unsorted list (a hand-edited manifest)
    /// still answers correctly.
    pub ids: Vec<String>,
    /// Unparsed entries whose IDs aren't among `ids`: they couldn't be read (not JSON, an
    /// alias list past its cap, a damaged or skipped entry, a duplicate replaced by a later
    /// copy), or keeping them would have passed [`MAX_UNPARSED_IDS`]. Any one of them may be
    /// a record of any advisory.
    pub unidentified: u64,
}

/// The most IDs an archive keeps for its unparsed entries: past it, an entry is unidentified.
/// Observed: 3 (one entry of OSV's PyPI archive, 2026-11-17).
pub const MAX_UNPARSED_IDS: usize = 1024;

impl ArchiveRecord {
    /// How many entries were not usable records.
    pub fn unparsed_total(&self) -> u64 {
        self.unparsed.values().sum()
    }
}

/// A source whose unusable entries may hold a record of an advisory a query searched for:
/// what [`VulnDbManifest::unparsed_sources_for`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnparsedSource {
    /// `OSV PyPI archive`, `Amazon Linux:2 core repository`.
    pub name: String,
    /// Every unusable entry of the source.
    pub unparsed: u64,
    /// Of those, the ones whose IDs aren't known: each may be a record of any advisory.
    pub unidentified: u64,
    /// The searched IDs some unusable entry names.
    pub named: Vec<String>,
}

/// One table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRecord {
    /// The target ecosystem key (`Debian:12`, `PyPI`): what `query cve` looks up.
    pub ecosystem: String,
    /// The archive it was built from.
    pub archive: String,
    /// The table's file name in the database directory.
    pub file: String,
    pub advisories: u64,
    /// Affected packages with at least one version or range event Karst's comparator for the
    /// ecosystem can't parse: `query cve` reports those as "cannot evaluate".
    pub uncomparable: u64,
    /// The file's size and SHA-256 (lowercase hex).
    pub bytes: u64,
    pub sha256: String,
}

/// Something an update was asked for, or found in the snapshot, that has no table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbGap {
    /// What needed advisories: `rpm on amzn 2023`, `conda`.
    pub what: String,
    /// Why there is no table for it.
    pub reason: String,
    /// How many of the snapshot's artifacts it concerns; 0 for a `--ecosystem` request.
    pub artifacts: u64,
}

// ---- the database directory --------------------------------------------------------------------

const DB_PREFIX: &str = "db-";
const PARTIAL_PREFIX: &str = ".partial-";
const STAGED_PREFIXES: [&str; 2] = [".current-", ".previous-"];
const CURRENT: &str = "current";
const PREVIOUS: &str = "previous";
const MANIFEST: &str = "manifest.json";
/// The longest manifest read: it lists a few dozen archives and tables.
const MAX_MANIFEST_BYTES: u64 = 16 << 20;
/// The longest pointer file read.
const MAX_POINTER_BYTES: u64 = 256;

/// The database directory: `<store>/osv`.
#[derive(Debug, Clone)]
pub struct VulnDbDir {
    root: PathBuf,
}

/// The published database: its directory and manifest.
#[derive(Debug, Clone)]
pub struct VulnDb {
    dir: PathBuf,
    manifest: VulnDbManifest,
}

/// A published update, and what went wrong after it was published (`current` had already
/// moved): each a warning, never a reason to think the update failed.
#[derive(Debug)]
pub struct Published {
    pub db: VulnDb,
    pub warnings: Vec<String>,
}

/// An update in progress: holds the lock, and its `.partial-` directory, which is removed
/// unless [`VulnDbUpdate::publish`] renames it into place.
#[derive(Debug)]
pub struct VulnDbUpdate {
    root: PathBuf,
    name: String,
    partial: PathBuf,
    /// What `current` named when the update began (read under the lock).
    current: Option<String>,
    published: bool,
    /// Tables started, and those finished (file names).
    started: Vec<String>,
    finished: Vec<String>,
    /// Files put in `base/` (file names).
    bases: Vec<String>,
    /// The one retained-memory budget every table writer of this update charges.
    budget: MemoryBudget,
    _lock: File,
}

/// A table written into an update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableWritten {
    pub file: String,
    pub advisories: u64,
    pub bytes: u64,
    pub sha256: String,
}

/// The database directory a pointer file names: `None` when the file doesn't exist. Any other
/// read error, or content that isn't a database name, is an error: never "no database".
fn read_pointer(path: &Path) -> Result<Option<String>, VulnDbError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io("read", path)(e)),
    };
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_POINTER_BYTES),
        &mut bytes,
    )
    .map_err(io("read", path))?;
    std::str::from_utf8(&bytes)
        .ok()
        .map(str::trim_end)
        .filter(|n| is_db_name(n))
        .map(|n| Some(n.to_owned()))
        .ok_or_else(|| VulnDbError::Corrupt {
            path: path.to_path_buf(),
            detail: "does not name a database directory".to_owned(),
        })
}

/// Points `name` (a pointer file in `root`) at `target`, by staged rename.
fn set_pointer(root: &Path, name: &str, target: &str) -> Result<(), VulnDbError> {
    let pointer = root.join(name);
    let staged = root.join(format!(".{name}-{target}"));
    let result = write_new(&staged, format!("{target}\n").as_bytes())
        .and_then(|()| fs::rename(&staged, &pointer).map_err(io("update", &pointer)));
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

impl VulnDbDir {
    /// The database beside the store at `store_root`.
    pub fn new(store_root: &Path) -> Self {
        Self {
            root: store_root.join("osv"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The published database, or `None` before the first update.
    pub fn open(&self) -> Result<Option<VulnDb>, VulnDbError> {
        let Some(name) = read_pointer(&self.root.join(CURRENT))? else {
            return Ok(None);
        };
        self.open_named(&name).map(Some)
    }

    /// The database in directory `name` (a database name).
    fn open_named(&self, name: &str) -> Result<VulnDb, VulnDbError> {
        let dir = self.root.join(name);
        let path = dir.join(MANIFEST);
        let size = fs::metadata(&path).map_err(io("read", &path))?.len();
        if size > MAX_MANIFEST_BYTES {
            return Err(VulnDbError::Corrupt {
                path,
                detail: format!("larger than {MAX_MANIFEST_BYTES} bytes"),
            });
        }
        let manifest: VulnDbManifest = read_json(&path)?;
        if manifest.format != VULN_DB_FORMAT {
            return Err(VulnDbError::Corrupt {
                path,
                detail: format!(
                    "database format {} is not the {VULN_DB_FORMAT} this Karst reads; run \
                     `karst db update`",
                    manifest.format
                ),
            });
        }
        if manifest.tables.iter().any(|t| !is_table_file(&t.file)) {
            return Err(VulnDbError::Corrupt {
                path,
                detail: "a table's file name is not one Karst writes".to_owned(),
            });
        }
        if manifest
            .archives
            .iter()
            .filter_map(|a| a.base.as_ref())
            .any(|b| !is_base_file(&b.zip) || !is_base_file(&b.index))
            || manifest
                .archives
                .iter()
                .filter_map(|a| a.delta.as_ref())
                .any(|d| !is_base_file(&d.published))
        {
            return Err(VulnDbError::Corrupt {
                path,
                detail: "a base's file name is not one Karst writes".to_owned(),
            });
        }
        Ok(VulnDb { dir, manifest })
    }

    /// Starts an update: takes the lock (failing at once if another update holds it), removes
    /// what interrupted updates left, and creates the update's `.partial-` directory.
    pub fn begin(&self, now: Timestamp) -> Result<VulnDbUpdate, VulnDbError> {
        self.begin_with_budget(now, MemoryBudget::default())
    }

    /// As [`begin`](Self::begin), with the update's retained-memory budget given: every table
    /// writer of the update charges it, and so should anything else the caller keeps that grows
    /// with the input ([`VulnDbUpdate::budget`]).
    pub fn begin_with_budget(
        &self,
        now: Timestamp,
        budget: MemoryBudget,
    ) -> Result<VulnDbUpdate, VulnDbError> {
        // The nearest ancestor that exists now: every directory below it that `create_dir`
        // makes is a new entry in its parent, which must be synced to survive a power loss.
        let existing = self
            .root
            .ancestors()
            .find(|dir| dir.exists())
            .map(Path::to_path_buf);
        create_dir(&self.root)?;
        fs::set_permissions(&self.root, fs::Permissions::from_mode(DIR_MODE))
            .map_err(io("restrict", &self.root))?;
        if let Some(existing) = existing
            && existing != self.root
        {
            for dir in self.root.ancestors().skip(1) {
                // An empty path is the relative root's parent: the working directory.
                let dir = if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    dir
                };
                sync_dir(dir)?;
                if dir == existing {
                    break;
                }
            }
        }
        let lock_path = self.root.join("lock");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(FILE_MODE)
            .open(&lock_path)
            .map_err(io("open", &lock_path))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(VulnDbError::UpdateBusy),
            Err(fs::TryLockError::Error(e)) => return Err(io("lock", &lock_path)(e)),
        }
        let current = read_pointer(&self.root.join(CURRENT))?;
        let previous = read_pointer(&self.root.join(PREVIOUS))?;
        self.sweep(&[current.as_deref(), previous.as_deref()])?;
        let name = next_db_name(now);
        let partial = self.root.join(format!("{PARTIAL_PREFIX}{name}"));
        create_new_dir(&partial)?;
        Ok(VulnDbUpdate {
            root: self.root.clone(),
            name,
            partial,
            current,
            published: false,
            started: Vec::new(),
            finished: Vec::new(),
            bases: Vec::new(),
            budget,
            _lock: lock,
        })
    }

    /// Removes interrupted updates' directories and staged pointers, and every database but
    /// those in `keep`. Only names Karst writes are touched; anything else is left alone. Only
    /// called with the lock held.
    fn sweep(&self, keep: &[Option<&str>]) -> Result<(), VulnDbError> {
        for path in sorted_entries(&self.root)? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let partial = name.strip_prefix(PARTIAL_PREFIX).is_some_and(is_db_name);
            let staged = STAGED_PREFIXES
                .iter()
                .any(|p| name.strip_prefix(p).is_some_and(is_db_name));
            let old = is_db_name(name) && !keep.contains(&Some(name));
            if (partial || old) && path.is_dir() {
                fs::remove_dir_all(&path).map_err(io("remove", &path))?;
            } else if staged && path.is_file() {
                fs::remove_file(&path).map_err(io("remove", &path))?;
            }
        }
        sync_dir(&self.root)
    }
}

impl VulnDb {
    pub fn manifest(&self) -> &VulnDbManifest {
        &self.manifest
    }

    /// A base file of this database, when the name is one Karst writes and the file exists.
    /// Check it against its `BaseRecord` hash before use ([`file_sha256`]).
    pub fn base_file(&self, name: &str) -> Option<PathBuf> {
        if !is_base_file(name) {
            return None;
        }
        // The database's directory and its `base/` are real directories, not symlinks: the
        // file is then inside the database, whatever links might point elsewhere.
        let base = self.dir.join(BASE_DIR);
        if !is_real_dir(&self.dir) || !is_real_dir(&base) {
            return None;
        }
        let path = base.join(name);
        is_regular_file(&path).then_some(path)
    }

    /// The table for a target ecosystem, or `None` when the database has none.
    pub fn table(&self, ecosystem: &str) -> Result<Option<VulnTable>, VulnDbError> {
        let Some(record) = self
            .manifest
            .tables
            .iter()
            .find(|t| t.ecosystem == ecosystem)
        else {
            return Ok(None);
        };
        let table = VulnTable::from_file(&self.dir.join(&record.file))?;
        if table.target() != ecosystem {
            return Err(VulnDbError::Corrupt {
                path: self.dir.join(&record.file),
                detail: format!("holds {}, not {ecosystem}", table.target()),
            });
        }
        Ok(Some(table))
    }
}

impl VulnDbUpdate {
    /// A scratch directory inside the update, for downloads and spill files: removed with the
    /// update if it fails, and before it is published.
    pub fn scratch(&self) -> Result<PathBuf, VulnDbError> {
        let dir = self.partial.join("scratch");
        create_dir(&dir)?;
        Ok(dir)
    }

    /// The update's retained-memory budget, for the caller's own state that grows with input.
    pub fn budget(&self) -> &MemoryBudget {
        &self.budget
    }

    /// The database that was current when the update began (read under the lock), whose
    /// bases an incremental update builds from. `None` before the first update.
    pub fn current(&self) -> Result<Option<VulnDb>, VulnDbError> {
        let Some(name) = &self.current else {
            return Ok(None);
        };
        VulnDbDir {
            root: self.root.clone(),
        }
        .open_named(name)
        .map(Some)
    }

    /// Puts `from` in the update's `base/` as `name`, by `how`. The manifest must list
    /// exactly the base files kept (checked when publishing).
    pub fn keep_base(&mut self, name: &str, from: &Path, how: KeepBase) -> Result<(), VulnDbError> {
        if !is_base_file(name) || self.bases.iter().any(|b| b == name) {
            return Err(VulnDbError::InvalidInput(format!(
                "{name} is not a base file name Karst writes, or is kept already"
            )));
        }
        // A regular file only, never through a symlink: the mode set below would otherwise
        // change whatever the link points at.
        if !is_regular_file(from) {
            return Err(VulnDbError::InvalidInput(format!(
                "{} is not a regular file",
                from.display()
            )));
        }
        let dir = self.partial.join(BASE_DIR);
        create_dir(&dir)?;
        let to = dir.join(name);
        match how {
            KeepBase::Move => fs::rename(from, &to).map_err(io("move", &to))?,
            KeepBase::Link => {
                if fs::hard_link(from, &to).is_err() {
                    fs::copy(from, &to).map_err(io("copy", &to))?;
                    File::open(&to)
                        .and_then(|f| f.sync_all())
                        .map_err(io("sync", &to))?;
                }
            }
        }
        // A base is private like every other file of the database, however it arrived (a
        // move or a copy keeps the source's mode; a link shares Karst's own `0600` file).
        fs::set_permissions(&to, fs::Permissions::from_mode(FILE_MODE))
            .map_err(io("chmod", &to))?;
        sync_dir(&dir)?;
        self.bases.push(name.to_owned());
        Ok(())
    }

    /// Writes `bytes` as the new base file `name` (an index).
    pub fn write_base(&mut self, name: &str, bytes: &[u8]) -> Result<(), VulnDbError> {
        if !is_base_file(name) || self.bases.iter().any(|b| b == name) {
            return Err(VulnDbError::InvalidInput(format!(
                "{name} is not a base file name Karst writes, or is kept already"
            )));
        }
        let dir = self.partial.join(BASE_DIR);
        create_dir(&dir)?;
        write_new(&dir.join(name), bytes)?;
        sync_dir(&dir)?;
        self.bases.push(name.to_owned());
        Ok(())
    }

    /// Starts one target ecosystem's table, spilling to a new `0600` file in the scratch
    /// directory. Finish it with [`finish_table`](Self::finish_table).
    pub fn table_writer(
        &mut self,
        target: &str,
        archive: &str,
    ) -> Result<TableWriter<File>, VulnDbError> {
        let file = table_file_name(target);
        if self.started.contains(&file) {
            return Err(VulnDbError::InvalidInput(format!(
                "{FILE} for {target} started twice"
            )));
        }
        let spill_path = self.scratch()?.join(format!("{file}.spill"));
        let spill = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&spill_path)
            .map_err(io("create", &spill_path))?;
        let writer = TableWriter::new(target, archive, spill)?.with_budget(self.budget.clone())?;
        self.started.push(file);
        Ok(writer)
    }

    /// Writes a started table's file, synced, `0600`, and removes its spill.
    pub fn finish_table(&mut self, writer: TableWriter<File>) -> Result<TableWritten, VulnDbError> {
        let file = table_file_name(writer.target());
        if !self.started.contains(&file) || self.finished.contains(&file) {
            return Err(VulnDbError::InvalidInput(format!(
                "{FILE} {file} was not started in this update, or is finished already"
            )));
        }
        let path = self.partial.join(&file);
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&path)
            .map_err(io("create", &path))?;
        let mut buffered = std::io::BufWriter::new(out);
        let summary = writer.finish(&mut buffered)?;
        let out = buffered
            .into_inner()
            .map_err(|e| io("write", &path)(e.into_error()))?;
        out.sync_all().map_err(io("sync", &path))?;
        drop(out);
        let spill = self.partial.join("scratch").join(format!("{file}.spill"));
        fs::remove_file(&spill).map_err(io("remove", &spill))?;
        let sha256 = table::file_sha256(&path)?;
        self.finished.push(file.clone());
        Ok(TableWritten {
            file,
            advisories: summary.advisories,
            bytes: summary.bytes,
            sha256,
        })
    }

    /// Publishes the update: writes the manifest, syncs, renames the directory into place,
    /// records the database `current` names as `previous`, then moves `current`, and removes
    /// databases older than the previous one. Every error before `current` moves leaves the
    /// previous database as it was; after, problems are [`Published::warnings`].
    pub fn publish(mut self, manifest: &VulnDbManifest) -> Result<Published, VulnDbError> {
        let scratch = self.partial.join("scratch");
        if scratch.exists() {
            fs::remove_dir_all(&scratch).map_err(io("remove", &scratch))?;
        }
        let mut written: Vec<&str> = self.finished.iter().map(String::as_str).collect();
        let mut listed: Vec<&str> = manifest.tables.iter().map(|t| t.file.as_str()).collect();
        written.sort_unstable();
        listed.sort_unstable();
        if written != listed || self.started.len() != self.finished.len() {
            return Err(VulnDbError::InvalidInput(
                "the manifest does not list exactly the tables written".to_owned(),
            ));
        }
        let mut kept: Vec<&str> = self.bases.iter().map(String::as_str).collect();
        let mut named: Vec<&str> = manifest
            .archives
            .iter()
            .filter_map(|a| a.base.as_ref())
            .flat_map(|b| [b.zip.as_str(), b.index.as_str()])
            .chain(
                manifest
                    .archives
                    .iter()
                    .filter_map(|a| a.delta.as_ref())
                    .map(|d| d.published.as_str()),
            )
            .collect();
        kept.sort_unstable();
        named.sort_unstable();
        if kept != named {
            return Err(VulnDbError::InvalidInput(
                "the manifest does not list exactly the base files kept".to_owned(),
            ));
        }
        let path = self.partial.join(MANIFEST);
        let mut json = serde_json::to_vec_pretty(manifest).map_err(|source| VulnDbError::Json {
            path: path.clone(),
            source,
        })?;
        json.push(b'\n');
        write_new(&path, &json)?;
        sync_dir(&self.partial)?;
        let dir = self.root.join(&self.name);
        fs::rename(&self.partial, &dir).map_err(io("publish", &dir))?;
        // The partial directory is gone; from here a failure removes `dir` instead.
        self.published = true;
        let moved = sync_dir(&self.root)
            .and_then(|()| match &self.current {
                Some(current) => set_pointer(&self.root, PREVIOUS, current),
                None => Ok(()),
            })
            .and_then(|()| set_pointer(&self.root, CURRENT, &self.name));
        if let Err(e) = moved {
            // `current` still names the previous database; this one is debris.
            let _ = fs::remove_dir_all(&dir);
            return Err(e);
        }
        // Published. Nothing below may report the update as failed.
        let mut warnings = Vec::new();
        if let Err(e) = sync_dir(&self.root) {
            warnings.push(format!(
                "the database is published, but making the switch durable failed: {e}"
            ));
        }
        if self.current.is_none() {
            let previous = self.root.join(PREVIOUS);
            if let Err(e) = fs::remove_file(&previous)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                warnings.push(format!("cannot remove {}: {e}", previous.display()));
            }
        }
        match sorted_entries(&self.root) {
            Ok(entries) => {
                for path in entries {
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let kept = name == self.name || Some(name) == self.current.as_deref();
                    if is_db_name(name)
                        && !kept
                        && path.is_dir()
                        && let Err(e) = fs::remove_dir_all(&path)
                    {
                        warnings.push(format!(
                            "cleanup incomplete: cannot remove the old database {}: {e}",
                            path.display()
                        ));
                    }
                }
            }
            Err(e) => warnings.push(format!("cleanup incomplete: {e}")),
        }
        Ok(Published {
            db: VulnDb {
                dir,
                manifest: manifest.clone(),
            },
            warnings,
        })
    }
}

impl Drop for VulnDbUpdate {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_dir_all(&self.partial);
        }
    }
}

/// `db-<YYYYMMDDTHHMMSSZ>-<pid>-<n>`: unique per update, and one path component.
fn next_db_name(now: Timestamp) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let stamp: String = now
        .to_string()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    format!(
        "{DB_PREFIX}{stamp}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Whether `name` is exactly what [`next_db_name`] makes: `db-`, a 16-character stamp
/// `YYYYMMDDTHHMMSSZ`, `-`, a process ID (1 to 10 digits), `-`, a counter (1 to 20 digits).
/// Nothing else is ever deleted as a database (`db-backup`, `db-2026` are left alone).
fn is_db_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(DB_PREFIX) else {
        return false;
    };
    let digits = |s: &str, min: usize, max: usize| {
        (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    let mut parts = rest.split('-');
    let (Some(stamp), Some(pid), Some(counter), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let stamp_ok = stamp.len() == 16
        && stamp.get(..8).is_some_and(|d| digits(d, 8, 8))
        && stamp.get(8..9) == Some("T")
        && stamp.get(9..15).is_some_and(|d| digits(d, 6, 6))
        && stamp.get(15..) == Some("Z");
    stamp_ok && digits(pid, 1, 10) && digits(counter, 1, 20)
}

/// A target's table file: its key with every byte outside `[A-Za-z0-9._-]` percent-encoded,
/// then `.osv` (`Debian%3A12.osv`).
pub fn table_file_name(target: &str) -> String {
    let mut out = String::with_capacity(target.len() + 4);
    for b in target.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out.push_str(".osv");
    out
}

fn is_table_file(name: &str) -> bool {
    name.ends_with(".osv")
        && !name.starts_with('.')
        && name.len() <= 3 * MAX_ECOSYSTEM_BYTES + 4
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'%'))
}

/// Lowercase hex: the one helper for every digest Karst records about the database.
pub use karst_base::encoding::hex;

/// Creates a new file `0600`, failing if it exists: for callers outside the store that stage
/// files (downloads) in an update's scratch directory.
pub fn create_private_file(path: &Path) -> Result<File, VulnDbError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)
        .map_err(io("create", path))
}

/// Flushes and syncs a file made with [`create_private_file`].
pub fn finish_private_file(mut file: File, path: &Path) -> Result<(), VulnDbError> {
    file.flush().map_err(io("write", path))?;
    file.sync_all().map_err(io("sync", path))
}

/// Corruption with no path yet: each reader names its file ([`named`]).
pub(crate) fn corrupt(detail: impl Into<String>) -> VulnDbError {
    VulnDbError::Corrupt {
        path: PathBuf::new(),
        detail: detail.into(),
    }
}

/// `e` naming `path` when it is corruption.
pub(crate) fn named(e: VulnDbError, path: &Path) -> VulnDbError {
    match e {
        VulnDbError::Corrupt { detail, .. } => VulnDbError::Corrupt {
            path: path.to_path_buf(),
            detail,
        },
        other @ (VulnDbError::Io { .. }
        | VulnDbError::Json { .. }
        | VulnDbError::InvalidInput(_)
        | VulnDbError::UpdateBusy
        | VulnDbError::VulnTableTooLarge(_)) => other,
    }
}

#[cfg(test)]
mod tests;
