//! Turning one OSV archive's entries into tables: one per target ecosystem drawn from it.
//!
//! Every entry ends in exactly one of three counts: kept (in at least one table), parsed but in
//! none of the targets (`elsewhere`), or unparsed with its reason. Nothing is dropped silently,
//! and nothing about one entry stops the others. Entries the zip reader found damaged (a CRC or
//! size mismatch) are also counted apart, since one means the download itself is bad.
//!
//! **Unparsed entries' IDs.** For each unparsed entry the builder also keeps the IDs it names
//! (`record::entry_ids`), so a query can leave out entries that couldn't have been its
//! record (`karst_vulndb::VulnDbManifest::unparsed_sources_for`). An entry whose IDs can't be
//! read is counted unidentified, and so is any entry that would take the archive past
//! `MAX_UNPARSED_IDS`. A duplicate names nothing: the copy kept is the advisory's record, so
//! the one left out can't be a record missing from any answer.
//!
//! **Duplicate IDs.** Two entries of one archive with the same ID should not happen. When they
//! do, the copy with the later `modified` (an RFC 3339 time) is kept, the first on a tie, and
//! the other is counted once as unparsed, so a stale copy can't hide a newer one and the
//! duplicate is still visible. A `modified` that isn't RFC 3339 is counted, and loses to any
//! that is; two that aren't are compared as text.
//!
//! **Memory.** Everything an update allocates that grows with its input is either charged to
//! the update's one `MemoryBudget` before it is allocated, or bounded by a named constant,
//! never by the number of targets, archives or entries. Per scope:
//!
//! | Scope | Allocation | Bound |
//! |---|---|---|
//! | archive | zip central directory, read whole while parsed | `MAX_CENTRAL_DIRECTORY` (64 MiB), freed once parsed |
//! | archive | zip entry list (one small struct and the name per entry) | charged before the directory is read: `ZIP_ENTRY_COST` per entry, plus the directory's bytes for the names (`osv.rs`) |
//! | archive | per-ID state (ID, entry name, unparseable time, its tables) | charged, `SEEN_OVERHEAD` + bytes per ID |
//! | archive | download in flight | 16 chunks (`CHUNKS_IN_FLIGHT`) of the HTTP stack's chunk size |
//! | entry | the inflated entry | `MAX_ENTRY_BYTES` (32 MiB), one entry at a time |
//! | record | serde's raw structs | every list capped (`Capped`), `MAX_RECORD_ITEMS` items in all, strings within the entry's bytes |
//! | record | reduce output | the record's head once, affected packages moved (each belongs to one target): no per-target copies |
//! | record | encoded head and affected list | one head buffer and one scratch buffer per builder, shared by every writer, at most about 1.4x the entry while in use, cut back to `KEEP_BUFFER` (1 MiB) after each record |
//! | target | writer struct and its spill file handle | a few hundred bytes each, at most `MAX_TARGETS` (256) targets; spills are unbuffered files |
//! | target | interned index keys, index entries, record slots | charged (`KEY_OVERHEAD`, `PAIR_COST`, `SLOT_COST`) |
//! | target | finishing a table | one 8 KiB `BufWriter` and one copy buffer of the largest record, one table at a time |
//! | archive | unparsed entries' IDs | charged (`UNPARSED_ID_OVERHEAD` + bytes per ID), at most `MAX_UNPARSED_IDS` (1,024) IDs of at most `MAX_ADVISORY_ID_BYTES` each, then kept for the manifest |
//! | archive | base index (full downloads only) | charged (`delta::ROW_OVERHEAD` + bytes per entry); handed to the caller, which writes it beside the base |
//! | update | manifest | at most 11 archives (20 example names and `MAX_UNPARSED_IDS` IDs each) and `MAX_TARGETS` tables |
//!
//! Charged state is given back as each holder is dropped: a writer once its table is on disk,
//! the builder once its archive is built. For Ubuntu (2026-11-16: 74,463 entries, 8.0 GiB
//! inflated, largest entry 4.5 MB) the charged state is about 74,000 IDs at under 250 bytes
//! (under 20 MB) plus a few MB of keys per release; with the bounded transients, the peak stays
//! well under 200 MB however many Ubuntu releases the snapshot runs.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Seek, Write};

use karst_version::Scheme;
use karst_vulndb::{
    Affected, Charge, MAX_UNPARSED_IDS, MemoryBudget, SharedHead, TableWriter, UnparsedIds,
    VulnDbError,
};

use crate::record::{Parsed, entry_ids, parse};
use crate::target::{Archive, MAX_TARGETS, Target};

/// The unparsed entries whose names are kept, per archive, for diagnosis.
pub const MAX_EXAMPLES: usize = 20;
/// The longest entry name kept, as an example or for a duplicate, in bytes.
const MAX_NAME_BYTES: usize = 128;

pub const DUPLICATE: &str = "a duplicate ID (the copy with the later modified time is kept)";

/// One entry as the zip reader handed it over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry<'a> {
    Data(&'a [u8]),
    /// Not read, for a reason that says nothing about the download (a directory, an entry over
    /// the per-entry cap).
    Skipped(&'static str),
    /// Not read because it is damaged: its content fails its checksum or size, or it can't be
    /// decoded. One is enough to distrust the whole archive.
    Damaged(&'static str),
}

/// One table built from an archive.
#[derive(Debug)]
pub struct BuiltTable<S> {
    pub target: Target,
    /// Ready to finish (`karst_vulndb::VulnDbUpdate::finish_table`).
    pub writer: TableWriter<S>,
    /// Affected packages with a version or range event the target's comparator can't parse,
    /// or with nothing to compare at all (only `GIT` ranges and no versions).
    pub uncomparable: u64,
}

/// What an archive gave.
#[derive(Debug)]
pub struct BuiltArchive<S> {
    pub archive: Archive,
    /// One per target given, in target order, empty ones included: an empty table is a
    /// statement ("no advisories for this release"), which only a successful parse can make.
    pub tables: Vec<BuiltTable<S>>,
    /// Entries handed in: `kept + elsewhere + unparsed` (summed).
    pub entries: u64,
    /// Entries in at least one table.
    pub kept: u64,
    /// Entries parsed but with no affected package in any target.
    pub elsewhere: u64,
    /// Unusable entries, by reason (damaged ones included).
    pub unparsed: BTreeMap<String, u64>,
    /// Of those, entries the zip reader found damaged.
    pub damaged: u64,
    /// The first [`MAX_EXAMPLES`] unparsed entries' names, escaped.
    pub unparsed_examples: Vec<String>,
    /// The IDs the unparsed entries name, and how many couldn't be identified.
    pub unparsed_ids: UnparsedIds,
    /// Parsed records whose `modified` isn't RFC 3339.
    pub bad_modified: u64,
    /// The archive's index, when the builder was asked for one
    /// ([`ArchiveBuilder::collect_index`]) and every entry's name gave an ID: what a later
    /// incremental update compares OSV's listing with (`crate::delta`).
    pub index: Option<crate::delta::BaseIndex>,
}

impl<S> BuiltArchive<S> {
    pub fn unparsed_total(&self) -> u64 {
        self.unparsed.values().sum()
    }
}

/// A record's `modified`, for choosing between duplicates: any RFC 3339 time is later than any
/// text that isn't one, and two texts compare as text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Modified {
    Unparseable(Box<str>),
    /// Seconds since the epoch, and nanoseconds.
    Time(i64, u32),
}

impl Modified {
    fn of(text: &str) -> Self {
        rfc3339(text).map_or_else(|| Self::Unparseable(text.into()), |(s, n)| Self::Time(s, n))
    }
}

/// An ID seen in this archive.
#[derive(Debug)]
struct Seen {
    modified: Modified,
    /// Its entry's name, capped, should a later copy replace it.
    name: Box<[u8]>,
    /// The tables holding it, with what it added to each one's uncomparable count. Empty when
    /// it was counted `elsewhere`.
    holders: Vec<(usize, u64)>,
    /// What it charged the update's budget.
    cost: usize,
}

/// What one seen ID costs beyond its ID, name and unparseable time: the map entry, the
/// `Seen` itself and their growth slack.
pub const SEEN_OVERHEAD: usize = 160;
/// What one unparsed entry's ID kept for the manifest costs beyond its bytes: the set's node
/// and the `String`.
pub const UNPARSED_ID_OVERHEAD: usize = 64;
/// What each table holding an ID adds.
const HOLDER_COST: usize = 16;
/// The capacity the shared head and scratch buffers keep between records: one huge record
/// mustn't pin its buffers for the rest of the archive.
pub const KEEP_BUFFER: usize = 1 << 20;

/// Collects an archive's entries into its tables' writers.
#[derive(Debug)]
pub struct ArchiveBuilder<S> {
    archive: Archive,
    targets: Vec<Target>,
    schemes: Vec<Option<Scheme>>,
    tables: Vec<BuiltTable<S>>,
    seen: HashMap<String, Seen>,
    /// The per-ID state's share of the update's budget, given back when the builder goes.
    charge: Charge,
    entries: u64,
    kept: u64,
    elsewhere: u64,
    damaged: u64,
    bad_modified: u64,
    unparsed: BTreeMap<String, u64>,
    examples: Vec<String>,
    /// The IDs unparsed entries name, at most `MAX_UNPARSED_IDS`, and the entries whose IDs
    /// aren't among them.
    unparsed_ids: BTreeSet<String>,
    unidentified: u64,
    /// Each entry's name ID and `modified` time, when collecting an index; `None` once an
    /// entry's name gave no ID (the archive can't be updated incrementally).
    index: Option<HashMap<String, Option<crate::delta::Instant>>>,
    /// The one buffer each record's head is encoded into, and the one each table's affected
    /// packages are, shared by every writer.
    head_buffer: Vec<u8>,
    scratch: Vec<u8>,
}

impl<S: Read + Write + Seek> ArchiveBuilder<S> {
    /// A builder writing each target's records to its writer. Targets not from `archive` are
    /// dropped, and so is a second writer for one target.
    /// `budget` is the update's one retained-memory budget, which the writers charge too
    /// (`karst_vulndb::VulnDbUpdate::budget`): the builder's per-ID state charges it as IDs are
    /// seen, and gives it back when the builder is finished or dropped.
    pub fn new(
        archive: Archive,
        writers: impl IntoIterator<Item = (Target, TableWriter<S>)>,
        budget: MemoryBudget,
    ) -> Result<Self, VulnDbError> {
        let mut tables: Vec<BuiltTable<S>> = Vec::new();
        for (target, writer) in writers {
            if target.archive() == archive && !tables.iter().any(|t| t.target == target) {
                tables.push(BuiltTable {
                    target,
                    writer,
                    uncomparable: 0,
                });
            }
        }
        if tables.len() > MAX_TARGETS {
            return Err(VulnDbError::VulnTableTooLarge(format!(
                "the {archive} archive has {} targets, more than the {MAX_TARGETS} an update builds",
                tables.len()
            )));
        }
        tables.sort_by(|a, b| a.target.cmp(&b.target));
        let targets: Vec<Target> = tables.iter().map(|t| t.target.clone()).collect();
        let schemes = targets.iter().map(Target::scheme).collect();
        Ok(Self {
            archive,
            targets,
            schemes,
            tables,
            seen: HashMap::new(),
            charge: Charge::new(budget),
            entries: 0,
            kept: 0,
            elsewhere: 0,
            damaged: 0,
            bad_modified: 0,
            unparsed: BTreeMap::new(),
            examples: Vec::new(),
            unparsed_ids: BTreeSet::new(),
            unidentified: 0,
            index: None,
            head_buffer: Vec::new(),
            scratch: Vec::new(),
        })
    }

    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    /// Also collect the archive's index (`BuiltArchive::index`), charged to the update's
    /// budget: each entry's ID plus `crate::delta::ROW_OVERHEAD`. For a full download, which
    /// becomes the base of later incremental updates.
    #[must_use]
    pub fn collect_index(mut self) -> Self {
        self.index = Some(HashMap::new());
        self
    }

    /// Records one entry in the index: its name's ID, and its time when it parsed. A name
    /// that gives no ID, or one whose record says it is another ID (`record_id`), drops the
    /// index: an incremental update leaves base entries out by name, so a name and its
    /// record must agree for that to leave out exactly the records it means to (a copy of
    /// `A` in `extra.json` could otherwise outlive the `A.json` it beat as a duplicate). A
    /// name seen twice drops it too.
    fn index_entry(
        &mut self,
        name: &[u8],
        time: Option<crate::delta::Instant>,
        record_id: Option<&str>,
    ) -> Result<(), VulnDbError> {
        let Some(index) = self.index.as_mut() else {
            return Ok(());
        };
        let Some(id) = crate::delta::entry_name_id(name) else {
            self.index = None;
            return Ok(());
        };
        if record_id.is_some_and(|r| r != id) {
            self.index = None;
            return Ok(());
        }
        // A name seen twice: an incremental update leaves base entries out by name, so it
        // couldn't tell the two copies apart. No index: the next update downloads in full.
        if index.contains_key(id) {
            self.index = None;
            return Ok(());
        }
        self.charge.add(
            crate::delta::ROW_OVERHEAD.saturating_add(id.len()),
            &format!("the {} archive's index", self.archive),
        )?;
        index.insert(id.to_owned(), time);
        Ok(())
    }

    /// One entry. Fails only when a table can't be written (its spill file, or its size cap)
    /// or the update's memory budget is spent: nothing about the entry's content fails the
    /// build. After a failure the builder must be dropped.
    pub fn add_entry(&mut self, name: &[u8], entry: Entry<'_>) -> Result<(), VulnDbError> {
        self.entries += 1;
        let parsed = match entry {
            Entry::Data(bytes) => parse(bytes, &self.targets),
            Entry::Skipped(why) => Parsed::Unparsed(why),
            Entry::Damaged(why) => {
                self.damaged += 1;
                Parsed::Unparsed(why)
            }
        };
        let record = match parsed {
            Parsed::Record(record) => record,
            Parsed::Unparsed(why) => {
                let (ids, own) = match entry {
                    Entry::Data(bytes) => (entry_ids(bytes), crate::record::entry_id(bytes)),
                    Entry::Skipped(_) | Entry::Damaged(_) => (None, None),
                };
                self.index_entry(name, None, own.as_deref())?;
                return self.count_unparsed(name, why, ids);
            }
        };
        let modified = Modified::of(&record.head.modified);
        if matches!(modified, Modified::Unparseable(_)) {
            self.bad_modified += 1;
        }
        let time = match &modified {
            Modified::Time(secs, nanos) => Some((*secs, *nanos)),
            Modified::Unparseable(_) => None,
        };
        self.index_entry(name, time, Some(&record.head.id))?;
        if let Some(old) = self.seen.get(&record.head.id)
            && modified.cmp(&old.modified) != Ordering::Greater
        {
            // The copy already kept stays; this one is the duplicate, superseded, not missing.
            return self.count_unparsed(name, DUPLICATE, Some(Vec::new()));
        }
        if let Some(old) = self.seen.remove(&record.head.id) {
            // This copy replaces the earlier one, which becomes the duplicate: it leaves the
            // count it was in, so each entry is still counted exactly once.
            for &(i, uncomparable) in &old.holders {
                if let Some(table) = self.tables.get_mut(i) {
                    table.writer.remove(&record.head.id);
                    table.uncomparable = table.uncomparable.saturating_sub(uncomparable);
                }
            }
            if old.holders.is_empty() {
                self.elsewhere -= 1;
            } else {
                self.kept -= 1;
            }
            // Superseded by this copy, not missing: it names nothing.
            self.count_unparsed(&old.name, DUPLICATE, Some(Vec::new()))?;
            self.charge.release(old.cost);
        }
        let name: Box<[u8]> = name.get(..MAX_NAME_BYTES).unwrap_or(name).into();
        let unparseable = match &modified {
            Modified::Unparseable(text) => text.len(),
            Modified::Time(..) => 0,
        };
        let cost = SEEN_OVERHEAD
            .saturating_add(record.head.id.len())
            .saturating_add(name.len())
            .saturating_add(unparseable)
            .saturating_add(record.tables.len().saturating_mul(HOLDER_COST));
        self.charge
            .add(cost, &format!("the {} archive's IDs", self.archive))?;
        let mut holders = Vec::with_capacity(record.tables.len());
        // The head is encoded once, into the shared buffer, for every table it goes to.
        let head = SharedHead::new(&record.head, std::mem::take(&mut self.head_buffer))?;
        let mut written = Ok(());
        for (i, affected) in &record.tables {
            let scheme = self.schemes.get(*i).copied().flatten();
            let Some(table) = self.tables.get_mut(*i) else {
                continue;
            };
            let uncomparable = uncomparable(affected, scheme);
            written = table.writer.add_shared(&head, affected, &mut self.scratch);
            if written.is_err() {
                break;
            }
            table.uncomparable += uncomparable;
            holders.push((*i, uncomparable));
        }
        self.head_buffer = head.into_buffer();
        for buffer in [&mut self.head_buffer, &mut self.scratch] {
            buffer.clear();
            buffer.shrink_to(KEEP_BUFFER);
        }
        written?;
        if holders.is_empty() {
            self.elsewhere += 1;
        } else {
            self.kept += 1;
        }
        self.seen.insert(
            record.head.id,
            Seen {
                modified,
                name,
                holders,
                cost,
            },
        );
        Ok(())
    }

    /// Counts an unparsed entry, keeping the IDs it names when they are known and fit within
    /// `MAX_UNPARSED_IDS`; otherwise it is unidentified. The IDs kept are charged to the
    /// update's budget while the builder holds them. Fails only when that budget is spent.
    fn count_unparsed(
        &mut self,
        name: &[u8],
        why: &'static str,
        ids: Option<Vec<String>>,
    ) -> Result<(), VulnDbError> {
        *self.unparsed.entry(why.to_owned()).or_default() += 1;
        if self.examples.len() < MAX_EXAMPLES {
            self.examples.push(escaped(name));
        }
        let Some(ids) = ids else {
            self.unidentified += 1;
            return Ok(());
        };
        let new: Vec<String> = ids
            .into_iter()
            .filter(|id| !self.unparsed_ids.contains(id))
            .collect();
        if self.unparsed_ids.len().saturating_add(new.len()) > MAX_UNPARSED_IDS {
            self.unidentified += 1;
            return Ok(());
        }
        let cost = new.iter().fold(0usize, |sum, id| {
            sum.saturating_add(UNPARSED_ID_OVERHEAD.saturating_add(id.len()))
        });
        self.charge.add(
            cost,
            &format!("the {} archive's unparsed entries' IDs", self.archive),
        )?;
        self.unparsed_ids.extend(new);
        Ok(())
    }

    pub fn finish(self) -> BuiltArchive<S> {
        BuiltArchive {
            archive: self.archive,
            tables: self.tables,
            entries: self.entries,
            kept: self.kept,
            elsewhere: self.elsewhere,
            unparsed: self.unparsed,
            damaged: self.damaged,
            unparsed_examples: self.examples,
            unparsed_ids: UnparsedIds {
                ids: self.unparsed_ids.into_iter().collect(),
                unidentified: self.unidentified,
            },
            bad_modified: self.bad_modified,
            index: self.index.map(crate::delta::BaseIndex),
        }
    }
}

/// How many of a table's affected packages can't be compared with `scheme`.
fn uncomparable(affected: &[Affected], scheme: Option<Scheme>) -> u64 {
    affected.iter().filter(|p| !comparable(p, scheme)).count() as u64
}

/// Whether `query cve` can decide every version of `p` it can parse: the same evaluator
/// (`crate::range`), so a package counted comparable here never reads "cannot evaluate" there
/// for a reason in the record itself.
fn comparable(p: &Affected, scheme: Option<Scheme>) -> bool {
    crate::range::AffectedRanges::new(p, scheme).comparable()
}

/// An RFC 3339 date-time (`2024-05-01T12:34:56.789Z`, `...+02:00`) as seconds since the epoch
/// and nanoseconds, or `None`.
pub(crate) fn rfc3339(text: &str) -> Option<(i64, u32)> {
    let b = text.as_bytes();
    let num = |from: usize, to: usize| -> Option<i64> {
        let digits = b.get(from..to)?;
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        digits.iter().try_fold(0i64, |n, d| {
            n.checked_mul(10)?.checked_add(i64::from(d - b'0'))
        })
    };
    let at = |i: usize| b.get(i).copied();
    if at(4) != Some(b'-') || at(7) != Some(b'-') || at(13) != Some(b':') || at(16) != Some(b':') {
        return None;
    }
    if !matches!(at(10), Some(b'T' | b't')) {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, minute, second) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > days_in_month || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut rest = text.get(19..)?;
    let mut nanos = 0u32;
    if let Some(fraction) = rest.strip_prefix('.') {
        let len = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if len == 0 || len > 9 {
            return None;
        }
        let digits = fraction.get(..len)?;
        nanos = digits.parse::<u32>().ok()? * 10u32.pow(9 - len as u32);
        rest = fraction.get(len..)?;
    }
    let offset = match rest {
        "Z" | "z" => 0,
        zone => {
            let zb = zone.as_bytes();
            let sign = match zb.first() {
                Some(b'+') => 1,
                Some(b'-') => -1,
                _ => return None,
            };
            if zb.len() != 6 || zb.get(3) != Some(&b':') {
                return None;
            }
            let digits = |s: &str| -> Option<i64> {
                (s.len() == 2 && s.bytes().all(|c| c.is_ascii_digit()))
                    .then(|| s.parse().ok())
                    .flatten()
            };
            let (h, m) = (digits(zone.get(1..3)?)?, digits(zone.get(4..6)?)?);
            if h > 23 || m > 59 {
                return None;
            }
            sign * (h * 3600 + m * 60)
        }
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((
        days * 86_400 + hour * 3600 + minute * 60 + second - offset,
        nanos,
    ))
}

/// An entry name for a report: lossy UTF-8, control characters escaped, at most
/// [`MAX_NAME_BYTES`].
fn escaped(name: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(name).chars() {
        if out.len() >= MAX_NAME_BYTES {
            out.push('…');
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use karst_vulndb::VulnTable;
    use serde_json::json;

    use super::*;

    type Memory = Cursor<Vec<u8>>;

    fn target(name: &str) -> Result<Target, String> {
        Target::parse(name)
    }

    fn builder(archive: Archive, names: &[&str]) -> Result<ArchiveBuilder<Memory>, String> {
        let mut writers = Vec::new();
        for name in names {
            let t = target(name)?;
            let writer = TableWriter::new(t.key(), t.archive().name(), Cursor::new(Vec::new()))
                .map_err(|e| e.to_string())?;
            writers.push((t, writer));
        }
        ArchiveBuilder::new(archive, writers, MemoryBudget::default()).map_err(|e| e.to_string())
    }

    /// Each table's key and contents.
    fn tables(built: BuiltArchive<Memory>) -> Result<Vec<(String, VulnTable)>, String> {
        let mut out = Vec::new();
        for table in built.tables {
            let mut file = Cursor::new(Vec::new());
            table.writer.finish(&mut file).map_err(|e| e.to_string())?;
            let read = VulnTable::from_bytes(file.into_inner()).map_err(|e| e.to_string())?;
            out.push((table.target.key().to_owned(), read));
        }
        Ok(out)
    }

    fn entry(id: &str, modified: &str, ecosystem: &str, package: &str, fixed: &str) -> Vec<u8> {
        json!({
            "id": id,
            "modified": modified,
            "affected": [{
                "package": {"ecosystem": ecosystem, "name": package},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": fixed}
                ]}]
            }]
        })
        .to_string()
        .into_bytes()
    }

    fn add(b: &mut ArchiveBuilder<Memory>, name: &str, bytes: &[u8]) -> Result<(), String> {
        b.add_entry(name.as_bytes(), Entry::Data(bytes))
            .map_err(|e| e.to_string())
    }

    fn balanced<S>(built: &BuiltArchive<S>) -> bool {
        built.entries == built.kept + built.elsewhere + built.unparsed_total()
    }

    #[test]
    fn every_entry_is_kept_elsewhere_or_unparsed() -> Result<(), String> {
        let mut b = builder(Archive::Debian, &["Debian:12", "Debian:11", "PyPI"])?;
        assert_eq!(b.targets().len(), 2, "PyPI isn't from the Debian archive");
        let t = "2026-01-01T00:00:00Z";
        add(
            &mut b,
            "DSA-1.json",
            &entry("DSA-1", t, "Debian:12", "openssl", "3.0.1-1"),
        )?;
        add(
            &mut b,
            "DSA-2.json",
            &entry("DSA-2", t, "Debian:13", "openssl", "3.0.1-1"),
        )?;
        add(&mut b, "bad.json", b"{not json")?;
        b.add_entry(
            b"big.json",
            Entry::Skipped("an entry over the per-entry size cap"),
        )
        .map_err(|e| e.to_string())?;
        b.add_entry(b"crc.json", Entry::Damaged("a checksum mismatch"))
            .map_err(|e| e.to_string())?;
        let built = b.finish();
        assert_eq!(built.entries, 5);
        assert_eq!((built.kept, built.elsewhere), (1, 1));
        assert_eq!(built.unparsed_total(), 3);
        assert_eq!(built.damaged, 1);
        assert!(balanced(&built));
        assert_eq!(
            built.unparsed_examples,
            ["bad.json", "big.json", "crc.json"]
        );
        // None of the three has IDs Karst could read.
        assert_eq!(
            built.unparsed_ids,
            UnparsedIds {
                ids: Vec::new(),
                unidentified: 3
            }
        );
        let sizes: Vec<(String, usize)> = tables(built)?
            .into_iter()
            .map(|(k, t)| (k, t.len()))
            .collect();
        // Both targets get a table, the empty one too.
        assert_eq!(
            sizes,
            [("Debian:11".to_owned(), 0), ("Debian:12".to_owned(), 1)]
        );
        Ok(())
    }

    #[test]
    fn a_duplicate_id_keeps_the_later_copy_and_counts_each_entry_once() -> Result<(), String> {
        let mut b = builder(Archive::PyPI, &["PyPI"])?;
        add(
            &mut b,
            "a.json",
            &entry("GHSA-1", "2026-01-02T00:00:00Z", "PyPI", "old", "1.0"),
        )?;
        // Later, though written in another zone and with a fraction.
        add(
            &mut b,
            "b.json",
            &entry(
                "GHSA-1",
                "2026-01-02T01:00:00.5+00:30",
                "PyPI",
                "new",
                "1.0",
            ),
        )?;
        add(
            &mut b,
            "c.json",
            &entry("GHSA-1", "2026-01-01T00:00:00Z", "PyPI", "stale", "1.0"),
        )?;
        add(
            &mut b,
            "d.json",
            &entry("GHSA-1", "2026-01-02T00:30:00.5Z", "PyPI", "tie", "1.0"),
        )?;
        // Not RFC 3339: counted, and loses to any time that is.
        add(
            &mut b,
            "e.json",
            &entry("GHSA-1", "yesterday", "PyPI", "text", "1.0"),
        )?;
        // A copy in no target, replaced by a later one that is.
        add(
            &mut b,
            "f.json",
            &entry("GHSA-2", "2026-01-01T00:00:00Z", "npm", "x", "1.0"),
        )?;
        add(
            &mut b,
            "g.json",
            &entry("GHSA-2", "2026-01-05T00:00:00Z", "PyPI", "y", "1.0"),
        )?;
        let built = b.finish();
        assert_eq!(built.entries, 7);
        assert_eq!(built.unparsed.get(DUPLICATE), Some(&5));
        assert_eq!((built.kept, built.elsewhere), (2, 0));
        assert!(balanced(&built));
        assert_eq!(built.bad_modified, 1);
        // The replaced first copy is the one named as a duplicate, not the kept one.
        assert_eq!(
            built.unparsed_examples,
            ["a.json", "c.json", "d.json", "e.json", "f.json"]
        );
        // Every duplicate, refused or replaced, is superseded, not missing: none names an ID
        // or is unidentified, so none limits a query.
        assert_eq!(built.unparsed_ids, UnparsedIds::default());
        let tables = tables(built)?;
        let table = &tables.first().ok_or("no table")?.1;
        let names: Vec<String> = table
            .all()
            .map_err(|e| e.to_string())?
            .iter()
            .flat_map(|a| a.affected.iter().map(|p| p.name.clone()))
            .collect();
        assert_eq!(names, ["new", "y"]);
        assert!(
            table
                .by_package("old")
                .map_err(|e| e.to_string())?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn a_full_build_indexes_every_entry_by_its_name() -> Result<(), String> {
        let mut b = builder(Archive::PyPI, &["PyPI"])?.collect_index();
        add(
            &mut b,
            "GHSA-1.json",
            &entry("GHSA-1", "2026-01-02T00:00:00.5Z", "PyPI", "p", "1.0"),
        )?;
        add(
            &mut b,
            "GHSA-2.json",
            &entry("GHSA-2", "yesterday", "PyPI", "p", "1.0"),
        )?;
        add(&mut b, "BAD-1.json", b"{not json")?;
        let built = b.finish();
        let index = built.index.ok_or("no index")?;
        assert_eq!(
            index.0.get("GHSA-1"),
            Some(&Some((1_767_312_000, 500_000_000)))
        );
        // Unknown times: always refetched by an incremental update.
        assert_eq!(index.0.get("GHSA-2"), Some(&None));
        assert_eq!(index.0.get("BAD-1"), Some(&None));
        assert_eq!(index.0.len(), 3);

        // A name seen twice: no index either.
        let mut b = builder(Archive::PyPI, &["PyPI"])?.collect_index();
        for modified in ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"] {
            add(
                &mut b,
                "GHSA-1.json",
                &entry("GHSA-1", modified, "PyPI", "p", "1.0"),
            )?;
        }
        assert!(b.finish().index.is_none());

        // A name and its record disagreeing: no index either.
        let mut b = builder(Archive::PyPI, &["PyPI"])?.collect_index();
        add(
            &mut b,
            "extra.json",
            &entry("GHSA-1", "2026-01-02T00:00:00Z", "PyPI", "p", "1.0"),
        )?;
        assert!(b.finish().index.is_none());
        let mut b = builder(Archive::PyPI, &["PyPI"])?.collect_index();
        add(&mut b, "A.json", br#"{"id": "B", "modified": 1}"#)?;
        assert!(b.finish().index.is_none());

        // An entry whose name gives no ID: no index, so the next update downloads in full.
        let mut b = builder(Archive::PyPI, &["PyPI"])?.collect_index();
        add(
            &mut b,
            "nested/GHSA-1.json",
            &entry("GHSA-1", "2026-01-02T00:00:00Z", "PyPI", "p", "1.0"),
        )?;
        assert!(b.finish().index.is_none());

        // Not asked for: none.
        let b = builder(Archive::PyPI, &["PyPI"])?;
        assert!(b.finish().index.is_none());
        Ok(())
    }

    #[test]
    fn unparsed_entries_keep_their_ids_within_the_cap() -> Result<(), String> {
        let mut b = builder(Archive::PyPI, &["PyPI"])?;
        // Past a list cap, but its IDs read whole.
        let refused = |id: &str, aliases: Vec<String>| {
            json!({
                "id": id,
                "modified": "2026-01-01T00:00:00Z",
                "aliases": aliases,
                "affected": [{"package": {"ecosystem": "PyPI", "name": "p"},
                              "versions": vec!["1"; karst_vulndb::MAX_VERSIONS + 1]}]
            })
            .to_string()
            .into_bytes()
        };
        add(
            &mut b,
            "PYSEC-1.json",
            &refused("PYSEC-1", vec!["CVE-1".to_owned()]),
        )?;
        // Repeated IDs count once toward the cap.
        add(
            &mut b,
            "PYSEC-2.json",
            &refused("PYSEC-2", vec!["CVE-1".to_owned()]),
        )?;
        // Fills the cap exactly: 3 IDs kept so far, plus the ID and its aliases.
        let fill: Vec<String> = (0..MAX_UNPARSED_IDS - 4)
            .map(|i| format!("F-{i}"))
            .collect();
        add(&mut b, "fill.json", &refused("FILL", fill))?;
        // One more ID than room: unidentified, and none of its IDs are kept.
        add(
            &mut b,
            "over.json",
            &refused("OVER", vec!["CVE-1".to_owned()]),
        )?;
        // Already-kept IDs alone still fit.
        add(
            &mut b,
            "again.json",
            &refused("PYSEC-1", vec!["CVE-1".to_owned()]),
        )?;
        let built = b.finish();
        assert_eq!(built.unparsed_total(), 5);
        assert_eq!(built.unparsed_ids.ids.len(), MAX_UNPARSED_IDS);
        assert_eq!(built.unparsed_ids.unidentified, 1);
        assert!(!built.unparsed_ids.ids.iter().any(|id| id == "OVER"));
        assert!(built.unparsed_ids.ids.is_sorted());
        Ok(())
    }

    #[test]
    fn uncomparable_packages_are_counted_and_uncounted_with_their_record() -> Result<(), String> {
        let mut b = builder(Archive::PyPI, &["PyPI"])?;
        add(
            &mut b,
            "ok",
            &entry("A", "2026-01-01T00:00:00Z", "PyPI", "p", "2.0"),
        )?;
        add(
            &mut b,
            "bad-version",
            &entry("B", "2026-01-01T00:00:00Z", "PyPI", "p", "not a version!"),
        )?;
        let git_only = json!({
            "id": "C", "modified": "2026-01-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "p"},
                          "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}]}]
        });
        add(&mut b, "git", git_only.to_string().as_bytes())?;
        let nothing = json!({
            "id": "D", "modified": "2026-01-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "p"}}]
        });
        add(&mut b, "nothing", nothing.to_string().as_bytes())?;
        // B replaced by a comparable copy: its uncomparable package goes with it.
        add(
            &mut b,
            "bad-version-fixed",
            &entry("B", "2026-02-01T00:00:00Z", "PyPI", "p", "2.1"),
        )?;
        let built = b.finish();
        assert_eq!(built.tables.first().map(|t| t.uncomparable), Some(2));
        Ok(())
    }

    #[test]
    fn rfc3339_times_parse_and_order() {
        assert_eq!(rfc3339("1970-01-01T00:00:00Z"), Some((0, 0)));
        assert_eq!(rfc3339("1970-01-01T01:00:00+01:00"), Some((0, 0)));
        assert_eq!(
            rfc3339("2000-03-01T00:00:00.25z"),
            Some((951_868_800, 250_000_000))
        );
        assert_eq!(rfc3339("1969-12-31T23:59:59Z"), Some((-1, 0)));
        for bad in [
            "",
            "yesterday",
            "2024-02-30T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-01-01 00:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00.1234567890Z",
            "2024-01-01T00:00:00+0100",
            "+024-01-01T00:00:00Z",
        ] {
            assert_eq!(rfc3339(bad), None, "{bad}");
        }
        assert!(rfc3339("2024-02-29T00:00:00Z").is_some());
        assert!(Modified::of("2024-01-01T00:00:00Z") > Modified::of("zzz"));
        assert!(Modified::of("b") > Modified::of("a"));
    }

    #[test]
    fn example_names_are_escaped_and_capped() {
        assert_eq!(escaped(b"a\nb\xff"), "a\\nb\u{fffd}");
        assert!(escaped(&[b'x'; 1000]).len() <= MAX_NAME_BYTES + 3);
    }

    #[test]
    fn a_hostile_archive_past_the_table_budget_stops_the_build() -> Result<(), String> {
        let t = target("PyPI")?;
        let budget = MemoryBudget::new(64 * 1024);
        let writer = TableWriter::new(t.key(), "PyPI", Cursor::new(Vec::new()))
            .and_then(|w| w.with_budget(budget.clone()))
            .map_err(|e| e.to_string())?;
        let mut b = ArchiveBuilder::new(Archive::PyPI, [(t, writer)], budget.clone())
            .map_err(|e| e.to_string())?;
        let mut failed = None;
        for i in 0..100 {
            let aliases: Vec<String> = (0..1_000).map(|j| format!("A-{i}-{j}")).collect();
            let bytes = json!({
                "id": format!("GHSA-{i}"), "modified": "2026-01-01T00:00:00Z",
                "aliases": aliases,
                "affected": [{"package": {"ecosystem": "PyPI", "name": "p"}}]
            })
            .to_string();
            if let Err(e) = b.add_entry(b"x.json", Entry::Data(bytes.as_bytes())) {
                failed = Some(e);
                break;
            }
        }
        assert!(
            matches!(
                failed,
                Some(karst_vulndb::VulnDbError::VulnTableTooLarge(_))
            ),
            "{failed:?}"
        );
        Ok(())
    }

    #[test]
    fn the_builders_own_state_charges_the_shared_budget_and_gives_it_back() -> Result<(), String> {
        let budget = MemoryBudget::new(64 * 1024);
        let t = target("PyPI")?;
        let writer = TableWriter::new(t.key(), "PyPI", Cursor::new(Vec::new()))
            .and_then(|w| w.with_budget(budget.clone()))
            .map_err(|e| e.to_string())?;
        let mut b = ArchiveBuilder::new(Archive::PyPI, [(t, writer)], budget.clone())
            .map_err(|e| e.to_string())?;
        // Records in no target: no table grows, only the builder's per-ID state.
        let mut failed = None;
        for i in 0..10_000 {
            let bytes = entry(
                &format!("GHSA-{i:05}"),
                "2026-01-01T00:00:00Z",
                "npm",
                "x",
                "1.0",
            );
            if let Err(e) = b.add_entry(b"x.json", Entry::Data(&bytes)) {
                failed = Some(e);
                break;
            }
        }
        assert!(
            matches!(
                failed,
                Some(karst_vulndb::VulnDbError::VulnTableTooLarge(_))
            ),
            "{failed:?}"
        );
        drop(b);
        assert_eq!(budget.used(), 0);

        // A finished archive keeps only its writers' share until they are finished too.
        let t = target("PyPI")?;
        let writer = TableWriter::new(t.key(), "PyPI", Cursor::new(Vec::new()))
            .and_then(|w| w.with_budget(budget.clone()))
            .map_err(|e| e.to_string())?;
        let mut b = ArchiveBuilder::new(Archive::PyPI, [(t, writer)], budget.clone())
            .map_err(|e| e.to_string())?;
        add(
            &mut b,
            "a",
            &entry("GHSA-1", "2026-01-01T00:00:00Z", "PyPI", "p", "1.0"),
        )?;
        let built = b.finish();
        let writers: usize = built.tables.iter().map(|t| t.writer.retained_bytes()).sum();
        assert_eq!(budget.used(), writers);
        drop(tables(built)?);
        assert_eq!(budget.used(), 0);
        Ok(())
    }

    /// Debian releases 1..=n as targets, their writers sharing `budget`.
    fn debian(n: u32, budget: &MemoryBudget) -> Result<ArchiveBuilder<Memory>, String> {
        let mut writers = Vec::new();
        for release in 1..=n {
            let t = target(&format!("Debian:{release}"))?;
            let writer = TableWriter::new(t.key(), "Debian", Cursor::new(Vec::new()))
                .and_then(|w| w.with_budget(budget.clone()))
                .map_err(|e| e.to_string())?;
            writers.push((t, writer));
        }
        ArchiveBuilder::new(Archive::Debian, writers, budget.clone()).map_err(|e| e.to_string())
    }

    /// One DSA for every release 1..=n, naming `aliases` aliases (shared by every table) and
    /// 2,000 versions per release (that release's only).
    fn wide_record(id: &str, n: u32, aliases: usize) -> Vec<u8> {
        let affected: Vec<serde_json::Value> = (1..=n)
            .map(|r| {
                json!({
                    "package": {"ecosystem": format!("Debian:{r}"), "name": "openssl"},
                    "versions": (0..2_000).map(|v| format!("1.{v}-{r}")).collect::<Vec<_>>()
                })
            })
            .collect();
        json!({
            "id": id, "modified": "2026-01-01T00:00:00Z",
            "upstream": (0..aliases).map(|j| format!("CVE-{id}-{j:05}")).collect::<Vec<_>>(),
            "affected": affected
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn many_targets_and_large_records_keep_the_peak_bounded() -> Result<(), String> {
        // 64 releases; each record names 2,000 aliases and lists 128,000 versions in all: about
        // 3 MB of JSON. The head is encoded once per record; each release's versions are its
        // own. What stays is charged, and the shared buffers are cut back after each record.
        let budget = MemoryBudget::new(256 << 20);
        let mut b = debian(64, &budget)?;
        for i in 0..4 {
            let bytes = wide_record(&format!("DSA-{i}"), 64, 2_000);
            b.add_entry(b"dsa.json", Entry::Data(&bytes))
                .map_err(|e| e.to_string())?;
            assert!(b.head_buffer.capacity() <= KEEP_BUFFER);
            assert!(b.scratch.capacity() <= KEEP_BUFFER);
        }
        // Charged: 64 tables x 8,000 interned aliases (~45 bytes each) and their pairs, plus 4
        // IDs: about 30 MB, independent of the 512,000 versions spilled to the tables.
        let peak = budget.peak();
        assert!(peak <= budget.limit());
        assert!(peak < 40 << 20, "{peak}");
        let built = b.finish();
        assert_eq!(built.kept, 4);
        for table in tables(built)?.iter().map(|(_, t)| t) {
            assert_eq!(table.len(), 4);
        }
        assert_eq!(budget.used(), 0);

        // The same archive under a smaller budget fails cleanly, and gives everything back.
        let small = MemoryBudget::new(8 << 20);
        let mut b = debian(64, &small)?;
        let mut failed = None;
        for i in 0..4 {
            let bytes = wide_record(&format!("DSA-{i}"), 64, 2_000);
            if let Err(e) = b.add_entry(b"dsa.json", Entry::Data(&bytes)) {
                failed = Some(e);
                break;
            }
        }
        assert!(
            matches!(failed, Some(VulnDbError::VulnTableTooLarge(_))),
            "{failed:?}"
        );
        assert!(small.peak() <= small.limit());
        drop(b);
        assert_eq!(small.used(), 0);
        Ok(())
    }

    #[test]
    fn an_archive_with_more_targets_than_an_update_builds_is_refused() -> Result<(), String> {
        let budget = MemoryBudget::default();
        let built = debian(MAX_TARGETS as u32 + 1, &budget);
        assert!(built.is_err());
        assert!(debian(MAX_TARGETS as u32, &budget).is_ok());
        Ok(())
    }
}
