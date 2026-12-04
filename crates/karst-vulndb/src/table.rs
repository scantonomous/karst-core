//! One table file (`<target>.osv`): the streaming writer and the reader. The format is in the
//! parent module's docs.
//!
//! **Bounded memory.** [`TableWriter`] encodes each record as it is added and appends it to a
//! spill file; it keeps in memory only what the indexes need: each record's ID and spill
//! position, and the interned index keys (IDs, aliases, upstream IDs, package keys) with their
//! (key, record) pairs. Versions, ranges, summaries and severities, which are nearly all of a
//! distribution's bytes, never stay in memory. [`TableWriter::finish`] then streams the
//! sections to the table file, hashing as it goes, and writes the header last. So what a table
//! costs in memory grows with its number of advisories and distinct keys, not with the archive's
//! size (see `karst_osv::build` for Ubuntu's numbers).

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use super::budget::{Charge, MemoryBudget};
use super::{
    Advisory, Affected, AffectedRange, FILE, FRAMING, MAX_ADVISORY_ID_BYTES, MAX_AFFECTED,
    MAX_ALIASES, MAX_ECOSYSTEM_BYTES, MAX_EVENTS, MAX_NAME_BYTES, MAX_PURL_BYTES,
    MAX_RANGE_KIND_BYTES, MAX_RANGES, MAX_RECORD_ITEMS, MAX_SEVERITIES, MAX_SEVERITY_BYTES,
    MAX_SUMMARY_BYTES, MAX_TABLE_BYTES, MAX_TIMESTAMP_BYTES, MAX_VERSION_BYTES, MAX_VERSIONS,
    RangeEvent, Severity, advisory_problem, hex, parts_problem,
};
use crate::files::io;
use crate::{VulnDbError, corrupt, named};
use karst_base::format::{Budget, Cursor, NONE, decode_strings, put32, u32_in};

/// What decoding a table's string table may cost in memory.
const STRINGS_BUDGET: usize = 1 << 30;

fn invalid(detail: impl std::fmt::Display) -> VulnDbError {
    VulnDbError::InvalidInput(format!("{FILE}: {detail}"))
}

fn spill_error(e: std::io::Error) -> VulnDbError {
    invalid(format!("the spill file failed: {e}"))
}

// ---- record encoding ---------------------------------------------------------------------------
//
// Inside a record a string is inline: a u32 length and its bytes, or `NONE` alone for an absent
// optional. Only index keys go in the string table.

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), VulnDbError> {
    put32(out, u32_in(FILE, s.len(), "string bytes")?);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_opt(out: &mut Vec<u8>, s: Option<&str>) -> Result<(), VulnDbError> {
    match s {
        Some(s) => put_str(out, s),
        None => {
            put32(out, NONE);
            Ok(())
        }
    }
}

fn put_list(out: &mut Vec<u8>, items: &[String]) -> Result<(), VulnDbError> {
    put32(out, u32_in(FILE, items.len(), "list items")?);
    items.iter().try_for_each(|s| put_str(out, s))
}

fn put_count(out: &mut Vec<u8>, n: usize, what: &str) -> Result<(), VulnDbError> {
    put32(out, u32_in(FILE, n, what)?);
    Ok(())
}

/// Every field but `affected`: the part of a record its tables share.
fn encode_head(a: &Advisory, out: &mut Vec<u8>) -> Result<(), VulnDbError> {
    put_str(out, &a.id)?;
    put_str(out, &a.modified)?;
    put_opt(out, a.withdrawn.as_deref())?;
    put_opt(out, a.summary.as_deref())?;
    put_list(out, &a.aliases)?;
    put_list(out, &a.upstream)?;
    put_count(out, a.severity.len(), "severities")?;
    for sev in &a.severity {
        put_str(out, &sev.kind)?;
        put_str(out, &sev.score)?;
    }
    Ok(())
}

/// The affected packages one table keeps: what follows the head in a record.
fn encode_affected(affected: &[Affected], out: &mut Vec<u8>) -> Result<(), VulnDbError> {
    put_count(out, affected.len(), "affected packages")?;
    for p in affected {
        put_str(out, &p.ecosystem)?;
        put_str(out, &p.name)?;
        put_str(out, &p.key)?;
        put_opt(out, p.purl.as_deref())?;
        put_list(out, &p.versions)?;
        put_count(out, p.ranges.len(), "ranges")?;
        for r in &p.ranges {
            put_str(out, &r.kind)?;
            put_count(out, r.events.len(), "events")?;
            for e in &r.events {
                put32(out, e.code());
                put_str(out, e.value())?;
            }
        }
    }
    Ok(())
}

// ---- the writer --------------------------------------------------------------------------------

/// A record's head (every field but `affected`), checked and encoded once, for every table the
/// record goes to: its aliases and text are never copied per table. Its encoding lives in a
/// buffer the caller lends and gets back ([`SharedHead::into_buffer`]), so one buffer serves a
/// whole update.
#[derive(Debug)]
pub struct SharedHead<'a> {
    head: &'a Advisory,
    bytes: Vec<u8>,
}

impl<'a> SharedHead<'a> {
    /// Encodes `head`'s fields other than `affected` (ignored) into `buffer`.
    pub fn new(head: &'a Advisory, mut buffer: Vec<u8>) -> Result<Self, VulnDbError> {
        buffer.clear();
        encode_head(head, &mut buffer)?;
        Ok(Self {
            head,
            bytes: buffer,
        })
    }

    /// The encoding's length.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The lent buffer, back.
    pub fn into_buffer(self) -> Vec<u8> {
        self.bytes
    }
}

/// One record in the spill file.
#[derive(Debug, Clone, Copy)]
struct Slot {
    /// The record's ID, as an interned key.
    id: u32,
    offset: u64,
    len: u32,
    live: bool,
}

/// What one table may hold and write. [`TableLimits::DEFAULT`] in production; tests lower it.
/// Memory is not here: every writer of an update charges the update's one [`MemoryBudget`]
/// (every interned key's bytes plus [`KEY_OVERHEAD`], [`PAIR_COST`] per index entry and
/// [`SLOT_COST`] per record), so it can't multiply by the number of tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableLimits {
    /// (key, record) entries in the ID and package indexes together.
    pub index_entries: usize,
    /// The table file.
    pub table_bytes: u64,
}

impl TableLimits {
    /// 8,388,608 index entries: npm, the largest index, has under a million.
    pub const DEFAULT: Self = Self {
        index_entries: 1 << 23,
        table_bytes: MAX_TABLE_BYTES,
    };
}

/// What one interned key costs beyond its bytes: its span, chain link, hash-map entry and the
/// growth slack of those vectors.
pub const KEY_OVERHEAD: usize = 32;
/// What one index entry costs: the pair, and its vector's growth slack.
pub const PAIR_COST: usize = 16;
/// What one record costs: its slot and its entry in the live map, with slack.
pub const SLOT_COST: usize = 64;

/// The index keys, each stored once: their bytes in one pool, a span per key, and a hash map
/// from a key's hash (randomly keyed per process, so input can't force collisions) to the first
/// key with it, the rest chained.
#[derive(Debug, Default)]
struct Keys {
    pool: String,
    spans: Vec<(u32, u32)>,
    next: Vec<u32>,
    heads: HashMap<u64, u32>,
    hasher: RandomState,
}

impl Keys {
    fn len(&self) -> usize {
        self.spans.len()
    }

    fn get(&self, id: u32) -> &str {
        self.spans
            .get(id as usize)
            .and_then(|&(start, len)| self.pool.get(start as usize..(start + len) as usize))
            .unwrap_or_default()
    }

    fn find(&self, key: &str) -> Option<u32> {
        let mut at = *self.heads.get(&self.hasher.hash_one(key))?;
        loop {
            if self.get(at) == key {
                return Some(at);
            }
            at = *self.next.get(at as usize)?;
            if at == NONE {
                return None;
            }
        }
    }

    fn insert(&mut self, key: &str) -> Result<u32, VulnDbError> {
        let id = u32_in(FILE, self.spans.len(), "index keys")?;
        let start = u32_in(FILE, self.pool.len(), "index key bytes")?;
        let len = u32_in(FILE, key.len(), "index key bytes")?;
        u32_in(FILE, self.pool.len() + key.len(), "index key bytes")?;
        self.pool.push_str(key);
        self.spans.push((start, len));
        let hash = self.hasher.hash_one(key);
        let head = self.heads.insert(hash, id).unwrap_or(NONE);
        self.next.push(head);
        Ok(id)
    }
}

/// Builds one table with bounded memory: records go to `spill` as they are added (any
/// `Read + Write + Seek`: a file in an update's directory, or memory in tests), and only the
/// index keys stay in memory. A record can be removed again (a duplicate ID that a later copy
/// replaces): its bytes stay in the spill but never reach the table.
pub struct TableWriter<S> {
    target: String,
    archive: String,
    spill: S,
    spill_len: u64,
    /// Interned index keys, numbered in first-seen order.
    keys: Keys,
    /// This writer's share of the update's [`MemoryBudget`], given back when it is dropped
    /// (finished or abandoned).
    charge: Charge,
    slots: Vec<Slot>,
    /// Live records by ID key.
    live: HashMap<u32, usize>,
    live_bytes: u64,
    /// (key, slot) pairs for the ID and package indexes; pairs of removed slots are dropped
    /// when the table is finished.
    ids: Vec<(u32, u32)>,
    packages: Vec<(u32, u32)>,
    limits: TableLimits,
}

impl<S> std::fmt::Debug for TableWriter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TableWriter")
            .field("target", &self.target)
            .field("records", &self.live.len())
            .finish_non_exhaustive()
    }
}

/// What finishing a table wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSummary {
    pub advisories: u64,
    pub bytes: u64,
}

impl<S: Read + Write + Seek> TableWriter<S> {
    /// A writer for `target`'s table, built from OSV's `archive`, spilling to `spill` (empty).
    pub fn new(target: &str, archive: &str, spill: S) -> Result<Self, VulnDbError> {
        if target.is_empty()
            || target.len() > MAX_ECOSYSTEM_BYTES
            || archive.is_empty()
            || archive.len() > MAX_ECOSYSTEM_BYTES
        {
            return Err(invalid("the target or archive name is empty or too long"));
        }
        let mut writer = Self {
            target: target.to_owned(),
            archive: archive.to_owned(),
            spill,
            spill_len: 0,
            keys: Keys::default(),
            charge: Charge::new(MemoryBudget::default()),
            slots: Vec::new(),
            live: HashMap::new(),
            live_bytes: 0,
            ids: Vec::new(),
            packages: Vec::new(),
            limits: TableLimits::DEFAULT,
        };
        writer.intern(target)?;
        writer.intern(archive)?;
        Ok(writer)
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    /// The same writer with other limits (tests lower them). Limits are checked as the table
    /// grows, so set them before adding.
    pub fn with_limits(mut self, limits: TableLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The same writer charging `budget`, shared with the update's other holders. Set it
    /// before adding (a writer starts on a budget of its own).
    pub fn with_budget(mut self, budget: MemoryBudget) -> Result<Self, VulnDbError> {
        let mut charge = Charge::new(budget);
        // What the target and archive names already took moves to the shared budget.
        charge.add(
            self.charge.bytes(),
            &format!("the table for {}", self.target),
        )?;
        self.charge = charge;
        Ok(self)
    }

    fn too_large(&self, detail: String) -> VulnDbError {
        VulnDbError::VulnTableTooLarge(format!("the table for {}: {detail}", self.target))
    }

    /// Charges `bytes` of retained memory, failing past the budget.
    fn charge(&mut self, bytes: usize) -> Result<(), VulnDbError> {
        let what = format!("the table for {}", self.target);
        self.charge.add(bytes, &what)
    }

    fn intern(&mut self, key: &str) -> Result<u32, VulnDbError> {
        if let Some(id) = self.keys.find(key) {
            return Ok(id);
        }
        self.charge(key.len().saturating_add(KEY_OVERHEAD))?;
        self.keys.insert(key)
    }

    /// Adds an index entry, counting it against the entry cap and the budget.
    fn pair(&mut self, package: bool, key: &str, slot: u32) -> Result<(), VulnDbError> {
        if self.ids.len() + self.packages.len() >= self.limits.index_entries {
            return Err(self.too_large(format!(
                "its indexes would pass {} entries",
                self.limits.index_entries
            )));
        }
        let key = self.intern(key)?;
        self.charge(PAIR_COST)?;
        if package {
            self.packages.push((key, slot));
        } else {
            self.ids.push((key, slot));
        }
        Ok(())
    }

    /// Adds an advisory. Its ID must not be live in the table already ([`remove`] it first), and
    /// it must be within the caps ([`advisory_problem`]); a table past [`MAX_TABLE_BYTES`] is
    /// refused here, as it grows.
    /// So is passing a [`TableLimits`] budget ([`VulnDbError::VulnTableTooLarge`]). After any error
    /// the writer may hold part of the failed record: drop it, and the update with it.
    ///
    /// [`remove`]: Self::remove
    pub fn add(&mut self, a: &Advisory) -> Result<(), VulnDbError> {
        let head = SharedHead::new(a, Vec::new())?;
        self.add_shared(&head, &a.affected, &mut Vec::new())
    }

    /// Adds a record given as its shared head and the affected packages this table keeps, as
    /// [`add`](Self::add) does. `scratch` is the caller's buffer for encoding `affected`, lent
    /// so that one buffer serves every writer of an update; it is cleared first.
    pub fn add_shared(
        &mut self,
        head: &SharedHead<'_>,
        affected: &[Affected],
        scratch: &mut Vec<u8>,
    ) -> Result<(), VulnDbError> {
        let a = head.head;
        if let Some(why) = parts_problem(a, affected) {
            return Err(invalid(format!(
                "advisory {:?} can't be stored: {why}",
                a.id
            )));
        }
        let id = self.intern(&a.id)?;
        if self.live.contains_key(&id) {
            return Err(invalid(format!("advisory {:?} added twice", a.id)));
        }
        self.charge(SLOT_COST)?;
        scratch.clear();
        encode_affected(affected, scratch)?;
        let slot = self.append(id, &[&head.bytes, scratch])?;
        for key in std::iter::once(&a.id).chain(&a.aliases).chain(&a.upstream) {
            self.pair(false, key, slot)?;
        }
        for p in affected {
            self.pair(true, &p.key, slot)?;
        }
        Ok(())
    }

    /// Appends one record, given as consecutive parts, to the spill.
    fn append(&mut self, id: u32, parts: &[&[u8]]) -> Result<u32, VulnDbError> {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let len = u32_in(FILE, total, "record bytes")?;
        if self.live_bytes.saturating_add(total as u64) > self.limits.table_bytes {
            return Err(self.too_large(format!(
                "it would pass the {}-byte cap",
                self.limits.table_bytes
            )));
        }
        let slot = u32_in(FILE, self.slots.len(), "records")?;
        self.spill
            .seek(SeekFrom::Start(self.spill_len))
            .and_then(|_| parts.iter().try_for_each(|p| self.spill.write_all(p)))
            .map_err(spill_error)?;
        self.slots.push(Slot {
            id,
            offset: self.spill_len,
            len,
            live: true,
        });
        self.spill_len += total as u64;
        self.live_bytes += total as u64;
        self.live.insert(id, slot as usize);
        Ok(slot)
    }

    /// Removes the live advisory with this ID; false if there is none.
    pub fn remove(&mut self, id: &str) -> bool {
        let Some(key) = self.keys.find(id) else {
            return false;
        };
        let Some(slot) = self.live.remove(&key) else {
            return false;
        };
        if let Some(s) = self.slots.get_mut(slot) {
            s.live = false;
            self.live_bytes = self.live_bytes.saturating_sub(u64::from(s.len));
        }
        true
    }

    /// Live advisories.
    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Bytes written to the spill so far, removed records included.
    pub fn spilled_bytes(&self) -> u64 {
        self.spill_len
    }

    /// What this writer has charged to the update's [`MemoryBudget`]: the interned keys, the
    /// index entries and the records' slots. Independent of the records' versions, ranges and
    /// text, which are only in the spill.
    pub fn retained_bytes(&self) -> usize {
        self.charge.bytes()
    }

    /// Writes the table to `out` (empty, positioned at 0) and returns what it wrote: sections
    /// are streamed, records copied from the spill in ID order, each section hashed as it goes,
    /// and the header written last.
    pub fn finish<W: Write + Seek>(mut self, out: W) -> Result<TableSummary, VulnDbError> {
        let out_error = |e: std::io::Error| invalid(format!("writing the table failed: {e}"));
        // Key numbers in byte order, which is what the reader's binary searches need.
        let mut order: Vec<u32> = (0..self.keys.len() as u32).collect();
        order.sort_unstable_by(|&a, &b| self.keys.get(a).cmp(self.keys.get(b)));
        let mut rank = vec![0u32; self.keys.len()];
        for (new, &old) in order.iter().enumerate() {
            if let Some(r) = rank.get_mut(old as usize) {
                *r = new as u32;
            }
        }
        let rank_of = |key: u32| rank.get(key as usize).copied().unwrap_or(NONE);
        // Live records in ID order, and each slot's record number.
        let mut live: Vec<usize> = self.live.values().copied().collect();
        live.sort_unstable_by_key(|&slot| self.slots.get(slot).map(|s| rank_of(s.id)));
        let mut record_of = vec![NONE; self.slots.len()];
        for (record, &slot) in live.iter().enumerate() {
            if let Some(r) = record_of.get_mut(slot) {
                *r = u32_in(FILE, record, "records")?;
            }
        }
        let index = |pairs: &[(u32, u32)]| -> Result<Vec<u8>, VulnDbError> {
            let mut mapped: Vec<(u32, u32)> = pairs
                .iter()
                .filter_map(|&(key, slot)| {
                    let record = record_of.get(slot as usize).copied().unwrap_or(NONE);
                    (record != NONE).then(|| (rank_of(key), record))
                })
                .collect();
            mapped.sort_unstable();
            mapped.dedup();
            let mut out = Vec::with_capacity(4 + 8 * mapped.len());
            put32(&mut out, u32_in(FILE, mapped.len(), "index entries")?);
            for (key, record) in mapped {
                put32(&mut out, key);
                put32(&mut out, record);
            }
            Ok(out)
        };
        let ids = index(&self.ids)?;
        let packages = index(&self.packages)?;
        self.ids = Vec::new();
        self.packages = Vec::new();

        let mut strings = Vec::new();
        put32(&mut strings, u32_in(FILE, order.len(), "strings")?);
        let mut end = 0usize;
        put32(&mut strings, 0);
        for &key in &order {
            end += self.keys.get(key).len();
            put32(&mut strings, u32_in(FILE, end, "string bytes")?);
        }
        for &key in &order {
            strings.extend_from_slice(self.keys.get(key).as_bytes());
        }
        let mut offsets = Vec::with_capacity(4 + 4 * live.len());
        put32(&mut offsets, u32_in(FILE, live.len(), "records")?);
        let mut at = 0usize;
        for &slot in &live {
            put32(&mut offsets, u32_in(FILE, at, "record bytes")?);
            at += self.slots.get(slot).map_or(0, |s| s.len as usize);
        }
        let mut meta = Vec::with_capacity(8);
        put32(
            &mut meta,
            rank_of(self.keys.find(&self.target).unwrap_or(NONE)),
        );
        put32(
            &mut meta,
            rank_of(self.keys.find(&self.archive).unwrap_or(NONE)),
        );

        let total = FRAMING.data_start() as u64
            + [&strings, &offsets, &ids, &packages, &meta]
                .iter()
                .map(|s| (s.len() as u64).next_multiple_of(8))
                .sum::<u64>()
            + (at as u64).next_multiple_of(8);
        if total > self.limits.table_bytes {
            return Err(self.too_large(format!(
                "it would be {total} bytes, over the {}-byte cap",
                self.limits.table_bytes
            )));
        }

        let mut sections = Sections {
            out,
            pos: 0,
            table: Vec::with_capacity(FRAMING.sections),
        };
        sections.raw(&vec![0u8; FRAMING.data_start()])?;
        sections.whole(&strings)?;
        sections.whole(&offsets)?;
        let start = sections.pos;
        let mut hash = Sha256::new();
        let mut buffer = Vec::new();
        for &slot in &live {
            let Some(s) = self.slots.get(slot) else {
                continue;
            };
            buffer.resize(s.len as usize, 0);
            self.spill
                .seek(SeekFrom::Start(s.offset))
                .and_then(|_| self.spill.read_exact(&mut buffer))
                .map_err(spill_error)?;
            hash.update(&buffer);
            sections.raw(&buffer)?;
        }
        sections.close(start, hash)?;
        sections.whole(&ids)?;
        sections.whole(&packages)?;
        sections.whole(&meta)?;
        let header = FRAMING.header(&sections.table);
        let bytes = sections.pos;
        let mut out = sections.out;
        out.seek(SeekFrom::Start(0))
            .and_then(|_| out.write_all(&header))
            .and_then(|()| out.flush())
            .map_err(out_error)?;
        Ok(TableSummary {
            advisories: live.len() as u64,
            bytes,
        })
    }
}

/// Sections streamed to the table file, each hashed, padded and entered in the section table.
struct Sections<W> {
    out: W,
    pos: u64,
    table: Vec<(u64, u64, [u8; 32])>,
}

impl<W: Write> Sections<W> {
    fn raw(&mut self, bytes: &[u8]) -> Result<(), VulnDbError> {
        self.out
            .write_all(bytes)
            .map_err(|e| invalid(format!("writing the table failed: {e}")))?;
        self.pos += bytes.len() as u64;
        Ok(())
    }

    /// Ends the section that started at `start`, whose bytes `hash` has seen.
    fn close(&mut self, start: u64, hash: Sha256) -> Result<(), VulnDbError> {
        let len = self.pos - start;
        let pad = (len.next_multiple_of(8) - len) as usize;
        self.raw(&[0u8; 8][..pad])?;
        self.table.push((start, len, hash.finalize().into()));
        Ok(())
    }

    /// A section held in memory.
    fn whole(&mut self, bytes: &[u8]) -> Result<(), VulnDbError> {
        let start = self.pos;
        self.raw(bytes)?;
        let mut hash = Sha256::new();
        hash.update(bytes);
        self.close(start, hash)
    }
}

/// Encodes a whole table in memory: for tests and small tables. Advisories must have unique IDs.
pub fn write_table(
    target: &str,
    archive: &str,
    advisories: &[Advisory],
) -> Result<Vec<u8>, VulnDbError> {
    let mut writer = TableWriter::new(target, archive, std::io::Cursor::new(Vec::new()))?;
    for a in advisories {
        writer.add(a)?;
    }
    let mut out = std::io::Cursor::new(Vec::new());
    writer.finish(&mut out)?;
    Ok(out.into_inner())
}

// ---- the reader --------------------------------------------------------------------------------

/// A read table. Its framing, string table and indexes were checked at open; records are
/// decoded, and checked, as lookups return them.
pub struct VulnTable {
    bytes: Vec<u8>,
    /// Each string's byte range in `bytes`.
    strings: Vec<(usize, usize)>,
    /// Each record's byte range in `bytes`.
    records: Vec<(usize, usize)>,
    ids: Vec<(u32, u32)>,
    packages: Vec<(u32, u32)>,
    target: String,
    archive: String,
}

impl std::fmt::Debug for VulnTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VulnTable")
            .field("target", &self.target)
            .field("archive", &self.archive)
            .field("records", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl VulnTable {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, VulnDbError> {
        if bytes.len() as u64 > MAX_TABLE_BYTES {
            return Err(corrupt(format!(
                "the {FILE} is larger than {MAX_TABLE_BYTES} bytes"
            )));
        }
        let (strings, records, ids, packages, target, archive) = {
            let bodies = FRAMING.bodies(&bytes)?;
            let base = |body: &[u8]| body.as_ptr() as usize - bytes.as_ptr() as usize;
            let [strings, offsets, records, ids, packages, meta] = bodies.as_slice() else {
                return Err(corrupt(format!(
                    "the {FILE} has the wrong number of sections"
                )));
            };
            let table = decode_strings(strings, Budget::new(STRINGS_BUDGET, "the string table"))?;
            let string_ranges: Vec<(usize, usize)> = table
                .strings
                .iter()
                .map(|s| {
                    let start = base(s);
                    (start, start + s.len())
                })
                .collect();
            let records_base = base(records);
            let mut c = Cursor::new(offsets, "record offsets");
            let n = c.count(4)?;
            let mut starts = Vec::with_capacity(n);
            for _ in 0..n {
                starts.push(c.u32()? as usize);
            }
            c.end()?;
            if starts.first().is_some_and(|&s| s != 0)
                || (starts.is_empty() && !records.is_empty())
                || starts.windows(2).any(|w| matches!(w, [a, b] if a >= b))
                || starts.last().is_some_and(|&s| s >= records.len())
            {
                return Err(corrupt(
                    "the record offsets are not laid out as Karst writes them",
                ));
            }
            let mut record_ranges = Vec::with_capacity(n);
            for (i, &start) in starts.iter().enumerate() {
                let end = starts.get(i + 1).copied().unwrap_or(records.len());
                record_ranges.push((records_base + start, records_base + end));
            }
            let index = |body: &[u8], what: &'static str| -> Result<Vec<(u32, u32)>, VulnDbError> {
                let mut c = Cursor::new(body, what);
                let n = c.count(8)?;
                let mut out = Vec::with_capacity(n);
                for _ in 0..n {
                    let pair = (c.u32()?, c.u32()?);
                    if pair.0 as usize >= string_ranges.len() || pair.1 as usize >= starts.len() {
                        return Err(corrupt(format!(
                            "the {what} names a missing string or record"
                        )));
                    }
                    if out.last().is_some_and(|last| *last >= pair) {
                        return Err(corrupt(format!("the {what} is not sorted and unique")));
                    }
                    out.push(pair);
                }
                c.end()?;
                Ok(out)
            };
            let ids = index(ids, "ID index")?;
            let packages = index(packages, "package index")?;
            let mut c = Cursor::new(meta, "meta section");
            let target = table.text(c.u32()?)?;
            let archive = table.text(c.u32()?)?;
            c.end()?;
            (string_ranges, record_ranges, ids, packages, target, archive)
        };
        Ok(Self {
            bytes,
            strings,
            records,
            ids,
            packages,
            target,
            archive,
        })
    }

    /// Reads and checks the table at `path`.
    pub fn from_file(path: &Path) -> Result<Self, VulnDbError> {
        let file = std::fs::File::open(path).map_err(io("open", path))?;
        let mut bytes = Vec::new();
        file.take(MAX_TABLE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io("read", path))?;
        Self::from_bytes(bytes).map_err(|e| named(e, path))
    }

    /// The table's target ecosystem (`Debian:12`).
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The OSV archive it was built from (`Debian`).
    pub fn archive(&self) -> &str {
        &self.archive
    }

    /// What the open table holds in memory, in bytes: the file and the indexes built at open.
    pub fn memory_bytes(&self) -> usize {
        let pairs = |n: usize, size: usize| n.saturating_mul(size);
        self.bytes
            .capacity()
            .saturating_add(pairs(
                self.strings.capacity(),
                std::mem::size_of::<(usize, usize)>(),
            ))
            .saturating_add(pairs(
                self.records.capacity(),
                std::mem::size_of::<(usize, usize)>(),
            ))
            .saturating_add(pairs(
                self.ids.capacity(),
                std::mem::size_of::<(u32, u32)>(),
            ))
            .saturating_add(pairs(
                self.packages.capacity(),
                std::mem::size_of::<(u32, u32)>(),
            ))
            .saturating_add(self.target.capacity())
            .saturating_add(self.archive.capacity())
    }

    /// How many advisories it holds.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Every advisory whose ID, alias or upstream ID is `id`, sorted by ID.
    pub fn by_id(&self, id: &str) -> Result<Vec<Advisory>, VulnDbError> {
        self.lookup(&self.ids, id)
    }

    /// The advisories [`by_id`](Self::by_id) returns, in the same order, up to `max_records`
    /// of them and `max_bytes` of their encoded records: a record is decoded only after its
    /// encoded size (known before decoding) is checked, so the caps bound the work however
    /// many records a hostile table indexes under one ID. Returns the records, the encoded
    /// bytes they took, and whether another matching record was left out.
    pub fn by_id_limited(
        &self,
        id: &str,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<(Vec<Advisory>, usize, bool), VulnDbError> {
        self.lookup_limited(&self.ids, id, max_records, max_bytes)
    }

    /// The advisories [`by_package`](Self::by_package) returns, within `max_records` and
    /// `max_bytes` as [`by_id_limited`](Self::by_id_limited) bounds them.
    pub fn by_package_limited(
        &self,
        key: &str,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<(Vec<Advisory>, usize, bool), VulnDbError> {
        self.lookup_limited(&self.packages, key, max_records, max_bytes)
    }

    fn lookup_limited(
        &self,
        index: &[(u32, u32)],
        id: &str,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<(Vec<Advisory>, usize, bool), VulnDbError> {
        let Some(key) = self.string_id(id.as_bytes()) else {
            return Ok((Vec::new(), 0, false));
        };
        let start = index.partition_point(|&(k, _)| k < key);
        let matching = index
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&(k, _)| k == key);
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for &(_, record) in matching {
            let size = self
                .records
                .get(record as usize)
                .map_or(0, |&(s, e)| e.saturating_sub(s));
            if out.len() >= max_records || bytes.saturating_add(size) > max_bytes {
                return Ok((out, bytes, true));
            }
            bytes = bytes.saturating_add(size);
            out.push(self.record(record as usize)?);
        }
        Ok((out, bytes, false))
    }

    /// Every advisory with an affected package whose key is `key` (a name normalized as the
    /// dependency index normalizes it), sorted by ID.
    pub fn by_package(&self, key: &str) -> Result<Vec<Advisory>, VulnDbError> {
        self.lookup(&self.packages, key)
    }

    /// Every advisory, sorted by ID.
    pub fn all(&self) -> Result<Vec<Advisory>, VulnDbError> {
        (0..self.records.len()).map(|i| self.record(i)).collect()
    }

    fn lookup(&self, index: &[(u32, u32)], key: &str) -> Result<Vec<Advisory>, VulnDbError> {
        let Some(id) = self.string_id(key.as_bytes()) else {
            return Ok(Vec::new());
        };
        let start = index.partition_point(|&(k, _)| k < id);
        index
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&(k, _)| k == id)
            .map(|&(_, record)| self.record(record as usize))
            .collect()
    }

    fn string_id(&self, key: &[u8]) -> Option<u32> {
        let at = self
            .strings
            .binary_search_by(|&(start, end)| {
                self.bytes.get(start..end).unwrap_or_default().cmp(key)
            })
            .ok()?;
        u32::try_from(at).ok()
    }

    fn record(&self, index: usize) -> Result<Advisory, VulnDbError> {
        let &(start, end) = self
            .records
            .get(index)
            .ok_or_else(|| corrupt("a record index is out of range"))?;
        let body = self
            .bytes
            .get(start..end)
            .ok_or_else(|| corrupt("a record runs past its section"))?;
        let mut c = Cursor::new(body, "record");
        let mut items = 0usize;
        let mut count = |c: &mut Cursor<'_>, min: usize, cap: usize, what: &str| {
            let n = c.count(min)?;
            items = items.saturating_add(n);
            // The same count as `record_items`, so what the writer accepted reads back.
            if n > cap || items > MAX_RECORD_ITEMS {
                return Err(corrupt(format!("a record has too many {what}")));
            }
            Ok(n)
        };
        let id = text(&mut c, MAX_ADVISORY_ID_BYTES)?;
        let modified = text(&mut c, MAX_TIMESTAMP_BYTES)?;
        let withdrawn = opt(&mut c, MAX_TIMESTAMP_BYTES)?;
        let summary = opt(&mut c, MAX_SUMMARY_BYTES)?;
        let n = count(&mut c, 4, MAX_ALIASES, "aliases")?;
        let aliases = texts(&mut c, n, MAX_ADVISORY_ID_BYTES)?;
        let n = count(&mut c, 4, MAX_ALIASES, "aliases")?;
        let upstream = texts(&mut c, n, MAX_ADVISORY_ID_BYTES)?;
        let n = count(&mut c, 8, MAX_SEVERITIES, "severities")?;
        let mut severity = Vec::with_capacity(n);
        for _ in 0..n {
            severity.push(Severity {
                kind: text(&mut c, MAX_SEVERITY_BYTES)?,
                score: text(&mut c, MAX_SEVERITY_BYTES)?,
            });
        }
        let n = count(&mut c, 24, MAX_AFFECTED, "affected packages")?;
        let mut affected = Vec::with_capacity(n);
        for _ in 0..n {
            let ecosystem = text(&mut c, MAX_ECOSYSTEM_BYTES)?;
            let name = text(&mut c, MAX_NAME_BYTES)?;
            let key = text(&mut c, MAX_NAME_BYTES)?;
            let purl = opt(&mut c, MAX_PURL_BYTES)?;
            let n = count(&mut c, 4, MAX_VERSIONS, "versions")?;
            let versions = texts(&mut c, n, MAX_VERSION_BYTES)?;
            let n = count(&mut c, 8, MAX_RANGES, "ranges")?;
            let mut ranges = Vec::with_capacity(n);
            for _ in 0..n {
                let kind = text(&mut c, MAX_RANGE_KIND_BYTES)?;
                let n = count(&mut c, 8, MAX_EVENTS, "events")?;
                let mut events = Vec::with_capacity(n);
                for _ in 0..n {
                    let code = c.u32()?;
                    let value = text(&mut c, MAX_VERSION_BYTES)?;
                    events.push(match code {
                        0 => RangeEvent::Introduced(value),
                        1 => RangeEvent::Fixed(value),
                        2 => RangeEvent::LastAffected(value),
                        3 => RangeEvent::Limit(value),
                        _ => return Err(corrupt("a range event has an unknown kind")),
                    });
                }
                ranges.push(AffectedRange { kind, events });
            }
            affected.push(Affected {
                ecosystem,
                name,
                key,
                purl,
                versions,
                ranges,
            });
        }
        c.end()?;
        let advisory = Advisory {
            id,
            modified,
            withdrawn,
            aliases,
            upstream,
            summary,
            severity,
            affected,
        };
        if let Some(why) = advisory_problem(&advisory) {
            return Err(corrupt(format!("a record breaks a cap: {why}")));
        }
        Ok(advisory)
    }
}

/// An inline string of at most `cap` bytes.
fn text(c: &mut Cursor<'_>, cap: usize) -> Result<String, VulnDbError> {
    let n = c.u32()?;
    if n == NONE {
        return Err(corrupt("a required string is absent"));
    }
    inline(c, n, cap)
}

fn inline(c: &mut Cursor<'_>, n: u32, cap: usize) -> Result<String, VulnDbError> {
    let n = n as usize;
    if n > cap {
        return Err(corrupt(format!("a string is longer than {cap} bytes")));
    }
    String::from_utf8(c.take(n)?.to_vec()).map_err(|_| corrupt("a string is not UTF-8"))
}

fn opt(c: &mut Cursor<'_>, cap: usize) -> Result<Option<String>, VulnDbError> {
    match c.u32()? {
        NONE => Ok(None),
        n => inline(c, n, cap).map(Some),
    }
}

fn texts(c: &mut Cursor<'_>, n: usize, cap: usize) -> Result<Vec<String>, VulnDbError> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(text(c, cap)?);
    }
    Ok(out)
}

/// The SHA-256 of a file, as lowercase hex.
pub fn file_sha256(path: &Path) -> Result<String, VulnDbError> {
    let mut file = std::fs::File::open(path).map_err(io("open", path))?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buffer).map_err(io("read", path))?;
        if n == 0 {
            break;
        }
        hash.update(buffer.get(..n).unwrap_or_default());
    }
    Ok(hex(&hash.finalize()))
}
