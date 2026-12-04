//! The framing and the hostile-input discipline shared by Karst's binary files: its store's
//! `files.karst` and `index.karst`, and karst-vulndb's vulnerability tables.
//!
//! Every file is, all integers little-endian, every section starting at a multiple of 8:
//!
//! ```text
//! 0   magic            8 bytes
//! 8   format version   u32
//! 12  section count    u32
//! 16  section table    56 bytes per section: kind u32 (1, 2, ... in order), reserved u32,
//!                      offset u64, length u64, SHA-256 of the section's bytes [32]
//!     header SHA-256   32 bytes over everything above
//!     sections         in table order, zero padding between them
//! ```
//!
//! A string reference is a u32 index into the file's string table, `NONE` (u32::MAX) for an
//! absent optional, and a list is a u32 count followed by its items. The string table is a
//! count u32, count + 1 u32 offsets into the byte pool, then the pool: byte strings,
//! deduplicated, sorted, and each used by some reference.
//!
//! Errors here are `Corrupt` with no path: each file's reader names itself ([`named`]).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::FileError;

pub const NONE: u32 = u32::MAX;
pub const HEADER_LEN: usize = 16;
pub const ENTRY_LEN: usize = 56;

pub fn corrupt(detail: impl Into<String>) -> FileError {
    FileError::Corrupt {
        path: PathBuf::new(),
        detail: detail.into(),
    }
}

/// `e` naming `path` when it is corruption.
pub fn named(e: FileError, path: &Path) -> FileError {
    match e {
        FileError::Corrupt { detail, .. } => FileError::Corrupt {
            path: path.to_path_buf(),
            detail,
        },
        other @ (FileError::Io { .. } | FileError::Json { .. } | FileError::InvalidInput(_)) => {
            other
        }
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub const fn align8(n: usize) -> usize {
    n.next_multiple_of(8)
}

pub fn put32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn put64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// `n` as a u32 below `NONE`, or an input the format can't hold; `file` names the format.
pub fn u32_in(file: &str, n: usize, what: &str) -> Result<u32, FileError> {
    u32::try_from(n)
        .ok()
        .filter(|&v| v != NONE)
        .ok_or_else(|| FileError::InvalidInput(format!("{file}: too many {what}")))
}

pub fn flag(value: u32) -> Result<bool, FileError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(corrupt("a boolean field is neither 0 nor 1")),
    }
}

/// A format's framing: its magic, version, section count and name for messages. Section `i`
/// (from 0) has kind `i + 1`.
pub struct Framing {
    pub magic: [u8; 8],
    pub version: u32,
    pub sections: usize,
    /// For messages: "files index", "dependency index".
    pub name: &'static str,
}

/// A section's byte range in the file and its SHA-256 from the table.
pub type SectionEntry = (Range<u64>, [u8; 32]);

impl Framing {
    pub const fn table_end(&self) -> usize {
        HEADER_LEN + ENTRY_LEN * self.sections
    }

    pub const fn data_start(&self) -> usize {
        self.table_end() + 32
    }

    /// The file: `body(i, out)` appends section `i`'s bytes to `out`, so a large section is
    /// written in place rather than held twice.
    /// Fails only when `body` does, with its error.
    pub fn write<E>(
        &self,
        mut body: impl FnMut(usize, &mut Vec<u8>) -> Result<(), E>,
    ) -> Result<Vec<u8>, E> {
        let mut out = vec![0u8; self.data_start()];
        let mut table = Vec::with_capacity(ENTRY_LEN * self.sections);
        for index in 0..self.sections {
            let start = out.len();
            body(index, &mut out)?;
            let section = out.get(start..).unwrap_or_default();
            put32(&mut table, index as u32 + 1);
            put32(&mut table, 0);
            put64(&mut table, start as u64);
            put64(&mut table, section.len() as u64);
            table.extend_from_slice(&sha256(section));
            out.resize(align8(out.len()), 0);
        }
        let mut header = Vec::with_capacity(self.data_start());
        header.extend_from_slice(&self.magic);
        put32(&mut header, self.version);
        put32(&mut header, self.sections as u32);
        header.extend_from_slice(&table);
        let hash = sha256(&header);
        header.extend_from_slice(&hash);
        if let Some(head) = out.get_mut(..self.data_start()) {
            head.copy_from_slice(&header);
        }
        Ok(out)
    }

    /// The header for sections already written at `table`'s (offset, length, SHA-256): for a
    /// writer that streams its sections and writes the header last.
    pub fn header(&self, table: &[(u64, u64, [u8; 32])]) -> Vec<u8> {
        let mut header = Vec::with_capacity(self.data_start());
        header.extend_from_slice(&self.magic);
        put32(&mut header, self.version);
        put32(&mut header, self.sections as u32);
        for (index, (offset, len, sha)) in table.iter().enumerate() {
            put32(&mut header, index as u32 + 1);
            put32(&mut header, 0);
            put64(&mut header, *offset);
            put64(&mut header, *len);
            header.extend_from_slice(sha);
        }
        let hash = sha256(&header);
        header.extend_from_slice(&hash);
        header
    }

    /// Each section's byte range and SHA-256, after checking the header, its hash and the
    /// layout against the file's length. `head` is the file's first `data_start` bytes (or all
    /// of a shorter file).
    pub fn sections(&self, head: &[u8], total: u64) -> Result<Vec<SectionEntry>, FileError> {
        let name = self.name;
        let seen = head.len().min(self.magic.len());
        if head.get(..seen) != self.magic.get(..seen) {
            return Err(corrupt(format!("not a Karst {name} (bad magic bytes)")));
        }
        let mut c = Cursor::new(head, "header");
        c.take(self.magic.len())?;
        let version = c.u32()?;
        if version < self.version {
            return Err(corrupt(format!(
                "{name} format version {version} was collected by an older Karst; collect again"
            )));
        }
        if version != self.version {
            return Err(corrupt(format!(
                "{name} format version {version} is not supported (this Karst reads version \
                 {}); collect again with a matching Karst",
                self.version
            )));
        }
        if c.u32()? as usize != self.sections {
            return Err(corrupt("the header names the wrong number of sections"));
        }
        let hashed = head.get(..self.table_end()).ok_or_else(|| c.short())?;
        if head.get(self.table_end()..self.data_start()) != Some(&sha256(hashed)[..]) {
            return Err(corrupt("the header fails its SHA-256 check"));
        }
        let mut ranges = Vec::with_capacity(self.sections);
        let mut expected = self.data_start() as u64;
        for index in 0..self.sections {
            let (kind, reserved, offset, len) = (c.u32()?, c.u32()?, c.u64()?, c.u64()?);
            let sha: [u8; 32] = c.array()?;
            if kind as usize != index + 1 || reserved != 0 || offset != expected {
                return Err(corrupt(
                    "the section table is not laid out as Karst writes it",
                ));
            }
            let end = expected
                .checked_add(len)
                .filter(|&e| e <= total && e.next_multiple_of(8) <= total)
                .ok_or_else(|| {
                    corrupt("a section's declared length runs past the end of the file")
                })?;
            ranges.push((expected..end, sha));
            expected = end.next_multiple_of(8);
        }
        if total != expected {
            return Err(corrupt("bytes follow the last section"));
        }
        Ok(ranges)
    }

    /// Every section of a file held in memory, each checked against its SHA-256 and its
    /// padding checked to be zero.
    pub fn bodies<'a>(&self, bytes: &'a [u8]) -> Result<Vec<&'a [u8]>, FileError> {
        let head = bytes
            .get(..bytes.len().min(self.data_start()))
            .unwrap_or_default();
        let table = self.sections(head, bytes.len() as u64)?;
        let mut bodies = Vec::with_capacity(table.len());
        for (index, (range, sha)) in table.iter().enumerate() {
            let (start, end) = (range.start as usize, range.end as usize);
            let body = bytes
                .get(start..end)
                .ok_or_else(|| corrupt("a section runs past the end of the file"))?;
            if sha256(body) != *sha {
                return Err(corrupt(format!(
                    "section {} fails its SHA-256 check",
                    index + 1
                )));
            }
            let pad = bytes.get(end..end.next_multiple_of(8)).unwrap_or_default();
            if pad.iter().any(|&b| b != 0) {
                return Err(corrupt("a section's padding is not zero"));
            }
            bodies.push(body);
        }
        Ok(bodies)
    }
}

/// The string table while writing: first every string is collected, then each is looked up.
pub struct Strings {
    /// For messages: the format's name.
    file: &'static str,
    state: StringsState,
    /// The bytes of every string looked up, over both passes: the interning work, which
    /// grows with each reference's length.
    interned: usize,
}

enum StringsState {
    Collect(BTreeSet<Vec<u8>>),
    Lookup(BTreeMap<Vec<u8>, u32>),
}

impl Strings {
    pub fn collect(file: &'static str) -> Self {
        Self {
            file,
            state: StringsState::Collect(BTreeSet::new()),
            interned: 0,
        }
    }

    /// After the collecting pass: the table's bytes, and the table for the writing pass.
    pub fn into_lookup(self) -> Result<(Vec<u8>, Self), FileError> {
        let StringsState::Collect(all) = self.state else {
            return Err(FileError::InvalidInput(format!(
                "{}: string pass",
                self.file
            )));
        };
        let body = encode_strings(&all, self.file)?;
        let ids = all
            .into_iter()
            .enumerate()
            .map(|(i, s)| (s, i as u32))
            .collect();
        Ok((
            body,
            Self {
                file: self.file,
                state: StringsState::Lookup(ids),
                interned: self.interned,
            },
        ))
    }

    /// The bytes of every string looked up so far.
    pub fn interned(&self) -> usize {
        self.interned
    }

    pub fn id(&mut self, s: &[u8]) -> u32 {
        self.interned = self.interned.saturating_add(s.len());
        match &mut self.state {
            StringsState::Collect(all) => {
                if !all.contains(s) {
                    all.insert(s.to_vec());
                }
                0
            }
            StringsState::Lookup(ids) => ids.get(s).copied().unwrap_or(NONE),
        }
    }

    pub fn opt(&mut self, s: Option<&str>) -> u32 {
        s.map_or(NONE, |s| self.id(s.as_bytes()))
    }

    pub fn list(&mut self, out: &mut Vec<u8>, items: &[String]) -> Result<(), FileError> {
        put32(out, u32_in(self.file, items.len(), "list items")?);
        for item in items {
            put32(out, self.id(item.as_bytes()));
        }
        Ok(())
    }
}

fn encode_strings(all: &BTreeSet<Vec<u8>>, file: &str) -> Result<Vec<u8>, FileError> {
    let mut out = Vec::new();
    put32(&mut out, u32_in(file, all.len(), "strings")?);
    let mut offset = 0usize;
    put32(&mut out, 0);
    for s in all {
        offset += s.len();
        put32(&mut out, u32_in(file, offset, "string bytes")?);
    }
    for s in all {
        out.extend_from_slice(s);
    }
    Ok(out)
}

/// Reads a section's bytes, every count checked against what is left before it is used.
pub struct Cursor<'a> {
    pub rest: &'a [u8],
    what: &'static str,
}

impl<'a> Cursor<'a> {
    pub fn new(rest: &'a [u8], what: &'static str) -> Self {
        Self { rest, what }
    }

    pub fn short(&self) -> FileError {
        corrupt(format!("the {} is truncated", self.what))
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], FileError> {
        let (head, rest) = self.rest.split_at_checked(n).ok_or_else(|| self.short())?;
        self.rest = rest;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], FileError> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or_else(|| self.short())?;
        self.rest = rest;
        Ok(*head)
    }

    pub fn u32(&mut self) -> Result<u32, FileError> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, FileError> {
        self.array().map(u64::from_le_bytes)
    }

    /// A list's count, refused when even `min_item` bytes per item would overrun the section.
    pub fn count(&mut self, min_item: usize) -> Result<usize, FileError> {
        let n = self.u32()? as usize;
        if n.checked_mul(min_item)
            .is_none_or(|need| need > self.rest.len())
        {
            return Err(corrupt(format!(
                "the {} declares more items than it holds",
                self.what
            )));
        }
        Ok(n)
    }

    pub fn end(&self) -> Result<(), FileError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(corrupt(format!("the {} has trailing bytes", self.what)))
        }
    }
}

/// What a decode costs in memory, charged before each allocation: every string's bytes, and
/// `size_of::<T>()` for every element of every vector or map. A writer runs its reader's
/// decode, so both sides refuse the same files.
pub struct Budget {
    pub spent: Cell<usize>,
    pub limit: usize,
    /// For messages: what decodes, "the artifacts' metadata".
    what: &'static str,
}

impl Budget {
    pub fn new(limit: usize, what: &'static str) -> Self {
        Self {
            spent: Cell::new(0),
            limit,
            what,
        }
    }

    pub fn charge(&self, bytes: usize) -> Result<(), FileError> {
        let spent = self.spent.get().saturating_add(bytes);
        if spent > self.limit {
            return Err(corrupt(format!(
                "{} decodes to more than {} bytes",
                self.what, self.limit
            )));
        }
        self.spent.set(spent);
        Ok(())
    }

    /// `n` elements of `T`, before they are allocated.
    pub fn slots<T>(&self, n: usize) -> Result<(), FileError> {
        self.charge(n.saturating_mul(std::mem::size_of::<T>()))
    }
}

/// The string table while reading, borrowed from the section's bytes. Every copy it makes is
/// charged to the budget.
pub struct Table<'a> {
    pub strings: Vec<&'a [u8]>,
    pub budget: Budget,
    /// Which strings some reference has used: the writer stores only those.
    pub used: Vec<Cell<bool>>,
}

impl<'a> Table<'a> {
    /// The string, borrowed: marked used, never copied or charged.
    pub fn peek(&self, id: u32) -> Result<&'a [u8], FileError> {
        let s = self
            .strings
            .get(id as usize)
            .copied()
            .ok_or_else(|| corrupt("a string reference is out of range"))?;
        if let Some(used) = self.used.get(id as usize) {
            used.set(true);
        }
        Ok(s)
    }

    pub fn bytes(&self, id: u32) -> Result<Vec<u8>, FileError> {
        let s = self.peek(id)?;
        self.budget.charge(s.len())?;
        Ok(s.to_vec())
    }

    pub fn text(&self, id: u32) -> Result<String, FileError> {
        String::from_utf8(self.bytes(id)?).map_err(|_| corrupt("a string is not UTF-8"))
    }

    pub fn opt(&self, id: u32) -> Result<Option<String>, FileError> {
        (id != NONE).then(|| self.text(id)).transpose()
    }

    pub fn list(&self, c: &mut Cursor<'_>) -> Result<Vec<String>, FileError> {
        self.list_capped(c, usize::MAX, "list")
    }

    /// A list of at most `cap` strings, refused past it before anything is allocated.
    pub fn list_capped(
        &self,
        c: &mut Cursor<'_>,
        cap: usize,
        what: &str,
    ) -> Result<Vec<String>, FileError> {
        let n = c.count(4)?;
        if n > cap {
            return Err(corrupt(format!("a {what} has more than {cap} items")));
        }
        self.budget.slots::<String>(n)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.text(c.u32()?)?);
        }
        Ok(out)
    }

    /// Refused unless every string is some reference's: an unused one would escape the budget.
    pub fn all_used(&self) -> Result<(), FileError> {
        if self.used.iter().any(|u| !u.get()) {
            return Err(corrupt("the string table holds a string no record uses"));
        }
        Ok(())
    }
}

/// The string table, checked: sorted and deduplicated, its offsets covering its pool exactly.
/// `budget` is the decode's budget, charged first for the table itself.
pub fn decode_strings(body: &[u8], budget: Budget) -> Result<Table<'_>, FileError> {
    let mut c = Cursor::new(body, "string table");
    let n = c.count(4)?;
    budget.slots::<(usize, &[u8], Cell<bool>)>(n + 1)?;
    let mut offsets = Vec::with_capacity(n + 1);
    for _ in 0..=n {
        offsets.push(c.u32()? as usize);
    }
    let pool = c.rest;
    let mut strings = Vec::with_capacity(n);
    for pair in offsets.windows(2) {
        let s = match pair {
            [start, end] => pool.get(*start..*end),
            _ => None,
        }
        .ok_or_else(|| corrupt("a string table offset is out of range"))?;
        if strings.last().is_some_and(|last: &&[u8]| *last >= s) {
            return Err(corrupt("the string table is not sorted and deduplicated"));
        }
        strings.push(s);
    }
    if offsets.first() != Some(&0) || offsets.last() != Some(&pool.len()) {
        return Err(corrupt("the string table's offsets don't cover its pool"));
    }
    Ok(Table {
        used: vec![Cell::new(false); strings.len()],
        strings,
        budget,
    })
}

#[cfg(test)]
mod tests;
