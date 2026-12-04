//! A zip reader for Lambda packages and layers: the central directory (zip64 included), stored
//! and deflate entries, each checked against its CRC-32 and declared size before it is kept.
//!
//! Zip bombs are bounded three ways: entries may not overlap (the "overlapping files" bomb, in
//! which every entry reuses one compressed kernel), the declared sizes count against the
//! total cap before anything is inflated, and an entry yielding more than it declares is
//! corrupt.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;

use flate2::CrcReader;
use flate2::bufread::DeflateDecoder;

use super::tree::{ApplyError, Content, MAX_LINK_TARGET, Tree};
use crate::cache::io_error;

const EOCD: u32 = 0x0605_4b50;
const EOCD_LEN: usize = 22;
const ZIP64_LOCATOR: u32 = 0x0706_4b50;
const ZIP64_EOCD: u32 = 0x0606_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;
const LOCAL_LEN: u64 = 30;
/// The largest central directory read into memory: room for about a million entries.
const MAX_CENTRAL_DIRECTORY: u64 = 64 * 1024 * 1024;

const STORED: u16 = 0;
const DEFLATE: u16 = 8;
const UNIX_HOST: u16 = 3;

const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFREG: u32 = 0o100_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFSOCK: u32 = 0o140_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFBLK: u32 = 0o060_000;

const ENCRYPTED: &str = "encrypted zip entries";
const METHOD: &str = "zip entries compressed with a method other than stored or deflate";
const CORRUPT: &str = "zip entries whose content does not match their checksum or size";
const LONG_LINK: &str = "zip symlinks with over-long targets";

/// Why a zip stopped. `Format` means the archive as a whole is unusable: the map is unavailable.
#[derive(Debug)]
pub(crate) enum ZipError {
    Format(&'static str),
    Apply(ApplyError),
}

impl From<ApplyError> for ZipError {
    fn from(e: ApplyError) -> Self {
        Self::Apply(e)
    }
}

#[derive(Debug)]
struct Entry {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    offset: u64,
    /// `st_mode` when a Unix host wrote the entry.
    unix_mode: Option<u32>,
    data_start: u64,
}

fn u16_at(b: &[u8], i: usize) -> Result<u16, ZipError> {
    b.get(i..i + 2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or(ZipError::Format("a zip record is truncated"))
}

fn u32_at(b: &[u8], i: usize) -> Result<u32, ZipError> {
    b.get(i..i + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(ZipError::Format("a zip record is truncated"))
}

fn u64_at(b: &[u8], i: usize) -> Result<u64, ZipError> {
    b.get(i..i + 8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or(ZipError::Format("a zip record is truncated"))
}

fn read_at(file: &File, path: &Path, offset: u64, len: u64) -> Result<Vec<u8>, ZipError> {
    let len = usize::try_from(len).map_err(|_| ZipError::Format("a zip record is too large"))?;
    let mut buf = vec![0u8; len];
    match file.read_exact_at(&mut buf, offset) {
        Ok(()) => Ok(buf),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            Err(ZipError::Format("the zip is truncated"))
        }
        Err(e) => Err(ZipError::Apply(ApplyError::Disk(io_error("read", path)(e)))),
    }
}

/// Applies every entry of the zip at `path` to `tree` as input 0.
pub(crate) fn apply(tree: &mut Tree, path: &Path) -> Result<(), ZipError> {
    let file = File::open(path)
        .map_err(|e| ZipError::Apply(ApplyError::Disk(io_error("open", path)(e))))?;
    let len = file
        .metadata()
        .map_err(|e| ZipError::Apply(ApplyError::Disk(io_error("read", path)(e))))?
        .len();
    let (mut entries, directory_start) = central_directory(&file, path, len, &mut |_| true)?;
    locate(&file, path, &mut entries, directory_start)?;
    let mut total = 0u64;
    for entry in &entries {
        apply_entry(tree, &file, entry, &mut total)?;
    }
    Ok(())
}

/// The central directory an end record at `tail[i..]` describes: its entry count, size and
/// offset. The directory must end exactly where the end records start: data prepended to the
/// zip (a self-extractor) would shift every offset, and is refused rather than adjusted.
fn end_record(
    file: &File,
    path: &Path,
    tail: &[u8],
    tail_start: u64,
    i: usize,
) -> Result<(u64, u64, u64), ZipError> {
    let eocd_pos = tail_start + i as u64;
    if u16_at(tail, i + 4)? != 0 || u16_at(tail, i + 6)? != 0 {
        return Err(ZipError::Format("multi-disk zips are not supported"));
    }
    let mut count = u64::from(u16_at(tail, i + 10)?);
    let mut size = u64::from(u32_at(tail, i + 12)?);
    let mut offset = u64::from(u32_at(tail, i + 16)?);
    let mut directory_end = eocd_pos;
    // A zip64 end record only when its locator is there: otherwise the sentinel values are the
    // real ones (exactly 65,535 entries, say), as Go's archive/zip reads them.
    let sentinel = count == 0xffff || size == 0xffff_ffff || offset == 0xffff_ffff;
    let locator = match eocd_pos.checked_sub(20) {
        Some(locator_pos) if sentinel => {
            let locator = read_at(file, path, locator_pos, 20)?;
            (u32_at(&locator, 0)? == ZIP64_LOCATOR).then_some((locator, locator_pos))
        }
        Some(_) | None => None,
    };
    if let Some((locator, locator_pos)) = locator {
        let record_pos = u64_at(&locator, 8)?;
        if record_pos
            .checked_add(56)
            .is_none_or(|end| end > locator_pos)
        {
            return Err(ZipError::Format("a zip64 end record is misplaced"));
        }
        let record = read_at(file, path, record_pos, 56)?;
        if u32_at(&record, 0)? != ZIP64_EOCD {
            return Err(ZipError::Format("a zip64 end record is missing"));
        }
        count = u64_at(&record, 32)?;
        size = u64_at(&record, 40)?;
        offset = u64_at(&record, 48)?;
        directory_end = record_pos;
    }
    if size > MAX_CENTRAL_DIRECTORY {
        return Err(ZipError::Format("the zip's central directory is too large"));
    }
    if offset.checked_add(size) != Some(directory_end) {
        return Err(ZipError::Format(
            "the zip's central directory is misplaced, or data was prepended to the zip",
        ));
    }
    Ok((count, size, offset))
}

/// The central directory's entries, in order, and where the directory starts.
/// The type bits of an entry's mode: a regular file when no Unix host recorded a mode, or when
/// the mode has permission bits only (`0o600`, which some writers produce), as Info-ZIP reads
/// it. Symlinks, devices, FIFOs and sockets must say so in their type bits.
fn file_type(entry: &Entry) -> u32 {
    match entry.unix_mode.map(|m| m & S_IFMT) {
        None | Some(0) => S_IFREG,
        Some(kind) => kind,
    }
}

/// The central directory, after `admit` agreed to its size (in bytes, and in entries) before
/// any of it is read.
fn central_directory(
    file: &File,
    path: &Path,
    len: u64,
    admit: &mut dyn FnMut(DirectorySize) -> bool,
) -> Result<(Vec<Entry>, u64), ZipError> {
    let tail_len = len.min((EOCD_LEN + usize::from(u16::MAX)) as u64);
    let tail_start = len - tail_len;
    let tail = read_at(file, path, tail_start, tail_len)?;
    // End records, nearest the end of the file first, whose comment fits before the end: bytes
    // appended after a zip are allowed, as Go's archive/zip allows them. The first whose central
    // directory checks out is the zip's.
    let mut first_error = None;
    let mut found = None;
    for i in (0..=tail.len().saturating_sub(EOCD_LEN)).rev() {
        let fits = u32_at(&tail, i).is_ok_and(|sig| sig == EOCD)
            && u16_at(&tail, i + 20)
                .is_ok_and(|comment| i + EOCD_LEN + usize::from(comment) <= tail.len());
        if !fits {
            continue;
        }
        match end_record(file, path, &tail, tail_start, i) {
            Ok(directory) => {
                found = Some(directory);
                break;
            }
            Err(ZipError::Apply(e)) => return Err(ZipError::Apply(e)),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    let Some((count, size, offset)) = found else {
        return Err(first_error.unwrap_or(ZipError::Format(
            "not a zip: no end of central directory record",
        )));
    };
    if !admit(DirectorySize {
        bytes: size,
        entries: count,
    }) {
        return Err(ZipError::Apply(ApplyError::Cap(
            "the caller's memory budget",
        )));
    }
    let directory = read_at(file, path, offset, size)?;
    let mut entries = Vec::new();
    let mut p = 0usize;
    while p < directory.len() {
        if u32_at(&directory, p)? != CENTRAL {
            return Err(ZipError::Format(
                "a zip central directory entry is malformed",
            ));
        }
        let made_by = u16_at(&directory, p + 4)?;
        let flags = u16_at(&directory, p + 8)?;
        let method = u16_at(&directory, p + 10)?;
        let crc = u32_at(&directory, p + 16)?;
        let mut compressed = u64::from(u32_at(&directory, p + 20)?);
        let mut uncompressed = u64::from(u32_at(&directory, p + 24)?);
        let name_len = usize::from(u16_at(&directory, p + 28)?);
        let extra_len = usize::from(u16_at(&directory, p + 30)?);
        let comment_len = usize::from(u16_at(&directory, p + 32)?);
        let external = u32_at(&directory, p + 38)?;
        let mut local = u64::from(u32_at(&directory, p + 42)?);
        let name_start = p + 46;
        let extra_start = name_start + name_len;
        let next = extra_start + extra_len + comment_len;
        let name = directory
            .get(name_start..extra_start)
            .ok_or(ZipError::Format("a zip record is truncated"))?
            .to_vec();
        let extra = directory
            .get(extra_start..extra_start + extra_len)
            .ok_or(ZipError::Format("a zip record is truncated"))?;
        zip64_sizes(extra, &mut uncompressed, &mut compressed, &mut local)?;
        entries.push(Entry {
            name,
            flags,
            method,
            crc,
            compressed,
            size: uncompressed,
            offset: local,
            // A Unix host that recorded no mode at all gets the defaults, like any other host.
            unix_mode: (made_by >> 8 == UNIX_HOST && external >> 16 != 0).then_some(external >> 16),
            data_start: 0,
        });
        p = next;
    }
    if entries.len() as u64 != count {
        return Err(ZipError::Format(
            "the zip's entry count does not match its central directory",
        ));
    }
    Ok((entries, offset))
}

/// The zip64 extended information extra field (ID 1) replaces, in this order, each of the
/// sizes and the offset that the central record set to `0xffffffff`.
fn zip64_sizes(
    mut extra: &[u8],
    uncompressed: &mut u64,
    compressed: &mut u64,
    local: &mut u64,
) -> Result<(), ZipError> {
    while extra.len() >= 4 {
        let id = u16_at(extra, 0)?;
        let len = usize::from(u16_at(extra, 2)?);
        let data = extra
            .get(4..4 + len)
            .ok_or(ZipError::Format("a zip extra field is truncated"))?;
        if id == 1 {
            let mut q = 0;
            for field in [uncompressed, compressed, local] {
                if *field == 0xffff_ffff {
                    *field = u64_at(data, q)?;
                    q += 8;
                }
            }
            return Ok(());
        }
        extra = extra.get(4 + len..).unwrap_or_default();
    }
    Ok(())
}

/// Finds each entry's data through its local header, and refuses entries that overlap each
/// other or the central directory.
fn locate(
    file: &File,
    path: &Path,
    entries: &mut [Entry],
    directory_start: u64,
) -> Result<(), ZipError> {
    let mut spans = Vec::with_capacity(entries.len());
    for entry in entries.iter_mut() {
        // Bounded before it is read: an offset past what a positioned read accepts (a zip64
        // offset of u64::MAX, say) would fail as a disk error, not as a malformed zip.
        if entry
            .offset
            .checked_add(LOCAL_LEN)
            .is_none_or(|end| end > directory_start)
        {
            return Err(ZipError::Format("a zip entry runs past its archive"));
        }
        let header = read_at(file, path, entry.offset, LOCAL_LEN)?;
        if u32_at(&header, 0)? != LOCAL {
            return Err(ZipError::Format("a zip local header is missing"));
        }
        let name_len = u64::from(u16_at(&header, 26)?);
        let extra_len = u64::from(u16_at(&header, 28)?);
        let end = entry
            .offset
            .checked_add(LOCAL_LEN + name_len + extra_len)
            .and_then(|start| {
                entry.data_start = start;
                start.checked_add(entry.compressed)
            })
            .filter(|&end| end <= directory_start)
            .ok_or(ZipError::Format("a zip entry runs past its archive"))?;
        spans.push((entry.offset, end));
    }
    spans.sort_unstable();
    if spans.windows(2).any(|w| matches!(w, [a, b] if b.0 < a.1)) {
        return Err(ZipError::Format("zip entries overlap (a zip bomb)"));
    }
    Ok(())
}

/// A reader over one entry's raw data.
fn raw<'f>(file: &'f File, entry: &Entry) -> io::Result<io::Take<&'f File>> {
    let mut handle = file;
    handle.seek(SeekFrom::Start(entry.data_start))?;
    Ok(handle.take(entry.compressed))
}

fn decoder<'f>(file: &'f File, entry: &Entry) -> io::Result<Box<dyn Read + 'f>> {
    let raw = raw(file, entry)?;
    Ok(if entry.method == DEFLATE {
        Box::new(DeflateDecoder::new(BufReader::new(raw)))
    } else {
        Box::new(raw)
    })
}

fn apply_entry(
    tree: &mut Tree,
    file: &File,
    entry: &Entry,
    total: &mut u64,
) -> Result<(), ZipError> {
    let format = file_type(entry);
    let is_dir = entry.name.last() == Some(&b'/') || format == S_IFDIR;
    let mode = entry
        .unix_mode
        .unwrap_or(if is_dir { 0o755 } else { 0o644 });
    if is_dir {
        tree.apply(&entry.name, Content::Dir, mode, 0)?;
        return Ok(());
    }
    match format {
        S_IFCHR | S_IFBLK => {
            tree.apply(&entry.name, Content::Device, mode, 0)?;
            return Ok(());
        }
        S_IFIFO | S_IFSOCK => {
            tree.apply(&entry.name, Content::Fifo, mode, 0)?;
            return Ok(());
        }
        _ => {}
    }
    if entry.flags & 1 != 0 {
        tree.skip(ENCRYPTED);
        return Ok(());
    }
    if entry.method != STORED && entry.method != DEFLATE {
        tree.skip(METHOD);
        return Ok(());
    }
    if entry.method == STORED && entry.compressed != entry.size {
        tree.skip(CORRUPT);
        return Ok(());
    }
    if format == S_IFLNK {
        if entry.size > MAX_LINK_TARGET as u64 {
            tree.skip(LONG_LINK);
            return Ok(());
        }
        // A link's target is inflated content like any other: charged to the total.
        *total = total.saturating_add(entry.size);
        if *total > tree.limits().max_total_bytes {
            return Err(ZipError::Apply(ApplyError::Cap("the total-size cap")));
        }
        return symlink(tree, file, entry, mode);
    }
    if entry.size > tree.limits().max_file_bytes {
        tree.apply(&entry.name, Content::Unhashed { size: entry.size }, mode, 0)?;
        return Ok(());
    }
    // Declared sizes are exact (checked below), so they bound what is inflated.
    *total = total.saturating_add(entry.size);
    if *total > tree.limits().max_total_bytes {
        return Err(ZipError::Apply(ApplyError::Cap("the total-size cap")));
    }
    let Ok(reader) = decoder(file, entry) else {
        tree.skip(CORRUPT);
        return Ok(());
    };
    // Written and verified beside the tree first, so a corrupt entry never replaces an earlier
    // entry of the same name.
    let mut crc = CrcReader::new(reader);
    let staged = {
        let mut data = (&mut crc).take(entry.size);
        tree.stage(entry.size, &mut data, mode)
    };
    let (from, blob) = match staged {
        Ok(staged) => staged,
        // The staged file was removed as it failed.
        Err(ApplyError::Read(_)) => {
            tree.skip(CORRUPT);
            return Ok(());
        }
        Err(other) => return Err(ZipError::Apply(other)),
    };
    // Verified only now: the stream must end exactly at the declared size, and match its CRC.
    let mut probe = [0u8; 1];
    let ended = matches!(crc.read(&mut probe), Ok(0));
    if !ended || crc.crc().sum() != entry.crc {
        tree.unstage().map_err(ApplyError::Disk)?;
        tree.skip(CORRUPT);
        return Ok(());
    }
    let content = Content::Staged {
        from,
        blob,
        size: entry.size,
    };
    let applied = tree.apply(&entry.name, content, mode, 0);
    // Left only if the entry was refused (an unsafe path, say).
    tree.unstage().map_err(ApplyError::Disk)?;
    applied?;
    Ok(())
}

fn symlink(tree: &mut Tree, file: &File, entry: &Entry, mode: u32) -> Result<(), ZipError> {
    let mut target = Vec::new();
    let read = decoder(file, entry).and_then(|reader| {
        let mut crc = CrcReader::new(reader);
        (&mut crc).take(entry.size + 1).read_to_end(&mut target)?;
        Ok(crc.crc().sum())
    });
    match read {
        Ok(sum) if sum == entry.crc && target.len() as u64 == entry.size => {
            tree.apply(&entry.name, Content::Symlink(target), mode, 0)?;
        }
        Ok(_) | Err(_) => tree.skip(CORRUPT),
    }
    Ok(())
}

// ---- entries in memory -----------------------------------------------------------------------

/// What [`read_entries`] reads at most. Every cap but `max_entry_bytes` stops the whole zip; an
/// entry over `max_entry_bytes` is only skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryLimits {
    /// Entries in the central directory.
    pub max_entries: u64,
    /// One entry's declared size: a larger entry is [`EntryContent::Skipped`], never inflated.
    pub max_entry_bytes: u64,
    /// The declared sizes of every entry inflated so far, charged before each is inflated.
    pub max_total_bytes: u64,
}

/// A zip's central directory, as its end record declares it, before any of it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectorySize {
    pub bytes: u64,
    pub entries: u64,
}

impl DirectorySize {
    /// What reading the directory holds in memory at most, for a caller that charges it: the
    /// directory's bytes while they are parsed, and then each entry's record and name (the
    /// names together are at most the directory's bytes).
    pub fn memory(self) -> u64 {
        self.bytes
            .saturating_mul(2)
            .saturating_add(self.entries.saturating_mul(ZIP_ENTRY_COST))
    }
}

/// What one parsed central-directory entry costs in memory beyond its name, with slack.
pub const ZIP_ENTRY_COST: u64 = (std::mem::size_of::<Entry>() + 16) as u64;

/// One entry's content, or why it was not read.
#[derive(Debug, PartialEq, Eq)]
pub enum EntryContent {
    /// The entry's content, exactly its declared size and matching its CRC-32.
    Data(Vec<u8>),
    /// Not read, for a reason that says nothing about the archive's integrity: a directory, a
    /// special file, or one over [`EntryLimits::max_entry_bytes`].
    Skipped(&'static str),
    /// Not read because it can't be: its content does not match its checksum or size, or it is
    /// encrypted or compressed with a method other than stored or deflate. A caller that trusts
    /// an archive only whole should refuse it.
    Damaged(&'static str),
}

/// Why [`read_entries`] stopped. Every case means the zip as a whole is unusable.
#[derive(Debug)]
pub enum ZipReadError {
    /// The zip is malformed: no central directory, overlapping entries, truncated records.
    Format(&'static str),
    /// A cap of [`EntryLimits`] other than the per-entry one.
    Cap(&'static str),
    /// Reading the file failed.
    Io(String),
}

impl std::fmt::Display for ZipReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(what) => write!(f, "the zip is unusable: {what}"),
            Self::Cap(what) => write!(f, "the zip passed {what}"),
            Self::Io(what) => write!(f, "reading the zip failed: {what}"),
        }
    }
}

impl std::error::Error for ZipReadError {}

/// What [`read_entries`] went through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntriesRead {
    /// Entries in the central directory, each handed to the callback once.
    pub entries: u64,
    /// The bytes inflated into [`EntryContent::Data`].
    pub inflated_bytes: u64,
}

const SKIP_DIRECTORY: &str = "a directory entry";
const SKIP_SPECIAL: &str = "not a regular file";
const SKIP_TOO_LARGE: &str = "an entry over the per-entry size cap";

impl From<ZipError> for ZipReadError {
    fn from(e: ZipError) -> Self {
        match e {
            ZipError::Format(what) => Self::Format(what),
            ZipError::Apply(ApplyError::Cap(what)) => Self::Cap(what),
            ZipError::Apply(ApplyError::Read(e)) => Self::Io(e.to_string()),
            ZipError::Apply(ApplyError::Disk(e)) => Self::Io(e.to_string()),
        }
    }
}

/// Reads every entry of the zip at `path` into memory, one at a time, in central-directory
/// order, handing each name and content to `each`; `each` stops the walk early with
/// `ControlFlow::Break`. For archives whose entries are records, not files to extract (OSV's
/// advisory archives): nothing is written to disk.
///
/// The zip-bomb defences are [`apply`]'s: overlapping entries are refused, declared sizes count
/// against `max_total_bytes` before anything is inflated, and an entry that inflates to more or
/// less than it declares, or fails its CRC-32, is skipped as corrupt rather than kept.
pub fn read_entries(
    path: &Path,
    limits: &EntryLimits,
    mut admit: impl FnMut(DirectorySize) -> bool,
    mut each: impl FnMut(&[u8], EntryContent) -> std::ops::ControlFlow<()>,
) -> Result<EntriesRead, ZipReadError> {
    let file = File::open(path).map_err(|e| ZipReadError::Io(format!("open: {e}")))?;
    let len = file
        .metadata()
        .map_err(|e| ZipReadError::Io(format!("stat: {e}")))?
        .len();
    let mut too_many = false;
    let directory = central_directory(&file, path, len, &mut |size| {
        // The declared count is checked first, so a zip with too many entries is refused as
        // that, not as the caller's memory budget.
        too_many = size.entries > limits.max_entries;
        !too_many && admit(size)
    });
    if too_many {
        return Err(ZipReadError::Cap("the entry-count cap"));
    }
    let (mut entries, directory_start) = directory?;
    if entries.len() as u64 > limits.max_entries {
        return Err(ZipReadError::Cap("the entry-count cap"));
    }
    locate(&file, path, &mut entries, directory_start)?;
    let mut read = EntriesRead::default();
    let mut declared = 0u64;
    for entry in &entries {
        read.entries += 1;
        let content = entry_content(&file, entry, limits, &mut declared)?;
        if let EntryContent::Data(data) = &content {
            read.inflated_bytes = read.inflated_bytes.saturating_add(data.len() as u64);
        }
        if each(&entry.name, content).is_break() {
            break;
        }
    }
    Ok(read)
}

fn entry_content(
    file: &File,
    entry: &Entry,
    limits: &EntryLimits,
    declared: &mut u64,
) -> Result<EntryContent, ZipReadError> {
    let format = file_type(entry);
    if entry.name.last() == Some(&b'/') || format == S_IFDIR {
        return Ok(EntryContent::Skipped(SKIP_DIRECTORY));
    }
    if format != S_IFREG {
        return Ok(EntryContent::Skipped(SKIP_SPECIAL));
    }
    if entry.flags & 1 != 0 {
        return Ok(EntryContent::Damaged(ENCRYPTED));
    }
    if entry.method != STORED && entry.method != DEFLATE {
        return Ok(EntryContent::Damaged(METHOD));
    }
    if entry.method == STORED && entry.compressed != entry.size {
        return Ok(EntryContent::Damaged(CORRUPT));
    }
    if entry.size > limits.max_entry_bytes {
        return Ok(EntryContent::Skipped(SKIP_TOO_LARGE));
    }
    // Declared sizes are exact (checked below), so they bound what is inflated.
    *declared = declared.saturating_add(entry.size);
    if *declared > limits.max_total_bytes {
        return Err(ZipReadError::Cap("the total-size cap"));
    }
    let Ok(reader) = decoder(file, entry) else {
        return Ok(EntryContent::Damaged(CORRUPT));
    };
    let mut crc = CrcReader::new(reader);
    // Capacity from the declared size, which the per-entry cap bounds.
    let mut data = Vec::with_capacity(usize::try_from(entry.size).unwrap_or(0));
    // One byte past the declared size: an entry that yields more is corrupt.
    if (&mut crc)
        .take(entry.size.saturating_add(1))
        .read_to_end(&mut data)
        .is_err()
        || data.len() as u64 != entry.size
        || crc.crc().sum() != entry.crc
    {
        return Ok(EntryContent::Damaged(CORRUPT));
    }
    Ok(EntryContent::Data(data))
}
