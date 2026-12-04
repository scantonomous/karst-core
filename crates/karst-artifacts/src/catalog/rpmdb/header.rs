//! RPM header blobs, as an RPM database's `Packages` table stores them: a port of what Syft
//! uses from go-rpmdb v0.2.2 (`pkg/entry.go`, `headerImport`; `pkg/package.go`, `getNEVRA` and
//! `InstalledFileNames`), itself a port of rpm 4.14.3's `lib/header.c`.
//!
//! A blob is a count of index entries (`il`) and a data length (`dl`), both big-endian, then
//! `il` entries of 16 bytes (tag, type, offset, count), then `dl` bytes of data. The first
//! entry is usually a region tag whose trailer says how many entries the immutable region
//! holds; entries after it ("dribble") replace the region's for the same tag.
//!
//! **Kept:** NAME, VERSION, RELEASE, EPOCH, ARCH, SOURCERPM, VENDOR, LICENSE and SIZE, as
//! go-rpmdb reads them (strings lose trailing NULs; SOURCERPM, LICENSE and VENDOR read
//! `(none)` as empty), and the file list from BASENAMES, DIRNAMES and DIRINDEXES, joined and
//! cleaned as Go's `path.Join` does.
//!
//! **Checked as go-rpmdb checks:** `il` from 1 to 65535, `dl` up to 0x0fffffff, the whole blob
//! under 256 MiB (rpm's `headerMaxbytes`); the region tag and its trailer; each entry's tag,
//! type, alignment, offset and data length; the data lengths adding up to `dl`; the type of
//! every tag `getNEVRA` reads, including those Karst doesn't keep; the integers it parses; and
//! the structure of the RSAHEADER and PGP signature packets as `parsePGP` reads them (their
//! contents aren't kept). So every blob go-rpmdb refuses is refused here too.
//!
//! **Further checks:**
//! - the blob must hold all `8 + 16 * il + dl` bytes it declares, as rpm's own reader requires;
//! - entries' data must not overlap, each starting at or after the previous one's end, as
//!   rpm's own check in `hdrblobVerifyInfo` requires ("Previous data must not overlap");
//! - a negative DIRINDEXES value fails the blob;
//! - caps: [`MAX_ARRAY_ITEMS`] items in DIRNAMES, BASENAMES or
//!   DIRINDEXES, counted before any is copied; and, across one database ([`PathBudget`]),
//!   [`MAX_FILE_PATHS`] listed files and [`MAX_FILE_PATH_BYTES`] of joined paths, checked
//!   before a package's paths are built.
//!
//! Every count and offset is checked before use; nothing here indexes unchecked or panics.

#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use std::collections::BTreeMap;
use std::fmt;

/// The most items read from one DIRNAMES, BASENAMES or DIRINDEXES tag: [`MAX_FILE_PATHS`].
/// Observed: at most 17,268 base names in one package (`glibc-all-langpacks`-sized packages in
/// the Fedora 35, Rocky Linux 9 and Oracle Linux 9 fixtures).
pub const MAX_ARRAY_ITEMS: usize = MAX_FILE_PATHS;

/// The most files listed across one database's packages: 2,000,000, Karst's cap on Syft's
/// `files[]`. Past it the database fails.
///
/// Observed: 7,269 to 31,769 in go-rpmdb's SQLite fixtures (7,824 in the `amazonlinux:2023`
/// image); a full Fedora workstation install lists a few hundred thousand (an estimate, not
/// measured here).
pub const MAX_FILE_PATHS: usize = crate::catalog::syftjson::MAX_FILES;

/// The most bytes of joined paths (directory, `/` and base name, before cleaning) built across
/// one database's packages: 128 MiB. Past it the database fails.
///
/// Observed: 0.27 MB to 1.07 MB in the fixtures, 32 to 45 bytes a path. The cap allows
/// [`MAX_FILE_PATHS`] paths of 64 bytes each; without it one 64 MiB row (an 8 MiB directory
/// name shared by 4 million base names) could ask for terabytes.
pub const MAX_FILE_PATH_BYTES: usize = 128 * 1024 * 1024;

/// rpm's cap on a header blob: `8 + 16 * il + dl` must be below it (`headerMaxbytes`).
pub const HEADER_MAX_BYTES: i64 = 256 * 1024 * 1024;
/// rpm's cap on the index entries (`HEADER_TAGS_MAX`).
pub const HEADER_TAGS_MAX: i64 = 0xffff;
/// rpm's cap on the data length (`HEADER_DATA_MAX`).
pub const HEADER_DATA_MAX: i64 = 0x0fff_ffff;

/// An index entry's size, which is also a region tag's count.
const ENTRY_BYTES: i64 = 16;

const RPMTAG_HEADERIMAGE: i32 = 61;
const RPMTAG_HEADERSIGNATURES: i32 = 62;
const RPMTAG_HEADERIMMUTABLE: i32 = 63;
const HEADER_I18NTABLE: i32 = 100;

const RPMTAG_PGP: i32 = 259;
const RPMTAG_RSAHEADER: i32 = 268;
const RPMTAG_NAME: i32 = 1000;
const RPMTAG_VERSION: i32 = 1001;
const RPMTAG_RELEASE: i32 = 1002;
const RPMTAG_EPOCH: i32 = 1003;
const RPMTAG_SUMMARY: i32 = 1004;
const RPMTAG_INSTALLTIME: i32 = 1008;
const RPMTAG_SIZE: i32 = 1009;
const RPMTAG_VENDOR: i32 = 1011;
const RPMTAG_LICENSE: i32 = 1014;
const RPMTAG_PACKAGER: i32 = 1015;
const RPMTAG_URL: i32 = 1020;
const RPMTAG_ARCH: i32 = 1022;
const RPMTAG_FILESIZES: i32 = 1028;
const RPMTAG_FILEMODES: i32 = 1030;
const RPMTAG_FILEDIGESTS: i32 = 1035;
const RPMTAG_FILEFLAGS: i32 = 1037;
const RPMTAG_FILEUSERNAME: i32 = 1039;
const RPMTAG_FILEGROUPNAME: i32 = 1040;
const RPMTAG_SOURCERPM: i32 = 1044;
const RPMTAG_PROVIDENAME: i32 = 1047;
const RPMTAG_REQUIRENAME: i32 = 1049;
const RPMTAG_DIRINDEXES: i32 = 1116;
const RPMTAG_BASENAMES: i32 = 1117;
const RPMTAG_DIRNAMES: i32 = 1118;
const RPMTAG_FILEDIGESTALGO: i32 = 5011;
const RPMTAG_MODULARITYLABEL: i32 = 5096;

const RPM_INT16_TYPE: u32 = 3;
const RPM_INT32_TYPE: u32 = 4;
const RPM_STRING_TYPE: u32 = 6;
const RPM_BIN_TYPE: u32 = 7;
const RPM_STRING_ARRAY_TYPE: u32 = 8;
const RPM_I18NSTRING_TYPE: u32 = 9;
const RPM_MAX_TYPE: u32 = 9;

/// Bytes per element by type; -1 for the NUL-terminated string types (rpm's `typeSizes`).
const TYPE_SIZES: [i64; 10] = [0, 1, 1, 2, 4, 8, -1, 1, -1, -1];
/// Alignment by type (rpm's `typeAlign`).
const TYPE_ALIGN: [i64; 10] = [1, 1, 1, 2, 4, 8, 1, 1, 1, 1];

/// Why a header blob couldn't be read. Every message is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    Short,
    Counts,
    TooLarge,
    Region,
    Entry,
    DataLength,
    TagType,
    DirIndex,
    Signature,
    TooManyItems,
    TooManyFiles,
    PathBytes,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Short => "a package header is shorter than it declares",
            Self::Counts => "a package header's entry count or data length is out of range",
            Self::TooLarge => "a package header is 256 MiB or more",
            Self::Region => "a package header's region is malformed",
            Self::Entry => "a package header's entry is malformed",
            Self::DataLength => "a package header's data doesn't add up",
            Self::TagType => "a package header's tag has the wrong type",
            Self::DirIndex => "a package header's directory index is negative",
            Self::Signature => "a package header's signature packet is truncated",
            Self::TooManyItems => "a package header's file list tag has more than 2000000 items",
            Self::TooManyFiles => "its packages list more than 2000000 files",
            Self::PathBytes => "its packages' file paths add up to more than 128 MiB",
        })
    }
}

impl std::error::Error for HeaderError {}

/// What Karst keeps of one package header. Text is raw bytes, as rpm stores it, borrowed from
/// the blob (the file list tags one slice an item): nothing is copied here, so whoever keeps a
/// field caps it first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageInfo<'b> {
    pub name: &'b [u8],
    pub version: &'b [u8],
    pub release: &'b [u8],
    pub epoch: Option<i32>,
    pub arch: &'b [u8],
    /// Empty when rpm says `(none)`.
    pub source_rpm: &'b [u8],
    /// Empty when rpm says `(none)`.
    pub vendor: &'b [u8],
    /// Empty when rpm says `(none)`.
    pub license: &'b [u8],
    pub size: i32,
    pub base_names: Vec<&'b [u8]>,
    pub dir_names: Vec<&'b [u8]>,
    pub dir_indexes: Vec<i32>,
}

/// What one database may still list and build of file paths ([`MAX_FILE_PATHS`],
/// [`MAX_FILE_PATH_BYTES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathBudget {
    pub paths: usize,
    pub bytes: usize,
}

impl Default for PathBudget {
    fn default() -> Self {
        Self {
            paths: MAX_FILE_PATHS,
            bytes: MAX_FILE_PATH_BYTES,
        }
    }
}

/// A package's file list, as go-rpmdb's `InstalledFileNames` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileList {
    /// Every file's path, in the header's order (empty when any of the three tags is).
    Paths(Vec<Vec<u8>>),
    /// The three tags disagree in length, or an index is past DIRNAMES: go-rpmdb's error,
    /// after which Syft keeps the package without files.
    Invalid,
}

impl PackageInfo<'_> {
    /// The installed files' paths: `path.Join(DIRNAMES[DIRINDEXES[i]], BASENAMES[i])`, charged
    /// to `budget`. The count, every index and the bytes are checked before any path is built:
    /// past the budget, an error, never a shorter list.
    pub fn file_names(&self, budget: &mut PathBudget) -> Result<FileList, HeaderError> {
        if self.dir_names.is_empty() || self.dir_indexes.is_empty() || self.base_names.is_empty() {
            return Ok(FileList::Paths(Vec::new()));
        }
        if self.dir_indexes.len() != self.base_names.len()
            || self.dir_names.len() > self.base_names.len()
        {
            return Ok(FileList::Invalid);
        }
        let paths_left = budget
            .paths
            .checked_sub(self.base_names.len())
            .ok_or(HeaderError::TooManyFiles)?;
        // The first bad index decides, as in go-rpmdb's loop: past DIRNAMES is its error, a
        // negative one its panic.
        let mut bytes = 0usize;
        for (base, &index) in self.base_names.iter().zip(&self.dir_indexes) {
            let index = usize::try_from(index).map_err(|_| HeaderError::DirIndex)?;
            let Some(dir) = self.dir_names.get(index) else {
                return Ok(FileList::Invalid);
            };
            bytes = bytes
                .checked_add(dir.len())
                .and_then(|n| n.checked_add(base.len()))
                .and_then(|n| n.checked_add(1))
                .filter(|n| *n <= budget.bytes)
                .ok_or(HeaderError::PathBytes)?;
        }
        budget.paths = paths_left;
        budget.bytes = budget.bytes.saturating_sub(bytes);
        let mut paths = Vec::with_capacity(self.base_names.len());
        for (base, &index) in self.base_names.iter().zip(&self.dir_indexes) {
            let dir = usize::try_from(index)
                .ok()
                .and_then(|i| self.dir_names.get(i))
                .ok_or(HeaderError::DirIndex)?;
            paths.push(join(dir, base));
        }
        Ok(FileList::Paths(paths))
    }
}

/// One index entry, converted from big-endian.
#[derive(Debug, Clone, Copy)]
struct EntryInfo {
    tag: i32,
    kind: u32,
    offset: i32,
    count: u32,
}

/// An entry with its data.
struct IndexEntry<'b> {
    info: EntryInfo,
    data: &'b [u8],
}

/// The blob's layout: rpm's `hdrblob`.
struct Blob {
    entries: Vec<EntryInfo>,
    il: i64,
    dl: i64,
    data_start: i64,
    data_end: i64,
    region_tag: i32,
    ril: i64,
}

/// Parses one header blob.
pub fn parse(data: &[u8]) -> Result<PackageInfo<'_>, HeaderError> {
    let blob = init(data)?;
    let entries = import(&blob, data)?;
    nevra(&entries)
}

fn at(data: &[u8], offset: i64, len: i64) -> Result<&[u8], HeaderError> {
    let start = usize::try_from(offset).map_err(|_| HeaderError::Short)?;
    let len = usize::try_from(len).map_err(|_| HeaderError::Short)?;
    let end = start.checked_add(len).ok_or(HeaderError::Short)?;
    data.get(start..end).ok_or(HeaderError::Short)
}

fn be_i32(data: &[u8], offset: i64) -> Result<i32, HeaderError> {
    let b: [u8; 4] = at(data, offset, 4)?
        .try_into()
        .map_err(|_| HeaderError::Short)?;
    Ok(i32::from_be_bytes(b))
}

fn be_u32(data: &[u8], offset: i64) -> Result<u32, HeaderError> {
    let b: [u8; 4] = at(data, offset, 4)?
        .try_into()
        .map_err(|_| HeaderError::Short)?;
    Ok(u32::from_be_bytes(b))
}

fn entry_at(data: &[u8], offset: i64) -> Result<EntryInfo, HeaderError> {
    let field = |n: i64| offset.checked_add(n).ok_or(HeaderError::Short);
    Ok(EntryInfo {
        tag: be_i32(data, offset)?,
        kind: be_u32(data, field(4)?)?,
        offset: be_i32(data, field(8)?)?,
        count: be_u32(data, field(12)?)?,
    })
}

/// rpm's `hdrchkRange`: true when `offset` is out of `0..=dl`.
fn out_of_range(dl: i64, offset: i64) -> bool {
    offset < 0 || offset > dl
}

/// `hdrblobInit`: counts, layout, the region and every entry's info.
fn init(data: &[u8]) -> Result<Blob, HeaderError> {
    let il = i64::from(be_i32(data, 0)?);
    let dl = i64::from(be_i32(data, 4)?);
    if out_of_range(HEADER_TAGS_MAX, il) || il < 1 || out_of_range(HEADER_DATA_MAX, dl) {
        return Err(HeaderError::Counts);
    }
    // Within the caps above none of this can overflow an i64.
    let data_start = il
        .checked_mul(ENTRY_BYTES)
        .and_then(|n| n.checked_add(8))
        .ok_or(HeaderError::Counts)?;
    let data_end = data_start.checked_add(dl).ok_or(HeaderError::Counts)?;
    if data_end >= HEADER_MAX_BYTES {
        return Err(HeaderError::TooLarge);
    }
    if i64::try_from(data.len()).map_err(|_| HeaderError::TooLarge)? < data_end {
        return Err(HeaderError::Short);
    }
    let mut entries = Vec::with_capacity(usize::try_from(il).map_err(|_| HeaderError::Counts)?);
    for i in 0..il {
        let offset = i
            .checked_mul(ENTRY_BYTES)
            .and_then(|n| n.checked_add(8))
            .ok_or(HeaderError::Counts)?;
        entries.push(entry_at(data, offset)?);
    }
    let mut blob = Blob {
        entries,
        il,
        dl,
        data_start,
        data_end,
        region_tag: 0,
        ril: 0,
    };
    verify_region(&mut blob, data)?;
    verify_info(&blob, data)?;
    Ok(blob)
}

/// `hdrblobVerifyRegion`: the region tag (the first entry) and its trailer.
fn verify_region(blob: &mut Blob, data: &[u8]) -> Result<(), HeaderError> {
    let first = *blob.entries.first().ok_or(HeaderError::Counts)?;
    let region_tag = match first.tag {
        RPMTAG_HEADERIMAGE | RPMTAG_HEADERSIGNATURES | RPMTAG_HEADERIMMUTABLE => first.tag,
        _ => 0,
    };
    if first.tag != region_tag {
        return Ok(());
    }
    if first.kind != RPM_BIN_TYPE || i64::from(first.count) != ENTRY_BYTES {
        return Err(HeaderError::Region);
    }
    let offset = i64::from(first.offset);
    let trailer_end = offset.checked_add(ENTRY_BYTES).ok_or(HeaderError::Region)?;
    if out_of_range(blob.dl, trailer_end) {
        return Err(HeaderError::Region);
    }
    let region_end = blob
        .data_start
        .checked_add(offset)
        .ok_or(HeaderError::Region)?;
    let trailer = entry_at(data, region_end).map_err(|_| HeaderError::Region)?;
    let rdl = region_end
        .checked_add(ENTRY_BYTES)
        .and_then(|n| n.checked_sub(blob.data_start))
        .ok_or(HeaderError::Region)?;
    let trailer_offset = i64::from(trailer.offset)
        .checked_neg()
        .ok_or(HeaderError::Region)?;
    let mut trailer_tag = trailer.tag;
    if region_tag == RPMTAG_HEADERSIGNATURES && trailer_tag == RPMTAG_HEADERIMAGE {
        trailer_tag = RPMTAG_HEADERSIGNATURES;
    }
    if trailer_tag != region_tag
        || trailer.kind != RPM_BIN_TYPE
        || i64::from(trailer.count) != ENTRY_BYTES
    {
        return Err(HeaderError::Region);
    }
    let ril = trailer_offset
        .checked_div(ENTRY_BYTES)
        .ok_or(HeaderError::Region)?;
    if trailer_offset.checked_rem(ENTRY_BYTES) != Some(0)
        || out_of_range(blob.il, ril)
        || out_of_range(blob.dl, rdl)
    {
        return Err(HeaderError::Region);
    }
    blob.region_tag = region_tag;
    blob.ril = ril;
    Ok(())
}

/// `hdrblobVerifyInfo`, with rpm's overlap check (see the module docs).
fn verify_info(blob: &Blob, data: &[u8]) -> Result<(), HeaderError> {
    let skip = usize::from(blob.region_tag != 0);
    let mut end = 0i64;
    for info in blob.entries.iter().skip(skip) {
        let offset = i64::from(info.offset);
        if end > offset
            || info.tag < HEADER_I18NTABLE
            || info.kind > RPM_MAX_TYPE
            || out_of_range(blob.dl, offset)
        {
            return Err(HeaderError::Entry);
        }
        let align = type_table(&TYPE_ALIGN, info.kind)?;
        if offset & align.checked_sub(1).ok_or(HeaderError::Entry)? != 0 {
            return Err(HeaderError::Entry);
        }
        let start = blob
            .data_start
            .checked_add(offset)
            .ok_or(HeaderError::Entry)?;
        let length = data_length(data, info.kind, info.count, start, blob.data_end)?;
        end = offset.checked_add(length).ok_or(HeaderError::Entry)?;
        if out_of_range(blob.dl, end) || length <= 0 {
            return Err(HeaderError::DataLength);
        }
    }
    Ok(())
}

fn type_table(table: &[i64; 10], kind: u32) -> Result<i64, HeaderError> {
    usize::try_from(kind)
        .ok()
        .and_then(|k| table.get(k))
        .copied()
        .ok_or(HeaderError::Entry)
}

/// `dataLength`: the bytes an entry's data takes, or -1 when it doesn't fit.
fn data_length(
    data: &[u8],
    kind: u32,
    count: u32,
    start: i64,
    data_end: i64,
) -> Result<i64, HeaderError> {
    Ok(match kind {
        RPM_STRING_TYPE if count != 1 => -1,
        RPM_STRING_TYPE => string_tag_length(data, 1, start, data_end),
        RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE => {
            string_tag_length(data, count, start, data_end)
        }
        _ => {
            let size = type_table(&TYPE_SIZES, kind)?;
            if size < 0 {
                return Ok(-1);
            }
            let length = size
                .checked_mul(i64::from(count))
                .ok_or(HeaderError::DataLength)?;
            let end = start.checked_add(length).ok_or(HeaderError::DataLength)?;
            if data_end > 0 && end > data_end {
                -1
            } else {
                length
            }
        }
    })
}

/// `strtaglen`: the bytes `count` NUL-terminated strings take from `start`, all before
/// `data_end`; -1 when they don't. Each string takes at least its NUL, so the loop ends within
/// `data_end - start` rounds whatever `count` says.
fn string_tag_length(data: &[u8], count: u32, start: i64, data_end: i64) -> i64 {
    let (Ok(start), Ok(end)) = (usize::try_from(start), usize::try_from(data_end)) else {
        return -1;
    };
    if start >= end || end > data.len() {
        return -1;
    }
    let mut at = start;
    for _ in 0..count {
        let Some(nul) = data
            .get(at..end)
            .and_then(|rest| rest.iter().position(|b| *b == 0))
        else {
            return -1;
        };
        match at.checked_add(nul).and_then(|n| n.checked_add(1)) {
            Some(next) => at = next,
            None => return -1,
        }
    }
    at.checked_sub(start)
        .and_then(|n| i64::try_from(n).ok())
        .unwrap_or(-1)
}

/// `alignDiff`: the padding before data of type `kind` at offset `len`.
fn align_diff(kind: u32, len: i64) -> Result<i64, HeaderError> {
    let size = type_table(&TYPE_SIZES, kind)?;
    if size > 1 {
        let diff = size
            .checked_sub(
                len.checked_rem_euclid(size)
                    .ok_or(HeaderError::DataLength)?,
            )
            .ok_or(HeaderError::DataLength)?;
        if diff != size {
            return Ok(diff);
        }
    }
    Ok(0)
}

/// `regionSwab`: each entry's data, and the running data length from `dl`.
fn region_swab<'b>(
    blob: &Blob,
    data: &'b [u8],
    entries: &[EntryInfo],
    mut dl: i64,
) -> Result<(Vec<IndexEntry<'b>>, i64), HeaderError> {
    let mut out = Vec::with_capacity(entries.len());
    for (i, info) in entries.iter().enumerate() {
        let offset = i64::from(info.offset);
        let start = blob
            .data_start
            .checked_add(offset)
            .ok_or(HeaderError::DataLength)?;
        if start >= blob.data_end || start < blob.data_start {
            return Err(HeaderError::DataLength);
        }
        let next = i.checked_add(1).and_then(|n| entries.get(n));
        let length = match next {
            Some(next) if type_table(&TYPE_SIZES, info.kind)? == -1 => i64::from(next.offset)
                .checked_sub(offset)
                .ok_or(HeaderError::DataLength)?,
            _ => data_length(data, info.kind, info.count, start, blob.data_end)?,
        };
        if length < 0 {
            return Err(HeaderError::DataLength);
        }
        let bytes = at(data, start, length).map_err(|_| HeaderError::DataLength)?;
        out.push(IndexEntry {
            info: *info,
            data: bytes,
        });
        // go-rpmdb pads by the length before this entry's data, as rpm does.
        let pad = align_diff(info.kind, dl)?;
        dl = dl
            .checked_add(length)
            .and_then(|n| n.checked_add(pad))
            .ok_or(HeaderError::DataLength)?;
    }
    Ok((out, dl))
}

/// `hdrblobImport`: every entry with its data; dribble entries replace the region's.
fn import<'b>(blob: &Blob, data: &'b [u8]) -> Result<Vec<IndexEntry<'b>>, HeaderError> {
    let first = blob.entries.first().ok_or(HeaderError::Counts)?;
    let (entries, rdlen) = if first.tag >= HEADER_I18NTABLE {
        // An original v3 header: every entry is data.
        region_swab(blob, data, &blob.entries, 0)?
    } else {
        let ril = if first.offset == 0 { blob.il } else { blob.ril };
        if ril < 1 || ril > blob.il {
            return Err(HeaderError::Region);
        }
        let ril = usize::try_from(ril).map_err(|_| HeaderError::Region)?;
        let region = blob.entries.get(1..ril).ok_or(HeaderError::Region)?;
        let (mut entries, mut rdlen) = region_swab(blob, data, region, 0)?;
        if rdlen < 0 {
            return Err(HeaderError::DataLength);
        }
        let il_less_one = blob.il.checked_sub(1).ok_or(HeaderError::Region)?;
        if blob.ril < il_less_one {
            let dribble = blob.entries.get(ril..).ok_or(HeaderError::Region)?;
            let (more, len) = region_swab(blob, data, dribble, rdlen)?;
            if len < 0 {
                return Err(HeaderError::DataLength);
            }
            // One entry per tag, the last one read winning (go-rpmdb's map).
            entries.extend(more);
            let mut by_tag: BTreeMap<i32, IndexEntry<'b>> = BTreeMap::new();
            for entry in entries {
                by_tag.insert(entry.info.tag, entry);
            }
            entries = by_tag.into_values().collect();
            rdlen = len;
        }
        let rdlen = rdlen
            .checked_add(ENTRY_BYTES)
            .ok_or(HeaderError::DataLength)?;
        (entries, rdlen)
    };
    if rdlen != blob.dl {
        return Err(HeaderError::DataLength);
    }
    Ok(entries)
}

fn trim_nuls(data: &[u8]) -> &[u8] {
    let end = data
        .iter()
        .rposition(|b| *b != 0)
        .map_or(0, |i| i.saturating_add(1));
    data.get(..end).unwrap_or_default()
}

/// A string tag, `(none)` read as empty where go-rpmdb does.
fn string(data: &[u8], none_is_empty: bool) -> &[u8] {
    let s = trim_nuls(data);
    if none_is_empty && s == b"(none)" {
        &[]
    } else {
        s
    }
}

/// `parseStringArray`: trailing NULs trimmed, then split on NUL (at least one element). The
/// items are counted before any is kept: at most [`MAX_ARRAY_ITEMS`].
fn string_array(data: &[u8]) -> Result<Vec<&[u8]>, HeaderError> {
    let data = trim_nuls(data);
    let items = data
        .iter()
        .filter(|b| **b == 0)
        .count()
        .checked_add(1)
        .filter(|n| *n <= MAX_ARRAY_ITEMS)
        .ok_or(HeaderError::TooManyItems)?;
    let mut out = Vec::with_capacity(items);
    out.extend(data.split(|b| *b == 0));
    Ok(out)
}

fn int32(data: &[u8]) -> Result<i32, HeaderError> {
    let b: [u8; 4] = data
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or(HeaderError::DataLength)?;
    Ok(i32::from_be_bytes(b))
}

/// `parseInt32Array`, at most [`MAX_ARRAY_ITEMS`] values.
fn int32_array(data: &[u8]) -> Result<Vec<i32>, HeaderError> {
    let values = data.as_chunks::<4>().0;
    if values.len() > MAX_ARRAY_ITEMS {
        return Err(HeaderError::TooManyItems);
    }
    Ok(values.iter().map(|c| i32::from_be_bytes(*c)).collect())
}

/// go-rpmdb's `parsePGP`, reading only what it reads before it can fail: a packet under 4
/// bytes, one without the high bit, or a version other than 3 or 4 is accepted (go-rpmdb
/// gives an empty string); otherwise the version byte after the length field, a v3 body of
/// 16 bytes, or a v4 header of 3 bytes and its two subpacket areas (a big-endian 2-byte length
/// and that many bytes each) must all be there. A skip past the end isn't an error, as with
/// Go's `bytes.Reader.Seek`; the read after it is.
fn check_signature(data: &[u8]) -> Result<(), HeaderError> {
    let short = HeaderError::Signature;
    if data.len() < 4 {
        return Ok(());
    }
    let tag = *data.first().ok_or(short)?;
    if tag & 0x80 == 0 {
        return Ok(());
    }
    let mut at = 1usize;
    let skip = if tag & 0x40 == 0 {
        match tag & 0x03 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 0,
        }
    } else {
        let first = *data.get(at).ok_or(short)?;
        at = at.checked_add(1).ok_or(short)?;
        match first {
            0..=191 => 0,
            192..=223 => 1,
            255 => 4,
            _ => 0,
        }
    };
    at = at.checked_add(skip).ok_or(short)?;
    let version = *data.get(at).ok_or(short)?;
    at = at.checked_add(1).ok_or(short)?;
    let need = |at: usize, n: usize| {
        at.checked_add(n)
            .filter(|end| *end <= data.len())
            .ok_or(short)
    };
    match version {
        // hashMatLen, sigType, date (4), keyID (8), pubKeyAlgo, hashAlgo.
        3 => need(at, 16).map(|_| ()),
        4 => {
            // sigType, pubKeyAlgo, hashAlgo, then the hashed and unhashed subpacket areas.
            at = need(at, 3)?;
            for _ in 0..2 {
                let len_end = need(at, 2)?;
                let len = data
                    .get(at..len_end)
                    .and_then(|b| <[u8; 2]>::try_from(b).ok())
                    .map(u16::from_be_bytes)
                    .ok_or(short)?;
                at = need(len_end, usize::from(len))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `getNEVRA`: the kept fields, and a type check of every tag go-rpmdb reads.
fn nevra<'b>(entries: &[IndexEntry<'b>]) -> Result<PackageInfo<'b>, HeaderError> {
    let mut p = PackageInfo::default();
    for e in entries {
        let kind = e.info.kind;
        let want = |types: &[u32]| {
            if types.contains(&kind) {
                Ok(())
            } else {
                Err(HeaderError::TagType)
            }
        };
        match e.info.tag {
            RPMTAG_DIRINDEXES => {
                want(&[RPM_INT32_TYPE])?;
                p.dir_indexes = int32_array(e.data)?;
            }
            RPMTAG_DIRNAMES => {
                want(&[RPM_STRING_ARRAY_TYPE])?;
                p.dir_names = string_array(e.data)?;
            }
            RPMTAG_BASENAMES => {
                want(&[RPM_STRING_ARRAY_TYPE])?;
                p.base_names = string_array(e.data)?;
            }
            RPMTAG_NAME => {
                want(&[RPM_STRING_TYPE])?;
                p.name = string(e.data, false);
            }
            RPMTAG_EPOCH => {
                want(&[RPM_INT32_TYPE])?;
                p.epoch = Some(int32(e.data)?);
            }
            RPMTAG_VERSION => {
                want(&[RPM_STRING_TYPE])?;
                p.version = string(e.data, false);
            }
            RPMTAG_RELEASE => {
                want(&[RPM_STRING_TYPE])?;
                p.release = string(e.data, false);
            }
            RPMTAG_ARCH => {
                want(&[RPM_STRING_TYPE])?;
                p.arch = string(e.data, false);
            }
            RPMTAG_SOURCERPM => {
                want(&[RPM_STRING_TYPE])?;
                p.source_rpm = string(e.data, true);
            }
            RPMTAG_LICENSE => {
                want(&[RPM_STRING_TYPE])?;
                p.license = string(e.data, true);
            }
            RPMTAG_VENDOR => {
                want(&[RPM_STRING_TYPE])?;
                p.vendor = string(e.data, true);
            }
            RPMTAG_SIZE => {
                want(&[RPM_INT32_TYPE])?;
                p.size = int32(e.data)?;
            }
            // Read by go-rpmdb, not kept by Karst: their types (and integers' lengths) only.
            RPMTAG_MODULARITYLABEL | RPMTAG_PACKAGER | RPMTAG_URL => want(&[RPM_STRING_TYPE])?,
            RPMTAG_PROVIDENAME | RPMTAG_REQUIRENAME | RPMTAG_FILEDIGESTS | RPMTAG_FILEUSERNAME
            | RPMTAG_FILEGROUPNAME => want(&[RPM_STRING_ARRAY_TYPE])?,
            RPMTAG_FILESIZES | RPMTAG_FILEFLAGS => want(&[RPM_INT32_TYPE])?,
            RPMTAG_FILEDIGESTALGO | RPMTAG_INSTALLTIME => {
                want(&[RPM_INT32_TYPE])?;
                int32(e.data)?;
            }
            RPMTAG_FILEMODES => want(&[RPM_INT16_TYPE])?,
            RPMTAG_SUMMARY => want(&[RPM_I18NSTRING_TYPE, RPM_STRING_TYPE])?,
            RPMTAG_RSAHEADER | RPMTAG_PGP => {
                want(&[RPM_BIN_TYPE])?;
                check_signature(e.data)?;
            }
            _ => {}
        }
    }
    Ok(p)
}

/// Go's `path.Join(dir, base)`: the two joined with `/` from the first non-empty one, then
/// cleaned; empty when both are.
fn join(dir: &[u8], base: &[u8]) -> Vec<u8> {
    let joined = match (dir.is_empty(), base.is_empty()) {
        (true, true) => return Vec::new(),
        (true, false) => base.to_vec(),
        (false, _) => [dir, b"/", base].concat(),
    };
    clean(&joined)
}

/// Go's `path.Clean`: one `/` between names, no `.`, each `..` taking out the name before it
/// (or kept at the start of a relative path, dropped at the root), `.` for nothing.
pub(crate) fn clean(path: &[u8]) -> Vec<u8> {
    let rooted = path.first() == Some(&b'/');
    let mut out: Vec<u8> = Vec::with_capacity(path.len());
    // Where `..` may no longer take a name out.
    let mut floor = 0usize;
    if rooted {
        out.push(b'/');
        floor = 1;
    }
    for part in path.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                if out.len() > floor {
                    let keep = out
                        .iter()
                        .rposition(|b| *b == b'/')
                        .filter(|i| *i >= floor)
                        .unwrap_or(floor);
                    out.truncate(keep);
                } else if !rooted {
                    if !out.is_empty() {
                        out.push(b'/');
                    }
                    out.extend_from_slice(b"..");
                    floor = out.len();
                }
            }
            name => {
                if out.len() > usize::from(rooted) {
                    out.push(b'/');
                }
                out.extend_from_slice(name);
            }
        }
    }
    if out.is_empty() {
        out.push(b'.');
    }
    out
}

#[cfg(test)]
mod tests;
