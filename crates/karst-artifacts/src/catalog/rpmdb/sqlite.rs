//! A minimal, read-only SQLite reader for exactly what an RPM database needs: the rows of its
//! `Packages` table, `SELECT blob FROM Packages`, in rowid order as SQLite gives them.
//!
//! The file comes from a container image, so every number in it is hostile. Format reference:
//! <https://www.sqlite.org/fileformat2.html> (sections 1.3, 1.5, 1.6, 2.1 and 2.6).
//!
//! **What is read.** The 100-byte header; the freelist's trunk pages, only to check them; the
//! table b-tree of `sqlite_schema` on page 1, to find the `Packages` table's root page; and that
//! table's b-tree: interior table pages (`0x05`), leaf table pages (`0x0D`), each cell's
//! varints, its payload with any overflow pages, and the record format with its serial types.
//! Every other table and index is ignored.
//!
//! **Refused**, never read in part: a file over [`MAX_FILE_BYTES`]; a page size that isn't a
//! power of two from 512 to 65536; read or write versions other than 1 (rollback journal) and 2
//! (WAL); payload fractions other than SQLite's fixed 64/32/32; under 480 usable bytes a page;
//! a text encoding other than UTF-8; a schema format outside 1 to 4; a file whose length isn't
//! a whole number of pages or is shorter than the header says; a freelist whose pages don't
//! add up to the header's count; any page number out of range or seen twice (a b-tree page,
//! an overflow page or a freelist page: loops and shared pages alike); a page of another type
//! where a table page must be; a cell pointer array past the page; a cell outside the cell
//! content area, or two cells whose bytes overlap; a b-tree deeper than [`MAX_DEPTH`]; rowids not strictly increasing; an
//! overflow chain that ends early or runs on; a record whose header or body doesn't add up,
//! or with the reserved serial types 10 and 11; no `Packages` table or more than one; a
//! `Packages` table whose `CREATE TABLE` isn't rpm's ([`is_rpm_packages_sql`]); a row that
//! isn't `(NULL, BLOB)`; and anything past the caps below. The WAL and rollback journal
//! files beside the database are the caller's to check: this reader sees one file.
//!
//! **Bounds.** Every page is read at most once, whatever it is used for, and no two cells on a
//! page share a byte, so the work is linear in the file's size, the payloads copied add up to
//! no more than the file (checked outright too), and an overflow chain or b-tree that loops back
//! is caught the first time it comes round. The b-tree walk is iterative, its depth capped. Indexing goes through
//! `get`, arithmetic on file values through checked operations: nothing here panics.

#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use std::fmt;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// The first 16 bytes of every SQLite database.
pub const MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// The largest database file read: 512 MiB.
///
/// Observed: go-rpmdb's SQLite fixtures run 3.6 MB (CBL-Mariner 2.0, 129 packages) to 18.5 MB
/// (Oracle Linux 9, 188 packages, about 96 KiB a package); the `amazonlinux:2023` image's is
/// 3.0 MB (106 packages). At Oracle Linux's rate the cap holds over 5,000 packages, about twice
/// what a full Fedora workstation install has (an estimate, not measured here). Below 1 GiB, so
/// the file never holds SQLite's lock-byte page, which this reader doesn't skip.
pub const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// The most pages a file within [`MAX_FILE_BYTES`] can hold, at the smallest page size (512).
pub const MAX_PAGES: u64 = 1024 * 1024;
const _: () = assert!(MAX_PAGES * 512 == MAX_FILE_BYTES);

/// The deepest b-tree walked, counting the root as 1: SQLite's own limit (`BTCURSOR_MAX_DEPTH`
/// in `btreeInt.h`). The `amazonlinux:2023` image's `Packages` tree is 2 deep.
pub const MAX_DEPTH: usize = 20;

/// The longest record read, header and body: 64 MiB.
///
/// Observed: the largest `Packages` blob in the fixtures is 2.8 MB (Oracle Linux 9); rpm itself
/// refuses a header of 256 MiB or more (`headerMaxbytes`), but a real one near that has never
/// been seen. Records are read one at a time, so this is the most one row costs.
pub const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;

/// The most rows read from the `Packages` table: 50,000.
///
/// Observed: 106 to 188 in the fixtures; a full Fedora workstation install has a few thousand
/// packages (an estimate, not measured here).
pub const MAX_ROWS: usize = 50_000;

/// The longest `CREATE TABLE` text of the `Packages` table that is parsed: 4 KiB. rpm's is
/// 87 bytes in every fixture; anything longer isn't rpm's and is refused unread, so a schema
/// row of up to [`MAX_RECORD_BYTES`] never becomes millions of tokens.
pub const MAX_SCHEMA_SQL_BYTES: usize = 4096;

/// The most columns in one record: `sqlite_schema` has 5 and `Packages` 2.
pub const MAX_COLUMNS: usize = 16;

/// The most cells on one page: a page of 65,536 bytes with an 8-byte header and nothing but
/// 2-byte cell pointers. Each page's own pointer array is checked against its size too.
pub const MAX_CELLS: usize = 32_764;

const HEADER_BYTES: usize = 100;
const LEAF_TABLE: u8 = 0x0D;
const INTERIOR_TABLE: u8 = 0x05;
/// SQLite requires at least this many usable bytes a page.
const MIN_USABLE: usize = 480;

/// Why a database couldn't be read. Every message is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliteError {
    TooLarge,
    Read,
    NotSqlite,
    PageSize,
    Version,
    PayloadFractions,
    Reserved,
    Encoding,
    SchemaFormat,
    Length,
    Freelist,
    PageNumber,
    PageSeenTwice,
    PageType,
    Cells,
    CellOutside,
    CellsOverlap,
    Varint,
    TooDeep,
    RowOrder,
    RecordTooLarge,
    Overflow,
    Record,
    TooManyRows,
    PayloadBudget,
    NoPackagesTable,
    PackagesTables,
    PackagesRow,
    PackagesSchema,
}

impl fmt::Display for SqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the database is larger than 512 MiB",
            Self::Read => "the database couldn't be read",
            Self::NotSqlite => "the database doesn't start with SQLite's header",
            Self::PageSize => "the page size isn't a power of two from 512 to 65536",
            Self::Version => "the database's read or write version is unknown",
            Self::PayloadFractions => "the database's payload fractions aren't SQLite's",
            Self::Reserved => "the database reserves too much of each page",
            Self::Encoding => "the database's text encoding isn't UTF-8",
            Self::SchemaFormat => "the database's schema format is unknown",
            Self::Length => "the database's length doesn't match its pages",
            Self::Freelist => "the database's freelist doesn't add up",
            Self::PageNumber => "a page number is out of range",
            Self::PageSeenTwice => "a page is used twice: a loop or shared pages",
            Self::PageType => "a page isn't a table b-tree page",
            Self::Cells => "a page's cells don't fit on it",
            Self::CellOutside => "a cell lies outside its page's cell content area",
            Self::CellsOverlap => "two cells on a page overlap",
            Self::Varint => "a varint runs past its page or record",
            Self::TooDeep => "a b-tree is deeper than SQLite allows",
            Self::RowOrder => "rowids aren't in increasing order",
            Self::RecordTooLarge => "a record is larger than 64 MiB",
            Self::Overflow => "an overflow chain doesn't match its payload",
            Self::Record => "a record's header or body is malformed",
            Self::TooManyRows => "the Packages table has more than 50000 rows",
            Self::PayloadBudget => "the payloads add up to more than the file",
            Self::NoPackagesTable => "there is no Packages table",
            Self::PackagesTables => "there is more than one Packages table",
            Self::PackagesRow => "a Packages row isn't a NULL rowid and a blob",
            Self::PackagesSchema => {
                "the Packages table isn't rpm's (hnum INTEGER PRIMARY KEY, blob BLOB)"
            }
        })
    }
}

impl std::error::Error for SqliteError {}

/// Where the database's bytes come from: an open file, or memory in tests.
pub trait Source {
    /// The length in bytes.
    fn size(&self) -> u64;
    /// Fills `buf` from `offset`, or fails.
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
}

impl Source for [u8] {
    fn size(&self) -> u64 {
        self.len() as u64
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        let bytes = self.get(start..end).ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(bytes);
        Ok(())
    }
}

/// An open file and the length it had when it was checked.
pub struct FileSource<'a> {
    pub file: &'a File,
    pub size: u64,
}

impl Source for FileSource<'_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.file.read_exact_at(buf, offset)
    }
}

/// Calls `each` with every `Packages` blob, in rowid order, and returns how many there were.
/// Stops at the first error, its own or `each`'s: rows already given must then be discarded,
/// as the database wasn't read whole.
pub fn read_packages<S, E>(
    src: &S,
    mut each: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<usize, E>
where
    S: Source + ?Sized,
    E: From<SqliteError>,
{
    let mut db = Db::open(src)?;
    db.check_freelist()?;
    let root = db.packages_root()?;
    let mut rows = 0usize;
    db.walk_table(root, &mut |payload: Vec<u8>| -> Result<(), E> {
        rows = rows.checked_add(1).ok_or(SqliteError::TooManyRows)?;
        if rows > MAX_ROWS {
            return Err(SqliteError::TooManyRows.into());
        }
        match record(&payload)?.as_slice() {
            [Value::Null, Value::Blob(blob)] => each(blob),
            _ => Err(SqliteError::PackagesRow.into()),
        }
    })?;
    Ok(rows)
}

/// One column's value. Floats and text are never needed as numbers here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value<'a> {
    Null,
    Int(i64),
    Float,
    Blob(&'a [u8]),
    Text(&'a [u8]),
}

struct Db<'a, S: Source + ?Sized> {
    src: &'a S,
    page_size: usize,
    usable: usize,
    pages: u32,
    /// Index `n - 1` is page `n`: read (or claimed by the freelist) already.
    seen: Vec<bool>,
    freelist_trunk: u32,
    freelist_count: u32,
    /// Payload bytes that may still be copied: the file's size to start with.
    payload_left: u64,
}

fn be_u16(bytes: &[u8], at: usize) -> Result<u16, SqliteError> {
    let end = at.checked_add(2).ok_or(SqliteError::Cells)?;
    let b: [u8; 2] = bytes
        .get(at..end)
        .and_then(|b| b.try_into().ok())
        .ok_or(SqliteError::Cells)?;
    Ok(u16::from_be_bytes(b))
}

fn be_u32(bytes: &[u8], at: usize) -> Result<u32, SqliteError> {
    let end = at.checked_add(4).ok_or(SqliteError::Cells)?;
    let b: [u8; 4] = bytes
        .get(at..end)
        .and_then(|b| b.try_into().ok())
        .ok_or(SqliteError::Cells)?;
    Ok(u32::from_be_bytes(b))
}

fn byte(bytes: &[u8], at: usize) -> Result<u8, SqliteError> {
    bytes.get(at).copied().ok_or(SqliteError::Cells)
}

/// A varint at `at` in `bytes`: its value and the position after it. At most 9 bytes; the
/// ninth gives all 8 of its bits.
fn varint(bytes: &[u8], at: usize) -> Result<(u64, usize), SqliteError> {
    let mut value = 0u64;
    for i in 0..9usize {
        let pos = at.checked_add(i).ok_or(SqliteError::Varint)?;
        let b = *bytes.get(pos).ok_or(SqliteError::Varint)?;
        let next = pos.checked_add(1).ok_or(SqliteError::Varint)?;
        if i == 8 {
            return Ok((value.wrapping_shl(8) | u64::from(b), next));
        }
        value = value.wrapping_shl(7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Ok((value, next));
        }
    }
    Err(SqliteError::Varint)
}

impl<'a, S: Source + ?Sized> Db<'a, S> {
    /// Reads and checks the 100-byte header.
    fn open(src: &'a S) -> Result<Self, SqliteError> {
        let size = src.size();
        if size > MAX_FILE_BYTES {
            return Err(SqliteError::TooLarge);
        }
        if size < HEADER_BYTES as u64 {
            return Err(SqliteError::Length);
        }
        let mut header = [0u8; HEADER_BYTES];
        src.read_exact_at(&mut header, 0)
            .map_err(|_| SqliteError::Read)?;
        if !header.starts_with(MAGIC) {
            return Err(SqliteError::NotSqlite);
        }
        let page_size = match be_u16(&header, 16)? {
            1 => 65_536usize,
            n if n >= 512 && n.is_power_of_two() => usize::from(n),
            _ => return Err(SqliteError::PageSize),
        };
        // 1: rollback journal; 2: WAL. Anything higher is a format this reader doesn't know.
        if !matches!(byte(&header, 18)?, 1 | 2) || !matches!(byte(&header, 19)?, 1 | 2) {
            return Err(SqliteError::Version);
        }
        let usable = page_size
            .checked_sub(usize::from(byte(&header, 20)?))
            .filter(|u| *u >= MIN_USABLE)
            .ok_or(SqliteError::Reserved)?;
        if header.get(21..24) != Some([64u8, 32, 32].as_slice()) {
            return Err(SqliteError::PayloadFractions);
        }
        if be_u32(&header, 56)? != 1 {
            return Err(SqliteError::Encoding);
        }
        if !(1..=4).contains(&be_u32(&header, 44)?) {
            return Err(SqliteError::SchemaFormat);
        }
        let page_bytes = page_size as u64;
        if size.checked_rem(page_bytes) != Some(0) {
            return Err(SqliteError::Length);
        }
        let file_pages = size.checked_div(page_bytes).ok_or(SqliteError::Length)?;
        // The header's own page count is valid only when its version-valid-for number matches
        // the change counter; then it may be smaller than the file (SQLite ignores the tail),
        // never larger.
        let in_header = u64::from(be_u32(&header, 28)?);
        let valid = be_u32(&header, 92)? == be_u32(&header, 24)?;
        let pages = if valid && in_header != 0 {
            in_header
        } else {
            file_pages
        };
        if pages == 0 || pages > file_pages || pages > MAX_PAGES {
            return Err(SqliteError::Length);
        }
        let pages = u32::try_from(pages).map_err(|_| SqliteError::Length)?;
        let seen_len = usize::try_from(pages).map_err(|_| SqliteError::Length)?;
        Ok(Self {
            src,
            page_size,
            usable,
            pages,
            seen: vec![false; seen_len],
            freelist_trunk: be_u32(&header, 32)?,
            freelist_count: be_u32(&header, 36)?,
            payload_left: size,
        })
    }

    /// Marks page `no` as used, refusing one out of range or used already.
    fn claim(&mut self, no: u32) -> Result<(), SqliteError> {
        if no == 0 || no > self.pages {
            return Err(SqliteError::PageNumber);
        }
        let index = usize::try_from(no)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .ok_or(SqliteError::PageNumber)?;
        let seen = self.seen.get_mut(index).ok_or(SqliteError::PageNumber)?;
        if *seen {
            return Err(SqliteError::PageSeenTwice);
        }
        *seen = true;
        Ok(())
    }

    /// Reads page `no` (once only; see [`Self::claim`]), cut to its usable bytes.
    fn page(&mut self, no: u32) -> Result<Vec<u8>, SqliteError> {
        self.claim(no)?;
        let offset = u64::from(no)
            .checked_sub(1)
            .and_then(|n| n.checked_mul(self.page_size as u64))
            .ok_or(SqliteError::PageNumber)?;
        let mut buf = vec![0u8; self.page_size];
        self.src
            .read_exact_at(&mut buf, offset)
            .map_err(|_| SqliteError::Read)?;
        buf.truncate(self.usable);
        Ok(buf)
    }

    /// Walks the freelist's trunk pages and claims every page it lists, so no b-tree can use
    /// them, and checks the total against the header's count.
    fn check_freelist(&mut self) -> Result<(), SqliteError> {
        // Each trunk page holds its successor, a count, then 4-byte leaf page numbers.
        let max_leaves = (self.usable / 4).saturating_sub(2);
        let mut trunk = self.freelist_trunk;
        let mut total = 0u64;
        while trunk != 0 {
            let page = self.page(trunk).map_err(freelist_error)?;
            let next = be_u32(&page, 0)?;
            let leaves = usize::try_from(be_u32(&page, 4)?).map_err(|_| SqliteError::Freelist)?;
            if leaves > max_leaves {
                return Err(SqliteError::Freelist);
            }
            for i in 0..leaves {
                let at = i
                    .checked_mul(4)
                    .and_then(|o| o.checked_add(8))
                    .ok_or(SqliteError::Freelist)?;
                self.claim(be_u32(&page, at)?).map_err(freelist_error)?;
            }
            total = total
                .checked_add(1)
                .and_then(|t| t.checked_add(leaves as u64))
                .ok_or(SqliteError::Freelist)?;
            trunk = next;
        }
        if total != u64::from(self.freelist_count) {
            return Err(SqliteError::Freelist);
        }
        Ok(())
    }

    /// The `Packages` table's root page, from `sqlite_schema` (page 1).
    fn packages_root(&mut self) -> Result<u32, SqliteError> {
        let pages = self.pages;
        let mut roots = Vec::new();
        self.walk_table(1, &mut |payload: Vec<u8>| -> Result<(), SqliteError> {
            // type, name, tbl_name, rootpage, sql
            let row = record(&payload)?;
            let [kind, name, _, root, sql] = row.as_slice() else {
                return Err(SqliteError::Record);
            };
            let is_packages = *kind == Value::Text(b"table")
                && matches!(name, Value::Text(n) if n.eq_ignore_ascii_case(b"Packages"));
            if is_packages {
                // go-rpmdb reads `SELECT blob FROM Packages`: only rpm's own layout gives that
                // column in the place this reader takes it from.
                if !matches!(sql, Value::Text(sql) if is_rpm_packages_sql(sql)) {
                    return Err(SqliteError::PackagesSchema);
                }
                match root {
                    Value::Int(r) => {
                        let r = u32::try_from(*r).map_err(|_| SqliteError::PageNumber)?;
                        // Page 1 is the schema's own.
                        if r < 2 || r > pages {
                            return Err(SqliteError::PageNumber);
                        }
                        roots.push(r);
                    }
                    _ => return Err(SqliteError::Record),
                }
            }
            Ok(())
        })?;
        match roots.as_slice() {
            [] => Err(SqliteError::NoPackagesTable),
            [one] => Ok(*one),
            _ => Err(SqliteError::PackagesTables),
        }
    }

    /// Calls `each` with every row's payload of the table b-tree rooted at `root`, in rowid
    /// order. Iterative: a stack of pages still to visit, children pushed in reverse.
    fn walk_table<E: From<SqliteError>>(
        &mut self,
        root: u32,
        each: &mut impl FnMut(Vec<u8>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut stack: Vec<(u32, usize)> = vec![(root, 1)];
        let mut last_rowid: Option<i64> = None;
        while let Some((no, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                return Err(SqliteError::TooDeep.into());
            }
            let page = self.page(no)?;
            let page = Page::parse(&page, no)?;
            page.check_cells()?;
            match page.kind {
                INTERIOR_TABLE => {
                    let child_depth = depth.checked_add(1).ok_or(SqliteError::TooDeep)?;
                    let right = page.right.ok_or(SqliteError::PageType)?;
                    stack.push((right, child_depth));
                    let mut children = Vec::with_capacity(page.cells);
                    for i in 0..page.cells {
                        let at = page.cell(i)?;
                        let child = be_u32(page.bytes, at).map_err(|_| SqliteError::CellOutside)?;
                        // The key: checked to be a whole varint, not otherwise used.
                        let key_at = at.checked_add(4).ok_or(SqliteError::CellOutside)?;
                        varint(page.bytes, key_at)?;
                        children.push(child);
                    }
                    stack.extend(children.into_iter().rev().map(|c| (c, child_depth)));
                }
                _ => {
                    for i in 0..page.cells {
                        let at = page.cell(i)?;
                        let (size, at) = varint(page.bytes, at)?;
                        let (rowid, at) = varint(page.bytes, at)?;
                        let rowid = i64::from_be_bytes(rowid.to_be_bytes());
                        if last_rowid.is_some_and(|last| rowid <= last) {
                            return Err(SqliteError::RowOrder.into());
                        }
                        last_rowid = Some(rowid);
                        let payload = self.payload(page.bytes, at, size)?;
                        each(payload)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// A leaf cell's payload of `size` bytes, starting at `at` on `page`, with any overflow
    /// pages (section 1.6 of the format).
    fn payload(&mut self, page: &[u8], at: usize, size: u64) -> Result<Vec<u8>, SqliteError> {
        if size > MAX_RECORD_BYTES {
            return Err(SqliteError::RecordTooLarge);
        }
        self.payload_left = self
            .payload_left
            .checked_sub(size)
            .ok_or(SqliteError::PayloadBudget)?;
        let size = usize::try_from(size).map_err(|_| SqliteError::RecordTooLarge)?;
        let local = local_payload(self.usable, size)?;
        let local_end = at.checked_add(local).ok_or(SqliteError::CellOutside)?;
        let mut out = page
            .get(at..local_end)
            .ok_or(SqliteError::CellOutside)?
            .to_vec();
        if local == size {
            return Ok(out);
        }
        let mut next = be_u32(page, local_end).map_err(|_| SqliteError::CellOutside)?;
        let per_page = self.usable.checked_sub(4).ok_or(SqliteError::Overflow)?;
        let mut left = size.checked_sub(local).ok_or(SqliteError::Overflow)?;
        while left > 0 {
            if next == 0 {
                return Err(SqliteError::Overflow);
            }
            let overflow = self.page(next)?;
            next = be_u32(&overflow, 0)?;
            let take = left.min(per_page);
            let end = take.checked_add(4).ok_or(SqliteError::Overflow)?;
            out.extend_from_slice(overflow.get(4..end).ok_or(SqliteError::Overflow)?);
            left = left.checked_sub(take).ok_or(SqliteError::Overflow)?;
        }
        // SQLite ends every chain with 0.
        if next != 0 {
            return Err(SqliteError::Overflow);
        }
        Ok(out)
    }
}

fn freelist_error(e: SqliteError) -> SqliteError {
    match e {
        SqliteError::PageNumber | SqliteError::PageSeenTwice => SqliteError::Freelist,
        other => other,
    }
}

/// How much of a table leaf cell's payload of `size` bytes is on the page itself, for pages of
/// `usable` bytes (section 1.6: X = U-35, M = ((U-12)*32/255)-23, K = M+((P-M)%(U-4))).
fn local_payload(usable: usize, size: usize) -> Result<usize, SqliteError> {
    let x = usable.checked_sub(35).ok_or(SqliteError::Reserved)?;
    if size <= x {
        return Ok(size);
    }
    let m = usable
        .checked_sub(12)
        .and_then(|u| u.checked_mul(32))
        .map(|u| u / 255)
        .and_then(|u| u.checked_sub(23))
        .ok_or(SqliteError::Reserved)?;
    let k = size
        .checked_sub(m)
        .zip(usable.checked_sub(4))
        .and_then(|(over, per)| over.checked_rem(per))
        .and_then(|r| r.checked_add(m))
        .ok_or(SqliteError::Overflow)?;
    Ok(if k <= x { k } else { m })
}

/// A table b-tree page's header and cell pointers.
struct Page<'p> {
    bytes: &'p [u8],
    kind: u8,
    cells: usize,
    /// Where the cell pointer array starts.
    pointers: usize,
    /// Where the cell content area may start: after the pointer array.
    content: usize,
    /// An interior page's right-most child.
    right: Option<u32>,
}

impl<'p> Page<'p> {
    fn parse(bytes: &'p [u8], no: u32) -> Result<Self, SqliteError> {
        // Page 1 starts with the database header.
        let header = if no == 1 { HEADER_BYTES } else { 0 };
        let kind = byte(bytes, header)?;
        let (header_len, right) = match kind {
            LEAF_TABLE => (8usize, None),
            INTERIOR_TABLE => {
                let at = header.checked_add(8).ok_or(SqliteError::Cells)?;
                (12, Some(be_u32(bytes, at)?))
            }
            _ => return Err(SqliteError::PageType),
        };
        let cells_at = header.checked_add(3).ok_or(SqliteError::Cells)?;
        let cells = usize::from(be_u16(bytes, cells_at)?);
        if cells > MAX_CELLS {
            return Err(SqliteError::Cells);
        }
        let pointers = header.checked_add(header_len).ok_or(SqliteError::Cells)?;
        let content = cells
            .checked_mul(2)
            .and_then(|n| n.checked_add(pointers))
            .filter(|end| *end <= bytes.len())
            .ok_or(SqliteError::Cells)?;
        Ok(Self {
            bytes,
            kind,
            cells,
            pointers,
            content,
            right,
        })
    }

    /// Refuses a page whose cells' bytes overlap, or run past the page: each cell's extent from
    /// its own header (an interior cell's child and key; a leaf cell's sizes, its local payload
    /// and any overflow page number), sorted by start, each ending at or before the next one
    /// starts. Without this, many pointers to one cell, or to cells inside one another, would
    /// copy the same bytes many times.
    fn check_cells(&self) -> Result<(), SqliteError> {
        let mut extents = Vec::with_capacity(self.cells);
        for i in 0..self.cells {
            let start = self.cell(i)?;
            let end = if self.kind == INTERIOR_TABLE {
                let key_at = start.checked_add(4).ok_or(SqliteError::CellOutside)?;
                varint(self.bytes, key_at)?.1
            } else {
                let (size, at) = varint(self.bytes, start)?;
                let (_, at) = varint(self.bytes, at)?;
                if size > MAX_RECORD_BYTES {
                    return Err(SqliteError::RecordTooLarge);
                }
                let size = usize::try_from(size).map_err(|_| SqliteError::RecordTooLarge)?;
                let local = local_payload(self.bytes.len(), size)?;
                let overflow = if local < size { 4 } else { 0 };
                at.checked_add(local)
                    .and_then(|n| n.checked_add(overflow))
                    .ok_or(SqliteError::CellOutside)?
            };
            if end > self.bytes.len() {
                return Err(SqliteError::CellOutside);
            }
            extents.push((start, end));
        }
        extents.sort_unstable();
        if extents.windows(2).any(|w| matches!(w, [a, b] if a.1 > b.0)) {
            return Err(SqliteError::CellsOverlap);
        }
        Ok(())
    }

    /// Cell `i`'s offset, inside the cell content area.
    fn cell(&self, i: usize) -> Result<usize, SqliteError> {
        let at = i
            .checked_mul(2)
            .and_then(|o| o.checked_add(self.pointers))
            .ok_or(SqliteError::Cells)?;
        let offset = usize::from(be_u16(self.bytes, at)?);
        if offset < self.content || offset >= self.bytes.len() {
            return Err(SqliteError::CellOutside);
        }
        Ok(offset)
    }
}

/// One token of a `CREATE TABLE` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A bare word, upper-cased: a keyword or an unquoted name.
    Word(Vec<u8>),
    /// A quoted name (`'..'`, `".."`, `` `..` `` or `[..]`), its doubled quotes undone.
    Quoted(Vec<u8>),
    Open,
    Close,
    Comma,
}

/// The tokens of `sql`: words, quoted names and `(`, `)`, `,`, between ASCII whitespace.
/// `None` for anything else (a comment, an operator, a quote never closed).
fn tokens(sql: &[u8]) -> Option<Vec<Token>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(&b) = sql.get(at) {
        at = at.checked_add(1)?;
        match b {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0c => {}
            b'(' => out.push(Token::Open),
            b')' => out.push(Token::Close),
            b',' => out.push(Token::Comma),
            b'\'' | b'"' | b'`' | b'[' => {
                let close = if b == b'[' { b']' } else { b };
                let mut name = Vec::new();
                loop {
                    let c = *sql.get(at)?;
                    at = at.checked_add(1)?;
                    if c != close {
                        name.push(c);
                    } else if b != b'[' && sql.get(at) == Some(&close) {
                        // A doubled quote is one quote character.
                        name.push(c);
                        at = at.checked_add(1)?;
                    } else {
                        break;
                    }
                }
                out.push(Token::Quoted(name));
            }
            c if c.is_ascii_alphanumeric() || c == b'_' => {
                let mut word = vec![c.to_ascii_uppercase()];
                while let Some(&c) = sql
                    .get(at)
                    .filter(|c| c.is_ascii_alphanumeric() || **c == b'_')
                {
                    word.push(c.to_ascii_uppercase());
                    at = at.checked_add(1)?;
                }
                out.push(Token::Word(word));
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Whether `sql` creates rpm's `Packages` table, as rpm's SQLite backend writes it
/// (`CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)` in
/// every fixture): tolerant of case, whitespace and how names are quoted, strict about the
/// structure. The accepted grammar, keywords in any case, a name bare or quoted:
///
/// ```text
/// CREATE TABLE <Packages> ( <hnum> INTEGER PRIMARY KEY [AUTOINCREMENT] ,
///                           <blob> BLOB [NOT NULL] )
/// ```
///
/// So `hnum` is the rowid alias (stored as NULL) and `blob` the second column, which is what
/// the reader takes for `SELECT blob FROM Packages`. Anything else is refused: other or more
/// columns, another type or constraint, comments, anything after the `)`.
pub fn is_rpm_packages_sql(sql: &[u8]) -> bool {
    // Checked before anything is tokenized: the token list is then bounded too.
    if sql.len() > MAX_SCHEMA_SQL_BYTES {
        return false;
    }
    fn name(t: Option<&Token>, want: &[u8]) -> bool {
        match t {
            Some(Token::Word(w)) => w.eq_ignore_ascii_case(want),
            Some(Token::Quoted(q)) => q.eq_ignore_ascii_case(want),
            _ => false,
        }
    }
    fn word(t: Option<&Token>, want: &[u8]) -> bool {
        matches!(t, Some(Token::Word(w)) if w.as_slice() == want)
    }
    let Some(tokens) = tokens(sql) else {
        return false;
    };
    let mut t = tokens.iter().peekable();
    if !word(t.next(), b"CREATE") || !word(t.next(), b"TABLE") {
        return false;
    }
    if !name(t.next(), b"Packages") || t.next() != Some(&Token::Open) {
        return false;
    }
    if !name(t.next(), b"hnum") {
        return false;
    }
    for w in [b"INTEGER".as_slice(), b"PRIMARY", b"KEY"] {
        if !word(t.next(), w) {
            return false;
        }
    }
    if word(t.peek().copied(), b"AUTOINCREMENT") {
        t.next();
    }
    if t.next() != Some(&Token::Comma) || !name(t.next(), b"blob") || !word(t.next(), b"BLOB") {
        return false;
    }
    if word(t.peek().copied(), b"NOT") {
        t.next();
        if !word(t.next(), b"NULL") {
            return false;
        }
    }
    t.next() == Some(&Token::Close) && t.next().is_none()
}

/// A record's values (section 2.1): a header of serial types, then the body. The header and
/// body must take up the payload exactly.
fn record(payload: &[u8]) -> Result<Vec<Value<'_>>, SqliteError> {
    let bad = |_| SqliteError::Record;
    let (header_len, mut at) = varint(payload, 0).map_err(bad)?;
    let header_len = usize::try_from(header_len).map_err(|_| SqliteError::Record)?;
    if header_len < at || header_len > payload.len() {
        return Err(SqliteError::Record);
    }
    let mut types = Vec::new();
    while at < header_len {
        let (serial, next) = varint(payload, at).map_err(bad)?;
        types.push(serial);
        if types.len() > MAX_COLUMNS {
            return Err(SqliteError::Record);
        }
        at = next;
    }
    if at != header_len {
        return Err(SqliteError::Record);
    }
    let mut body = header_len;
    let mut values = Vec::with_capacity(types.len());
    for serial in types {
        let len = match serial {
            0 | 8 | 9 => 0usize,
            1..=4 => usize::try_from(serial).map_err(|_| SqliteError::Record)?,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return Err(SqliteError::Record),
            n => usize::try_from(n.checked_sub(12).ok_or(SqliteError::Record)? / 2)
                .map_err(|_| SqliteError::Record)?,
        };
        let end = body.checked_add(len).ok_or(SqliteError::Record)?;
        let bytes = payload.get(body..end).ok_or(SqliteError::Record)?;
        values.push(match serial {
            0 => Value::Null,
            1..=6 => Value::Int(int(bytes)),
            7 => Value::Float,
            8 => Value::Int(0),
            9 => Value::Int(1),
            n if n % 2 == 0 => Value::Blob(bytes),
            _ => Value::Text(bytes),
        });
        body = end;
    }
    if body != payload.len() {
        return Err(SqliteError::Record);
    }
    Ok(values)
}

/// A big-endian two's-complement integer of 1 to 8 bytes.
fn int(bytes: &[u8]) -> i64 {
    let negative = bytes.first().is_some_and(|b| b & 0x80 != 0);
    let mut full = [if negative { 0xff } else { 0 }; 8];
    for (to, from) in full.iter_mut().rev().zip(bytes.iter().rev()) {
        *to = *from;
    }
    i64::from_be_bytes(full)
}

#[cfg(test)]
mod tests;
