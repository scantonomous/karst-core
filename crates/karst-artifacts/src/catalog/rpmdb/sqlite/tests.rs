//! The SQLite reader on databases built here, page by page, to the file format
//! (<https://www.sqlite.org/fileformat2.html>), then broken in each way the reader must refuse.
//! The real databases are read in `rpmdb`'s tests.

// The reader's own lints are for hostile input; these tests build their input.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use super::*;

/// Small pages, so overflow chains and multi-page trees take little data.
const PS: usize = 512;
const SQL: &str =
    "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)";

enum V<'a> {
    Null,
    Int(i64),
    Blob(&'a [u8]),
    Text(&'a str),
    /// A serial type with no body (8, 9, 10, 11).
    Serial(u64),
}

/// SQLite's varint: 7 bits a byte, high bit set on all but the last; the ninth byte holds 8.
fn varint(v: u64) -> Vec<u8> {
    if v > 0x00ff_ffff_ffff_ffff {
        let mut out: Vec<u8> = (0..8)
            .map(|i| 0x80 | ((v >> (8 + 7 * (7 - i))) & 0x7f) as u8)
            .collect();
        out.push((v & 0xff) as u8);
        return out;
    }
    let mut groups = vec![(v & 0x7f) as u8];
    let mut rest = v >> 7;
    while rest > 0 {
        groups.push(0x80 | (rest & 0x7f) as u8);
        rest >>= 7;
    }
    groups.reverse();
    groups
}

fn record(values: &[V<'_>]) -> Vec<u8> {
    let mut types = Vec::new();
    let mut body = Vec::new();
    for v in values {
        match v {
            V::Null => types.extend(varint(0)),
            V::Int(i) => {
                types.extend(varint(6));
                body.extend(i.to_be_bytes());
            }
            V::Blob(b) => {
                types.extend(varint(12 + 2 * b.len() as u64));
                body.extend_from_slice(b);
            }
            V::Text(t) => {
                types.extend(varint(13 + 2 * t.len() as u64));
                body.extend_from_slice(t.as_bytes());
            }
            V::Serial(n) => types.extend(varint(*n)),
        }
    }
    // The header's length counts its own varint.
    let mut len = types.len() + 1;
    while varint(len as u64).len() + types.len() != len {
        len += 1;
    }
    let mut out = varint(len as u64);
    out.extend(types);
    out.extend(body);
    out
}

fn schema_row(name: &str, root: i64) -> Vec<u8> {
    record(&[
        V::Text("table"),
        V::Text(name),
        V::Text(name),
        V::Int(root),
        V::Text(SQL),
    ])
}

fn package_row(blob: &[u8]) -> Vec<u8> {
    record(&[V::Null, V::Blob(blob)])
}

/// A database under construction: `pages[0]` is page 1.
struct Db {
    pages: Vec<Vec<u8>>,
}

impl Db {
    fn new(count: usize) -> Self {
        let mut db = Self {
            pages: vec![vec![0u8; PS]; count],
        };
        let h = &mut db.pages[0];
        h[..16].copy_from_slice(MAGIC);
        h[16..18].copy_from_slice(&(PS as u16).to_be_bytes());
        h[18] = 1;
        h[19] = 1;
        h[21] = 64;
        h[22] = 32;
        h[23] = 32;
        h[24..28].copy_from_slice(&7u32.to_be_bytes());
        h[28..32].copy_from_slice(&(count as u32).to_be_bytes());
        h[44..48].copy_from_slice(&4u32.to_be_bytes());
        h[56..60].copy_from_slice(&1u32.to_be_bytes());
        h[92..96].copy_from_slice(&7u32.to_be_bytes());
        db
    }

    fn page(&mut self, no: u32) -> &mut Vec<u8> {
        &mut self.pages[no as usize - 1]
    }

    fn header_at(no: u32) -> usize {
        if no == 1 { 100 } else { 0 }
    }

    /// A leaf table page with these `(rowid, payload)` cells; a payload too long for the page
    /// spills into `overflow`'s pages, in order, the last one ending the chain.
    fn leaf(&mut self, no: u32, cells: &[(i64, Vec<u8>)], overflow: &[u32]) {
        let mut spill = overflow.iter().copied();
        let mut built = Vec::new();
        for (rowid, payload) in cells {
            let local = local_size(payload.len());
            let mut cell = varint(payload.len() as u64);
            cell.extend(varint(*rowid as u64));
            cell.extend_from_slice(&payload[..local]);
            if local < payload.len() {
                let chunks: Vec<&[u8]> = payload[local..].chunks(PS - 4).collect();
                let pages: Vec<u32> = (0..chunks.len()).filter_map(|_| spill.next()).collect();
                assert_eq!(pages.len(), chunks.len(), "overflow pages given");
                cell.extend(pages[0].to_be_bytes());
                for (i, chunk) in chunks.iter().enumerate() {
                    let next = pages.get(i + 1).copied().unwrap_or(0);
                    let page = self.page(pages[i]);
                    page[..4].copy_from_slice(&next.to_be_bytes());
                    page[4..4 + chunk.len()].copy_from_slice(chunk);
                }
            }
            built.push(cell);
        }
        self.cells(no, 0x0D, &built, None);
    }

    /// An interior table page: `(left child, key)` cells and the right-most child.
    fn interior(&mut self, no: u32, cells: &[(u32, i64)], right: u32) {
        let built: Vec<Vec<u8>> = cells
            .iter()
            .map(|(child, key)| {
                let mut cell = child.to_be_bytes().to_vec();
                cell.extend(varint(*key as u64));
                cell
            })
            .collect();
        self.cells(no, 0x05, &built, Some(right));
    }

    fn cells(&mut self, no: u32, kind: u8, cells: &[Vec<u8>], right: Option<u32>) {
        let h = Self::header_at(no);
        let page = self.page(no);
        page[h] = kind;
        page[h + 3..h + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
        let pointers = h + if right.is_some() { 12 } else { 8 };
        if let Some(right) = right {
            page[h + 8..h + 12].copy_from_slice(&right.to_be_bytes());
        }
        let mut end = PS;
        for (i, cell) in cells.iter().enumerate() {
            end -= cell.len();
            page[end..end + cell.len()].copy_from_slice(cell);
            page[pointers + 2 * i..pointers + 2 * i + 2]
                .copy_from_slice(&(end as u16).to_be_bytes());
        }
        page[h + 5..h + 7].copy_from_slice(&(end as u16).to_be_bytes());
    }

    fn bytes(&self) -> Vec<u8> {
        self.pages.concat()
    }
}

/// The format's local payload for a 512-byte page, written out independently of the reader's.
fn local_size(p: usize) -> usize {
    let u = PS;
    let x = u - 35;
    if p <= x {
        return p;
    }
    let m = (u - 12) * 32 / 255 - 23;
    let k = m + (p - m) % (u - 4);
    if k <= x { k } else { m }
}

/// Page 1 holding the schema with a `Packages` table rooted at page 2.
fn with_schema(count: usize) -> Db {
    let mut db = Db::new(count);
    db.leaf(1, &[(1, schema_row("Packages", 2))], &[]);
    db
}

/// A database whose `Packages` table is one leaf page of these blobs, rowids 1, 2, ...
fn simple(blobs: &[&[u8]]) -> Db {
    let mut db = with_schema(2);
    let cells: Vec<(i64, Vec<u8>)> = blobs
        .iter()
        .zip(1..)
        .map(|(b, rowid)| (rowid, package_row(b)))
        .collect();
    db.leaf(2, &cells, &[]);
    db
}

fn rows(bytes: &[u8]) -> Result<Vec<Vec<u8>>, SqliteError> {
    let mut out = Vec::new();
    read_packages(bytes, |b| {
        out.push(b.to_vec());
        Ok::<(), SqliteError>(())
    })?;
    Ok(out)
}

fn error(bytes: &[u8]) -> Option<SqliteError> {
    rows(bytes).err()
}

#[test]
fn reads_one_leaf() {
    let db = simple(&[b"one", b"two"]);
    assert_eq!(
        rows(&db.bytes()),
        Ok(vec![b"one".to_vec(), b"two".to_vec()])
    );
}

#[test]
fn an_empty_table_gives_no_rows() {
    let db = simple(&[]);
    assert_eq!(rows(&db.bytes()), Ok(vec![]));
}

#[test]
fn rows_come_in_rowid_order_across_an_interior_page() {
    let mut db = with_schema(5);
    db.interior(2, &[(3, 20)], 4);
    db.leaf(3, &[(10, package_row(b"a")), (20, package_row(b"b"))], &[]);
    db.leaf(4, &[(30, package_row(b"c")), (40, package_row(b"d"))], &[]);
    // Page 5 is unused: a page no tree reaches is never read.
    let got = rows(&db.bytes());
    assert_eq!(
        got,
        Ok(vec![
            b"a".to_vec(),
            b"b".to_vec(),
            b"c".to_vec(),
            b"d".to_vec()
        ])
    );
}

#[test]
fn a_payload_spills_into_an_overflow_chain() {
    let blob: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
    let mut db = with_schema(6);
    db.leaf(
        2,
        &[(1, package_row(&blob)), (2, package_row(b"x"))],
        &[3, 4, 5],
    );
    assert_eq!(rows(&db.bytes()), Ok(vec![blob, b"x".to_vec()]));
}

#[test]
fn a_wal_mode_header_reads_alike() {
    // Versions 2: WAL mode. The log beside the file is the caller's to check.
    let mut db = simple(&[b"one"]);
    db.page(1)[18] = 2;
    db.page(1)[19] = 2;
    assert_eq!(rows(&db.bytes()), Ok(vec![b"one".to_vec()]));
}

#[test]
fn the_packages_table_is_found_by_name_without_case_among_others() {
    let mut db = Db::new(3);
    db.leaf(
        1,
        &[
            (1, schema_row("Basenames", 3)),
            (2, schema_row("packages", 2)),
        ],
        &[],
    );
    db.leaf(2, &[(1, package_row(b"p"))], &[]);
    // The other table's page is never read, so it may hold anything.
    db.page(3)[0] = 0xff;
    assert_eq!(rows(&db.bytes()), Ok(vec![b"p".to_vec()]));
}

#[test]
fn truncated_files_are_refused() {
    let bytes = simple(&[b"one"]).bytes();
    for cut in [0, 15, 50, 99, 100, PS + 1, bytes.len() - 1] {
        assert_eq!(
            error(&bytes[..cut]),
            Some(SqliteError::Length),
            "cut at {cut}"
        );
    }
    // Shorter than the header's page count: three pages said, two there.
    let mut db = simple(&[b"one"]);
    db.page(1)[28..32].copy_from_slice(&3u32.to_be_bytes());
    assert_eq!(error(&db.bytes()), Some(SqliteError::Length));
    // A stale count (version-valid-for differs) is ignored: the file's length counts.
    db.page(1)[92..96].copy_from_slice(&6u32.to_be_bytes());
    assert_eq!(rows(&db.bytes()), Ok(vec![b"one".to_vec()]));
}

#[test]
fn a_wrong_page_size_is_refused() {
    for size in [0u16, 256, 1000, 513, 2] {
        let mut db = simple(&[b"one"]);
        db.page(1)[16..18].copy_from_slice(&size.to_be_bytes());
        assert_eq!(error(&db.bytes()), Some(SqliteError::PageSize), "{size}");
    }
    // A valid page size that doesn't divide the file.
    let mut db = simple(&[b"one"]);
    db.page(1)[16..18].copy_from_slice(&1024u16.to_be_bytes());
    db.pages.push(vec![0; PS]);
    db.pages.push(vec![0; PS]);
    let mut bytes = db.bytes();
    bytes.truncate(3 * PS);
    assert_eq!(error(&bytes), Some(SqliteError::Length));
}

#[test]
fn header_fields_outside_what_is_known_are_refused() {
    let cases: [(usize, &[u8], SqliteError); 7] = [
        (0, b"SQLite format 4\0", SqliteError::NotSqlite),
        (18, &[3], SqliteError::Version),
        (19, &[0], SqliteError::Version),
        (21, &[65], SqliteError::PayloadFractions),
        (20, &[40], SqliteError::Reserved),
        (56, &[0, 0, 0, 2], SqliteError::Encoding),
        (44, &[0, 0, 0, 5], SqliteError::SchemaFormat),
    ];
    for (at, bytes, want) in cases {
        let mut db = simple(&[b"one"]);
        db.page(1)[at..at + bytes.len()].copy_from_slice(bytes);
        assert_eq!(error(&db.bytes()), Some(want), "offset {at}");
    }
}

#[test]
fn a_file_over_the_cap_is_refused_before_reading() {
    struct Huge;
    impl Source for Huge {
        fn size(&self) -> u64 {
            MAX_FILE_BYTES + 512
        }
        fn read_exact_at(&self, _: &mut [u8], _: u64) -> io::Result<()> {
            Err(io::ErrorKind::Other.into())
        }
    }
    let got = read_packages(&Huge, |_| Ok::<(), SqliteError>(()));
    assert_eq!(got, Err(SqliteError::TooLarge));
}

#[test]
fn a_page_number_loop_is_refused() {
    // An interior page whose child is itself, and one whose child is the schema's page.
    for child in [2u32, 1] {
        let mut db = with_schema(3);
        db.interior(2, &[(child, 5)], 3);
        db.leaf(3, &[(6, package_row(b"x"))], &[]);
        assert_eq!(
            error(&db.bytes()),
            Some(SqliteError::PageSeenTwice),
            "child {child}"
        );
    }
    // Two interior cells naming the same leaf.
    let mut db = with_schema(4);
    db.interior(2, &[(3, 5), (3, 6)], 4);
    db.leaf(3, &[(1, package_row(b"x"))], &[]);
    db.leaf(4, &[(9, package_row(b"y"))], &[]);
    assert_eq!(error(&db.bytes()), Some(SqliteError::PageSeenTwice));
    // A child past the last page, and page 0.
    for child in [9u32, 0] {
        let mut db = with_schema(3);
        db.interior(2, &[(child, 5)], 3);
        db.leaf(3, &[(6, package_row(b"x"))], &[]);
        assert_eq!(error(&db.bytes()), Some(SqliteError::PageNumber));
    }
}

#[test]
fn an_overflow_chain_loop_is_refused() {
    let blob = vec![7u8; 1500];
    let build = || {
        let mut db = with_schema(6);
        db.leaf(2, &[(1, package_row(&blob))], &[3, 4, 5]);
        db
    };
    // The second overflow page points back at the first, and the first at itself.
    for (page, next) in [(4u32, 3u32), (3, 3)] {
        let mut db = build();
        db.page(page)[..4].copy_from_slice(&next.to_be_bytes());
        assert_eq!(error(&db.bytes()), Some(SqliteError::PageSeenTwice));
    }
    // Pointing at the table's own leaf, or the schema page.
    for next in [2u32, 1] {
        let mut db = build();
        db.page(3)[..4].copy_from_slice(&next.to_be_bytes());
        assert_eq!(error(&db.bytes()), Some(SqliteError::PageSeenTwice));
    }
    // Ending early, and running on past the payload.
    let mut db = build();
    db.page(4)[..4].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(error(&db.bytes()), Some(SqliteError::Overflow));
    let mut db = build();
    db.page(5)[..4].copy_from_slice(&6u32.to_be_bytes());
    assert_eq!(error(&db.bytes()), Some(SqliteError::Overflow));
}

#[test]
fn oversized_counts_are_refused() {
    // A cell count whose pointer array runs past the page.
    let mut db = simple(&[b"one"]);
    db.page(2)[3..5].copy_from_slice(&0xffffu16.to_be_bytes());
    assert_eq!(error(&db.bytes()), Some(SqliteError::Cells));
    let mut db = simple(&[b"one"]);
    db.page(2)[3..5].copy_from_slice(&253u16.to_be_bytes());
    assert_eq!(error(&db.bytes()), Some(SqliteError::Cells));

    // A payload size far past the record cap, in the cell's own varint.
    let mut db = with_schema(2);
    let mut cell = varint(MAX_RECORD_BYTES + 1);
    cell.extend(varint(1));
    cell.extend_from_slice(&[0; 8]);
    db.cells(2, 0x0D, &[cell], None);
    assert_eq!(error(&db.bytes()), Some(SqliteError::RecordTooLarge));

    // A size within the record cap but past the file's own size (3 pages, 1536 bytes): the
    // payloads may add up to no more than the file.
    let mut db = with_schema(3);
    let mut cell = varint(1_000_000);
    cell.extend(varint(1));
    cell.extend(vec![0; local_size(1_000_000)]);
    cell.extend(3u32.to_be_bytes());
    db.cells(2, 0x0D, &[cell], None);
    assert_eq!(error(&db.bytes()), Some(SqliteError::PayloadBudget));

    // A record with more columns than any table here has.
    let columns: Vec<V<'_>> = (0..=MAX_COLUMNS).map(|_| V::Null).collect();
    let mut db = with_schema(2);
    db.leaf(2, &[(1, record(&columns))], &[]);
    assert_eq!(error(&db.bytes()), Some(SqliteError::Record));
}

#[test]
fn a_deep_tree_is_refused_and_one_at_the_limit_read() {
    // Interior pages with no cells, each pointing right at the next; the last is a leaf.
    let tree = |depth: u32| {
        let mut db = with_schema(depth as usize + 1);
        for no in 2..=depth {
            db.interior(no, &[], no + 1);
        }
        db.leaf(depth + 1, &[(1, package_row(b"deep"))], &[]);
        db.bytes()
    };
    // The root is page 2 at depth 1, so the leaf is at depth `depth`.
    assert_eq!(rows(&tree(MAX_DEPTH as u32)), Ok(vec![b"deep".to_vec()]));
    assert_eq!(
        error(&tree(MAX_DEPTH as u32 + 1)),
        Some(SqliteError::TooDeep)
    );
    assert_eq!(error(&tree(200)), Some(SqliteError::TooDeep));
}

#[test]
fn the_freelist_must_add_up_and_stay_out_of_the_trees() {
    let freelist = |trunk: u32, leaves: &[u32], count: u32| {
        let mut db = simple(&[b"one"]);
        db.pages.push(vec![0; PS]);
        db.pages.push(vec![0; PS]);
        let n = db.pages.len() as u32;
        db.page(1)[28..32].copy_from_slice(&n.to_be_bytes());
        db.page(1)[32..36].copy_from_slice(&trunk.to_be_bytes());
        db.page(1)[36..40].copy_from_slice(&count.to_be_bytes());
        if trunk == 3 {
            let page = db.page(3);
            page[4..8].copy_from_slice(&(leaves.len() as u32).to_be_bytes());
            for (i, leaf) in leaves.iter().enumerate() {
                page[8 + 4 * i..12 + 4 * i].copy_from_slice(&leaf.to_be_bytes());
            }
        }
        db.bytes()
    };
    // Page 3 a trunk listing page 4: two free pages, as the header says.
    assert_eq!(rows(&freelist(3, &[4], 2)), Ok(vec![b"one".to_vec()]));
    // The count disagrees; a count with no trunk.
    assert_eq!(error(&freelist(3, &[4], 3)), Some(SqliteError::Freelist));
    assert_eq!(error(&freelist(0, &[], 1)), Some(SqliteError::Freelist));
    // A leaf listed twice, the trunk listing itself, a page past the end.
    assert_eq!(error(&freelist(3, &[4, 4], 3)), Some(SqliteError::Freelist));
    assert_eq!(error(&freelist(3, &[3], 2)), Some(SqliteError::Freelist));
    assert_eq!(error(&freelist(3, &[9], 2)), Some(SqliteError::Freelist));
    // A free page the table also uses: the table's leaf.
    assert_eq!(
        error(&freelist(3, &[2], 2)),
        Some(SqliteError::PageSeenTwice)
    );
}

#[test]
fn the_packages_table_must_exist_once() {
    let mut db = Db::new(2);
    db.leaf(1, &[(1, schema_row("Other", 2))], &[]);
    db.leaf(2, &[], &[]);
    assert_eq!(error(&db.bytes()), Some(SqliteError::NoPackagesTable));

    let mut db = Db::new(3);
    db.leaf(
        1,
        &[
            (1, schema_row("Packages", 2)),
            (2, schema_row("Packages", 3)),
        ],
        &[],
    );
    db.leaf(2, &[], &[]);
    db.leaf(3, &[], &[]);
    assert_eq!(error(&db.bytes()), Some(SqliteError::PackagesTables));

    // A root page of 1 (the schema's own) or past the end.
    for root in [1, 3, -1] {
        let mut db = Db::new(2);
        db.leaf(1, &[(1, schema_row("Packages", root))], &[]);
        db.leaf(2, &[], &[]);
        assert_eq!(error(&db.bytes()), Some(SqliteError::PageNumber), "{root}");
    }
}

#[test]
fn rows_must_be_a_null_rowid_and_a_blob() {
    let shapes = [
        record(&[V::Int(1), V::Blob(b"x")]),
        record(&[V::Null, V::Text("x")]),
        record(&[V::Null]),
        record(&[V::Null, V::Blob(b"x"), V::Null]),
    ];
    for shape in shapes {
        let mut db = with_schema(2);
        db.leaf(2, &[(1, shape)], &[]);
        assert_eq!(error(&db.bytes()), Some(SqliteError::PackagesRow));
    }
}

#[test]
fn rowids_must_increase() {
    for second in [1, 0, -5] {
        let mut db = with_schema(2);
        db.leaf(
            2,
            &[(1, package_row(b"a")), (second, package_row(b"b"))],
            &[],
        );
        assert_eq!(error(&db.bytes()), Some(SqliteError::RowOrder), "{second}");
    }
    // Across leaves too.
    let mut db = with_schema(4);
    db.interior(2, &[(3, 20)], 4);
    db.leaf(3, &[(10, package_row(b"a")), (20, package_row(b"b"))], &[]);
    db.leaf(4, &[(15, package_row(b"c"))], &[]);
    assert_eq!(error(&db.bytes()), Some(SqliteError::RowOrder));
}

#[test]
fn malformed_records_are_refused() {
    let bad = [
        // Serial types 10 and 11 are reserved.
        record(&[V::Null, V::Serial(10)]),
        record(&[V::Null, V::Serial(11)]),
        // A header longer than the record.
        vec![50, 0, 14],
        // A body shorter than its types say, and longer.
        {
            let mut r = record(&[V::Null, V::Blob(b"abcd")]);
            r.pop();
            r
        },
        {
            let mut r = record(&[V::Null, V::Blob(b"abcd")]);
            r.push(0);
            r
        },
    ];
    for payload in bad {
        let mut db = with_schema(2);
        db.leaf(2, &[(1, payload.clone())], &[]);
        assert_eq!(error(&db.bytes()), Some(SqliteError::Record), "{payload:?}");
    }
}

#[test]
fn cells_must_lie_in_the_content_area() {
    // A pointer into the pointer array itself, and one past the page.
    for at in [8u16, PS as u16] {
        let mut db = simple(&[b"one"]);
        db.page(2)[8..10].copy_from_slice(&at.to_be_bytes());
        assert_eq!(error(&db.bytes()), Some(SqliteError::CellOutside), "{at}");
    }
    // A page of another type where a table page must be: an index leaf.
    let mut db = simple(&[b"one"]);
    db.page(2)[0] = 0x0A;
    assert_eq!(error(&db.bytes()), Some(SqliteError::PageType));
}

#[test]
fn varints_and_integers_decode_as_the_format_says() {
    for v in [0u64, 1, 0x7f, 0x80, 0x3fff, 0x4000, 1 << 56, u64::MAX] {
        let bytes = varint(v);
        assert_eq!(super::varint(&bytes, 0), Ok((v, bytes.len())), "{v}");
    }
    assert_eq!(super::varint(&[0x80, 0x80], 0), Err(SqliteError::Varint));
    assert_eq!(int(&[0xff]), -1);
    assert_eq!(int(&[0x01, 0x00]), 256);
    assert_eq!(int(&[0x80, 0, 0, 0, 0, 0]), -(1 << 47));
    assert_eq!(int(&i64::MIN.to_be_bytes()), i64::MIN);
}

#[test]
fn local_payload_follows_the_format() {
    // 4096-byte pages: X = 4061, M = 489.
    assert_eq!(local_payload(4096, 4061), Ok(4061));
    assert_eq!(local_payload(4096, 4062), Ok(489));
    assert_eq!(local_payload(4096, 489 + 4092 + 100), Ok(589));
    for p in [0, 1, 477, 478, 1000, 1500, 100_000] {
        assert_eq!(local_payload(PS, p), Ok(local_size(p)), "{p}");
    }
}

#[test]
fn cells_whose_bytes_overlap_are_refused() {
    // The second pointer one byte into the first cell, or equal to it.
    for shift in [1u16, 0] {
        let mut db = simple(&[b"one", b"two"]);
        let first = u16::from_be_bytes([db.page(2)[8], db.page(2)[9]]);
        db.page(2)[10..12].copy_from_slice(&(first + shift).to_be_bytes());
        assert_eq!(
            error(&db.bytes()),
            Some(SqliteError::CellsOverlap),
            "{shift}"
        );
    }
    // Many pointers to one cell, which would copy its payload once each.
    let mut db = simple(&[b"one"]);
    let first = u16::from_be_bytes([db.page(2)[8], db.page(2)[9]]);
    let count = 200u16;
    db.page(2)[3..5].copy_from_slice(&count.to_be_bytes());
    for i in 0..usize::from(count) {
        db.page(2)[8 + 2 * i..10 + 2 * i].copy_from_slice(&first.to_be_bytes());
    }
    assert_eq!(error(&db.bytes()), Some(SqliteError::CellsOverlap));
    // A cell (the last 8 bytes of the page) whose payload size says it runs past the page.
    let mut db = simple(&[b"one"]);
    db.page(2)[PS - 8] = 0x7f;
    assert_eq!(error(&db.bytes()), Some(SqliteError::CellOutside));
}

#[test]
fn only_rpm_s_packages_table_is_read() {
    // A table whose second column isn't `blob`: go-rpmdb's `SELECT blob FROM Packages` fails
    // on it, so this reader refuses it too, rows and all.
    let mut db = Db::new(2);
    let renamed =
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,payload BLOB NOT NULL)";
    db.leaf(
        1,
        &[(
            1,
            record(&[
                V::Text("table"),
                V::Text("Packages"),
                V::Text("Packages"),
                V::Int(2),
                V::Text(renamed),
            ]),
        )],
        &[],
    );
    db.leaf(2, &[(1, package_row(b"header"))], &[]);
    assert_eq!(error(&db.bytes()), Some(SqliteError::PackagesSchema));
    // A NULL in place of the SQL.
    let mut db = Db::new(2);
    db.leaf(
        1,
        &[(
            1,
            record(&[
                V::Text("table"),
                V::Text("Packages"),
                V::Text("Packages"),
                V::Int(2),
                V::Null,
            ]),
        )],
        &[],
    );
    db.leaf(2, &[], &[]);
    assert_eq!(error(&db.bytes()), Some(SqliteError::PackagesSchema));
}

#[test]
fn rpm_s_create_table_is_parsed_tolerantly_for_spelling_and_strictly_for_structure() {
    let accepted = [
        // As rpm writes it, in every fixture.
        SQL,
        "create table Packages(hnum integer primary key autoincrement, blob blob not null)",
        "CREATE TABLE \"Packages\" (\n  \"hnum\" INTEGER PRIMARY KEY,\n  `blob` BLOB\n)",
        "CREATE TABLE [packages] ( [HNUM] INTEGER PRIMARY KEY , 'blob' BLOB NOT NULL )\t",
    ];
    for sql in accepted {
        assert!(is_rpm_packages_sql(sql.as_bytes()), "{sql}");
    }
    let refused = [
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,payload BLOB NOT NULL)",
        "CREATE TABLE 'Packages' (blob BLOB NOT NULL,hnum INTEGER PRIMARY KEY)",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY,blob BLOB NOT NULL,extra BLOB)",
        "CREATE TABLE 'Packages' (hnum INTEGER,blob BLOB NOT NULL)",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY DESC,blob BLOB NOT NULL)",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY,blob TEXT NOT NULL)",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY,blob BLOB NOT)",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY,blob BLOB) WITHOUT ROWID",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY,blob BLOB) -- note",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY,/* x */blob BLOB)",
        "CREATE TABLE 'Other' (hnum INTEGER PRIMARY KEY,blob BLOB)",
        "CREATE TABLE 'Packages (hnum INTEGER PRIMARY KEY,blob BLOB)",
        "CREATE VIEW 'Packages' (hnum INTEGER PRIMARY KEY,blob BLOB)",
        "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY,blob BLOB",
        "",
    ];
    for sql in refused {
        assert!(!is_rpm_packages_sql(sql.as_bytes()), "{sql}");
    }
}

#[test]
fn schema_sql_past_its_cap_is_refused_before_it_is_tokenized() {
    // 60 MiB of `(` would be 60 million tokens; it is refused on its length alone.
    assert!(!is_rpm_packages_sql(&vec![b'('; 60 * 1024 * 1024]));
    // rpm's own text padded to the cap is read, a byte more is not.
    let padded = |len: usize| {
        let mut sql = SQL.as_bytes().to_vec();
        sql.resize(len, b' ');
        sql
    };
    assert!(is_rpm_packages_sql(&padded(MAX_SCHEMA_SQL_BYTES)));
    assert!(!is_rpm_packages_sql(&padded(MAX_SCHEMA_SQL_BYTES + 1)));
}
