//! Extraction tests. Every fixture is built here, in code: tar streams, gzip members and zips.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};
use karst_base::artifact::{BlobId, FileKind, FileSource, FilesStatus};

use super::*;
use crate::cache::{BlobCache, purge};
use crate::test_dir::TestDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Result2<T> = Result<T, Box<dyn std::error::Error>>;

// ---- fixtures --------------------------------------------------------------------------------

/// A cache in a fresh test directory. The fields drop in declaration order: the cache, then
/// the directory, removed with everything in it, failing tests too.
struct TestCache {
    cache: BlobCache,
    _dir: TestDir,
}

impl std::ops::Deref for TestCache {
    type Target = BlobCache;

    fn deref(&self) -> &BlobCache {
        &self.cache
    }
}

fn cache(name: &str) -> Result2<TestCache> {
    let dir = TestDir::new(&format!("extract-{name}"))?;
    Ok(TestCache {
        cache: BlobCache::new(dir.path())?,
        _dir: dir,
    })
}

/// Stores `bytes` as a blob, as a download does.
fn put(cache: &BlobCache, bytes: &[u8]) -> Result2<Sha256Digest> {
    let digest = Sha256Digest::of(bytes);
    let mut pending = cache.begin(digest)?;
    pending.write_all(bytes)?;
    pending.commit()?;
    Ok(digest)
}

fn manifest(name: &str) -> Sha256Digest {
    Sha256Digest::of(format!("manifest {name}").as_bytes())
}

fn gzip(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    encoder.finish()
}

fn put_field(field: &mut [u8], value: &[u8]) {
    let n = value.len().min(field.len());
    field[..n].copy_from_slice(&value[..n]);
}

/// A tar stream, built header by header.
#[derive(Default)]
struct Tar(Vec<u8>);

impl Tar {
    fn header(&mut self, name: &[u8], typeflag: u8, size: u64, mode: u32, link: &[u8]) {
        self.header_with_prefix(name, b"", typeflag, size, mode, link);
    }

    fn header_with_prefix(
        &mut self,
        name: &[u8],
        prefix: &[u8],
        typeflag: u8,
        size: u64,
        mode: u32,
        link: &[u8],
    ) {
        let mut h = [0u8; 512];
        put_field(&mut h[0..100], name);
        put_field(&mut h[100..108], format!("{mode:07o}").as_bytes());
        put_field(&mut h[108..116], b"0000000");
        put_field(&mut h[116..124], b"0000000");
        put_field(&mut h[124..136], format!("{size:011o}").as_bytes());
        put_field(&mut h[136..148], b"00000000000");
        h[156] = typeflag;
        put_field(&mut h[157..257], link);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        put_field(&mut h[345..500], prefix);
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        put_field(&mut h[148..156], format!("{sum:06o}\0 ").as_bytes());
        self.0.extend_from_slice(&h);
    }

    fn data(&mut self, content: &[u8]) {
        self.0.extend_from_slice(content);
        let pad = (512 - content.len() % 512) % 512;
        self.0.extend(std::iter::repeat_n(0u8, pad));
    }

    fn file(self, name: &str, content: &[u8]) -> Self {
        self.file_mode(name, content, 0o644)
    }

    fn file_mode(mut self, name: &str, content: &[u8], mode: u32) -> Self {
        self.header(name.as_bytes(), b'0', content.len() as u64, mode, b"");
        self.data(content);
        self
    }

    fn special(mut self, name: &str, typeflag: u8, link: &str) -> Self {
        self.header(name.as_bytes(), typeflag, 0, 0o777, link.as_bytes());
        self
    }

    fn symlink(self, name: &str, target: &str) -> Self {
        self.special(name, b'2', target)
    }

    fn hard_link(self, name: &str, target: &str) -> Self {
        self.special(name, b'1', target)
    }

    fn pax_file(mut self, name: &str, content: &[u8]) -> Self {
        let body = format!("path={name}\n");
        // The length counts itself.
        let mut len = body.len() + 2;
        while len.to_string().len() + 1 + body.len() != len {
            len += 1;
        }
        let record = format!("{len} {body}");
        self.header(b"PaxHeader", b'x', record.len() as u64, 0o644, b"");
        self.data(record.as_bytes());
        self.header(b"truncated-name", b'0', content.len() as u64, 0o644, b"");
        self.data(content);
        self
    }

    /// An entry of type `typeflag` whose name (and link target, if any) come from a PAX header,
    /// with no content.
    fn pax_entry(&mut self, name: &str, typeflag: u8, link: &str) {
        let mut body = String::new();
        for (key, value) in [("path", name), ("linkpath", link)] {
            if value.is_empty() {
                continue;
            }
            let field = format!("{key}={value}\n");
            let mut len = field.len() + 2;
            while len.to_string().len() + 1 + field.len() != len {
                len += 1;
            }
            body.push_str(&format!("{len} {field}"));
        }
        self.header(b"PaxHeader", b'x', body.len() as u64, 0o644, b"");
        self.data(body.as_bytes());
        self.header(b"truncated-name", typeflag, 0, 0o644, b"");
    }

    fn gnu_long_file(mut self, name: &str, content: &[u8]) -> Self {
        let mut long = name.as_bytes().to_vec();
        long.push(0);
        self.header(b"././@LongLink", b'L', long.len() as u64, 0o644, b"");
        self.data(&long);
        self.header(b"truncated-name", b'0', content.len() as u64, 0o644, b"");
        self.data(content);
        self
    }

    fn prefixed_file(mut self, prefix: &str, name: &str, content: &[u8]) -> Self {
        self.header_with_prefix(
            name.as_bytes(),
            prefix.as_bytes(),
            b'0',
            content.len() as u64,
            0o644,
            b"",
        );
        self.data(content);
        self
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend([0u8; 1024]);
        self.0
    }
}

struct ZipEntry {
    name: Vec<u8>,
    crc: u32,
    compressed: u32,
    size: u32,
    method: u16,
    mode: u32,
    offset: u32,
    /// Written to the central record as a zip64 extra field, the classic offset set to its
    /// sentinel.
    zip64_offset: Option<u64>,
}

/// A zip, built entry by entry.
#[derive(Default)]
struct Zip {
    out: Vec<u8>,
    entries: Vec<ZipEntry>,
}

const REGULAR: u32 = 0o100_644;

impl Zip {
    fn add(self, name: &str, content: &[u8]) -> io::Result<Self> {
        self.add_with(name, content, REGULAR, true, false)
    }

    fn add_with(
        mut self,
        name: &str,
        content: &[u8],
        mode: u32,
        deflate: bool,
        bad_crc: bool,
    ) -> io::Result<Self> {
        let mut crc = flate2::Crc::new();
        crc.update(content);
        let crc = if bad_crc { crc.sum() ^ 1 } else { crc.sum() };
        let data = if deflate {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(content)?;
            encoder.finish()?
        } else {
            content.to_vec()
        };
        let entry = ZipEntry {
            name: name.as_bytes().to_vec(),
            crc,
            compressed: data.len() as u32,
            size: content.len() as u32,
            method: if deflate { 8 } else { 0 },
            mode,
            offset: self.out.len() as u32,
            zip64_offset: None,
        };
        let out = &mut self.out;
        out.extend(0x0403_4b50u32.to_le_bytes());
        out.extend(20u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(entry.method.to_le_bytes());
        out.extend([0u8; 4]); // time, date
        out.extend(entry.crc.to_le_bytes());
        out.extend(entry.compressed.to_le_bytes());
        out.extend(entry.size.to_le_bytes());
        out.extend((entry.name.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(&entry.name);
        out.extend(&data);
        self.entries.push(entry);
        Ok(self)
    }

    /// Another central record for the previous entry's data: the overlapping-files bomb.
    fn alias(mut self, name: &str) -> Self {
        if let Some(last) = self.entries.last() {
            let alias = ZipEntry {
                name: name.as_bytes().to_vec(),
                ..*last
            };
            self.entries.push(alias);
        }
        self
    }

    /// The previous entry's central record gives its local header offset as `offset`, in a
    /// zip64 extra field.
    fn zip64_offset(mut self, offset: u64) -> Self {
        if let Some(last) = self.entries.last_mut() {
            last.zip64_offset = Some(offset);
        }
        self
    }

    fn central(&mut self) -> (u64, u64) {
        let start = self.out.len() as u64;
        for e in &self.entries {
            let extra: Vec<u8> = e.zip64_offset.map_or_else(Vec::new, |offset| {
                let mut field = 1u16.to_le_bytes().to_vec();
                field.extend(8u16.to_le_bytes());
                field.extend(offset.to_le_bytes());
                field
            });
            let out = &mut self.out;
            out.extend(0x0201_4b50u32.to_le_bytes());
            out.extend(((3u16 << 8) | 20).to_le_bytes());
            out.extend(20u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(e.method.to_le_bytes());
            out.extend([0u8; 4]);
            out.extend(e.crc.to_le_bytes());
            out.extend(e.compressed.to_le_bytes());
            out.extend(e.size.to_le_bytes());
            out.extend((e.name.len() as u16).to_le_bytes());
            out.extend((extra.len() as u16).to_le_bytes());
            out.extend([0u8; 6]); // comment, disk, internal attributes
            out.extend((e.mode << 16).to_le_bytes());
            let offset = if e.zip64_offset.is_some() {
                0xffff_ffff
            } else {
                e.offset
            };
            out.extend(offset.to_le_bytes());
            out.extend(&e.name);
            out.extend(&extra);
        }
        (start, self.out.len() as u64 - start)
    }

    fn finish(mut self) -> Vec<u8> {
        let (start, size) = self.central();
        let count = self.entries.len() as u16;
        let out = &mut self.out;
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend(count.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend((size as u32).to_le_bytes());
        out.extend((start as u32).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        self.out
    }

    /// With a zip64 end record and locator, the classic end record pointing at them.
    fn finish_zip64(mut self) -> Vec<u8> {
        let (start, size) = self.central();
        let count = self.entries.len() as u64;
        let record = self.out.len() as u64;
        let out = &mut self.out;
        out.extend(0x0606_4b50u32.to_le_bytes());
        out.extend(44u64.to_le_bytes());
        out.extend(45u16.to_le_bytes());
        out.extend(45u16.to_le_bytes());
        out.extend([0u8; 8]); // disks
        out.extend(count.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend(0x0706_4b50u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(record.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend(0xffffu16.to_le_bytes());
        out.extend(0xffffu16.to_le_bytes());
        out.extend(0xffff_ffffu32.to_le_bytes());
        out.extend(0xffff_ffffu32.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        self.out
    }
}

fn paths(extracted: &Extracted) -> Vec<String> {
    extracted
        .map()
        .entries
        .iter()
        .map(|e| String::from_utf8_lossy(&e.path).into_owned())
        .collect()
}

fn entry<'a>(extracted: &'a Extracted, path: &str) -> Option<&'a MapEntry> {
    extracted
        .map()
        .entries
        .iter()
        .find(|e| e.path == path.as_bytes())
}

fn blob_of(extracted: &Extracted, path: &str) -> Option<BlobId> {
    match entry(extracted, path).map(|e| &e.kind) {
        Some(FileKind::Regular { blob }) => *blob,
        _ => None,
    }
}

fn reason(extracted: &Extracted) -> String {
    match &extracted.map().status {
        FilesStatus::Complete => String::new(),
        FilesStatus::Partial { reason } | FilesStatus::Unavailable { reason } => reason.clone(),
    }
}

fn image(cache: &BlobCache, name: &str, layers: &[Vec<u8>], limits: &Limits) -> Result2<Extracted> {
    let digests = layers
        .iter()
        .map(|l| put(cache, l))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(extract_image(cache, &manifest(name), &digests, limits)?)
}

fn read(root: &Path, path: &str) -> io::Result<Vec<u8>> {
    fs::read(root.join(path))
}

// ---- safety rules ----------------------------------------------------------------------------

#[test]
fn path_traversal_is_refused() -> TestResult {
    let cache = cache("traversal")?;
    let tar = Tar::default()
        .file("../evil", b"x")
        .file("a/../../b", b"x")
        .file("/abs", b"x")
        .file("./ok//file", b"ok")
        .finish();
    let ex = image(&cache, "traversal", &[gzip(&tar)?], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["ok/file"]);
    let why = reason(&ex);
    assert!(why.contains("absolute paths: 1"), "{why}");
    assert!(why.contains("`..` in their paths: 2"), "{why}");
    let outside = ex.root().parent().ok_or("no parent")?;
    assert!(!outside.join("evil").exists());
    assert!(!outside.join("b").exists());
    assert_eq!(read(ex.root(), "ok/file")?, b"ok");
    Ok(())
}

#[test]
fn symlinks_are_recorded_and_resolved_only_inside_the_root() -> TestResult {
    let cache = cache("symlinks")?;
    let tar = Tar::default()
        .symlink("abs", "/etc")
        .symlink("up", "../../../../..")
        .file("abs/passwd", b"inside")
        .file("up/escaped", b"inside too")
        .symlink("loop", "loop")
        .file("loop/z", b"never")
        .finish();
    let ex = image(&cache, "symlinks", &[tar], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["abs", "escaped", "etc/passwd", "loop", "up"]);
    assert_eq!(
        entry(&ex, "abs").map(|e| &e.kind),
        Some(&FileKind::Symlink {
            target: b"/etc".to_vec()
        })
    );
    // Written through the links, but inside the root.
    assert_eq!(read(ex.root(), "etc/passwd")?, b"inside");
    assert_eq!(read(ex.root(), "escaped")?, b"inside too");
    assert!(
        fs::symlink_metadata(ex.root().join("abs"))?
            .file_type()
            .is_symlink()
    );
    let outside = ex.root().parent().ok_or("no parent")?;
    assert!(!outside.join("escaped").exists());
    assert!(reason(&ex).contains("too many symlinks: 1"));
    Ok(())
}

#[test]
fn hard_links_must_name_a_regular_file_inside_the_archive() -> TestResult {
    let cache = cache("hardlinks")?;
    let tar = Tar::default()
        .file("real", b"content")
        .hard_link("h1", "../../etc/passwd")
        .hard_link("h2", "/etc/passwd")
        .hard_link("h3", "missing")
        .symlink("s", "/etc/passwd")
        .hard_link("h4", "s")
        .hard_link("h5", "./real")
        .finish();
    let ex = image(&cache, "hardlinks", &[tar], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["h5", "real", "s"]);
    assert_eq!(blob_of(&ex, "h5"), Some(BlobId::of_contents(b"content")));
    assert_eq!(read(ex.root(), "h5")?, b"content");
    let why = reason(&ex);
    assert!(why.contains("hard links to something"), "{why}");
    assert!(why.contains(": 4"), "{why}");
    Ok(())
}

#[test]
fn setuid_is_dropped_devices_dropped_and_fifos_listed() -> TestResult {
    let cache = cache("modes")?;
    let tar = Tar::default()
        .file_mode("bin/su", b"elf", 0o4755)
        .file_mode("bin/wall", b"elf", 0o2755)
        .special("dev/null", b'3', "")
        .special("dev/sda", b'4', "")
        .special("run/fifo", b'6', "")
        .finish();
    let ex = image(&cache, "modes", &[tar], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["bin/su", "bin/wall", "run/fifo"]);
    assert_eq!(entry(&ex, "bin/su").map(|e| e.mode), Some(0o755));
    assert_eq!(entry(&ex, "bin/wall").map(|e| e.mode), Some(0o755));
    assert_eq!(
        entry(&ex, "run/fifo").map(|e| &e.kind),
        Some(&FileKind::Other)
    );
    assert!(!ex.root().join("run/fifo").exists());
    assert_eq!(ex.map().status, FilesStatus::Complete);
    // The store accepts what extraction produces.
    let files = ex.image_files().files;
    assert!(files.iter().all(|f| f.mode & 0o6000 == 0));
    Ok(())
}

// ---- bombs -----------------------------------------------------------------------------------

#[test]
fn a_tar_bomb_stops_at_the_decompressed_size_cap() -> TestResult {
    let cache = cache("tar-size")?;
    let first = Tar::default().file("small", b"kept").finish();
    let bomb = Tar::default()
        .file("zeros", &vec![0u8; 4 * 1024 * 1024])
        .finish();
    let limits = Limits {
        max_total_bytes: 1024 * 1024,
        ..Limits::IMAGE
    };
    let ex = image(&cache, "tar-size", &[gzip(&first)?, gzip(&bomb)?], &limits)?;
    assert_eq!(paths(&ex), ["small"]);
    assert!(reason(&ex).contains("total-size cap"), "{}", reason(&ex));
    assert_eq!(ex.map().diff_ids.get(1), Some(&None));
    assert!(!ex.root().join("zeros").exists());
    Ok(())
}

#[test]
fn a_tar_bomb_stops_at_the_file_count_cap() -> TestResult {
    let cache = cache("tar-count")?;
    let first = Tar::default().file("a", b"1").file("b", b"2").finish();
    let mut bomb = Tar::default();
    for i in 0..50 {
        bomb = bomb.file(&format!("f{i}"), b"");
    }
    let limits = Limits {
        max_files: 10,
        ..Limits::IMAGE
    };
    let ex = image(&cache, "tar-count", &[first, bomb.finish()], &limits)?;
    // The layer that hit the cap contributes nothing.
    assert_eq!(paths(&ex), ["a", "b"]);
    assert!(reason(&ex).contains("file-count cap"));
    Ok(())
}

#[test]
fn a_zip_bomb_stops_at_the_decompressed_size_cap() -> TestResult {
    let cache = cache("zip-size")?;
    let zip = Zip::default()
        .add("small", b"kept")?
        .add("zeros", &vec![0u8; 4 * 1024 * 1024])?
        .finish();
    let digest = put(&cache, &zip)?;
    let limits = Limits {
        max_total_bytes: 1024 * 1024,
        ..Limits::LAMBDA
    };
    let ex = extract_zip(&cache, &digest, &limits)?;
    assert_eq!(paths(&ex), ["small"]);
    assert!(reason(&ex).contains("total-size cap"));
    assert!(!ex.root().join("zeros").exists());
    Ok(())
}

#[test]
fn a_zip_bomb_stops_at_the_file_count_cap() -> TestResult {
    let cache = cache("zip-count")?;
    let mut zip = Zip::default();
    for i in 0..50 {
        zip = zip.add(&format!("f{i:02}"), b"x")?;
    }
    let digest = put(&cache, &zip.finish())?;
    let limits = Limits {
        max_files: 10,
        ..Limits::LAMBDA
    };
    let ex = extract_zip(&cache, &digest, &limits)?;
    assert_eq!(ex.map().entries.len(), 10);
    assert!(reason(&ex).contains("file-count cap"));
    Ok(())
}

#[test]
fn overlapping_zip_entries_are_refused() -> TestResult {
    let cache = cache("zip-overlap")?;
    let zip = Zip::default()
        .add("kernel", &vec![0u8; 64 * 1024])?
        .alias("again")
        .alias("and-again")
        .finish();
    let digest = put(&cache, &zip)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert!(ex.map().entries.is_empty());
    assert!(matches!(
        &ex.map().status,
        FilesStatus::Unavailable { reason } if reason.contains("overlap")
    ));
    Ok(())
}

#[test]
fn a_zip_entry_failing_its_crc_is_dropped() -> TestResult {
    let cache = cache("zip-crc")?;
    let zip = Zip::default()
        .add("good", b"fine")?
        .add_with("bad", b"tampered", REGULAR, true, true)?
        .add_with("stored-bad", b"tampered", REGULAR, false, true)?
        .finish();
    let digest = put(&cache, &zip)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert_eq!(paths(&ex), ["good"]);
    assert!(reason(&ex).contains("checksum or size: 2"));
    assert!(!ex.root().join("bad").exists());
    Ok(())
}

#[test]
fn zip_symlinks_modes_and_zip64() -> TestResult {
    let cache = cache("zip-kinds")?;
    let zip = Zip::default()
        .add_with("bin/tool", b"elf", 0o104_755, true, false)?
        .add_with("lib/current", b"../bin/tool", 0o120_777, false, false)?
        .add_with("python/", b"", 0o040_755, false, false)?
        .finish_zip64();
    let digest = put(&cache, &zip)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert_eq!(paths(&ex), ["bin/tool", "lib/current"]);
    assert_eq!(entry(&ex, "bin/tool").map(|e| e.mode), Some(0o755));
    assert_eq!(
        entry(&ex, "lib/current").map(|e| &e.kind),
        Some(&FileKind::Symlink {
            target: b"../bin/tool".to_vec()
        })
    );
    assert_eq!(ex.map().status, FilesStatus::Complete);
    Ok(())
}

// ---- gzip integrity --------------------------------------------------------------------------

#[test]
fn a_truncated_gzip_layer_contributes_nothing() -> TestResult {
    let cache = cache("truncated")?;
    let first = gzip(&Tar::default().file("keep", b"1").finish())?;
    let mut second = gzip(&Tar::default().file("lost", b"2").finish())?;
    second.truncate(second.len() - 10);
    let ex = image(&cache, "truncated", &[first, second], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["keep"]);
    assert!(reason(&ex).contains("truncated"), "{}", reason(&ex));
    assert!(ex.map().diff_ids.first().is_some_and(Option::is_some));
    assert_eq!(ex.map().diff_ids.get(1), Some(&None));
    assert!(!ex.root().join("lost").exists());
    Ok(())
}

#[test]
fn a_gzip_crc_mismatch_contributes_nothing() -> TestResult {
    let cache = cache("crc")?;
    let first = gzip(&Tar::default().file("keep", b"1").finish())?;
    let mut second = gzip(&Tar::default().file("lost", b"2").finish())?;
    let crc_at = second.len() - 8;
    second[crc_at] ^= 0xff;
    let ex = image(&cache, "crc", &[first, second], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["keep"]);
    assert!(reason(&ex).contains("checksum"), "{}", reason(&ex));
    assert!(!ex.root().join("lost").exists());
    Ok(())
}

// ---- zstd ------------------------------------------------------------------------------------

/// What `zstd -3` 1.5.7 writes for `numbers()`: compressed blocks and a checksum.
const NUMBERS_ZST: &str = "\
    28b52ffd640007b50600a6942c1590191473588a075eb9dbb9bbbbbb7b35ce05f3ae052e0023002300175b5c31\
    c5134b1c71e31cbfed9a9ee5e88020a090b0301460a844a303b52d91b5ed9080503060b0701040a0501034d143\
    0b1d74e99c71bed9e69a699e59e6983ba78cf2c926974cf2c822875c39638c03cb1d77efb4d13edbecb2c91e5b\
    ecb06b678df5d556574df5d45247dd3a69a48f36ba0237c7fc72cb2ba77c72c9236f9e38e2871b5e38e1830b1e\
    78f1bcf1bedbeebae99e0b0b0046e43f80e82e611e11cb1a085041bc213500a4e356f809638063e5323581247e\
    d1e2e1";

fn numbers() -> Vec<u8> {
    let lines: String = (1..=100).map(|n| format!("{n}\n")).collect();
    Tar::default()
        .file("etc/numbers", lines.as_bytes())
        .finish()
}

fn numbers_zst() -> Result2<Vec<u8>> {
    (0..NUMBERS_ZST.len())
        .step_by(2)
        .map(|at| Ok(u8::from_str_radix(&NUMBERS_ZST[at..at + 2], 16)?))
        .collect()
}

/// `bytes` as one zstd frame of uncompressed blocks, for a window of 2^`window_log` bytes.
fn zstd_stored(bytes: &[u8], window_log: u8) -> Vec<u8> {
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0, (window_log - 10) << 3];
    for block in bytes.chunks(1000) {
        frame.extend(&((block.len() as u32) << 3).to_le_bytes()[..3]);
        frame.extend(block);
    }
    // The last block, empty.
    frame.extend([1, 0, 0]);
    frame
}

/// A skippable frame, as the ones holding a zstd:chunked layer's index.
fn zstd_skippable(content: &[u8]) -> Vec<u8> {
    let mut frame = 0x184d_2a50u32.to_le_bytes().to_vec();
    frame.extend((content.len() as u32).to_le_bytes());
    frame.extend(content);
    frame
}

#[test]
fn a_zstd_layer_is_extracted() -> TestResult {
    let cache = cache("zstd")?;
    let ex = image(&cache, "zstd", &[numbers_zst()?], &Limits::IMAGE)?;
    assert_eq!(reason(&ex), "");
    assert_eq!(paths(&ex), ["etc/numbers"]);
    assert_eq!(read(ex.root(), "etc/numbers")?.len(), 292);
    // The diff ID is of the tar, as the image's configuration has it.
    let diff_id = Sha256Digest::of(&numbers()).to_string();
    assert_eq!(ex.map().diff_ids, [Some(diff_id)]);
    Ok(())
}

#[test]
fn every_frame_of_a_zstd_layer_is_read() -> TestResult {
    let cache = cache("zstd-frames")?;
    let tar = Tar::default()
        .file("a", &[b'a'; 3000])
        .file("b", b"2")
        .finish();
    let (first, rest) = tar.split_at(1500);
    let layer = [
        // pzstd writes one before each frame.
        zstd_skippable(b"a size"),
        zstd_stored(first, 20),
        zstd_skippable(b"an index"),
        zstd_stored(b"", 20),
        zstd_stored(rest, 20),
        zstd_skippable(&[0; 20_000]),
    ]
    .concat();
    let ex = image(&cache, "zstd-frames", &[layer], &Limits::IMAGE)?;
    assert_eq!(reason(&ex), "");
    assert_eq!(paths(&ex), ["a", "b"]);
    assert_eq!(read(ex.root(), "a")?, [b'a'; 3000]);
    let diff_id = Sha256Digest::of(&tar).to_string();
    assert_eq!(ex.map().diff_ids, [Some(diff_id)]);
    Ok(())
}

#[test]
fn a_broken_zstd_layer_contributes_nothing() -> TestResult {
    let cache = cache("zstd-broken")?;
    let first = Tar::default().file("keep", b"1").finish();
    let whole = zstd_stored(&Tar::default().file("lost", b"2").finish(), 20);
    let cut = |bytes: &[u8], by: usize| bytes[..bytes.len() - by].to_vec();
    let cases = [
        ("cut in a block", cut(&whole, 100), "truncated"),
        ("without its last block", cut(&whole, 3), "truncated"),
        ("cut in its checksum", cut(&numbers_zst()?, 2), "truncated"),
        (
            "cut in a skippable frame",
            cut(&[whole.clone(), zstd_skippable(b"index")].concat(), 1),
            "truncated",
        ),
        (
            "followed by other bytes",
            [whole.clone(), b"other bytes".to_vec()].concat(),
            "corrupt",
        ),
        (
            "with a reserved block type",
            [&whole[..6], &[7, 0, 0]].concat(),
            "corrupt",
        ),
        ("with a 1 GiB window", zstd_stored(b"", 30), "more memory"),
    ];
    for (what, second, why) in cases {
        let ex = image(&cache, what, &[first.clone(), second], &Limits::IMAGE)?;
        assert_eq!(paths(&ex), ["keep"], "{what}");
        assert!(reason(&ex).contains(why), "{what}: {}", reason(&ex));
        assert!(!ex.root().join("lost").exists(), "{what}");
        assert_eq!(ex.map().diff_ids.get(1), Some(&None), "{what}");
    }
    Ok(())
}

#[test]
fn a_zstd_bomb_stops_at_the_decompressed_size_cap() -> TestResult {
    let cache = cache("zstd-size")?;
    // A tar header for 64 MiB, then blocks that each repeat one zero byte 128 KiB times.
    let mut header = Tar::default();
    header.header(b"zeros", b'0', 64 * 1024 * 1024, 0o644, b"");
    let mut bomb = zstd_stored(&header.0, 20);
    bomb.truncate(bomb.len() - 3);
    for _ in 0..512 {
        bomb.extend(&((((128 * 1024) << 3) | 2) as u32).to_le_bytes()[..3]);
        bomb.push(0);
    }
    bomb.extend([1, 0, 0]);
    let limits = Limits {
        max_total_bytes: 1024 * 1024,
        ..Limits::IMAGE
    };
    let ex = image(&cache, "zstd-size", &[bomb], &limits)?;
    assert!(paths(&ex).is_empty());
    assert!(reason(&ex).contains("total-size cap"), "{}", reason(&ex));
    Ok(())
}

// ---- layer composition -----------------------------------------------------------------------

#[test]
fn whiteouts_and_opaque_directories_apply_to_lower_layers_only() -> TestResult {
    let cache = cache("whiteouts")?;
    let lower = Tar::default()
        .file("a/x", b"1")
        .file("a/y", b"1")
        .file("b/z", b"1")
        .file("c/1", b"1")
        .file("d/keep", b"1")
        .finish();
    let upper = Tar::default()
        .file("a/.wh.x", b"")
        .file("b/new", b"2")
        .file("b/.wh..wh..opq", b"")
        .file(".wh.c", b"")
        .file(".wh..wh.plnk", b"")
        .file("e/f", b"2")
        .file("e/.wh.f", b"")
        .finish();
    let ex = image(
        &cache,
        "whiteouts",
        &[gzip(&lower)?, gzip(&upper)?],
        &Limits::IMAGE,
    )?;
    assert_eq!(paths(&ex), ["a/y", "b/new", "d/keep", "e/f"]);
    assert_eq!(ex.map().status, FilesStatus::Complete);
    assert!(!ex.root().join("a/x").exists());
    assert!(!ex.root().join("b/z").exists());
    assert!(!ex.root().join("c").exists());
    Ok(())
}

#[test]
fn repeated_whiteouts_stop_at_the_whiteout_work_cap() -> TestResult {
    // A whiteout walks every node under its directory, and skips (never removes) the ones its
    // own layer wrote: a layer of files followed by as many opaque whiteouts of the root walks
    // files x whiteouts nodes, quadratic in a few megabytes of tar. The walk is capped.
    let cache = cache("whiteout-work")?;
    let lower = Tar::default().file("old", b"1").finish();
    let mut upper = Tar::default();
    for i in 0..3000 {
        upper = upper.file(&format!("f{i}"), b"");
    }
    for _ in 0..3000 {
        upper = upper.file(".wh..wh..opq", b"");
    }
    let limits = Limits {
        max_files: 10_000,
        ..Limits::IMAGE
    };
    let ex = image(&cache, "whiteout-work", &[lower, upper.finish()], &limits)?;
    assert!(reason(&ex).contains("whiteout work cap"), "{}", reason(&ex));
    Ok(())
}

#[test]
fn a_later_layer_overwrites_the_package_database() -> TestResult {
    let cache = cache("dpkg")?;
    let lower = Tar::default()
        .file("var/lib/dpkg/status", b"Package: old\n")
        .finish();
    let upper = Tar::default()
        .file("var/lib/dpkg/status", b"Package: new\n")
        .finish();
    let ex = image(
        &cache,
        "dpkg",
        &[gzip(&lower)?, gzip(&upper)?],
        &Limits::IMAGE,
    )?;
    assert_eq!(paths(&ex), ["var/lib/dpkg/status"]);
    assert_eq!(
        blob_of(&ex, "var/lib/dpkg/status"),
        Some(BlobId::of_contents(b"Package: new\n"))
    );
    assert_eq!(read(ex.root(), "var/lib/dpkg/status")?, b"Package: new\n");
    // The file's source is the upper layer's diff ID: the digest of its uncompressed tar.
    let files = ex.image_files().files;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, b"/var/lib/dpkg/status");
    assert_eq!(
        files[0].source,
        FileSource::ImageLayer(Sha256Digest::of(&upper).to_string())
    );
    Ok(())
}

#[test]
fn lambda_layers_compose_in_configured_order() -> TestResult {
    let cache = cache("lambda")?;
    let one = put(
        &cache,
        &Zip::default()
            .add("python/lib.py", b"one")?
            .add("python/only1.py", b"1")?
            .finish(),
    )?;
    let two = put(
        &cache,
        &Zip::default().add("python/lib.py", b"two")?.finish(),
    )?;
    let package = put(&cache, &Zip::default().add("handler.py", b"h")?.finish())?;

    let ex = compose_lambda(&cache, &[one, two], Some(&package), &Limits::LAMBDA)?;
    assert_eq!(
        paths(&ex),
        [
            "opt/python/lib.py",
            "opt/python/only1.py",
            "var/task/handler.py"
        ]
    );
    assert_eq!(read(ex.root(), "opt/python/lib.py")?, b"two");
    let arns = ["arn:one".to_owned(), "arn:two".to_owned()];
    let files = ex.composed_files(&arns).files;
    let source = |path: &[u8]| {
        files
            .iter()
            .find(|f| f.path == path)
            .map(|f| f.source.clone())
    };
    assert_eq!(
        source(b"/opt/python/lib.py"),
        Some(FileSource::LambdaLayer("arn:two".to_owned()))
    );
    assert_eq!(
        source(b"/opt/python/only1.py"),
        Some(FileSource::LambdaLayer("arn:one".to_owned()))
    );
    assert_eq!(source(b"/var/task/handler.py"), Some(FileSource::Function));

    // The other order: the first layer's file wins.
    let reversed = compose_lambda(&cache, &[two, one], Some(&package), &Limits::LAMBDA)?;
    assert_eq!(read(reversed.root(), "opt/python/lib.py")?, b"one");

    // Each zip's own map, as the contract keeps it (uncomposed).
    let layer = extract_zip(&cache, &one, &Limits::LAMBDA)?;
    let own = layer.layer_files("arn:one").files;
    assert_eq!(own[0].path, b"/opt/python/lib.py");
    let pkg = extract_zip(&cache, &package, &Limits::LAMBDA)?;
    assert_eq!(pkg.package_files().files[0].path, b"/var/task/handler.py");
    Ok(())
}

// ---- formats ---------------------------------------------------------------------------------

#[test]
fn long_names_by_pax_gnu_and_ustar_prefix() -> TestResult {
    let cache = cache("names")?;
    let long = format!("{}/file", "d".repeat(150));
    let tar = Tar::default()
        .pax_file(&format!("pax/{long}"), b"p")
        .gnu_long_file(&format!("gnu/{long}"), b"g")
        .prefixed_file("usr/share/prefix", "name", b"u")
        .finish();
    let ex = image(&cache, "names", &[tar], &Limits::IMAGE)?;
    assert_eq!(
        paths(&ex),
        [
            format!("gnu/{long}"),
            format!("pax/{long}"),
            "usr/share/prefix/name".to_owned()
        ]
    );
    Ok(())
}

#[test]
fn a_trailing_slash_makes_a_directory_of_a_legacy_entry_only() -> TestResult {
    // Go's archive/tar, which container runtimes unpack layers with, applies the trailing-slash
    // rule to type NUL only: a type '0' entry named `bin/payload/` is the regular file
    // `bin/payload`, so its content must be mapped, never hidden as a directory.
    let cache = cache("slash")?;
    let mut tar = Tar::default();
    tar.header(b"bin/payload/", b'0', 3, 0o755, b"");
    tar.data(b"elf");
    tar.header(b"legacy/", 0, 0, 0o755, b"");
    tar.header(b"legacy/file", 0, 1, 0o644, b"");
    tar.data(b"x");
    let ex = image(&cache, "slash", &[tar.finish()], &Limits::IMAGE)?;
    assert!(
        matches!(
            entry(&ex, "bin/payload").map(|e| &e.kind),
            Some(FileKind::Regular { blob: Some(_) })
        ),
        "{:?}",
        paths(&ex)
    );
    // The legacy entry is a directory: the file under it lands inside it.
    assert_eq!(paths(&ex), ["bin/payload", "legacy/file"]);
    Ok(())
}

#[test]
fn a_star_header_s_prefix_stops_before_its_times() -> TestResult {
    // A STAR header (`ustar\0` magic with the trailer `tar\0`) keeps its access and change times
    // in the last 24 bytes of the ustar prefix field. Go reads 131 prefix bytes, so the file is
    // at `<131-byte prefix>/name`, whatever digits follow.
    let cache = cache("star")?;
    let prefix = "p".repeat(131);
    let mut tar = Tar::default();
    tar.header_with_prefix(b"name", prefix.as_bytes(), b'0', 1, 0o644, b"");
    let header = tar.0.len() - 512;
    let h = &mut tar.0[header..];
    put_field(&mut h[476..488], b"15000000000\0");
    put_field(&mut h[488..500], b"15000000000\0");
    put_field(&mut h[508..512], b"tar\0");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    put_field(&mut h[148..156], format!("{sum:06o}\0 ").as_bytes());
    tar.data(b"s");
    let ex = image(&cache, "star", &[tar.finish()], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), [format!("{prefix}/name")]);
    Ok(())
}

#[test]
fn blob_ids_are_git_blob_ids() -> TestResult {
    let cache = cache("blobs")?;
    let tar = Tar::default()
        .file("empty", b"")
        .file("hello", b"hello\n")
        .finish();
    let ex = image(&cache, "blobs", &[tar], &Limits::IMAGE)?;
    // `git hash-object` of an empty file and of "hello\n".
    assert_eq!(
        blob_of(&ex, "empty").map(|b| b.to_string()).as_deref(),
        Some("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")
    );
    assert_eq!(
        blob_of(&ex, "hello").map(|b| b.to_string()).as_deref(),
        Some("ce013625030ba8dba906f756967f9e9ca394464a")
    );
    Ok(())
}

#[test]
fn a_file_over_the_per_file_cap_is_listed_without_a_blob() -> TestResult {
    let cache = cache("per-file")?;
    let tar = Tar::default()
        .file("big", &[7u8; 100])
        .file("small", b"1")
        .finish();
    let limits = Limits {
        max_file_bytes: 10,
        ..Limits::IMAGE
    };
    let ex = image(&cache, "per-file", &[tar], &limits)?;
    assert_eq!(paths(&ex), ["big", "small"]);
    assert_eq!(
        entry(&ex, "big").map(|e| (&e.kind, e.size)),
        Some((&FileKind::Regular { blob: None }, 100))
    );
    assert!(!ex.root().join("big").exists());
    assert!(matches!(ex.map().status, FilesStatus::Partial { .. }));
    Ok(())
}

// ---- the cache -------------------------------------------------------------------------------

#[test]
fn an_extraction_is_cached_reused_and_purged() -> TestResult {
    let cache = cache("reuse")?;
    let tar = Tar::default()
        .file("a", b"1")
        .symlink("l", "a")
        .file("/abs", b"x")
        .finish();
    let first = image(&cache, "reuse", std::slice::from_ref(&tar), &Limits::IMAGE)?;
    let again = image(&cache, "reuse", std::slice::from_ref(&tar), &Limits::IMAGE)?;
    assert_eq!(first.map(), again.map());
    assert_eq!(first.root(), again.root());
    // No staging directory is left.
    let extracted = cache.root().join("extracted");
    let names: Vec<String> = fs::read_dir(&extracted)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    let inputs = [(Sha256Digest::of(&tar), true)];
    let name = generation(&manifest("reuse"), "image", &inputs, &Limits::IMAGE);
    assert_eq!(names, [name.hex()]);
    // Different limits make a different map: extracted again, as a new generation.
    let limits = Limits {
        max_files: 1,
        ..Limits::IMAGE
    };
    let capped = extract_image(
        &cache,
        &manifest("reuse"),
        &[Sha256Digest::of(
            &Tar::default()
                .file("a", b"1")
                .symlink("l", "a")
                .file("/abs", b"x")
                .finish(),
        )],
        &limits,
    )?;
    assert!(capped.map().entries.is_empty());
    assert!(first.root().is_dir(), "the earlier generation is untouched");
    let cleared = purge(cache.root()).map_err(|e| e.to_string())?;
    assert_eq!(cleared.extracted, 2);
    assert!(!extracted.exists());
    Ok(())
}

#[test]
fn an_evicted_tree_leaves_its_blob_and_is_extracted_again() -> TestResult {
    let cache = cache("evict")?;
    let tar = Tar::default().file("a", b"1").finish();
    let first = image(&cache, "evict", std::slice::from_ref(&tar), &Limits::IMAGE)?;
    let root = first.root().to_path_buf();
    let map = first.map().clone();
    first.tree().evict()?;
    // Nothing is left under `extracted/`, not even a staging name; the layer's blob stays.
    let extracted = cache.root().join("extracted");
    assert_eq!(fs::read_dir(&extracted)?.count(), 0);
    assert!(cache.get(&Sha256Digest::of(&tar)).is_some());
    // Evicting a generation already gone is not an error.
    first.tree().evict()?;
    // The same artifact is extracted again, to the same generation, from the kept blob.
    let again = extract_image(
        &cache,
        &manifest("evict"),
        &[Sha256Digest::of(&tar)],
        &Limits::IMAGE,
    )?;
    assert_eq!(again.root(), root);
    assert_eq!(again.map(), &map);
    assert_eq!(read(again.root(), "a")?, b"1");
    Ok(())
}

#[test]
fn a_missing_zip_or_package_is_an_error() -> TestResult {
    let cache = cache("missing")?;
    let absent = Sha256Digest::of(b"never stored");
    assert!(matches!(
        extract_zip(&cache, &absent, &Limits::LAMBDA),
        Err(ExtractError::MissingBlob(d)) if d == absent
    ));
    let layer = put(&cache, &Zip::default().add("a", b"1")?.finish())?;
    assert!(matches!(
        compose_lambda(&cache, &[layer], Some(&absent), &Limits::LAMBDA),
        Err(ExtractError::MissingBlob(d)) if d == absent
    ));
    Ok(())
}

#[test]
fn the_map_file_round_trips() -> TestResult {
    let map = ArchiveMap {
        entries: vec![
            MapEntry {
                path: b"a b/\xff\n".to_vec(),
                kind: FileKind::Regular {
                    blob: Some(BlobId::of_contents(b"x")),
                },
                size: 1,
                mode: 0o1755,
                source: 2,
                on_disk: true,
            },
            MapEntry {
                path: b"l".to_vec(),
                kind: FileKind::Symlink {
                    target: b"/x y".to_vec(),
                },
                size: 4,
                mode: 0o777,
                source: 0,
                on_disk: false,
            },
            MapEntry {
                path: b"o".to_vec(),
                kind: FileKind::Other,
                size: 0,
                mode: 0o644,
                source: 1,
                on_disk: false,
            },
        ],
        directories: vec![MapDir {
            path: b"d \xfe".to_vec(),
            mode: 0o1777,
        }],
        diff_ids: vec![Some("sha256:00".to_owned()), None],
        status: FilesStatus::Partial {
            reason: "a; b".to_owned(),
        },
    };
    let inputs = [
        (Sha256Digest::of(b"1"), true),
        (Sha256Digest::of(b"2"), false),
    ];
    let mut text = Vec::new();
    write_map(&mut text, "image", &inputs, &Limits::IMAGE, &map)?;
    assert_eq!(
        read_map(&text[..], "image", &inputs, &Limits::IMAGE).as_ref(),
        Some(&map)
    );
    // Another kind, other inputs, other limits or a cut-off file: not reused.
    assert!(read_map(&text[..], "zip", &inputs, &Limits::IMAGE).is_none());
    assert!(read_map(&text[..], "image", &inputs[..1], &Limits::IMAGE).is_none());
    assert!(read_map(&text[..], "image", &inputs, &Limits::LAMBDA).is_none());
    // An input that was missing and is now present: extracted again.
    let now_present = [inputs[0], (inputs[1].0, true)];
    assert!(read_map(&text[..], "image", &now_present, &Limits::IMAGE).is_none());
    assert!(read_map(&text[..text.len() - 4], "image", &inputs, &Limits::IMAGE).is_none());
    Ok(())
}

// ---- caps, links and staging ----------------------------------------------------------------------

/// Every symlink on disk under `dir`, recursively, without following any.
fn links_under(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            out.push(entry.path());
        } else if kind.is_dir() {
            links_under(&entry.path(), out)?;
        }
    }
    Ok(())
}

/// Item 1: a layer the fetcher skipped is a gap in the map, not a failed image; once the layer
/// is cached, the image is extracted again.
#[test]
fn a_missing_layer_is_a_gap_and_later_layers_apply() -> TestResult {
    let cache = cache("missing-layer")?;
    let first = Tar::default().file("one", b"1").finish();
    let skipped = Tar::default().file("two", b"2").finish();
    let third = Tar::default().file("three", b"3").finish();
    let skipped_digest = Sha256Digest::of(&skipped);
    let layers = [put(&cache, &first)?, skipped_digest, put(&cache, &third)?];
    let ex = extract_image(&cache, &manifest("missing-layer"), &layers, &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["one", "three"]);
    assert!(
        reason(&ex).contains(&skipped_digest.to_string()),
        "{}",
        reason(&ex)
    );
    assert_eq!(ex.map().diff_ids.get(1), Some(&None));
    assert!(ex.map().diff_ids.get(2).is_some_and(Option::is_some));
    put(&cache, &skipped)?;
    let again = extract_image(&cache, &manifest("missing-layer"), &layers, &Limits::IMAGE)?;
    assert_eq!(paths(&again), ["one", "three", "two"]);
    assert_eq!(again.map().status, FilesStatus::Complete);

    // A Lambda layer zip likewise.
    let layer = put(&cache, &Zip::default().add("python/a.py", b"a")?.finish())?;
    let absent = Sha256Digest::of(b"layer never fetched");
    let package = put(&cache, &Zip::default().add("handler.py", b"h")?.finish())?;
    let composed = compose_lambda(&cache, &[layer, absent], Some(&package), &Limits::LAMBDA)?;
    assert_eq!(paths(&composed), ["opt/python/a.py", "var/task/handler.py"]);
    assert!(reason(&composed).contains(&absent.to_string()));
    Ok(())
}

/// Item 2: no symlink on disk leads outside the root, whatever its target in the archive; the
/// map keeps the archive's target text.
#[test]
fn no_symlink_on_disk_leads_outside_the_root() -> TestResult {
    let cache = cache("link-safety")?;
    let tar = Tar::default()
        .file("etc/passwd", b"inside")
        .symlink("shadow", "/etc/shadow")
        .symlink("up", "../../..")
        .symlink("deep/er/rel", "../../../../../x")
        .symlink("c1", "c2")
        .symlink("c2", "/etc")
        .symlink("c3", "c1/passwd")
        .symlink("deep/chain", "../c3")
        .symlink("loop1", "loop2")
        .symlink("loop2", "loop1")
        .symlink("empty", "")
        .finish();
    let ex = image(&cache, "link-safety", &[tar], &Limits::IMAGE)?;
    let root = ex.root();
    let canonical_root = fs::canonicalize(root)?;
    let mut links = Vec::new();
    links_under(root, &mut links)?;
    assert_eq!(links.len(), 7, "{links:?}");
    for link in &links {
        let target = fs::read_link(link)?;
        assert!(
            target.is_relative(),
            "{} -> {}",
            link.display(),
            target.display()
        );
        // Lexically, the target never climbs above the root: it names no symlink, so this is
        // exactly where it leads.
        let mut depth = link
            .parent()
            .and_then(|p| p.strip_prefix(root).ok())
            .map_or(0, |p| p.components().count()) as i64;
        for component in target.components() {
            match component {
                std::path::Component::ParentDir => depth -= 1,
                std::path::Component::Normal(_) => depth += 1,
                _ => {}
            }
            assert!(
                depth >= 0,
                "{} -> {} escapes",
                link.display(),
                target.display()
            );
        }
        if let Ok(resolved) = fs::canonicalize(link) {
            assert!(
                resolved.starts_with(&canonical_root),
                "{}",
                resolved.display()
            );
        }
    }
    assert_eq!(fs::read(root.join("c3"))?, b"inside");
    assert_eq!(fs::read(root.join("deep/chain"))?, b"inside");
    assert_eq!(
        entry(&ex, "shadow").map(|e| &e.kind),
        Some(&FileKind::Symlink {
            target: b"/etc/shadow".to_vec()
        })
    );
    for unresolvable in ["loop1", "loop2", "empty"] {
        assert_eq!(entry(&ex, unresolvable).map(|e| e.on_disk), Some(false));
        assert!(fs::symlink_metadata(root.join(unresolvable)).is_err());
    }
    Ok(())
}

/// Item 3: exactly 65,535 entries puts 0xffff in the end record with no zip64 locator; the
/// value is real, not a sentinel.
#[test]
fn a_zip_of_exactly_65535_entries_needs_no_zip64() -> TestResult {
    let cache = cache("zip-65535")?;
    let mut zip = Zip::default();
    // Directory entries: tiny, and cheap to apply.
    for _ in 0..65_534 {
        zip = zip.add_with("d/", b"", 0o040_755, false, false)?;
    }
    let zip = zip.add("f", b"x")?.finish();
    let digest = put(&cache, &zip)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert_eq!(paths(&ex), ["f"]);
    assert_eq!(ex.map().status, FilesStatus::Complete);
    Ok(())
}

/// Item 4: a cached tree missing a file, or with a short one, is extracted again.
#[test]
fn a_damaged_cached_tree_is_extracted_again() -> TestResult {
    let cache = cache("damaged")?;
    let digest = put(
        &cache,
        &Zip::default()
            .add("a", b"content")?
            .add("b", b"more")?
            .finish(),
    )?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    fs::write(ex.root().join("a"), b"")?;
    fs::remove_file(ex.root().join("b"))?;
    let again = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert_eq!(read(again.root(), "a")?, b"content");
    assert_eq!(read(again.root(), "b")?, b"more");
    Ok(())
}

/// Item 5: losing the rename race returns the winner when it validates, and this extraction's
/// own tree, uncached, when it doesn't; never one's map with the other's tree.
#[test]
fn a_lost_rename_race_never_mixes_map_and_tree() -> TestResult {
    let cache = cache("race")?;
    let digest = put(&cache, &Zip::default().add("a", b"1")?.finish())?;
    let inputs = [(digest, true)];
    let winner = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    let name = generation(&digest, "zip", &inputs, &Limits::LAMBDA);
    let ours = ArchiveMap {
        entries: Vec::new(),
        directories: Vec::new(),
        diff_ids: Vec::new(),
        status: FilesStatus::Partial {
            reason: "ours".to_owned(),
        },
    };

    let staging = Staging::new(&cache, &name)?;
    let got = staging.commit(&name, "zip", &inputs, &Limits::LAMBDA, ours.clone())?;
    assert_eq!(got.map(), winner.map());
    assert_eq!(got.root(), winner.root());

    // The winner's map is damaged: ours is returned, from our own staging tree.
    let winner_dir = winner.root().parent().ok_or("no parent")?;
    fs::write(winner_dir.join(MAP), b"garbage")?;
    let staging = Staging::new(&cache, &name)?;
    let staged_root = staging.root();
    let got = staging.commit(&name, "zip", &inputs, &Limits::LAMBDA, ours.clone())?;
    assert_eq!(got.map(), &ours);
    assert_eq!(got.root(), staged_root);
    assert_ne!(got.root(), winner.root());
    assert!(got.root().is_dir());
    drop(got);
    assert!(
        !staged_root.exists(),
        "an uncached tree is removed once dropped"
    );
    Ok(())
}

/// Item 6: a path through a file, or through a symlink with an empty target, is refused; the
/// file stays.
#[test]
fn a_path_through_a_file_is_refused_not_resolved_by_deletion() -> TestResult {
    let cache = cache("through-file")?;
    let lower = Tar::default().file("a", b"kept").finish();
    let upper = Tar::default()
        .file("a/b", b"refused")
        .symlink("e", "")
        .file("e/x", b"refused")
        .finish();
    let ex = image(&cache, "through-file", &[lower, upper], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["a", "e"]);
    assert_eq!(read(ex.root(), "a")?, b"kept");
    assert!(!ex.root().join("x").exists());
    let why = reason(&ex);
    assert!(why.contains("run through a file: 1"), "{why}");
    assert!(why.contains("empty target: 1"), "{why}");
    Ok(())
}

/// Item 7: a duplicate zip entry that fails its CRC never removes the good one before it.
#[test]
fn a_bad_duplicate_zip_entry_keeps_the_good_one() -> TestResult {
    let cache = cache("zip-duplicate")?;
    let zip = Zip::default()
        .add("f", b"good")?
        .add_with("f", b"tampered", REGULAR, true, true)?
        .finish();
    let digest = put(&cache, &zip)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert_eq!(paths(&ex), ["f"]);
    assert_eq!(blob_of(&ex, "f"), Some(BlobId::of_contents(b"good")));
    assert_eq!(read(ex.root(), "f")?, b"good");
    Ok(())
}

/// Item 8: a Unix zip entry with no mode bits at all gets the default mode.
#[test]
fn a_unix_zip_entry_without_mode_bits_gets_the_default() -> TestResult {
    let cache = cache("zip-mode")?;
    let zip = Zip::default().add_with("f", b"x", 0, true, false)?.finish();
    let digest = put(&cache, &zip)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert_eq!(entry(&ex, "f").map(|e| e.mode), Some(0o644));
    Ok(())
}

/// Item 9: bytes appended after a zip are allowed; bytes prepended to it are refused.
#[test]
fn appended_bytes_are_allowed_and_prepended_bytes_refused() -> TestResult {
    let cache = cache("zip-trailing")?;
    let mut appended = Zip::default().add("f", b"x")?.finish();
    appended.extend_from_slice(b"trailing bytes after the end record");
    let digest = put(&cache, &appended)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert_eq!(paths(&ex), ["f"]);

    let mut prepended = b"MZ a self-extractor stub".to_vec();
    prepended.extend(Zip::default().add("g", b"y")?.finish());
    let digest = put(&cache, &prepended)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    assert!(ex.map().entries.is_empty());
    assert!(matches!(
        &ex.map().status,
        FilesStatus::Unavailable { reason } if reason.contains("prepended")
    ));
    Ok(())
}

// ---- budgets, replacement and refresh ---------------------------------------------------------------

/// Implicit directories count against the node cap, and path keys against the
/// path-bytes cap.
#[test]
fn implicit_directories_and_path_bytes_are_capped() -> TestResult {
    let cache = cache("deep-dirs")?;
    // Ten files, each under its own chain of 50 directories: 510 nodes from 10 entries.
    let mut tar = Tar::default();
    for i in 0..10 {
        let deep = (0..50)
            .map(|d| format!("{i}{d}"))
            .collect::<Vec<_>>()
            .join("/");
        tar.pax_entry(&format!("{deep}/f"), b'0', "");
    }
    let tar = tar.finish();
    let limits = Limits {
        max_files: 200,
        ..Limits::IMAGE
    };
    let ex = image(&cache, "deep-dirs", std::slice::from_ref(&tar), &limits)?;
    assert!(ex.map().entries.is_empty());
    assert!(reason(&ex).contains("file-count cap"), "{}", reason(&ex));

    let limits = Limits {
        max_path_bytes: 1000,
        ..Limits::IMAGE
    };
    let ex = image(&cache, "deep-dirs", &[tar], &limits)?;
    assert!(ex.map().entries.is_empty());
    assert!(reason(&ex).contains("path-bytes cap"), "{}", reason(&ex));
    Ok(())
}

/// A zip symlink's target counts against the total-size cap.
#[test]
fn zip_symlink_targets_count_against_the_total() -> TestResult {
    let cache = cache("zip-link-bytes")?;
    let target = "t".repeat(100);
    let zip = Zip::default()
        .add_with("link", target.as_bytes(), 0o120_777, false, false)?
        .finish();
    let digest = put(&cache, &zip)?;
    let limits = Limits {
        max_total_bytes: 50,
        ..Limits::LAMBDA
    };
    let ex = extract_zip(&cache, &digest, &limits)?;
    assert!(ex.map().entries.is_empty());
    assert!(reason(&ex).contains("total-size cap"));
    Ok(())
}

/// A composition shares one budget across its inputs.
#[test]
fn a_composition_shares_one_size_budget() -> TestResult {
    let cache = cache("compose-budget")?;
    let limits = Limits {
        max_total_bytes: 1000,
        ..Limits::LAMBDA
    };
    let one = put(&cache, &Zip::default().add("a", &[1u8; 600])?.finish())?;
    let two = put(&cache, &Zip::default().add("b", &[2u8; 600])?.finish())?;
    let ex = compose_lambda(&cache, &[one, two], None, &limits)?;
    assert_eq!(paths(&ex), ["opt/a"]);
    assert!(reason(&ex).contains("total-size cap"), "{}", reason(&ex));
    Ok(())
}

/// A later layer's directory replaces an earlier layer's file or symlink, so an
/// inherited symlink never redirects the later layer's files.
#[test]
fn a_composition_replays_directories() -> TestResult {
    let cache = cache("compose-dirs")?;
    let file_first = put(&cache, &Zip::default().add("d", b"a file")?.finish())?;
    let link_first = put(
        &cache,
        &Zip::default()
            .add_with("lib", b"/etc", 0o120_777, false, false)?
            .finish(),
    )?;
    let later = put(
        &cache,
        &Zip::default()
            .add_with("d/", b"", 0o040_755, false, false)?
            .add("d/x", b"x")?
            .add("lib/y", b"y")?
            .finish(),
    )?;
    let ex = compose_lambda(
        &cache,
        &[file_first, link_first, later],
        None,
        &Limits::LAMBDA,
    )?;
    assert_eq!(paths(&ex), ["opt/d/x", "opt/lib/y"]);
    assert!(fs::symlink_metadata(ex.root().join("opt/lib"))?.is_dir());
    assert_eq!(read(ex.root(), "opt/lib/y")?, b"y");
    assert!(!ex.root().join("etc").exists());
    assert_eq!(ex.map().status, FilesStatus::Complete);
    Ok(())
}

/// A link whose rewritten target would be too long is listed, not created, and the
/// map is partial; the extraction doesn't fail.
#[test]
fn a_link_too_long_once_rewritten_is_not_created() -> TestResult {
    let cache = cache("long-rewrite")?;
    // The link sits 250 directories deep (within the depth cap) and points at an absolute path
    // of 3,998 bytes: rewritten, its target climbs 250 levels (750 bytes) before descending.
    let deep = vec!["a"; 250].join("/");
    let target = format!("/{}", vec!["b"; 1999].join("/"));
    let mut tar = Tar::default();
    tar.pax_entry(&format!("{deep}/link"), b'2', &target);
    let ex = image(&cache, "long-rewrite", &[tar.finish()], &Limits::IMAGE)?;
    let link = format!("{deep}/link");
    assert_eq!(entry(&ex, &link).map(|e| e.on_disk), Some(false));
    assert!(fs::symlink_metadata(ex.root().join(&link)).is_err());
    assert!(
        reason(&ex).contains("rewritten in-root target is too long"),
        "{}",
        reason(&ex)
    );
    Ok(())
}

/// A name too long once under the staging root skips that entry; the rest extracts.
#[test]
fn a_name_too_long_under_the_root_skips_the_entry() -> TestResult {
    let cache = cache("long-name")?;
    // 16 components of 250 bytes: 4,015 bytes, within Linux's limits on its own, over them
    // once under the staging root.
    let long = vec!["n".repeat(250); 16].join("/");
    let mut tar = Tar::default().file("ok", b"1");
    tar.pax_entry(&long, b'0', "");
    let ex = image(&cache, "long-name", &[tar.finish()], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["ok"]);
    assert!(
        reason(&ex).contains("file system refused"),
        "{}",
        reason(&ex)
    );
    Ok(())
}

/// A base-256 size of u64::MAX is a malformed layer, not an overflow.
#[test]
fn an_unrepresentable_tar_size_is_a_malformed_layer() -> TestResult {
    let cache = cache("huge-size")?;
    let mut bomb = Tar::default();
    bomb.header(b"global", b'g', 0, 0o644, b"");
    // Overwrite the size field with base-256 u64::MAX and fix the checksum.
    let header = bomb.0.len() - 512;
    let mut size = [0u8; 12];
    size[0] = 0x80;
    size[4..].fill(0xff);
    bomb.0[header + 124..header + 136].copy_from_slice(&size);
    bomb.0[header + 148..header + 156].fill(b' ');
    let sum: u32 = bomb.0[header..].iter().map(|&b| u32::from(b)).sum();
    put_field(
        &mut bomb.0[header + 148..header + 156],
        format!("{sum:06o}\0 ").as_bytes(),
    );
    let first = Tar::default().file("kept", b"1").finish();
    let ex = image(&cache, "huge-size", &[first, bomb.finish()], &Limits::IMAGE)?;
    assert_eq!(paths(&ex), ["kept"]);
    assert!(
        reason(&ex).contains("too large to represent"),
        "{}",
        reason(&ex)
    );
    Ok(())
}

/// A refresh writes a new generation and never removes the tree behind an earlier
/// `Extracted`.
#[test]
fn a_refresh_never_removes_a_live_tree() -> TestResult {
    let cache = cache("generations")?;
    let present = Tar::default().file("one", b"1").finish();
    let later = Tar::default().file("two", b"2").finish();
    let layers = [put(&cache, &present)?, Sha256Digest::of(&later)];
    let before = extract_image(&cache, &manifest("generations"), &layers, &Limits::IMAGE)?;
    put(&cache, &later)?;
    let after = extract_image(&cache, &manifest("generations"), &layers, &Limits::IMAGE)?;
    assert_ne!(before.root(), after.root());
    assert_eq!(read(before.root(), "one")?, b"1");
    assert_eq!(paths(&after), ["one", "two"]);
    Ok(())
}

// ---- link bytes, zip64 and cached trees ---------------------------------------------------------------

/// Symlink targets are held in the map, so they count against the path-bytes cap
/// like its keys. Without the charge, these ten links hold 20 bytes of keys and 4,000 of
/// targets under a 1,000-byte cap and the layer applies in full, `Complete`; with it, the layer
/// stops at the cap and contributes nothing.
#[test]
fn symlink_targets_count_against_the_path_bytes_cap() -> TestResult {
    let cache = cache("link-target-bytes")?;
    let target = "t".repeat(400);
    let mut tar = Tar::default();
    for i in 0..10 {
        tar.pax_entry(&format!("l{i}"), b'2', &target);
    }
    let tar = tar.finish();
    let limits = Limits {
        max_path_bytes: 1000,
        ..Limits::IMAGE
    };
    let ex = image(
        &cache,
        "link-target-bytes",
        std::slice::from_ref(&tar),
        &limits,
    )?;
    assert!(ex.map().entries.is_empty(), "{:?}", paths(&ex));
    assert!(reason(&ex).contains("path-bytes cap"), "{}", reason(&ex));

    // Bytes are given back when a link is replaced: one name rewritten 30 times over stays
    // within a cap that 30 targets at once would exceed.
    let mut tar = Tar::default();
    for _ in 0..30 {
        tar.pax_entry("same", b'2', &target);
    }
    let ex = image(&cache, "link-target-replaced", &[tar.finish()], &limits)?;
    assert_eq!(paths(&ex), ["same"]);
    assert_eq!(ex.map().status, FilesStatus::Complete);
    Ok(())
}

/// A zip64 local header offset of u64::MAX is a malformed zip, not a disk error.
/// Without the bound before the read, `read_exact_at` passes the offset to `pread` as -1, which
/// fails with `EINVAL`; `read_at` reports that as a disk error and `extract_zip` returns
/// `ExtractError::Cache`, so the `?` below fails the test.
#[test]
fn a_zip64_offset_past_the_archive_is_a_malformed_zip() -> TestResult {
    let cache = cache("zip64-offset")?;
    for offset in [u64::MAX, u64::MAX - 10, 1 << 40] {
        let zip = Zip::default().add("f", b"x")?.zip64_offset(offset).finish();
        let digest = put(&cache, &zip)?;
        let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
        assert!(ex.map().entries.is_empty());
        assert!(
            matches!(
                &ex.map().status,
                FilesStatus::Unavailable { reason } if reason.contains("runs past its archive")
            ),
            "{offset}: {:?}",
            ex.map().status
        );
    }
    Ok(())
}

/// A cached tree whose symlink is missing, is not a symlink, or has another target, or
/// whose directory is missing, is extracted again. Before the fix `load` checked regular files
/// only, so each damaged tree below was reused as it was and the assertions on the restored
/// link or directory fail.
#[test]
fn a_cached_tree_with_a_damaged_link_or_directory_is_extracted_again() -> TestResult {
    let cache = cache("damaged-links")?;
    let tar = Tar::default()
        .file("a", b"content")
        .symlink("abs", "/a")
        .special("empty", b'5', "")
        .finish();
    let layers = [tar];
    let ex = image(&cache, "damaged-links", &layers, &Limits::IMAGE)?;
    let link = ex.root().join("abs");
    // Rewritten to the relative in-root path; the map keeps "/a".
    assert_eq!(fs::read_link(&link)?, Path::new("a"));
    let restored = |ex: &Extracted| -> Result2<()> {
        assert_eq!(fs::read_link(ex.root().join("abs"))?, Path::new("a"));
        assert!(fs::symlink_metadata(ex.root().join("empty"))?.is_dir());
        Ok(())
    };

    fs::remove_file(&link)?;
    let again = image(&cache, "damaged-links", &layers, &Limits::IMAGE)?;
    restored(&again)?;

    // A link with another target, even one that still resolves inside the root.
    let link = again.root().join("abs");
    fs::remove_file(&link)?;
    std::os::unix::fs::symlink("empty", &link)?;
    let again = image(&cache, "damaged-links", &layers, &Limits::IMAGE)?;
    restored(&again)?;

    // A regular file where the link was.
    let link = again.root().join("abs");
    fs::remove_file(&link)?;
    fs::write(&link, b"a")?;
    let again = image(&cache, "damaged-links", &layers, &Limits::IMAGE)?;
    restored(&again)?;

    fs::remove_dir(again.root().join("empty"))?;
    let again = image(&cache, "damaged-links", &layers, &Limits::IMAGE)?;
    restored(&again)?;

    // An intact tree is reused, not extracted again: a file the map doesn't list survives.
    fs::write(again.root().join("marker"), b"")?;
    let reused = image(&cache, "damaged-links", &layers, &Limits::IMAGE)?;
    assert_eq!(reused.map(), again.map());
    assert!(reused.root().join("marker").exists());
    Ok(())
}

#[test]
fn a_path_past_the_store_cap_under_its_prefix_is_left_out_and_the_map_partial() -> TestResult {
    // A symlink at 15 components of 255 bytes and one of 251: 4,091 bytes, which extraction
    // keeps (listed even where the file system refuses to create it under the cache's root).
    // Under `/var/task/` it is 4,101 bytes, past the store's 4,096; under `/opt/`, exactly
    // 4,096.
    let cache = cache("long-prefixed")?;
    let mut parts = vec!["x".repeat(255); 15];
    parts.push("y".repeat(251));
    let long = parts.join("/");
    assert_eq!(long.len(), 4091);
    let zip = put(
        &cache,
        &Zip::default()
            .add_with(&long, b"handler.py", 0o120_777, false, false)?
            .add("handler.py", b"h")?
            .finish(),
    )?;
    let ex = extract_zip(&cache, &zip, &Limits::LAMBDA)?;
    assert!(entry(&ex, &long).is_some(), "{:?}", ex.map().status);
    let package = ex.package_files();
    assert_eq!(package.files.len(), 1);
    assert_eq!(package.files[0].path, b"/var/task/handler.py");
    match &package.status {
        FilesStatus::Partial { reason } => {
            assert!(reason.contains("longer than 4096 bytes: 1"), "{reason}");
        }
        other => return Err(format!("not partial: {other:?}").into()),
    }
    let layer = ex.layer_files("arn:aws:lambda:us-west-2:123456789012:layer:l:1");
    assert_eq!(layer.files.len(), 2);
    assert_eq!(layer.status, ex.map().status);
    Ok(())
}

// ---- read_entries ----------------------------------------------------------------------------

const ENTRY_LIMITS: EntryLimits = EntryLimits {
    max_entries: 100,
    max_entry_bytes: 1024 * 1024,
    max_total_bytes: 4 * 1024 * 1024,
};

/// One entry `read_entries` handed over: its name, and its content or skip reason. Whether a
/// reason is a skip or damage is checked apart (`read_entries_tells_damage_from_a_skip`).
type Seen = (String, Result<Vec<u8>, &'static str>);

/// Every entry `read_entries` hands over.
fn read_all(bytes: &[u8], limits: &EntryLimits) -> Result2<(Vec<Seen>, EntriesRead)> {
    let dir = TestDir::new("read-entries")?;
    fs::create_dir_all(dir.path())?;
    let path = dir.path().join("all.zip");
    fs::write(&path, bytes)?;
    let mut seen = Vec::new();
    let read = read_entries(
        &path,
        limits,
        |_| true,
        |name, content| {
            let content = match content {
                EntryContent::Data(data) => Ok(data),
                EntryContent::Skipped(why) => Err(why),
                EntryContent::Damaged(why) => Err(why),
            };
            seen.push((String::from_utf8_lossy(name).into_owned(), content));
            std::ops::ControlFlow::Continue(())
        },
    )?;
    Ok((seen, read))
}

#[test]
fn read_entries_hands_over_each_entry_in_order() -> TestResult {
    let zip = Zip::default()
        .add("GHSA-1.json", b"{\"id\":\"GHSA-1\"}")?
        .add_with("PYSEC-2.json", b"stored", REGULAR, false, false)?
        .finish();
    let (seen, read) = read_all(&zip, &ENTRY_LIMITS)?;
    assert_eq!(
        seen,
        [
            (
                "GHSA-1.json".to_owned(),
                Ok(b"{\"id\":\"GHSA-1\"}".to_vec())
            ),
            ("PYSEC-2.json".to_owned(), Ok(b"stored".to_vec())),
        ]
    );
    assert_eq!(
        read,
        EntriesRead {
            entries: 2,
            inflated_bytes: 21
        }
    );
    // zip64 end records read the same.
    let zip = Zip::default().add("a.json", b"{}")?.finish_zip64();
    let (seen, _) = read_all(&zip, &ENTRY_LIMITS)?;
    assert_eq!(seen, [("a.json".to_owned(), Ok(b"{}".to_vec()))]);
    Ok(())
}

#[test]
fn read_entries_skips_bad_entries_but_keeps_going() -> TestResult {
    let zip = Zip::default()
        .add_with("bad-crc.json", b"{}", REGULAR, true, true)?
        .add_with("link.json", b"target", 0o120_777, true, false)?
        .add_with("dir/", b"", 0o040_755, false, false)?
        .add("big.json", &vec![b' '; 2 * 1024 * 1024])?
        .add("good.json", b"{}")?
        .finish();
    let (seen, read) = read_all(&zip, &ENTRY_LIMITS)?;
    let reasons: Vec<_> = seen.iter().map(|(n, c)| (n.as_str(), c.clone())).collect();
    assert_eq!(
        reasons,
        [
            (
                "bad-crc.json",
                Err("zip entries whose content does not match their checksum or size")
            ),
            ("link.json", Err("not a regular file")),
            ("dir/", Err("a directory entry")),
            ("big.json", Err("an entry over the per-entry size cap")),
            ("good.json", Ok(b"{}".to_vec())),
        ]
    );
    assert_eq!(read.entries, 5);
    assert_eq!(read.inflated_bytes, 2);
    Ok(())
}

#[test]
fn read_entries_stops_a_zip_bomb_at_the_total_size_cap() -> TestResult {
    // Each entry is under the per-entry cap; together they pass the total.
    let mut zip = Zip::default();
    for i in 0..8 {
        zip = zip.add(&format!("zeros-{i}"), &vec![0u8; 1024 * 1024])?;
    }
    let result = read_all(&zip.finish(), &ENTRY_LIMITS);
    let error = result.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(error.contains("total-size cap"), "{error}");
    Ok(())
}

#[test]
fn read_entries_refuses_overlapping_entries_and_too_many_entries() -> TestResult {
    let zip = Zip::default()
        .add("kernel", &vec![0u8; 64 * 1024])?
        .alias("again")
        .finish();
    let error = read_all(&zip, &ENTRY_LIMITS)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(error.contains("overlap"), "{error}");

    let mut zip = Zip::default();
    for i in 0..5 {
        zip = zip.add(&format!("f{i}"), b"x")?;
    }
    let limits = EntryLimits {
        max_entries: 4,
        ..ENTRY_LIMITS
    };
    let error = read_all(&zip.finish(), &limits)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(error.contains("entry-count cap"), "{error}");
    Ok(())
}

#[test]
fn read_entries_refuses_what_is_not_a_zip() -> TestResult {
    for bytes in [&b""[..], b"not a zip at all", b"PK\x05\x06"] {
        let error = read_all(bytes, &ENTRY_LIMITS)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("unusable"), "{bytes:?}: {error}");
    }
    // Truncated: the central directory is gone.
    let zip = Zip::default().add("a.json", b"{}")?.finish();
    let cut = zip.get(..zip.len() / 2).unwrap_or_default();
    assert!(read_all(cut, &ENTRY_LIMITS).is_err());
    Ok(())
}

#[test]
fn read_entries_can_stop_early() -> TestResult {
    let zip = Zip::default().add("a", b"1")?.add("b", b"2")?.finish();
    let dir = TestDir::new("read-entries-stop")?;
    fs::create_dir_all(dir.path())?;
    let path = dir.path().join("all.zip");
    fs::write(&path, zip)?;
    let mut names = Vec::new();
    let read = read_entries(
        &path,
        &ENTRY_LIMITS,
        |_| true,
        |name, _| {
            names.push(name.to_vec());
            std::ops::ControlFlow::Break(())
        },
    )?;
    assert_eq!(names, [b"a".to_vec()]);
    assert_eq!(read.entries, 1);
    Ok(())
}

#[test]
fn read_entries_tells_damage_from_a_skip() -> TestResult {
    let zip = Zip::default()
        .add_with("bad-crc.json", b"{}", REGULAR, true, true)?
        .add_with(
            "big.json",
            &vec![b' '; 2 * 1024 * 1024],
            REGULAR,
            true,
            false,
        )?
        .finish();
    let dir = TestDir::new("read-entries-damage")?;
    fs::create_dir_all(dir.path())?;
    let path = dir.path().join("all.zip");
    fs::write(&path, zip)?;
    let mut kinds = Vec::new();
    read_entries(
        &path,
        &ENTRY_LIMITS,
        |_| true,
        |_, content| {
            kinds.push(match content {
                EntryContent::Data(_) => "data",
                EntryContent::Skipped(_) => "skipped",
                EntryContent::Damaged(_) => "damaged",
            });
            std::ops::ControlFlow::Continue(())
        },
    )?;
    assert_eq!(kinds, ["damaged", "skipped"]);
    Ok(())
}

#[test]
fn read_entries_reads_a_mode_with_permission_bits_only_as_a_regular_file() -> TestResult {
    // 0o600 with no type bits: what some zip writers record. Symlinks still say so.
    let zip = Zip::default()
        .add_with("plain.json", b"{}", 0o600, true, false)?
        .add_with("link.json", b"x", 0o120_777, true, false)?
        .finish();
    let (seen, _) = read_all(&zip, &ENTRY_LIMITS)?;
    assert_eq!(
        seen,
        [
            ("plain.json".to_owned(), Ok(b"{}".to_vec())),
            ("link.json".to_owned(), Err("not a regular file")),
        ]
    );
    Ok(())
}

#[test]
fn a_lambda_zip_reads_a_mode_with_permission_bits_only_as_a_regular_file() -> TestResult {
    let cache = cache("zip-perm-only")?;
    let zip = Zip::default()
        .add_with("handler.py", b"print()", 0o600, true, false)?
        .add_with("fifo", b"", 0o010_644, false, false)?
        .add_with("link", b"handler.py", 0o120_777, true, false)?
        .finish();
    let digest = put(&cache, &zip)?;
    let ex = extract_zip(&cache, &digest, &Limits::LAMBDA)?;
    let kind = |path: &str| {
        ex.map()
            .entries
            .iter()
            .find(|e| e.path == path.as_bytes())
            .map(|e| e.kind.clone())
    };
    assert!(matches!(kind("handler.py"), Some(FileKind::Regular { .. })));
    assert!(matches!(kind("link"), Some(FileKind::Symlink { .. })));
    assert!(!matches!(kind("fifo"), Some(FileKind::Regular { .. })));
    assert!(ex.root().join("handler.py").is_file());
    Ok(())
}

#[test]
fn read_entries_asks_before_reading_the_directory() -> TestResult {
    let zip = Zip::default().add("a", b"1")?.add("b", b"2")?.finish();
    let dir = TestDir::new("read-entries-admit")?;
    fs::create_dir_all(dir.path())?;
    let path = dir.path().join("all.zip");
    fs::write(&path, zip)?;
    let mut asked = None;
    let mut seen = 0;
    let result = read_entries(
        &path,
        &ENTRY_LIMITS,
        |size| {
            asked = Some(size);
            false
        },
        |_, _| {
            seen += 1;
            std::ops::ControlFlow::Continue(())
        },
    );
    let error = result.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(error.contains("memory budget"), "{error}");
    assert_eq!(seen, 0);
    let asked = asked.ok_or("never asked")?;
    assert_eq!(asked.entries, 2);
    assert!(asked.memory() >= asked.bytes * 2 + 2 * ZIP_ENTRY_COST);
    Ok(())
}
