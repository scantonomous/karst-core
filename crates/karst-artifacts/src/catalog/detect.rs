//! What Karst reads in an extracted tree itself, and finds there that Syft can't report.
//!
//! **SQLite RPM databases** ([`read_rpm_databases`], before the mapping). Karst's Syft build has
//! no SQLite driver, so Karst reads each `rpmdb.sqlite` (or `Packages`, `Packages.db`) that
//! starts with SQLite's header, at the paths Syft's RPM cataloger reads
//! (`**/{var/lib,usr/share,usr/lib/sysimage}/rpm/`), with its own reader ([`super::rpmdb`]), and
//! writes the packages into the syft-json document as Syft would have. Syft's unknown for the
//! database is then dropped. The catalog is marked incomplete for a database:
//! - that couldn't be read whole: a reason saying why ([`SQLITE_RPM_REASON`] and the error);
//!   none of its packages are added;
//! - with a non-empty write-ahead log (`-wal`) or rollback journal (`-journal`) beside it, which
//!   may hold changes the database file doesn't: refused, like any other failure;
//! - that Syft also reported packages from ([`SQLITE_RPM_SYFT_REASON`]): Syft's are kept and
//!   Karst doesn't read it, so nothing is counted twice. Karst's build can't do this; if it
//!   ever does, the build isn't what Karst was reviewed against;
//! - with rows Syft would have left out or flagged: no name, an invalid file list, no packages.
//!
//! The database is opened as every file here is (below) and read with `pread`, a page at a
//! time: memory holds a page, one record, a byte a page to catch loops and the packages read
//! so far, never the file. It may be at most [`super::rpmdb::sqlite::MAX_FILE_BYTES`]
//! (512 MiB).
//!
//! **Detectors** ([`detect`], after the mapping). Each finding marks the catalog incomplete
//! through [`Cataloged::add_incomplete`]:
//! - **A SQLite RPM database the reader didn't deal with:** a file at an RPM database path that
//!   starts with SQLite's header. At Syft's paths this means the reader didn't run; Syft's own
//!   unknown at that path gives the same reason ([`SQLITE_RPM_REASON`]), so the two collapse
//!   into one. Elsewhere under a directory named `rpm`, Syft's cataloger doesn't look and
//!   neither does Karst's reader ([`SQLITE_RPM_ELSEWHERE_REASON`]).
//! - **A UPX-packed executable:** ELF magic, and `UPX!` in the first 4 KiB.
//! - **No distribution, or busybox** (images only): OS packages may be unseen.
//! - **Archives no package claims:** zip, gzip, xz, bzip2, zstd or 7z magic, or a tar header,
//!   in a file no installed package owns and no package location names. Syft only looks inside
//!   archives it collected metadata for.
//!
//! Reasons are fixed text with counts, never paths: the store's reasons are shown to users.
//!
//! **Bounds.** One pass over the map's regular files, at most [`MAX_SCANNED_FILES`] of them
//! (the image extraction cap). Each is opened once and at most [`HEADER_BYTES`] read, or
//! [`ELF_HEADER_BYTES`] for an ELF file. Paths come from the map, never from Syft.
//!
//! **Opening.** Inside the tree root only, never through a symlink: every directory on the
//! path must be a directory (`lstat`), the file itself a regular file, opened with
//! `O_NOFOLLOW | O_NONBLOCK`, and the file opened must be the one checked (same device and
//! inode). The tree is Karst's own extraction, which nothing else writes while this runs. A
//! file that can't be opened or read this way is counted, and the catalog marked incomplete
//! for it.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use karst_base::artifact::{FileKind, MAX_CATALOG_REASONS};

use super::Cataloged;
use super::map::{ReportedDistro, unmappable};
use super::rpmdb::sqlite::{self, FileSource};
use super::rpmdb::{self, RPM_DB_CATALOGER, Release, Resolver};
use super::runner::CatalogMode;
use super::syftjson::{SyftDoc, Unknowns};
use crate::extract::FileMap;

/// The reason for a SQLite RPM database at Syft's paths that Karst's reader didn't read: from
/// its header or from Syft's unknown when the reader didn't run, and, with the error in
/// brackets after it, when the reader failed.
pub const SQLITE_RPM_REASON: &str =
    "a SQLite RPM database Karst couldn't read, so its OS packages are unseen";
/// The reason for a SQLite RPM database under an `rpm` directory where Syft's RPM cataloger
/// doesn't look, so neither does Karst's reader.
pub const SQLITE_RPM_ELSEWHERE_REASON: &str =
    "a SQLite RPM database where Syft's RPM cataloger doesn't look, so its OS packages are unseen";
/// The reason for a SQLite RPM database Syft reported packages from itself, which Karst's build
/// has no driver to do: Syft's packages are kept and Karst doesn't read it again.
pub const SQLITE_RPM_SYFT_REASON: &str = "a SQLite RPM database Karst's Syft build read without a \
     SQLite driver; its packages are Syft's, not checked by Karst's reader";
/// The reason for an image whose distribution Syft didn't find.
pub const NO_DISTRO_REASON: &str = "no distribution was found, so OS packages may be unseen";
/// The reason for an image whose distribution is busybox.
pub const BUSYBOX_REASON: &str = "the distribution is busybox, so OS packages may be unseen";
/// The most regular files examined per artifact: the image extraction cap on nodes.
pub const MAX_SCANNED_FILES: usize = 1_000_000;
/// Bytes read from each file: enough for every magic number and a tar header's `ustar`.
pub const HEADER_BYTES: u64 = 512;
/// Bytes read from an ELF file, to find UPX's marker.
pub const ELF_HEADER_BYTES: u64 = 4096;

const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";
const ELF_MAGIC: &[u8] = b"\x7fELF";
const UPX_MARKER: &[u8] = b"UPX!";
const ARCHIVE_MAGIC: &[&[u8]] = &[
    b"PK\x03\x04",         // zip (jar, wheel, ...)
    b"\x1f\x8b",           // gzip
    b"\xfd7zXZ\x00",       // xz
    b"BZh",                // bzip2
    b"\x28\xb5\x2f\xfd",   // zstd
    b"7z\xbc\xaf\x27\x1c", // 7z
];
/// POSIX tar: `ustar` at offset 257.
const TAR_MAGIC_AT: usize = 257;
const TAR_MAGIC: &[u8] = b"ustar";
/// The file names of the RPM databases, under a directory named `rpm`.
const RPM_DATABASES: &[&[u8]] = &[b"rpmdb.sqlite", b"Packages", b"Packages.db"];

/// The most SQLite RPM databases read in one tree. An image has one; each read costs work, so
/// a tree holding thousands is a reason, not thousands of reads.
pub const MAX_SQLITE_RPM_DATABASES: usize = 16;
/// The directories Syft's RPM cataloger reads them in, at any depth (Syft v1.55.0,
/// `syft/pkg/rpm.go`, `RpmDBGlob`).
const SYFT_RPM_DIRS: &[&[u8]] = &[b"var/lib/rpm", b"usr/share/rpm", b"usr/lib/sysimage/rpm"];
/// Files beside a database that may hold changes it doesn't: refused unless empty.
const SQLITE_SIDECARS: &[(&[u8], &str)] = &[
    (b"-wal", "a write-ahead log beside it isn't empty"),
    (b"-journal", "a rollback journal beside it isn't empty"),
];

/// What [`read_rpm_databases`] did, kept on the document for the mapping and the detector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SqliteRpmRead {
    /// The map paths of the SQLite databases at Syft's paths, read or not.
    pub handled: BTreeSet<Vec<u8>>,
    /// Why the catalog is incomplete because of them: distinct, and at most the store's
    /// [`MAX_CATALOG_REASONS`] (the mapping keeps no more), however many databases there are.
    pub reasons: Vec<String>,
}

impl SqliteRpmRead {
    fn reason(&mut self, reason: String) {
        if self.reasons.len() < MAX_CATALOG_REASONS && !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }
}

/// Reads every SQLite RPM database at Syft's paths in the tree at `tree_root` (map `map`,
/// `prefix` as for [`super::map_catalog`]) and adds its packages to `doc` as Syft's
/// `rpm-db-cataloger` would have (module docs). Runs before the mapping; does nothing to a map
/// the mapping will refuse anyway (unavailable or unsorted).
pub fn read_rpm_databases(tree_root: &Path, map: &FileMap, prefix: &[u8], doc: &mut SyftDoc) {
    if unmappable(map).is_some() {
        return;
    }
    // The map entries of Syft's own RPM database locations, before Karst adds any: indices, so
    // nothing of Syft's (already within the document's budget) is copied.
    let mut key = Vec::new();
    let by_syft: HashSet<usize> = doc
        .artifacts
        .items
        .iter()
        .filter(|a| a.found_by.get() == Some(RPM_DB_CATALOGER))
        .flat_map(|a| a.locations.items.iter())
        .filter_map(|l| map_index(map, prefix, l.path.get()?, &mut key))
        .collect();
    let release = Release::from_doc(doc.distro.as_ref());
    let mut opener = Opener::new(tree_root);
    let mut read = SqliteRpmRead::default();
    let mut added = HashSet::new();
    // The databases Karst's reader answers for, read or not: their map indices.
    let mut answered: HashSet<usize> = HashSet::new();
    // One resolver, its cache and its work budget, for every database in the tree: a budget per
    // database would let a tree of many spend it many times.
    let mut resolver = Resolver::new(&map.files, prefix);
    let mut number = 0usize;
    for (at, file) in map.files.iter().enumerate() {
        if !matches!(file.kind, FileKind::Regular { .. }) {
            continue;
        }
        let Some(relative) = relative(&file.path, prefix) else {
            continue;
        };
        if !is_syft_rpm_database(relative) {
            continue;
        }
        // One that can't be opened is the detector's to count as unread.
        let Some((handle, size)) = opener.open(relative) else {
            continue;
        };
        let mut magic = [0u8; 16];
        if handle.read_exact_at(&mut magic, 0).is_err() || &magic != sqlite::MAGIC {
            // Berkeley DB or NDB: Syft's.
            continue;
        }
        read.handled.insert(file.path.clone());
        // Syft's path for it: `/` and the path below the scanned root, as its JSON writes it.
        let db_path = format!("/{}", rpmdb::go_lossy(relative));
        if by_syft.contains(&at) {
            read.reason(SQLITE_RPM_SYFT_REASON.to_owned());
            continue;
        }
        let failed = |why: &dyn std::fmt::Display| format!("{SQLITE_RPM_REASON} ({why})");
        // One past the cap keeps Syft's own unknown at its path, as an unanswered database.
        if answered.len() >= MAX_SQLITE_RPM_DATABASES {
            read.reason(failed(&format_args!(
                "more SQLite RPM databases than the {MAX_SQLITE_RPM_DATABASES} read in one tree"
            )));
            continue;
        }
        answered.insert(at);
        if let Some(why) = sidecar_in_use(map, &file.path) {
            read.reason(failed(&why));
            continue;
        }
        let release = match &release {
            Ok(release) => release.as_ref(),
            Err(e) => {
                read.reason(failed(e));
                continue;
            }
        };
        let source = FileSource {
            file: &handle,
            size,
        };
        // What its packages may keep while they are read: what the document has left, or
        // the per-database cap, whichever is smaller.
        let kept = doc.retained_left.bytes.min(rpmdb::MAX_DATABASE_KEPT_BYTES);
        match rpmdb::read_database(&source, release, kept, |path| resolver.resolve(path)) {
            Ok(db) => {
                if let Err(e) =
                    rpmdb::add_to_doc(doc, &db, &db_path, number, &map.files, prefix, &mut added)
                {
                    read.reason(failed(&e));
                    continue;
                }
                number = number.saturating_add(1);
                let counted = [
                    (
                        db.no_name,
                        "packages with no name in a SQLite RPM database, left out",
                    ),
                    (
                        db.invalid_file_lists,
                        "packages in a SQLite RPM database whose file list is invalid",
                    ),
                    (
                        db.relative_paths,
                        "files a SQLite RPM database lists by a relative path, left unowned",
                    ),
                ];
                for (count, what) in counted {
                    if count > 0 {
                        read.reason(format!("{what}: {count}"));
                    }
                }
                if db.packages.is_empty() {
                    // Through `reason`, like every other: deduplicated and capped.
                    read.reason("a SQLite RPM database that lists no packages".to_owned());
                }
            }
            Err(e) => read.reason(failed(&e)),
        }
    }
    // Syft's "no SQLite driver" unknowns at the databases Karst answered for go, in one pass.
    for file in &mut doc.files.items {
        if file.unknowns == Unknowns::SqliteRpm
            && file
                .location
                .path
                .get()
                .and_then(|p| map_index(map, prefix, p, &mut key))
                .is_some_and(|at| answered.contains(&at))
        {
            file.unknowns = Unknowns::None;
        }
    }
    doc.sqlite_rpm = read;
}

/// The map index of the entry at Syft's path `path` (`/` and the path below the scanned
/// root), if the map holds it. `key` is reused for the lookup.
pub(super) fn map_index(
    map: &FileMap,
    prefix: &[u8],
    path: &str,
    key: &mut Vec<u8>,
) -> Option<usize> {
    key.clear();
    key.extend_from_slice(prefix);
    key.extend_from_slice(path.as_bytes());
    map.files
        .binary_search_by(|f| f.path.as_slice().cmp(key.as_slice()))
        .ok()
}

/// Why a write-ahead log or rollback journal beside the database at map path `db` means it
/// can't be read as it stands: one that exists and isn't an empty regular file.
fn sidecar_in_use(map: &FileMap, db: &[u8]) -> Option<&'static str> {
    SQLITE_SIDECARS.iter().find_map(|(suffix, why)| {
        let path = [db, suffix].concat();
        let at = map
            .files
            .binary_search_by(|f| f.path.as_slice().cmp(&path))
            .ok()?;
        let entry = map.files.get(at)?;
        let empty = matches!(entry.kind, FileKind::Regular { .. }) && entry.size == 0;
        (!empty).then_some(*why)
    })
}

/// Runs every detector over the tree at `tree_root`, whose file map is `map` (`prefix` as for
/// [`super::map_catalog`]), and marks `cataloged` incomplete for what it finds. Does nothing to
/// a catalog that didn't run.
pub fn detect(
    tree_root: &Path,
    map: &FileMap,
    prefix: &[u8],
    mode: CatalogMode,
    cataloged: &mut Cataloged,
) {
    if !cataloged.status.cataloged() {
        return;
    }
    if mode == CatalogMode::Image {
        // An ID over its cap is already a gap, not "no distribution"; busybox is told by its
        // ID alone, whatever its version.
        match &cataloged.reported_distro {
            ReportedDistro::None => cataloged.add_incomplete(NO_DISTRO_REASON),
            ReportedDistro::Id(id) if id == "busybox" => cataloged.add_incomplete(BUSYBOX_REASON),
            ReportedDistro::Id(_) | ReportedDistro::OverCap => {}
        }
    }

    // Every parsed location, not the store's capped `Package::locations`, and every owned file.
    let claimed: HashSet<&[u8]> = cataloged
        .claimed
        .iter()
        .map(Vec::as_slice)
        .chain(
            cataloged
                .owners
                .iter()
                .filter(|(_, owners)| !owners.is_empty())
                .map(|(path, _)| path.as_slice()),
        )
        .collect();
    let mut opener = Opener::new(tree_root);
    let mut n = Found::default();
    let mut head = Vec::with_capacity(ELF_HEADER_BYTES as usize);
    for file in &map.files {
        if !matches!(file.kind, FileKind::Regular { .. }) {
            continue;
        }
        if n.scanned == MAX_SCANNED_FILES {
            n.unscanned += 1;
            continue;
        }
        n.scanned += 1;
        let Some(relative) = relative(&file.path, prefix) else {
            n.unread += 1;
            continue;
        };
        head.clear();
        if opener.read_head(relative, &mut head).is_none() {
            n.unread += 1;
            continue;
        }
        if head.starts_with(SQLITE_HEADER)
            && is_rpm_database(relative)
            && !cataloged.sqlite_rpm.contains(&file.path)
        {
            if is_syft_rpm_database(relative) {
                n.sqlite = true;
            } else {
                n.sqlite_elsewhere = true;
            }
        }
        if head.starts_with(ELF_MAGIC) {
            if head.windows(UPX_MARKER.len()).any(|w| w == UPX_MARKER) {
                n.upx += 1;
            }
        } else if is_archive(&head) && !claimed.contains(file.path.as_slice()) {
            n.archives += 1;
        }
    }
    n.report(cataloged);
}

#[derive(Debug, Default)]
struct Found {
    scanned: usize,
    unscanned: usize,
    unread: usize,
    sqlite: bool,
    sqlite_elsewhere: bool,
    upx: usize,
    archives: usize,
}

impl Found {
    fn report(&self, cataloged: &mut Cataloged) {
        if self.sqlite {
            cataloged.add_incomplete(SQLITE_RPM_REASON);
        }
        if self.sqlite_elsewhere {
            cataloged.add_incomplete(SQLITE_RPM_ELSEWHERE_REASON);
        }
        let counted = [
            (
                self.upx,
                "UPX-packed executables, whose packages are unseen".to_owned(),
            ),
            (
                self.archives,
                "archives no package claims, which may hold unseen packages".to_owned(),
            ),
            (
                self.unread,
                "files Karst couldn't read to check for archives and packed executables".to_owned(),
            ),
            (
                self.unscanned,
                format!(
                    "files not checked for archives and packed executables: past \
                     {MAX_SCANNED_FILES}"
                ),
            ),
        ];
        for (count, what) in counted {
            if count > 0 {
                cataloged.add_incomplete(&format!("{what}: {count}"));
            }
        }
    }
}

/// The map path relative to the tree root, without its leading `/`; `None` when it isn't
/// under `prefix`.
fn relative<'a>(path: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    path.strip_prefix(prefix)?
        .strip_prefix(b"/")
        .filter(|r| !r.is_empty())
}

/// Whether a tree-relative path (no leading `/`) is an RPM database: `rpm/` then one of
/// [`RPM_DATABASES`].
pub(crate) fn is_rpm_database(relative: &[u8]) -> bool {
    let mut parts = relative.rsplit(|b| *b == b'/');
    let name = parts.next().unwrap_or_default();
    parts.next() == Some(b"rpm".as_slice()) && RPM_DATABASES.contains(&name)
}

/// Whether a tree-relative path is one Syft's RPM cataloger reads: one of [`SYFT_RPM_DIRS`],
/// at the root or below any directory, then one of [`RPM_DATABASES`].
pub(crate) fn is_syft_rpm_database(relative: &[u8]) -> bool {
    let Some((dir, name)) = relative
        .iter()
        .rposition(|b| *b == b'/')
        .map(|at| relative.split_at(at))
    else {
        return false;
    };
    let name = name.strip_prefix(b"/").unwrap_or(name);
    RPM_DATABASES.contains(&name)
        && SYFT_RPM_DIRS.iter().any(|known| {
            dir.strip_suffix(*known)
                .is_some_and(|above| above.is_empty() || above.ends_with(b"/"))
        })
}

fn is_archive(head: &[u8]) -> bool {
    ARCHIVE_MAGIC.iter().any(|m| head.starts_with(m))
        || head.get(TAR_MAGIC_AT..TAR_MAGIC_AT + TAR_MAGIC.len()) == Some(TAR_MAGIC)
}

/// Opens files below the root without following any symlink.
pub(super) struct Opener<'a> {
    root: &'a Path,
    /// Relative directories already checked to be directories.
    dirs: HashSet<Vec<u8>>,
}

impl<'a> Opener<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            dirs: HashSet::new(),
        }
    }

    fn path(&self, relative: &[u8]) -> PathBuf {
        self.root.join(std::ffi::OsStr::from_bytes(relative))
    }

    /// Reads the first [`HEADER_BYTES`] of the file, or [`ELF_HEADER_BYTES`] of an ELF file,
    /// into `head`. `None` when a component isn't what it must be or a call fails.
    fn read_head(&mut self, relative: &[u8], head: &mut Vec<u8>) -> Option<()> {
        let (file, _) = self.open(relative)?;
        (&file).take(HEADER_BYTES).read_to_end(head).ok()?;
        if head.starts_with(ELF_MAGIC) {
            let more = ELF_HEADER_BYTES.saturating_sub(head.len() as u64);
            (&file).take(more).read_to_end(head).ok()?;
        }
        Some(())
    }

    /// Opens the file at `relative` as the module docs say, with its length when opened.
    /// `None` when a component isn't what it must be or a call fails.
    pub(super) fn open(&mut self, relative: &[u8]) -> Option<(fs::File, u64)> {
        // A normalized map path: no empty, `.` or `..` component (the store refuses others).
        if relative
            .split(|b| *b == b'/')
            .any(|c| c.is_empty() || c == b"." || c == b"..")
        {
            return None;
        }
        let mut end = 0;
        while let Some(slash) = relative[end..].iter().position(|b| *b == b'/') {
            end += slash;
            let dir = &relative[..end];
            if !self.dirs.contains(dir) {
                let meta = fs::symlink_metadata(self.path(dir)).ok()?;
                if !meta.file_type().is_dir() {
                    return None;
                }
                self.dirs.insert(dir.to_vec());
            }
            end += 1;
        }
        let path = self.path(relative);
        let checked = fs::symlink_metadata(&path).ok()?;
        if !checked.file_type().is_file() {
            return None;
        }
        // O_NOFOLLOW: a symlink swapped in after the check fails; O_NONBLOCK: a FIFO swapped in
        // can't block the open.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .ok()?;
        let opened = file.metadata().ok()?;
        if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) || !opened.is_file() {
            return None;
        }
        Some((file, opened.len()))
    }
}

#[cfg(test)]
mod tests;
