//! Karst's own reader for SQLite RPM databases (`rpmdb.sqlite`: Amazon Linux 2023, Fedora 33+,
//! RHEL 9 and its rebuilds, CBL-Mariner 2.0), which Karst's Syft build can't read: it links no
//! SQLite driver, and adding Syft's would mean reviewing about a million
//! lines of C translated to Go. Read-only, on a file from a container image.
//!
//! - [`sqlite`]: the rows of the `Packages` table, `SELECT blob FROM Packages`, and nothing more.
//! - [`header`]: each row's RPM header blob, as go-rpmdb reads it.
//! - Here: the packages and their owned files as Syft's `rpm-db-cataloger` would have reported
//!   them, written into the syft-json document as if Syft had ([`add_to_doc`]), so the catalog
//!   mapping treats them exactly as it treats Syft's own: IDs, purls, source packages, evidence,
//!   origin, layers and ownership alike.
//!
//! **What Syft would have reported** (Syft v1.55.0, `syft/pkg/cataloger/redhat`:
//! `parse_rpm_db.go`, `package.go`; `syft/pkg/url.go`; `internal/task/package_task_factory.go`):
//! - one `rpm` package per row, found by `rpm-db-cataloger`, located at the database;
//! - its version `[epoch:]version-release`;
//! - its purl `pkg:rpm/<namespace>/<name>@<version>-<release>?arch=..&distro=..&epoch=..&
//!   upstream=<source rpm>`, the namespace the distribution's ID (`rhel` reads `redhat`), each
//!   qualifier only when non-empty, `distro` being `<id>-<versionID or buildID>`;
//! - its source RPM in the metadata, which the mapping turns into the source package;
//! - a `contains` relationship to each file it lists that the tree holds, after following
//!   symlinks (ancestors and the file itself, rooted at the tree, as stereoscope's
//!   `FilesByPath` does, at most [`MAX_LINKS`] links), directories excepted. The file record
//!   carries the map index the resolver found, so ownership is exact whatever the name's
//!   bytes; only its path text is Syft's lossy one;
//! - a row with no name left out, and an unknown on the database (here: a reason);
//! - a package whose file list is invalid kept without files, and an unknown (a reason);
//! - an unknown when the database has no packages (a reason).
//!
//! Text is raw bytes in the database; Syft's JSON encoder turns each byte that isn't UTF-8
//! into U+FFFD, and so does [`go_lossy`]. The purl is built from the raw bytes, as Syft builds
//! it, so it percent-encodes them.
//!
//! A database is read whole or not at all: any error discards every package read from it.

#![deny(clippy::indexing_slicing)]

pub mod header;
pub mod sqlite;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fmt::Write as _;
use std::mem::size_of;

use karst_base::artifact::{FileEntry, FileKind};

use self::header::{FileList, HeaderError, PathBudget};
pub use self::header::{MAX_FILE_PATH_BYTES, MAX_FILE_PATHS};
use self::sqlite::{Source, SqliteError};
use super::syftjson::{
    Artifact, Bounded, Budget, Capped, DistroDoc, File, FileLocation, Lenient, Location,
    MAX_ARTIFACTS, MAX_FILES, MAX_NAME, MAX_PURL, MAX_RELATIONSHIPS, MAX_VERSION, Metadata,
    MetadataFields, Relationship, SyftDoc, Unknowns,
};

/// The cataloger whose packages these are, as Syft names it.
pub const RPM_DB_CATALOGER: &str = "rpm-db-cataloger";

/// The most symlinks followed resolving one listed file: stereoscope v0.3.4's
/// `maxLinkResolutionDepth`, which Syft's resolvers use.
pub const MAX_LINKS: usize = 100;

/// The most bytes of work resolving the listed files of a tree's databases against the map,
/// all of them together: 256 MiB. Each step is charged the length of the path it handles (a
/// path restarted after a link, a map lookup), so a symlink loop or a deep tree costs its real
/// price. Past it the database being read, and any after it, fail.
///
/// Directories are resolved once each and cached, so an honest database costs about one
/// lookup a file plus one walk a distinct directory: for the largest fixture (31,769 files in
/// 2,686 directories, 33 bytes a path) a few MB, an estimate from those counts, not measured.
/// Without the cap, a link `/l -> l` and 2 million files under `/l/` would cost about 800 GB.
pub const MAX_RESOLVE_WORK: u64 = 256 * 1024 * 1024;

/// The prefix of the Syft IDs Karst gives the packages and files it adds. Syft's own are 16
/// hex digits, so the two never collide.
const ID_PREFIX: &str = "karst-rpmdb-";

/// Why a database wasn't read. Every message is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    Sqlite(SqliteError),
    Header(HeaderError),
    /// Resolving the listed files took more than [`MAX_RESOLVE_WORK`].
    ResolveWork,
    /// Its packages took more than the memory allowed them while read
    /// ([`MAX_DATABASE_KEPT_BYTES`], or what the document had left).
    Kept,
    /// Its records don't fit in what the document may still keep (syft-json's retained-byte
    /// and location budget, shared with Syft's own records).
    Retained,
    /// The distribution's ID or version was over its cap, so purls can't be made as Syft's.
    Distro,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => e.fmt(f),
            Self::Header(e) => e.fmt(f),
            Self::Retained => {
                f.write_str("its packages don't fit in the 512 MiB the catalog may keep in memory")
            }
            Self::Kept => f.write_str(
                "its packages take more than the memory left for them (at most 256 MiB)",
            ),
            Self::ResolveWork => f.write_str(
                "finding its packages' files in the tree took more than 256 MiB of work",
            ),
            Self::Distro => f.write_str("the distribution's ID or version is over its cap"),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<SqliteError> for ReadError {
    fn from(e: SqliteError) -> Self {
        Self::Sqlite(e)
    }
}

impl From<HeaderError> for ReadError {
    fn from(e: HeaderError) -> Self {
        Self::Header(e)
    }
}

/// One package as Syft would have reported it, before it is written into the document. Each
/// text is within syft-json's cap for its field, or [`Bounded::Over`] (its text never built),
/// as the parser keeps Syft's own: the mapping then leaves the package out and says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPackage {
    pub name: Bounded<MAX_NAME>,
    /// `[epoch:]version-release`.
    pub version: Bounded<MAX_VERSION>,
    pub purl: Bounded<MAX_PURL>,
    /// The source RPM's file name; empty when rpm says `(none)`.
    pub source_rpm: Bounded<MAX_NAME>,
    /// Map indices of the files it `contains`.
    pub contains: BTreeSet<usize>,
}

/// The most one database's packages may keep while they are read, before any is written into
/// the document: 256 MiB, or less when the document has less left (the caller passes the
/// smaller). Each package is charged its record, its texts (each within its field cap) and
/// [`CONTAINS_ENTRY_BYTES`] a file it contains, as it is read. Past it the database fails.
///
/// Observed: well under 1 MB for every fixture (at most 188 packages, a few hundred bytes of
/// text each, and 31,769 file entries). 50,000 packages ([`sqlite::MAX_ROWS`]) at the field
/// caps with no files would take about 1.2 GiB without it.
pub const MAX_DATABASE_KEPT_BYTES: usize = 256 * 1024 * 1024;

/// What one map index in a package's `contains` set costs: the index and its share of the
/// B-tree's nodes, generously.
pub const CONTAINS_ENTRY_BYTES: usize = 24;

/// A text field of a package within its cap `N`, converted as Go's JSON encoder writes it. The
/// conversion only grows the text (a byte that isn't UTF-8 becomes three), so raw bytes past
/// `N` are over the cap whatever they hold, and are never converted.
fn bounded_text<const N: usize>(raw: &[u8]) -> Bounded<N> {
    if raw.len() > N {
        Bounded::Over
    } else {
        Bounded::of(&go_lossy(raw))
    }
}

/// One database read whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Database {
    /// In rowid order, less those with no name.
    pub packages: Vec<RpmPackage>,
    /// Rows with no name, left out (Syft's `pkg.IsValid`).
    pub no_name: usize,
    /// Packages whose file list is invalid, kept without files.
    pub invalid_file_lists: usize,
    /// Listed paths that aren't absolute, given no owner.
    pub relative_paths: usize,
}

/// The distribution as Syft's purls use it: `None` when Syft reported none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub id: String,
    pub version_id: String,
    pub build_id: String,
}

impl Release {
    /// From the document: `Err` when a field the purl uses is over its cap (its text is lost).
    /// The build ID is used only when there is no version ID, so only then must it fit.
    pub fn from_doc(distro: Option<&DistroDoc>) -> Result<Option<Self>, ReadError> {
        fn text<const N: usize>(field: Option<&Bounded<N>>) -> Result<String, ReadError> {
            field.map_or(Ok(String::new()), |b| {
                b.get().map(str::to_owned).ok_or(ReadError::Distro)
            })
        }
        let Some(d) = distro else {
            return Ok(None);
        };
        let version_id = text(d.version_id.as_ref())?;
        let build_id = if version_id.is_empty() {
            text(d.build_id.as_ref())?
        } else {
            String::new()
        };
        Ok(Some(Self {
            id: text(d.id.as_ref())?,
            version_id,
            build_id,
        }))
    }
}

/// Reads every package of the database in `src`. `resolve` gives the map index a listed
/// absolute path lands on, if any (see [`Resolver`]), or an error that fails the database.
pub fn read_database<S: Source + ?Sized>(
    src: &S,
    release: Option<&Release>,
    kept_bytes: usize,
    mut resolve: impl FnMut(&[u8]) -> Result<Option<usize>, ReadError>,
) -> Result<Database, ReadError> {
    let mut db = Database::default();
    let mut budget = PathBudget::default();
    // What the packages read so far may still keep ([`MAX_DATABASE_KEPT_BYTES`]).
    let mut kept = kept_bytes;
    let charge = |kept: &mut usize, bytes: usize| -> Result<(), ReadError> {
        *kept = kept.checked_sub(bytes).ok_or(ReadError::Kept)?;
        Ok(())
    };
    sqlite::read_packages(src, |blob| -> Result<(), ReadError> {
        let info = header::parse(blob)?;
        let files = info.file_names(&mut budget)?;
        if info.name.is_empty() {
            db.no_name = db.no_name.saturating_add(1);
            return Ok(());
        }
        let mut contains = BTreeSet::new();
        match files {
            FileList::Invalid => db.invalid_file_lists = db.invalid_file_lists.saturating_add(1),
            FileList::Paths(listed) => {
                for path in listed {
                    // Syft's `OwnedFiles` skips empty paths; a relative one has no place in
                    // the tree that Karst can be sure Syft would have found.
                    if path.is_empty() {
                        continue;
                    }
                    if path.first() != Some(&b'/') {
                        db.relative_paths = db.relative_paths.saturating_add(1);
                        continue;
                    }
                    if let Some(at) = resolve(&path)?
                        && contains.insert(at)
                    {
                        charge(&mut kept, CONTAINS_ENTRY_BYTES)?;
                    }
                }
            }
        }
        let package = package(&info, release, contains);
        charge(
            &mut kept,
            size_of::<RpmPackage>()
                .saturating_add(package.name.heap())
                .saturating_add(package.version.heap())
                .saturating_add(package.purl.heap())
                .saturating_add(package.source_rpm.heap()),
        )?;
        db.packages.push(package);
        Ok(())
    })?;
    Ok(db)
}

/// The package Syft would have reported for `info`, each text checked against its cap before
/// it is built: converting raw bytes or escaping them for a purl only ever makes them longer,
/// so raw bytes past a cap (for a purl, the raw fields it is made of) are over it, and only
/// text within a few times its cap is ever built.
fn package(
    info: &header::PackageInfo<'_>,
    release: Option<&Release>,
    contains: BTreeSet<usize>,
) -> RpmPackage {
    let version = if info.version.len().saturating_add(info.release.len()) > MAX_VERSION {
        Bounded::Over
    } else {
        bounded_text(&el_version(info.epoch, info.version, info.release))
    };
    let purl_floor = [
        info.name,
        info.version,
        info.release,
        info.arch,
        info.source_rpm,
    ]
    .iter()
    .fold(0usize, |n, t| n.saturating_add(t.len()));
    let purl = if purl_floor > MAX_PURL {
        Bounded::Over
    } else {
        Bounded::of(&purl(info, release))
    };
    RpmPackage {
        name: bounded_text(info.name),
        version,
        purl,
        source_rpm: bounded_text(info.source_rpm),
        contains,
    }
}

/// Syft's `toELVersion`: `epoch:version-release`, or `version-release` with no epoch.
fn el_version(epoch: Option<i32>, version: &[u8], release: &[u8]) -> Vec<u8> {
    let mut out = epoch.map_or_else(Vec::new, |e| format!("{e}:").into_bytes());
    out.extend_from_slice(version);
    out.push(b'-');
    out.extend_from_slice(release);
    out
}

/// Syft's `packageURL` for an RPM database entry, from the header's raw bytes.
pub fn purl(info: &header::PackageInfo, release: Option<&Release>) -> String {
    let mut namespace = release.map_or("", |r| r.id.as_str());
    if matches!(namespace, "rhel" | "hummingbird") {
        namespace = "redhat";
    }
    if namespace.starts_with("opensuse") {
        namespace = "opensuse";
    }
    let mut qualifiers: Vec<(&str, Vec<u8>)> = Vec::new();
    if !info.arch.is_empty() {
        qualifiers.push(("arch", info.arch.to_vec()));
    }
    if let Some(epoch) = info.epoch {
        qualifiers.push(("epoch", epoch.to_string().into_bytes()));
    }
    if !info.source_rpm.is_empty() {
        qualifiers.push(("upstream", info.source_rpm.to_vec()));
    }
    if let Some(r) = release {
        let second = if r.version_id.is_empty() {
            &r.build_id
        } else {
            &r.version_id
        };
        let parts: Vec<&str> = [r.id.as_str(), second.as_str()]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect();
        if !parts.is_empty() {
            qualifiers.push(("distro", parts.join("-").into_bytes()));
        }
    }
    // packageurl-go writes qualifiers sorted by key.
    qualifiers.sort_by(|a, b| a.0.cmp(b.0));

    let mut out = String::from("pkg:rpm/");
    for segment in namespace.split('/').filter(|s| !s.is_empty()) {
        escape(&mut out, segment.as_bytes());
        out.push('/');
    }
    escape(&mut out, info.name);
    out.push('@');
    let mut version = info.version.to_vec();
    version.push(b'-');
    version.extend_from_slice(info.release);
    escape(&mut out, &version);
    for (i, (key, value)) in qualifiers.iter().enumerate() {
        out.push(if i == 0 { '?' } else { '&' });
        escape(&mut out, key.as_bytes());
        out.push('=');
        escape(&mut out, value);
    }
    out
}

/// packageurl-go's `escape`: Go's `url.QueryEscape` with `%20` for a space, so every byte but
/// `[A-Za-z0-9._~-]` is percent-encoded in upper-case hex.
fn escape(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// Text as Go's JSON encoder writes it: valid UTF-8 kept, each byte that isn't replaced by
/// U+FFFD (one per byte, where Rust's lossy conversion gives one per invalid sequence).
pub fn go_lossy(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
    out
}

/// Finds where a listed path lands in a file map, following symlinks as stereoscope does for
/// Syft: every component that is a symlink is replaced by its target (an absolute target from
/// the tree's root, a relative one from the link's directory), up to [`MAX_LINKS`] in all.
///
/// One resolver serves one database. Each distinct directory a listed path names is resolved
/// once and cached (where it really is, and the links that took); a file then costs one lookup
/// in that directory, plus a walk only when it is itself a link. A walk builds its lookup key
/// a component at a time, never re-copying the path. All of it is charged to
/// [`MAX_RESOLVE_WORK`].
pub struct Resolver<'a> {
    files: &'a [FileEntry],
    prefix: &'a [u8],
    /// Listed directory to where it really is and the links followed; `None` when it isn't a
    /// directory of the tree.
    dirs: HashMap<Vec<u8>, Option<(Vec<u8>, usize)>>,
    /// Bytes of work left.
    work: u64,
    /// The map path being looked up: the prefix and the path so far.
    scratch: Vec<u8>,
}

/// What a map path is.
enum Lookup {
    Entry(usize),
    Dir,
    Missing,
}

/// Where a walk ends.
enum Walked {
    Entry(usize),
    /// A directory: its path with no symlink in it, and the links followed.
    Dir(Vec<u8>, usize),
    Nothing,
}

impl<'a> Resolver<'a> {
    /// A resolver over `files` (sorted by path), whose tree sits at `prefix` in the map.
    pub fn new(files: &'a [FileEntry], prefix: &'a [u8]) -> Self {
        Self::with_work(files, prefix, MAX_RESOLVE_WORK)
    }

    /// As [`Self::new`], with another work budget.
    pub fn with_work(files: &'a [FileEntry], prefix: &'a [u8], work: u64) -> Self {
        Self {
            files,
            prefix,
            dirs: HashMap::new(),
            work,
            scratch: Vec::new(),
        }
    }

    /// The work left.
    pub fn work_left(&self) -> u64 {
        self.work
    }

    fn charge(&mut self, bytes: usize) -> Result<(), ReadError> {
        self.work = self
            .work
            .checked_sub(bytes as u64)
            .ok_or(ReadError::ResolveWork)?;
        Ok(())
    }

    /// Looks up `scratch` (the prefix and a path) in the map. A binary search compares about a
    /// path's length a step; the charge is the path's length once, the search's depth being at
    /// most about 20 for any map Karst keeps.
    fn lookup(&mut self) -> Result<Lookup, ReadError> {
        self.charge(self.scratch.len())?;
        let key = self.scratch.as_slice();
        if let Ok(at) = self.files.binary_search_by(|f| f.path.as_slice().cmp(key)) {
            return Ok(Lookup::Entry(at));
        }
        self.scratch.push(b'/');
        let key = self.scratch.as_slice();
        let at = self.files.partition_point(|f| f.path.as_slice() < key);
        let dir = self.files.get(at).is_some_and(|f| f.path.starts_with(key));
        self.scratch.pop();
        Ok(if dir { Lookup::Dir } else { Lookup::Missing })
    }

    /// The map index of the entry an absolute, clean path lands on: `Ok(None)` for a
    /// directory, a path the map doesn't hold, a file used as a directory, or too many links;
    /// `Err` past the work budget.
    pub fn resolve(&mut self, path: &[u8]) -> Result<Option<usize>, ReadError> {
        self.charge(path.len())?;
        let Some(slash) = path.iter().rposition(|b| *b == b'/') else {
            return Ok(None);
        };
        let (dir, base) = (path.get(..slash), path.get(slash.saturating_add(1)..));
        let (Some(dir), Some(base)) = (dir, base) else {
            return Ok(None);
        };
        if base.is_empty() {
            return Ok(None);
        }
        let dir: &[u8] = if dir.is_empty() { b"/" } else { dir };
        let found = match self.dirs.get(dir) {
            Some(hit) => hit.clone(),
            None => {
                let walked = match self.walk(dir.to_vec(), 0)? {
                    Walked::Dir(real, links) => Some((real, links)),
                    Walked::Entry(_) | Walked::Nothing => None,
                };
                self.dirs.insert(dir.to_vec(), walked.clone());
                walked
            }
        };
        let Some((real, links)) = found else {
            return Ok(None);
        };
        self.scratch.clear();
        self.scratch.extend_from_slice(self.prefix);
        if real != b"/" {
            self.scratch.extend_from_slice(&real);
        }
        self.scratch.push(b'/');
        self.scratch.extend_from_slice(base);
        let at = match self.lookup()? {
            Lookup::Entry(at) => at,
            Lookup::Dir | Lookup::Missing => return Ok(None),
        };
        let mut file = real;
        if file != b"/" {
            file.push(b'/');
        }
        file.extend_from_slice(base);
        Ok(match self.follow(at, &file, true, links)? {
            Some(next) => match next {
                Followed::Here(at) => Some(at),
                Followed::Path(next, links) => match self.walk(next, links)? {
                    Walked::Entry(at) => Some(at),
                    Walked::Dir(..) | Walked::Nothing => None,
                },
            },
            None => None,
        })
    }

    /// What entry `at`, at `path` in the tree, leads to: itself when it isn't a link (or its
    /// target is empty, where stereoscope stops at the link), else the cleaned path its target
    /// names with the links so far. `None` for a non-directory that isn't `last`, or one link
    /// too many.
    fn follow(
        &mut self,
        at: usize,
        path: &[u8],
        last: bool,
        links: usize,
    ) -> Result<Option<Followed>, ReadError> {
        let Some(entry) = self.files.get(at) else {
            return Ok(None);
        };
        let target = match &entry.kind {
            FileKind::Symlink { target } if !target.is_empty() => target,
            _ => return Ok(last.then_some(Followed::Here(at))),
        };
        let links = links.saturating_add(1);
        if links > MAX_LINKS {
            return Ok(None);
        }
        let mut next = Vec::with_capacity(path.len().saturating_add(target.len()));
        if target.first() != Some(&b'/') {
            // The link's directory: the path up to its last `/`.
            let parent = path
                .iter()
                .rposition(|b| *b == b'/')
                .and_then(|i| path.get(..i))
                .unwrap_or_default();
            next.extend_from_slice(parent);
            next.push(b'/');
        }
        next.extend_from_slice(target);
        self.charge(next.len())?;
        let next = header::clean(&next);
        Ok((next.first() == Some(&b'/')).then_some(Followed::Path(next, links)))
    }

    /// Walks an absolute, clean path a component at a time from the root, restarting on each
    /// link, with `links` already followed.
    fn walk(&mut self, mut path: Vec<u8>, mut links: usize) -> Result<Walked, ReadError> {
        'walk: loop {
            self.charge(path.len())?;
            if path == b"/" {
                return Ok(Walked::Dir(path, links));
            }
            self.scratch.clear();
            self.scratch.extend_from_slice(self.prefix);
            // `start` is where the current component begins, after its `/`.
            let mut start = 1usize;
            loop {
                let Some(rest) = path.get(start..).filter(|r| !r.is_empty()) else {
                    // A trailing `/`: never in a clean path.
                    return Ok(Walked::Nothing);
                };
                let end = rest
                    .iter()
                    .position(|b| *b == b'/')
                    .map_or(path.len(), |i| start.saturating_add(i));
                let last = end == path.len();
                let Some(component) = path.get(start.saturating_sub(1)..end) else {
                    return Ok(Walked::Nothing);
                };
                self.scratch.extend_from_slice(component);
                match self.lookup()? {
                    Lookup::Entry(at) => {
                        let here = path.get(..end).unwrap_or_default().to_vec();
                        match self.follow(at, &here, last, links)? {
                            Some(Followed::Here(at)) => return Ok(Walked::Entry(at)),
                            Some(Followed::Path(target, followed)) => {
                                let mut next = target;
                                next.extend_from_slice(path.get(end..).unwrap_or_default());
                                self.charge(next.len())?;
                                path = header::clean(&next);
                                links = followed;
                                if path.first() != Some(&b'/') {
                                    return Ok(Walked::Nothing);
                                }
                                continue 'walk;
                            }
                            None => return Ok(Walked::Nothing),
                        }
                    }
                    Lookup::Dir if last => return Ok(Walked::Dir(path, links)),
                    Lookup::Dir => start = end.saturating_add(1),
                    Lookup::Missing => return Ok(Walked::Nothing),
                }
            }
        }
    }
}

/// Where a map entry leads ([`Resolver::follow`]).
enum Followed {
    Here(usize),
    Path(Vec<u8>, usize),
}

/// Writes one database's packages into `doc` as Syft's records: an artifact each, located at
/// `db_path` (Syft's path for the database), a `files[]` entry for each file a package
/// contains (once across databases: `added`), and a `contains` relationship to it. Records past
/// the document's count caps are counted as dropped, as the parser counts Syft's own.
///
/// Every record is charged, as it is built, to what the document may still keep
/// ([`SyftDoc`]'s `retained_left`, the budget Syft's own records were parsed against): this
/// is Karst's own memory, outside Syft's limits. A database whose records don't all fit adds
/// nothing ([`ReadError::Retained`]); what was built for it is dropped, and building stops as
/// soon as the budget runs out, so it never holds more than the budget left.
pub fn add_to_doc(
    doc: &mut SyftDoc,
    db: &Database,
    db_path: &str,
    db_number: usize,
    map: &[FileEntry],
    prefix: &[u8],
    added: &mut HashSet<usize>,
) -> Result<(), ReadError> {
    fn take<T: super::syftjson::Retained>(left: &mut Budget, item: T) -> Result<T, ReadError> {
        if left.take(&item) {
            Ok(item)
        } else {
            Err(ReadError::Retained)
        }
    }
    let mut left = doc.retained_left;
    let mut artifacts = Vec::new();
    let mut files = Vec::new();
    let mut relationships = Vec::new();
    // Files this database adds, kept apart from `added` until it is known to fit.
    let mut new_files = HashSet::new();
    for (row, package) in db.packages.iter().enumerate() {
        let id = format!("{ID_PREFIX}{db_number}-{row}");
        artifacts.push(take(
            &mut left,
            Artifact {
                id: Bounded::of(&id),
                name: package.name.clone(),
                version: package.version.clone(),
                kind: Bounded::of("rpm"),
                found_by: Bounded::of(RPM_DB_CATALOGER),
                purl: Some(package.purl.clone()),
                locations: Capped {
                    items: vec![Location {
                        path: Bounded::of(db_path),
                    }],
                    dropped: 0,
                },
                metadata: Metadata(MetadataFields {
                    source_rpm: Lenient(Some(package.source_rpm.clone())),
                    ..MetadataFields::default()
                }),
            },
        )?);
        for &at in &package.contains {
            let file_id = format!("{ID_PREFIX}f{at}");
            if !added.contains(&at) && new_files.insert(at) {
                let Some(path) = map.get(at).and_then(|e| e.path.strip_prefix(prefix)) else {
                    continue;
                };
                files.push(take(
                    &mut left,
                    File {
                        id: Bounded::of(&file_id),
                        location: FileLocation {
                            path: Bounded::of(&go_lossy(path)),
                        },
                        unknowns: Unknowns::None,
                        map_index: Some(at),
                    },
                )?);
            }
            relationships.push(take(
                &mut left,
                Relationship {
                    parent: Bounded::of(&id),
                    child: Bounded::of(&file_id),
                    kind: Bounded::of("contains"),
                },
            )?);
        }
    }
    doc.retained_left = left;
    added.extend(new_files);
    for artifact in artifacts {
        push_capped(&mut doc.artifacts, MAX_ARTIFACTS, artifact);
    }
    for file in files {
        push_capped(&mut doc.files, MAX_FILES, file);
    }
    for relationship in relationships {
        push_capped(
            &mut doc.artifact_relationships,
            MAX_RELATIONSHIPS,
            relationship,
        );
    }
    Ok(())
}

pub(super) fn push_capped<T, const N: usize, const C: bool>(
    list: &mut Capped<T, N, C>,
    cap: usize,
    item: T,
) {
    if list.items.len() < cap {
        list.items.push(item);
    } else {
        list.dropped = list.dropped.saturating_add(1);
    }
}

#[cfg(test)]
mod tests;
