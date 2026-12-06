//! The blob cache: blobs stored by SHA-256 under `<root>/blobs/sha256/<hex>`, so
//! nothing is fetched twice.
//!
//! A blob is written to a temporary file in the same directory, hashed as it is written, and
//! renamed to its digest only when the hash matches. A blob under its digest's name is therefore
//! always complete and verified. A failed or abandoned write removes its temporary file; one
//! left by a process that crashed is swept when a cache is next opened, once it is old enough
//! that no running process can still be writing it.
//!
//! Blobs stay until `karst purge`. Extracted trees beside them (`extract`) are kept only as long
//! as their user wants: `collect` evicts each tree once its artifact is indexed, so a repeat
//! collect extracts again from the cached blobs, but downloads nothing again.
//!
//! A cache root identifies itself with a marker file, `.karst-cache`, written when Karst
//! creates or adopts it. Karst never takes over, or purges, a directory without one.
//!
//! **The lock.** Processes share a cache (two stores can name one `KARST_CACHE_DIR`), so
//! whatever deletes trees takes an exclusive lock on it first, never waiting: a `collect` for
//! its whole run ([`BlobCache::lock`]: it extracts, catalogs and evicts there), [`purge`], and
//! the sweep when a cache is opened (skipped while another process holds the lock). The lock is
//! a `flock` on the marker, which stays through a purge. A second holder gets
//! [`CacheError::Busy`] at once.
//!
//! The free space on the cache's disk is read here too ([`BlobCache::disk_space`]), with
//! karst-sandbox's `statvfs`.
//!
//! Every operation here is blocking file I/O: async callers run it on a blocking thread.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

pub use karst_base::Sha256Digest;
pub use karst_sandbox::DiskSpace;
use sha2::{Digest, Sha256};

pub(crate) const DIR_MODE: u32 = 0o700;
pub(crate) const FILE_MODE: u32 = 0o600;
/// Temporary files start with a dot, which no digest's hex name does.
pub(crate) const TEMP_PREFIX: &str = ".partial-";
/// The package catalog's work directory under the cache root (`catalog::runner`).
pub(crate) const CATALOG_DIR: &str = "catalog";
/// A temporary file untouched for this long belongs to no running write: a write streams its
/// download continuously, under a deadline far shorter than this.
const STALE_AFTER: Duration = Duration::from_secs(60 * 60);
/// An extracted generation (see `extract`) nobody has used for this long is removed when a cache
/// is opened. Using one marks it; a refresh writes a new generation rather than touching it.
const GENERATION_STALE_AFTER: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Lowercase hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// A cache operation that failed.
#[derive(Debug)]
pub enum CacheError {
    /// A file system operation failed.
    Io {
        action: &'static str,
        path: PathBuf,
        kind: io::ErrorKind,
    },
    /// The content written does not have the expected digest. Nothing was kept.
    Mismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    /// No cache directory: neither `KARST_CACHE_DIR`, `XDG_CACHE_HOME` nor `HOME` is set to
    /// an absolute path.
    NoHome,
    /// `KARST_CACHE_DIR` is set to a relative path.
    RelativeRoot { path: PathBuf },
    /// The root exists, holds other things and has no marker: it is not Karst's to use.
    NotACache { root: PathBuf },
    /// The root has no marker: it is not Karst's to purge.
    Unmarked { root: PathBuf },
    /// A directory Karst owns (`blobs`, `blobs/sha256`, `extracted`) is a symlink or not a
    /// directory: Karst never follows it.
    NotADirectory { path: PathBuf },
    /// Another process holds the cache's lock ([`BlobCache::lock`]).
    Busy { root: PathBuf },
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { action, path, kind } => {
                write!(f, "could not {action} {}: {kind}", path.display())
            }
            Self::Mismatch { expected, actual } => write!(
                f,
                "the content's digest is {actual}, not the expected {expected}"
            ),
            Self::NoHome => f.write_str(
                "no artifact cache directory: set KARST_CACHE_DIR, XDG_CACHE_HOME or HOME to an \
                 absolute path, or collect with --no-artifacts",
            ),
            Self::RelativeRoot { path } => write!(
                f,
                "{CACHE_DIR_VARIABLE} must be an absolute path, not {}",
                path.display()
            ),
            Self::NotACache { root } => write!(
                f,
                "{} is not empty and has no {MARKER} marker, so it is not a Karst cache; refusing \
                 to use it. Set {CACHE_DIR_VARIABLE} to a new or empty directory, or collect with \
                 --no-artifacts",
                root.display()
            ),
            Self::NotADirectory { path } => write!(
                f,
                "{} is a symlink or not a directory; refusing to use or purge it",
                path.display()
            ),
            Self::Unmarked { root } => write!(
                f,
                "{} has no {MARKER} marker, so Karst did not create it; refusing to purge it",
                root.display()
            ),
            Self::Busy { root } => write!(
                f,
                "the artifact cache {} is in use by another karst collect or purge; run this \
                 once it has finished, or set {CACHE_DIR_VARIABLE} to another directory",
                root.display()
            ),
        }
    }
}

impl std::error::Error for CacheError {}

pub(crate) fn io_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> CacheError {
    move |e| CacheError::Io {
        action,
        path: path.to_owned(),
        kind: e.kind(),
    }
}

/// The environment variable that names the cache root, overriding the default.
pub const CACHE_DIR_VARIABLE: &str = "KARST_CACHE_DIR";

/// The file that marks a directory as a Karst cache root.
pub const MARKER: &str = ".karst-cache";
const MARKER_CONTENT: &str = "karst artifact cache, version 1\n";

/// A name Karst gives files under `blobs/sha256` and `extracted`: a SHA-256 in lowercase hex,
/// or a temporary file or directory.
fn karst_shaped(name: &str) -> bool {
    name.starts_with(TEMP_PREFIX)
        || (name.len() == 64
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Whether `name`, in `<root>/catalog/`, is a directory the package catalog's runner gives
/// (`catalog::runner`): `.bin-<pid>-<n>` for its copy of karst-syft, `.run-<pid>-<n>` for a
/// run's output and scratch.
fn catalog_shaped(name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(".bin-")
        .or_else(|| name.strip_prefix(".run-"))
    else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    matches!(rest.split_once('-'), Some((pid, n)) if digits(pid) && digits(n))
}

/// An exclusive hold on a cache: while it is held, no other process extracts into, evicts
/// from, sweeps or purges it. Released when dropped.
#[derive(Debug)]
pub struct CacheLock {
    _marker: File,
}

/// Takes `root`'s lock at once, or fails with [`CacheError::Busy`].
fn lock_root(root: &Path) -> Result<CacheLock, CacheError> {
    let path = root.join(MARKER);
    let marker = File::open(&path).map_err(io_error("open", &path))?;
    match marker.try_lock() {
        Ok(()) => Ok(CacheLock { _marker: marker }),
        Err(TryLockError::WouldBlock) => Err(CacheError::Busy {
            root: root.to_owned(),
        }),
        Err(TryLockError::Error(e)) => Err(io_error("lock", &path)(e)),
    }
}

/// Whether `root` may be purged: `Ok(false)` if it does not exist (nothing to purge), an error
/// if it has no marker. Deletes nothing.
///
/// Karst's directories under it, `blobs`, `blobs/sha256`, `extracted` and `catalog`, must each
/// be missing or a real directory: a symlink or anything else is refused here, before anything
/// is deleted anywhere.
pub fn check_purgeable(root: &Path) -> Result<bool, CacheError> {
    match fs::metadata(root) {
        Ok(_) if root.join(MARKER).is_file() => {
            let blobs = root.join("blobs");
            for dir in [
                blobs.join("sha256"),
                blobs,
                root.join("extracted"),
                root.join(CATALOG_DIR),
            ] {
                existing_dir(&dir)?;
            }
            Ok(true)
        }
        Ok(_) => Err(CacheError::Unmarked {
            root: root.to_owned(),
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_error("read", root)(e)),
    }
}

/// What [`purge`] removed, and what it left.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cleared {
    /// Blobs removed.
    pub blobs: u64,
    /// Extracted trees removed.
    pub extracted: u64,
    /// The package catalog's work directories removed: karst-syft copies and run directories
    /// a run left behind.
    pub catalog: u64,
    /// Files with names Karst never gives, left in place.
    pub left: Vec<PathBuf>,
    /// Karst's own entries that could not be removed. The purge goes on past each one and then
    /// fails with the first one's error.
    pub failed: Vec<PathBuf>,
}

/// A purge that stopped part way or left something of Karst's behind: what it had removed,
/// what it could not remove, and the first error.
#[derive(Debug)]
pub struct PurgeError {
    /// Boxed: its lists would make every `Result` carrying this error large.
    pub cleared: Box<Cleared>,
    pub error: CacheError,
}

impl fmt::Display for PurgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (after removing {} blob(s) and {} extracted tree(s)",
            self.error, self.cleared.blobs, self.cleared.extracted
        )?;
        match self.cleared.failed.len() {
            0 => write!(f, ")"),
            n => write!(f, "; {n} of Karst's entries could not be removed)"),
        }
    }
}

impl std::error::Error for PurgeError {}

/// Removes what Karst cached under `root`: the files in `blobs/sha256` and `extracted` with
/// names Karst gives (see [`karst_shaped`]), and the package catalog's work directories in
/// `catalog` (see [`catalog_shaped`]). Anything else is left and reported. Nothing is followed
/// through a symlink: a link with a Karst name is removed as a link. A root
/// without the marker is refused, and nothing is deleted; one that does not exist holds
/// nothing. The root and its marker stay. A cache another process holds the lock on is refused
/// ([`CacheError::Busy`]), and nothing is deleted.
pub fn purge(root: &Path) -> Result<Cleared, PurgeError> {
    let lock = match lock_for_purge(root) {
        Ok(lock) => lock,
        Err(error) => {
            return Err(PurgeError {
                cleared: Box::default(),
                error,
            });
        }
    };
    purge_held(root, lock.as_ref())
}

/// Takes `root`'s lock for a purge, at once or [`CacheError::Busy`]: `Ok(None)` when `root`
/// has no marker (nothing Karst's to lock; [`check_purgeable`] decides what that means). A
/// caller that deletes anything else first (the store's snapshots) takes this before, and
/// passes it to [`purge_held`], so a cache in use refuses the whole purge with nothing deleted.
pub fn lock_for_purge(root: &Path) -> Result<Option<CacheLock>, CacheError> {
    if root.join(MARKER).is_file() {
        lock_root(root).map(Some)
    } else {
        Ok(None)
    }
}

/// [`purge`] with the lock [`lock_for_purge`] gave already held (`None`: there was no marker,
/// which [`check_purgeable`] then refuses or treats as nothing to purge).
pub fn purge_held(root: &Path, _lock: Option<&CacheLock>) -> Result<Cleared, PurgeError> {
    let cleared = Cleared::default();
    match check_purgeable(root) {
        Ok(true) => {}
        Ok(false) => return Ok(cleared),
        Err(error) => {
            return Err(PurgeError {
                cleared: Box::new(cleared),
                error,
            });
        }
    }
    clear(root)
}

/// The deletion itself, under the lock.
fn clear(root: &Path) -> Result<Cleared, PurgeError> {
    let mut cleared = Cleared::default();
    let blobs = root.join("blobs");
    let sha256 = blobs.join("sha256");
    let extracted = root.join("extracted");
    let catalog = root.join(CATALOG_DIR);
    // Karst's directories are checked before anything is deleted: one that is a symlink could
    // lead anywhere, so the whole purge is refused.
    for dir in [&blobs, &sha256, &extracted, &catalog] {
        if let Err(error) = existing_dir(dir) {
            return Err(PurgeError {
                cleared: Box::new(cleared),
                error,
            });
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Holds {
        Blobs,
        Trees,
        CatalogWork,
    }
    let mut first_failure = None;
    for (dir, holds) in [
        (&sha256, Holds::Blobs),
        (&extracted, Holds::Trees),
        (&catalog, Holds::CatalogWork),
    ] {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                let error = io_error("read", dir)(e);
                return Err(PurgeError {
                    cleared: Box::new(cleared),
                    error,
                });
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    let error = io_error("read", dir)(e);
                    return Err(PurgeError {
                        cleared: Box::new(cleared),
                        error,
                    });
                }
            };
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            // Decided by the entry itself, never what it points to.
            let kind = match fs::symlink_metadata(&path) {
                Ok(meta) => meta.file_type(),
                Err(e) => {
                    let error = io_error("read", &path)(e);
                    return Err(PurgeError {
                        cleared: Box::new(cleared),
                        error,
                    });
                }
            };
            let shaped = match holds {
                Holds::Blobs | Holds::Trees => karst_shaped(&name),
                Holds::CatalogWork => catalog_shaped(&name),
            };
            let removed = if !shaped {
                None
            } else if kind.is_symlink() {
                // Removed as a link; its target is never touched.
                Some(fs::remove_file(&path))
            } else if holds == Holds::Blobs && kind.is_file() {
                Some(fs::remove_file(&path))
            } else if holds != Holds::Blobs && kind.is_dir() {
                // remove_dir_all does not follow symlinks inside the tree: it removes the
                // links themselves.
                Some(fs::remove_dir_all(&path))
            } else {
                None
            };
            match removed {
                None => cleared.left.push(path),
                // One entry Karst can't remove (a tree too deep for the open-file limit, say)
                // must not keep the rest on disk: note it and go on.
                Some(Err(e)) => {
                    first_failure.get_or_insert_with(|| io_error("remove", &path)(e));
                    cleared.failed.push(path);
                }
                Some(Ok(())) => {
                    let counted = !kind.is_symlink() && !name.starts_with(TEMP_PREFIX);
                    match (counted, holds) {
                        (false, _) => {}
                        (true, Holds::Blobs) => cleared.blobs += 1,
                        (true, Holds::Trees) => cleared.extracted += 1,
                        (true, Holds::CatalogWork) => cleared.catalog += 1,
                    }
                }
            }
        }
    }
    // Emptied directories go too; one still holding something unknown stays.
    for dir in [sha256, blobs, extracted, catalog] {
        let _ = fs::remove_dir(dir);
    }
    cleared.left.sort();
    cleared.failed.sort();
    match first_failure {
        Some(error) => Err(PurgeError {
            cleared: Box::new(cleared),
            error,
        }),
        None => Ok(cleared),
    }
}

/// `Ok` if `dir` is missing or a real directory; an error if it is a symlink or anything else.
pub(crate) fn existing_dir(dir: &Path) -> Result<(), CacheError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Ok(_) => Err(CacheError::NotADirectory {
            path: dir.to_owned(),
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_error("read", dir)(e)),
    }
}

/// Makes `dir` a real directory Karst owns: created `0700` if missing; refused if it is a
/// symlink or not a directory.
pub(crate) fn ensure_dir(dir: &Path) -> Result<(), CacheError> {
    existing_dir(dir)?;
    match DirBuilder::new().mode(DIR_MODE).create(dir) {
        Ok(()) => Ok(()),
        // Present already, or created by another process meanwhile: check it again.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => existing_dir(dir),
        Err(e) => Err(io_error("create", dir)(e)),
    }
}

/// Blobs by digest under `<root>/blobs/sha256/`.
#[derive(Debug, Clone)]
pub struct BlobCache {
    root: PathBuf,
    blobs: PathBuf,
}

/// Whether a root without the marker may become a cache: only if it is empty.
fn adoptable(root: &Path) -> Result<bool, CacheError> {
    let mut entries = fs::read_dir(root).map_err(io_error("read", root))?;
    match entries.next() {
        None => Ok(true),
        Some(Ok(_)) => Ok(false),
        Some(Err(e)) => Err(io_error("read", root)(e)),
    }
}

fn write_marker(root: &Path) -> Result<(), CacheError> {
    let path = root.join(MARKER);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&path);
    match file {
        Ok(mut file) => file
            .write_all(MARKER_CONTENT.as_bytes())
            .map_err(io_error("write", &path)),
        // Another process marked it first.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(io_error("create", &path)(e)),
    }
}

/// Makes temporary file names unique within the process; the process ID makes them unique
/// across processes sharing a cache.
pub(crate) static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

impl BlobCache {
    /// `$KARST_CACHE_DIR`, else `$XDG_CACHE_HOME/karst`, else `~/.cache/karst`.
    /// `KARST_CACHE_DIR` must be absolute; a relative `XDG_CACHE_HOME` or `HOME` is ignored, as
    /// the XDG specification says.
    pub fn default_root() -> Result<PathBuf, CacheError> {
        let absolute = |var: &str| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        if let Some(root) = std::env::var_os(CACHE_DIR_VARIABLE).filter(|v| !v.is_empty()) {
            let root = PathBuf::from(root);
            return if root.is_absolute() {
                Ok(root)
            } else {
                Err(CacheError::RelativeRoot { path: root })
            };
        }
        if let Some(cache) = absolute("XDG_CACHE_HOME") {
            return Ok(cache.join("karst"));
        }
        absolute("HOME")
            .map(|home| home.join(".cache/karst"))
            .ok_or(CacheError::NoHome)
    }

    /// Opens the cache at `root`, removing temporary files older than an hour (see
    /// [`STALE_AFTER`]) and generations unused for 30 days, unless another process holds the
    /// lock. It doesn't keep the lock: a caller that extracts takes it ([`BlobCache::lock`]).
    ///
    /// - A root that does not exist is created, `0700`, with the marker.
    /// - An existing root is used if it has the marker. One without is adopted (the marker
    ///   written) only if it is empty; otherwise it is refused, never taken over.
    /// - `blobs` or `blobs/sha256` that is a symlink, or not a directory, is refused.
    /// - An existing root's permissions are left as they are. The directories Karst creates
    ///   under it, `blobs` and `blobs/sha256`, are `0700`.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, CacheError> {
        let root = root.into();
        match fs::metadata(&root) {
            Ok(meta) if !meta.is_dir() => return Err(CacheError::NotACache { root }),
            Ok(_) => {
                if !root.join(MARKER).is_file() {
                    if !adoptable(&root)? {
                        return Err(CacheError::NotACache { root });
                    }
                    write_marker(&root)?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(DIR_MODE)
                    .create(&root)
                    .map_err(io_error("create", &root))?;
                write_marker(&root)?;
            }
            Err(e) => return Err(io_error("read", &root)(e)),
        }
        let blobs = root.join("blobs").join("sha256");
        for dir in [root.join("blobs"), blobs.clone()] {
            ensure_dir(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(DIR_MODE))
                .map_err(io_error("restrict", &dir))?;
        }
        let cache = Self { root, blobs };
        // Only under the lock: a sweep never removes what another process is using.
        if let Ok(_lock) = lock_root(&cache.root) {
            cache.sweep(SystemTime::now());
        }
        Ok(cache)
    }

    /// Takes the cache's lock for the caller's run, or fails at once with
    /// [`CacheError::Busy`] if another process holds it (see **The lock**).
    pub fn lock(&self) -> Result<CacheLock, CacheError> {
        lock_root(&self.root)
    }

    /// The space on the cache's disk.
    pub fn disk_space(&self) -> io::Result<DiskSpace> {
        karst_sandbox::disk_space(&self.root)
    }

    /// Removes temporary files and extraction directories last modified more than
    /// [`STALE_AFTER`] before `now`. Best effort: one that cannot be read or removed is left for
    /// the next sweep. A running extraction touches its directory as it goes (see
    /// `extract::Staging`), so only an abandoned one is ever this old.
    fn sweep(&self, now: SystemTime) {
        let age = |meta: &fs::Metadata| {
            meta.modified()
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
        };
        let extracted = self.root.join("extracted");
        // Never swept through a symlinked `extracted`: it could lead anywhere.
        if let (Ok(()), Ok(entries)) = (existing_dir(&extracted), fs::read_dir(&extracted)) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let limit = if name.starts_with(TEMP_PREFIX) {
                    STALE_AFTER
                } else if karst_shaped(&name) {
                    GENERATION_STALE_AFTER
                } else {
                    continue;
                };
                // `DirEntry::metadata` does not follow symlinks: a link is never swept through.
                let stale = entry
                    .metadata()
                    .ok()
                    .filter(|m| m.file_type().is_dir())
                    .and_then(|m| age(&m));
                if stale.is_some_and(|age| age > limit) {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        let Ok(entries) = fs::read_dir(&self.blobs) else {
            return;
        };
        for entry in entries.flatten() {
            if !entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
                continue;
            }
            let stale = entry.metadata().ok().filter(|m| m.is_file()).and_then(|m| {
                m.modified()
                    .ok()
                    .and_then(|modified| now.duration_since(modified).ok())
            });
            if stale.is_some_and(|age| age > STALE_AFTER) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// The cache root, which holds the marker, `blobs/` and `extracted/`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where the blob with `digest` is, or would be, stored.
    pub fn path(&self, digest: &Sha256Digest) -> PathBuf {
        self.blobs.join(digest.hex())
    }

    /// The cached blob with `digest`, if there is one. A missing directory (a concurrent
    /// purge) is a miss.
    pub fn get(&self, digest: &Sha256Digest) -> Option<PathBuf> {
        let path = self.path(digest);
        // A symlink is never a blob this cache wrote.
        fs::symlink_metadata(&path)
            .is_ok_and(|m| m.file_type().is_file())
            .then_some(path)
    }

    /// Starts writing the blob with digest `expected`: write its content to the returned
    /// [`PendingBlob`], then [`commit`](PendingBlob::commit) it. Dropped uncommitted, it
    /// removes its temporary file.
    ///
    /// The blob directories are recreated if a purge removed them since the cache was opened,
    /// so a concurrent purge costs only a download.
    pub fn begin(&self, expected: Sha256Digest) -> Result<PendingBlob, CacheError> {
        ensure_dir(&self.root.join("blobs"))?;
        ensure_dir(&self.blobs)?;
        let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temp = self.blobs.join(format!(
            "{TEMP_PREFIX}{}-{}-{n}",
            expected.hex(),
            std::process::id()
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&temp)
            .map_err(io_error("create", &temp))?;
        Ok(PendingBlob {
            file: Some(file),
            temp,
            target: self.path(&expected),
            expected,
            hasher: Sha256::new(),
        })
    }
}

/// A blob being written: hashed as it is written, stored only by [`commit`](Self::commit).
#[derive(Debug)]
pub struct PendingBlob {
    /// `None` once committed.
    file: Option<File>,
    temp: PathBuf,
    target: PathBuf,
    expected: Sha256Digest,
    hasher: Sha256,
}

impl PendingBlob {
    /// Verifies the content against the expected digest and stores it under that digest's
    /// name. A mismatch, or any failure, removes the temporary file.
    pub fn commit(mut self) -> Result<PathBuf, CacheError> {
        // Present until commit, which consumes the blob.
        let Some(file) = self.file.take() else {
            return Err(CacheError::Io {
                action: "commit",
                path: self.temp.clone(),
                kind: io::ErrorKind::NotFound,
            });
        };
        let actual = Sha256Digest::new(std::mem::take(&mut self.hasher).finalize().into());
        let result = if actual == self.expected {
            // Durable before it is named: a crash must never leave a short file under the
            // digest's name, which every later run would trust.
            file.sync_all()
                .map_err(io_error("sync", &self.temp))
                .and_then(|()| {
                    fs::rename(&self.temp, &self.target).map_err(io_error("store", &self.target))
                })
        } else {
            Err(CacheError::Mismatch {
                expected: self.expected,
                actual,
            })
        };
        drop(file);
        match result {
            Ok(()) => Ok(self.target.clone()),
            Err(e) => {
                let _ = fs::remove_file(&self.temp);
                Err(e)
            }
        }
    }
}

impl Write for PendingBlob {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(file) = self.file.as_mut() else {
            return Err(io::Error::other("the blob was already committed"));
        };
        let written = file.write(buf)?;
        self.hasher.update(buf.get(..written).unwrap_or_default());
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), Write::flush)
    }
}

impl Drop for PendingBlob {
    fn drop(&mut self) {
        // Not committed: the content is incomplete or unverified.
        if self.file.take().is_some() {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A fresh directory for one test, removed when the guard is dropped.
    fn temp_root(name: &str) -> std::io::Result<crate::test_dir::TestDir> {
        crate::test_dir::TestDir::new(&format!("cache-{name}"))
    }

    fn entries(cache: &BlobCache) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&cache.blobs)? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    /// Writes `content` as the blob `expected`, as a download does.
    fn put(
        cache: &BlobCache,
        expected: Sha256Digest,
        content: &[u8],
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let mut pending = cache.begin(expected)?;
        pending.write_all(content)?;
        Ok(pending.commit()?)
    }

    #[test]
    fn miss_then_put_then_hit() -> TestResult {
        let root = temp_root("hit")?;
        let cache = BlobCache::new(&root)?;
        let digest = Sha256Digest::of(b"package bytes");
        assert!(cache.get(&digest).is_none(), "a miss");
        let path = put(&cache, digest, b"package bytes")?;
        assert_eq!(cache.get(&digest), Some(path.clone()), "a hit");
        assert_eq!(fs::read(&path)?, b"package bytes");
        assert_eq!(
            entries(&cache)?,
            [digest.hex()],
            "no temporary file is left"
        );
        let mode = |p: &Path| fs::metadata(p).map(|m| m.permissions().mode() & 0o777);
        assert_eq!(mode(&path)?, FILE_MODE);
        for dir in [root.to_path_buf(), root.join("blobs"), cache.blobs.clone()] {
            assert_eq!(mode(&dir)?, DIR_MODE, "{}", dir.display());
        }
        // Opening it again keeps the blob.
        let reopened = BlobCache::new(&root)?;
        assert!(reopened.get(&digest).is_some());
        Ok(())
    }

    #[test]
    fn a_mismatch_leaves_nothing_behind() -> TestResult {
        let root = temp_root("mismatch")?;
        let cache = BlobCache::new(&root)?;
        let digest = Sha256Digest::of(b"expected");
        let mut pending = cache.begin(digest)?;
        pending.write_all(b"something else")?;
        match pending.commit() {
            Err(CacheError::Mismatch { expected, actual }) => {
                assert_eq!(expected, digest);
                assert_eq!(actual, Sha256Digest::of(b"something else"));
            }
            other => return Err(format!("expected a mismatch, got {other:?}").into()),
        }
        assert!(cache.get(&digest).is_none());
        assert!(entries(&cache)?.is_empty(), "{:?}", entries(&cache)?);
        Ok(())
    }

    #[test]
    fn an_abandoned_write_leaves_nothing_behind() -> TestResult {
        let root = temp_root("abandoned")?;
        let cache = BlobCache::new(&root)?;
        let digest = Sha256Digest::of(b"whole");
        let mut pending = cache.begin(digest)?;
        pending.write_all(b"wh")?;
        assert_eq!(entries(&cache)?.len(), 1, "the temporary file exists");
        drop(pending);
        assert!(entries(&cache)?.is_empty(), "{:?}", entries(&cache)?);
        assert!(cache.get(&digest).is_none());
        Ok(())
    }

    #[test]
    fn stale_temporary_files_are_swept_and_fresh_ones_kept() -> TestResult {
        let root = temp_root("sweep")?;
        let cache = BlobCache::new(&root)?;
        let digest = Sha256Digest::of(b"blob");
        let blob = put(&cache, digest, b"blob")?;
        let stale = cache.blobs.join(format!("{TEMP_PREFIX}stale-1-0"));
        let fresh = cache.blobs.join(format!("{TEMP_PREFIX}fresh-1-0"));
        fs::write(&stale, b"half")?;
        fs::write(&fresh, b"half")?;
        let two_hours_ago = SystemTime::now() - Duration::from_secs(2 * 60 * 60);
        File::options()
            .write(true)
            .open(&stale)?
            .set_modified(two_hours_ago)?;
        // An old blob is never swept, whatever its age.
        File::options()
            .write(true)
            .open(&blob)?
            .set_modified(two_hours_ago)?;
        // Extraction staging directories likewise: an abandoned one goes, a live one stays.
        let extracted = root.join("extracted");
        let abandoned = extracted.join(format!("{TEMP_PREFIX}abandoned-1-0"));
        let running = extracted.join(format!("{TEMP_PREFIX}running-1-0"));
        fs::create_dir_all(abandoned.join("root/deep"))?;
        fs::create_dir_all(&running)?;
        File::open(&abandoned)?.set_modified(two_hours_ago)?;
        // Generations: one unused for over 30 days goes, a recent one stays.
        let old_generation = extracted.join("a".repeat(64));
        let recent_generation = extracted.join("b".repeat(64));
        fs::create_dir_all(old_generation.join("root"))?;
        fs::create_dir_all(recent_generation.join("root"))?;
        File::open(&old_generation)?
            .set_modified(SystemTime::now() - Duration::from_secs(31 * 24 * 60 * 60))?;
        let reopened = BlobCache::new(&root)?;
        assert!(!abandoned.exists(), "the abandoned extraction was swept");
        assert!(running.exists(), "an extraction in progress is left alone");
        assert!(!old_generation.exists(), "an unused generation was swept");
        assert!(
            recent_generation.exists(),
            "a recently used generation is kept"
        );
        assert!(!stale.exists(), "the stale temporary file was swept");
        assert!(fresh.exists(), "a write in progress is left alone");
        assert!(reopened.get(&digest).is_some());
        Ok(())
    }

    #[test]
    fn a_held_lock_refuses_another_holder_purge_and_the_sweep() -> TestResult {
        let root = temp_root("lock")?;
        let cache = BlobCache::new(&root)?;
        let held = cache.lock()?;
        // Another open of the same cache, as a second collect's: refused at once, by name.
        let other = BlobCache::new(&root)?;
        match other.lock() {
            Err(CacheError::Busy { root: busy }) => assert_eq!(busy, cache.root()),
            got => return Err(format!("{got:?}").into()),
        }
        let refused = purge(cache.root())
            .err()
            .ok_or("purged under a held lock")?;
        assert!(matches!(refused.error, CacheError::Busy { .. }));
        assert!(
            refused
                .error
                .to_string()
                .contains(&cache.root().display().to_string())
        );
        // Opening sweeps only without the lock held: an abandoned staging directory stays.
        let abandoned = root
            .join("extracted")
            .join(format!("{TEMP_PREFIX}abandoned-1-0"));
        fs::create_dir_all(&abandoned)?;
        File::open(&abandoned)?
            .set_modified(SystemTime::now() - Duration::from_secs(2 * 60 * 60))?;
        BlobCache::new(&root)?;
        assert!(abandoned.exists(), "swept under another holder's lock");
        drop(held);
        BlobCache::new(&root)?;
        assert!(!abandoned.exists(), "not swept once the lock was free");
        drop(other.lock()?);
        Ok(())
    }

    #[test]
    fn purge_removes_only_what_karst_named() -> TestResult {
        let root = temp_root("purge")?;
        let cache = BlobCache::new(&root)?;
        put(&cache, Sha256Digest::of(b"one"), b"one")?;
        put(&cache, Sha256Digest::of(b"two"), b"two")?;
        let tree = root.join("extracted").join(Sha256Digest::of(b"one").hex());
        fs::create_dir_all(tree.join("opt"))?;
        let stray = root.join("blobs/sha256/notes.txt");
        fs::write(&stray, b"the operator's")?;
        fs::write(root.join("mine.txt"), b"the operator's")?;
        let cleared = purge(&root)?;
        assert_eq!((cleared.blobs, cleared.extracted), (2, 1));
        assert_eq!(cleared.left, std::slice::from_ref(&stray));
        assert!(stray.exists(), "an unknown name is left");
        assert!(!tree.exists());
        assert!(
            !root.join("extracted").exists(),
            "an emptied directory goes"
        );
        assert!(root.join("mine.txt").exists() && root.join(MARKER).exists());
        assert_eq!(purge(&root.join("never-made"))?, Cleared::default());
        Ok(())
    }

    #[test]
    fn purge_goes_on_past_an_entry_it_cannot_remove() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("purge-stuck")?;
        let cache = BlobCache::new(&root)?;
        put(&cache, Sha256Digest::of(b"one"), b"one")?;
        let extracted = root.join("extracted");
        let stuck = extracted.join(Sha256Digest::of(b"one").hex());
        let other = extracted.join(Sha256Digest::of(b"two").hex());
        let locked = stuck.join("locked");
        fs::create_dir_all(&locked)?;
        fs::write(locked.join("file"), b"x")?;
        fs::create_dir_all(other.join("opt"))?;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))?;
        if fs::write(locked.join("probe"), b"").is_ok() {
            // Root (CI's container) writes into a read-only directory anyway, and removes
            // from it too: nothing here can fail to be removed.
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
            return Ok(());
        }
        let result = purge(&root);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
        let Err(error) = result else {
            return Err("a tree that could not be removed must fail the purge".into());
        };
        // Everything else went, and the stuck tree is named.
        assert_eq!((error.cleared.blobs, error.cleared.extracted), (1, 1));
        assert_eq!(error.cleared.failed, std::slice::from_ref(&stuck));
        assert!(!other.exists());
        assert!(stuck.exists());
        Ok(())
    }

    #[test]
    fn purge_clears_the_catalogs_work_directories() -> TestResult {
        let root = temp_root("purge-catalog")?;
        let _cache = BlobCache::new(&root)?;
        let catalog = root.join(CATALOG_DIR);
        let copy = catalog.join(".bin-123-0");
        let run = catalog.join(".run-123-1");
        fs::create_dir_all(&copy)?;
        fs::write(copy.join("karst-syft"), b"binary")?;
        fs::create_dir_all(run.join("scratch/deep"))?;
        fs::write(run.join("scratch/deep/archive.jar"), b"copy")?;
        let stray = catalog.join("notes.txt");
        fs::write(&stray, b"the operator's")?;
        let cleared = purge(&root)?;
        assert_eq!(cleared.catalog, 2);
        assert!(!copy.exists() && !run.exists());
        assert_eq!(cleared.left, std::slice::from_ref(&stray));
        // Emptied, the directory goes too.
        fs::remove_file(&stray)?;
        assert_eq!(purge(&root)?.catalog, 0);
        assert!(!catalog.exists());
        for (name, shaped) in [
            (".bin-1-2", true),
            (".run-42-0", true),
            (".run-42", false),
            (".run--1", false),
            (".tmp-1-2", false),
            ("run-1-2", false),
        ] {
            assert_eq!(catalog_shaped(name), shaped, "{name}");
        }
        Ok(())
    }

    #[test]
    fn purge_refuses_a_symlinked_catalog_and_removes_a_linked_run_as_a_link() -> TestResult {
        use std::os::unix::fs::symlink;
        let outside = temp_root("purge-catalog-outside")?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("keep.txt"), b"mine")?;
        // A symlinked `catalog`: refused, nothing deleted.
        let root = temp_root("purge-catalog-symlinked")?;
        let cache = BlobCache::new(&root)?;
        let blob = put(&cache, Sha256Digest::of(b"one"), b"one")?;
        symlink(&outside, root.join(CATALOG_DIR))?;
        match purge(&root) {
            Err(PurgeError {
                error: CacheError::NotADirectory { .. },
                cleared,
            }) => assert_eq!(*cleared, Cleared::default()),
            other => return Err(format!("expected a refusal, got {other:?}").into()),
        }
        assert!(blob.exists() && outside.join("keep.txt").exists());
        // A run directory that is a symlink: removed as a link, its target untouched.
        let root = temp_root("purge-catalog-link")?;
        let _cache = BlobCache::new(&root)?;
        fs::create_dir_all(root.join(CATALOG_DIR))?;
        let link = root.join(CATALOG_DIR).join(".run-1-1");
        symlink(&outside, &link)?;
        let cleared = purge(&root)?;
        assert_eq!(cleared.catalog, 0, "a link is not counted");
        assert!(fs::symlink_metadata(&link).is_err());
        assert!(outside.join("keep.txt").exists());
        Ok(())
    }

    #[test]
    fn purge_refuses_a_root_without_the_marker() -> TestResult {
        let root = temp_root("purge-unmarked")?;
        let blob = root.join("blobs/sha256").join("ab".repeat(32));
        fs::create_dir_all(root.join("blobs/sha256"))?;
        fs::write(&blob, b"zip")?;
        match purge(&root) {
            Err(PurgeError {
                error: CacheError::Unmarked { .. },
                cleared,
            }) => assert_eq!(*cleared, Cleared::default()),
            other => return Err(format!("expected a refusal, got {other:?}").into()),
        }
        assert!(blob.exists(), "nothing deleted");
        Ok(())
    }

    #[test]
    fn a_foreign_root_is_refused_and_an_existing_roots_mode_kept() -> TestResult {
        // Someone else's directory: refused, untouched.
        let root = temp_root("foreign")?;
        fs::create_dir_all(&root)?;
        fs::write(root.join("thesis.tex"), b"mine")?;
        assert!(matches!(
            BlobCache::new(&root),
            Err(CacheError::NotACache { .. })
        ));
        assert!(!root.join(MARKER).exists() && !root.join("blobs").exists());

        // An empty directory the operator made: adopted, its mode left alone.
        let root = temp_root("empty")?;
        fs::create_dir_all(&root)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o750))?;
        BlobCache::new(&root)?;
        let mode = |p: &Path| fs::metadata(p).map(|m| m.permissions().mode() & 0o777);
        assert_eq!(mode(&root)?, 0o750);
        assert_eq!(mode(&root.join("blobs"))?, DIR_MODE);
        assert!(root.join(MARKER).is_file());

        // Something shaped like a cache but unmarked: refused, untouched.
        let root = temp_root("unmarked")?;
        let important = root
            .join("blobs/sha256")
            .join("ab".repeat(32))
            .join("important.txt");
        fs::create_dir_all(important.parent().ok_or("no parent")?)?;
        fs::write(&important, b"mine")?;
        assert!(matches!(
            BlobCache::new(&root),
            Err(CacheError::NotACache { .. })
        ));
        assert!(important.exists() && !root.join(MARKER).exists());
        Ok(())
    }

    #[test]
    fn symlinked_cache_directories_are_refused() -> TestResult {
        use std::os::unix::fs::symlink;
        let outside = temp_root("outside")?;
        let precious = outside.join("ab".repeat(32));
        fs::create_dir_all(&precious)?;
        fs::write(precious.join("keep.txt"), b"mine")?;

        // A symlinked `extracted`: purge refuses and deletes nothing.
        let root = temp_root("symlinked-extracted")?;
        let cache = BlobCache::new(&root)?;
        let blob = put(&cache, Sha256Digest::of(b"one"), b"one")?;
        symlink(&outside, root.join("extracted"))?;
        match purge(&root) {
            Err(PurgeError {
                error: CacheError::NotADirectory { .. },
                cleared,
            }) => assert_eq!(*cleared, Cleared::default()),
            other => return Err(format!("expected a refusal, got {other:?}").into()),
        }
        assert!(
            precious.join("keep.txt").exists(),
            "the target is untouched"
        );
        assert!(blob.exists(), "nothing deleted");

        // A symlinked `blobs`: the cache refuses to open.
        let root = temp_root("symlinked-blobs")?;
        fs::create_dir_all(&root)?;
        fs::write(root.join(MARKER), MARKER_CONTENT)?;
        symlink(&outside, root.join("blobs"))?;
        assert!(matches!(
            BlobCache::new(&root),
            Err(CacheError::NotADirectory { .. })
        ));

        // A symlink child of blobs/sha256: removed as a link, its target untouched.
        let root = temp_root("symlinked-child")?;
        let cache = BlobCache::new(&root)?;
        let target = outside.join("target.zip");
        fs::write(&target, b"mine")?;
        let link = cache.blobs.join("cd".repeat(32));
        symlink(&target, &link)?;
        let cleared = purge(&root)?;
        assert_eq!(cleared.blobs, 0, "a link is not a blob");
        assert!(fs::symlink_metadata(&link).is_err(), "the link is gone");
        assert!(target.exists(), "its target is not");
        assert!(precious.join("keep.txt").exists());
        Ok(())
    }

    #[test]
    fn a_purge_between_open_and_write_costs_only_a_download() -> TestResult {
        let root = temp_root("concurrent-purge")?;
        let cache = BlobCache::new(&root)?;
        let digest = Sha256Digest::of(b"zip");
        fs::remove_dir_all(root.join("blobs"))?;
        assert!(
            cache.get(&digest).is_none(),
            "a missing directory is a miss"
        );
        let path = put(&cache, digest, b"zip")?;
        assert_eq!(cache.get(&digest), Some(path));
        let mode = fs::metadata(root.join("blobs"))?.permissions().mode() & 0o777;
        assert_eq!(mode, DIR_MODE);
        Ok(())
    }

    #[test]
    fn digests() {
        let digest = Sha256Digest::of(b"");
        assert_eq!(
            digest.hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(Sha256Digest::from_slice(digest.as_bytes()), Some(digest));
        assert_eq!(Sha256Digest::from_slice(&[0; 31]), None);
    }
}
