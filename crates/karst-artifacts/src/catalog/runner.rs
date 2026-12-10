//! Running Karst's Syft build, contained.
//!
//! [`SyftBinary::locate`] finds `karst-syft` (the `KARST_SYFT` variable, else beside the running
//! executable) and pins it to the SHA-256 committed at this crate's root for the target Karst is
//! compiled for, compiled in: `karst-syft.sha256` on aarch64, `karst-syft-amd64.sha256` on x86_64
//! (each architecture has its own Syft build). [`Cataloger::new`] copies it once into a fresh
//! `0700` directory of its own under the work root, hashing the bytes as they are copied, and
//! refuses a copy whose SHA-256 isn't the pinned one. Every run spawns that copy, after checking
//! that its size, mtime, inode and device are still what they were when it was hashed (a change
//! refuses the run). So what runs is what was hashed: the copy's directory is writable only by this
//! user, and no sandboxed child can write it. Another process of the same user could still replace
//! it between the check and the `exec`; that user can already run anything as the operator, so it
//! is out of scope. [`Cataloger::catalog`] runs one tree at a time per `Cataloger` (a lock), so
//! free-space caps never overlap, through `karst_sandbox::spawn`:
//!
//! - `karst-syft image|directory <tree root> <out>/sbom.json`;
//! - read: the tree root; write: a fresh output and scratch directory (`0700`, under
//!   `<work root>/catalog/.run-<pid>-<n>/`, a name no one else holds: an existing one is
//!   skipped, never removed), wiped after the run; the working directory is the output
//!   directory;
//! - environment: exactly `TMPDIR` (the scratch directory), `GOMAXPROCS=2` and `GOMEMLIMIT`
//!   (75% of the memory limit); the sandbox adds a `HOME` that doesn't exist;
//! - standard input and output to `/dev/null`; standard error captured up to 16 KiB and
//!   dropped: it can echo hostile input, so it is never stored, shown or turned into a reason;
//! - the deadline ([`IMAGE_DEADLINE`], [`DIRECTORY_DEADLINE`]), 2 GiB of memory, 1 GiB per
//!   file, 200,000 files, 65,536 descriptors, and a total-size cap of half the free space on
//!   the work root's disk above [`FREE_SPACE_FLOOR`], at most 4 GiB; under 256 MiB nothing
//!   runs. The free space is read with `karst_sandbox::disk_space`, or a [`FreeSpaceProbe`]
//!   (tests). The sandbox also refuses to start unless the free space is above the cap plus its
//!   slack. Either refusal, or a free space that can't be read, is "low disk": for that tree
//!   only, since the space may be back for the next ([`Failure::is_permanent`]). A caller that
//!   admits a tree only with [`MIN_FREE_TO_CATALOG`] free knows a run had room before it.
//!
//! Only an exit of 0 with a non-empty output file succeeds. Everything else is a [`Failure`]
//! with a fixed reason in Karst's words. The output is read as hostile: through the
//! parser's size limit, from a file opened before the run directory is deleted.
//!
//! No reason or error names a local path.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use karst_base::artifact::CatalogStatus;
use karst_sandbox::{Ending, ErrorOutput, Input, Invocation, Limit, Limits, Output};
use sha2::{Digest, Sha256};

use super::Cataloged;
use super::syftjson::{self, MAX_INPUT_BYTES, SyftDoc, SyftJsonError};

/// The variable naming `karst-syft`, when it isn't beside `karst`.
pub const SYFT_VARIABLE: &str = "KARST_SYFT";
/// Its file name beside the running executable.
pub const SYFT_FILE_NAME: &str = "karst-syft";
/// The pin for the target this is compiled for, as committed at this crate's root (Karst's
/// `syft/build.sh --pin` checks the same file): linux/arm64's `karst-syft.sha256` or linux/amd64's
/// `karst-syft-amd64.sha256` (`syft/build.sh --arch amd64`). A target without a pin of its own
/// fails to compile rather than run a Syft built for another architecture (karst-sandbox refuses
/// the same targets).
#[cfg(target_arch = "aarch64")]
const PINNED_SHA256_FILE: &str = include_str!("../../karst-syft.sha256");
#[cfg(target_arch = "x86_64")]
const PINNED_SHA256_FILE: &str = include_str!("../../karst-syft-amd64.sha256");
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("karst-artifacts pins karst-syft for aarch64 and x86_64 only");

/// How long an image may take.
pub const IMAGE_DEADLINE: Duration = Duration::from_secs(15 * 60);
/// How long a Lambda package or layer may take.
pub const DIRECTORY_DEADLINE: Duration = Duration::from_secs(5 * 60);
/// Free space left alone on the work root's filesystem: the cap is half of what is above it.
pub const FREE_SPACE_FLOOR: u64 = 2 << 30;
/// The largest total-size cap.
pub const MAX_TOTAL_BYTES: u64 = 4 << 30;
/// Below this total-size cap, Syft doesn't run.
pub const MIN_TOTAL_BYTES: u64 = 256 << 20;
/// The least free space with which a run gets at least [`MIN_TOTAL_BYTES`]: what `collect`
/// requires before it extracts a tree to catalog, so the two floors agree.
pub const MIN_FREE_TO_CATALOG: u64 = FREE_SPACE_FLOOR + 2 * MIN_TOTAL_BYTES;
/// The bytes of standard error kept (and dropped).
const STDERR_BYTES: usize = 16 * 1024;
const OUTPUT_FILE: &str = "sbom.json";

/// Which catalogers the run selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogMode {
    /// An extracted image.
    Image,
    /// Deployed code: a Lambda package or layer.
    Directory,
}

impl CatalogMode {
    fn arg(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Directory => "directory",
        }
    }
}

/// Why an artifact has no catalog. Each reason is fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// `karst-syft` isn't at the path given, at `KARST_SYFT` or beside `karst`.
    NotFound,
    /// Its SHA-256 isn't the pinned one, or it couldn't be read to check.
    HashMismatch,
    /// The pinned hash compiled in is malformed (a build defect).
    BadPin,
    /// The kernel can't contain a child.
    SandboxUnavailable,
    /// The sandbox refused or failed to start the run.
    SandboxFailed,
    /// Too little free space for a useful cap, or it couldn't be checked.
    LowDisk,
    /// The run directories couldn't be prepared.
    WorkDir,
    /// The tree to catalog isn't there.
    NoTree,
    /// Exit 64.
    Usage,
    /// Exit 65.
    Source,
    /// Exit 66.
    Cataloging,
    /// Exit 67.
    Output,
    /// Exit 2: the Go runtime's panic or fatal error.
    Crashed,
    /// Any other exit status.
    OtherExit,
    /// A signal not from Karst.
    Signalled,
    /// Karst stopped it.
    Killed,
    Deadline,
    Memory,
    Disk,
    /// The sandbox couldn't watch the run, so it stopped it.
    Unwatched,
    /// Exit 0 without a non-empty output file.
    NoOutput,
    /// The output is over the parser's limit.
    OutputTooLarge,
    /// The output couldn't be opened or read.
    UnreadableOutput,
    /// The output isn't syft-json the parser accepts.
    Unparsable(SyftJsonError),
}

impl Failure {
    /// The reason, for the store and for users.
    pub fn reason(self) -> &'static str {
        match self {
            Self::NotFound => {
                "not cataloged: karst-syft was not found at --syft, at KARST_SYFT or beside karst"
            }
            Self::HashMismatch => {
                "not cataloged: karst-syft doesn't match its pinned SHA-256, so it was not run"
            }
            Self::BadPin => "not cataloged: this build of karst has no valid karst-syft SHA-256",
            Self::SandboxUnavailable => "not cataloged: sandbox unavailable",
            Self::SandboxFailed => "not cataloged: the sandbox couldn't start karst-syft",
            Self::LowDisk => "not cataloged: low disk",
            Self::WorkDir => "not cataloged: the catalog's work directory couldn't be prepared",
            Self::NoTree => "not cataloged: the extracted tree is missing",
            Self::Usage => "cataloging failed: karst-syft refused its arguments",
            Self::Source => "cataloging failed: karst-syft couldn't open the tree",
            Self::Cataloging => "cataloging failed: karst-syft's catalogers failed",
            Self::Output => "cataloging failed: karst-syft couldn't write its output",
            Self::Crashed => "cataloging failed: karst-syft crashed",
            Self::OtherExit => "cataloging failed: karst-syft exited with an unexpected status",
            Self::Signalled => "cataloging failed: karst-syft was killed by a signal",
            Self::Killed => "cataloging failed: karst-syft was stopped",
            Self::Deadline => "cataloging stopped at a resource limit: time",
            Self::Memory => "cataloging stopped at a resource limit: memory",
            Self::Disk => "cataloging stopped at a resource limit: disk",
            Self::Unwatched => "cataloging stopped: the sandbox couldn't watch karst-syft",
            Self::NoOutput => "cataloging failed: karst-syft wrote no output",
            Self::OutputTooLarge => "cataloging failed: karst-syft's output is over 512 MiB",
            Self::UnreadableOutput => "cataloging failed: karst-syft's output couldn't be read",
            Self::Unparsable(_) => "cataloging failed: karst-syft's output isn't valid syft-json",
        }
    }

    /// `not-cataloged` when Syft never ran, `failed` when it ran and failed.
    pub fn status(self) -> CatalogStatus {
        let reason = self.reason().to_owned();
        match self {
            Self::NotFound
            | Self::HashMismatch
            | Self::BadPin
            | Self::SandboxUnavailable
            | Self::SandboxFailed
            | Self::LowDisk
            | Self::WorkDir
            | Self::NoTree => CatalogStatus::NotCataloged { reason },
            _ => CatalogStatus::Failed { reason },
        }
    }

    /// Whether the failure is the environment's, so every later run in this process would fail
    /// the same way: karst-syft missing or not the pinned build, no sandbox, or no work
    /// directory. The rest belong to one artifact: its tree, Syft's own run on it (an exit, a
    /// crash, a limit, its output), or low disk while it was held, which its eviction may cure.
    pub fn is_permanent(self) -> bool {
        match self {
            Self::NotFound
            | Self::HashMismatch
            | Self::BadPin
            | Self::SandboxUnavailable
            | Self::SandboxFailed
            | Self::WorkDir => true,
            Self::LowDisk
            | Self::NoTree
            | Self::Usage
            | Self::Source
            | Self::Cataloging
            | Self::Output
            | Self::Crashed
            | Self::OtherExit
            | Self::Signalled
            | Self::Killed
            | Self::Deadline
            | Self::Memory
            | Self::Disk
            | Self::Unwatched
            | Self::NoOutput
            | Self::OutputTooLarge
            | Self::UnreadableOutput
            | Self::Unparsable(_) => false,
        }
    }

    /// The catalog of an artifact Syft didn't catalog: no packages, no ownership.
    pub fn cataloged(self) -> Cataloged {
        Cataloged::not_cataloged(self.status())
    }

    fn of(ending: Ending) -> Self {
        match ending {
            Ending::Exited(64) => Self::Usage,
            Ending::Exited(65) => Self::Source,
            Ending::Exited(66) => Self::Cataloging,
            Ending::Exited(67) => Self::Output,
            Ending::Exited(2) => Self::Crashed,
            Ending::Exited(_) => Self::OtherExit,
            Ending::Signalled(_) => Self::Signalled,
            Ending::Killed => Self::Killed,
            Ending::Limit(Limit::Deadline) => Self::Deadline,
            Ending::Limit(Limit::Memory) => Self::Memory,
            Ending::Limit(Limit::FileSize | Limit::TotalBytes | Limit::FileCount) => Self::Disk,
            Ending::Limit(Limit::WatchFailed(_)) => Self::Unwatched,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for Failure {}

/// The `karst-syft` to run, and the SHA-256 it must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyftBinary {
    /// Canonical.
    pub path: PathBuf,
    pub sha256: [u8; 32],
}

impl SyftBinary {
    /// `KARST_SYFT`, else `karst-syft` beside the running executable, canonicalized, with the
    /// pinned SHA-256.
    pub fn locate() -> Result<Self, Failure> {
        let sha256 = pinned_sha256()?;
        let path = locate_path(std::env::var_os(SYFT_VARIABLE), std::env::current_exe())?;
        Ok(Self { path, sha256 })
    }

    /// The `karst-syft` at `path` (`collect --syft`), canonicalized, with the pinned SHA-256.
    /// Nothing else is tried: a path that isn't a file is [`Failure::NotFound`].
    pub fn at(path: &Path) -> Result<Self, Failure> {
        let sha256 = pinned_sha256()?;
        if path.as_os_str().is_empty() {
            return Err(Failure::NotFound);
        }
        let path = locate_path(
            Some(path.as_os_str().to_owned()),
            Err(io::Error::from(io::ErrorKind::NotFound)),
        )?;
        Ok(Self { path, sha256 })
    }
}

/// The SHA-256 compiled in for this target: `karst-syft.sha256` on aarch64,
/// `karst-syft-amd64.sha256` on x86_64.
pub fn pinned_sha256() -> Result<[u8; 32], Failure> {
    parse_sha256_file(PINNED_SHA256_FILE).ok_or(Failure::BadPin)
}

/// `<64 lowercase hex digits>  karst-syft`, one line, as `sha256sum` writes it.
fn parse_sha256_file(text: &str) -> Option<[u8; 32]> {
    let line = text.strip_suffix('\n').unwrap_or(text);
    let (hex, name) = line.split_once("  ")?;
    if name != SYFT_FILE_NAME || hex.len() != 64 {
        return None;
    }
    let mut sha = [0u8; 32];
    for (byte, pair) in sha.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(sha)
}

fn locate_path(variable: Option<OsString>, exe: io::Result<PathBuf>) -> Result<PathBuf, Failure> {
    let candidate = match variable.filter(|v| !v.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => exe
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(SYFT_FILE_NAME)))
            .ok_or(Failure::NotFound)?,
    };
    let path = fs::canonicalize(candidate).map_err(|_| Failure::NotFound)?;
    if fs::metadata(&path).is_ok_and(|m| m.is_file()) {
        Ok(path)
    } else {
        Err(Failure::NotFound)
    }
}

/// Writes to the copy and the hasher together.
struct Tee<'a> {
    file: &'a mut File,
    hasher: Sha256,
}

impl Write for Tee<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The copy of `karst-syft` every run spawns, and what it looked like when it was hashed.
#[derive(Debug)]
struct Installed {
    /// Removed, with the copy, when the `Cataloger` goes.
    _dir: OwnDir,
    path: PathBuf,
    /// (size, mtime seconds, mtime nanoseconds, inode, device, mode).
    stamp: (u64, i64, i64, u64, u64, u32),
}

fn stamp(meta: &fs::Metadata) -> (u64, i64, i64, u64, u64, u32) {
    (
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ino(),
        meta.dev(),
        meta.mode(),
    )
}

impl Installed {
    /// Copies `binary` into a fresh private directory under `catalog_dir`, hashing what is
    /// copied, and keeps it only if the hash is the pinned one.
    fn new(binary: &SyftBinary, catalog_dir: &Path) -> Result<Self, Failure> {
        let mut source = match File::open(&binary.path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Failure::NotFound),
            Err(_) => return Err(Failure::HashMismatch),
        };
        if !source.metadata().is_ok_and(|m| m.is_file()) {
            return Err(Failure::NotFound);
        }
        let dir = OwnDir::create(catalog_dir, ".bin")?;
        let path = dir.0.join(SYFT_FILE_NAME);
        let mut copy = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| Failure::WorkDir)?;
        let mut tee = Tee {
            file: &mut copy,
            hasher: Sha256::new(),
        };
        io::copy(&mut source, &mut tee).map_err(|_| Failure::WorkDir)?;
        let sha: [u8; 32] = tee.hasher.finalize().into();
        copy.sync_all().map_err(|_| Failure::WorkDir)?;
        drop(copy);
        if sha != binary.sha256 {
            return Err(Failure::HashMismatch);
        }
        let meta = fs::symlink_metadata(&path).map_err(|_| Failure::WorkDir)?;
        Ok(Self {
            stamp: stamp(&meta),
            _dir: dir,
            path,
        })
    }

    /// The copy is still the file that was hashed.
    fn unchanged(&self) -> bool {
        fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.file_type().is_file() && stamp(&m) == self.stamp)
    }
}

/// Reads the bytes free on the filesystem holding a directory: `karst_sandbox::disk_space`
/// unless a test gives another.
pub type FreeSpaceProbe = Arc<dyn Fn(&Path) -> io::Result<u64> + Send + Sync>;

/// The limits of one run. [`RunLimits::default`] is what Karst uses; tests shrink them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLimits {
    pub image_deadline: Duration,
    pub directory_deadline: Duration,
    pub memory_bytes: u64,
    pub max_file_bytes: u64,
    pub max_files: u64,
    pub open_files: u64,
    /// Free space left alone; the cap is half of what is above it, at most `max_total_bytes`,
    /// and nothing runs when that is under `min_total_bytes`.
    pub free_space_floor: u64,
    /// The largest total-size cap.
    pub max_total_bytes: u64,
    pub min_total_bytes: u64,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            image_deadline: IMAGE_DEADLINE,
            directory_deadline: DIRECTORY_DEADLINE,
            memory_bytes: 2 << 30,
            max_file_bytes: 1 << 30,
            max_files: 200_000,
            open_files: 65_536,
            free_space_floor: FREE_SPACE_FLOOR,
            max_total_bytes: MAX_TOTAL_BYTES,
            min_total_bytes: MIN_TOTAL_BYTES,
        }
    }
}

/// What a run gave.
#[derive(Debug)]
pub enum CatalogOutcome {
    /// Syft's output, still unread. Its file is already deleted.
    Ok(SyftOutput),
    Failed(Failure),
}

/// The syft-json a run wrote, open and already unlinked.
#[derive(Debug)]
pub struct SyftOutput(File);

impl SyftOutput {
    /// Parses it within the parser's limits; a failure here fails the catalog.
    pub fn parse(self) -> Result<SyftDoc, Failure> {
        syftjson::parse(self.0).map_err(|e| match e {
            SyftJsonError::TooLarge => Failure::OutputTooLarge,
            SyftJsonError::Read => Failure::UnreadableOutput,
            other => Failure::Unparsable(other),
        })
    }
}

/// The raw bytes, for a caller that parses them itself: read them through
/// [`syftjson::parse`], which stops past [`MAX_INPUT_BYTES`]. The file was at most that when
/// opened, and the child that wrote it has exited.
impl Read for SyftOutput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

/// Runs `karst-syft` on extracted trees, one at a time.
pub struct Cataloger {
    /// The hashed copy, or why there is none.
    installed: Result<Installed, Failure>,
    work_root: PathBuf,
    probe: FreeSpaceProbe,
    limits: RunLimits,
    /// `check_available`'s answer, asked once.
    sandbox: Result<(), Failure>,
    /// One run at a time: each run's free-space cap assumes no other is writing.
    lock: Mutex<()>,
}

impl fmt::Debug for Cataloger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cataloger")
            .field("installed", &self.installed)
            .field("limits", &self.limits)
            .field("sandbox", &self.sandbox)
            .finish_non_exhaustive()
    }
}

impl Cataloger {
    /// Copies and hashes `binary` (a failure is kept, and every run returns it). Its copy and
    /// the run directories go under `<work_root>/catalog/`, which must be `0700` if it
    /// exists. Each run's total-size cap is sized to the free space on that disk, read with
    /// `probe`, or with `karst_sandbox::disk_space` when it is `None` (as in production).
    pub fn new(binary: SyftBinary, work_root: PathBuf, probe: Option<FreeSpaceProbe>) -> Self {
        let probe = probe.unwrap_or_else(|| {
            Arc::new(|dir: &Path| karst_sandbox::disk_space(dir).map(|space| space.available))
        });
        let sandbox = karst_sandbox::check_available().map_err(|_| Failure::SandboxUnavailable);
        let installed = catalog_dir(&work_root).and_then(|dir| Installed::new(&binary, &dir));
        Self {
            installed,
            work_root,
            probe,
            limits: RunLimits::default(),
            sandbox,
            lock: Mutex::new(()),
        }
    }

    /// Whether runs can start at all: the sandbox is available and the copy was installed with
    /// the pinned SHA-256. A failure here is what every [`Cataloger::catalog`] would return, so
    /// a caller can say it once for the whole run.
    pub fn ready(&self) -> Result<(), Failure> {
        self.sandbox?;
        self.installed.as_ref().map(|_| ()).map_err(|f| *f)
    }

    /// Other limits (tests).
    #[must_use]
    pub fn with_limits(mut self, limits: RunLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Catalogs the extracted tree at `tree_root`.
    pub fn catalog(&self, tree_root: &Path, mode: CatalogMode) -> CatalogOutcome {
        // A run that panicked left nothing the next one relies on.
        let _one_at_a_time = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        match self.run(tree_root, mode) {
            Ok(output) => CatalogOutcome::Ok(output),
            Err(failure) => CatalogOutcome::Failed(failure),
        }
    }

    fn run(&self, tree_root: &Path, mode: CatalogMode) -> Result<SyftOutput, Failure> {
        self.sandbox?;
        let installed = self.installed.as_ref().map_err(|f| *f)?;
        let tree = fs::canonicalize(tree_root).map_err(|_| Failure::NoTree)?;
        if !fs::metadata(&tree).is_ok_and(|m| m.is_dir()) {
            return Err(Failure::NoTree);
        }
        let catalog_dir = catalog_dir(&self.work_root)?;
        let available = (self.probe)(&catalog_dir).map_err(|_| Failure::LowDisk)?;
        let total = (available.saturating_sub(self.limits.free_space_floor) / 2)
            .min(self.limits.max_total_bytes);
        if total < self.limits.min_total_bytes {
            return Err(Failure::LowDisk);
        }

        let mut run = OwnDir::create(&catalog_dir, ".run")?;
        let (out, scratch) = (run.0.join("out"), run.0.join("scratch"));
        for dir in [&out, &scratch] {
            private_dir(false)
                .create(dir)
                .map_err(|_| Failure::WorkDir)?;
        }
        let output = out.join(OUTPUT_FILE);

        let memory = self.limits.memory_bytes;
        let mut invocation = Invocation::new(&installed.path, &out);
        invocation.args = vec![
            mode.arg().into(),
            tree.clone().into(),
            output.clone().into(),
        ];
        invocation.env = vec![
            ("TMPDIR".into(), scratch.clone().into()),
            ("GOMAXPROCS".into(), "2".into()),
            (
                "GOMEMLIMIT".into(),
                format!("{}MiB", (memory / 4 * 3) >> 20).into(),
            ),
        ];
        invocation.readable = vec![tree];
        invocation.writable = vec![out, scratch];
        invocation.stdin = Input::Null;
        invocation.stdout = Output::Null;
        invocation.stderr = ErrorOutput::Capture(STDERR_BYTES);
        invocation.deadline = match mode {
            CatalogMode::Image => self.limits.image_deadline,
            CatalogMode::Directory => self.limits.directory_deadline,
        };
        invocation.limits = Limits {
            memory_bytes: memory,
            max_file_bytes: self.limits.max_file_bytes.min(total),
            max_total_bytes: total,
            max_files: self.limits.max_files,
            open_files: self.limits.open_files,
        };
        // The copy hashed at install, unchanged: anything else is refused, not re-hashed.
        if !installed.unchanged() {
            return Err(Failure::HashMismatch);
        }
        let mut contained = karst_sandbox::spawn(&invocation).map_err(spawn_failure)?;
        // Standard error is dropped unread: never stored, shown or made a reason.
        let outcome = match contained.process.wait() {
            Ok(outcome) => outcome,
            Err(_) => {
                // Supervising failed, and the sandbox caches the error, so dropping the process
                // would not kill it: kill the group now. Its directories are removed only once
                // the kill was sent; if even that failed, they are left to `karst purge`
                // rather than deleted under a child that may still be writing. (The sandbox
                // gives no way to confirm the death after a failed wait.)
                if contained.process.kill().is_err() {
                    run.keep();
                }
                return Err(Failure::Unwatched);
            }
        };
        match outcome.ending {
            Ending::Exited(0) => {}
            ending => return Err(Failure::of(ending)),
        }
        let file = open_output(&output)?;
        drop(run);
        Ok(SyftOutput(file))
    }
}

/// The start of the sandbox's refusal when the free space isn't above the total-size cap plus
/// its slack (`karst_sandbox::spawn`, `free_space`): the disk filled between the probe and the
/// spawn. That refusal is an `Error::Invalid`, like a malformed invocation, so only its text
/// tells them apart; the runner test `a_cap_the_sandbox_refuses_is_low_disk` fails if the
/// wording changes.
const SANDBOX_FREE_SPACE_REFUSAL: &str = "the total-size cap (";

fn spawn_failure(error: karst_sandbox::Error) -> Failure {
    match error {
        karst_sandbox::Error::Unavailable(_) => Failure::SandboxUnavailable,
        karst_sandbox::Error::Invalid(why) if why.starts_with(SANDBOX_FREE_SPACE_REFUSAL) => {
            Failure::LowDisk
        }
        _ => Failure::SandboxFailed,
    }
}

/// Opens the output without following a symlink the child may have left in its place.
fn open_output(path: &Path) -> Result<File, Failure> {
    let checked = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Failure::NoOutput),
        Err(_) => return Err(Failure::UnreadableOutput),
    };
    if !checked.file_type().is_file() {
        return Err(Failure::UnreadableOutput);
    }
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| Failure::UnreadableOutput)?;
    let opened = file.metadata().map_err(|_| Failure::UnreadableOutput)?;
    if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
        return Err(Failure::UnreadableOutput);
    }
    match opened.len() {
        0 => Err(Failure::NoOutput),
        n if n > MAX_INPUT_BYTES => Err(Failure::OutputTooLarge),
        _ => Ok(file),
    }
}

fn private_dir(recursive: bool) -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.mode(0o700).recursive(recursive);
    builder
}

/// `<work_root>/catalog`, created `0700`; an existing one must be a directory (not a
/// symlink) with mode `0700`.
fn catalog_dir(work_root: &Path) -> Result<PathBuf, Failure> {
    // `karst purge` clears this directory under the cache root by the same name.
    let dir = work_root.join(crate::cache::CATALOG_DIR);
    private_dir(true)
        .create(&dir)
        .map_err(|_| Failure::WorkDir)?;
    let meta = fs::symlink_metadata(&dir).map_err(|_| Failure::WorkDir)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o777 != 0o700 {
        return Err(Failure::WorkDir);
    }
    Ok(dir)
}

/// Names for directories this process creates: process-wide, so two `Cataloger`s never race.
static NEXT: AtomicU32 = AtomicU32::new(0);
/// How many taken names a create skips before giving up.
const NAME_TRIES: u32 = 1000;

/// A `0700` directory `<kind>-<pid>-<n>` this process created, with a name no one else held,
/// removed with everything in it when dropped (unless kept). A name that exists is skipped,
/// never removed: it may be another process's.
#[derive(Debug)]
struct OwnDir(PathBuf, bool);

impl OwnDir {
    fn create(parent: &Path, kind: &str) -> Result<Self, Failure> {
        for _ in 0..NAME_TRIES {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = parent.join(format!("{kind}-{}-{n}", std::process::id()));
            match private_dir(false).create(&dir) {
                Ok(()) => return Ok(Self(dir, true)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(Failure::WorkDir),
            }
        }
        Err(Failure::WorkDir)
    }

    /// Leaves the directory in place when dropped.
    fn keep(&mut self) {
        self.1 = false;
    }
}

impl Drop for OwnDir {
    fn drop(&mut self) {
        // Best effort; a leftover is removed by `karst purge`.
        if self.1 {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_committed_pin_parses() {
        assert!(pinned_sha256().is_ok());
    }

    #[test]
    fn each_architecture_has_its_own_pin_and_this_target_uses_its_own() {
        let arm64 = parse_sha256_file(include_str!("../../karst-syft.sha256"));
        let amd64 = parse_sha256_file(include_str!("../../karst-syft-amd64.sha256"));
        assert!(arm64.is_some(), "the arm64 pin parses");
        assert!(amd64.is_some(), "the amd64 pin parses");
        // Two builds of one source for two targets: the same hash would mean one file was
        // copied over the other.
        assert_ne!(arm64, amd64);
        let own = if cfg!(target_arch = "aarch64") {
            arm64
        } else {
            amd64
        };
        assert_eq!(pinned_sha256().ok(), own);
    }

    #[test]
    fn sha256_files_parse_strictly() {
        let hex = "f2db6f3f780c91bf84d92d904ede53ddca8c88a6e79bb2a1fcaa4b5998c2011e";
        let good = format!("{hex}  karst-syft\n");
        let sha = parse_sha256_file(&good);
        assert_eq!(sha.map(|s| (s[0], s[31])), Some((0xf2, 0x1e)));
        assert!(parse_sha256_file(&format!("{hex}  karst-syft")).is_some());
        for bad in [
            String::new(),
            format!("{hex} karst-syft\n"),
            format!("{hex}  other\n"),
            format!("{}  karst-syft\n", hex.to_uppercase()),
            format!("{}  karst-syft\n", &hex[..62]),
            format!("{hex}0  karst-syft\n"),
            format!("{hex}  karst-syft\n\n"),
            format!("{}g  karst-syft\n", &hex[..63]),
        ] {
            assert_eq!(parse_sha256_file(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_the_environments_failures_are_permanent() {
        for failure in [
            Failure::NotFound,
            Failure::HashMismatch,
            Failure::BadPin,
            Failure::SandboxUnavailable,
            Failure::SandboxFailed,
            Failure::WorkDir,
        ] {
            assert!(failure.is_permanent(), "{failure:?}");
            // Each is one Syft never ran for.
            assert!(matches!(
                failure.status(),
                CatalogStatus::NotCataloged { .. }
            ));
        }
        // Low disk is one tree's: evicting it may free the space for the next.
        assert!(!Failure::LowDisk.is_permanent());
        for failure in [
            Failure::NoTree,
            Failure::Crashed,
            Failure::Deadline,
            Failure::OutputTooLarge,
            Failure::UnreadableOutput,
            Failure::Unwatched,
        ] {
            assert!(!failure.is_permanent(), "{failure:?}");
        }
    }

    #[test]
    fn a_missing_binary_is_not_found_without_a_path() {
        let missing = locate_path(
            Some("/nonexistent/karst-test/karst-syft".into()),
            Ok(PathBuf::from("/usr/bin/karst")),
        );
        assert_eq!(missing, Err(Failure::NotFound));
        let beside = locate_path(None, Ok(PathBuf::from("/nonexistent/karst-test/karst")));
        assert_eq!(beside, Err(Failure::NotFound));
        assert_eq!(
            locate_path(None, Err(io::Error::other("no exe"))),
            Err(Failure::NotFound)
        );
        assert_eq!(
            Failure::NotFound.reason(),
            "not cataloged: karst-syft was not found at --syft, at KARST_SYFT or beside karst"
        );
    }

    #[test]
    fn every_reason_is_short_fixed_and_pathless() {
        use karst_base::artifact::MAX_CATALOG_REASON_BYTES;
        let all = [
            Failure::NotFound,
            Failure::HashMismatch,
            Failure::BadPin,
            Failure::SandboxUnavailable,
            Failure::SandboxFailed,
            Failure::LowDisk,
            Failure::WorkDir,
            Failure::NoTree,
            Failure::Usage,
            Failure::Source,
            Failure::Cataloging,
            Failure::Output,
            Failure::Crashed,
            Failure::OtherExit,
            Failure::Signalled,
            Failure::Killed,
            Failure::Deadline,
            Failure::Memory,
            Failure::Disk,
            Failure::Unwatched,
            Failure::NoOutput,
            Failure::OutputTooLarge,
            Failure::UnreadableOutput,
            Failure::Unparsable(SyftJsonError::Shape),
        ];
        for failure in all {
            let reason = failure.reason();
            assert!(reason.len() <= MAX_CATALOG_REASON_BYTES);
            assert!(
                !reason.contains("/home") && !reason.contains("/tmp"),
                "{reason}"
            );
            let cataloged = failure.cataloged();
            assert!(!cataloged.status.cataloged());
            assert!(cataloged.packages.is_empty());
        }
    }

    #[test]
    fn exits_map_to_fixed_failures() {
        let cases = [
            (Ending::Exited(64), Failure::Usage),
            (Ending::Exited(65), Failure::Source),
            (Ending::Exited(66), Failure::Cataloging),
            (Ending::Exited(67), Failure::Output),
            (Ending::Exited(2), Failure::Crashed),
            (Ending::Exited(1), Failure::OtherExit),
            (Ending::Exited(101), Failure::OtherExit),
            (Ending::Signalled(9), Failure::Signalled),
            (Ending::Killed, Failure::Killed),
            (Ending::Limit(Limit::Deadline), Failure::Deadline),
            (Ending::Limit(Limit::Memory), Failure::Memory),
            (Ending::Limit(Limit::FileSize), Failure::Disk),
            (Ending::Limit(Limit::TotalBytes), Failure::Disk),
            (Ending::Limit(Limit::FileCount), Failure::Disk),
            (
                Ending::Limit(Limit::WatchFailed(io::ErrorKind::Other)),
                Failure::Unwatched,
            ),
        ];
        for (ending, failure) in cases {
            assert_eq!(Failure::of(ending), failure, "{ending:?}");
            assert!(matches!(failure.status(), CatalogStatus::Failed { .. }));
        }
    }
}
