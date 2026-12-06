//! The containment runner: the one way Karst starts a child process.
//!
//! Child processes (git, Syft) run third-party code on hostile input, as the operator's user.
//! [`spawn`] starts one confined from its first instruction:
//!
//! - **Seccomp**, an allowlist of system calls under `no_new_privs`. Denied calls fail with
//!   `EPERM`: `socket` for every address family, io_uring, `ptrace`, `process_vm_*`, `bpf`,
//!   `perf_event_open`, `userfaultfd`, the keyring calls, `mount`/`unshare`/`setns`/
//!   `pivot_root`, `setsid`/`setpgid`, every socket call (`socketpair` and `sendto`
//!   included: a datagram pair could send to a host pathname socket), shared anonymous and
//!   grow-down memory, `mremap`, and anything not listed. `clone` is allowed only without
//!   `CLONE_NEW*` flags, and `clone3` fails with `ENOSYS` so that glibc and Go fall back to
//!   `clone`.
//! - **Landlock** (ABI 6, Linux 6.12, or the child does not run):
//!   - read: [`Invocation::readable`], `/dev/null`, the program, and the files it needs to
//!     start (its ELF interpreter and shared libraries, derived from the program, see below);
//!   - write: only [`Invocation::writable`], which may be empty;
//!   - execute: only [`Invocation::program`] and its ELF interpreter. Every other file, even
//!     one in a readable directory next to the program, cannot be executed;
//!   - signals and abstract Unix sockets are scoped: the child cannot signal or connect to
//!     anything outside its sandbox.
//! - **Capabilities:** none. The bounding set is emptied, the ambient set cleared, the
//!   effective, permitted and inheritable sets zeroed, and `SECBIT_NOROOT` and
//!   `SECBIT_NO_SETUID_FIXUP` locked, so a child of root cannot raise its limits or regain
//!   anything at `exec`. An ordinary user cannot change the bounding set or the securebits
//!   (that takes `CAP_SETPCAP`), and has nothing for them to protect: with no capabilities and
//!   `no_new_privs`, `exec` grants none. Those two steps are therefore required only for root.
//! - **Descriptors:** only 0, 1 and 2 survive `exec`; every other descriptor is marked
//!   close-on-exec in the child, including ones the parent leaked without `O_CLOEXEC`.
//! - **Resources:** `RLIMIT_FSIZE` per file, `RLIMIT_NOFILE`, `RLIMIT_DATA` for memory,
//!   `RLIMIT_STACK` pinned (soft = hard, finite), `RLIMIT_CORE` = 0, a deadline, and caps on
//!   the total bytes and entries in the writable directories. A watcher polls the storage caps
//!   and the resident memory of the child's process group (a backstop behind `RLIMIT_DATA`,
//!   see [Limits](#limits)) and kills the child at any of them. `RLIMIT_CPU`, set from the
//!   deadline, is a backstop the kernel enforces on its own.
//! - **Lifetime:** the child gets `SIGKILL` when the thread that started it exits
//!   (`PR_SET_PDEATHSIG`), so Karst interrupted or killed takes the child with it, rather than
//!   leaving it running with nothing enforcing the deadline and caps. Only the child itself:
//!   a process it forks does not inherit the signal, and outlives Karst still contained
//!   (Landlock, seccomp and its own resource limits) but no longer supervised.
//! - **Environment:** exactly [`Invocation::env`]. If it has no `HOME`, the runner adds `HOME`
//!   set to [`DEFAULT_HOME`], a path that does not exist. No `PATH` is
//!   added: the program is an absolute path.
//!
//! When the kernel lacks any of this, [`spawn`] returns [`Error::Unavailable`] and runs
//! nothing: callers record a "sandbox unavailable" gap. [`check_available`] answers the
//! same question up front.
//!
//! # Using it for git
//!
//! Running `git cat-file --batch` on a repository, contained:
//!
//! ```no_run
//! # use std::time::Duration;
//! # fn demo(git_dir: std::path::PathBuf, exec_path: std::path::PathBuf) -> std::io::Result<()> {
//! use karst_sandbox::{Input, Invocation, Output, ErrorOutput};
//! let mut invocation = Invocation::new("/usr/bin/git", git_dir.clone());
//! invocation.args = vec!["cat-file".into(), "--batch".into()];
//! // Passed exactly, empty values included: GIT_ALLOW_PROTOCOL= refuses every transport.
//! invocation.env = vec![("GIT_DIR".into(), git_dir.clone().into()), ("GIT_ALLOW_PROTOCOL".into(), "".into())];
//! // The git directory, common directory, alternates, and git's exec-path directory: readable,
//! // never executable, so a helper or shell git tries to start fails with EACCES.
//! invocation.readable = vec![git_dir, exec_path];
//! invocation.writable = vec![]; // git reads only
//! invocation.stdin = Input::Pipe;
//! invocation.stdout = Output::Pipe;
//! invocation.stderr = ErrorOutput::Discard;
//! invocation.deadline = Duration::from_secs(600);
//! let mut contained = karst_sandbox::spawn(&invocation)?;
//! let (stdin, stdout) = (contained.stdin.take(), contained.stdout.take());
//! // Kill from any thread, even while another is blocked reading stdout:
//! let killer = contained.process.kill_handle();
//! # drop((stdin, stdout, killer));
//! let outcome = contained.process.wait()?;
//! let _exit_code: Option<i32> = outcome.code(); // None for a signal, a kill or a limit
//! # Ok(()) }
//! ```
//!
//! Standard input and output are streaming pipes (a long-lived `cat-file --batch` works);
//! nothing is buffered by the runner. Standard error is discarded, or captured up to a bound
//! with [`ErrorOutput::Capture`]; it can echo hostile content, so never show it raw.
//!
//! # Using it for Syft
//!
//! `readable` is the input tree, `writable` is `[output, scratch]` (both created empty by the
//! caller, both counted toward the caps), `cwd` is the output directory, and `env` sets
//! `TMPDIR` to the scratch directory. Syft is static, so it needs no libraries. After the run,
//! the caller reads the output (as hostile) and wipes both directories.
//!
//! # The program's own files
//!
//! For a dynamically linked program, the runner reads the program's ELF headers and grants read
//! access to its interpreter (`PT_INTERP`, which also gets execute: the kernel opens it for
//! execution) and to the shared libraries it needs, transitively: `DT_NEEDED` looked up in the
//! object's run path and the system library directories. It does not read `/etc/ld.so.cache`,
//! and neither can the child; the loader then searches the same system directories. Other
//! files a program wants (git's exec-path, templates) go in `readable`. Locale files and `/etc`
//! are not granted: git falls back to the C locale.
//!
//! **Known limit:** the interpreter is executable, and it can load any *readable* ELF file
//! (`ld.so /path/to/other`), because Landlock checks `execve`, not `mmap`. So "only the
//! program executes" holds against a program that tries to `exec` something (git starting a
//! helper or shell), not against code already running in the child. Whatever runs that way is
//! still under the same seccomp filter and Landlock domain.
//!
//! # Limits
//!
//! Memory is limited in two layers.
//!
//! 1. **`RLIMIT_DATA`**, per process, not `RLIMIT_AS`: git maps multi-gigabyte packs and Go
//!    reserves large address ranges, neither of which uses memory. `RLIMIT_DATA` counts private
//!    writable mappings and the heap, which is what grows with input; seccomp refuses shared
//!    anonymous and grow-down mappings, which it would not count. A child over the limit sees
//!    its allocations fail and exits on its own (Go exits with status 2): an ordinary failure
//!    of the child (a non-zero exit or a signal), not [`Ending::Limit`]. Callers treat it like
//!    any other failed run. This is what an honest child that needs too much memory runs into.
//! 2. **A resident-memory backstop.** `RLIMIT_DATA` counts a mapping only while it is writable,
//!    and `mprotect` cannot be filtered (the loader's RELRO and Go make writable memory read-only
//!    on purpose, and seccomp cannot see a mapping's old protection). So a child can fill a
//!    region, make it read-only, and repeat: the pages stay resident but leave the count. The
//!    watcher therefore sums `RssAnon` and `RssShmem` over every process in the child's process
//!    group, every 200 ms, and stops the child with [`Limit::Memory`] when the sum is above
//!    [`Limits::memory_bytes`] plus [`MEMORY_SLACK`]. The backstop is polled: between two polls
//!    the group can fault in more, so the peak can overshoot the threshold by what the child
//!    can touch in 200 ms (on the order of a gigabyte on fast hardware). It is a group total,
//!    so several processes that each stay under their own `RLIMIT_DATA` can trip it together;
//!    and memory shared between processes (copy-on-write pages after `fork`) is counted once
//!    per process. Both overcount, which fails closed.
//!
//! Every limit other than `RLIMIT_DATA` and `RLIMIT_CPU` is reported as [`Ending::Limit`].
//! `RLIMIT_CPU` is a backstop for a child with no supervisor, set well above what the deadline
//! allows; if it ever ends a supervised run (an inherited hard limit below it, which it is
//! clamped to), the run ends `Signalled(SIGKILL)`.
//!
//! The storage caps are checked every 200 ms and once more after the child exits, so between
//! checks the child can write at most what its disk can take in that time, each file capped by
//! `RLIMIT_FSIZE`. Set the caps well below the free space: [`spawn`] refuses a cap unless the
//! free space is above the cap plus [`FREE_SPACE_SLACK`], so that the backstop below can trip.
//! A scan can miss data: a file unlinked while still open, or a directory moved from a part
//! not yet scanned into one already scanned. So the watcher also records the free space of
//! each filesystem holding a writable directory at the start, and stops the child with
//! [`Limit::TotalBytes`] when that has fallen by more than the cap plus [`FREE_SPACE_SLACK`].
//! Other programs writing to the same filesystem count too, so this backstop can stop a child
//! that wrote little. That is accepted: it fails closed. A directory that keeps disappearing
//! between being listed and being read (renamed in a loop) makes the scan unreliable; after 8
//! such scans in a row the child is stopped with [`Limit::WatchFailed`].
//!
//! The child's process count is not limited: `RLIMIT_NPROC` counts every process of the
//! operator's user, so it cannot bound one child. A child that forks repeatedly is bounded
//! instead by the deadline and by the kill, which reaches every descendant because none can
//! leave the child's process group (`setsid` and `setpgid` are denied). Each process is also
//! under its own `RLIMIT_DATA`, and all of them together under the resident-memory backstop.

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
)))]
compile_error!("karst-sandbox supports Linux on aarch64 and x86_64 only");

mod elf;
mod landlock_rules;
mod seccomp;
mod sys;
mod watch;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use landlock_rules::{Grant, Grants};

/// `HOME` when [`Invocation::env`] has none: a path that does not exist. Landlock denies
/// everything not granted anyway, so nothing could be read or planted there.
pub const DEFAULT_HOME: &str = "/nonexistent/karst-home";

/// How far the free space of a writable directory's filesystem may fall beyond
/// [`Limits::max_total_bytes`] before the child is stopped ([`Limit::TotalBytes`]). It covers
/// filesystem metadata and other writers' ordinary activity.
pub const FREE_SPACE_SLACK: u64 = 64 << 20;

/// How far the resident memory of the child's process group may rise above
/// [`Limits::memory_bytes`] before the child is stopped ([`Limit::Memory`]). It covers what
/// `RLIMIT_DATA` legitimately does not count (the main stack, up to `RLIMIT_STACK`, and pages
/// made read-only after relocation) and the kernel's per-CPU lag in the resident counters.
pub const MEMORY_SLACK: u64 = 64 << 20;

/// The default [`Invocation::deadline`].
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(10 * 60);

/// Why a child could not be started. Every refusal is one of these; none is silent.
#[derive(Debug)]
pub enum Error {
    /// The invocation is wrong (relative program path, duplicate variable, a writable directory
    /// that is not empty, ...). A bug in the caller.
    Invalid(String),
    /// The kernel lacks Landlock ABI 6 or seccomp. Nothing ran; record "sandbox unavailable".
    Unavailable(String),
    /// Preparing the sandbox failed.
    Io { what: String, source: io::Error },
    /// The child failed between `fork` and `exec`: applying a limit, Landlock or seccomp, or
    /// `exec` itself. The error is the child's errno. Nothing ran unconfined.
    Start(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(why) => write!(f, "invalid sandboxed invocation: {why}"),
            Error::Unavailable(why) => write!(f, "sandbox unavailable: {why}"),
            Error::Io { what, source } => write!(f, "{what}: {source}"),
            Error::Start(e) => write!(f, "the sandboxed child failed to start: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } | Error::Start(source) => Some(source),
            Error::Invalid(_) | Error::Unavailable(_) => None,
        }
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match &e {
            Error::Invalid(_) => io::ErrorKind::InvalidInput,
            Error::Unavailable(_) => io::ErrorKind::Unsupported,
            Error::Io { source, .. } | Error::Start(source) => source.kind(),
        };
        io::Error::new(kind, e)
    }
}

/// The child's standard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// `/dev/null`.
    Null,
    /// A pipe: [`Contained::stdin`]. Dropping it closes the child's input.
    Pipe,
}

/// The child's standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// `/dev/null`.
    Null,
    /// A pipe: [`Contained::stdout`]. Read it, or a child that writes much will block until the
    /// deadline.
    Pipe,
}

/// The child's standard error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorOutput {
    /// `/dev/null`.
    Discard,
    /// Kept up to this many bytes, the rest read and dropped; returned in
    /// [`Outcome::stderr`]. It can hold hostile content: never display it raw.
    Capture(usize),
}

/// Resource caps besides the deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `RLIMIT_DATA` for each process, in bytes, and the cap (plus [`MEMORY_SLACK`]) on the
    /// resident memory of the whole process group, which ends the run with [`Limit::Memory`]
    /// (crate docs, "Limits"). At most this process's own hard `RLIMIT_DATA`.
    pub memory_bytes: u64,
    /// `RLIMIT_FSIZE`: the largest file the child may write, in bytes, capped at
    /// `max_total_bytes` and at most this process's own hard limit. Ignored (the child gets 0)
    /// when there is no writable directory; with one, [`spawn`] refuses a limit of 0 (from this
    /// or `max_total_bytes`). A file that reaches it ends the run with [`Limit::FileSize`], even
    /// if the child ignores `SIGXFSZ` and exits 0.
    pub max_file_bytes: u64,
    /// The apparent size of every file in the writable directories together.
    pub max_total_bytes: u64,
    /// Files, directories and other entries in the writable directories together.
    pub max_files: u64,
    /// `RLIMIT_NOFILE`, lowered to the current hard limit if that is lower.
    pub open_files: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            memory_bytes: 2 << 30,
            max_file_bytes: 512 << 20,
            max_total_bytes: 1 << 30,
            max_files: 100_000,
            open_files: 65_536,
        }
    }
}

/// One child to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// An absolute path to an ELF executable. The only file the child can execute (besides its
    /// ELF interpreter).
    pub program: PathBuf,
    /// The arguments after `argv[0]`, which is `program`.
    pub args: Vec<OsString>,
    /// The child's whole environment, passed exactly, empty values included. `HOME` is added,
    /// set to [`DEFAULT_HOME`], only when this has none.
    pub env: Vec<(OsString, OsString)>,
    /// The working directory, an absolute path. Changing directory needs no Landlock right;
    /// it should still be one of the readable or writable directories.
    pub cwd: PathBuf,
    /// Absolute paths (files or directories) the child may read, never execute or write.
    pub readable: Vec<PathBuf>,
    /// Absolute paths of existing, empty directories the child may read and write. May be
    /// empty. Their total size and entry count are capped by [`Limits`].
    pub writable: Vec<PathBuf>,
    pub stdin: Input,
    pub stdout: Output,
    pub stderr: ErrorOutput,
    /// The child and everything it started are killed this long after the start.
    pub deadline: Duration,
    pub limits: Limits,
}

impl Invocation {
    /// An invocation with no arguments, an empty environment, no access beyond the program,
    /// standard input and error to `/dev/null`, standard output piped, [`DEFAULT_DEADLINE`] and
    /// default [`Limits`].
    pub fn new(program: impl Into<PathBuf>, cwd: impl Into<PathBuf>) -> Self {
        Invocation {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: cwd.into(),
            readable: Vec::new(),
            writable: Vec::new(),
            stdin: Input::Null,
            stdout: Output::Pipe,
            stderr: ErrorOutput::Discard,
            deadline: DEFAULT_DEADLINE,
            limits: Limits::default(),
        }
    }
}

/// Which limit stopped the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// [`Invocation::deadline`] passed.
    Deadline,
    /// A file reached the per-file limit: the child died of `SIGXFSZ`, or a scan found a file
    /// of that size.
    FileSize,
    /// The writable directories passed [`Limits::max_total_bytes`].
    TotalBytes,
    /// The writable directories passed [`Limits::max_files`].
    FileCount,
    /// The resident memory of the child's process group passed [`Limits::memory_bytes`] plus
    /// [`MEMORY_SLACK`], for instance memory made read-only after filling it, which
    /// `RLIMIT_DATA` no longer counts (crate docs, "Limits").
    Memory,
    /// The watcher could not check the child (a directory it could not read, directories
    /// renamed under every scan, a failed poll), so it stopped it.
    WatchFailed(io::ErrorKind),
}

/// How the child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// It exited with this status and passed no limit.
    Exited(i32),
    /// A signal it did not get from the runner ended it.
    Signalled(i32),
    /// The caller killed it ([`ContainedProcess::kill`] or [`KillHandle::kill`]).
    Killed,
    /// The runner stopped it at a limit; its output is incomplete.
    Limit(Limit),
}

/// How a run ended, with what was captured of standard error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ending: Ending,
    /// Up to the [`ErrorOutput::Capture`] bound; empty when discarded. Hostile content.
    pub stderr: Vec<u8>,
    /// Standard error had more than the bound, or reading it failed.
    pub stderr_truncated: bool,
    /// Reading standard error failed with this error: `stderr` is incomplete. The ending is
    /// still the child's.
    pub stderr_error: Option<io::ErrorKind>,
}

impl Outcome {
    /// The exit status; `None` for a signal, a kill or a limit (as a caller's own exit code would be).
    pub fn code(&self) -> Option<i32> {
        match self.ending {
            Ending::Exited(code) => Some(code),
            Ending::Signalled(_) | Ending::Killed | Ending::Limit(_) => None,
        }
    }

    pub fn success(&self) -> bool {
        self.code() == Some(0)
    }
}

/// A started child.
#[derive(Debug)]
pub struct Contained {
    /// Present with [`Input::Pipe`].
    pub stdin: Option<ChildStdin>,
    /// Present with [`Output::Pipe`].
    pub stdout: Option<ChildStdout>,
    pub process: ContainedProcess,
}

/// Kills a child from any thread. Cheap to clone; killing after the child ended does nothing.
#[derive(Debug, Clone)]
pub struct KillHandle(Arc<watch::Shared>);

impl KillHandle {
    /// Kills the child and everything it started (`SIGKILL` to its process group, and to the
    /// child itself if that fails). The outcome is [`Ending::Killed`] unless a limit came
    /// first. A kill that fails is also reported by [`ContainedProcess::wait`].
    pub fn kill(&self) -> io::Result<()> {
        self.0.kill()
    }
}

/// The running child. Dropping it kills the child if it is still running.
#[derive(Debug)]
pub struct ContainedProcess {
    shared: Arc<watch::Shared>,
    supervisor: Option<JoinHandle<()>>,
    stderr: Option<StderrReader>,
    outcome: Option<Result<Outcome, watch::Failure>>,
    pid: u32,
}

impl ContainedProcess {
    /// The child's process ID (also its process group ID).
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// See [`KillHandle::kill`]. Takes `&self`, so it works while another thread waits.
    pub fn kill(&self) -> io::Result<()> {
        self.shared.kill()
    }

    pub fn kill_handle(&self) -> KillHandle {
        KillHandle(Arc::clone(&self.shared))
    }

    /// Waits for the child to end and be reaped. Every call returns the same result: the same
    /// outcome, or an error of the same kind and message. An error means supervising failed
    /// (a kill or the reap); a failure to read standard error is not one (see
    /// [`Outcome::stderr_error`]).
    pub fn wait(&mut self) -> io::Result<Outcome> {
        if let Some(cached) = &self.outcome {
            return cached.clone().map_err(|failure| failure.to_error());
        }
        let ending = self.shared.wait();
        if let Some(supervisor) = self.supervisor.take() {
            // The supervisor has published its result before it ends (or its guard published
            // a failure while it unwound), so a panic here has already reached `ending`.
            let _published_in_ending = supervisor.join();
        }
        let (stderr, stderr_truncated, stderr_error) = match self.stderr.take() {
            Some(reader) => match reader.join() {
                Ok(read) => read,
                Err(_) => (Vec::new(), true, Some(io::ErrorKind::Other)),
            },
            None => (Vec::new(), false, None),
        };
        let result = ending.map(|ending| Outcome {
            ending,
            stderr,
            stderr_truncated,
            stderr_error,
        });
        self.outcome = Some(result.clone());
        result.map_err(|failure| failure.to_error())
    }
}

impl Drop for ContainedProcess {
    fn drop(&mut self) {
        if self.outcome.is_some() {
            return;
        }
        // Never leave a hostile process running. If the kill fails there is no one to report
        // to, and joining could wait for a child that will not die, so the supervisor is left
        // to reap it.
        if self.shared.kill().is_err() {
            return;
        }
        if let Some(supervisor) = self.supervisor.take() {
            let _result_unused_by_drop = supervisor.join();
        }
    }
}

/// The thread reading a captured standard error: what it kept, whether it dropped any, and
/// the read error that stopped it, if any.
type StderrReader = JoinHandle<(Vec<u8>, bool, Option<io::ErrorKind>)>;

fn invalid(why: impl Into<String>) -> Error {
    Error::Invalid(why.into())
}

fn require_absolute(path: &Path, what: &str) -> Result<(), Error> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} must be an absolute path: {}",
            path.display()
        )))
    }
}

fn check_env(env: &[(OsString, OsString)]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for (key, value) in env {
        let bytes = key.as_bytes();
        if bytes.is_empty() || bytes.contains(&b'=') || bytes.contains(&0) {
            return Err(invalid(format!("bad environment variable name {key:?}")));
        }
        if value.as_bytes().contains(&0) {
            return Err(invalid(format!(
                "environment variable {key:?} contains NUL"
            )));
        }
        if !seen.insert(key.as_os_str()) {
            return Err(invalid(format!("environment variable {key:?} given twice")));
        }
    }
    Ok(())
}

fn check_writable(dir: &Path) -> Result<(), Error> {
    require_absolute(dir, "a writable directory")?;
    let io = |what: &str| {
        let what = format!("{what} {}", dir.display());
        move |source| Error::Io { what, source }
    };
    let metadata = fs::symlink_metadata(dir).map_err(io("checking writable directory"))?;
    if !metadata.is_dir() {
        return Err(invalid(format!(
            "writable path {} is not a directory",
            dir.display()
        )));
    }
    if fs::read_dir(dir)
        .map_err(io("listing writable directory"))?
        .next()
        .is_some()
    {
        return Err(invalid(format!(
            "writable directory {} is not empty",
            dir.display()
        )));
    }
    Ok(())
}

/// The free space of each distinct filesystem holding a writable directory, refusing a cap
/// above it. The supervisor compares against these for the free-space backstop.
fn free_space(dirs: &[PathBuf], cap: u64) -> Result<Vec<watch::FreeSpace>, Error> {
    let mut seen = BTreeSet::new();
    let mut filesystems = Vec::new();
    for dir in dirs {
        let io = |what: &str| {
            let what = format!("{what} {}", dir.display());
            move |source| Error::Io { what, source }
        };
        let handle = fs::File::open(dir).map_err(io("opening writable directory"))?;
        let device = handle
            .metadata()
            .map_err(io("checking writable directory"))?
            .dev();
        let free = sys::available_bytes(&handle).map_err(io("checking free space for"))?;
        if !watch::backstop_can_trip(free, cap) {
            return Err(invalid(format!(
                "the total-size cap ({cap} bytes) plus FREE_SPACE_SLACK ({FREE_SPACE_SLACK} \
                 bytes) is not below the free space for {} ({free} bytes)",
                dir.display()
            )));
        }
        if seen.insert(device) {
            filesystems.push(watch::FreeSpace {
                dir: handle,
                at_start: free,
            });
        }
    }
    Ok(filesystems)
}

/// Space on a filesystem, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    /// What an unprivileged user may still write (`f_bavail`).
    pub available: u64,
    /// The filesystem's size (`f_blocks`).
    pub total: u64,
}

/// The space on the filesystem holding `path`: an `fstatvfs` of it, opened read-only. Public
/// so callers that may not use `unsafe` can read it; the call is
/// the one [`spawn`]'s own free-space checks make.
pub fn disk_space(path: &Path) -> io::Result<DiskSpace> {
    let (available, total) = sys::space(&fs::File::open(path)?)?;
    Ok(DiskSpace { available, total })
}

/// The width, in columns, of the terminal on standard output, or `None` when it isn't one.
/// Public so callers that may not use `unsafe` can fit it; like
/// [`disk_space`], it is here because this crate holds the workspace's only `unsafe` code.
pub fn terminal_columns() -> Option<usize> {
    sys::stdout_columns().map(usize::from)
}

/// Checks that this kernel can contain a child: Landlock ABI 6 and seccomp filtering. Nothing
/// is restricted; [`spawn`] makes the same checks.
pub fn check_available() -> Result<(), Error> {
    sys::seccomp_available().map_err(|e| Error::Unavailable(format!("seccomp: {e}")))?;
    landlock_rules::build(&Grants::default()).map(|_| ())
}

/// Validates the invocation and works out every path to grant.
fn grants(invocation: &Invocation) -> Result<Grants, Error> {
    require_absolute(&invocation.program, "the program")?;
    require_absolute(&invocation.cwd, "the working directory")?;
    check_env(&invocation.env)?;
    if invocation.deadline.is_zero() {
        return Err(invalid("the deadline is zero"));
    }
    if invocation.limits.memory_bytes == 0 || invocation.limits.open_files < 3 {
        return Err(invalid("the memory or open-file limit is too low to start"));
    }
    // RLIMIT_FSIZE 0 would cut every write to nothing, and the watcher cannot tell a file cut
    // at 0 bytes from one left empty on purpose, so a child that ignores SIGXFSZ and exits 0
    // would look complete.
    if !invocation.writable.is_empty()
        && invocation
            .limits
            .max_file_bytes
            .min(invocation.limits.max_total_bytes)
            == 0
    {
        return Err(invalid(
            "a writable directory needs a per-file and total-size limit above zero",
        ));
    }
    let mut grants = Grants::default();
    let program_meta = fs::metadata(&invocation.program).map_err(|source| Error::Io {
        what: format!("checking the program {}", invocation.program.display()),
        source,
    })?;
    if !program_meta.is_file() {
        return Err(invalid(format!(
            "the program {} is not a file",
            invocation.program.display()
        )));
    }
    grants.add(&invocation.program, Grant::Execute);
    let needs = elf::dependencies(&invocation.program).map_err(|source| Error::Io {
        what: format!(
            "finding what {} needs to start",
            invocation.program.display()
        ),
        source,
    })?;
    if let Some(interpreter) = &needs.interpreter {
        grants.add(interpreter, Grant::Execute);
    }
    for library in &needs.libraries {
        grants.add(library, Grant::Read);
    }
    // The system library directories, read only, for what the loader finds on its own (hwcaps
    // subdirectories) and what programs load at run time (gconv, NSS). Nothing in them is
    // sensitive, and nothing in them becomes executable.
    for root in elf::SYSTEM_LIBRARY_ROOTS {
        let root = Path::new(root);
        if fs::metadata(root).is_ok_and(|m| m.is_dir()) {
            let canonical = fs::canonicalize(root).map_err(|source| Error::Io {
                what: format!("resolving {}", root.display()),
                source,
            })?;
            grants.add(&canonical, Grant::Read);
        }
    }
    grants.add(Path::new("/dev/null"), Grant::DevNull);
    for path in &invocation.readable {
        require_absolute(path, "a readable path")?;
        let metadata = fs::metadata(path).map_err(|source| Error::Io {
            what: format!("checking readable path {}", path.display()),
            source,
        })?;
        if !metadata.is_dir() && !metadata.is_file() {
            return Err(invalid(format!(
                "readable path {} is neither a file nor a directory",
                path.display()
            )));
        }
        grants.add(path, Grant::Read);
    }
    for dir in &invocation.writable {
        check_writable(dir)?;
        grants.add(dir, Grant::Write);
    }
    Ok(grants)
}

fn stderr_reader(mut pipe: std::process::ChildStderr, bound: usize) -> io::Result<StderrReader> {
    std::thread::Builder::new()
        .name("karst-sandbox-stderr".to_owned())
        .spawn(move || {
            let mut kept = Vec::new();
            if let Err(e) = (&mut pipe)
                .take(u64::try_from(bound).unwrap_or(u64::MAX))
                .read_to_end(&mut kept)
            {
                return (kept, true, Some(e.kind()));
            }
            match io::copy(&mut pipe, &mut io::sink()) {
                Ok(dropped) => (kept, dropped > 0, None),
                Err(e) => (kept, true, Some(e.kind())),
            }
        })
}

/// Starts `invocation` contained. See the crate documentation for what that means and how
/// each consumer fills in the invocation.
///
/// The child is killed when the thread that called this exits (`PR_SET_PDEATHSIG`, which the
/// kernel ties to the forking thread), so it never outlives Karst. Call it from a thread that
/// lives at least as long as the child is needed: typically the one that waits for it.
pub fn spawn(invocation: &Invocation) -> Result<Contained, Error> {
    sys::seccomp_available().map_err(|e| Error::Unavailable(format!("seccomp: {e}")))?;
    let grants = grants(invocation)?;
    // Everything the child's pre_exec uses is built here, before fork.
    let ruleset = landlock_rules::build(&grants)?;
    let enosys = seccomp::clone3_enosys().map_err(|e| invalid(e.0))?;
    let allowlist = seccomp::allowlist().map_err(|e| invalid(e.0))?;
    let limits = raw_limits(invocation)?;
    let filesystems = free_space(&invocation.writable, invocation.limits.max_total_bytes)?;

    let mut command = Command::new(&invocation.program);
    command
        .args(&invocation.args)
        .env_clear()
        .envs(invocation.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&invocation.cwd)
        .process_group(0)
        .stdin(match invocation.stdin {
            Input::Null => Stdio::null(),
            Input::Pipe => Stdio::piped(),
        })
        .stdout(match invocation.stdout {
            Output::Null => Stdio::null(),
            Output::Pipe => Stdio::piped(),
        })
        .stderr(match invocation.stderr {
            ErrorOutput::Discard => Stdio::null(),
            ErrorOutput::Capture(_) => Stdio::piped(),
        });
    if !invocation.env.iter().any(|(k, _)| k == OsStr::new("HOME")) {
        command.env("HOME", DEFAULT_HOME);
    }
    let strict = sys::is_root();
    let parent = std::process::id();
    let mut ruleset = Some(ruleset);
    sys::pre_exec(&mut command, move || {
        // Capabilities first: after this, not even root can raise the limits set next.
        sys::drop_capabilities(strict)?;
        sys::set_limits(&limits)?;
        // Before seccomp, which denies prctl: the child dies with the thread that spawned it.
        sys::die_with_parent(parent)?;
        let ruleset = ruleset
            .take()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        landlock_rules::enforce(ruleset)?;
        sys::mark_descriptors_cloexec()?;
        // ENOSYS for clone3 first, then the allowlist (seccomp module docs).
        seccompiler::apply_filter(&enosys).map_err(seccomp_errno)?;
        seccompiler::apply_filter(&allowlist).map_err(seccomp_errno)?;
        Ok(())
    });

    let deadline = Instant::now()
        .checked_add(invocation.deadline)
        .ok_or_else(|| invalid("the deadline is too far away"))?;
    let mut child = command.spawn().map_err(Error::Start)?;
    let pid = child.id();
    let shared = Arc::new(watch::Shared::new(pid));
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = match (invocation.stderr, child.stderr.take()) {
        (ErrorOutput::Capture(bound), Some(pipe)) => Some(stderr_reader(pipe, bound)),
        _ => None,
    };
    let setup = (|| {
        let pidfd = sys::pidfd_open(pid)?;
        let stderr = stderr.transpose()?;
        Ok::<_, io::Error>((pidfd, stderr))
    })();
    let (pidfd, stderr) = match setup {
        Ok(parts) => parts,
        Err(e) => {
            // The child is running contained; stop and reap it before reporting.
            let stopped = sys::kill_group(pid).and_then(|()| child.wait().map(|_| ()));
            return Err(Error::Io {
                what: match stopped {
                    Ok(()) => "watching the sandboxed child (it was killed)".to_owned(),
                    Err(kill) => {
                        format!("watching the sandboxed child (killing it failed: {kill})")
                    }
                },
                source: e,
            });
        }
    };
    let supervisor = watch::Supervisor {
        shared: Arc::clone(&shared),
        child,
        pidfd,
        deadline,
        storage: watch::Storage {
            writable: invocation.writable.clone(),
            limits: invocation.limits,
            file_size: limits.file_size,
            filesystems,
        },
        memory_bytes: invocation.limits.memory_bytes,
        proc_buffer: Vec::new(),
    };
    let supervisor = start_supervisor(supervisor)?;
    Ok(Contained {
        stdin,
        stdout,
        process: ContainedProcess {
            shared,
            supervisor: Some(supervisor),
            stderr,
            outcome: None,
            pid,
        },
    })
}

/// Starts the supervisor thread. The supervisor (which owns the child) is handed over through
/// a channel only once the thread exists, so if the thread cannot start, the child is still
/// here to kill and reap: no zombie, no unwatched child.
fn start_supervisor(supervisor: watch::Supervisor) -> Result<JoinHandle<()>, Error> {
    let (send, receive) = std::sync::mpsc::channel::<watch::Supervisor>();
    let thread = std::thread::Builder::new()
        .name("karst-sandbox-watch".to_owned())
        .spawn(move || {
            // An error means the sender was dropped without sending: nothing to supervise.
            if let Ok(supervisor) = receive.recv() {
                supervisor.run();
            }
        });
    let failure = match thread {
        Ok(thread) => match send.send(supervisor) {
            Ok(()) => return Ok(thread),
            Err(std::sync::mpsc::SendError(returned)) => (
                returned,
                io::Error::other("the supervisor thread ended before it started"),
            ),
        },
        Err(e) => (supervisor, e),
    };
    let (mut supervisor, source) = failure;
    let pid = supervisor.child.id();
    let stopped = sys::kill_group(pid)
        .or_else(|_| sys::kill_process(pid))
        .and_then(|()| supervisor.child.wait().map(|_| ()));
    Err(Error::Io {
        what: match stopped {
            Ok(()) => {
                "starting the sandbox supervisor (the child was killed and reaped)".to_owned()
            }
            Err(kill) => {
                format!("starting the sandbox supervisor (stopping the child failed: {kill})")
            }
        },
        source,
    })
}

/// The child's resource limits, refusing any above what this process may grant: an
/// unprivileged process cannot raise a hard limit, and the child would fail with `EPERM`.
fn raw_limits(invocation: &Invocation) -> Result<sys::RawLimits, Error> {
    let hard = |resource, name: &str| {
        sys::hard_limit(resource).map_err(|source| Error::Io {
            what: format!("reading {name}"),
            source,
        })
    };
    let requested = &invocation.limits;
    let file_size = if invocation.writable.is_empty() {
        0
    } else {
        requested.max_file_bytes.min(requested.max_total_bytes)
    };
    let hard_file_size = hard(libc::RLIMIT_FSIZE, "RLIMIT_FSIZE")?;
    if file_size > hard_file_size {
        return Err(invalid(format!(
            "the per-file limit ({file_size} bytes) is above this process's hard RLIMIT_FSIZE \
             ({hard_file_size} bytes)"
        )));
    }
    let hard_data = hard(libc::RLIMIT_DATA, "RLIMIT_DATA")?;
    if requested.memory_bytes > hard_data {
        return Err(invalid(format!(
            "the memory limit ({} bytes) is above this process's hard RLIMIT_DATA ({hard_data} \
             bytes)",
            requested.memory_bytes
        )));
    }
    let (soft_stack, hard_stack) = sys::limits(libc::RLIMIT_STACK).map_err(|source| Error::Io {
        what: "reading RLIMIT_STACK".to_owned(),
        source,
    })?;
    Ok(sys::RawLimits {
        file_size,
        open_files: requested
            .open_files
            .min(hard(libc::RLIMIT_NOFILE, "RLIMIT_NOFILE")?),
        data: requested.memory_bytes,
        stack: stack_limit(soft_stack, hard_stack),
        cpu_seconds: cpu_limit(invocation.deadline, cpus())
            .min(hard(libc::RLIMIT_CPU, "RLIMIT_CPU")?),
    })
}

/// The CPUs this process may run on, at least 1.
fn cpus() -> u64 {
    std::thread::available_parallelism().map_or(1, |n| n.get() as u64)
}

/// The child's RLIMIT_CPU: the deadline, in whole seconds, on every CPU at once, plus
/// [`CPU_SLACK`]: never reached while the supervisor's deadline holds, it ends a child the
/// supervisor can no longer stop. The caller keeps it within the inherited hard limit.
fn cpu_limit(deadline: Duration, cpus: u64) -> u64 {
    let seconds = deadline
        .as_secs()
        .saturating_add(u64::from(deadline.subsec_nanos() > 0));
    seconds.saturating_mul(cpus).saturating_add(CPU_SLACK)
}

/// CPU seconds above [`cpu_limit`]'s product: room for a deadline of a few seconds.
const CPU_SLACK: u64 = 60;

/// The child's RLIMIT_STACK, soft and hard alike: the inherited soft limit (glibc also sizes
/// thread stacks from it, and those count toward RLIMIT_DATA), or [`DEFAULT_STACK`] when that
/// is unlimited, never above the inherited hard limit.
fn stack_limit(soft: u64, hard: u64) -> u64 {
    let wanted = if soft == libc::RLIM_INFINITY {
        DEFAULT_STACK
    } else {
        soft
    };
    wanted.min(hard)
}

/// RLIMIT_STACK for a child whose parent has none: the usual Linux default.
const DEFAULT_STACK: u64 = 8 << 20;

/// seccompiler's error as the raw `io::Error`, without allocating (it runs after `fork`).
fn seccomp_errno(e: seccompiler::Error) -> io::Error {
    match e {
        seccompiler::Error::Prctl(source) | seccompiler::Error::Seccomp(source) => source,
        _ => io::Error::from_raw_os_error(libc::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_writable_directory_with_a_zero_file_limit_is_refused() -> Result<(), String> {
        // Refused before the program is looked at: it does not exist.
        for (max_file_bytes, max_total_bytes) in [(0, 1 << 20), (1 << 20, 0)] {
            let mut invocation = Invocation::new("/nonexistent/karst-program", "/");
            invocation.writable = vec![PathBuf::from("/nonexistent/karst-output")];
            invocation.limits.max_file_bytes = max_file_bytes;
            invocation.limits.max_total_bytes = max_total_bytes;
            match grants(&invocation) {
                Err(Error::Invalid(why)) if why.contains("per-file") => {}
                other => return Err(format!("{max_file_bytes}/{max_total_bytes}: {other:?}")),
            }
        }
        Ok(())
    }

    #[test]
    fn the_cpu_limit_covers_the_deadline_on_every_cpu() {
        // Whole seconds, rounded up, times the CPUs, plus the slack.
        assert_eq!(cpu_limit(Duration::from_secs(600), 4), 2400 + CPU_SLACK);
        assert_eq!(cpu_limit(Duration::from_millis(1500), 2), 4 + CPU_SLACK);
        assert_eq!(cpu_limit(Duration::ZERO, 8), CPU_SLACK);
        assert_eq!(cpu_limit(Duration::MAX, 8), u64::MAX);
    }

    #[test]
    fn disk_space_reads_the_filesystem_and_a_missing_path_is_an_error() -> Result<(), String> {
        let space = disk_space(&std::env::temp_dir()).map_err(|e| e.to_string())?;
        if space.total == 0 || space.available > space.total {
            return Err(format!("{space:?}"));
        }
        match disk_space(Path::new("/nonexistent/karst-disk-space")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }
}
