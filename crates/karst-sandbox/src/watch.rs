//! The supervisor: one thread per child that enforces the deadline, the storage caps and the
//! resident-memory backstop, reaps the child, and kills its whole process group.
//!
//! The child leads its own process group (`setpgid` and `setsid` are denied by seccomp, so its
//! descendants stay in it). Every signal is sent under one mutex, and `reaped` is set under the
//! same mutex when the leader is reaped, so neither the group ID nor the leader's PID is
//! signalled after it could have been reused. No ending is recorded before the reap.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::{Ending, FREE_SPACE_SLACK, Limit, Limits, MEMORY_SLACK, sys};

/// How often the memory backstop and the storage caps are checked while the child runs.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// How many scans in a row may find a directory gone (renamed or removed between being listed
/// and being read) before the watcher gives up and stops the child.
const SCAN_ATTEMPTS: u32 = 8;

/// An error, kept so that every `wait` can return the same one (`io::Error` is not `Clone`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl Failure {
    pub(crate) fn new(what: &str, e: &io::Error) -> Self {
        Failure {
            kind: e.kind(),
            message: format!("{what}: {e}"),
        }
    }

    pub(crate) fn to_error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

#[derive(Debug, Default)]
struct State {
    /// The first limit that stopped the child.
    limit: Option<Limit>,
    /// The caller asked for a kill (and no limit came first).
    killed: bool,
    /// The leader has been reaped: from now on nothing is signalled.
    reaped: bool,
    /// A kill that failed; the run is reported as an error.
    kill_failure: Option<Failure>,
    /// Set once, when the supervisor is done.
    result: Option<Result<Ending, Failure>>,
}

/// What the child, the caller's handles and the supervisor share.
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) group: u32,
    state: Mutex<State>,
    done: Condvar,
}

impl Shared {
    pub(crate) fn new(group: u32) -> Self {
        Shared {
            group,
            state: Mutex::new(State::default()),
            done: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock means a thread panicked while holding it; the state is plain data
        // that each writer leaves consistent, so it is still usable.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// SIGKILL to the group, and to the leader directly if that fails. Only while not reaped.
    fn signal_locked(&self, state: &mut State) -> io::Result<()> {
        if state.reaped {
            return Ok(());
        }
        match sys::kill_group(self.group) {
            Ok(()) => Ok(()),
            Err(group_error) => match sys::kill_process(self.group) {
                Ok(()) => Ok(()),
                Err(_) => {
                    let failure = Failure::new("killing the sandboxed child", &group_error);
                    state.kill_failure.get_or_insert(failure);
                    Err(group_error)
                }
            },
        }
    }

    /// Kills the child unless it is already reaped. The first reason recorded wins.
    fn kill_with(&self, limit: Option<Limit>) -> io::Result<()> {
        let mut state = self.lock();
        if state.reaped {
            return Ok(());
        }
        match limit {
            Some(limit) if state.limit.is_none() && !state.killed => state.limit = Some(limit),
            None if state.limit.is_none() => state.killed = true,
            _ => {}
        }
        self.signal_locked(&mut state)
    }

    /// The caller's kill. Safe from any thread, at any time, any number of times.
    pub(crate) fn kill(&self) -> io::Result<()> {
        self.kill_with(None)
    }

    fn limit(&self, limit: Limit) {
        // A failed kill is recorded in the state and reported by `wait`; the supervisor still
        // goes on to reap.
        let _recorded_in_state = self.kill_with(Some(limit));
    }

    /// Blocks until the supervisor is done. Every call returns the same result.
    pub(crate) fn wait(&self) -> Result<Ending, Failure> {
        let mut state = self.lock();
        loop {
            if let Some(result) = &state.result {
                return result.clone();
            }
            state = self
                .done
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn finish(&self, result: Result<Ending, Failure>) {
        let mut state = self.lock();
        state.result.get_or_insert(result);
        drop(state);
        self.done.notify_all();
    }
}

/// What one scan found, stopping early once a cap is passed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Usage {
    bytes: u64,
    entries: u64,
    /// A regular file has reached the per-file limit (RLIMIT_FSIZE). A child that ignores
    /// SIGXFSZ (Go does) sees EFBIG and may exit 0 with a truncated file.
    file_at_limit: bool,
}

enum Scan {
    Complete(Usage),
    /// A directory listed earlier in the scan was gone when read: renamed or removed meanwhile.
    Unstable,
}

/// Counts the entries and apparent bytes under `roots`, without following symlinks, and stops
/// as soon as a cap is passed. A file that disappears is skipped (deleting is allowed, and the
/// free-space backstop covers what it hid); a directory that disappears makes the scan
/// [`Scan::Unstable`]. Any other error is returned, and the caller treats it as a limit (fail
/// closed: a directory the child made unreadable cannot hide what is in it).
fn scan(roots: &[PathBuf], limits: &Limits, file_size: u64) -> io::Result<Scan> {
    let mut found = Usage::default();
    let mut pending: Vec<(PathBuf, bool)> = roots.iter().map(|r| (r.clone(), true)).collect();
    while let Some((dir, is_root)) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !is_root => {
                return Ok(Scan::Unstable);
            }
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            // From the directory entry: no path lookup, never follows a symlink.
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            found.entries += 1;
            if file_type.is_dir() {
                pending.push((entry.path(), false));
            } else {
                let metadata = match entry.metadata() {
                    Ok(metadata) => metadata,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                found.bytes = found.bytes.saturating_add(metadata.len());
                if file_size > 0 && file_type.is_file() && metadata.len() >= file_size {
                    found.file_at_limit = true;
                }
            }
            if found.file_at_limit
                || found.entries > limits.max_files
                || found.bytes > limits.max_total_bytes
            {
                return Ok(Scan::Complete(found));
            }
        }
    }
    Ok(Scan::Complete(found))
}

/// The free space of one filesystem holding a writable directory, when the child started.
#[derive(Debug)]
pub(crate) struct FreeSpace {
    pub(crate) dir: File,
    pub(crate) at_start: u64,
}

/// How far free space may fall before the backstop stops the child.
fn backstop_threshold(cap: u64) -> u64 {
    cap.saturating_add(FREE_SPACE_SLACK)
}

/// Whether the backstop can ever trip on a filesystem with `free` bytes at the start. Free
/// space cannot fall below zero, so it can fall by more than the threshold only if it starts
/// above it. `spawn` refuses to run otherwise (fail closed): the child could fill the disk
/// without being stopped.
pub(crate) fn backstop_can_trip(free: u64, cap: u64) -> bool {
    free > backstop_threshold(cap)
}

/// Whether free space has fallen from `at_start` to `now` by more than the threshold.
fn backstop_tripped(at_start: u64, now: u64, cap: u64) -> bool {
    at_start.saturating_sub(now) > backstop_threshold(cap)
}

/// What the supervisor checks the writable directories against.
#[derive(Debug)]
pub(crate) struct Storage {
    pub(crate) writable: Vec<PathBuf>,
    pub(crate) limits: Limits,
    /// RLIMIT_FSIZE as set on the child; 0 when nothing is writable.
    pub(crate) file_size: u64,
    /// One entry per distinct filesystem.
    pub(crate) filesystems: Vec<FreeSpace>,
}

impl Storage {
    /// The limit the writable directories have passed, if any.
    fn over_limit(&self) -> Option<Limit> {
        if self.writable.is_empty() {
            return None;
        }
        let mut stable = None;
        for _ in 0..SCAN_ATTEMPTS {
            match scan(&self.writable, &self.limits, self.file_size) {
                Ok(Scan::Complete(usage)) => {
                    stable = Some(usage);
                    break;
                }
                Ok(Scan::Unstable) => {}
                Err(e) => return Some(Limit::WatchFailed(e.kind())),
            }
        }
        let Some(usage) = stable else {
            return Some(Limit::WatchFailed(io::ErrorKind::NotFound));
        };
        if usage.file_at_limit {
            return Some(Limit::FileSize);
        }
        if usage.entries > self.limits.max_files {
            return Some(Limit::FileCount);
        }
        if usage.bytes > self.limits.max_total_bytes {
            return Some(Limit::TotalBytes);
        }
        // The backstop: space the scan cannot see (files unlinked but still open, entries
        // moved between directories during the scan) still leaves the filesystem.
        for filesystem in &self.filesystems {
            match sys::available_bytes(&filesystem.dir) {
                Ok(now)
                    if backstop_tripped(filesystem.at_start, now, self.limits.max_total_bytes) =>
                {
                    return Some(Limit::TotalBytes);
                }
                Ok(_) => {}
                Err(e) => return Some(Limit::WatchFailed(e.kind())),
            }
        }
        None
    }
}

/// How much resident memory the child's process group may hold before the backstop stops it.
fn memory_threshold(cap: u64) -> u64 {
    cap.saturating_add(MEMORY_SLACK)
}

/// A `/proc` entry that went away: the process exited (`ENOENT` on open, `ESRCH` on read).
fn vanished(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// Reads a `/proc` file into `buffer`. `false` when the process is gone.
fn read_proc(path: &Path, buffer: &mut Vec<u8>) -> io::Result<bool> {
    buffer.clear();
    match File::open(path).and_then(|mut file| file.read_to_end(buffer)) {
        Ok(_) => Ok(true),
        Err(e) if vanished(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("malformed {what}"))
}

/// The process group in a `/proc/<pid>/stat` line: the third field after the command name,
/// which is in parentheses and may itself contain spaces and parentheses, so the fields are
/// counted from the last `)`.
fn process_group(stat: &[u8]) -> io::Result<u32> {
    let close = stat
        .iter()
        .rposition(|&b| b == b')')
        .ok_or_else(|| malformed("/proc/<pid>/stat"))?;
    // state, ppid, pgrp.
    stat[close + 1..]
        .split(|&b| b == b' ')
        .filter(|field| !field.is_empty())
        .nth(2)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|field| field.parse().ok())
        .ok_or_else(|| malformed("/proc/<pid>/stat"))
}

/// `RssAnon` plus `RssShmem` from a `/proc/<pid>/status`, in bytes. `None` when the task has
/// no memory of its own to report: neither line is present, as for a zombie, or for a thread
/// group leader that exited with `SYS_exit` while other threads still hold the address space.
fn resident_bytes(status: &[u8]) -> io::Result<Option<u64>> {
    let mut total: Option<u64> = None;
    for line in status.split(|&b| b == b'\n') {
        let Some(rest) = line
            .strip_prefix(b"RssAnon:")
            .or_else(|| line.strip_prefix(b"RssShmem:"))
        else {
            continue;
        };
        let kib = std::str::from_utf8(rest)
            .ok()
            .and_then(|rest| rest.trim().strip_suffix("kB"))
            .and_then(|number| number.trim().parse::<u64>().ok())
            .ok_or_else(|| malformed("/proc/<pid>/status"))?;
        total = Some(total.unwrap_or(0).saturating_add(kib.saturating_mul(1024)));
    }
    Ok(total)
}

/// The resident memory of the process at `dir` (`/proc/<pid>`). When its own `status` has no
/// counters, the leader may have exited with `SYS_exit` while its other threads keep running
/// and keep the address space: then the first thread under `task/` that still reports counters
/// is used (threads share one address space, so any of them reports the whole of it). A
/// process with no thread reporting counters holds no memory. `None` when it is gone.
fn process_resident_bytes(dir: &Path, buffer: &mut Vec<u8>) -> io::Result<Option<u64>> {
    if !read_proc(&dir.join("status"), buffer)? {
        return Ok(None);
    }
    if let Some(bytes) = resident_bytes(buffer)? {
        return Ok(Some(bytes));
    }
    let tasks = match fs::read_dir(dir.join("task")) {
        Ok(tasks) => tasks,
        Err(e) if vanished(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    for task in tasks {
        let task = match task {
            Ok(task) => task,
            Err(e) if vanished(&e) => continue,
            Err(e) => return Err(e),
        };
        if !read_proc(&task.path().join("status"), buffer)? {
            continue;
        }
        if let Some(bytes) = resident_bytes(buffer)? {
            return Ok(Some(bytes));
        }
    }
    Ok(Some(0))
}

/// The resident anonymous and shared memory of every process in `group`, read from `/proc`.
///
/// The process group, not the descendant tree: a process whose parent exits is re-parented out
/// of the tree, but no process can leave the group (`setsid` and `setpgid` are denied) and only
/// a member can create a process in it. Membership is decided by `getpgid` before any of a
/// process's `/proc` files is opened, so other users' processes are never read, which matters
/// where `/proc` is mounted `hidepid=1`; a member's `stat` then confirms it (`stat` is readable
/// also for a process that made itself non-dumpable). A process that exits
/// meanwhile is skipped. Any other read error is returned, and the caller stops the child (fail
/// closed). Until the leader is reaped it is listed, alive or a zombie, so not finding it means
/// this `/proc` does not show the child (another PID namespace): also an error.
///
/// A PID reused between reading its `stat` and its `status` is counted although it is not a
/// member, and processes sharing memory (`CLONE_VM` without `CLONE_THREAD`, as `vfork` does
/// until `exec`) are counted once each: both can only overcount, which fails closed.
pub(crate) fn group_resident_bytes(group: u32, buffer: &mut Vec<u8>) -> io::Result<u64> {
    let mut total: u64 = 0;
    let mut leader_seen = false;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        // Membership first, by `getpgid`, which needs no permission: under `hidepid=1` other
        // users' `/proc/<pid>/stat` cannot be opened, and only the group's own entries, which
        // belong to this user, are read below.
        if sys::process_group_of(pid)? != Some(group) {
            continue;
        }
        let dir = entry.path();
        // Again from `stat`, so a PID that exited and was reused after `getpgid` is skipped.
        if !read_proc(&dir.join("stat"), buffer)? || process_group(buffer)? != group {
            continue;
        }
        let Some(bytes) = process_resident_bytes(&dir, buffer)? else {
            continue;
        };
        leader_seen |= pid == group;
        total = total.saturating_add(bytes);
    }
    if leader_seen {
        Ok(total)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the sandboxed child is not listed in /proc",
        ))
    }
}

/// Everything the supervisor thread owns.
pub(crate) struct Supervisor {
    pub(crate) shared: Arc<Shared>,
    pub(crate) child: Child,
    pub(crate) pidfd: OwnedFd,
    pub(crate) deadline: Instant,
    pub(crate) storage: Storage,
    /// [`Limits::memory_bytes`]: the backstop's cap on the group's resident memory.
    pub(crate) memory_bytes: u64,
    /// Reused for every `/proc` read.
    pub(crate) proc_buffer: Vec<u8>,
}

/// Publishes a failure if the supervisor ends without a result, so `wait` never hangs.
struct FinishGuard(Arc<Shared>);

impl Drop for FinishGuard {
    fn drop(&mut self) {
        self.0.finish(Err(Failure {
            kind: io::ErrorKind::Other,
            message: "the sandbox supervisor stopped without a result".to_owned(),
        }));
    }
}

impl Supervisor {
    /// Runs until the child is reaped, then publishes how it ended.
    pub(crate) fn run(mut self) {
        let guard = FinishGuard(Arc::clone(&self.shared));
        let result = match self.supervise() {
            Ok(status) => {
                let state = self.shared.lock();
                match &state.kill_failure {
                    Some(failure) => Err(failure.clone()),
                    None => Ok(ending(&state, status)),
                }
            }
            Err(failure) => Err(failure),
        };
        self.shared.finish(result);
        drop(guard);
    }

    fn supervise(&mut self) -> Result<ExitStatus, Failure> {
        loop {
            let now = Instant::now();
            if now >= self.deadline {
                self.shared.limit(Limit::Deadline);
                break;
            }
            let timeout = (self.deadline - now).min(POLL_INTERVAL);
            match sys::wait_readable(&self.pidfd, timeout) {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => {
                    // Without poll the deadline cannot be enforced: stop the child.
                    self.shared.limit(Limit::WatchFailed(e.kind()));
                    break;
                }
            }
            if let Some(limit) = self.over_memory().or_else(|| self.storage.over_limit()) {
                self.shared.limit(limit);
                break;
            }
        }
        let status = self.reap()?;
        // A child that passed a cap and exited before the next scan still leaves too much: the
        // final scan makes that a limit too, never a complete result.
        if let Some(limit) = self.storage.over_limit() {
            let mut state = self.shared.lock();
            if state.limit.is_none() && !state.killed {
                state.limit = Some(limit);
            }
        }
        Ok(status)
    }

    /// The backstop behind RLIMIT_DATA (crate docs, "Limits"): memory the child made read-only
    /// after filling it has left RLIMIT_DATA's count but is still resident. Polled, so the
    /// group can pass the threshold by what it faults in between two polls.
    fn over_memory(&mut self) -> Option<Limit> {
        match group_resident_bytes(self.shared.group, &mut self.proc_buffer) {
            Ok(bytes) if bytes > memory_threshold(self.memory_bytes) => Some(Limit::Memory),
            Ok(_) => None,
            Err(e) => Some(Limit::WatchFailed(e.kind())),
        }
    }

    /// Waits for the leader to exit, kills whatever is left of its group, then reaps it.
    fn reap(&mut self) -> Result<ExitStatus, Failure> {
        // Without the lock, so a caller's kill is never blocked behind a child that takes time
        // to die. If poll fails, `Child::wait` below blocks instead.
        loop {
            match sys::wait_readable(&self.pidfd, Duration::from_secs(3600)) {
                Ok(true) | Err(_) => break,
                Ok(false) => {}
            }
        }
        let mut state = self.shared.lock();
        // Descendants the child left behind are sandboxed too, but must not outlive the run.
        // A failure is recorded and reported by `wait`.
        let _recorded_in_state = self.shared.signal_locked(&mut state);
        let status = self
            .child
            .wait()
            .map_err(|e| Failure::new("reaping the sandboxed child", &e))?;
        state.reaped = true;
        Ok(status)
    }
}

fn ending(state: &State, status: ExitStatus) -> Ending {
    if let Some(limit) = state.limit {
        return Ending::Limit(limit);
    }
    if state.killed {
        return Ending::Killed;
    }
    match (status.code(), status.signal()) {
        (Some(code), _) => Ending::Exited(code),
        (None, Some(libc::SIGXFSZ)) => Ending::Limit(Limit::FileSize),
        (None, Some(signal)) => Ending::Signalled(signal),
        // Neither a code nor a signal cannot happen for a reaped child; report it as killed.
        (None, None) => Ending::Killed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_ordered() {
        let status = ExitStatus::from_raw(libc::SIGKILL);
        let limited = State {
            limit: Some(Limit::Deadline),
            killed: true,
            ..State::default()
        };
        assert_eq!(ending(&limited, status), Ending::Limit(Limit::Deadline));
        let killed = State {
            killed: true,
            ..State::default()
        };
        assert_eq!(ending(&killed, status), Ending::Killed);
        assert_eq!(
            ending(&State::default(), status),
            Ending::Signalled(libc::SIGKILL)
        );
        assert_eq!(
            ending(&State::default(), ExitStatus::from_raw(libc::SIGXFSZ)),
            Ending::Limit(Limit::FileSize)
        );
        assert_eq!(
            ending(&State::default(), ExitStatus::from_raw(3 << 8)),
            Ending::Exited(3)
        );
    }

    #[test]
    fn a_kill_after_the_reap_signals_nothing() -> Result<(), String> {
        // A group ID above any possible PID (pid_max is at most 2^22): a signal that got through
        // would fail harmlessly with ESRCH, but would still record the kill.
        let shared = Shared::new(2_000_000_000);
        shared.lock().reaped = true;
        shared.kill().map_err(|e| e.to_string())?;
        if shared.lock().killed {
            return Err("a kill after the reap was recorded".to_owned());
        }
        Ok(())
    }

    #[test]
    fn wait_returns_the_same_result_every_time() -> Result<(), String> {
        let shared = Shared::new(2_000_000_000);
        let failure = Failure {
            kind: io::ErrorKind::Other,
            message: "x".to_owned(),
        };
        shared.finish(Err(failure.clone()));
        shared.finish(Ok(Ending::Exited(0)));
        for _ in 0..2 {
            if shared.wait() != Err(failure.clone()) {
                return Err("wait changed its result".to_owned());
            }
        }
        Ok(())
    }

    #[test]
    fn the_backstop_threshold_is_reachable_whenever_spawn_accepts() -> Result<(), String> {
        let cap = 4 << 20;
        let threshold = cap + FREE_SPACE_SLACK;
        // Exactly the threshold free: the drop can never exceed it, so spawn must refuse.
        if backstop_can_trip(threshold, cap) || backstop_can_trip(cap, cap) {
            return Err("accepted free space the backstop can never trip on".to_owned());
        }
        if backstop_can_trip(u64::MAX, u64::MAX) {
            return Err("accepted a cap that saturates the threshold".to_owned());
        }
        // One byte more: accepted, and filling the disk completely trips it.
        if !backstop_can_trip(threshold + 1, cap) || !backstop_tripped(threshold + 1, 0, cap) {
            return Err("the backstop cannot trip on accepted free space".to_owned());
        }
        // Falling by exactly the threshold is still allowed.
        if backstop_tripped(threshold + 10, 10, cap) {
            return Err("tripped at the threshold".to_owned());
        }
        Ok(())
    }

    #[test]
    fn stat_group_is_read_after_the_command_name() -> Result<(), String> {
        // A command name with spaces and parentheses must not shift the fields.
        let stat = b"4242 (a) b (c) d) S 1 777 777 0 -1 4194560 100 0 0 0\n";
        match process_group(stat) {
            Ok(777) => {}
            other => return Err(format!("group {other:?}")),
        }
        if process_group(b"4242 (no close").is_ok() || process_group(b"1 (x) S 1").is_ok() {
            return Err("accepted a malformed stat line".to_owned());
        }
        Ok(())
    }

    #[test]
    fn status_counts_anonymous_and_shared_memory_only() -> Result<(), String> {
        let status = b"Name:\tprobe\nVmRSS:\t  999999 kB\nRssAnon:\t    2048 kB\n\
                       RssFile:\t  888888 kB\nRssShmem:\t      16 kB\nThreads:\t1\n";
        match resident_bytes(status) {
            Ok(Some(bytes)) if bytes == (2048 + 16) * 1024 => {}
            other => return Err(format!("resident {other:?}")),
        }
        // A zombie, or a leader that exited before its threads, has no memory lines.
        match resident_bytes(b"Name:\tprobe\nState:\tZ (zombie)\n") {
            Ok(None) => {}
            other => return Err(format!("zombie {other:?}")),
        }
        if resident_bytes(b"RssAnon:\tlots kB\n").is_ok() {
            return Err("accepted a malformed RssAnon line".to_owned());
        }
        Ok(())
    }

    #[test]
    fn group_membership_needs_no_proc_access() -> Result<(), String> {
        let own = std::process::id();
        let stat = fs::read("/proc/self/stat").map_err(|e| e.to_string())?;
        let expected = process_group(&stat).map_err(|e| e.to_string())?;
        match sys::process_group_of(own) {
            Ok(Some(group)) if group == expected => {}
            other => return Err(format!("own group {other:?}, expected {expected}")),
        }
        // Above any possible PID: no such process, which is not an error.
        match sys::process_group_of(2_000_000_000) {
            Ok(None) => Ok(()),
            other => Err(format!("missing process {other:?}")),
        }
    }

    #[test]
    fn a_group_without_its_leader_in_proc_fails_closed() -> Result<(), String> {
        // Above any possible PID: no process is in this group.
        match group_resident_bytes(2_000_000_000, &mut Vec::new()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }

    #[test]
    fn the_memory_threshold_saturates() -> Result<(), String> {
        if memory_threshold(u64::MAX) != u64::MAX || memory_threshold(1) != 1 + MEMORY_SLACK {
            return Err("wrong memory threshold".to_owned());
        }
        Ok(())
    }

    #[test]
    fn scan_flags_a_file_at_the_size_limit() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("karst-sandbox-scan-{}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let result = (|| {
            fs::write(dir.join("f"), vec![0u8; 4096]).map_err(|e| e.to_string())?;
            let limits = Limits::default();
            match scan(std::slice::from_ref(&dir), &limits, 4096).map_err(|e| e.to_string())? {
                Scan::Complete(usage) if usage.file_at_limit => {}
                _ => return Err("a file at the limit was not flagged".to_owned()),
            }
            match scan(std::slice::from_ref(&dir), &limits, 8192).map_err(|e| e.to_string())? {
                Scan::Complete(usage) if !usage.file_at_limit && usage.bytes == 4096 => Ok(()),
                _ => Err("a file under the limit was flagged".to_owned()),
            }
        })();
        fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        result
    }
}
