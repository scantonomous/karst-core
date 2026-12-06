//! The system calls the runner makes itself: the only `unsafe` code in the crate (the workspace's
//! one exception). Each function is a thin wrapper around one or two calls with integer arguments
//! or pointers to locals; the safety argument is at each block.
//!
//! [`drop_capabilities`], [`set_limits`], [`die_with_parent`] and [`mark_descriptors_cloexec`]
//! run in the child
//! between `fork` and `exec`, so they must be async-signal-safe: no allocation, no locks, errors
//! only as raw errno.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

/// The resource limits the child gets, soft and hard alike.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RawLimits {
    pub(crate) file_size: u64,
    pub(crate) open_files: u64,
    pub(crate) data: u64,
    /// RLIMIT_STACK. The main stack grows on faults up to the soft limit, is not counted by
    /// RLIMIT_DATA, and an unprivileged child may raise its soft limit to the hard one; so both
    /// are pinned to a finite value.
    pub(crate) stack: u64,
    /// RLIMIT_CPU, in seconds: a backstop the kernel enforces with no supervisor alive.
    pub(crate) cpu_seconds: u64,
}

fn check(ret: libc::c_int) -> io::Result<()> {
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_limit(resource: libc::__rlimit_resource_t, value: u64) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    // SAFETY: `limit` is a live local of the type setrlimit expects.
    check(unsafe { libc::setrlimit(resource, &limit) })
}

/// Sets the child's limits. Async-signal-safe.
pub(crate) fn set_limits(limits: &RawLimits) -> io::Result<()> {
    set_limit(libc::RLIMIT_FSIZE, limits.file_size)?;
    set_limit(libc::RLIMIT_NOFILE, limits.open_files)?;
    set_limit(libc::RLIMIT_DATA, limits.data)?;
    set_limit(libc::RLIMIT_STACK, limits.stack)?;
    set_limit(libc::RLIMIT_CPU, limits.cpu_seconds)?;
    // No core dumps: one would hold whatever hostile input the child had in memory.
    set_limit(libc::RLIMIT_CORE, 0)
}

/// Arms `SIGKILL` for when the thread that forked this process exits, so the child never
/// outlives its supervisor, then checks that `parent` (read before `fork`) is still the parent:
/// if it died before the signal was armed, nothing would ever send it. Async-signal-safe.
pub(crate) fn die_with_parent(parent: u32) -> io::Result<()> {
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong)?;
    // SAFETY: no arguments; getppid cannot fail.
    let now = unsafe { libc::getppid() };
    if u32::try_from(now).ok() == Some(parent) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::ESRCH))
    }
}

/// Whether Karst runs as root (effective UID 0). Read before `fork`.
pub(crate) fn is_root() -> bool {
    // SAFETY: no arguments; geteuid cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// `prctl` with integer arguments, as an `io::Result`.
fn prctl(option: libc::c_int, arg: libc::c_ulong) -> io::Result<()> {
    let zero: libc::c_ulong = 0;
    // SAFETY: every option used here takes integer arguments only.
    check(unsafe { libc::prctl(option, arg, zero, zero, zero) })
}

/// `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

/// `struct __user_cap_data_struct`.
#[repr(C)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// Drops every capability the child could hold, before Landlock and seccomp. Async-signal-safe.
///
/// The order keeps each step permitted: the securebits and the bounding-set drop need
/// `CAP_SETPCAP`, so they come before `capset` empties the effective set.
/// 1. `SECBIT_NOROOT` and `SECBIT_NO_SETUID_FIXUP`, locked: `exec` never grants root its
///    capabilities back.
/// 2. Every capability out of the bounding set, until the kernel says `EINVAL` (past its last
///    capability).
/// 3. The ambient set cleared.
/// 4. Effective, permitted and inheritable sets emptied with `capset`.
///
/// With `strict` (running as root) every step must succeed. Otherwise steps 1 and 2 may fail
/// with `EPERM`: without `CAP_SETPCAP` an ordinary user can do neither, and needs neither,
/// because with empty permitted, inheritable and ambient sets and `no_new_privs` (set before
/// `exec`), `exec` cannot grant a capability, so the bounding set has nothing left to bound.
/// Steps 3 and 4 must always succeed.
pub(crate) fn drop_capabilities(strict: bool) -> io::Result<()> {
    let tolerated = |e: &io::Error| !strict && e.raw_os_error() == Some(libc::EPERM);
    let added = libc::SECBIT_NOROOT
        | libc::SECBIT_NOROOT_LOCKED
        | libc::SECBIT_NO_SETUID_FIXUP
        | libc::SECBIT_NO_SETUID_FIXUP_LOCKED;
    // Added to the bits already set (say, SECBIT_KEEP_CAPS_LOCKED from a parent), never
    // replacing them: clearing a locked bit would fail, and clearing an unlocked one would
    // undo what someone above us chose.
    let zero: libc::c_ulong = 0;
    // SAFETY: PR_GET_SECUREBITS takes no pointer and returns the bits.
    let current = unsafe { libc::prctl(libc::PR_GET_SECUREBITS, zero, zero, zero, zero) };
    if current < 0 {
        return Err(io::Error::last_os_error());
    }
    if let Err(e) = prctl(libc::PR_SET_SECUREBITS, (current | added) as libc::c_ulong)
        && !tolerated(&e)
    {
        return Err(e);
    }
    for cap in 0..64 {
        match prctl(libc::PR_CAPBSET_DROP, cap) {
            Ok(()) => {}
            // Past the kernel's last capability. CAP_CHOWN (0) always exists.
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) && cap > 0 => break,
            Err(e) if tolerated(&e) => break,
            Err(e) => return Err(e),
        }
    }
    prctl(
        libc::PR_CAP_AMBIENT,
        libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
    )?;
    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: `header` and `data` are live locals laid out as the kernel's version-3 structs
    // (one header, two data words).
    let ret = unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// This process's hard limit for `resource`, which an unprivileged process cannot raise.
pub(crate) fn hard_limit(resource: libc::__rlimit_resource_t) -> io::Result<u64> {
    limits(resource).map(|(_, hard)| hard)
}

/// This process's soft and hard limits for `resource`.
pub(crate) fn limits(resource: libc::__rlimit_resource_t) -> io::Result<(u64, u64)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a live local that getrlimit fills in.
    check(unsafe { libc::getrlimit(resource, &mut limit) })?;
    Ok((limit.rlim_cur, limit.rlim_max))
}

/// Marks every descriptor from 3 up close-on-exec, so `exec` closes them all. Marking rather
/// than closing keeps std's own close-on-exec error pipe working, so a failed `exec` is still
/// reported. Async-signal-safe.
pub(crate) fn mark_descriptors_cloexec() -> io::Result<()> {
    // SAFETY: close_range takes integers only; CLOSE_RANGE_CLOEXEC changes flags and closes
    // nothing.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Registers `hook` to run in the child between `fork` and `exec`.
pub(crate) fn pre_exec<F>(command: &mut Command, hook: F)
where
    F: FnMut() -> io::Result<()> + Send + Sync + 'static,
{
    // SAFETY: every hook the runner registers is async-signal-safe: it calls only prctl,
    // getppid, capset, setrlimit,
    // close_range, Landlock's restrict_self (prctl and landlock_restrict_self, building the
    // error from errno without allocating) and seccompiler's apply_filter (prctl and seccomp,
    // likewise), on values built before fork.
    unsafe {
        command.pre_exec(hook);
    }
}

/// A pidfd for the child, to wait on its exit with poll.
pub(crate) fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| io::Error::from_raw_os_error(libc::ESRCH))?;
    // SAFETY: integer arguments only.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Waits up to `timeout` for `fd` to become readable (for a pidfd: the process exited).
pub(crate) fn wait_readable(fd: &OwnedFd, timeout: Duration) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    loop {
        // SAFETY: `entry` is one live pollfd and the count is 1.
        let ret = unsafe { libc::poll(&mut entry, 1, millis) };
        if ret >= 0 {
            return Ok(ret > 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Sends SIGKILL to process group `group`. Not finding the group is not an error: everyone in
/// it is already gone.
pub(crate) fn kill_group(group: u32) -> io::Result<()> {
    let group =
        libc::pid_t::try_from(group).map_err(|_| io::Error::from_raw_os_error(libc::ESRCH))?;
    // SAFETY: integer arguments only. The group's leader is the child, which the caller has not
    // reaped, so the group ID cannot have been reused.
    let ret = unsafe { libc::kill(-group, libc::SIGKILL) };
    if ret == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

/// Sends SIGKILL to one process. Not finding it is not an error. The caller guarantees the
/// process has not been reaped, so its PID cannot have been reused.
pub(crate) fn kill_process(pid: u32) -> io::Result<()> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| io::Error::from_raw_os_error(libc::ESRCH))?;
    // SAFETY: integer arguments only.
    let ret = unsafe { libc::kill(pid, libc::SIGKILL) };
    if ret == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

/// The process group of `pid`, or `None` when no such process exists. `getpgid` checks no
/// permission (only that the process is in this PID namespace), so it works for other users'
/// processes even where `/proc` is mounted `hidepid=1` and their `/proc/<pid>/stat` is not
/// readable.
pub(crate) fn process_group_of(pid: u32) -> io::Result<Option<u32>> {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return Ok(None);
    };
    // SAFETY: integer argument only.
    let group = unsafe { libc::getpgid(pid) };
    if let Ok(group) = u32::try_from(group) {
        return Ok(Some(group));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(None)
    } else {
        Err(error)
    }
}

/// Bytes available to an unprivileged user on the filesystem holding `dir`.
pub(crate) fn available_bytes(dir: &File) -> io::Result<u64> {
    space(dir).map(|(available, _)| available)
}

/// The bytes available to an unprivileged user, and the size, of the filesystem holding
/// `file`: one `fstatvfs`.
pub(crate) fn space(file: &File) -> io::Result<(u64, u64)> {
    // SAFETY: an all-zero statvfs is a valid value of a plain integer struct.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `stats` is a live local that fstatvfs fills in; the descriptor is open.
    check(unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stats) })?;
    Ok((
        stats.f_bavail.saturating_mul(stats.f_frsize),
        stats.f_blocks.saturating_mul(stats.f_frsize),
    ))
}

/// The width, in columns, of the terminal on standard output: one `TIOCGWINSZ`. `None` when
/// standard output is not a terminal, or the terminal reports no width.
pub(crate) fn stdout_columns() -> Option<u16> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one winsize through the pointer, to `size`, a live local. The
    // descriptor is only queried, and the call fails harmlessly (ENOTTY, EBADF) when it is not
    // a terminal or not open.
    let ret = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) };
    (ret == 0 && size.ws_col > 0).then_some(size.ws_col)
}

/// Whether this kernel has seccomp filtering (CONFIG_SECCOMP_FILTER): `PR_GET_SECCOMP` fails
/// with `EINVAL` without CONFIG_SECCOMP.
pub(crate) fn seccomp_available() -> io::Result<()> {
    // SAFETY: integer arguments only; PR_GET_SECCOMP changes nothing.
    let ret = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    if ret >= 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
