//! The seccomp filters, compiled in the parent before `fork`.
//!
//! Two filters, both installed in the child's `pre_exec`, in this order:
//!
//! 1. [`clone3_enosys`]: `clone3` returns `ENOSYS`, everything else is allowed. `clone3` passes
//!    its flags in a struct that BPF cannot read, so it cannot be checked for `CLONE_NEW*` flags.
//!    `ENOSYS` is the one error on which glibc and Go fall back to `clone`, which the main filter
//!    can check. `EPERM` would make thread creation fail.
//! 2. [`allowlist`]: a pure allowlist. A listed call is allowed, possibly under argument
//!    conditions that only ever *allow*; anything else returns `EPERM`.
//!
//! The kernel runs every filter and keeps the strictest action; on a tie it keeps the most
//! recently installed filter's. The allowlist lists `clone3` as allowed, so for `clone3` the
//! older filter's `ERRNO(ENOSYS)` is stricter than the newer one's `ALLOW` and wins. (Had the
//! allowlist left `clone3` out, its `ERRNO(EPERM)` would tie with `ERRNO(ENOSYS)` and, being
//! newer, win.) Installing the `ENOSYS` filter first also means the allowlist need not allow
//! `seccomp` or `prctl` for a second installation.
//!
//! Rules from the seccompiler 0.5.0 review (its audit in `supply-chain/audits.toml`):
//! - no argument conditions on deny paths: every condition here narrows an *allow*;
//! - deny with `Errno(EPERM)`, never `Errno(0)`, and [`check_returns`] asserts that every `RET`
//!   in the compiled program is one of the intended actions, so a swapped action pair fails;
//! - the rule map is built by [`rule_map`], which rejects a syscall listed twice.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as MapEntry;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;
#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;

/// `renameat`. glibc's `rename()` and `renameat()` and Go's `os.Rename` use it on both
/// architectures (on aarch64 it is asm-generic number 38, which arm64 keeps), but libc 0.2.190
/// has no `SYS_renameat` constant for aarch64.
#[cfg(target_arch = "aarch64")]
const SYS_RENAMEAT: libc::c_long = 38;
#[cfg(target_arch = "x86_64")]
const SYS_RENAMEAT: libc::c_long = libc::SYS_renameat;

/// What the allowlist returns for an unlisted call.
const DENY: SeccompAction = SeccompAction::Errno(libc::EPERM as u32);
/// What it returns for a listed one.
const ALLOW: SeccompAction = SeccompAction::Allow;

/// The `clone` flags a child may pass: an allowlist, so a flag added to the kernel later is
/// refused. It is what glibc (`pthread_create`, `fork`, `posix_spawn`) and Go (threads,
/// `forkExec` with a pidfd) pass, and the low byte, which in `clone` (not `clone3`) is the exit
/// signal sent to the parent, not a flag (so `CLONE_NEWTIME`, 0x80, is not one here). Refused,
/// besides every `CLONE_NEW*`:
/// - `CLONE_PARENT`: the new process's parent would be the caller's parent. From the leader
///   that is Karst, so the process leaves the tree the supervisor reaps and would stay Karst's
///   zombie after the group kill;
/// - `CLONE_PTRACE`: the new process would be traced by the caller's tracer. Nothing traces
///   the child, and nothing it runs passes the flag.
///
/// The others only share or set up state between the caller and its own new child or thread
/// (`CLONE_THREAD` keeps the new thread in the caller's thread group, and every new process
/// stays in the process group the supervisor kills, since `setpgid` and `setsid` are denied).
const CLONE_ALLOWED: u32 = (libc::CSIGNAL
    | libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_FILES
    | libc::CLONE_SIGHAND
    | libc::CLONE_PIDFD
    | libc::CLONE_VFORK
    | libc::CLONE_THREAD
    | libc::CLONE_SYSVSEM
    | libc::CLONE_SETTLS
    | libc::CLONE_PARENT_SETTID
    | libc::CLONE_CHILD_CLEARTID
    | libc::CLONE_DETACHED
    | libc::CLONE_UNTRACED
    | libc::CLONE_CHILD_SETTID
    | libc::CLONE_IO) as u32;

/// The `ioctl` requests a child may make, all read-only terminal queries. The child's
/// descriptors are pipes, `/dev/null` and files, never a terminal, so the kernel answers each
/// with `ENOTTY` (or Landlock, for `/dev/null`, with `EACCES`): allowing them changes nothing
/// but keeps the answer the one the callers expect. Found by disassembling git 2.53, glibc
/// 2.43 and the Syft build (2026-11-15):
/// - `TCGETS`: glibc's `isatty` and `tcgetattr` (git, and glibc's stdio deciding on line
///   buffering); Syft's only `ioctl`, `unix.IoctlGetTermios` from logrus's terminal check;
/// - `TIOCGWINSZ`: git's one direct `ioctl`, `term_columns`;
/// - `TIOCGPGRP`: glibc's `tcgetpgrp`, from git's progress display (`is_foreground_fd`).
///
/// Everything else is refused, because Landlock governs `ioctl` only on device files: on an
/// input file or directory, `FS_IOC_SETFLAGS` would change its attributes and a file
/// system's own requests (Btrfs subvolumes, reflinks) would reach the file system. Not listed,
/// because nothing the child runs makes them: `FIOCLEX`, `FIONCLEX` and `FIONBIO` (glibc and
/// Go use `fcntl`), `FIONREAD`, and the terminal-setting requests (git's `tcsetattr` runs only
/// after a `tcgetattr` that succeeded, on a terminal).
const IOCTL_REQUESTS: [(libc::Ioctl, &str); 3] = [
    (libc::TCGETS, "TCGETS"),
    (libc::TIOCGWINSZ, "TIOCGWINSZ"),
    (libc::TIOCGPGRP, "TIOCGPGRP"),
];

/// How a listed call is allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Allow {
    /// Always.
    Always,
    /// `clone` only when its flags (argument 0) are within [`CLONE_ALLOWED`].
    CloneWithAllowedFlags,
    /// `ioctl` only with a request (argument 1) in [`IOCTL_REQUESTS`].
    IoctlRequests,
    /// `mmap` unless it is shared and anonymous, or grows down (argument 3, the flags). Both
    /// kinds escape `RLIMIT_DATA`, which counts only mappings that are writable, private and
    /// not a stack (`is_data_mapping` in mm/vma.h: `VM_WRITE` without `VM_SHARED` or
    /// `VM_STACK`, and `VM_STACK` is `VM_GROWSDOWN`). `MAP_STACK` stays allowed: since Linux
    /// 6.7 it only sets `VM_NOHUGEPAGE`, so glibc's thread stacks are still counted.
    /// File-backed shared mappings are bounded by the files the child can reach.
    MmapCountedByDataLimit,
    /// `prlimit64` only on the calling process (argument 0, a `pid_t`, is 0). Glibc and Go use
    /// it that way; on another pid, of the same user, it could lower or read that process's
    /// limits.
    OwnProcessOnly,
}

/// One allowlist entry.
struct Syscall {
    nr: libc::c_long,
    name: &'static str,
    allow: Allow,
}

const fn always(nr: libc::c_long, name: &'static str) -> Syscall {
    Syscall {
        nr,
        name,
        allow: Allow::Always,
    }
}

/// The allowlist, for git and for Syft (a static Go binary). Everything not here is denied,
/// including: `socket` (all families), `io_uring_*`,
/// `ptrace`, `process_vm_*`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, `add_key`,
/// `request_key`, `mount`, `umount2`, `unshare`, `setns`, `pivot_root`. Also left out: `prctl`
/// and `seccomp` (nothing needs them after `exec`), `setsid` and `setpgid` (so every descendant
/// stays in the process group the runner kills), `memfd_create`, `execveat`, `personality`,
/// `chmod`-family calls, `mknodat`, `fallocate`, the xattr calls and the `landlock_*` calls.
fn syscalls() -> Vec<Syscall> {
    let mut list = vec![
        // Files. `openat` and friends are what Landlock checks.
        always(libc::SYS_read, "read"),
        always(libc::SYS_write, "write"),
        always(libc::SYS_readv, "readv"),
        always(libc::SYS_writev, "writev"),
        always(libc::SYS_pread64, "pread64"),
        always(libc::SYS_pwrite64, "pwrite64"),
        always(libc::SYS_lseek, "lseek"),
        always(libc::SYS_openat, "openat"),
        always(libc::SYS_close, "close"),
        // Only ever closes or marks the caller's own descriptors.
        always(libc::SYS_close_range, "close_range"),
        always(libc::SYS_dup, "dup"),
        always(libc::SYS_dup3, "dup3"),
        always(libc::SYS_fcntl, "fcntl"),
        // Syft locks its temporary files; git locks nothing when run read-only, but harmless.
        always(libc::SYS_flock, "flock"),
        // Terminal queries only (IOCTL_REQUESTS). Landlock also denies every device ioctl
        // (IoctlDev is handled and never granted), but not those on files and directories.
        Syscall {
            nr: libc::SYS_ioctl,
            name: "ioctl",
            allow: Allow::IoctlRequests,
        },
        always(libc::SYS_pipe2, "pipe2"),
        always(libc::SYS_getdents64, "getdents64"),
        always(libc::SYS_newfstatat, "newfstatat"),
        always(libc::SYS_fstat, "fstat"),
        always(libc::SYS_statx, "statx"),
        always(libc::SYS_readlinkat, "readlinkat"),
        always(libc::SYS_faccessat, "faccessat"),
        always(libc::SYS_faccessat2, "faccessat2"),
        always(libc::SYS_mkdirat, "mkdirat"),
        always(libc::SYS_unlinkat, "unlinkat"),
        // glibc's rename() and Go's os.Rename call renameat, not renameat2.
        always(SYS_RENAMEAT, "renameat"),
        always(libc::SYS_renameat2, "renameat2"),
        // Landlock still decides: a hard link needs Refer, a symlink MakeSym (never granted).
        always(libc::SYS_linkat, "linkat"),
        always(libc::SYS_symlinkat, "symlinkat"),
        always(libc::SYS_truncate, "truncate"),
        always(libc::SYS_ftruncate, "ftruncate"),
        always(libc::SYS_fsync, "fsync"),
        always(libc::SYS_fdatasync, "fdatasync"),
        always(libc::SYS_statfs, "statfs"),
        always(libc::SYS_fstatfs, "fstatfs"),
        always(libc::SYS_fadvise64, "fadvise64"),
        // Go's io.Copy between files uses these; both are bounded by RLIMIT_FSIZE.
        always(libc::SYS_copy_file_range, "copy_file_range"),
        always(libc::SYS_sendfile, "sendfile"),
        always(libc::SYS_getcwd, "getcwd"),
        always(libc::SYS_chdir, "chdir"),
        always(libc::SYS_fchdir, "fchdir"),
        always(libc::SYS_umask, "umask"),
        // Memory.
        Syscall {
            nr: libc::SYS_mmap,
            name: "mmap",
            allow: Allow::MmapCountedByDataLimit,
        },
        always(libc::SYS_munmap, "munmap"),
        always(libc::SYS_mprotect, "mprotect"),
        // Not `mremap`: growing the main stack's mapping with it is charged to the stack, not
        // to RLIMIT_DATA, and RLIMIT_STACK is checked only on fault-driven growth. glibc's
        // realloc falls back to malloc, copy and free when it fails; Go does not use it.
        always(libc::SYS_brk, "brk"),
        always(libc::SYS_madvise, "madvise"),
        always(libc::SYS_msync, "msync"),
        // Threads and processes.
        Syscall {
            nr: libc::SYS_clone,
            name: "clone",
            allow: Allow::CloneWithAllowedFlags,
        },
        // Allowed here so that the older ENOSYS filter's answer wins (module docs).
        always(libc::SYS_clone3, "clone3"),
        always(libc::SYS_futex, "futex"),
        always(libc::SYS_set_robust_list, "set_robust_list"),
        always(libc::SYS_set_tid_address, "set_tid_address"),
        // glibc registers restartable sequences for every thread.
        always(libc::SYS_rseq, "rseq"),
        always(libc::SYS_sched_yield, "sched_yield"),
        // Go sizes GOMAXPROCS from it.
        always(libc::SYS_sched_getaffinity, "sched_getaffinity"),
        always(libc::SYS_gettid, "gettid"),
        always(libc::SYS_getpid, "getpid"),
        always(libc::SYS_getppid, "getppid"),
        always(libc::SYS_exit, "exit"),
        // std's child calls it after a failed exec.
        always(libc::SYS_exit_group, "exit_group"),
        always(libc::SYS_wait4, "wait4"),
        always(libc::SYS_waitid, "waitid"),
        // std's child calls it after pre_exec. Landlock allows executing only the program.
        always(libc::SYS_execve, "execve"),
        always(libc::SYS_restart_syscall, "restart_syscall"),
        // Signals. Go preempts its own threads with tgkill. Landlock's signal scope stops a
        // signal to any process outside the sandbox.
        always(libc::SYS_kill, "kill"),
        always(libc::SYS_tgkill, "tgkill"),
        always(libc::SYS_tkill, "tkill"),
        always(libc::SYS_rt_sigaction, "rt_sigaction"),
        always(libc::SYS_rt_sigprocmask, "rt_sigprocmask"),
        always(libc::SYS_rt_sigreturn, "rt_sigreturn"),
        always(libc::SYS_rt_sigsuspend, "rt_sigsuspend"),
        always(libc::SYS_sigaltstack, "sigaltstack"),
        // Go's runtime poller, on pipes and files only (no sockets can exist).
        always(libc::SYS_epoll_create1, "epoll_create1"),
        always(libc::SYS_epoll_ctl, "epoll_ctl"),
        always(libc::SYS_epoll_pwait, "epoll_pwait"),
        always(libc::SYS_epoll_pwait2, "epoll_pwait2"),
        always(libc::SYS_eventfd2, "eventfd2"),
        always(libc::SYS_ppoll, "ppoll"),
        always(libc::SYS_pselect6, "pselect6"),
        // Time.
        always(libc::SYS_nanosleep, "nanosleep"),
        always(libc::SYS_clock_nanosleep, "clock_nanosleep"),
        always(libc::SYS_clock_gettime, "clock_gettime"),
        always(libc::SYS_clock_getres, "clock_getres"),
        always(libc::SYS_gettimeofday, "gettimeofday"),
        // Identity and system information: read-only.
        always(libc::SYS_getuid, "getuid"),
        always(libc::SYS_geteuid, "geteuid"),
        always(libc::SYS_getgid, "getgid"),
        always(libc::SYS_getegid, "getegid"),
        always(libc::SYS_getgroups, "getgroups"),
        always(libc::SYS_getresuid, "getresuid"),
        always(libc::SYS_getresgid, "getresgid"),
        always(libc::SYS_getrlimit, "getrlimit"),
        // Go raises its soft RLIMIT_NOFILE to the hard limit at start-up.
        Syscall {
            nr: libc::SYS_prlimit64,
            name: "prlimit64",
            allow: Allow::OwnProcessOnly,
        },
        always(libc::SYS_getrusage, "getrusage"),
        always(libc::SYS_uname, "uname"),
        // glibc's qsort sizes its buffer from the physical memory size.
        always(libc::SYS_sysinfo, "sysinfo"),
        always(libc::SYS_getrandom, "getrandom"),
        // No socket calls at all, `socketpair` included: a
        // datagram socket pair can `sendto` a pathname socket anywhere on the host, which
        // Landlock ABI 6 does not scope. Neither git's read paths nor Syft calls them
        // (disassembly sweep of glibc 2.43, git 2.53 and the Syft build, 2026-11-15).
    ];
    list.extend(arch_specific());
    list
}

/// The legacy calls x86_64 still has and its libc and Go still use. Not exercised by CI, which
/// is arm64 only.
#[cfg(target_arch = "x86_64")]
fn arch_specific() -> Vec<Syscall> {
    vec![
        always(libc::SYS_open, "open"),
        always(libc::SYS_stat, "stat"),
        always(libc::SYS_lstat, "lstat"),
        always(libc::SYS_access, "access"),
        always(libc::SYS_readlink, "readlink"),
        always(libc::SYS_mkdir, "mkdir"),
        always(libc::SYS_rmdir, "rmdir"),
        always(libc::SYS_unlink, "unlink"),
        always(libc::SYS_rename, "rename"),
        always(libc::SYS_poll, "poll"),
        always(libc::SYS_select, "select"),
        always(libc::SYS_pipe, "pipe"),
        always(libc::SYS_dup2, "dup2"),
        always(libc::SYS_getdents, "getdents"),
        // Thread-local storage set-up, by glibc and Go.
        always(libc::SYS_arch_prctl, "arch_prctl"),
        always(libc::SYS_epoll_create, "epoll_create"),
        always(libc::SYS_epoll_wait, "epoll_wait"),
        always(libc::SYS_time, "time"),
    ]
}

#[cfg(target_arch = "aarch64")]
fn arch_specific() -> Vec<Syscall> {
    Vec::new()
}

/// Why a filter could not be built. A programming error, never a property of the child.
#[derive(Debug)]
pub(crate) struct FilterError(pub(crate) String);

fn condition(
    arg: u8,
    len: SeccompCmpArgLen,
    op: SeccompCmpOp,
    value: u64,
) -> Result<SeccompCondition, FilterError> {
    SeccompCondition::new(arg, len, op, value)
        .map_err(|e| FilterError(format!("seccomp condition: {e}")))
}

fn rule(conditions: Vec<SeccompCondition>) -> Result<SeccompRule, FilterError> {
    SeccompRule::new(conditions).map_err(|e| FilterError(format!("seccomp rule: {e}")))
}

/// The rules for one allowlist entry. An empty list allows unconditionally; several rules are
/// alternatives; the conditions inside one rule must all hold.
fn rules_for(allow: Allow) -> Result<Vec<SeccompRule>, FilterError> {
    use SeccompCmpArgLen::{Dword, Qword};
    use SeccompCmpOp::{Eq, MaskedEq};
    Ok(match allow {
        Allow::Always => Vec::new(),
        // `clone`'s flags are an `unsigned long` of which the kernel reads only the low 32
        // bits (`lower_32_bits` in kernel/fork.c), so Dword compares exactly what it reads:
        // every bit outside the allowed set must be zero.
        Allow::CloneWithAllowedFlags => vec![rule(vec![condition(
            0,
            Dword,
            MaskedEq(u64::from(!CLONE_ALLOWED)),
            0,
        )?])?],
        // `ioctl`'s request is an `unsigned int` in the kernel (the syscall truncates the
        // register), so Dword compares exactly what it reads: a request with high bits set is
        // the same request. One rule per request; any one matching allows the call.
        Allow::IoctlRequests => IOCTL_REQUESTS
            .iter()
            .map(|(request, _)| rule(vec![condition(1, Dword, Eq, u64::from(*request as u32))?]))
            .collect::<Result<_, _>>()?,
        // Allowed when MAP_GROWSDOWN is clear and either private (MAP_SHARED clear, which also
        // excludes MAP_SHARED_VALIDATE) or file-backed (MAP_ANONYMOUS clear). Each rule is one
        // masked equality: both bits of its mask must be zero.
        Allow::MmapCountedByDataLimit => vec![
            rule(vec![condition(
                3,
                Qword,
                MaskedEq((libc::MAP_SHARED | libc::MAP_GROWSDOWN) as u64),
                0,
            )?])?,
            rule(vec![condition(
                3,
                Qword,
                MaskedEq((libc::MAP_ANONYMOUS | libc::MAP_GROWSDOWN) as u64),
                0,
            )?])?,
        ],
        // A `pid_t` is an `int`: Dword compares exactly the bits the kernel reads.
        Allow::OwnProcessOnly => vec![rule(vec![condition(0, Dword, Eq, 0)?])?],
    })
}

/// The seccompiler rule map, refusing a syscall listed twice: a later `insert` would silently
/// replace the earlier rules (noted in the seccompiler review).
fn rule_map(list: &[Syscall]) -> Result<BTreeMap<i64, Vec<SeccompRule>>, FilterError> {
    let mut map = BTreeMap::new();
    for syscall in list {
        match map.entry(syscall.nr) {
            MapEntry::Occupied(_) => {
                return Err(FilterError(format!(
                    "seccomp allowlist lists {} twice",
                    syscall.name
                )));
            }
            MapEntry::Vacant(slot) => {
                slot.insert(rules_for(syscall.allow)?);
            }
        }
    }
    Ok(map)
}

fn compile(
    rules: BTreeMap<i64, Vec<SeccompRule>>,
    mismatch: SeccompAction,
    on_match: SeccompAction,
) -> Result<BpfProgram, FilterError> {
    let filter = SeccompFilter::new(rules, mismatch, on_match, ARCH)
        .map_err(|e| FilterError(format!("seccomp filter: {e}")))?;
    BpfProgram::try_from(filter).map_err(|e| FilterError(format!("seccomp compile: {e}")))
}

const BPF_RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

fn ret_value(action: SeccompAction) -> u32 {
    u32::from(action)
}

/// Checks that every `RET` in `program` returns one of `expected` or the architecture check's
/// kill, and that the program ends with `last`. This is the action-pair assertion: an allowlist
/// built with its actions swapped would end in `ALLOW`.
fn check_returns(
    program: &BpfProgram,
    expected: &[SeccompAction],
    last: SeccompAction,
) -> Result<(), FilterError> {
    let mut allowed: Vec<u32> = expected.iter().cloned().map(ret_value).collect();
    allowed.push(libc::SECCOMP_RET_KILL_PROCESS);
    for instruction in program {
        if instruction.code == BPF_RET_K && !allowed.contains(&instruction.k) {
            return Err(FilterError(format!(
                "seccomp program returns unexpected action {:#x}",
                instruction.k
            )));
        }
    }
    match program.last() {
        Some(end) if end.code == BPF_RET_K && end.k == ret_value(last.clone()) => Ok(()),
        _ => Err(FilterError(format!(
            "seccomp program does not end in {last:?}"
        ))),
    }
}

/// The main filter: the allowlist, deny = `EPERM`.
pub(crate) fn allowlist() -> Result<BpfProgram, FilterError> {
    let program = compile(rule_map(&syscalls())?, DENY, ALLOW)?;
    check_returns(&program, &[ALLOW, DENY], DENY)?;
    Ok(program)
}

/// The first filter: `clone3` returns `ENOSYS`; everything else passes to the allowlist.
pub(crate) fn clone3_enosys() -> Result<BpfProgram, FilterError> {
    let enosys = SeccompAction::Errno(libc::ENOSYS as u32);
    let list = [always(libc::SYS_clone3, "clone3")];
    let program = compile(rule_map(&list)?, ALLOW, enosys.clone())?;
    check_returns(&program, &[ALLOW, enosys], ALLOW)?;
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_compiles_and_denies_by_default() -> Result<(), String> {
        let program = allowlist().map_err(|e| e.0)?;
        // Well under the kernel's 4096-instruction limit.
        if program.len() >= 4096 {
            return Err(format!("{} instructions", program.len()));
        }
        Ok(())
    }

    #[test]
    fn clone3_filter_compiles() -> Result<(), String> {
        clone3_enosys().map(|_| ()).map_err(|e| e.0)
    }

    #[test]
    fn duplicate_syscall_is_refused() -> Result<(), String> {
        let list = [
            always(libc::SYS_read, "read"),
            always(libc::SYS_read, "read"),
        ];
        match rule_map(&list) {
            Err(FilterError(message)) if message.contains("read twice") => Ok(()),
            Err(FilterError(message)) => Err(message),
            Ok(_) => Err("duplicate accepted".to_owned()),
        }
    }

    #[test]
    fn swapped_actions_are_caught() -> Result<(), String> {
        // An allowlist compiled with the pair the wrong way round must fail the check.
        let program =
            compile(rule_map(&syscalls()).map_err(|e| e.0)?, ALLOW, DENY).map_err(|e| e.0)?;
        match check_returns(&program, &[ALLOW, DENY], DENY) {
            Err(_) => Ok(()),
            Ok(()) => Err("swapped action pair passed the check".to_owned()),
        }
    }

    /// The calls glibc's wrappers and Go's syscall package actually make on aarch64, which are
    /// often not the ones their names suggest (found by disassembling glibc 2.43 and a Syft
    /// build, 2026-11-15): `rename` is renameat, `access` is faccessat, `stat` is newfstatat,
    /// `dup2` is dup3, `pipe` is pipe2, `poll` is ppoll, `select` is pselect6, `epoll_wait` is
    /// epoll_pwait, `getrlimit`/`setrlimit` are prlimit64, `sleep` is clock_nanosleep,
    /// `waitpid` is wait4, `unlink`/`rmdir` are unlinkat, `mkdir` is mkdirat, `link` is linkat,
    /// `symlink` is symlinkat, `readlink` is readlinkat, `isatty` is ioctl.
    #[test]
    fn calls_the_wrappers_really_make_are_listed() -> Result<(), String> {
        let listed: Vec<i64> = syscalls().iter().map(|s| s.nr).collect();
        let needed = [
            ("renameat", SYS_RENAMEAT),
            ("renameat2", libc::SYS_renameat2),
            ("faccessat", libc::SYS_faccessat),
            ("faccessat2", libc::SYS_faccessat2),
            ("newfstatat", libc::SYS_newfstatat),
            ("fstat", libc::SYS_fstat),
            ("dup3", libc::SYS_dup3),
            ("pipe2", libc::SYS_pipe2),
            ("ppoll", libc::SYS_ppoll),
            ("pselect6", libc::SYS_pselect6),
            ("epoll_pwait", libc::SYS_epoll_pwait),
            ("prlimit64", libc::SYS_prlimit64),
            ("clock_nanosleep", libc::SYS_clock_nanosleep),
            ("wait4", libc::SYS_wait4),
            ("unlinkat", libc::SYS_unlinkat),
            ("mkdirat", libc::SYS_mkdirat),
            ("linkat", libc::SYS_linkat),
            ("symlinkat", libc::SYS_symlinkat),
            ("readlinkat", libc::SYS_readlinkat),
            ("ioctl", libc::SYS_ioctl),
            ("getdents64", libc::SYS_getdents64),
            ("openat", libc::SYS_openat),
        ];
        match needed.iter().find(|(_, nr)| !listed.contains(nr)) {
            Some((name, _)) => Err(format!("{name} is not allowlisted")),
            None => Ok(()),
        }
    }

    #[test]
    fn clone_flags_keep_new_processes_in_the_tree() -> Result<(), String> {
        let refused = [
            ("CLONE_PARENT", libc::CLONE_PARENT),
            ("CLONE_PTRACE", libc::CLONE_PTRACE),
            ("CLONE_NEWNS", libc::CLONE_NEWNS),
            ("CLONE_NEWCGROUP", libc::CLONE_NEWCGROUP),
            ("CLONE_NEWUTS", libc::CLONE_NEWUTS),
            ("CLONE_NEWIPC", libc::CLONE_NEWIPC),
            ("CLONE_NEWUSER", libc::CLONE_NEWUSER),
            ("CLONE_NEWPID", libc::CLONE_NEWPID),
            ("CLONE_NEWNET", libc::CLONE_NEWNET),
        ];
        if let Some((name, _)) = refused
            .iter()
            .find(|(_, flag)| CLONE_ALLOWED & (*flag as u32) != 0)
        {
            return Err(format!("{name} is allowed"));
        }
        // glibc's pthread_create, the widest set the runtimes pass.
        let thread = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID) as u32;
        if thread & !CLONE_ALLOWED != 0 {
            return Err("pthread_create's flags are refused".to_owned());
        }
        Ok(())
    }

    #[test]
    fn ioctl_requests_are_terminal_queries_only() -> Result<(), String> {
        let refused = [
            ("FS_IOC_GETFLAGS", libc::FS_IOC_GETFLAGS),
            ("FS_IOC_SETFLAGS", libc::FS_IOC_SETFLAGS),
            ("FIONREAD", libc::FIONREAD),
            ("TIOCSTI", libc::TIOCSTI),
            ("TCSETS", libc::TCSETS),
            ("TIOCSWINSZ", libc::TIOCSWINSZ),
            ("TIOCSPGRP", libc::TIOCSPGRP),
        ];
        let allowed: Vec<u32> = IOCTL_REQUESTS.iter().map(|(r, _)| *r as u32).collect();
        match refused.iter().find(|(_, r)| allowed.contains(&(*r as u32))) {
            Some((name, _)) => Err(format!("{name} is allowed")),
            None => Ok(()),
        }
    }

    #[test]
    fn forbidden_calls_are_not_listed() -> Result<(), String> {
        let listed: Vec<i64> = syscalls().iter().map(|s| s.nr).collect();
        let forbidden = [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_pivot_root,
            libc::SYS_seccomp,
            libc::SYS_prctl,
            libc::SYS_setsid,
            libc::SYS_setpgid,
            libc::SYS_memfd_create,
            libc::SYS_execveat,
            libc::SYS_landlock_restrict_self,
            libc::SYS_socketpair,
            libc::SYS_sendto,
            libc::SYS_recvfrom,
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
            libc::SYS_shutdown,
            libc::SYS_mremap,
        ];
        match forbidden.iter().find(|nr| listed.contains(*nr)) {
            Some(nr) => Err(format!("syscall {nr} is allowlisted")),
            None => Ok(()),
        }
    }
}
