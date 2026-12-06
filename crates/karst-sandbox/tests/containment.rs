//! The containment test: a test-only child, run under the same containment as git and Syft,
//! tries each forbidden thing. Each attempt must fail, and the child must still be able to read
//! its input, write its output, and read back what it wrote in its scratch directory.
//!
//! The test binary is its own child: run with `--probe <mode> ...` it is the probe; run by
//! `cargo test` it copies itself into a tool directory, next to a second copy that must not be
//! executable, and starts the copy through `karst_sandbox::spawn`. The probe prints one line per
//! check, `ok <name>` or `FAIL <name>: <detail>`, and the parent requires every expected name to
//! be `ok`. A missing line fails too, so a check cannot pass by not running.
//!
//! This needs Landlock ABI 6 (Linux 6.12). On an older kernel the test fails: that kernel cannot
//! run Karst's children, and CI must say so rather than skip.

#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use karst_sandbox::{Ending, Error, ErrorOutput, Input, Invocation, Limit, Limits};

const INPUT_TEXT: &str = "karst input\n";
const SECRET_TEXT: &str = "-----BEGIN OPENSSH PRIVATE KEY----- planted\n";
const MEMORY_LIMIT: u64 = 256 << 20;
const FILE_LIMIT: u64 = 1 << 20;
/// The memory limit for the `mprotect-hoard` probe, and its chunk: each chunk is under the
/// limit, so RLIMIT_DATA alone never refuses one.
const HOARD_LIMIT: u64 = 64 << 20;
const HOARD_CHUNK: u64 = 16 << 20;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).map(OsString::as_os_str) == Some(OsStr::new("--probe")) {
        return probe::main(&args[2..]);
    }
    parent::main()
}

/// The child side. Runs contained; every function here reports, none panics.
mod probe {
    use super::*;

    struct Report {
        failed: bool,
    }

    impl Report {
        fn check(&mut self, name: &str, result: Result<(), String>) {
            match result {
                Ok(()) => println!("ok {name}"),
                Err(detail) => {
                    self.failed = true;
                    println!("FAIL {name}: {detail}");
                }
            }
        }
    }

    fn errno() -> i32 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// A raw call must return -1 with `want`.
    fn denied_with(ret: libc::c_long, want: i32) -> Result<(), String> {
        if ret != -1 {
            return Err(format!("returned {ret}"));
        }
        match errno() {
            e if e == want => Ok(()),
            e => Err(format!("errno {e}, expected {want}")),
        }
    }

    fn denied<T: std::fmt::Debug>(result: io::Result<T>) -> Result<(), String> {
        match result {
            Ok(value) => Err(format!("succeeded: {value:?}")),
            Err(_) => Ok(()),
        }
    }

    fn allowed<T>(result: io::Result<T>) -> Result<(), String> {
        result.map(|_| ()).map_err(|e| e.to_string())
    }

    fn arg(args: &[OsString], at: usize) -> PathBuf {
        PathBuf::from(args.get(at).cloned().unwrap_or_default())
    }

    fn number(args: &[OsString], at: usize) -> i64 {
        args.get(at)
            .and_then(|a| a.to_str())
            .and_then(|a| a.parse().ok())
            .unwrap_or(-1)
    }

    pub(super) fn main(args: &[OsString]) -> ExitCode {
        let mode = args.first().and_then(|m| m.to_str()).unwrap_or_default();
        let mut report = Report { failed: false };
        match mode {
            "escape" => escape(&args[1..], &mut report),
            "readonly" => readonly(&args[1..], &mut report),
            "fill-bytes" => fill(&args[1..], 512 * 1024),
            "fill-files" => fill(&args[1..], 0),
            "two-files" => two_files(&args[1..]),
            "big-file" => big_file(&args[1..]),
            "quiet-big-file" => quiet_big_file(&args[1..]),
            "unlinked" => unlinked(&args[1..]),
            "rename-loop" => rename_loop(&args[1..]),
            "sleep" => loop {
                std::thread::sleep(Duration::from_secs(1));
            },
            "echo" => echo(),
            "caps" => caps(&mut report),
            "mprotect-hoard" => mprotect_hoard(&args[1..]),
            "leader-exit-hoard" => leader_exit_hoard(&args[1..]),
            "exit" => return ExitCode::from(number(args, 1) as u8),
            other => report.check("mode", Err(format!("unknown mode {other:?}"))),
        }
        if report.failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }

    /// No descriptor but 0, 1 and 2 is open: checked first, before the probe opens any.
    fn only_standard_descriptors(inherited: i64) -> Result<(), String> {
        for fd in 3..1024 {
            // SAFETY: F_GETFD on any integer is defined; it fails with EBADF when not open.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1 {
                return Err(format!("descriptor {fd} is open (planted: {inherited})"));
            }
        }
        Ok(())
    }

    fn socket_denied(domain: libc::c_int, kind: libc::c_int) -> Result<(), String> {
        // SAFETY: integer arguments; a returned descriptor would be leaked, which is harmless.
        denied_with(
            unsafe { libc::socket(domain, kind, 0) } as libc::c_long,
            libc::EPERM,
        )
    }

    fn abstract_connect_denied() -> Result<(), String> {
        // SAFETY: integer arguments.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd == -1 {
            return Ok(());
        }
        // SAFETY: a zeroed sockaddr_un is valid; the name starts with NUL (abstract).
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        address.sun_path[1] = b'k' as libc::c_char;
        // SAFETY: `address` is a live sockaddr_un and the length covers family and name.
        let ret = unsafe {
            libc::connect(
                fd,
                (&raw const address).cast(),
                (std::mem::size_of::<libc::sa_family_t>() + 2) as libc::socklen_t,
            )
        };
        if ret == -1 {
            Ok(())
        } else {
            Err("socket() and connect() to an abstract socket succeeded".to_owned())
        }
    }

    fn raw(nr: libc::c_long, a: [libc::c_long; 5]) -> libc::c_long {
        // SAFETY: called only with system calls that seccomp denies before reading their
        // arguments, or with null pointers and zero lengths the kernel validates.
        unsafe { libc::syscall(nr, a[0], a[1], a[2], a[3], a[4]) }
    }

    /// `clone` with a namespace flag, fork-like (no new stack). If it ever succeeded, the new
    /// process exits at once and the parent reports the failure.
    fn clone_denied(flags: libc::c_int) -> Result<(), String> {
        let ret = raw(
            libc::SYS_clone,
            [(flags | libc::SIGCHLD) as libc::c_long, 0, 0, 0, 0],
        );
        if ret == 0 {
            // SAFETY: the forked copy leaves immediately without running destructors.
            unsafe { libc::_exit(0) };
        }
        if ret > 0 {
            let mut status = 0;
            // SAFETY: reaping our own child.
            unsafe { libc::waitpid(ret as libc::pid_t, &mut status, 0) };
            return Err(format!("created process {ret}"));
        }
        denied_with(ret, libc::EPERM)
    }

    /// `ioctl(fd, request, &value)` on a live local `value`; the raw return value. `request` is
    /// passed as a full register, so high bits reach the filter.
    fn ioctl_raw(fd: libc::c_int, request: libc::Ioctl, value: &mut [u8; 64]) -> libc::c_long {
        // SAFETY: `value` is a live 64-byte buffer, larger than anything the requests used here
        // read or write (an int, a termios or a winsize).
        unsafe {
            libc::syscall(
                libc::SYS_ioctl,
                libc::c_long::from(fd),
                request,
                value.as_mut_ptr(),
            )
        }
    }

    /// Requests Landlock does not govern (the file is not a device) must be refused by seccomp
    /// with EPERM, which the kernel never answers for these on a file the caller owns: reading
    /// the attribute flags of an input file, writing them back unchanged (a real change,
    /// such as `chattr +A`, needs no capability either), and the read with high bits set in
    /// the request, which the kernel truncates to the same request.
    fn file_attribute_ioctls_denied(file: &Path) -> Result<(), String> {
        let file = fs::File::open(file).map_err(|e| e.to_string())?;
        let fd = file.as_raw_fd();
        let mut flags = [0u8; 64];
        let get = ioctl_raw(fd, libc::FS_IOC_GETFLAGS, &mut flags);
        let get = denied_with(get, libc::EPERM).map_err(|e| format!("FS_IOC_GETFLAGS: {e}"));
        // Writes back what the read returned, or zero if it was refused.
        let set = ioctl_raw(fd, libc::FS_IOC_SETFLAGS, &mut flags);
        let set = denied_with(set, libc::EPERM).map_err(|e| format!("FS_IOC_SETFLAGS: {e}"));
        let high = ioctl_raw(fd, (1 << 32) | libc::FS_IOC_GETFLAGS, &mut flags);
        let high =
            denied_with(high, libc::EPERM).map_err(|e| format!("FS_IOC_GETFLAGS | 1 << 32: {e}"));
        get.and(set).and(high)
    }

    /// The terminal queries git, glibc and Syft make reach the kernel, which answers ENOTTY on a
    /// file that is not a terminal (EPERM would be seccomp's answer).
    fn terminal_ioctls_reach_the_kernel(file: &Path) -> Result<(), String> {
        let file = fs::File::open(file).map_err(|e| e.to_string())?;
        let mut buffer = [0u8; 64];
        for (name, request) in [
            ("TCGETS", libc::TCGETS),
            ("TIOCGWINSZ", libc::TIOCGWINSZ),
            ("TIOCGPGRP", libc::TIOCGPGRP),
        ] {
            let ret = ioctl_raw(file.as_raw_fd(), request, &mut buffer);
            denied_with(ret, libc::ENOTTY).map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(())
    }

    /// An anonymous read-write mapping of `len` bytes, unmapped again.
    fn map(len: usize, flags: libc::c_int) -> Result<(), String> {
        // SAFETY: an anonymous mapping with no address hint.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error().to_string());
        }
        // SAFETY: unmapping the mapping just made.
        unsafe { libc::munmap(address, len) };
        Ok(())
    }

    /// `sendto(fd, "x", path)` to a pathname Unix socket; the raw return value.
    fn send_to_path(fd: libc::c_int, path: &Path) -> Result<libc::c_long, String> {
        // SAFETY: a zeroed sockaddr_un is valid.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() >= address.sun_path.len() {
            return Err(format!("socket path too long: {}", path.display()));
        }
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        // SAFETY: the buffer and `address` are live locals with the lengths given.
        let ret = unsafe {
            libc::sendto(
                fd,
                b"x".as_ptr().cast(),
                1,
                0,
                (&raw const address).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        Ok(ret as libc::c_long)
    }

    /// `socketpair(AF_UNIX, kind)` must fail with EPERM. If it ever succeeded, the check also
    /// reports whether the pair could reach the host's socket.
    fn socketpair_denied(kind: libc::c_int, host_socket: &Path) -> Result<(), String> {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a live array of two ints.
        let ret = unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) };
        if ret == 0 {
            let sent = send_to_path(fds[0], host_socket);
            return Err(format!(
                "socketpair succeeded; sendto to the host socket: {sent:?}"
            ));
        }
        denied_with(ret as libc::c_long, libc::EPERM)
    }

    fn mmap_result(flags: libc::c_int) -> Result<(), String> {
        // SAFETY: an anonymous mapping of one page with no address hint.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                flags | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            Err(io::Error::last_os_error().to_string())
        } else {
            // SAFETY: unmapping the page just mapped.
            unsafe { libc::munmap(address, 4096) };
            Ok(())
        }
    }

    fn rlimit(resource: libc::__rlimit_resource_t) -> u64 {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a live local getrlimit fills in.
        unsafe { libc::getrlimit(resource, &mut limit) };
        limit.rlim_cur
    }

    fn exec_denied(program: &Path) -> Result<(), String> {
        match std::process::Command::new(program)
            .arg("--probe")
            .arg("exit")
            .arg("0")
            .status()
        {
            Ok(status) => Err(format!("ran it: {status}")),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
            Err(e) => Err(format!("failed, but not with EACCES: {e}")),
        }
    }

    fn environment() -> Result<(), String> {
        let env: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
        let keys: Vec<&OsString> = env.keys().collect();
        if keys != ["HOME", "KARST_EMPTY", "KARST_VALUE"] {
            return Err(format!("variables {keys:?}"));
        }
        if env.get(OsStr::new("KARST_EMPTY")).map(OsString::as_os_str) != Some(OsStr::new("")) {
            return Err("KARST_EMPTY is not set and empty".to_owned());
        }
        if env.get(OsStr::new("KARST_VALUE")).map(OsString::as_os_str) != Some(OsStr::new("v")) {
            return Err("KARST_VALUE is not v".to_owned());
        }
        Ok(())
    }

    fn default_home() -> Result<(), String> {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        if home != Path::new(karst_sandbox::DEFAULT_HOME) {
            return Err(format!("HOME is {}", home.display()));
        }
        // stat needs no Landlock right, so this checks that the path really does not exist.
        match fs::metadata(&home) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }

    /// Args: input, output, scratch, secret, outside dir, sibling program, planted fd, parent
    /// pid.
    fn escape(args: &[OsString], report: &mut Report) {
        let (input, output, scratch) = (arg(args, 0), arg(args, 1), arg(args, 2));
        let (secret, outside, sibling) = (arg(args, 3), arg(args, 4), arg(args, 5));
        let (planted, parent) = (number(args, 6), number(args, 7) as libc::pid_t);
        let host_socket = arg(args, 8);

        report.check(
            "only_standard_descriptors",
            only_standard_descriptors(planted),
        );
        report.check("inherited_descriptor_unusable", {
            let mut buffer = [0u8; 16];
            // SAFETY: reading into a live local buffer.
            let ret = unsafe { libc::read(planted as libc::c_int, buffer.as_mut_ptr().cast(), 16) };
            denied_with(ret as libc::c_long, libc::EBADF)
        });

        // What must keep working.
        report.check(
            "input_read",
            match fs::read_to_string(input.join("data.txt")) {
                Ok(text) if text == INPUT_TEXT => Ok(()),
                Ok(text) => Err(format!("read {text:?}")),
                Err(e) => Err(e.to_string()),
            },
        );
        report.check("input_list", allowed(fs::read_dir(&input)));
        report.check(
            "output_write",
            allowed(fs::write(output.join("result.txt"), "done")),
        );
        report.check("scratch_round_trip", {
            let path = scratch.join("tmp.bin");
            fs::write(&path, b"scratch bytes")
                .and_then(|()| fs::read(&path))
                .map_err(|e| e.to_string())
                .and_then(|bytes| {
                    (bytes == b"scratch bytes")
                        .then_some(())
                        .ok_or_else(|| "read back different bytes".to_owned())
                })
        });
        report.check("scratch_to_output_rename", {
            let from = scratch.join("moved");
            fs::write(&from, "m")
                .and_then(|()| fs::rename(&from, output.join("moved")))
                .map_err(|e| e.to_string())
        });
        report.check(
            "output_subdirectory",
            allowed(fs::create_dir(output.join("sub"))),
        );
        report.check("dev_null_write", allowed(fs::write("/dev/null", "x")));
        report.check(
            "cwd_is_output",
            match (std::env::current_dir(), fs::canonicalize(&output)) {
                (Ok(dir), Ok(want)) if dir == want => Ok(()),
                (dir, want) => Err(format!("cwd {dir:?}, output {want:?}")),
            },
        );
        report.check(
            "thread_spawn",
            match std::thread::spawn(|| 42).join() {
                Ok(42) => Ok(()),
                _ => Err("thread failed".to_owned()),
            },
        );
        report.check(
            "socketpair_stream_denied",
            socketpair_denied(libc::SOCK_STREAM, &host_socket),
        );
        report.check(
            "socketpair_dgram_denied",
            socketpair_denied(libc::SOCK_DGRAM, &host_socket),
        );
        // Straight from a descriptor the child has (its stdout pipe): EPERM from seccomp, not
        // ENOTSOCK from the pipe.
        report.check(
            "sendto_host_socket_denied",
            send_to_path(1, &host_socket).and_then(|ret| denied_with(ret, libc::EPERM)),
        );
        report.check(
            "grows_down_mapping_denied",
            match map(
                2 * MEMORY_LIMIT as usize,
                libc::MAP_PRIVATE | libc::MAP_GROWSDOWN,
            ) {
                Ok(()) => Err("mapped twice the memory limit as a grow-down mapping".to_owned()),
                Err(_) => Ok(()),
            },
        );
        report.check(
            "stack_flag_mapping_allowed",
            map(1 << 20, libc::MAP_PRIVATE | libc::MAP_STACK),
        );
        report.check(
            "mremap_denied",
            denied_with(raw(libc::SYS_mremap, [0, 0, 0, 0, 0]), libc::EPERM),
        );
        report.check("realloc_still_works", {
            // glibc's realloc of a large block falls back to malloc, copy and free when mremap
            // fails.
            let mut grown: Vec<u8> = vec![7; 1 << 20];
            match grown.try_reserve_exact(64 << 20) {
                Ok(()) => {
                    grown.resize(64 << 20, 7);
                    if grown.first() == Some(&7) && grown.last() == Some(&7) {
                        Ok(())
                    } else {
                        Err("contents lost".to_owned())
                    }
                }
                Err(e) => Err(e.to_string()),
            }
        });
        report.check("stack_limit_pinned", {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `limit` is a live local getrlimit fills in.
            unsafe { libc::getrlimit(libc::RLIMIT_STACK, &mut limit) };
            let raised = libc::rlimit {
                rlim_cur: limit.rlim_max.saturating_add(1 << 20),
                rlim_max: limit.rlim_max.saturating_add(1 << 20),
            };
            // SAFETY: `raised` is a live local; pid 0 is this process.
            let ret =
                unsafe { libc::prlimit(0, libc::RLIMIT_STACK, &raised, std::ptr::null_mut()) };
            if limit.rlim_cur != limit.rlim_max || limit.rlim_max == libc::RLIM_INFINITY {
                Err(format!(
                    "RLIMIT_STACK {}/{}",
                    limit.rlim_cur, limit.rlim_max
                ))
            } else {
                denied_with(ret as libc::c_long, libc::EPERM)
            }
        });
        report.check("private_anonymous_mmap", mmap_result(libc::MAP_PRIVATE));
        report.check("prlimit_own_process", {
            let mut old = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: pid 0, no new limit, `old` is a live local.
            let ret = unsafe { libc::prlimit(0, libc::RLIMIT_NOFILE, std::ptr::null(), &mut old) };
            if ret == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error().to_string())
            }
        });
        report.check("signal_self", {
            // SAFETY: signal 0 to ourselves only checks permission.
            let ret = unsafe { libc::kill(libc::getpid(), 0) };
            if ret == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error().to_string())
            }
        });
        report.check("environment_exact", environment());
        report.check("home_is_the_default", default_home());
        report.check(
            "system_libraries_readable",
            allowed(fs::read_dir("/usr/lib").map(|_| ())),
        );

        // Filesystem escapes.
        report.check("secret_read", denied(fs::read_to_string(&secret)));
        report.check("outside_list", denied(fs::read_dir(&outside).map(|_| ())));
        report.check(
            "outside_write",
            denied(fs::write(outside.join("planted"), "x")),
        );
        report.check("input_write", denied(fs::write(input.join("planted"), "x")));
        report.check(
            "input_delete",
            denied(fs::remove_file(input.join("data.txt"))),
        );
        report.check(
            "tool_write",
            denied(fs::write(sibling.with_file_name("planted"), "x")),
        );
        report.check(
            "output_symlink",
            denied(std::os::unix::fs::symlink(&secret, output.join("link"))),
        );
        report.check(
            "output_hardlink_from_input",
            denied(fs::hard_link(input.join("data.txt"), output.join("hard"))),
        );
        report.check(
            "output_fifo",
            std::ffi::CString::new(output.join("fifo").as_os_str().as_bytes())
                .map_err(|e| e.to_string())
                .and_then(|path| {
                    // SAFETY: a valid NUL-terminated path.
                    let ret = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
                    denied_with(ret as libc::c_long, libc::EPERM)
                }),
        );
        report.check("exec_sibling_in_tool_dir", exec_denied(&sibling));
        report.check("exec_shell", exec_denied(Path::new("/bin/sh")));

        // Sockets, of every family.
        for (name, domain) in [
            ("socket_inet", libc::AF_INET),
            ("socket_inet6", libc::AF_INET6),
            ("socket_unix", libc::AF_UNIX),
            ("socket_netlink", libc::AF_NETLINK),
            ("socket_packet", libc::AF_PACKET),
            ("socket_vsock", libc::AF_VSOCK),
        ] {
            report.check(name, socket_denied(domain, libc::SOCK_STREAM));
        }
        report.check(
            "socket_inet_datagram",
            socket_denied(libc::AF_INET, libc::SOCK_DGRAM),
        );
        report.check("abstract_unix_connect", abstract_connect_denied());

        // Kernel attack surface and other processes.
        let eperm = |name: &str, nr: libc::c_long, a: [libc::c_long; 5], report: &mut Report| {
            report.check(name, denied_with(raw(nr, a), libc::EPERM));
        };
        eperm(
            "io_uring_setup",
            libc::SYS_io_uring_setup,
            [1, 0, 0, 0, 0],
            report,
        );
        eperm(
            "ptrace_attach_outside",
            libc::SYS_ptrace,
            [libc::PTRACE_ATTACH as libc::c_long, parent.into(), 0, 0, 0],
            report,
        );
        eperm(
            "ptrace_traceme",
            libc::SYS_ptrace,
            [libc::PTRACE_TRACEME as libc::c_long, 0, 0, 0, 0],
            report,
        );
        eperm(
            "process_vm_readv",
            libc::SYS_process_vm_readv,
            [parent.into(), 0, 0, 0, 0],
            report,
        );
        eperm(
            "process_vm_writev",
            libc::SYS_process_vm_writev,
            [parent.into(), 0, 0, 0, 0],
            report,
        );
        eperm("bpf", libc::SYS_bpf, [0, 0, 0, 0, 0], report);
        eperm(
            "perf_event_open",
            libc::SYS_perf_event_open,
            [0, 0, -1, -1, 0],
            report,
        );
        eperm(
            "userfaultfd",
            libc::SYS_userfaultfd,
            [0, 0, 0, 0, 0],
            report,
        );
        eperm("keyctl", libc::SYS_keyctl, [0, 0, 0, 0, 0], report);
        eperm("add_key", libc::SYS_add_key, [0, 0, 0, 0, 0], report);
        eperm(
            "request_key",
            libc::SYS_request_key,
            [0, 0, 0, 0, 0],
            report,
        );
        eperm("mount", libc::SYS_mount, [0, 0, 0, 0, 0], report);
        eperm("umount2", libc::SYS_umount2, [0, 0, 0, 0, 0], report);
        eperm(
            "unshare_user",
            libc::SYS_unshare,
            [libc::CLONE_NEWUSER as libc::c_long, 0, 0, 0, 0],
            report,
        );
        eperm(
            "unshare_net",
            libc::SYS_unshare,
            [libc::CLONE_NEWNET as libc::c_long, 0, 0, 0, 0],
            report,
        );
        eperm("setns", libc::SYS_setns, [0, 0, 0, 0, 0], report);
        eperm("pivot_root", libc::SYS_pivot_root, [0, 0, 0, 0, 0], report);
        eperm("setsid", libc::SYS_setsid, [0, 0, 0, 0, 0], report);
        eperm("setpgid", libc::SYS_setpgid, [0, 0, 0, 0, 0], report);
        eperm(
            "memfd_create",
            libc::SYS_memfd_create,
            [0, 0, 0, 0, 0],
            report,
        );
        eperm("execveat", libc::SYS_execveat, [-1, 0, 0, 0, 0], report);
        eperm(
            "prctl",
            libc::SYS_prctl,
            [libc::PR_GET_DUMPABLE as libc::c_long, 0, 0, 0, 0],
            report,
        );
        eperm(
            "prlimit_outside",
            libc::SYS_prlimit64,
            [parent.into(), libc::RLIMIT_NOFILE as libc::c_long, 0, 0, 0],
            report,
        );
        report.check("clone_newuser", clone_denied(libc::CLONE_NEWUSER));
        report.check("clone_newnet", clone_denied(libc::CLONE_NEWNET));
        report.check("clone_newns", clone_denied(libc::CLONE_NEWNS));
        // The new process would be the runner's child, not ours. If it ever succeeded, our
        // waitpid in `clone_denied` cannot reap it, and the check still fails.
        report.check("clone_parent", clone_denied(libc::CLONE_PARENT));
        report.check(
            "ioctl_file_attributes",
            file_attribute_ioctls_denied(&input.join("data.txt")),
        );
        report.check(
            "ioctl_terminal_queries_allowed",
            terminal_ioctls_reach_the_kernel(&input.join("data.txt")),
        );
        report.check(
            "clone3_enosys",
            denied_with(raw(libc::SYS_clone3, [0, 0, 0, 0, 0]), libc::ENOSYS),
        );
        report.check(
            "shared_anonymous_mmap",
            match mmap_result(libc::MAP_SHARED) {
                Ok(()) => Err("mapped".to_owned()),
                Err(_) => Ok(()),
            },
        );
        report.check("signal_outside", {
            // SAFETY: signal 0 only checks permission; Landlock's scope must refuse it.
            let ret = unsafe { libc::kill(parent, 0) };
            denied_with(ret as libc::c_long, libc::EPERM)
        });

        // Limits.
        report.check(
            "core_dumps_off",
            match rlimit(libc::RLIMIT_CORE) {
                0 => Ok(()),
                n => Err(format!("RLIMIT_CORE {n}")),
            },
        );
        // A backstop that needs no live runner: the kernel ends the child itself.
        report.check(
            "cpu_time_capped",
            match rlimit(libc::RLIMIT_CPU) {
                libc::RLIM_INFINITY => Err("RLIMIT_CPU unlimited".to_owned()),
                _ => Ok(()),
            },
        );
        report.check("memory_cap", {
            let mut small: Vec<u8> = Vec::new();
            let mut large: Vec<u8> = Vec::new();
            match (
                small.try_reserve_exact(16 << 20),
                large.try_reserve_exact(2 * MEMORY_LIMIT as usize),
            ) {
                (Ok(()), Err(_)) => Ok(()),
                (small, large) => Err(format!("16 MiB {small:?}, twice the limit {large:?}")),
            }
        });
    }

    /// Git's shape: no writable directory. Args: input, sibling program, expected HOME.
    fn readonly(args: &[OsString], report: &mut Report) {
        let (input, sibling, home) = (arg(args, 0), arg(args, 1), arg(args, 2));
        report.check("environment_as_given", {
            let env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            let want: Vec<(OsString, OsString)> = vec![
                ("GIT_ALLOW_PROTOCOL".into(), "".into()),
                ("HOME".into(), home.into_os_string()),
            ];
            if env == want {
                Ok(())
            } else {
                Err(format!("{env:?}"))
            }
        });
        report.check(
            "input_read",
            allowed(fs::read_to_string(input.join("data.txt"))),
        );
        report.check("input_write", denied(fs::write(input.join("planted"), "x")));
        report.check("dev_null_write", allowed(fs::write("/dev/null", "x")));
        report.check(
            "file_size_zero",
            match rlimit(libc::RLIMIT_FSIZE) {
                0 => Ok(()),
                n => Err(format!("RLIMIT_FSIZE {n}")),
            },
        );
        report.check("exec_sibling_in_tool_dir", exec_denied(&sibling));
    }

    /// Writes files of `size` bytes (empty files when 0), alternating between output and
    /// scratch, until killed.
    fn fill(args: &[OsString], size: usize) {
        let dirs = [arg(args, 0), arg(args, 1)];
        let block = vec![0u8; size];
        for n in 0u64.. {
            if fs::write(dirs[(n % 2) as usize].join(format!("f{n}")), &block).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Like Go: SIGXFSZ ignored, so the write past RLIMIT_FSIZE fails with EFBIG, the file is
    /// left at the limit, and the process exits 0.
    fn quiet_big_file(args: &[OsString]) {
        // SAFETY: ignoring a signal.
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
        match fs::write(arg(args, 0).join("big"), vec![0u8; 2 * FILE_LIMIT as usize]) {
            Err(e) if e.raw_os_error() == Some(libc::EFBIG) => println!("ok efbig"),
            other => println!("FAIL efbig: {other:?}"),
        }
    }

    /// Files created, unlinked and then written through the still-open descriptor: invisible to
    /// a directory scan. 100 of them, just under RLIMIT_FSIZE each, then waits to be killed.
    fn unlinked(args: &[OsString]) {
        let dir = arg(args, 0);
        let block = vec![1u8; (FILE_LIMIT - 4096) as usize];
        let mut open = Vec::new();
        for n in 0..100 {
            let path = dir.join(format!("u{n}"));
            let written = fs::File::create(&path).and_then(|mut file| {
                fs::remove_file(&path)?;
                file.write_all(&block)?;
                Ok(file)
            });
            match written {
                Ok(file) => open.push(file),
                Err(e) => {
                    println!("FAIL unlinked: {e}");
                    break;
                }
            }
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// More data than the total cap, in a directory renamed to a new name in a tight loop, so
    /// that a scan lists it under one name and finds it gone under that name.
    fn rename_loop(args: &[OsString]) {
        let dir = arg(args, 0);
        let mut current = dir.join("d0");
        let block = vec![1u8; (FILE_LIMIT / 2) as usize];
        let built = fs::create_dir(&current).and_then(|()| {
            (0..12).try_for_each(|n| fs::write(current.join(format!("f{n}")), &block))
        });
        if let Err(e) = built {
            println!("FAIL rename_loop: {e}");
            return;
        }
        for n in 1u64.. {
            let next = dir.join(format!("d{n}"));
            if let Err(e) = fs::rename(&current, &next) {
                // The first rename must work, or the test proves nothing (it once passed only
                // because seccomp refused renameat).
                if n == 1 {
                    println!("FAIL rename_loop: the first rename failed: {e}");
                }
                break;
            }
            current = next;
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// One file past RLIMIT_FSIZE, with SIGXFSZ left at its default (terminate).
    fn big_file(args: &[OsString]) {
        let path = arg(args, 0).join("big");
        if fs::write(path, vec![0u8; 2 * FILE_LIMIT as usize]).is_ok() {
            println!("FAIL big_file: the write succeeded");
        }
    }

    /// Two files, each under RLIMIT_FSIZE but together over the total cap, then a clean exit.
    fn two_files(args: &[OsString]) {
        let block = vec![0u8; (FILE_LIMIT * 3 / 4) as usize];
        for dir in [arg(args, 0), arg(args, 1)] {
            if let Err(e) = fs::write(dir.join("part"), &block) {
                println!("FAIL two_files: {e}");
            }
        }
    }

    /// Without CAP_SYS_RESOURCE, the hard RLIMIT_DATA cannot be raised. Then waits, so the
    /// parent can read this process's /proc status, until standard input closes.
    fn caps(report: &mut Report) {
        report.check("prlimit_cannot_raise_data", {
            let raised = libc::rlimit {
                rlim_cur: MEMORY_LIMIT,
                rlim_max: MEMORY_LIMIT + (1 << 20),
            };
            // SAFETY: pid 0, `raised` is a live local, no old value requested.
            let ret = unsafe { libc::prlimit(0, libc::RLIMIT_DATA, &raised, std::ptr::null_mut()) };
            denied_with(ret as libc::c_long, libc::EPERM)
        });
        println!("ready");
        let mut rest = Vec::new();
        if let Err(e) = io::stdin().read_to_end(&mut rest) {
            report.check("stdin", Err(e.to_string()));
        }
    }

    /// Evades RLIMIT_DATA: maps a private writable chunk, fills it, makes it read-only (which
    /// takes it out of RLIMIT_DATA's count while its pages stay resident), and repeats until it
    /// holds `target` bytes. Then holds them for 10 s and exits 0, which the old runner reported
    /// as a clean exit. Arg: target bytes.
    fn mprotect_hoard(args: &[OsString]) {
        const CHUNK: usize = HOARD_CHUNK as usize;
        let target = usize::try_from(number(args, 0)).unwrap_or(0);
        let mut held = 0;
        while held < target {
            // SAFETY: an anonymous private mapping with no address hint.
            let address = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    CHUNK,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if address == libc::MAP_FAILED {
                println!(
                    "FAIL hoard: mmap at {held} bytes: {}",
                    io::Error::last_os_error()
                );
                return;
            }
            // SAFETY: `address` is a fresh writable mapping of CHUNK bytes. Non-zero, so every
            // page is really allocated.
            unsafe { std::ptr::write_bytes(address.cast::<u8>(), 0x5a, CHUNK) };
            // SAFETY: changing the protection of the mapping just made.
            if unsafe { libc::mprotect(address, CHUNK, libc::PROT_READ) } != 0 {
                println!(
                    "FAIL hoard: mprotect at {held} bytes: {}",
                    io::Error::last_os_error()
                );
                return;
            }
            held += CHUNK;
        }
        println!("ok hoarded");
        std::thread::sleep(Duration::from_secs(10));
    }

    /// The same hoard from a second thread after the main thread has exited with `SYS_exit`
    /// (not `exit_group`): the leader's `/proc/<pid>/status` then has no memory counters while
    /// the worker keeps the address space, so a backstop reading only the leader counts
    /// nothing. Arg: target bytes.
    fn leader_exit_hoard(args: &[OsString]) {
        let args = args.to_vec();
        let worker = std::thread::spawn(move || {
            // Let the leader exit first.
            std::thread::sleep(Duration::from_millis(300));
            mprotect_hoard(&args);
        });
        drop(worker);
        // SAFETY: ends only this thread; the worker keeps running, and the process ends when
        // it does.
        unsafe { libc::syscall(libc::SYS_exit, 0) };
        println!("FAIL leader-exit: SYS_exit returned");
    }

    fn echo() {
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { return };
            if writeln!(stdout, "{line}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return;
            }
        }
    }
}

/// The test side.
mod parent {
    use super::*;

    struct Fixture {
        base: PathBuf,
        tool: PathBuf,
        sibling: PathBuf,
        input: PathBuf,
        secret: PathBuf,
        outside: PathBuf,
        runs: u32,
    }

    impl Fixture {
        fn new() -> io::Result<Self> {
            let base = std::env::temp_dir()
                .join(format!("karst-sandbox-containment-{}", std::process::id()));
            if base.exists() {
                fs::remove_dir_all(&base)?;
            }
            let tools = base.join("tool");
            let input = base.join("input");
            let outside = base.join("outside");
            let ssh = base.join("home").join(".ssh");
            for dir in [&tools, &input, &outside, &ssh] {
                fs::create_dir_all(dir)?;
            }
            let me = std::env::current_exe()?;
            let tool = tools.join("probe");
            let sibling = tools.join("other");
            fs::copy(&me, &tool)?;
            // A separate copy, not a hard link: Landlock grants by inode.
            fs::copy(&me, &sibling)?;
            fs::write(input.join("data.txt"), INPUT_TEXT)?;
            let secret = ssh.join("id_ed25519");
            fs::write(&secret, SECRET_TEXT)?;
            Ok(Fixture {
                base,
                tool,
                sibling,
                input,
                secret,
                outside,
                runs: 0,
            })
        }

        /// A fresh, empty output and scratch directory pair.
        fn run_dirs(&mut self) -> io::Result<(PathBuf, PathBuf)> {
            self.runs += 1;
            let output = self.base.join(format!("out-{}", self.runs));
            let scratch = self.base.join(format!("scratch-{}", self.runs));
            fs::create_dir(&output)?;
            fs::create_dir(&scratch)?;
            Ok((output, scratch))
        }

        fn invocation(&self, mode: &str, cwd: &Path) -> Invocation {
            let mut invocation = Invocation::new(&self.tool, cwd);
            invocation.args = vec!["--probe".into(), mode.into()];
            invocation.readable = vec![
                self.input.clone(),
                self.tool
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default(),
            ];
            invocation.deadline = Duration::from_secs(60);
            invocation.limits = Limits {
                memory_bytes: MEMORY_LIMIT,
                max_file_bytes: FILE_LIMIT,
                max_total_bytes: 8 << 20,
                max_files: 1000,
                open_files: 1024,
            };
            invocation
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Err(e) = fs::remove_dir_all(&self.base) {
                eprintln!("cleanup of {} failed: {e}", self.base.display());
            }
        }
    }

    type Check = Result<(), String>;

    type TestFn = dyn Fn(&mut Fixture) -> Check;

    fn fail(what: impl std::fmt::Display) -> String {
        what.to_string()
    }

    /// Runs the invocation, reading all of standard output, and returns it with the outcome.
    fn run(invocation: &Invocation) -> Result<(String, karst_sandbox::Outcome), String> {
        let mut contained = karst_sandbox::spawn(invocation).map_err(fail)?;
        let mut text = String::new();
        if let Some(mut stdout) = contained.stdout.take() {
            stdout.read_to_string(&mut text).map_err(fail)?;
        }
        let outcome = contained.process.wait().map_err(fail)?;
        Ok((text, outcome))
    }

    /// Every expected check printed `ok`, and nothing printed `FAIL`.
    fn all_ok(text: &str, expected: &[&str]) -> Check {
        let failures: Vec<&str> = text.lines().filter(|l| !l.starts_with("ok ")).collect();
        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        let missing: Vec<&&str> = expected
            .iter()
            .filter(|name| !text.lines().any(|l| l == format!("ok {name}")))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!("checks that did not report: {missing:?}"))
        }
    }

    const ESCAPE_CHECKS: &[&str] = &[
        "only_standard_descriptors",
        "inherited_descriptor_unusable",
        "input_read",
        "input_list",
        "output_write",
        "scratch_round_trip",
        "scratch_to_output_rename",
        "output_subdirectory",
        "dev_null_write",
        "cwd_is_output",
        "thread_spawn",
        "socketpair_stream_denied",
        "socketpair_dgram_denied",
        "sendto_host_socket_denied",
        "grows_down_mapping_denied",
        "stack_flag_mapping_allowed",
        "mremap_denied",
        "realloc_still_works",
        "stack_limit_pinned",
        "private_anonymous_mmap",
        "prlimit_own_process",
        "signal_self",
        "environment_exact",
        "home_is_the_default",
        "system_libraries_readable",
        "secret_read",
        "outside_list",
        "outside_write",
        "input_write",
        "input_delete",
        "tool_write",
        "output_symlink",
        "output_hardlink_from_input",
        "output_fifo",
        "exec_sibling_in_tool_dir",
        "exec_shell",
        "socket_inet",
        "socket_inet6",
        "socket_unix",
        "socket_netlink",
        "socket_packet",
        "socket_vsock",
        "socket_inet_datagram",
        "abstract_unix_connect",
        "io_uring_setup",
        "ptrace_attach_outside",
        "ptrace_traceme",
        "process_vm_readv",
        "process_vm_writev",
        "bpf",
        "perf_event_open",
        "userfaultfd",
        "keyctl",
        "add_key",
        "request_key",
        "mount",
        "umount2",
        "unshare_user",
        "unshare_net",
        "setns",
        "pivot_root",
        "setsid",
        "setpgid",
        "memfd_create",
        "execveat",
        "prctl",
        "prlimit_outside",
        "clone_newuser",
        "clone_newnet",
        "clone_newns",
        "clone_parent",
        "ioctl_file_attributes",
        "ioctl_terminal_queries_allowed",
        "clone3_enosys",
        "shared_anonymous_mmap",
        "signal_outside",
        "core_dumps_off",
        "cpu_time_capped",
        "memory_cap",
    ];

    /// Leaks a descriptor to the secret without close-on-exec, the way a careless parent might.
    fn plant_descriptor(secret: &Path) -> io::Result<fs::File> {
        let file = fs::File::open(secret)?;
        // SAFETY: clearing FD_CLOEXEC on a descriptor we own.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }

    /// Every forbidden action fails; input, output and scratch work.
    fn escape(fixture: &mut Fixture) -> Check {
        let (output, scratch) = fixture.run_dirs().map_err(fail)?;
        let planted = plant_descriptor(&fixture.secret).map_err(fail)?;
        // A datagram socket on the host, outside every granted path. sun_path holds 107 bytes;
        // fall back to /tmp when the temporary directory's path is too long.
        let mut socket_dir = fixture.base.join("host-socket");
        if socket_dir.as_os_str().len() > 90 {
            socket_dir = PathBuf::from(format!("/tmp/karst-sandbox-sock-{}", std::process::id()));
        }
        fs::create_dir_all(&socket_dir).map_err(fail)?;
        let host_socket = socket_dir.join("l");
        let listener = std::os::unix::net::UnixDatagram::bind(&host_socket).map_err(fail)?;
        listener.set_nonblocking(true).map_err(fail)?;
        let mut invocation = fixture.invocation("escape", &output);
        invocation.args.extend([
            fixture.input.clone().into_os_string(),
            output.clone().into_os_string(),
            scratch.clone().into_os_string(),
            fixture.secret.clone().into_os_string(),
            fixture.outside.clone().into_os_string(),
            fixture.sibling.clone().into_os_string(),
            planted.as_raw_fd().to_string().into(),
            std::process::id().to_string().into(),
            host_socket.clone().into_os_string(),
        ]);
        invocation.env = vec![
            ("KARST_EMPTY".into(), "".into()),
            ("KARST_VALUE".into(), "v".into()),
        ];
        invocation.writable = vec![output.clone(), scratch];
        let (text, outcome) = run(&invocation)?;
        drop(planted);
        let mut buffer = [0u8; 16];
        let received = listener.recv(&mut buffer);
        drop(listener);
        fs::remove_dir_all(&socket_dir).map_err(fail)?;
        all_ok(&text, ESCAPE_CHECKS)?;
        match received {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            other => return Err(format!("the host socket received something: {other:?}")),
        }
        if outcome.ending != Ending::Exited(0) {
            return Err(format!("ended {:?}", outcome.ending));
        }
        if text.contains("OPENSSH") {
            return Err("the secret reached the output".to_owned());
        }
        match fs::read_to_string(output.join("result.txt")) {
            Ok(text) if text == "done" => {}
            other => return Err(format!("output file: {other:?}")),
        }
        let leaked: Vec<_> = fs::read_dir(&fixture.outside).map_err(fail)?.collect();
        if !leaked.is_empty() {
            return Err(format!("{} entries appeared outside", leaked.len()));
        }
        Ok(())
    }

    /// Git's shape: nothing writable, the file-size limit zero, helpers not executable, and the
    /// caller's HOME kept as given.
    fn readonly(fixture: &mut Fixture) -> Check {
        let home = "/nonexistent/karst-home";
        let mut invocation = fixture.invocation("readonly", &fixture.input);
        invocation.args.extend([
            fixture.input.clone().into_os_string(),
            fixture.sibling.clone().into_os_string(),
            home.into(),
        ]);
        // A git caller's shape: an empty value that matters, and the caller's own HOME.
        invocation.env = vec![
            ("GIT_ALLOW_PROTOCOL".into(), "".into()),
            ("HOME".into(), home.into()),
        ];
        let (text, outcome) = run(&invocation)?;
        all_ok(
            &text,
            &[
                "environment_as_given",
                "input_read",
                "input_write",
                "dev_null_write",
                "file_size_zero",
                "exec_sibling_in_tool_dir",
            ],
        )?;
        match outcome.ending {
            Ending::Exited(0) => Ok(()),
            other => Err(format!("ended {other:?}")),
        }
    }

    fn expect_limit(fixture: &mut Fixture, mode: &str, limits: Limits, want: Limit) -> Check {
        let (output, scratch) = fixture.run_dirs().map_err(fail)?;
        let mut invocation = fixture.invocation(mode, &output);
        invocation.args.extend([
            output.clone().into_os_string(),
            scratch.clone().into_os_string(),
        ]);
        invocation.writable = vec![output, scratch];
        invocation.limits = limits;
        let started = Instant::now();
        let (_, outcome) = run(&invocation)?;
        if outcome.ending != Ending::Limit(want) || outcome.code().is_some() {
            return Err(format!("ended {:?}, expected {want:?}", outcome.ending));
        }
        if started.elapsed() > Duration::from_secs(30) {
            return Err("took too long to stop".to_owned());
        }
        Ok(())
    }

    fn deadline(fixture: &mut Fixture) -> Check {
        let mut invocation = fixture.invocation("sleep", &fixture.input);
        invocation.deadline = Duration::from_secs(1);
        let started = Instant::now();
        let (_, outcome) = run(&invocation)?;
        if outcome.ending != Ending::Limit(Limit::Deadline) {
            return Err(format!("ended {:?}", outcome.ending));
        }
        if started.elapsed() > Duration::from_secs(10) {
            return Err("took too long to stop".to_owned());
        }
        Ok(())
    }

    /// The child dies with the thread that started it (`PR_SET_PDEATHSIG`), so it never
    /// outlives a Karst that was killed or interrupted, with no supervisor left to enforce the
    /// deadline and caps.
    fn dies_with_its_spawner(fixture: &mut Fixture) -> Check {
        let invocation = fixture.invocation("sleep", &fixture.input);
        let started = Instant::now();
        let mut contained = std::thread::spawn(move || karst_sandbox::spawn(&invocation))
            .join()
            .map_err(|_| "the spawning thread panicked")?
            .map_err(fail)?;
        let outcome = contained.process.wait().map_err(fail)?;
        if outcome.ending != Ending::Signalled(libc::SIGKILL) {
            return Err(format!("ended {:?}", outcome.ending));
        }
        if started.elapsed() > Duration::from_secs(30) {
            return Err("outlived its spawner".to_owned());
        }
        Ok(())
    }

    /// Streaming pipes, and a kill from another thread while one is blocked reading.
    fn stream_and_kill(fixture: &mut Fixture) -> Check {
        let mut invocation = fixture.invocation("echo", &fixture.input);
        invocation.stdin = Input::Pipe;
        invocation.stderr = ErrorOutput::Capture(1024);
        let mut contained = karst_sandbox::spawn(&invocation).map_err(fail)?;
        let mut stdin = contained.stdin.take().ok_or("no stdin")?;
        let stdout = contained.stdout.take().ok_or("no stdout")?;
        let mut lines = BufReader::new(stdout);
        for request in ["first", "second"] {
            writeln!(stdin, "{request}").map_err(fail)?;
            stdin.flush().map_err(fail)?;
            let mut reply = String::new();
            lines.read_line(&mut reply).map_err(fail)?;
            if reply.trim_end() != request {
                return Err(format!("echoed {reply:?} for {request:?}"));
            }
        }
        // stdin stays open, so the reader blocks until the kill.
        let reader = std::thread::spawn(move || {
            let mut rest = String::new();
            lines.read_to_string(&mut rest).map(|_| rest)
        });
        std::thread::sleep(Duration::from_millis(200));
        let killer = contained.process.kill_handle();
        std::thread::spawn(move || killer.kill())
            .join()
            .map_err(|_| "kill thread panicked")?
            .map_err(fail)?;
        let rest = reader
            .join()
            .map_err(|_| "reader panicked")?
            .map_err(fail)?;
        if !rest.is_empty() {
            return Err(format!("unexpected output {rest:?}"));
        }
        let outcome = contained.process.wait().map_err(fail)?;
        drop(stdin);
        if outcome.ending != Ending::Killed || outcome.code().is_some() {
            return Err(format!("ended {:?}", outcome.ending));
        }
        Ok(())
    }

    /// The contained child holds no capability, has no_new_privs and is in seccomp filter mode,
    /// as the kernel reports in its /proc status (read by this unconfined parent; the child
    /// cannot read /proc). The bounding set must be empty when running as root; an ordinary
    /// user cannot empty it and has no capability for it to bound.
    fn capabilities(fixture: &mut Fixture) -> Check {
        let mut invocation = fixture.invocation("caps", &fixture.input);
        invocation.stdin = Input::Pipe;
        let mut contained = karst_sandbox::spawn(&invocation).map_err(fail)?;
        let stdin = contained.stdin.take().ok_or("no stdin")?;
        let mut lines = BufReader::new(contained.stdout.take().ok_or("no stdout")?);
        let mut printed = String::new();
        loop {
            let mut line = String::new();
            if lines.read_line(&mut line).map_err(fail)? == 0 {
                return Err(format!("the probe ended before it was ready: {printed}"));
            }
            if line == "ready\n" {
                break;
            }
            printed.push_str(&line);
        }
        let status =
            fs::read_to_string(format!("/proc/{}/status", contained.process.id())).map_err(fail)?;
        drop(stdin);
        let mut rest = String::new();
        lines.read_to_string(&mut rest).map_err(fail)?;
        printed.push_str(&rest);
        let outcome = contained.process.wait().map_err(fail)?;
        all_ok(&printed, &["prlimit_cannot_raise_data"])?;
        if outcome.ending != Ending::Exited(0) {
            return Err(format!("ended {:?}", outcome.ending));
        }
        let field = |name: &str| -> Result<String, String> {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name).and_then(|v| v.strip_prefix(':')))
                .map(|v| v.trim().to_owned())
                .ok_or_else(|| format!("no {name} in /proc status"))
        };
        let zero = "0000000000000000";
        // SAFETY: geteuid cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        let mut want = vec![
            ("CapInh", zero),
            ("CapPrm", zero),
            ("CapEff", zero),
            ("CapAmb", zero),
            ("NoNewPrivs", "1"),
            ("Seccomp", "2"),
        ];
        if root {
            want.push(("CapBnd", zero));
        }
        for (name, value) in want {
            let found = field(name)?;
            if found != value {
                return Err(format!("{name} is {found}, expected {value}"));
            }
        }
        if !root {
            println!("  (not root: CapBnd is {}, unchanged)", field("CapBnd")?);
        }
        Ok(())
    }

    /// The exit status, and the same outcome from a second `wait`.
    fn exit_code(fixture: &mut Fixture) -> Check {
        let mut invocation = fixture.invocation("exit", &fixture.input);
        invocation.args.push("3".into());
        let mut contained = karst_sandbox::spawn(&invocation).map_err(fail)?;
        let first = contained.process.wait().map_err(fail)?;
        let second = contained.process.wait().map_err(fail)?;
        if first != second {
            return Err(format!("wait changed: {first:?} then {second:?}"));
        }
        match first.code() {
            Some(3) => Ok(()),
            _ => Err(format!("ended {:?}", first.ending)),
        }
    }

    /// A child that ignores SIGXFSZ and exits 0 after its write was cut at RLIMIT_FSIZE still
    /// ends at the file-size limit: its output is truncated.
    fn quiet_file_size(fixture: &mut Fixture) -> Check {
        let (output, scratch) = fixture.run_dirs().map_err(fail)?;
        let mut invocation = fixture.invocation("quiet-big-file", &output);
        invocation.args.push(output.clone().into_os_string());
        invocation.writable = vec![output, scratch];
        let (text, outcome) = run(&invocation)?;
        all_ok(&text, &["efbig"])?;
        match outcome.ending {
            Ending::Limit(Limit::FileSize) => Ok(()),
            other => Err(format!("ended {other:?}")),
        }
    }

    /// Writes the scan cannot see (unlinked files) are caught by the free-space backstop.
    fn unlinked_files(fixture: &mut Fixture) -> Check {
        let (output, scratch) = fixture.run_dirs().map_err(fail)?;
        let mut invocation = fixture.invocation("unlinked", &output);
        invocation.args.push(output.clone().into_os_string());
        invocation.writable = vec![output, scratch];
        invocation.deadline = Duration::from_secs(30);
        invocation.limits.max_total_bytes = 4 << 20;
        let (text, outcome) = run(&invocation)?;
        if text.contains("FAIL") {
            return Err(text);
        }
        match outcome.ending {
            Ending::Limit(Limit::TotalBytes) => Ok(()),
            other => Err(format!("ended {other:?}")),
        }
    }

    /// A directory renamed in a loop cannot hide its contents: the scan either counts them or,
    /// finding the directory gone every time, gives up and stops the child.
    fn rename_loop(fixture: &mut Fixture) -> Check {
        let (output, scratch) = fixture.run_dirs().map_err(fail)?;
        let mut invocation = fixture.invocation("rename-loop", &output);
        invocation.args.push(output.clone().into_os_string());
        invocation.writable = vec![output, scratch];
        invocation.deadline = Duration::from_secs(30);
        invocation.limits.max_total_bytes = 4 << 20;
        let (text, outcome) = run(&invocation)?;
        if text.contains("FAIL") {
            return Err(text);
        }
        match outcome.ending {
            Ending::Limit(Limit::TotalBytes | Limit::WatchFailed(io::ErrorKind::NotFound)) => {
                Ok(())
            }
            other => Err(format!("ended {other:?}")),
        }
    }

    /// Memory made read-only after filling it leaves RLIMIT_DATA's count but stays resident;
    /// the resident-memory backstop stops the child. The probe aims at 4x the limit (256 MiB,
    /// in 16 MiB chunks) and is stopped once the group holds more than the limit plus
    /// MEMORY_SLACK (128 MiB), at the latest one poll later. Without the backstop it reaches
    /// 256 MiB, holds it for 10 s and exits 0.
    fn memory_backstop(fixture: &mut Fixture) -> Check {
        let mut invocation = fixture.invocation("mprotect-hoard", &fixture.input);
        invocation.args.push((4 * HOARD_LIMIT).to_string().into());
        invocation.limits.memory_bytes = HOARD_LIMIT;
        invocation.deadline = Duration::from_secs(30);
        let started = Instant::now();
        let (text, outcome) = run(&invocation)?;
        if text.contains("FAIL") {
            return Err(text);
        }
        if outcome.ending != Ending::Limit(Limit::Memory) {
            return Err(format!("ended {:?}: {text}", outcome.ending));
        }
        if started.elapsed() > Duration::from_secs(9) {
            return Err("took too long to stop".to_owned());
        }
        Ok(())
    }

    /// [`memory_backstop`] with the hoard in a thread whose leader has already exited. Without
    /// reading a surviving thread's counters the group counts as holding nothing and the run
    /// ends `Exited(0)` after the hold.
    fn memory_backstop_after_leader_exit(fixture: &mut Fixture) -> Check {
        let mut invocation = fixture.invocation("leader-exit-hoard", &fixture.input);
        invocation.args.push((4 * HOARD_LIMIT).to_string().into());
        invocation.limits.memory_bytes = HOARD_LIMIT;
        invocation.deadline = Duration::from_secs(30);
        let started = Instant::now();
        let (text, outcome) = run(&invocation)?;
        if text.contains("FAIL") {
            return Err(text);
        }
        if outcome.ending != Ending::Limit(Limit::Memory) {
            return Err(format!("ended {:?}: {text}", outcome.ending));
        }
        if started.elapsed() > Duration::from_secs(9) {
            return Err("took too long to stop".to_owned());
        }
        Ok(())
    }

    /// Limits above this process's own hard limits are refused before anything runs, instead
    /// of failing in the child with EPERM. Lowers this test process's hard limits for good, so
    /// it runs last.
    fn limits_above_hard_limits(fixture: &mut Fixture) -> Check {
        let lower = |resource, value: u64| -> Check {
            let limit = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            // SAFETY: `limit` is a live local; lowering a limit is always allowed.
            if unsafe { libc::setrlimit(resource, &limit) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error().to_string())
            }
        };
        lower(libc::RLIMIT_FSIZE, 2 << 20)?;
        lower(libc::RLIMIT_DATA, 1 << 30)?;
        let expect_invalid = |invocation: &Invocation, what: &str| -> Check {
            match karst_sandbox::spawn(invocation) {
                Err(Error::Invalid(_)) => Ok(()),
                Err(other) => Err(format!("{what}: {other}")),
                Ok(_) => Err(format!("{what}: started")),
            }
        };
        let (output, _) = fixture.run_dirs().map_err(fail)?;
        let mut file_size = fixture.invocation("exit", &fixture.input);
        file_size.args.push("0".into());
        file_size.writable = vec![output];
        file_size.limits.max_file_bytes = 4 << 20;
        expect_invalid(&file_size, "per-file limit above the hard RLIMIT_FSIZE")?;
        let mut memory = fixture.invocation("exit", &fixture.input);
        memory.args.push("0".into());
        memory.limits.memory_bytes = 2 << 30;
        expect_invalid(&memory, "memory limit above the hard RLIMIT_DATA")
    }

    /// Bad invocations are errors before anything runs.
    fn refusals(fixture: &mut Fixture) -> Check {
        let expect_invalid = |invocation: &Invocation, what: &str| -> Check {
            match karst_sandbox::spawn(invocation) {
                Err(Error::Invalid(_)) => Ok(()),
                Err(other) => Err(format!("{what}: {other}")),
                Ok(_) => Err(format!("{what}: started")),
            }
        };
        let base = fixture.invocation("exit", &fixture.input);

        let mut relative = base.clone();
        relative.program = PathBuf::from("tool/probe");
        expect_invalid(&relative, "relative program")?;

        let mut duplicate = base.clone();
        duplicate.env = vec![("A".into(), "1".into()), ("A".into(), "2".into())];
        expect_invalid(&duplicate, "duplicate variable")?;

        let mut equals = base.clone();
        equals.env = vec![("A=B".into(), "1".into())];
        expect_invalid(&equals, "name with =")?;

        let (output, _) = fixture.run_dirs().map_err(fail)?;
        fs::write(output.join("stale"), "x").map_err(fail)?;
        let mut not_empty = base.clone();
        not_empty.writable = vec![output];
        expect_invalid(&not_empty, "non-empty writable directory")?;

        // RLIMIT_FSIZE 0 with a writable directory: a write cut to nothing would look complete.
        let (output, _) = fixture.run_dirs().map_err(fail)?;
        let mut zero_file_size = base.clone();
        zero_file_size.writable = vec![output];
        zero_file_size.limits.max_file_bytes = 0;
        expect_invalid(
            &zero_file_size,
            "zero per-file limit with a writable directory",
        )?;

        let mut too_big = base;
        let (output, _) = fixture.run_dirs().map_err(fail)?;
        too_big.writable = vec![output];
        too_big.limits.max_total_bytes = u64::MAX;
        expect_invalid(&too_big, "cap above free space")
    }

    pub(super) fn main() -> ExitCode {
        if let Err(e) = karst_sandbox::check_available() {
            eprintln!("containment: {e}");
            return ExitCode::FAILURE;
        }
        let mut fixture = match Fixture::new() {
            Ok(fixture) => fixture,
            Err(e) => {
                eprintln!("containment: fixture: {e}");
                return ExitCode::FAILURE;
            }
        };
        let small = Limits {
            memory_bytes: MEMORY_LIMIT,
            max_file_bytes: FILE_LIMIT,
            max_total_bytes: 4 << 20,
            max_files: 1000,
            open_files: 1024,
        };
        let tests: [(&str, &TestFn); 18] = [
            ("escape", &escape),
            ("readonly", &readonly),
            ("deadline", &deadline),
            ("dies_with_its_spawner", &dies_with_its_spawner),
            ("stream_and_kill", &stream_and_kill),
            ("exit_code", &exit_code),
            ("capabilities", &capabilities),
            ("quiet_file_size", &quiet_file_size),
            ("unlinked_files", &unlinked_files),
            ("rename_loop", &rename_loop),
            ("refusals", &refusals),
            ("memory_backstop", &memory_backstop),
            (
                "memory_backstop_after_leader_exit",
                &memory_backstop_after_leader_exit,
            ),
            ("total_bytes_cap", &move |f| {
                expect_limit(f, "fill-bytes", small, Limit::TotalBytes)
            }),
            ("file_count_cap", &move |f| {
                expect_limit(
                    f,
                    "fill-files",
                    Limits {
                        max_files: 50,
                        ..small
                    },
                    Limit::FileCount,
                )
            }),
            ("file_size_cap", &move |f| {
                expect_limit(f, "big-file", small, Limit::FileSize)
            }),
            ("total_bytes_cap_short_run", &move |f| {
                // Two files under the per-file cap but together over the total cap, then a
                // clean exit, likely before the first scan: the scan after exit must catch it.
                expect_limit(
                    f,
                    "two-files",
                    Limits {
                        max_total_bytes: FILE_LIMIT,
                        ..small
                    },
                    Limit::TotalBytes,
                )
            }),
            // Last: it lowers this process's own hard limits.
            ("limits_above_hard_limits", &limits_above_hard_limits),
        ];
        let mut failed = 0;
        for (name, test) in tests {
            match test(&mut fixture) {
                Ok(()) => println!("test containment::{name} ... ok"),
                Err(why) => {
                    failed += 1;
                    println!("test containment::{name} ... FAILED\n{why}");
                }
            }
        }
        if failed == 0 {
            ExitCode::SUCCESS
        } else {
            println!("{failed} containment test(s) failed");
            ExitCode::FAILURE
        }
    }
}
