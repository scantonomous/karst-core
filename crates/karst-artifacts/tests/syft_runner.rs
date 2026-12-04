//! The Syft runner (`catalog::runner`) against a fake Syft, contained as the real one is.
//!
//! The test binary is its own child, as in karst-sandbox's containment test: run as
//! `<exe> image|directory <root> <output>` it is the fake Syft, which picks its behaviour from
//! the marker file `.fake-syft` in the tree it is given; run by `cargo test` it is the parent.
//! Each case builds its runner with an explicit `SyftBinary` carrying this binary's own
//! SHA-256.
//!
//! Needs Landlock ABI 6, like the containment test: on an older kernel every case fails with
//! "sandbox unavailable" rather than skipping.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use karst_artifacts::catalog::{
    CatalogMode, CatalogOutcome, Cataloger, Failure, RunLimits, SyftBinary,
};
use sha2::{Digest, Sha256};

const MARKER: &str = ".fake-syft";
const FILE_LIMIT: u64 = 1 << 20;
const MINIMAL_DOC: &str = r#"{"artifacts":[],"artifactRelationships":[],"files":[],"distro":{}}"#;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let is_fake = args.len() == 4 && matches!(args[1].to_str(), Some("image" | "directory"));
    if is_fake {
        return fake::main(Path::new(&args[2]), Path::new(&args[3]));
    }
    parent::main()
}

/// The child: a stand-in for karst-syft.
mod fake {
    use super::*;

    pub(super) fn main(root: &Path, output: &Path) -> ExitCode {
        let mode = fs::read_to_string(root.join(MARKER)).unwrap_or_default();
        match mode.trim() {
            "ok" => write_doc(output),
            "exit66" => ExitCode::from(66),
            "abort" => std::process::abort(),
            "sleep" => loop {
                std::thread::sleep(Duration::from_secs(1));
            },
            "big" => {
                // Past RLIMIT_FSIZE: SIGXFSZ ends the process.
                let chunk = vec![b' '; 64 * 1024];
                if let Ok(mut file) = fs::File::create_new(output) {
                    for _ in 0..(4 * FILE_LIMIT / chunk.len() as u64) {
                        if file.write_all(&chunk).is_err() {
                            break;
                        }
                    }
                }
                write_doc(output)
            }
            "stdout" => {
                let mut out = io::stdout();
                for _ in 0..1024 {
                    if out.write_all(&[b'x'; 1024]).is_err() {
                        return ExitCode::from(5);
                    }
                }
                write_doc(output)
            }
            "no-output" => ExitCode::SUCCESS,
            "empty-output" => match fs::File::create_new(output) {
                Ok(_) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(5),
            },
            "env" => match check_invocation(root, output) {
                Ok(()) => write_doc(output),
                Err(_) => ExitCode::from(3),
            },
            _ => ExitCode::from(4),
        }
    }

    fn write_doc(output: &Path) -> ExitCode {
        match fs::File::create_new(output).and_then(|mut f| f.write_all(MINIMAL_DOC.as_bytes())) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(67),
        }
    }

    /// What the runner promised: the environment, the working directory, a usable TMPDIR, a
    /// readable tree, and nothing outside it.
    fn check_invocation(root: &Path, output: &Path) -> Result<(), String> {
        let mut names: Vec<String> = std::env::vars_os()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        names.sort();
        if names != ["GOMAXPROCS", "GOMEMLIMIT", "HOME", "TMPDIR"] {
            return Err(format!("environment {names:?}"));
        }
        if std::env::var("GOMAXPROCS").ok().as_deref() != Some("2")
            || std::env::var("GOMEMLIMIT").ok().as_deref() != Some("1536MiB")
        {
            return Err("go settings".to_owned());
        }
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        if Some(cwd.as_path()) != output.parent() {
            return Err("cwd".to_owned());
        }
        let tmp = PathBuf::from(std::env::var_os("TMPDIR").unwrap_or_default());
        fs::write(tmp.join("copy"), b"round trip").map_err(|e| e.to_string())?;
        if fs::read(tmp.join("copy")).map_err(|e| e.to_string())? != b"round trip" {
            return Err("scratch".to_owned());
        }
        fs::read(root.join("input.txt")).map_err(|e| e.to_string())?;
        if fs::write(root.join("planted"), b"x").is_ok() {
            return Err("the tree is writable".to_owned());
        }
        if root.parent().is_some_and(|p| fs::read_dir(p).is_ok()) {
            return Err("outside the tree is readable".to_owned());
        }
        Ok(())
    }
}

/// The parent: each case runs the runner on a tree whose marker picks the fake's behaviour.
mod parent {
    use super::*;

    type Check = Result<(), String>;
    type Case = (&'static str, fn(&mut Fixture) -> Check);

    struct Fixture {
        base: PathBuf,
        exe: PathBuf,
        sha256: [u8; 32],
        trees: u32,
    }

    impl Fixture {
        fn new() -> io::Result<Self> {
            let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("karst-syft-runner-{}", std::process::id()));
            if base.exists() {
                fs::remove_dir_all(&base)?;
            }
            fs::create_dir_all(&base)?;
            let exe = fs::canonicalize(std::env::current_exe()?)?;
            let mut bytes = Vec::new();
            fs::File::open(&exe)?.read_to_end(&mut bytes)?;
            Ok(Self {
                base,
                exe,
                sha256: Sha256::digest(&bytes).into(),
                trees: 0,
            })
        }

        fn tree(&mut self, mode: &str) -> io::Result<PathBuf> {
            self.trees += 1;
            let root = self.base.join(format!("tree-{}", self.trees));
            fs::create_dir_all(&root)?;
            fs::write(root.join(MARKER), mode)?;
            fs::write(root.join("input.txt"), "input\n")?;
            Ok(root)
        }

        fn work(&self) -> PathBuf {
            self.base.join("work")
        }

        fn binary(&self) -> SyftBinary {
            SyftBinary {
                path: self.exe.clone(),
                sha256: self.sha256,
            }
        }

        fn limits() -> RunLimits {
            RunLimits {
                image_deadline: Duration::from_secs(60),
                directory_deadline: Duration::from_secs(60),
                max_file_bytes: FILE_LIMIT,
                // The cap is half the real free space, at most this: well below any runner's
                // free space, so only the case that wants the sandbox's free-space refusal
                // gets it. No floor, so a test machine needs no 2 GiB free.
                max_total_bytes: 64 << 20,
                free_space_floor: 0,
                min_total_bytes: 1 << 20,
                ..RunLimits::default()
            }
        }

        fn cataloger(&self) -> Cataloger {
            Cataloger::new(self.binary(), self.work(), None).with_limits(Self::limits())
        }

        /// Runs `mode` and checks that the run directory is gone afterwards.
        fn run(&mut self, mode: &str, cataloger: &Cataloger) -> Result<CatalogOutcome, String> {
            let tree = self.tree(mode).map_err(|e| e.to_string())?;
            let outcome = cataloger.catalog(&tree, CatalogMode::Image);
            let catalog = self.work().join("catalog");
            if let Ok(entries) = fs::read_dir(&catalog) {
                // The runner's private copy of the binary (`.bin-*`) lives as long as the
                // Cataloger; run directories must be gone.
                let left: Vec<_> = entries
                    .flatten()
                    .map(|e| e.file_name())
                    .filter(|n| !n.to_string_lossy().starts_with(".bin-"))
                    .collect();
                if !left.is_empty() {
                    return Err(format!("run directories left behind: {left:?}"));
                }
            }
            Ok(outcome)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn failed_with(outcome: CatalogOutcome, want: Failure) -> Check {
        match outcome {
            CatalogOutcome::Failed(got) if got == want => Ok(()),
            CatalogOutcome::Failed(got) => Err(format!("failed with {got:?}, expected {want:?}")),
            CatalogOutcome::Ok(_) => Err(format!("succeeded, expected {want:?}")),
        }
    }

    fn parsed(outcome: CatalogOutcome) -> Check {
        match outcome {
            CatalogOutcome::Ok(output) => match output.parse() {
                Ok(doc) if doc.artifacts.items.is_empty() => Ok(()),
                Ok(_) => Err("packages in the fake's empty document".to_owned()),
                Err(f) => Err(format!("parse: {f:?}")),
            },
            CatalogOutcome::Failed(f) => Err(format!("failed: {f:?}")),
        }
    }

    fn success(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        parsed(f.run("ok", &c)?)
    }

    fn invocation_is_as_promised(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        parsed(f.run("env", &c)?)
    }

    fn exit_66(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        failed_with(f.run("exit66", &c)?, Failure::Cataloging)
    }

    fn crash(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        failed_with(f.run("abort", &c)?, Failure::Signalled)
    }

    fn unknown_marker_is_another_exit(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        failed_with(f.run("what", &c)?, Failure::OtherExit)
    }

    fn deadline(f: &mut Fixture) -> Check {
        let c = Cataloger::new(f.binary(), f.work(), None).with_limits(RunLimits {
            image_deadline: Duration::from_secs(2),
            ..Fixture::limits()
        });
        let start = Instant::now();
        failed_with(f.run("sleep", &c)?, Failure::Deadline)?;
        if start.elapsed() > Duration::from_secs(30) {
            return Err(format!("took {:?}", start.elapsed()));
        }
        Ok(())
    }

    fn file_size_limit(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        failed_with(f.run("big", &c)?, Failure::Disk)
    }

    fn stdout_is_discarded(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        parsed(f.run("stdout", &c)?)
    }

    fn no_output(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        failed_with(f.run("no-output", &c)?, Failure::NoOutput)?;
        failed_with(f.run("empty-output", &c)?, Failure::NoOutput)
    }

    fn hash_mismatch_refuses_to_spawn(f: &mut Fixture) -> Check {
        let mut binary = f.binary();
        binary.sha256[0] ^= 1;
        let c = Cataloger::new(binary, f.work(), None).with_limits(Fixture::limits());
        // "sleep" would hit the deadline if it ran; a refusal returns at once.
        let start = Instant::now();
        failed_with(f.run("sleep", &c)?, Failure::HashMismatch)?;
        if start.elapsed() > Duration::from_secs(20) {
            return Err("it ran".to_owned());
        }
        Ok(())
    }

    /// What runs is the copy hashed when the Cataloger was made: changing the original
    /// afterwards changes nothing, and changing the copy refuses the run.
    fn the_hashed_copy_is_what_runs(f: &mut Fixture) -> Check {
        let original = f.base.join("original-karst-syft");
        fs::copy(&f.exe, &original).map_err(|e| e.to_string())?;
        let work = f.base.join("copy-work");
        let c = Cataloger::new(
            SyftBinary {
                path: original.clone(),
                sha256: f.sha256,
            },
            work.clone(),
            None,
        )
        .with_limits(Fixture::limits());
        fs::write(&original, b"replaced after hashing").map_err(|e| e.to_string())?;
        parsed(c.catalog(
            &f.tree("ok").map_err(|e| e.to_string())?,
            CatalogMode::Image,
        ))?;

        let copies: Vec<PathBuf> = fs::read_dir(work.join("catalog"))
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path().join("karst-syft"))
            .filter(|p| p.is_file())
            .collect();
        let [copy] = copies.as_slice() else {
            return Err(format!("expected one private copy, found {copies:?}"));
        };
        fs::OpenOptions::new()
            .append(true)
            .open(copy)
            .and_then(|mut file| file.write_all(b"\0"))
            .map_err(|e| e.to_string())?;
        failed_with(
            c.catalog(
                &f.tree("ok").map_err(|e| e.to_string())?,
                CatalogMode::Image,
            ),
            Failure::HashMismatch,
        )?;
        drop(c);
        if copy.exists() {
            return Err("the private copy outlived its Cataloger".to_owned());
        }
        Ok(())
    }

    fn missing_binary(f: &mut Fixture) -> Check {
        let binary = SyftBinary {
            path: f.base.join("no-such-karst-syft"),
            sha256: f.sha256,
        };
        let c = Cataloger::new(binary, f.work(), None).with_limits(Fixture::limits());
        failed_with(f.run("ok", &c)?, Failure::NotFound)
    }

    fn low_disk_runs_nothing(f: &mut Fixture) -> Check {
        // 2 GiB floor, 100 MiB above it: a 50 MiB cap is under the 256 MiB minimum.
        let probe: karst_artifacts::catalog::FreeSpaceProbe =
            Arc::new(|_| Ok((2 << 30) + (100 << 20)));
        let c = Cataloger::new(f.binary(), f.work(), Some(probe));
        failed_with(f.run("ok", &c)?, Failure::LowDisk)?;
        let broken: karst_artifacts::catalog::FreeSpaceProbe =
            Arc::new(|_| Err(io::Error::other("statvfs failed")));
        let c = Cataloger::new(f.binary(), f.work(), Some(broken));
        failed_with(f.run("ok", &c)?, Failure::LowDisk)
    }

    /// Low disk is one tree's: the same runner catalogs the next tree once the space is back
    /// (as when `collect` evicts the tree it couldn't catalog).
    fn low_disk_then_space_runs(f: &mut Fixture) -> Check {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let probe: karst_artifacts::catalog::FreeSpaceProbe = Arc::new(move |_| {
            let first = seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
            // Half of 1 MiB is under the 1 MiB minimum; then plenty, capped at 64 MiB.
            Ok(if first { 1 << 20 } else { 1 << 40 })
        });
        let c = Cataloger::new(f.binary(), f.work(), Some(probe)).with_limits(Fixture::limits());
        failed_with(f.run("ok", &c)?, Failure::LowDisk)?;
        parsed(f.run("ok", &c)?)?;
        match calls.load(std::sync::atomic::Ordering::Relaxed) {
            2 => Ok(()),
            n => Err(format!("the probe was read {n} times, not 2")),
        }
    }

    fn a_cap_the_sandbox_refuses_is_low_disk(f: &mut Fixture) -> Check {
        // The probe claims far more free space than any disk has: the cap it sizes is refused
        // by the sandbox's own free-space check, which is low disk, not a sandbox failure.
        let probe: karst_artifacts::catalog::FreeSpaceProbe = Arc::new(|_| Ok(1 << 62));
        let c = Cataloger::new(f.binary(), f.work(), Some(probe)).with_limits(RunLimits {
            max_total_bytes: 1 << 61,
            ..Fixture::limits()
        });
        failed_with(f.run("ok", &c)?, Failure::LowDisk)
    }

    fn missing_tree(f: &mut Fixture) -> Check {
        let c = f.cataloger();
        failed_with(
            c.catalog(&f.base.join("no-such-tree"), CatalogMode::Directory),
            Failure::NoTree,
        )
    }

    pub(super) fn main() -> ExitCode {
        let cases: &[Case] = &[
            ("success", success),
            ("invocation_is_as_promised", invocation_is_as_promised),
            ("exit_66", exit_66),
            ("crash", crash),
            (
                "unknown_marker_is_another_exit",
                unknown_marker_is_another_exit,
            ),
            ("deadline", deadline),
            ("file_size_limit", file_size_limit),
            ("stdout_is_discarded", stdout_is_discarded),
            ("no_output", no_output),
            (
                "hash_mismatch_refuses_to_spawn",
                hash_mismatch_refuses_to_spawn,
            ),
            ("the_hashed_copy_is_what_runs", the_hashed_copy_is_what_runs),
            ("missing_binary", missing_binary),
            ("low_disk_runs_nothing", low_disk_runs_nothing),
            ("low_disk_then_space_runs", low_disk_then_space_runs),
            (
                "a_cap_the_sandbox_refuses_is_low_disk",
                a_cap_the_sandbox_refuses_is_low_disk,
            ),
            ("missing_tree", missing_tree),
        ];
        let mut fixture = match Fixture::new() {
            Ok(f) => f,
            Err(e) => {
                eprintln!("fixture: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut failed = 0;
        for (name, case) in cases {
            match case(&mut fixture) {
                Ok(()) => println!("ok {name}"),
                Err(why) => {
                    failed += 1;
                    println!("FAIL {name}: {why}");
                }
            }
        }
        println!("{} cases, {failed} failed", cases.len());
        if failed == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}
