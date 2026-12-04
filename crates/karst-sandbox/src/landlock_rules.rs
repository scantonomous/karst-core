//! The Landlock ruleset, built in the parent and enforced in the child.
//!
//! Usage rules from the landlock 0.4.7 review (its audit in `supply-chain/audits.toml`), which
//! accepted the crate on condition `Erratum::current` is never called (`clippy.toml` bans it):
//! - `CompatLevel::HardRequirement` is set first, before any access is handled, so an
//!   unsupported right or scope is an error instead of a silently weaker ruleset;
//! - [`enforce`] requires `RulesetStatus::FullyEnforced` and `no_new_privs`;
//! - `restrict_self` runs only in the child's `pre_exec` ([`enforce`]);
//! - `Erratum::current` is never called (banned in `clippy.toml`).
//!
//! The ruleset handles every filesystem right of ABI 6, TCP bind and connect, and both scopes
//! (signals and abstract Unix sockets), so ABI 6 (Linux 6.12) is the minimum. Newer rights are
//! not handled: ABI 7 and 8 add none for files, and ABI 9's `ResolveUnix` (connecting to a
//! pathname Unix socket) is moot because seccomp refuses `socket` itself.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd,
    RestrictSelfError, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError,
    RulesetStatus, Scope,
};

use crate::Error;

const ABI_MIN: ABI = ABI::V6;

/// What one path is granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Grant {
    /// Read a file, or list and read everything beneath a directory.
    Read,
    /// Read and execute one file: the program and its ELF interpreter.
    Execute,
    /// Read and write beneath a directory: create, remove, rename within, truncate. Not
    /// symlinks, FIFOs, sockets or device nodes, and nothing executes.
    Write,
    /// `/dev/null`: read and write.
    DevNull,
}

fn rights(grant: Grant, is_dir: bool) -> BitFlags<AccessFs> {
    let read = if is_dir {
        AccessFs::ReadFile | AccessFs::ReadDir
    } else {
        AccessFs::ReadFile.into()
    };
    match grant {
        Grant::Read => read,
        Grant::Execute => read | AccessFs::Execute,
        Grant::DevNull => read | AccessFs::WriteFile,
        Grant::Write => {
            read | AccessFs::WriteFile
                | AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::Refer
                | AccessFs::Truncate
        }
    }
}

/// The paths to grant, merged per path. A path granted twice gets the union.
#[derive(Debug, Default)]
pub(crate) struct Grants(BTreeMap<PathBuf, Vec<Grant>>);

impl Grants {
    pub(crate) fn add(&mut self, path: &Path, grant: Grant) {
        self.0.entry(path.to_path_buf()).or_default().push(grant);
    }
}

fn unavailable(e: &RulesetError) -> Error {
    Error::Unavailable(format!(
        "Landlock ABI {} or later is required (Linux 6.12): {e}",
        ABI_MIN as i32
    ))
}

/// Builds and creates the ruleset. Fails with [`Error::Unavailable`] when the kernel cannot
/// enforce all of it.
pub(crate) fn build(grants: &Grants) -> Result<RulesetCreated, Error> {
    let mut ruleset = landlock::Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI_MIN))
        .map_err(|e| unavailable(&e))?
        .handle_access(AccessNet::from_all(ABI_MIN))
        .map_err(|e| unavailable(&e))?
        .scope(Scope::from_all(ABI_MIN))
        .map_err(|e| unavailable(&e))?
        .create()
        .map_err(|e| unavailable(&e))?;
    for (path, kinds) in &grants.0 {
        // O_PATH, following symlinks: the rule binds to the inode the parent resolved now.
        let anchor = PathFd::new(path).map_err(|e| Error::Io {
            what: format!("opening {} for a Landlock rule", path.display()),
            source: io::Error::other(e.to_string()),
        })?;
        let is_dir = File::from(anchor.as_fd().try_clone_to_owned().map_err(|e| Error::Io {
            what: format!("duplicating the descriptor of {}", path.display()),
            source: e,
        })?)
        .metadata()
        .map_err(|e| Error::Io {
            what: format!("checking {}", path.display()),
            source: e,
        })?
        .is_dir();
        let access = kinds
            .iter()
            .fold(BitFlags::empty(), |all, kind| all | rights(*kind, is_dir));
        ruleset = ruleset
            .add_rule(PathBeneath::new(anchor, access))
            .map_err(|e| Error::Io {
                what: format!("adding the Landlock rule for {}", path.display()),
                source: io::Error::other(e.to_string()),
            })?;
    }
    Ok(ruleset)
}

/// Restricts the calling thread, in the child between `fork` and `exec`. It allocates nothing:
/// errors are the kernel's errno as an `io::Error`, and a ruleset that is not fully enforced, or
/// `no_new_privs` not set, is `EOPNOTSUPP`.
pub(crate) fn enforce(ruleset: RulesetCreated) -> io::Result<()> {
    match ruleset.restrict_self() {
        Ok(status) if status.ruleset == RulesetStatus::FullyEnforced && status.no_new_privs => {
            Ok(())
        }
        Ok(_) => Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP)),
        Err(RulesetError::RestrictSelf(
            RestrictSelfError::SetNoNewPrivsCall { source, .. }
            | RestrictSelfError::RestrictSelfCall { source, .. },
        )) => Err(source),
        Err(_) => Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP)),
    }
}
