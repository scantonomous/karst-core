//! Helpers the test files share.
// Not every test file uses every helper.
#![allow(dead_code)]

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// A test's directory under the target's temporary directory (never /tmp, which may be a
/// RAM-backed tmpfs), removed with everything in it when dropped: when the test ends, failing ones too,
/// since a panic still drops it. Keep it bound for as long as anything uses the path, a store,
/// a cache or a child process: a `_` pattern or a temporary drops it at once.
#[must_use]
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    /// `<name>-<pid>-<n>` under the target's temporary directory, emptied of what an earlier
    /// run left. The counter keeps two tests that pass one name from sharing (and deleting) a
    /// live directory. Not created: some tests need it absent.
    pub fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// For APIs that keep the path (`BlobCache::new`): they get a copy, and the
/// guard stays here. There is deliberately no by-value conversion, which would drop it.
impl From<&TempDir> for PathBuf {
    fn from(dir: &TempDir) -> Self {
        dir.0.clone()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Best effort: a directory that cannot be removed must not turn a pass into a failure,
        // nor a panic during unwinding into an abort that hides the test's own failure.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
