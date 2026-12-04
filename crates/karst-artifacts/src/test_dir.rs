//! Test directories for this crate's unit tests, which don't get `CARGO_TARGET_TMPDIR` (cargo
//! sets it for integration tests and benchmarks only).

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// A test's directory, removed with everything in it when dropped: when the test ends, failing
/// ones too, since a panic still drops it. Keep it bound for as long as anything uses the path.
///
/// It lives in `tmp/` beside the build's profile directory: the test binary is
/// `<target>/<profile>/deps/<name>`, so that is `<target>/tmp`, the directory cargo names
/// `CARGO_TARGET_TMPDIR` for integration tests. Never `std::env::temp_dir()`: /tmp may be a
/// RAM-backed tmpfs.
#[must_use]
#[derive(Debug)]
pub(crate) struct TestDir(PathBuf);

impl TestDir {
    /// `karst-artifacts-<name>-<pid>-<n>`, emptied of what an earlier run left; not created.
    pub(crate) fn new(name: &str) -> std::io::Result<Self> {
        static N: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe()?;
        let target = exe
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .ok_or_else(|| std::io::Error::other(format!("no target dir above {exe:?}")))?;
        let dir = target.join("tmp").join(format!(
            "karst-artifacts-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        Ok(Self(dir))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// For APIs that keep the path (`BlobCache::new`): they get a copy, and the guard stays here.
impl From<&TestDir> for PathBuf {
    fn from(dir: &TestDir) -> Self {
        dir.0.clone()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // Best effort: a directory that cannot be removed must not turn a pass into a failure,
        // nor a panic during unwinding into an abort that hides the test's own failure.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
