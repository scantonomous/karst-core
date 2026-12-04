//! Package cataloging for a collection run: the seam between an artifact files index and the
//! contained Syft build.
//!
//! [`PackageCataloger`] catalogs one extracted tree onto its file map. [`SyftCataloger`] is the
//! real one: [`crate::catalog`]'s runner, parser, SQLite RPM database reader, mapping,
//! tree detectors and [`apply`], in that order. Tests of the index use their own double, so
//! nothing here needs a spawn to be tested.
//!
//! [`Catalog`] is what a collection catalogs with: a cataloger, or the one reason nothing is
//! cataloged (`collect --no-catalog`, or a `karst-syft` that can't be found). That reason is one
//! gap for the run, not one per artifact. So is a cataloger that stops part way
//! ([`CatalogResult::stop`]) on a failure of the environment, which every later run would
//! repeat (`Failure::is_permanent`): a `karst-syft` that turns out not to be the pinned build,
//! a sandbox that can't be had or can't start it (a `noexec` cache, say), or no work
//! directory. Syft's own failure on one artifact (an exit, a crash, a limit, its output) costs
//! that artifact only; so does low disk while its tree is held, which evicting the tree may
//! cure for the next.
//!
//! [`SyftCataloger`] copies and hashes `karst-syft` lazily, on the first artifact it catalogs,
//! so that happens inside the collection (under the store's lock, which `purge` also takes),
//! and not at all when nothing is cataloged; [`PackageCataloger::finish`] removes the copy.
// Every enum match here names each variant.
#![deny(clippy::wildcard_enum_match_arm)]

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::FileMap;
use crate::catalog::detect::{detect, read_rpm_databases};
use crate::catalog::pip_target;
use crate::catalog::{
    CatalogGap, CatalogMode, CatalogOutcome, Cataloged, Cataloger, Failure, SyftBinary, apply,
    map_catalog,
};
use karst_base::artifact::{CatalogStatus, Distro, Package};

/// What cataloging one artifact gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogResult {
    /// Sorted by (`id`, `evidence`), as the store keeps them; empty unless `status` is
    /// cataloged.
    pub packages: Vec<Package>,
    pub status: CatalogStatus,
    pub distro: Option<Distro>,
    /// The `artifact` gaps that don't make the catalog incomplete (the status's own reasons
    /// are gaps too), each with its effect.
    pub gaps: Vec<CatalogGap>,
    /// The cataloger can't catalog anything more in this run, for the reason `status` gives
    /// (`not-cataloged`): this artifact and every later one are left uncataloged, with one
    /// gap for the run.
    pub stop: bool,
}

impl CatalogResult {
    /// No catalog, for `status` (`not-cataloged` or `failed`).
    pub fn none(status: CatalogStatus) -> Self {
        Self {
            packages: Vec::new(),
            status,
            distro: None,
            gaps: Vec::new(),
            stop: false,
        }
    }
}

/// Catalogs one extracted tree.
///
/// `tree_root` is the tree on disk; `map` is its file map, with the paths the runtime sees,
/// sorted by path; `prefix` is where the tree sits in the runtime filesystem (empty for an
/// image, `/var/task` for a Lambda package, `/opt` for a layer). The cataloger sets every
/// entry's ownership in `map` as the result's status requires: on every
/// entry when cataloged, on none otherwise. It never fails the caller: a failure is the
/// result's status.
pub trait PackageCataloger: Send + Sync + fmt::Debug {
    fn catalog(
        &self,
        tree_root: &Path,
        prefix: &[u8],
        map: &mut FileMap,
        mode: CatalogMode,
    ) -> CatalogResult;

    /// The SHA-256 (lowercase hex) of the program that cataloged, once at least one of its
    /// runs started; `None` until then.
    fn ran_sha256(&self) -> Option<String> {
        None
    }

    /// Nothing more will be cataloged in this run: release what the cataloger holds on disk.
    fn finish(&self) {}
}

/// What a collection catalogs packages with.
#[derive(Debug, Clone)]
pub enum Catalog {
    /// Every extracted artifact, with this.
    With(Arc<dyn PackageCataloger>),
    /// Nothing, for this reason (a `not cataloged: ...` sentence, as each artifact's status
    /// gives it).
    Off(String),
}

/// Why nothing is cataloged when no cataloger was given.
pub const NO_CATALOGER: &str = "not cataloged: no package cataloger was configured";
/// Why nothing is cataloged with `collect --no-catalog`.
pub const CATALOG_OFF: &str = "not cataloged: cataloging is off (--no-catalog)";

impl Default for Catalog {
    fn default() -> Self {
        Self::Off(NO_CATALOGER.to_owned())
    }
}

/// Karst's contained Syft build, as a [`PackageCataloger`]. The binary is located when this is
/// made; it is copied, hashed and checked on the first artifact, and released by
/// [`PackageCataloger::finish`].
#[derive(Debug)]
pub struct SyftCataloger {
    state: Mutex<State>,
    sha256: [u8; 32],
    /// Whether a run of it started.
    ran: AtomicBool,
}

#[derive(Debug)]
enum State {
    /// Not installed yet: the binary and the work root.
    Waiting(SyftBinary, PathBuf),
    Ready(Cataloger),
    /// Stopped for the rest of the run, for this reason.
    Stopped(Failure),
    Finished,
}

/// Why nothing more is cataloged once [`PackageCataloger::finish`] ran.
const FINISHED: &str = "not cataloged: the run's cataloging had finished";

impl SyftCataloger {
    /// `binary`, installed under `<work_root>/catalog/` on first use.
    pub fn new(binary: SyftBinary, work_root: PathBuf) -> Self {
        Self {
            sha256: binary.sha256,
            state: Mutex::new(State::Waiting(binary, work_root)),
            ran: AtomicBool::new(false),
        }
    }

    /// The result that stops the run's cataloging, for `reason`.
    fn stopped(reason: &str) -> CatalogResult {
        CatalogResult {
            stop: true,
            ..CatalogResult::none(CatalogStatus::NotCataloged {
                reason: reason.to_owned(),
            })
        }
    }

    /// Runs Syft on the tree, installing it first if this is the first run; or why the run's
    /// cataloging has stopped.
    fn run(&self, tree_root: &Path, mode: CatalogMode) -> Result<CatalogOutcome, &'static str> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        *state = match std::mem::replace(&mut *state, State::Finished) {
            State::Waiting(binary, work_root) => {
                let runner = Cataloger::new(binary, work_root, None);
                match runner.ready() {
                    Ok(()) => State::Ready(runner),
                    Err(failure) => State::Stopped(failure),
                }
            }
            other @ (State::Ready(_) | State::Stopped(_) | State::Finished) => other,
        };
        let outcome = match &*state {
            State::Ready(runner) => runner.catalog(tree_root, mode),
            State::Stopped(failure) => return Err(failure.reason()),
            State::Waiting(..) | State::Finished => return Err(FINISHED),
        };
        match outcome {
            // The environment's failure: every later run would fail alike, so the run's
            // cataloging stops here (and the copy of karst-syft goes with the runner).
            CatalogOutcome::Failed(failure) if failure.is_permanent() => {
                *state = State::Stopped(failure);
                Err(failure.reason())
            }
            outcome @ (CatalogOutcome::Ok(_) | CatalogOutcome::Failed(_)) => Ok(outcome),
        }
    }
}

impl PackageCataloger for SyftCataloger {
    fn catalog(
        &self,
        tree_root: &Path,
        prefix: &[u8],
        map: &mut FileMap,
        mode: CatalogMode,
    ) -> CatalogResult {
        let outcome = match self.run(tree_root, mode) {
            Ok(outcome) => outcome,
            Err(reason) => return Self::stopped(reason),
        };
        let mut cataloged = match outcome {
            CatalogOutcome::Ok(output) => {
                self.ran.store(true, Ordering::Relaxed);
                match output.parse() {
                    // Karst's own reader adds the SQLite RPM databases' packages to the
                    // document, and its pip `--target` check the `contains` Syft couldn't give;
                    // both read the tree while the document is held. The document is dropped
                    // before the detectors read the tree and ownership is written.
                    Ok(mut doc) => {
                        read_rpm_databases(tree_root, map, prefix, &mut doc);
                        pip_target::claim(tree_root, map, prefix, &mut doc);
                        map_catalog(&doc, map, prefix)
                    }
                    Err(failure) => failure.cataloged(),
                }
            }
            CatalogOutcome::Failed(failure) => {
                // `failed` means Syft ran and failed; `not-cataloged`, that it never started.
                if matches!(failure.status(), CatalogStatus::Failed { .. }) {
                    self.ran.store(true, Ordering::Relaxed);
                }
                failure.cataloged()
            }
        };
        detect(tree_root, map, prefix, mode, &mut cataloged);
        apply(map, &mut cataloged);
        let Cataloged {
            packages,
            status,
            gaps,
            distro,
            ..
        } = cataloged;
        CatalogResult {
            packages,
            status,
            distro,
            gaps,
            stop: false,
        }
    }

    fn ran_sha256(&self) -> Option<String> {
        self.ran
            .load(Ordering::Relaxed)
            .then(|| crate::Sha256Digest::new(self.sha256).hex())
    }

    fn finish(&self) {
        // Dropping the runner removes its copy of karst-syft.
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = State::Finished;
    }
}

/// The catalog a `collect` runs with: `--no-catalog` turns it off; otherwise `karst-syft` at
/// `syft` (`--syft`), else at `KARST_SYFT` or beside `karst`, located now so a missing one is
/// said once, and installed under `work_root` only when the first artifact is cataloged.
pub fn choose_catalog(no_catalog: bool, syft: Option<&Path>, work_root: &Path) -> Catalog {
    if no_catalog {
        return Catalog::Off(CATALOG_OFF.to_owned());
    }
    let binary = match syft {
        Some(path) => SyftBinary::at(path),
        None => SyftBinary::locate(),
    };
    match binary {
        Ok(binary) => Catalog::With(Arc::new(SyftCataloger::new(binary, work_root.to_owned()))),
        Err(failure) => Catalog::Off(failure.reason().to_owned()),
    }
}
