//! From a syft-json document and an artifact's file map to the store's catalog: packages, each
//! file's ownership, and how complete the catalog is.
//!
//! Nothing here opens a file: Syft's paths are only looked up in the map.
//!
//! **Paths.** Syft reports `/` plus the path relative to the tree it scanned. The file-map path
//! is `prefix` plus that (`/var/task` or `/opt` for a Lambda package or layer, empty for an
//! image). A path that isn't absolute and normalized is refused; one the map doesn't hold is
//! dropped and counted; one that is a directory of the map (RPM lists its directories) is
//! skipped.
//!
//! **Ownership**. Owners are installed packages only, and never one whose origin
//! is `Binary`:
//! - (a) the files a package `contains` (Syft's `artifactRelationships`, package to `files[]`,
//!   and those Karst adds: its SQLite RPM reader's, and the files pip `--target` put beside the
//!   packages whose content is their RECORD's, [`super::pip_target`]);
//! - (b) a location, when exactly one installed package claims it: a shared database, a Go
//!   binary with several modules or a fat jar gets no owner from its claims.
//!
//! Rule (b) needs every claimant. When any package record was left out (a cap, the parse
//! budget, a location past a record's cap, a refused path), a location that looks
//! single-claimed may not be, so rule (b) grants nothing and only `contains` gives owners; the
//! catalog is incomplete then anyway.
//!
//! Package-manager state gets no owners. Every entry of a cataloged map gets ownership
//! ([`apply`]); an unowned one is flagged as the store's [`package_dir_flag`] says.
//!
//! **Layers** (images). A package's layers are those that last wrote its owned
//! files and its locations, except a location several packages claim whose last writer may not
//! be the layer that added this one: a shared database (dpkg `status`). A location shared only
//! by packages found in the file itself (a binary's modules, a jar's packages) still counts:
//! that file was written once with all of them. One layer is the package's; several are
//! ambiguous; none is unknown.
//!
//! **Incomplete or a gap.** Every reason the catalog is incomplete is also an `artifact` gap;
//! [`Cataloged::gaps`] holds the gaps that don't make it incomplete. The test is whether a map
//! file may now read as unowned, or a package be missing, when it shouldn't:
//! - incomplete: a partial map; packages left out (caps, the parse budget, Syft listing too
//!   many); rule (b) off; unknowns on a package database or installed metadata, on a path the
//!   map doesn't hold, or from a cataloger's failure; a SQLite RPM database Karst's own reader
//!   didn't read (Syft's own unknown, one reason shared with the tree detector), and what that
//!   reader reports ([`super::detect::read_rpm_databases`]); an installed package whose
//!   cataloger lists files but which `contains` none (Syft drops the list on a lookup error); a
//!   file an installed, non-binary package claims or contains that the map doesn't hold (on a
//!   complete map the path didn't survive the trip through Syft, for example a name that isn't
//!   UTF-8, so the real file lost its owner); a `contains` that names no file; paths that aren't
//!   normalized; `files[]` or relationships left out;
//! - gap only: a file with more than [`MAX_OWNERS`] owners (it stays owned, and every package
//!   stays in `packages()`); a package with more than [`MAX_PACKAGE_LOCATIONS`] locations
//!   (ownership was computed from all of them); a declared or binary package's location missing
//!   from the map (it gives no ownership anyway); a source package or distribution over its
//!   caps.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use karst_base::artifact::{
    CatalogStatus, Distro, FileEntry, FileSource, FilesStatus, MAX_AMBIGUOUS_LAYERS,
    MAX_CATALOG_REASON_BYTES, MAX_CATALOG_REASONS, MAX_OWNERS, MAX_PACKAGE_LOCATIONS,
    MAX_PACKAGE_VERSION_BYTES, Ownership, Package, PackageLayer, PackageLocation, SourcePackage,
    is_normalized_path, is_package_manager_state, package_dir_flag,
};
use karst_base::package::{Ecosystem, Evidence, Origin};

use super::detect::{SQLITE_RPM_REASON, is_rpm_database};
use super::syftjson::{
    Artifact, Lenient, MAX_ARTIFACTS, MAX_FILES, MAX_LOCATIONS, MAX_RELATIONSHIPS, SyftDoc,
    Unknowns,
};
use super::{evidence, ids};
use crate::extract::FileMap;

/// The reason a catalog of a partial file map is incomplete.
pub const PARTIAL_MAP_REASON: &str = "the file map is partial, so packages may be missing";

/// File path to its owners, as sorted indices into [`Cataloged::packages`].
type Owners = BTreeMap<Vec<u8>, Vec<u32>>;
/// Merged package index to the diff IDs of the layers that wrote its files.
type Layers = BTreeMap<usize, BTreeSet<String>>;
/// An `artifact` gap a catalog reports without being incomplete: what happened, and what it
/// costs. The effect travels with the detail, so a new kind of gap can't fall back to another's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogGap {
    pub detail: String,
    pub effect: &'static str,
}

/// What [`map_catalog`] makes of one artifact's catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cataloged {
    /// Sorted and unique by (`id`, `evidence`), as the store keeps them.
    pub packages: Vec<Package>,
    /// The owned files: path to its owners, at most [`MAX_OWNERS`], as indices into
    /// `packages` (so sorted by ID). A map entry not listed is unowned. Owner IDs become
    /// strings only in [`apply`], under [`MAX_OWNER_TEXT_BYTES`].
    pub owners: Owners,
    pub status: CatalogStatus,
    /// `artifact` gaps that don't make the catalog incomplete (the status's reasons are gaps
    /// too).
    pub gaps: Vec<CatalogGap>,
    pub distro: Option<Distro>,
    /// What Syft said of the distribution's ID, before `distro` drops one over its caps: the
    /// tree detector tells "none reported" from "dropped" (`catalog::detect`).
    pub reported_distro: ReportedDistro,
    /// Every map path any parsed package record lists as a location, before the store's
    /// per-package cap ([`MAX_PACKAGE_LOCATIONS`]): what the tree detector counts as claimed.
    pub claimed: BTreeSet<Vec<u8>>,
    /// The map paths of the SQLite RPM databases Karst's own reader dealt with, read or not
    /// (its reasons are in `status`): the tree detector leaves them alone.
    pub sqlite_rpm: BTreeSet<Vec<u8>>,
}

/// The distribution ID Syft reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ReportedDistro {
    /// None, or an empty ID.
    #[default]
    None,
    /// This ID, within its cap; the version may still have been over its own.
    Id(String),
    /// An ID over its cap.
    OverCap,
}

impl Cataloged {
    pub(crate) fn not_cataloged(status: CatalogStatus) -> Self {
        Self {
            packages: Vec::new(),
            owners: BTreeMap::new(),
            status,
            gaps: Vec::new(),
            distro: None,
            reported_distro: ReportedDistro::None,
            claimed: BTreeSet::new(),
            sqlite_rpm: BTreeSet::new(),
        }
    }

    /// Marks the catalog incomplete for `reason`: the hook for detectors that look at the tree
    /// itself (a SQLite RPM database, a UPX-packed binary, no distribution, unclaimed
    /// archives). Does nothing to a catalog that didn't run. The reason should be a fixed
    /// message: it is cut at the store's [`MAX_CATALOG_REASON_BYTES`], and past
    /// [`MAX_CATALOG_REASONS`] reasons it is dropped (the catalog stays incomplete).
    pub fn add_incomplete(&mut self, reason: &str) {
        let reason = &reason[..reason.floor_char_boundary(MAX_CATALOG_REASON_BYTES)];
        if reason.is_empty() {
            return;
        }
        match &mut self.status {
            CatalogStatus::Incomplete { reasons } => {
                if reasons.len() < MAX_CATALOG_REASONS && !reasons.iter().any(|r| r == reason) {
                    reasons.push(reason.to_owned());
                }
            }
            CatalogStatus::Complete => {
                self.status = CatalogStatus::Incomplete {
                    reasons: vec![reason.to_owned()],
                };
            }
            CatalogStatus::NotCataloged { .. } | CatalogStatus::Failed { .. } => {}
        }
    }
}

/// Maps Syft's catalog of the tree behind `map` onto it. `map.files` must be sorted by path, as
/// extraction leaves them. `prefix` is where the tree sits in the runtime filesystem: empty for
/// an image (each package's layer then comes from its files' diff IDs), `/var/task` or `/opt`
/// for a Lambda package or layer (every package's layer is the artifact).
pub fn map_catalog(doc: &SyftDoc, map: &FileMap, prefix: &[u8]) -> Cataloged {
    if let Some(status) = unmappable(map) {
        return Cataloged::not_cataloged(status);
    }
    let mut tree = Tree {
        files: &map.files,
        prefix,
        scratch: Vec::new(),
    };
    let mut n = Counts {
        over_budget: doc.over_budget,
        dropped_packages: doc.artifacts.dropped,
        dropped_files: doc.files.dropped,
        dropped_relationships: doc.artifact_relationships.dropped,
        ..Counts::default()
    };
    let mut gaps = Vec::new();
    let distro = distro(doc, &mut gaps);
    let reported_distro = reported_distro(doc);

    let mut merging = Merging::default();
    for artifact in &doc.artifacts.items {
        merging.add(artifact, &mut tree, &mut n);
    }
    let contained = contained(doc, &mut tree, &merging, &mut n);
    let with_unknowns = unknowns(doc, &mut tree, &mut n);
    let (owned, layers) = ownership(&tree, &merging, contained, n.claims_known(), &with_unknowns);
    let claimed = merging
        .claims
        .keys()
        .filter_map(|&at| tree.entry(at).map(|e| e.path.clone()))
        .collect();
    let (packages, position) = merging.finish(&tree, &layers, &mut n);
    let mut owners = Owners::new();
    for (path, merged) in owned {
        let mut indices: Vec<u32> = merged
            .iter()
            .filter_map(|m| position.get(*m).copied().flatten())
            .collect();
        indices.sort_unstable();
        indices.dedup();
        if indices.len() > MAX_OWNERS {
            n.capped_owners += 1;
            indices.truncate(MAX_OWNERS);
        }
        owners.insert(path, indices);
    }

    let mut cataloged = Cataloged {
        packages,
        owners,
        status: CatalogStatus::Complete,
        gaps,
        distro,
        reported_distro,
        claimed,
        sqlite_rpm: doc.sqlite_rpm.handled.clone(),
    };
    if let FilesStatus::Partial { .. } = map.status {
        cataloged.add_incomplete(PARTIAL_MAP_REASON);
    }
    n.report(&mut cataloged);
    for reason in &doc.sqlite_rpm.reasons {
        cataloged.add_incomplete(reason);
    }
    cataloged
}

/// Why `map` can't be mapped onto: unavailable (not cataloged), or not sorted by path (failed).
/// `None` when it can. Shared by [`map_catalog`] and the work done before it
/// (`super::detect::read_rpm_databases`).
pub(crate) fn unmappable(map: &FileMap) -> Option<CatalogStatus> {
    if matches!(map.status, FilesStatus::Unavailable { .. }) {
        return Some(CatalogStatus::NotCataloged {
            reason: "the file map is unavailable".to_owned(),
        });
    }
    map.files
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.path >= b.path))
        .then(|| CatalogStatus::Failed {
            reason: "the file map is not sorted by path".to_owned(),
        })
}

/// The most owner-ID text [`apply`] writes into one file map: every owner ID string of every
/// file, each charged [`OWNER_STRING_BYTES`] beyond its bytes.
///
/// 256 MiB is far above any honest catalog: 100,000 owned files with one or two owners whose
/// IDs (purls) run to 100 bytes take about 25 MiB. It is what a hostile catalog can make Karst
/// hold (64 owners with 2,048-byte IDs on every file would otherwise reach gigabytes). Beside
/// the parse's own bound (about 1 GiB with `Vec` slack), one artifact's catalog
/// stays near 1.25 GiB on the 8 GB machines Karst targets.
pub const MAX_OWNER_TEXT_BYTES: usize = 256 * 1024 * 1024;

/// What each owner string costs beyond its bytes: its `String` and an allocation's overhead.
pub const OWNER_STRING_BYTES: usize = std::mem::size_of::<String>() + 16;

/// Sets every entry's ownership from `cataloged`, or clears it when the catalog didn't run.
/// Owner IDs are written once, straight into the map, under [`MAX_OWNER_TEXT_BYTES`]; past it,
/// the remaining files get no owners (with their package-directory flag, as the store
/// requires), and the catalog is marked incomplete.
pub fn apply(map: &mut FileMap, cataloged: &mut Cataloged) {
    apply_within(map, cataloged, MAX_OWNER_TEXT_BYTES);
}

/// As [`apply`], with another owner-text budget.
pub(crate) fn apply_within(map: &mut FileMap, cataloged: &mut Cataloged, budget: usize) {
    let ran = cataloged.status.cataloged();
    let mut left = budget;
    let mut cut = 0usize;
    for file in &mut map.files {
        if !ran {
            file.ownership = None;
            continue;
        }
        let ids: Vec<&str> = cataloged
            .owners
            .get(&file.path)
            .map(|owners| {
                owners
                    .iter()
                    .filter_map(|&i| usize::try_from(i).ok())
                    .filter_map(|i| cataloged.packages.get(i))
                    .map(|p| p.id.as_str())
                    .collect()
            })
            .unwrap_or_default();
        let cost = ids.iter().fold(0usize, |sum, id| {
            sum.saturating_add(id.len() + OWNER_STRING_BYTES)
        });
        let granted = !ids.is_empty() && cost <= left;
        if granted {
            left -= cost;
        } else if !ids.is_empty() {
            cut += 1;
            // Past the budget, every later owned file is cut too: no smaller one sneaks in.
            left = 0;
        }
        file.ownership = Some(if granted {
            Ownership {
                owners: ids.into_iter().map(str::to_owned).collect(),
                under_package_dir: false,
            }
        } else {
            Ownership {
                owners: Vec::new(),
                under_package_dir: package_dir_flag(&file.path),
            }
        });
    }
    if cut > 0 {
        cataloged.add_incomplete(&format!(
            "ownership cut short: owner IDs past {budget} bytes; owned files left unowned: {cut}"
        ));
    }
}

// ---- paths ---------------------------------------------------------------------------------------

/// Where a Syft path lands in the map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolved {
    /// The map entry at this index.
    File(usize),
    /// A directory the map implies.
    Dir,
    /// Not in the map (or over the path cap).
    Missing,
    /// Not absolute and normalized.
    Refused,
}

struct Tree<'a> {
    files: &'a [FileEntry],
    prefix: &'a [u8],
    /// Reused for every lookup.
    scratch: Vec<u8>,
}

impl Tree<'_> {
    fn resolve(&mut self, syft_path: Option<&str>) -> Resolved {
        let Some(syft_path) = syft_path else {
            return Resolved::Missing;
        };
        let path = syft_path.as_bytes();
        // Syft's JSON encoder writes each invalid UTF-8 byte as U+FFFD, while the map keeps the
        // raw bytes: a path holding U+FFFD may name either, so it names neither.
        if !is_normalized_path(path) || syft_path.contains(char::REPLACEMENT_CHARACTER) {
            return Resolved::Refused;
        }
        let full = &mut self.scratch;
        full.clear();
        full.extend_from_slice(self.prefix);
        full.extend_from_slice(path);
        if let Ok(at) = self
            .files
            .binary_search_by(|f| f.path.as_slice().cmp(full.as_slice()))
        {
            return Resolved::File(at);
        }
        full.push(b'/');
        let at = self.files.partition_point(|f| f.path < *full);
        if self.files.get(at).is_some_and(|f| f.path.starts_with(full)) {
            Resolved::Dir
        } else {
            Resolved::Missing
        }
    }

    fn entry(&self, at: usize) -> Option<&FileEntry> {
        self.files.get(at)
    }
}

/// Whether an unknown on this Syft path (relative to the scanned root, normalized) means a
/// package database or installed metadata couldn't be read. Patterns follow the installed
/// catalogers' globs in Syft v1.55.0; where unsure they match more, not less.
fn is_catalog_path(path: &str) -> bool {
    const DATABASES: &[&str] = &[
        "/var/lib/dpkg/status",
        "/lib/apk/db/installed",
        "/var/lib/rpm/Packages",
        "/var/lib/rpm/Packages.db",
        "/var/lib/rpm/rpmdb.sqlite",
        "/usr/lib/sysimage/rpm/Packages",
        "/usr/lib/sysimage/rpm/Packages.db",
        "/usr/lib/sysimage/rpm/rpmdb.sqlite",
        "/usr/share/rpm/Packages",
        "/usr/share/rpm/Packages.db",
        "/usr/share/rpm/rpmdb.sqlite",
        "/usr/share/snappy/dpkg.yaml",
    ];
    /// Directories whose files, `depth` components down, are package records.
    const RECORD_DIRS: &[(&str, usize)] = &[
        ("/var/lib/dpkg/status.d/", 1),
        ("/var/lib/dpkg/info/", 1),
        ("/var/lib/pacman/local/", 2),
        ("/var/db/pkg/", 3),
        ("/nix/", usize::MAX),
    ];
    /// Java archives, whatever the cataloger made of them.
    const ARCHIVES: &[&str] = &[
        ".jar", ".war", ".ear", ".jpi", ".hpi", ".par", ".sar", ".nar", ".kar", ".rar",
    ];
    if DATABASES.contains(&path) {
        return true;
    }
    if RECORD_DIRS.iter().any(|(dir, depth)| {
        path.strip_prefix(dir)
            .is_some_and(|rest| rest.split('/').count() <= *depth)
    }) {
        return true;
    }
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    let Some((name, dirs)) = parts.split_last() else {
        return false;
    };
    let parent = dirs.last().copied().unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    ARCHIVES.iter().any(|ext| lower.ends_with(ext))
        // Python, dpkg-installed or not.
        || (parent.ends_with(".dist-info") && matches!(*name, "METADATA" | "RECORD"))
        || parent.ends_with(".egg-info")
        || name.ends_with(".egg-info")
        || (parent == "conda-meta" && name.ends_with(".json"))
        || (*name == "package.json" && dirs.contains(&"node_modules"))
        || (parent == "specifications" && name.ends_with(".gemspec"))
        || (*name == "installed.json" && parent == "composer")
        || *name == "DESCRIPTION"
        || name.ends_with(".rockspec")
        || *name == "conaninfo.txt"
        || (dirs.contains(&"Cellar") && (*name == "INSTALL_RECEIPT.json" || parent == ".brew"))
        || (matches!(parent, "meta" | "snap")
            && matches!(*name, "snap.yaml" | "manifest.yaml" | "snapcraft.yaml"))
        || name.ends_with(".deps.json")
        || matches!(*name, ".packlist" | "perllocal.pod")
        || (*name == "install.json" && dirs.contains(&".meta"))
        || *name == "release"
}

// ---- packages ------------------------------------------------------------------------------------

/// What [`map_catalog`] counts on its way: each becomes a reason or a gap.
#[derive(Debug, Default)]
struct Counts {
    over_budget: bool,
    over_cap_packages: usize,
    dropped_packages: usize,
    dropped_locations: usize,
    unknowns_on_catalog_paths: usize,
    /// Syft's own unknown for a SQLite RPM database (the same reason as the tree detector's).
    sqlite_rpm_databases: usize,
    unknowns_outside_the_map: usize,
    failed_unknowns: usize,
    /// Files whose unknowns only a lock-file or manifest cataloger gave, and the first one's
    /// path as the artifact names it: a gap, not a reason, since the installed inventory
    /// doesn't depend on them.
    declared_unknowns: Option<(usize, String)>,
    missing_file_lists: usize,
    lost_claims: usize,
    refused_paths: usize,
    refused_locations: usize,
    dropped_files: usize,
    dropped_relationships: usize,
    capped_owners: usize,
    capped_locations: usize,
    unclaimed_locations: usize,
    over_cap_sources: usize,
    over_cap_layers: usize,
}

impl Counts {
    /// Whether every package record's claims are known: rule (b) and shared-location layers
    /// need them all.
    fn claims_known(&self) -> bool {
        !self.over_budget
            && self.over_cap_packages == 0
            && self.dropped_packages == 0
            && self.dropped_locations == 0
            && self.refused_locations == 0
            // A dropped files[] record may have carried an unknown that would have blocked
            // rule (b) on its file; once one is lost, no single claim can be trusted.
            && self.dropped_files == 0
    }

    fn report(&self, cataloged: &mut Cataloged) {
        let incomplete = [
            (
                self.over_cap_packages,
                "packages left out: a field or the ID is over its cap".to_owned(),
            ),
            (
                self.dropped_packages,
                format!("packages left out: past {MAX_ARTIFACTS} or the parse budget"),
            ),
            (
                self.dropped_locations,
                format!("package locations left out: past {MAX_LOCATIONS} in one package"),
            ),
            (
                usize::from(!self.claims_known()),
                "single-claim ownership is off because package records were left out".to_owned(),
            ),
            (
                self.unknowns_on_catalog_paths,
                "unknowns on package-database or installed-metadata paths".to_owned(),
            ),
            (
                self.unknowns_outside_the_map,
                "unknowns on paths the file map doesn't hold".to_owned(),
            ),
            (
                self.failed_unknowns,
                "files a cataloger failed to read".to_owned(),
            ),
            (
                self.missing_file_lists,
                "installed packages whose file list is missing".to_owned(),
            ),
            (
                self.lost_claims,
                "files an installed package claims that the file map doesn't hold".to_owned(),
            ),
            (
                self.refused_paths,
                "paths from Syft that aren't absolute and normalized".to_owned(),
            ),
            (
                self.dropped_files,
                format!("files left out: past {MAX_FILES} or the parse budget"),
            ),
            (
                self.dropped_relationships,
                format!("relationships left out: past {MAX_RELATIONSHIPS} or the parse budget"),
            ),
            (
                usize::from(self.over_budget),
                "the parse budget ran out".to_owned(),
            ),
        ];
        for (count, what) in incomplete {
            if count > 0 {
                cataloged.add_incomplete(&format!("{what}: {count}"));
            }
        }
        // No count: the detector adds the same reason from the file's header, and the two
        // must collapse into one.
        if self.sqlite_rpm_databases > 0 {
            cataloged.add_incomplete(SQLITE_RPM_REASON);
        }
        let gaps = [
            (
                self.capped_owners,
                format!(
                    "files with more than {MAX_OWNERS} owners; the first {MAX_OWNERS} are kept"
                ),
                "those files list only some of their owners: a package missing from the list \
                 still owns them",
            ),
            (
                self.capped_locations,
                format!(
                    "packages with more than {MAX_PACKAGE_LOCATIONS} locations; the first \
                     {MAX_PACKAGE_LOCATIONS} are kept"
                ),
                "those packages list only some of their locations; which files they own is \
                 unaffected",
            ),
            (
                self.unclaimed_locations,
                "locations of declared or binary packages that the file map doesn't hold"
                    .to_owned(),
                "those locations are left off their packages; no file's ownership depends on them",
            ),
            (
                self.over_cap_sources,
                "source packages left out: over their caps".to_owned(),
                "those packages have no source package, so advisories that name the source \
                 package may not match them",
            ),
            (
                self.over_cap_layers,
                format!(
                    "packages that more than {MAX_AMBIGUOUS_LAYERS} layers could have added; \
                     their layer is unknown"
                ),
                "those packages' layer is unknown, so which build step added them can't be said",
            ),
        ];
        for (count, what, effect) in gaps {
            if count > 0 {
                cataloged.gaps.push(CatalogGap {
                    detail: format!("{what}: {count}"),
                    effect,
                });
            }
        }
        if let Some((count, first)) = &self.declared_unknowns {
            cataloged.gaps.push(CatalogGap {
                detail: format!(
                    "lock files or manifests a cataloger couldn't fully read: {count}, first \
                     {first}"
                ),
                effect: DECLARED_UNKNOWN_EFFECT,
            });
        }
    }
}

/// What a lock file or manifest Karst couldn't fully read costs.
pub const DECLARED_UNKNOWN_EFFECT: &str = "a package it declares may be missing from the \
     catalog's declared packages; installed packages are unaffected";

/// The most of a path a gap quotes, in bytes: a hostile tree's paths can be long.
const MAX_GAP_PATH: usize = 256;

/// `prefix` then `path` (the tree's place in the runtime filesystem, as everything else Karst
/// shows names a file), cut at a character boundary past [`MAX_GAP_PATH`] bytes with `…` to
/// say so.
fn gap_path(prefix: &[u8], path: Option<&str>) -> String {
    let full = format!("{}{}", String::from_utf8_lossy(prefix), path.unwrap_or(""));
    if full.len() <= MAX_GAP_PATH {
        return full;
    }
    format!("{}…", &full[..full.floor_char_boundary(MAX_GAP_PATH)])
}

/// One package record's fields, before merging.
#[derive(Debug, Clone)]
struct Fields {
    origin: Origin,
    found_by: String,
    name: String,
    version: String,
    ecosystem: Ecosystem,
    purl: Option<String>,
    source: Option<SourcePackage>,
}

impl Fields {
    /// Whether these fields beat `other` for a merged package: the lowest wins, so a
    /// non-binary record's origin beats a binary one's and the result doesn't depend on Syft's
    /// order.
    fn beats(&self, other: &Self) -> bool {
        fn source(f: &Fields) -> Option<(&str, &str)> {
            f.source
                .as_ref()
                .map(|s| (s.name.as_str(), s.version.as_str()))
        }
        self.origin
            .cmp(&other.origin)
            .then_with(|| self.found_by.cmp(&other.found_by))
            .then_with(|| self.name.cmp(&other.name))
            .then_with(|| self.version.cmp(&other.version))
            .then_with(|| self.ecosystem.cmp(&other.ecosystem))
            .then_with(|| self.purl.cmp(&other.purl))
            .then_with(|| source(self).cmp(&source(other)))
            .is_lt()
    }
}

/// The records of one (ID, evidence).
#[derive(Debug)]
struct Merged {
    id: String,
    evidence: Evidence,
    fields: Fields,
    /// Map indices of its locations.
    locations: BTreeSet<usize>,
}

/// A Syft package ID's record: its merged package, and what it may do.
#[derive(Debug, Clone, Copy)]
struct Record {
    merged: usize,
    installed: bool,
    binary: bool,
    /// Its cataloger lists the files it installed.
    lists_files: bool,
}

/// One package's claims on a file, over all its records.
#[derive(Debug, Clone, Copy)]
struct Claim {
    /// An installed record claims it.
    installed: bool,
    /// An installed, non-binary record claims it: rule (b) may make it the owner.
    owning: bool,
    /// Every record claiming it was found in the file itself (a binary's module, a jar's
    /// package), so the file's layer added the package.
    holds: bool,
}

#[derive(Debug, Default)]
struct Merging {
    merged: Vec<Merged>,
    by_key: BTreeMap<(String, Evidence), usize>,
    /// Syft ID to its record; `None` when two artifacts share the ID.
    by_syft_id: HashMap<String, Option<Record>>,
    /// Map index to the packages (any evidence) that list it as a location.
    claims: BTreeMap<usize, BTreeMap<usize, Claim>>,
}

impl Merging {
    /// Adds one record. Its Syft ID is registered whether or not the record is kept, so a
    /// duplicate ID is ambiguous however valid either record is, and a `contains` from it
    /// grants nothing.
    fn add(&mut self, artifact: &Artifact, tree: &mut Tree<'_>, n: &mut Counts) {
        let record = self.merge(artifact, tree, n);
        if let Some(syft_id) = artifact.id.get() {
            self.by_syft_id
                .entry(syft_id.to_owned())
                .and_modify(|r| *r = None)
                .or_insert(record);
        }
    }

    /// Merges one record into its package: `None` when it is left out.
    fn merge(
        &mut self,
        artifact: &Artifact,
        tree: &mut Tree<'_>,
        n: &mut Counts,
    ) -> Option<Record> {
        let (Some(_), Some(name), Some(version), Some(kind), Some(found_by)) = (
            artifact.id.get(),
            artifact.name.get(),
            artifact.version.get(),
            artifact.kind.get(),
            artifact.found_by.get(),
        ) else {
            n.over_cap_packages += 1;
            return None;
        };
        let purl = artifact.purl.as_ref().and_then(|p| p.get());
        let Some(id) = ids::package_id(purl, kind, name, version) else {
            n.over_cap_packages += 1;
            return None;
        };
        let (evidence, origin) = evidence::classify(found_by);
        let fields = Fields {
            origin,
            found_by: found_by.to_owned(),
            name: name.to_owned(),
            version: version.to_owned(),
            ecosystem: ids::ecosystem(kind),
            purl: purl.filter(|p| ids::valid_purl(p)).map(str::to_owned),
            source: source_package(artifact, kind, name, version, n),
        };
        let next = self.merged.len();
        let at = *self.by_key.entry((id.clone(), evidence)).or_insert(next);
        if at == next {
            self.merged.push(Merged {
                id,
                evidence,
                fields,
                locations: BTreeSet::new(),
            });
        } else if let Some(m) = self.merged.get_mut(at)
            && fields.beats(&m.fields)
        {
            m.fields = fields;
        }

        let installed = evidence == Evidence::Installed;
        let binary = origin == Origin::Binary;
        let holds = binary || found_by == evidence::JAVA_ARCHIVE;
        // A missing claim of an installed, non-binary package may leave a file unowned.
        let lost = |count: usize, n: &mut Counts| {
            if installed && !binary {
                n.lost_claims += count;
            } else {
                n.unclaimed_locations += count;
            }
        };
        for location in &artifact.locations.items {
            match tree.resolve(location.path.get()) {
                Resolved::File(file) => {
                    if let Some(m) = self.merged.get_mut(at) {
                        m.locations.insert(file);
                    }
                    let claim = self
                        .claims
                        .entry(file)
                        .or_default()
                        .entry(at)
                        .or_insert(Claim {
                            installed: false,
                            owning: false,
                            holds: true,
                        });
                    claim.installed |= installed;
                    claim.owning |= installed && !binary;
                    claim.holds &= holds;
                }
                Resolved::Dir => {}
                Resolved::Missing => lost(1, n),
                Resolved::Refused => {
                    n.refused_paths += 1;
                    n.refused_locations += 1;
                    lost(1, n);
                }
            }
        }
        n.dropped_locations += artifact.locations.dropped;
        lost(artifact.locations.dropped, n);
        Some(Record {
            merged: at,
            installed,
            binary,
            lists_files: installed && evidence::lists_files(found_by),
        })
    }

    /// The packages, sorted by (`id`, `evidence`), with their layers and locations.
    /// Also each merged package's index in the result.
    fn finish(
        self,
        tree: &Tree<'_>,
        layers: &Layers,
        n: &mut Counts,
    ) -> (Vec<Package>, Vec<Option<u32>>) {
        let mut merged: Vec<Option<Merged>> = self.merged.into_iter().map(Some).collect();
        let mut position = vec![None; merged.len()];
        let mut packages = Vec::with_capacity(merged.len());
        for at in self.by_key.into_values() {
            let Some(m) = merged.get_mut(at).and_then(Option::take) else {
                continue;
            };
            if let Some(slot) = position.get_mut(at) {
                *slot = u32::try_from(packages.len()).ok();
            }
            let layer = if tree.prefix.is_empty() {
                let found: Vec<String> = layers
                    .get(&at)
                    .map(|l| l.iter().cloned().collect())
                    .unwrap_or_default();
                match <[String; 1]>::try_from(found) {
                    Ok([one]) => PackageLayer::Layer(one),
                    Err(none) if none.is_empty() => PackageLayer::Unknown,
                    Err(many) if many.len() <= MAX_AMBIGUOUS_LAYERS => {
                        PackageLayer::Ambiguous(many)
                    }
                    Err(_) => {
                        n.over_cap_layers += 1;
                        PackageLayer::Unknown
                    }
                }
            } else {
                PackageLayer::Artifact
            };
            if m.locations.len() > MAX_PACKAGE_LOCATIONS {
                n.capped_locations += 1;
            }
            let locations = m
                .locations
                .iter()
                .take(MAX_PACKAGE_LOCATIONS)
                .filter_map(|&file| tree.entry(file))
                .map(|entry| PackageLocation {
                    path: entry.path.clone(),
                    nested: None,
                })
                .collect();
            let f = m.fields;
            packages.push(Package {
                id: m.id,
                ecosystem: f.ecosystem,
                name: f.name,
                version: f.version,
                purl: f.purl,
                evidence: m.evidence,
                origin: f.origin,
                found_by: f.found_by,
                source_package: f.source,
                layer,
                locations,
            });
        }
        (packages, position)
    }
}

/// The distribution's source package, for deb, RPM and apk packages, when it differs from the
/// package itself.
fn source_package(
    artifact: &Artifact,
    kind: &str,
    name: &str,
    version: &str,
    n: &mut Counts,
) -> Option<SourcePackage> {
    let meta = &artifact.metadata.0;
    let (source_name, source_version) = match kind {
        "deb" => {
            let source = text(&meta.source, n)?;
            // An empty or absent source version is the package's own.
            let source_version = match &meta.source_version.0 {
                Some(v) if v.get().is_none() => {
                    n.over_cap_sources += 1;
                    return None;
                }
                Some(v) => v.get().filter(|v| !v.is_empty()).unwrap_or(version),
                None => version,
            };
            (source, source_version.to_owned())
        }
        "rpm" => rpm_source(&text(&meta.source_rpm, n)?)?,
        "apk" => (text(&meta.origin_package, n)?, version.to_owned()),
        _ => return None,
    };
    if source_version.len() > MAX_PACKAGE_VERSION_BYTES {
        n.over_cap_sources += 1;
        return None;
    }
    (source_name != name || source_version != version).then_some(SourcePackage {
        name: source_name,
        version: source_version,
    })
}

/// A metadata string: `None` when absent, empty or not a string; over its cap, also counted.
fn text<const N: usize>(field: &Lenient<N>, n: &mut Counts) -> Option<String> {
    let value = field.0.as_ref()?;
    if value.get().is_none() {
        n.over_cap_sources += 1;
    }
    value.get().filter(|s| !s.is_empty()).map(str::to_owned)
}

/// `glibc-2.34-60.el9.src.rpm` is `(glibc, 2.34-60.el9)`.
fn rpm_source(file: &str) -> Option<(String, String)> {
    let stem = file
        .strip_suffix(".src.rpm")
        .or_else(|| file.strip_suffix(".nosrc.rpm"))?;
    let (rest, release) = stem.rsplit_once('-')?;
    let (name, version) = rest.rsplit_once('-')?;
    (!name.is_empty() && !version.is_empty() && !release.is_empty())
        .then(|| (name.to_owned(), format!("{version}-{release}")))
}

fn reported_distro(doc: &SyftDoc) -> ReportedDistro {
    match doc.distro.as_ref().and_then(|d| d.id.as_ref()) {
        None => ReportedDistro::None,
        Some(id) => match id.get() {
            None => ReportedDistro::OverCap,
            Some("") => ReportedDistro::None,
            Some(id) => ReportedDistro::Id(id.to_owned()),
        },
    }
}

fn distro(doc: &SyftDoc, gaps: &mut Vec<CatalogGap>) -> Option<Distro> {
    let d = doc.distro.as_ref()?;
    let over = d.id.as_ref().is_some_and(|i| i.get().is_none())
        || d.version_id.as_ref().is_some_and(|v| v.get().is_none());
    if over {
        gaps.push(CatalogGap {
            detail: "the distribution's ID or version is over its cap".to_owned(),
            effect: "its distribution is unknown, so advisory matching for its OS packages may \
                     be wrong",
        });
        return None;
    }
    let id =
        d.id.as_ref()
            .and_then(|i| i.get())
            .filter(|i| !i.is_empty())?;
    Some(Distro {
        id: id.to_owned(),
        version_id: d
            .version_id
            .as_ref()
            .and_then(|v| v.get())
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
    })
}

// ---- ownership -----------------------------------------------------------------------------------

/// Rule (a): map index to the installed, non-binary packages that `contains` it. Also counts
/// installed packages whose cataloger lists files but which contain none.
fn contained(
    doc: &SyftDoc,
    tree: &mut Tree<'_>,
    merging: &Merging,
    n: &mut Counts,
) -> BTreeMap<usize, BTreeSet<usize>> {
    // Syft file ID to where it lands; `None` when two entries share the ID.
    let mut files: HashMap<&str, Option<Resolved>> = HashMap::new();
    for file in &doc.files.items {
        // A record Karst made itself names its map entry exactly; Syft's name a path.
        let resolved = match file.map_index {
            Some(at) if tree.entry(at).is_some() => Resolved::File(at),
            _ => tree.resolve(file.location.path.get()),
        };
        if resolved == Resolved::Refused {
            n.refused_paths += 1;
        }
        if let Some(id) = file.id.get() {
            files
                .entry(id)
                .and_modify(|r| *r = None)
                .or_insert(Some(resolved));
        }
    }

    let mut with_contains: HashSet<&str> = HashSet::new();
    let mut owned: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for rel in &doc.artifact_relationships.items {
        match rel.kind.get() {
            Some("contains") => {}
            Some(_) => continue,
            None => {
                n.lost_claims += 1;
                continue;
            }
        }
        // A parent that isn't a package is the source, which `contains` every package.
        let Some((parent_id, parent)) = rel
            .parent
            .get()
            .and_then(|p| merging.by_syft_id.get_key_value(p))
        else {
            continue;
        };
        let Some(record) = parent else {
            n.lost_claims += 1;
            continue;
        };
        let child = rel.child.get();
        if child.is_some_and(|c| merging.by_syft_id.contains_key(c)) {
            continue;
        }
        with_contains.insert(parent_id.as_str());
        if !record.installed || record.binary {
            continue;
        }
        match child.and_then(|c| files.get(c)) {
            Some(Some(Resolved::File(file))) => {
                owned.entry(*file).or_default().insert(record.merged);
            }
            Some(Some(Resolved::Dir)) => {}
            Some(Some(Resolved::Missing | Resolved::Refused) | None) | None => n.lost_claims += 1,
        }
    }
    n.missing_file_lists = merging
        .by_syft_id
        .iter()
        .filter(|(id, record)| {
            record.is_some_and(|r| r.lists_files) && !with_contains.contains(id.as_str())
        })
        .count();
    owned
}

/// Classifies unknowns: on package databases and installed metadata, on paths the map doesn't
/// hold (the scratch directory, for one), or a cataloger's failure anywhere else. Their
/// messages are never kept. Returns the map entries that carry any unknown.
fn unknowns(doc: &SyftDoc, tree: &mut Tree<'_>, n: &mut Counts) -> BTreeSet<usize> {
    let mut with_unknowns = BTreeSet::new();
    for file in &doc.files.items {
        if file.unknowns == Unknowns::None {
            continue;
        }
        let path = file.location.path.get();
        let resolved = tree.resolve(path);
        if let Resolved::File(at) = resolved {
            with_unknowns.insert(at);
        }
        // A manifest's unknown is a gap wherever the file is, unless the path is installed
        // metadata: the installed inventory doesn't depend on it.
        if file.unknowns == Unknowns::Declared && !path.is_some_and(is_catalog_path) {
            match &mut n.declared_unknowns {
                Some((count, _)) => *count += 1,
                None => n.declared_unknowns = Some((1, gap_path(tree.prefix, path))),
            }
            continue;
        }
        match resolved {
            Resolved::Missing | Resolved::Refused => n.unknowns_outside_the_map += 1,
            Resolved::File(_) | Resolved::Dir => {
                let rpm_database = path
                    .and_then(|p| p.strip_prefix('/'))
                    .is_some_and(|p| is_rpm_database(p.as_bytes()));
                if file.unknowns == Unknowns::SqliteRpm && rpm_database {
                    n.sqlite_rpm_databases += 1;
                } else if path.is_some_and(is_catalog_path) {
                    n.unknowns_on_catalog_paths += 1;
                } else if matches!(file.unknowns, Unknowns::Failed | Unknowns::SqliteRpm) {
                    // The SQLite message away from an RPM database is a failure like any other.
                    n.failed_unknowns += 1;
                }
            }
        }
    }
    with_unknowns
}

/// Each owned file's path and owners (merged package indices), and each package's layers.
fn ownership(
    tree: &Tree<'_>,
    merging: &Merging,
    mut owned: BTreeMap<usize, BTreeSet<usize>>,
    known: bool,
    with_unknowns: &BTreeSet<usize>,
) -> (BTreeMap<Vec<u8>, BTreeSet<usize>>, Layers) {
    let mut layers = Layers::new();
    let mut add_layer = |file: usize, package: usize| {
        if let Some(FileSource::ImageLayer(diff_id)) = tree.entry(file).map(|e| &e.source) {
            layers.entry(package).or_default().insert(diff_id.clone());
        }
    };
    for (&file, claimants) in &merging.claims {
        let state = tree
            .entry(file)
            .is_some_and(|e| is_package_manager_state(&e.path));
        // Rule (b): one installed claimant, whose claim came from a non-binary record. Not on
        // a file with any unknown: the cataloger may have kept an outer package (a jar's) while
        // missing others inside it, so the one claimant seen may not be the only one. Syft's
        // two expected unknowns only mark files with no package, so refusing all of them costs
        // nothing and needs no message to be trusted.
        let mut installed = claimants.iter().filter(|(_, c)| c.installed);
        if let (true, Some((&package, claim)), None) = (known, installed.next(), installed.next())
            && claim.owning
            && !with_unknowns.contains(&file)
        {
            owned.entry(file).or_default().insert(package);
        }
        // Layers: a file only this package claims, or one every claimant was found in.
        let usable =
            (known && claimants.len() == 1) || (!state && claimants.values().all(|c| c.holds));
        if usable {
            for &package in claimants.keys() {
                add_layer(file, package);
            }
        }
    }
    let mut owners = BTreeMap::new();
    for (file, packages) in owned {
        let Some(entry) = tree.entry(file) else {
            continue;
        };
        if is_package_manager_state(&entry.path) {
            continue;
        }
        for &package in &packages {
            add_layer(file, package);
        }
        owners.insert(entry.path.clone(), packages);
    }
    (owners, layers)
}

#[cfg(test)]
mod claims_tests {
    use super::Counts;

    #[test]
    fn a_dropped_file_record_makes_claims_unknown() {
        assert!(Counts::default().claims_known());
        let dropped = Counts {
            dropped_files: 1,
            ..Counts::default()
        };
        assert!(!dropped.claims_known());
    }
}
