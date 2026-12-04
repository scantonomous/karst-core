//! Artifact contents: the file map, catalog and image configuration an artifact store keeps for one
//! artifact, the limits on each, and the rules for them. [`check_artifact`] applies every
//! per-record rule, the ones Karst's artifact stores apply to each record. A store also has limits
//! of its own, which this module doesn't know: the length of the ID it files the artifact under,
//! and how large one record may make its index.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use sha1::{Digest, Sha1};

use crate::Timestamp;
use crate::encoding::hex;
use crate::package::{Ecosystem, Evidence};

/// Why an artifact's record or packages break the contract: `artifact <label>: <rule>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactError(pub String);

impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArtifactError {}

fn invalid(artifact: &dyn fmt::Display, detail: &str) -> ArtifactError {
    ArtifactError(format!("artifact {artifact}: {detail}"))
}

/// Puts `record` and `packages` in the order every store keeps ([`normalize`]), then checks
/// every rule of the contract ([`check_record`]). `artifact` labels the errors: an artifact
/// store passes its ID, another caller whatever names the artifact to its user.
pub fn check_artifact(
    artifact: &dyn fmt::Display,
    record: &mut ArtifactRecord,
    packages: &mut [Package],
) -> Result<(), ArtifactError> {
    normalize(record, packages);
    check_record(artifact, record, packages)
}

/// A git blob ID in git's SHA-1 object format: SHA-1 of `blob <len>\0` followed by the
/// content. Repositories in the SHA-256 object format can't be matched in v1.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobId([u8; 20]);

impl BlobId {
    /// The blob ID git gives `content`.
    pub fn of_contents(content: &[u8]) -> Self {
        let mut hasher = Sha1::new();
        hasher.update(format!("blob {}\0", content.len()).as_bytes());
        hasher.update(content);
        Self(hasher.finalize().into())
    }

    /// A blob ID from its 20 raw bytes, for a caller that hashed `blob <len>\0` and the content
    /// as it streamed (extraction never holds a whole file in memory).
    pub const fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl fmt::Debug for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobId({self})")
    }
}

/// A blob ID that isn't 40 lowercase hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobIdError;

impl fmt::Display for BlobIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a git blob ID is 40 lowercase hexadecimal digits")
    }
}

impl std::error::Error for BlobIdError {}

impl FromStr for BlobId {
    type Err = BlobIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let digits = s.as_bytes();
        if digits.len() != 40 {
            return Err(BlobIdError);
        }
        let mut out = [0u8; 20];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
            *byte = (hex_value(high)? << 4) | hex_value(low)?;
        }
        Ok(Self(out))
    }
}

fn hex_value(digit: u8) -> Result<u8, BlobIdError> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(BlobIdError),
    }
}

/// What a file-map entry is. Directories are implied, never listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileKind {
    /// A regular file, with its git blob ID. `None` when the file was over a size cap and
    /// wasn't hashed, which makes the artifact's map [`FilesStatus::Partial`].
    Regular { blob: Option<BlobId> },
    /// A symbolic link and its target, as raw bytes.
    Symlink { target: Vec<u8> },
    /// Anything else Karst kept (a FIFO, for example). Devices are dropped at extraction.
    Other,
}

/// What wrote a file into the artifact's own tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum FileSource {
    /// An image layer, by its diff ID (`sha256:...`).
    ImageLayer(String),
    /// A Lambda layer version, by its ARN: every file of a `lambda-layer-version` artifact.
    LambdaLayer(String),
    /// A Lambda function package: every file of a `lambda-package` artifact.
    Function,
}

/// Which packages claim a file, from the artifact's catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ownership {
    /// The package IDs whose catalog lists the file; empty when none does.
    pub owners: Vec<String>,
    /// No package lists the file, but its path is under a package directory (see
    /// [`PACKAGE_DIRS`]). Always false when `owners` isn't empty.
    pub under_package_dir: bool,
}

/// The path components that mark a package directory, for [`Ownership::under_package_dir`].
/// Go's module cache, `pkg/mod`, is two components and checked separately.
pub const PACKAGE_DIRS: &[&str] = &[
    "site-packages",
    "dist-packages",
    "node_modules",
    "bower_components",
    "vendor",
    "gems",
];

const GO_MODULE_CACHE: [&[u8]; 2] = [b"pkg", b"mod"];

/// OS package managers' state files, which also count as under a
/// package directory: an exact normalized path, or `<dir>/*` for any file directly in `<dir>`.
pub const PACKAGE_MANAGER_STATE: &[&str] = &[
    "/var/lib/dpkg/status",
    "/var/lib/dpkg/status.d/*",
    "/var/lib/dpkg/info/*",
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
];

/// Whether `path` is one of [`PACKAGE_MANAGER_STATE`].
pub fn is_package_manager_state(path: &[u8]) -> bool {
    PACKAGE_MANAGER_STATE
        .iter()
        .any(|pattern| match pattern.strip_suffix("/*") {
            Some(dir) => path
                .strip_prefix(dir.as_bytes())
                .and_then(|rest| rest.strip_prefix(b"/"))
                .is_some_and(|name| !name.is_empty() && !name.contains(&b'/')),
            None => path == pattern.as_bytes(),
        })
}

/// Whether `path` lies under a package directory. Not the ownership flag's whole rule:
/// see [`package_dir_flag`].
pub fn under_package_dir(path: &[u8]) -> bool {
    let components: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    let dirs = components.split_last().map_or(&[][..], |(_, dirs)| dirs);
    dirs.iter()
        .any(|c| PACKAGE_DIRS.iter().any(|p| p.as_bytes() == *c))
        || dirs.windows(2).any(|w| w == GO_MODULE_CACHE)
}

/// What [`Ownership::under_package_dir`] is for an unowned file at `path`: under a package
/// directory, or one of an OS package manager's state files ([`PACKAGE_MANAGER_STATE`]).
pub fn package_dir_flag(path: &[u8]) -> bool {
    under_package_dir(path) || is_package_manager_state(path)
}

/// One file in an artifact's own tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The absolute path in the runtime filesystem, as raw bytes.
    pub path: Vec<u8>,
    pub kind: FileKind,
    pub size: u64,
    /// The mode as stored, after setuid and setgid bits are dropped.
    pub mode: u32,
    pub source: FileSource,
    /// `None` until the artifact is cataloged.
    pub ownership: Option<Ownership>,
}

impl FileEntry {
    pub fn blob(&self) -> Option<BlobId> {
        match self.kind {
            FileKind::Regular { blob } => blob,
            FileKind::Symlink { .. } | FileKind::Other => None,
        }
    }
}

/// How much of an artifact's file map Karst has. Every case but `Complete` is also an
/// `artifact` gap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FilesStatus {
    #[default]
    Complete,
    /// Some files are missing or unhashed: a cap was hit, a layer or whiteout couldn't be
    /// applied, or a file was too large to hash. A file missing from the map is not evidence
    /// that it isn't deployed.
    Partial { reason: String },
    /// No map at all, for example because the fetch failed.
    Unavailable { reason: String },
}

/// Where a step's sources come from. The history can't show that a step copied from the build
/// context: BuildKit can drop `--from`, and a cross-stage copy then reads like a context copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The history records `--from`: another build stage or image.
    Stage,
    /// Either the build context or another stage whose `--from` the history dropped.
    Unknown,
}

/// The kind of a kept build-history step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOp {
    Copy,
    Add,
    Workdir,
}

/// A `COPY`, `ADD` or `WORKDIR` step from an image's build history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageStep {
    pub op: StepOp,
    /// The sources exactly as written.
    pub sources: Vec<String>,
    /// The destination as written; empty when the step couldn't be read safely (it then has
    /// no sources either).
    pub dest_raw: String,
    /// The destination resolved against the `WORKDIR` in effect; `None` when that can't be
    /// done: an empty destination, a variable in the destination or an earlier `WORKDIR`, an
    /// earlier `WORKDIR` that couldn't be read, or a relative `WORKDIR` chain with no absolute
    /// anchor.
    pub dest_abs: Option<String>,
    /// `Stage` only when the history records `--from`. `Unknown` covers both build-context
    /// copies and stage copies whose `--from` was dropped: never treat it as the build context.
    pub origin: Origin,
    pub parents: bool,
    pub exclude: bool,
    /// The diff ID of the layer this step produced. Either every `COPY`/`ADD` step has one, or
    /// none does (the history and the diff IDs didn't pair up).
    pub layer: Option<String>,
    /// The legacy builder's `#(nop) COPY dir:<hash>`: a content hash, no source path.
    pub legacy_content_hash: bool,
}

/// An image's configuration, reduced to the fields Karst keeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageConfig {
    /// The executable only; arguments are dropped.
    pub entrypoint: Option<String>,
    pub workdir: Option<String>,
    pub user: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub exposed_ports: Vec<String>,
    /// Environment variable names only.
    pub env_names: Vec<String>,
    pub steps: Vec<ImageStep>,
}

/// What `artifact_meta` returns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactMeta {
    pub files: FilesStatus,
    /// For images only.
    pub image: Option<ImageConfig>,
    /// When the registry says the image was pushed (ECR's `imagePushedAt`).
    pub pushed_at: Option<Timestamp>,
    /// How much of the artifact's packages the catalog found.
    pub packages: CatalogStatus,
    /// The operating system the catalog found, if any.
    pub distro: Option<Distro>,
}

/// The reason [`CatalogStatus::default`] gives.
pub const NOT_CATALOGED: &str = "not cataloged";

/// How much of an artifact's packages Karst knows. Every case but `Complete` is also an
/// `artifact` gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogStatus {
    /// The catalog didn't run: no file has ownership and there are no packages.
    NotCataloged { reason: String },
    /// The catalog ran and failed: as `NotCataloged`, no ownership and no packages.
    Failed { reason: String },
    /// The catalog ran but missed something: every regular file has ownership, and a file with
    /// no owner may still belong to a package the catalog missed.
    Incomplete { reasons: Vec<String> },
    /// Every regular file has ownership.
    Complete,
}

impl Default for CatalogStatus {
    fn default() -> Self {
        Self::NotCataloged {
            reason: NOT_CATALOGED.to_owned(),
        }
    }
}

impl CatalogStatus {
    /// Whether the catalog ran far enough to give every regular file its ownership.
    pub fn cataloged(&self) -> bool {
        matches!(self, Self::Incomplete { .. } | Self::Complete)
    }

    /// The status's reasons: one when not cataloged or failed, at least one when incomplete,
    /// none when complete.
    pub fn reasons(&self) -> &[String] {
        match self {
            Self::NotCataloged { reason } | Self::Failed { reason } => std::slice::from_ref(reason),
            Self::Incomplete { reasons } => reasons,
            Self::Complete => &[],
        }
    }
}

/// The operating system an artifact's catalog found, from `/etc/os-release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distro {
    /// `ID`, for example `debian`.
    pub id: String,
    /// `VERSION_ID`, for example `12`.
    pub version_id: Option<String>,
}

/// One package an artifact's catalog found. Packages are sorted and unique by
/// (`id`, `evidence`): an installed package and a declared one can share an ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Package {
    /// The catalog's package ID: what [`Ownership::owners`] names. Never empty.
    pub id: String,
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    pub evidence: Evidence,
    pub origin: crate::package::Origin,
    /// The cataloger that found it.
    pub found_by: String,
    /// The source package an OS package was built from, when it differs.
    pub source_package: Option<SourcePackage>,
    pub layer: PackageLayer,
    /// The files that record or declare it, sorted and unique: each a path in the file map.
    pub locations: Vec<PackageLocation>,
}

/// The source package an OS package was built from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourcePackage {
    pub name: String,
    pub version: String,
}

/// Which part of the artifact installed a package.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PackageLayer {
    /// An image layer, by its diff ID.
    Layer(String),
    /// The artifact as a whole: a Lambda package or layer.
    Artifact,
    /// One of these image layers, sorted and distinct (at least two).
    Ambiguous(Vec<String>),
    Unknown,
}

impl PackageLayer {
    /// The layers it names: one, none, or two or more.
    pub fn layers(&self) -> &[String] {
        match self {
            Self::Layer(layer) => std::slice::from_ref(layer),
            Self::Ambiguous(layers) => layers,
            Self::Artifact | Self::Unknown => &[],
        }
    }
}

/// A file that records or declares a package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageLocation {
    /// A path in the artifact's file map.
    pub path: Vec<u8>,
    /// Where inside that file, for a package nested in an archive (a JAR in a JAR, say).
    pub nested: Option<String>,
}

/// Commit evidence found inside an artifact. A strong hint, never proof: the artifact may be
/// hostile. `file` is always a path in the artifact's file map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// A Go binary's build settings.
    GoBuild {
        file: Vec<u8>,
        main_module: Option<String>,
        revision: Option<String>,
        time: Option<String>,
        modified: Option<bool>,
    },
    /// A Python package's `direct_url.json` VCS information.
    PythonDirectUrl {
        file: Vec<u8>,
        url: String,
        commit: String,
    },
}

impl Provenance {
    pub fn file(&self) -> &[u8] {
        match self {
            Self::GoBuild { file, .. } | Self::PythonDirectUrl { file, .. } => file,
        }
    }
}

/// One artifact's contents: its file map, what is known about it, and its provenance. Its
/// packages go beside it, so code that builds a record field by field keeps compiling.
#[derive(Debug, Clone, Default)]
pub struct ArtifactRecord {
    pub files: Vec<FileEntry>,
    pub meta: ArtifactMeta,
    pub provenance: Vec<Provenance>,
}

/// The longest path the contract allows, in bytes: Linux's `PATH_MAX` (4096, which counts
/// the terminating NUL, so a real path is at most 4095 bytes). File-map paths, symlink
/// targets, mount points and image steps' sources and destinations are refused past it. A
/// longer path can't be opened at run time, so a file there can't run.
pub const MAX_PATH_BYTES: usize = 4096;

/// The most packages one file's ownership may list. A cataloger attributes a file to one
/// package, rarely to two or three (a Python package and the binary that vendors it, say);
/// 64 leaves room for any honest overlap and refuses only what no catalog produces.
pub const MAX_OWNERS: usize = 64;
fn too_long(path: &[u8]) -> bool {
    path.len() > MAX_PATH_BYTES
}
/// An absolute path with no empty, `.` or `..` component and no trailing slash: what every
/// file-map path is.
pub fn is_normalized_path(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && path.len() > 1
        && path
            .split(|&b| b == b'/')
            .skip(1)
            .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

fn find_path(files: &[FileEntry], path: &[u8]) -> bool {
    files
        .binary_search_by(|f| f.path.as_slice().cmp(path))
        .is_ok()
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
/// The contract's rules for one artifact's record and packages, as [`normalize`] leaves them.
pub fn check_record(
    artifact: &dyn fmt::Display,
    record: &ArtifactRecord,
    packages: &[Package],
) -> Result<(), ArtifactError> {
    check_files(artifact, &record.files, &record.meta.files)?;
    check_image(artifact, &record.meta)?;
    check_provenance(artifact, &record.provenance, &record.files)?;
    check_catalog(artifact, &record.meta, packages)?;
    let summary = OwnershipSummary::of(&record.files);
    check_catalog_files(
        artifact,
        &record.meta.packages,
        packages,
        &record.files,
        &summary,
    )
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
/// The canonical order every store keeps: files by path, each file's owners, packages by
/// (`id`, `evidence`), each package's locations and ambiguous layers sorted. Duplicates are
/// left for the checks.
pub fn normalize(record: &mut ArtifactRecord, packages: &mut [Package]) {
    record.files.sort_by(|a, b| a.path.cmp(&b.path));
    for ownership in record.files.iter_mut().filter_map(|f| f.ownership.as_mut()) {
        ownership.owners.sort();
    }
    for package in packages.iter_mut() {
        package.locations.sort();
        if let PackageLayer::Ambiguous(layers) = &mut package.layer {
            layers.sort();
        }
    }
    packages.sort_by(|a, b| package_key(a).cmp(&package_key(b)));
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
/// The key packages are sorted and unique by: (`id`, `evidence`).
pub fn package_key(package: &Package) -> (&str, Evidence) {
    (&package.id, package.evidence)
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
/// The rules for a sorted file map under `status`.
pub fn check_files(
    artifact: &dyn fmt::Display,
    files: &[FileEntry],
    status: &FilesStatus,
) -> Result<(), ArtifactError> {
    if files
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.path == b.path))
    {
        return Err(invalid(artifact, "a path is listed twice"));
    }
    if matches!(status, FilesStatus::Unavailable { .. }) && !files.is_empty() {
        return Err(invalid(artifact, "an unavailable file map has files"));
    }
    for file in files {
        // First, so the checks below (`under_package_dir` splits the path) take bounded
        // scratch.
        if too_long(&file.path) {
            return Err(invalid(artifact, "a path is longer than 4096 bytes"));
        }
        if matches!(&file.kind, FileKind::Symlink { target } if too_long(target)) {
            return Err(invalid(
                artifact,
                "a symlink target is longer than 4096 bytes",
            ));
        }
        if file
            .ownership
            .as_ref()
            .is_some_and(|o| o.owners.len() > MAX_OWNERS)
        {
            return Err(invalid(artifact, "a file lists more than 64 owners"));
        }
        if !is_normalized_path(&file.path) {
            return Err(invalid(
                artifact,
                "a path is not absolute and normalized (no //, ., .. or trailing /)",
            ));
        }
        if file.mode & 0o6000 != 0 {
            return Err(invalid(artifact, "a file keeps setuid or setgid"));
        }
        if matches!(file.kind, FileKind::Regular { blob: None }) && *status == FilesStatus::Complete
        {
            return Err(invalid(
                artifact,
                "an unhashed regular file in a complete map",
            ));
        }
        let Some(ownership) = &file.ownership else {
            continue;
        };
        if ownership.under_package_dir
            != (ownership.owners.is_empty() && package_dir_flag(&file.path))
        {
            return Err(invalid(
                artifact,
                "under_package_dir must be true exactly for an unowned file under a package directory",
            ));
        }
        if ownership
            .owners
            .windows(2)
            .any(|w| matches!(w, [a, b] if a >= b))
        {
            return Err(invalid(
                artifact,
                "a file's owners are not sorted and unique",
            ));
        }
        if !ownership.owners.is_empty() && is_package_manager_state(&file.path) {
            return Err(invalid(
                artifact,
                "a package manager's state file has owners",
            ));
        }
    }
    Ok(())
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
pub fn check_image(artifact: &dyn fmt::Display, meta: &ArtifactMeta) -> Result<(), ArtifactError> {
    if let Some(image) = &meta.image {
        // First, so resolving destinations takes bounded scratch.
        if image.steps.iter().any(|step| {
            too_long(step.dest_raw.as_bytes())
                || step
                    .dest_abs
                    .as_ref()
                    .is_some_and(|d| too_long(d.as_bytes()))
                || step.sources.iter().any(|s| too_long(s.as_bytes()))
        }) {
            return Err(invalid(
                artifact,
                "an image step's source or destination is longer than 4096 bytes",
            ));
        }
        let copies: Vec<&ImageStep> = image
            .steps
            .iter()
            .filter(|s| s.op != StepOp::Workdir)
            .collect();
        let paired = copies.iter().filter(|s| s.layer.is_some()).count();
        if paired != 0 && paired != copies.len() {
            return Err(invalid(artifact, "some steps have layers and some don't"));
        }
        check_destinations(artifact, &image.steps)?;
    }
    Ok(())
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
pub fn check_provenance(
    artifact: &dyn fmt::Display,
    provenance: &[Provenance],
    files: &[FileEntry],
) -> Result<(), ArtifactError> {
    if provenance.iter().any(|item| !find_path(files, item.file())) {
        return Err(invalid(artifact, "provenance names a file not in the map"));
    }
    Ok(())
}

/// The longest package ID, in bytes.
pub const MAX_PACKAGE_ID_BYTES: usize = 2048;
/// The longest package name, source package name, or distro ID, in bytes.
pub const MAX_PACKAGE_NAME_BYTES: usize = 1024;
/// The longest package version, source package version, or distro version ID, in bytes.
/// Defined in [`crate::package`] so the offline version comparators (karst-version) share it.
pub use crate::package::MAX_PACKAGE_VERSION_BYTES;
/// The longest package URL, in bytes.
pub const MAX_PURL_BYTES: usize = 2048;
/// The longest cataloger name, or `Other` ecosystem name, in bytes.
pub const MAX_FOUND_BY_BYTES: usize = 128;
/// The most locations one package may list.
pub const MAX_PACKAGE_LOCATIONS: usize = 256;
/// The most image layers an ambiguous package layer may list: more than an image can have
/// (127 is the usual runtime limit).
pub const MAX_AMBIGUOUS_LAYERS: usize = 256;
/// The longest layer diff ID a package names, in bytes (`sha256:` and 64 digits is 71).
pub const MAX_LAYER_ID_BYTES: usize = 512;
/// The most packages one artifact may have.
pub const MAX_PACKAGES: usize = 250_000;
/// The longest catalog status reason, in bytes.
pub const MAX_CATALOG_REASON_BYTES: usize = 1024;
/// The most reasons an incomplete catalog may give.
pub const MAX_CATALOG_REASONS: usize = 64;

fn over(text: &str, cap: usize) -> bool {
    text.len() > cap
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
/// The catalog rules that need no file map: the caps, first, so later checks take bounded
/// scratch; the status's reasons; packages sorted and unique by (`id`, `evidence`), each
/// package's locations sorted and unique; an uncataloged or failed catalog has no packages.
pub fn check_catalog(
    artifact: &dyn fmt::Display,
    meta: &ArtifactMeta,
    packages: &[Package],
) -> Result<(), ArtifactError> {
    let reasons = meta.packages.reasons();
    if reasons.len() > MAX_CATALOG_REASONS
        || reasons.iter().any(|r| over(r, MAX_CATALOG_REASON_BYTES))
    {
        return Err(invalid(
            artifact,
            "a catalog gives more than 64 reasons or a reason longer than 1024 bytes",
        ));
    }
    if reasons.iter().any(String::is_empty) {
        return Err(invalid(artifact, "a catalog gives an empty reason"));
    }
    if matches!(&meta.packages, CatalogStatus::Incomplete { reasons } if reasons.is_empty()) {
        return Err(invalid(artifact, "an incomplete catalog gives no reason"));
    }
    // A catalog can't be complete over files Karst never read: an unavailable map allows no
    // catalog at all, and a partial one at most an incomplete catalog.
    match (&meta.files, &meta.packages) {
        (FilesStatus::Unavailable { .. }, status) if status.cataloged() => {
            return Err(invalid(artifact, "an unavailable map has a catalog"));
        }
        (FilesStatus::Partial { .. }, CatalogStatus::Complete) => {
            return Err(invalid(
                artifact,
                "a partial map has a complete catalog (it can be at most incomplete)",
            ));
        }
        _ => {}
    }
    if meta.distro.as_ref().is_some_and(|d| {
        over(&d.id, MAX_PACKAGE_NAME_BYTES)
            || d.version_id
                .as_ref()
                .is_some_and(|v| over(v, MAX_PACKAGE_VERSION_BYTES))
    }) {
        return Err(invalid(artifact, "a distro's ID or version is too long"));
    }
    if packages.len() > MAX_PACKAGES {
        return Err(invalid(artifact, "it has more than 250,000 packages"));
    }
    for package in packages {
        check_package(artifact, package)?;
    }
    if packages
        .windows(2)
        .any(|w| matches!(w, [a, b] if package_key(a) >= package_key(b)))
    {
        return Err(invalid(
            artifact,
            "its packages are not sorted and unique by ID and evidence",
        ));
    }
    if !meta.packages.cataloged() && !packages.is_empty() {
        return Err(invalid(
            artifact,
            "an uncataloged or failed catalog has packages",
        ));
    }
    Ok(())
}

/// One package's caps and shape.
fn check_package(artifact: &dyn fmt::Display, package: &Package) -> Result<(), ArtifactError> {
    let source_over = package.source_package.as_ref().is_some_and(|s| {
        over(&s.name, MAX_PACKAGE_NAME_BYTES) || over(&s.version, MAX_PACKAGE_VERSION_BYTES)
    });
    let layers = package.layer.layers();
    if over(&package.id, MAX_PACKAGE_ID_BYTES)
        || over(&package.name, MAX_PACKAGE_NAME_BYTES)
        || over(&package.version, MAX_PACKAGE_VERSION_BYTES)
        || package
            .purl
            .as_ref()
            .is_some_and(|p| over(p, MAX_PURL_BYTES))
        || over(&package.found_by, MAX_FOUND_BY_BYTES)
        || over(package.ecosystem.as_str(), MAX_FOUND_BY_BYTES)
        || source_over
        || layers.len() > MAX_AMBIGUOUS_LAYERS
        || layers.iter().any(|l| over(l, MAX_LAYER_ID_BYTES))
    {
        return Err(invalid(artifact, "a package field is longer than its cap"));
    }
    if package.locations.len() > MAX_PACKAGE_LOCATIONS
        || package
            .locations
            .iter()
            .any(|l| too_long(&l.path) || l.nested.as_ref().is_some_and(|n| too_long(n.as_bytes())))
    {
        return Err(invalid(
            artifact,
            "a package has more than 256 locations or a location longer than 4096 bytes",
        ));
    }
    if package.id.is_empty() {
        return Err(invalid(artifact, "a package has an empty ID"));
    }
    if !package.ecosystem.is_canonical() || package.ecosystem.as_str().is_empty() {
        return Err(invalid(
            artifact,
            "a package's other ecosystem is empty or a named one",
        ));
    }
    if package
        .locations
        .windows(2)
        .any(|w| matches!(w, [a, b] if a >= b))
    {
        return Err(invalid(
            artifact,
            "a package's locations are not sorted and unique",
        ));
    }
    if matches!(&package.layer, PackageLayer::Ambiguous(layers)
        if layers.len() < 2 || layers.windows(2).any(|w| matches!(w, [a, b] if a >= b)))
    {
        return Err(invalid(
            artifact,
            "an ambiguous package layer doesn't list two or more distinct layers in order",
        ));
    }
    Ok(())
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
/// What the catalog rules need from a file map, gathered in one walk of it, so each catalog
/// sharing the map is checked in time proportional to the catalog, not to the map.
#[derive(Debug)]
pub struct OwnershipSummary<'a> {
    /// Every owner some file lists, sorted and distinct.
    pub owners: Vec<&'a str>,
    /// Some file has ownership.
    pub any_owned: bool,
    /// Some regular file has none.
    pub regular_unowned: bool,
}

impl<'a> OwnershipSummary<'a> {
    pub fn of(files: &'a [FileEntry]) -> Self {
        let mut owners = BTreeSet::new();
        let (mut any_owned, mut regular_unowned) = (false, false);
        for file in files {
            match &file.ownership {
                Some(ownership) => {
                    any_owned = true;
                    owners.extend(ownership.owners.iter().map(String::as_str));
                }
                None => {
                    regular_unowned |= matches!(file.kind, FileKind::Regular { .. });
                }
            }
        }
        Self {
            owners: owners.into_iter().collect(),
            any_owned,
            regular_unowned,
        }
    }
}

/// Part of [`check_artifact`]; public for Karst's own stores, which apply the rules one by
/// one as they write and read their files. Other callers use [`check_artifact`].
#[doc(hidden)]
/// The catalog rules against the file map, through its summary: every location is a path in
/// the map; every owner is an installed package's ID, and not a binary-origin package's (a
/// binary's evidence is itself, so it owns no file); an uncataloged or failed catalog leaves
/// every file without ownership, and a cataloged one gives every regular file its ownership.
/// The per-file rules (owners sorted, none on state files, the package-directory flag) are
/// `check_files`'s. Time: the catalog's locations and the map's distinct owners, each a
/// binary search; there can be no more distinct owners than installed packages.
pub fn check_catalog_files(
    artifact: &dyn fmt::Display,
    status: &CatalogStatus,
    packages: &[Package],
    files: &[FileEntry],
    summary: &OwnershipSummary<'_>,
) -> Result<(), ArtifactError> {
    if packages
        .iter()
        .flat_map(|p| &p.locations)
        .any(|l| !find_path(files, &l.path))
    {
        return Err(invalid(
            artifact,
            "a package location is not a path in the map",
        ));
    }
    if !status.cataloged() {
        if summary.any_owned {
            return Err(invalid(
                artifact,
                "a file has ownership but the artifact isn't cataloged",
            ));
        }
        return Ok(());
    }
    if summary.regular_unowned {
        return Err(invalid(
            artifact,
            "a regular file has no ownership in a cataloged artifact",
        ));
    }
    let not_installed = || invalid(artifact, "a file's owner is not an installed package");
    // Each distinct owner names a distinct installed package: more owners than packages
    // can't all be, and this bounds the loop below by the catalog's size.
    if summary.owners.len() > packages.len() {
        return Err(not_installed());
    }
    for owner in &summary.owners {
        let package = packages
            .binary_search_by(|p| package_key(p).cmp(&(*owner, Evidence::Installed)))
            .ok()
            .and_then(|at| packages.get(at))
            .ok_or_else(not_installed)?;
        if package.origin == crate::package::Origin::Binary {
            return Err(invalid(artifact, "a binary-origin package owns a file"));
        }
    }
    Ok(())
}

/// A step's destination must be resolved exactly when it can be, and to the right path
/// ([`Destinations`]). A step with an empty destination is one kept without its paths
/// ([`is_unread_step`]).
fn check_destinations(
    artifact: &dyn fmt::Display,
    steps: &[ImageStep],
) -> Result<(), ArtifactError> {
    let mut destinations = Destinations::new();
    for step in steps {
        if step.dest_raw.is_empty() && !is_unread_step(step) {
            return Err(invalid(
                artifact,
                "a step with an empty destination keeps a path, a resolved destination or a \
                 content hash",
            ));
        }
        if step.dest_abs != destinations.next(step.op, &step.dest_raw) {
            return Err(invalid(
                artifact,
                "a step's resolved destination doesn't match its destination and WORKDIR",
            ));
        }
    }
    Ok(())
}

/// What a step with an empty `dest_raw` means: a step that couldn't be read safely, kept
/// without its paths. It has no
/// `dest_abs` and no `legacy_content_hash`, and its sources are at most remote marks: a
/// remote URL reduced to `scheme://host[:port]`, or [`REMOTE_MARK`] when even that couldn't be
/// established. A `WORKDIR` has no sources. Its flags (`origin`, `parents`, `exclude`) may be
/// set: a one-line step's flags can be read even when its paths can't.
fn is_unread_step(step: &ImageStep) -> bool {
    step.dest_raw.is_empty()
        && step.dest_abs.is_none()
        && !step.legacy_content_hash
        && (step.op != StepOp::Workdir || step.sources.is_empty())
        && step.sources.iter().all(|s| is_remote_mark(s))
}

/// What a remote source is kept as when its scheme and host can't be established.
pub const REMOTE_MARK: &str = "<remote>";

/// `scheme://host[:port]` with nothing after the authority and no user information, or
/// [`REMOTE_MARK`].
fn is_remote_mark(source: &str) -> bool {
    if source == REMOTE_MARK {
        return true;
    }
    source.split_once("://").is_some_and(|(scheme, authority)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && !authority.is_empty()
            && !authority.contains(['/', '?', '#', '@'])
    })
}

/// Resolves the destinations of an image's build steps, in order, against the `WORKDIR` in
/// effect. The one rule for `dest_abs`, shared by whoever reduces a configuration and by the
/// store's own check:
/// - an empty destination is a step that couldn't be read safely ([`is_unread_step`]): it
///   can't be resolved, and an empty `WORKDIR` leaves the directory in effect unknown;
/// - a variable (`$`) in the destination, or in the `WORKDIR` in effect, can't be resolved;
/// - neither can a chain of relative `WORKDIR`s with no absolute one before it;
/// - a relative `COPY` or `ADD` with no `WORKDIR` before it resolves against `/`, the default;
/// - an absolute `WORKDIR` anchors every step after it.
#[derive(Debug, Clone, Default)]
pub struct Destinations {
    workdir: Workdir,
}

#[derive(Debug, Clone, Default)]
enum Workdir {
    #[default]
    Default,
    Known(String),
    Unknown,
}

impl Destinations {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next step's `dest_abs`; a `WORKDIR` step also becomes the directory in effect.
    pub fn next(&mut self, op: StepOp, dest_raw: &str) -> Option<String> {
        let resolved = if dest_raw.is_empty() || dest_raw.contains('$') {
            None
        } else if dest_raw.starts_with('/') {
            Some(resolve("/", dest_raw))
        } else {
            match &self.workdir {
                Workdir::Known(dir) => Some(resolve(dir, dest_raw)),
                Workdir::Default if op != StepOp::Workdir => Some(resolve("/", dest_raw)),
                Workdir::Default | Workdir::Unknown => None,
            }
        };
        if op == StepOp::Workdir {
            self.workdir = resolved.clone().map_or(Workdir::Unknown, Workdir::Known);
        }
        resolved
    }
}

/// `dest` resolved against the absolute directory `dir`, with `.` and `..` applied lexically and
/// a trailing `/` kept (it means "a directory" to `COPY`).
pub fn resolve(dir: &str, dest: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let joined = if dest.starts_with('/') {
        dest.to_owned()
    } else {
        format!("{dir}/{dest}")
    };
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = format!("/{}", parts.join("/"));
    if dest.ends_with('/') && out != "/" {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &[u8]) -> FileEntry {
        FileEntry {
            path: path.to_vec(),
            kind: FileKind::Regular {
                blob: Some(BlobId::of_contents(b"x")),
            },
            size: 1,
            mode: 0o644,
            source: FileSource::Function,
            ownership: None,
        }
    }

    #[test]
    fn check_artifact_accepts_empty_record() {
        assert_eq!(
            check_artifact(&"img", &mut ArtifactRecord::default(), &mut []),
            Ok(())
        );
    }

    #[test]
    fn check_artifact_refuses_unnormalized_path() {
        let mut record = ArtifactRecord {
            files: vec![file(b"/a/../b")],
            ..ArtifactRecord::default()
        };
        let result = check_artifact(&"sha256:ab", &mut record, &mut []);
        assert!(
            matches!(&result, Err(ArtifactError(e))
                if e.starts_with("artifact sha256:ab: ") && e.contains("normalized")),
            "{result:?}"
        );
    }

    #[test]
    fn check_artifact_sorts_before_checking() {
        let mut record = ArtifactRecord {
            files: vec![file(b"/b"), file(b"/a")],
            ..ArtifactRecord::default()
        };
        assert_eq!(check_artifact(&"img", &mut record, &mut []), Ok(()));
        let paths: Vec<&[u8]> = record.files.iter().map(|f| f.path.as_slice()).collect();
        assert_eq!(paths, [b"/a".as_slice(), b"/b".as_slice()]);
    }

    #[test]
    fn blob_id_matches_git() {
        // `printf 'hello\n' | git hash-object --stdin`
        assert_eq!(
            BlobId::of_contents(b"hello\n").to_string(),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        // The empty blob.
        assert_eq!(
            BlobId::of_contents(b"").to_string(),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
    }

    #[test]
    fn blob_id_round_trips_and_rejects_bad_text() {
        let blob = BlobId::of_contents(b"hello\n");
        assert_eq!(blob.to_string().parse::<BlobId>(), Ok(blob));
        for bad in [
            "",
            "ce01",
            "CE013625030BA8DBA906F756967F9E9CA394464A",
            "zz013625030ba8dba906f756967f9e9ca394464a",
        ] {
            assert_eq!(bad.parse::<BlobId>(), Err(BlobIdError), "{bad:?}");
        }
    }

    #[test]
    fn package_directories() {
        for path in [
            "/var/task/site-packages/requests/api.py",
            "/opt/nodejs/node_modules/x/index.js",
            "/go/pkg/mod/example.com/m@v1/m.go",
            "/app/vendor/autoload.php",
        ] {
            assert!(under_package_dir(path.as_bytes()), "{path}");
            assert!(package_dir_flag(path.as_bytes()), "{path}");
        }
        // State files set the flag, but aren't under a package directory: code linking's own
        // use of `under_package_dir` is unchanged.
        for path in [
            "/var/lib/dpkg/status",
            "/var/lib/dpkg/status.d/libc6",
            "/var/lib/dpkg/info/libc6.list",
            "/lib/apk/db/installed",
            "/var/lib/rpm/Packages",
            "/usr/lib/sysimage/rpm/rpmdb.sqlite",
            "/usr/share/rpm/Packages.db",
        ] {
            assert!(package_dir_flag(path.as_bytes()), "{path}");
            assert!(!under_package_dir(path.as_bytes()), "{path}");
        }
        for path in [
            "/var/task/app.py",
            "/app/vendor",
            "/srv/pkg/model.go",
            "/app/my-gems.rb",
            "/var/lib/dpkg/statusx",
            "/var/lib/dpkg/status.d",
            "/var/lib/dpkg/info/a/b",
            "/srv/var/lib/dpkg/status",
            "/var/lib/rpm/Basenames",
            "/lib/apk/db/installed.bak",
        ] {
            assert!(!package_dir_flag(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn resolve_applies_dots_and_keeps_a_trailing_slash() {
        assert_eq!(resolve("/app", "./src/"), "/app/src/");
        assert_eq!(resolve("/app", "."), "/app");
        assert_eq!(resolve("/app/x", "../y"), "/app/y");
        assert_eq!(resolve("/", "./"), "/");
        assert_eq!(resolve("/app", "/etc/conf/"), "/etc/conf/");
        assert_eq!(resolve("/", "../../a"), "/a");
    }
}
