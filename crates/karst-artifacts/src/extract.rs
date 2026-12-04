//! Safe extraction and layer composition.
//!
//! Each artifact is extracted once into `<cache>/extracted/<generation>/`, beside the blob
//! cache:
//!
//! ```text
//! extracted/<generation>/root/   the tree, for Syft to catalog
//! extracted/<generation>/map     every entry of the tree: path, kind, size, mode, git blob ID,
//!                                source; and its directories
//! ```
//!
//! **Generations.** A tree's directory is named by the SHA-256 of everything its content
//! depends on: the artifact's digest, the kind of extraction, which inputs were in the cache, the
//! limits and this format's version. A refresh (a skipped layer now cached, other limits, a new
//! format) therefore writes a new directory and never touches one an earlier [`Extracted`] may
//! still be reading. Generations nobody has used for 30 days are removed by the cache's age sweep
//! when a cache is opened, and all of them by `karst purge`. The one exception: a generation
//! whose tree is found damaged (a file missing or short) is moved aside, since it is broken
//! anyway, and extracted again.
//!
//! **Eviction.** A caller done with a tree can remove its generation at once
//! ([`ExtractedTree::evict`]): `collect` does, after each artifact's map and catalog, so the disk
//! holds the blobs and one artifact's tree rather than every tree of the run. A generation is
//! therefore reused within a run, but a later run extracts again whatever an earlier one
//! evicted, from the blobs, which are never evicted. Evicting is for the holder of the cache's
//! lock ([`BlobCache::lock`]), which the age sweep and `purge` take too: processes share a
//! cache.
//!
//! - **Zips** (a Lambda package or layer) by `CodeSha256`: [`extract_zip`].
//! - **Images** by manifest digest, their layers applied in manifest order with OCI whiteouts:
//!   [`extract_image`]. Each file's source is the diff ID of the layer that last wrote it,
//!   computed here from the decompressed layer: the config blob, which also lists diff IDs, is
//!   never written to disk, so extraction never sees it.
//! - **Lambda compositions** by a digest of their inputs: a function's layers into `/opt` in
//!   configured order, later layers overwriting, then its package into `/var/task`:
//!   [`compose_lambda`]. Files are hard links into the inputs' own trees, so a composition
//!   costs no file content.
//!
//! An extraction is written to `extracted/.partial-<hex>-<pid>-<n>/` and renamed into place
//! only when complete, so a crash never leaves a half-extracted tree under a generation's name.
//! Content problems (an unsafe path, a cap, a corrupt layer) never fail an extraction: they
//! make its map partial or unavailable, with the reason, and are cached like
//! any other result. Only missing blobs and local I/O failures are errors.
//!
//! Nothing in a map holds a path on this machine; consumers turn it into [`FileEntry`]s with
//! [`Extracted::image_files`], [`Extracted::package_files`], [`Extracted::layer_files`] or
//! [`Extracted::composed_files`].
//!
//! **The reduced image configuration** is not produced here. The caller reads the config
//! blob in memory, never into the cache, and keeps only its reduction
//! for the run (`karst_registry::config`), whose steps name layers by the same diff IDs this
//! module computes. The caller combines the two into each image's metadata.
//!
//! **Reading a tree.** Every ancestor of every entry in the map is a real directory in the tree,
//! and every symlink on disk has a relative target that resolves inside the root (see
//! `tree.rs`): the map keeps the archive's own target text. Any reader, contained or not, can
//! follow the tree's links without leaving it. A cached tree is reused only if every regular
//! file the map lists is present with its size, every symlink it lists as on disk is a symlink
//! with the target it was created with, and every directory is a directory.

mod path;
mod tar;
mod tree;
mod zip;

#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use flate2::bufread::MultiGzDecoder;
use karst_base::artifact::{BlobId, FileEntry, FileKind, FileSource, FilesStatus, MAX_PATH_BYTES};
use sha2::{Digest, Sha256};

use crate::cache::{
    BlobCache, CacheError, DIR_MODE, FILE_MODE, NEXT_TEMP, Sha256Digest, TEMP_PREFIX, ensure_dir,
    existing_dir, hex, io_error,
};
use tar::TarError;
use tree::{ApplyError, Content, Tree};
use zip::ZipError;
pub use zip::{
    DirectorySize, EntriesRead, EntryContent, EntryLimits, ZIP_ENTRY_COST, ZipReadError,
    read_entries,
};

/// Bumped whenever extraction would produce a different map from the same input: a cached map
/// from another version is extracted again.
const FORMAT: &str = "karst-extracted 4";
const MAP: &str = "map";
const ROOT: &str = "root";

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Caps on one extraction. Hitting `max_total_bytes` or `max_files` stops it and
/// leaves the map partial; a file over `max_file_bytes` is listed without a blob ID and never
/// written, which also makes the map partial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Decompressed bytes read: for an image, the whole tar stream of every layer, headers and
    /// skipped files included; for a zip, the declared (and verified) size of every entry.
    pub max_total_bytes: u64,
    /// Nodes created: entries applied, whiteouts and every directory included, implicit ones
    /// too (a deep path creates one per component).
    pub max_files: u64,
    /// The largest regular file written and hashed.
    pub max_file_bytes: u64,
    /// The bytes of every path and symlink target the map holds at once: bounds its memory.
    pub max_path_bytes: u64,
}

impl Limits {
    /// For images.
    pub const IMAGE: Self = Self {
        max_total_bytes: 8 * GIB,
        max_files: 1_000_000,
        max_file_bytes: GIB,
        max_path_bytes: 256 * MIB,
    };

    /// For Lambda zips and compositions. Lambda caps a function and its layers at 262,144,000
    /// bytes unzipped, so no deployed zip comes near these.
    pub const LAMBDA: Self = Self {
        max_total_bytes: 512 * MIB,
        max_files: 250_000,
        max_file_bytes: 262_144_000,
        max_path_bytes: 64 * MIB,
    };
}

/// An extraction that failed: nothing was cached.
#[derive(Debug)]
pub enum ExtractError {
    /// The zip being extracted, or a composition's function package, is not in the cache. A
    /// missing image layer or Lambda layer zip is not an error: the map is partial instead.
    MissingBlob(Sha256Digest),
    /// A local file system operation failed.
    Cache(CacheError),
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingBlob(digest) => write!(f, "the blob {digest} is not in the cache"),
            Self::Cache(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ExtractError {}

impl From<CacheError> for ExtractError {
    fn from(e: CacheError) -> Self {
        Self::Cache(e)
    }
}

/// One entry of an extracted tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapEntry {
    /// Relative to the tree's root, normalized: no leading `/`, no empty, `.` or `..`
    /// component.
    pub path: Vec<u8>,
    pub kind: FileKind,
    /// Content bytes for a regular file; target length for a symlink.
    pub size: u64,
    /// Permission and sticky bits, setuid and setgid dropped.
    pub mode: u32,
    /// The input that last wrote the entry: the layer's index in an image, the artifact's in a
    /// composition (layers in order, then the package); always 0 in a zip.
    pub source: usize,
    /// Whether the entry exists in the tree on disk: false for a regular file over the
    /// per-file cap, a FIFO or socket, and a symlink whose target can't be resolved inside the
    /// root (a loop, an empty target, a path through a file), which is listed but not created.
    pub on_disk: bool,
}

/// A directory of an extracted tree: kept so a composition replays it, never a [`FileEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapDir {
    /// Relative to the tree's root, normalized as [`MapEntry::path`].
    pub path: Vec<u8>,
    pub mode: u32,
}

/// What an extraction holds, without any local path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMap {
    /// Sorted by path; directories are implied, never listed.
    pub entries: Vec<MapEntry>,
    /// Every directory of the tree, explicit or implied, sorted by path.
    pub directories: Vec<MapDir>,
    /// Per input, for images: the diff ID (`sha256:<hex>` of the decompressed layer), or `None`
    /// for a layer that couldn't be applied (no entry names it). Empty for zips and
    /// compositions.
    pub diff_ids: Vec<Option<String>>,
    pub status: FilesStatus,
}

/// An extracted tree in the cache, and its map.
#[derive(Debug, Clone)]
pub struct Extracted {
    root: PathBuf,
    map: ArchiveMap,
    /// Set for a tree that could not be cached (it lost a race to a cache entry that then
    /// failed validation): removed when the last clone is dropped.
    _uncached: Option<Arc<UncachedTree>>,
}

/// A staging directory kept as a result without being cached.
#[derive(Debug)]
struct UncachedTree(PathBuf);

impl Drop for UncachedTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An extracted tree on disk, kept there while this is held, after its [`Extracted`] has been
/// consumed for its map: so the tree can still be read (cataloged) once the map has moved.
#[derive(Debug, Clone)]
pub struct ExtractedTree {
    root: PathBuf,
    _uncached: Option<Arc<UncachedTree>>,
}

impl ExtractedTree {
    /// The tree on disk.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Removes the tree's generation, its map included, from the cache: the next extraction of
    /// the same artifact writes it again. Its blobs stay. The generation is first renamed to a
    /// staging name, so a removal cut short leaves nothing under a generation's name, only what
    /// the cache's sweep removes. A generation already gone (another process moved it) is not an
    /// error. A tree that was never cached is removed when its last handle is dropped, here.
    ///
    /// Only for a tree nothing else still reads: another [`Extracted`] or handle of the same
    /// generation loses its tree. Another process could be reading it too unless the caller
    /// holds the cache's lock ([`BlobCache::lock`]), as `collect` does.
    pub fn evict(self) -> Result<(), CacheError> {
        if self._uncached.is_some() {
            return Ok(());
        }
        let Some(generation) = self.root.parent() else {
            return Ok(());
        };
        let extracted = cache_extracted(generation);
        let name = generation
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let aside = extracted.join(format!(
            "{TEMP_PREFIX}evicted-{name}-{}-{n}",
            std::process::id()
        ));
        match fs::rename(generation, &aside) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_error("move aside", generation)(e)),
        }
        fs::remove_dir_all(&aside).map_err(io_error("remove", &aside))
    }
}

impl Extracted {
    /// The tree on disk.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// A handle that keeps the tree on disk without the map: cheap (no entry is copied).
    pub fn tree(&self) -> ExtractedTree {
        ExtractedTree {
            root: self.root.clone(),
            _uncached: self._uncached.clone(),
        }
    }

    pub fn map(&self) -> &ArchiveMap {
        &self.map
    }

    /// An image's file map: absolute paths, each file's source its layer's diff ID. Copies the
    /// map; [`Extracted::into_image_files`] moves it.
    pub fn image_files(&self) -> FileMap {
        self.clone().into_image_files()
    }

    /// A Lambda package's file map, under `/var/task`.
    pub fn package_files(&self) -> FileMap {
        self.clone().into_package_files()
    }

    /// A Lambda layer version's file map, under `/opt`.
    pub fn layer_files(&self, layer_version_arn: &str) -> FileMap {
        self.clone().into_layer_files(layer_version_arn)
    }

    /// A [`compose_lambda`] tree's files, each with the artifact that last wrote it:
    /// `layer_version_arns` in the order the layers were composed; anything after them is the
    /// package.
    pub fn composed_files(&self, layer_version_arns: &[String]) -> FileMap {
        self.clone().into_composed_files(layer_version_arns)
    }

    /// As [`Extracted::image_files`], moving the map's entries rather than copying them.
    pub fn into_image_files(self) -> FileMap {
        let ArchiveMap {
            entries,
            diff_ids,
            status,
            ..
        } = self.map;
        file_map(entries, status, b"", |i| {
            diff_ids
                .get(i)
                .cloned()
                .flatten()
                .map(FileSource::ImageLayer)
        })
    }

    /// As [`Extracted::package_files`], moving the map's entries.
    pub fn into_package_files(self) -> FileMap {
        file_map(self.map.entries, self.map.status, b"/var/task", |_| {
            Some(FileSource::Function)
        })
    }

    /// As [`Extracted::layer_files`], moving the map's entries.
    pub fn into_layer_files(self, layer_version_arn: &str) -> FileMap {
        file_map(self.map.entries, self.map.status, b"/opt", |_| {
            Some(FileSource::LambdaLayer(layer_version_arn.to_owned()))
        })
    }

    /// As [`Extracted::composed_files`], moving the map's entries.
    pub fn into_composed_files(self, layer_version_arns: &[String]) -> FileMap {
        file_map(self.map.entries, self.map.status, b"", |i| {
            Some(
                layer_version_arns
                    .get(i)
                    .map_or(FileSource::Function, |arn| {
                        FileSource::LambdaLayer(arn.clone())
                    }),
            )
        })
    }

    /// The bytes of the regular files the tree holds on disk: what this extraction takes in the
    /// cache, as a per-run budget counts it.
    pub fn extracted_bytes(&self) -> u64 {
        self.map
            .entries
            .iter()
            .filter(|e| e.on_disk && matches!(e.kind, FileKind::Regular { .. }))
            .fold(0u64, |total, e| total.saturating_add(e.size))
    }
}

/// A map's entries under `prefix`, each with its source. Extraction keeps every path and target
/// within Linux's limit relative to its root; under a prefix (`/var/task`, `/opt`) a path can
/// pass the store's [`MAX_PATH_BYTES`], and such an entry, which could never be opened at run
/// time, is left out and makes the map partial, so one entry never costs the whole map.
fn file_map(
    entries: Vec<MapEntry>,
    status: FilesStatus,
    prefix: &[u8],
    source: impl Fn(usize) -> Option<FileSource>,
) -> FileMap {
    let mut too_long = 0usize;
    let files = entries
        .into_iter()
        .filter_map(|e| {
            let long_target =
                matches!(&e.kind, FileKind::Symlink { target } if target.len() > MAX_PATH_BYTES);
            if prefix.len() + 1 + e.path.len() > MAX_PATH_BYTES || long_target {
                too_long += 1;
                return None;
            }
            let mut path = e.path;
            path.splice(0..0, prefix.iter().copied().chain(*b"/"));
            Some(FileEntry {
                path,
                kind: e.kind,
                size: e.size,
                mode: e.mode,
                source: source(e.source)?,
                ownership: None,
            })
        })
        .collect();
    let status = if too_long == 0 {
        status
    } else {
        let note = format!("{LONG_PATH}: {too_long}");
        match status {
            FilesStatus::Complete => FilesStatus::Partial { reason: note },
            FilesStatus::Partial { reason } => FilesStatus::Partial {
                reason: format!("{reason}; {note}"),
            },
            // Empty, so nothing was left out.
            unavailable @ FilesStatus::Unavailable { .. } => unavailable,
        }
    };
    FileMap { files, status }
}

/// Why [`Extracted::image_files`] and the others leave an entry out.
const LONG_PATH: &str = "entries whose path in the runtime filesystem, or whose symlink target, \
     is longer than 4096 bytes";

/// An artifact's file map as the store takes it: its entries, with
/// absolute paths, and how complete it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMap {
    pub files: Vec<FileEntry>,
    pub status: FilesStatus,
}

// ---- entry points ----------------------------------------------------------------------------

/// Extracts the Lambda zip with SHA-256 `code_sha256` (its `CodeSha256`, decoded) from the
/// cache, or returns the cached extraction.
pub fn extract_zip(
    cache: &BlobCache,
    code_sha256: &Sha256Digest,
    limits: &Limits,
) -> Result<Extracted, ExtractError> {
    let inputs = [(*code_sha256, true)];
    let name = generation(code_sha256, "zip", &inputs, limits);
    if let Some(found) = cached(cache, &name, "zip", &inputs, limits)? {
        return Ok(found);
    }
    let blob = cache
        .get(code_sha256)
        .ok_or(ExtractError::MissingBlob(*code_sha256))?;
    let staging = Staging::new(cache, &name)?;
    let mut tree = Tree::new(staging.root(), staging.dir.clone(), *limits, false);
    let unavailable = match zip::apply(&mut tree, &blob) {
        Ok(()) => None,
        Err(ZipError::Format(reason)) => {
            tree.drop_layer(0)?;
            Some(reason.to_owned())
        }
        Err(ZipError::Apply(ApplyError::Cap(cap))) => {
            tree.note(format!("extraction stopped at {cap}"));
            None
        }
        Err(ZipError::Apply(ApplyError::Disk(e))) => return Err(e.into()),
        // Entry read failures are handled per entry; this is the archive itself.
        Err(ZipError::Apply(ApplyError::Read(_))) => {
            tree.drop_layer(0)?;
            Some("the zip could not be read".to_owned())
        }
    };
    let map = tree.finish(Vec::new(), unavailable)?;
    staging.commit(&name, "zip", &inputs, limits, map)
}

/// Extracts the image with manifest digest `manifest`, its layers (`layers`, the compressed
/// blobs' digests in manifest order) applied in order, or returns the cached extraction.
///
/// A layer that can't be applied (not in the cache because the fetch skipped it or failed,
/// zstd-compressed, corrupt, truncated, failing its gzip checksum) contributes no files and has
/// no diff ID, and the map is partial; later layers still apply. A cap stops the extraction
/// where it is hit. A cached extraction made while a layer was missing is redone once the layer
/// is in the cache.
pub fn extract_image(
    cache: &BlobCache,
    manifest: &Sha256Digest,
    layers: &[Sha256Digest],
    limits: &Limits,
) -> Result<Extracted, ExtractError> {
    let blobs: Vec<Option<PathBuf>> = layers.iter().map(|d| cache.get(d)).collect();
    let inputs: Vec<(Sha256Digest, bool)> = layers
        .iter()
        .zip(&blobs)
        .map(|(d, blob)| (*d, blob.is_some()))
        .collect();
    let name = generation(manifest, "image", &inputs, limits);
    if let Some(found) = cached(cache, &name, "image", &inputs, limits)? {
        return Ok(found);
    }
    let staging = Staging::new(cache, &name)?;
    let mut tree = Tree::new(staging.root(), staging.dir.clone(), *limits, true);
    let mut diff_ids = vec![None; layers.len()];
    let mut budget = limits.max_total_bytes;
    for (i, (blob, digest)) in blobs.iter().zip(layers).enumerate() {
        tree.touch();
        let Some(blob) = blob else {
            tree.note(format!(
                "layer {digest} is not in the cache (its download was skipped or failed); none \
                 of its files are listed"
            ));
            continue;
        };
        match apply_layer(&mut tree, i, blob, &mut budget) {
            Ok(diff_id) => {
                if let Some(slot) = diff_ids.get_mut(i) {
                    *slot = Some(diff_id);
                }
            }
            Err(LayerFailure::Zstd) => tree.note(format!(
                "layer {digest} is zstd-compressed, which Karst does not extract"
            )),
            Err(LayerFailure::Bad(why)) => {
                tree.drop_layer(i)?;
                tree.note(format!(
                    "layer {digest} could not be applied ({why}); none of its files are listed"
                ));
            }
            Err(LayerFailure::Cap(cap)) => {
                tree.drop_layer(i)?;
                tree.note(format!(
                    "extraction stopped at {cap} in layer {digest}; that layer's files and every \
                     later layer are missing"
                ));
                break;
            }
            Err(LayerFailure::Disk(e)) => return Err(e.into()),
        }
    }
    let map = tree.finish(diff_ids, None)?;
    staging.commit(&name, "image", &inputs, limits, map)
}

/// Composes a zip-packaged Lambda function's filesystem: each layer zip (`layers`, by
/// `CodeSha256`, in configured order) extracted into `/opt`, later layers overwriting, then the
/// package into `/var/task`. Each input is extracted (or reused) first. Map entry `source`s
/// index `layers`, then the package. A layer zip missing from the cache contributes nothing and
/// makes the map partial; a missing package is [`ExtractError::MissingBlob`].
pub fn compose_lambda(
    cache: &BlobCache,
    layers: &[Sha256Digest],
    package: Option<&Sha256Digest>,
    limits: &Limits,
) -> Result<Extracted, ExtractError> {
    if let Some(package) = package
        && cache.get(package).is_none()
    {
        return Err(ExtractError::MissingBlob(*package));
    }
    let mut digests: Vec<Sha256Digest> = layers.to_vec();
    digests.extend(package.copied());
    let inputs: Vec<(Sha256Digest, bool)> = digests
        .iter()
        .map(|d| (*d, cache.get(d).is_some()))
        .collect();
    let key = composition_key(layers, package);
    let name = generation(&key, "lambda", &inputs, limits);
    if let Some(found) = cached(cache, &name, "lambda", &inputs, limits)? {
        return Ok(found);
    }
    let parts = inputs
        .iter()
        .map(|&(d, present)| present.then(|| extract_zip(cache, &d, limits)).transpose())
        .collect::<Result<Vec<_>, _>>()?;
    let staging = Staging::new(cache, &name)?;
    let mut tree = Tree::new(staging.root(), staging.dir.clone(), *limits, false);
    // One budget for the whole composition: what every input links in, not each input alone.
    let mut budget = limits.max_total_bytes;
    'parts: for (i, (part, digest)) in parts.iter().zip(&digests).enumerate() {
        let Some(part) = part else {
            tree.note(format!(
                "the layer zip {digest} is not in the cache (its download was skipped or \
                 failed); none of its files are listed"
            ));
            continue;
        };
        let prefix: &[u8] = if i < layers.len() {
            b"opt"
        } else {
            b"var/task"
        };
        match &part.map.status {
            FilesStatus::Complete => {}
            FilesStatus::Partial { .. } => tree.note(format!("the zip {digest} is partial")),
            FilesStatus::Unavailable { .. } => {
                tree.note(format!("the zip {digest} is unavailable"));
            }
        }
        // Directories first, as the zip's own tree has them: a later layer's directory replaces
        // an earlier layer's file or symlink at that path, as it does in an image, so an
        // inherited symlink never redirects this layer's files.
        let directories = part
            .map
            .directories
            .iter()
            .map(|d| (&d.path, Content::Dir, d.mode));
        let files = part.map.entries.iter().map(|entry| {
            let content = match &entry.kind {
                FileKind::Regular { blob: Some(blob) } => Content::Linked {
                    from: part.root.join(OsStr::from_bytes(&entry.path)),
                    blob: *blob,
                    size: entry.size,
                },
                FileKind::Regular { blob: None } => Content::Unhashed { size: entry.size },
                FileKind::Symlink { target } => Content::Symlink(target.clone()),
                FileKind::Other => Content::Fifo,
            };
            (&entry.path, content, entry.mode)
        });
        for (path, content, mode) in directories.chain(files) {
            let cost = match &content {
                Content::Linked { size, .. } => *size,
                Content::Symlink(target) => target.len() as u64,
                _ => 0,
            };
            if cost > budget {
                tree.note("composition stopped at the total-size cap".to_owned());
                break 'parts;
            }
            budget -= cost;
            let mut name = prefix.to_vec();
            name.push(b'/');
            name.extend_from_slice(path);
            match tree.apply(&name, content, mode, i) {
                Ok(_) => {}
                Err(ApplyError::Cap(cap)) => {
                    tree.note(format!("composition stopped at {cap}"));
                    break 'parts;
                }
                Err(ApplyError::Disk(e)) => return Err(e.into()),
                Err(ApplyError::Read(e)) => {
                    return Err(CacheError::Io {
                        action: "compose",
                        path: part.root.clone(),
                        kind: e.kind(),
                    }
                    .into());
                }
            }
        }
    }
    let map = tree.finish(Vec::new(), None)?;
    staging.commit(&name, "lambda", &inputs, limits, map)
}

/// A generation's directory name: the SHA-256 of everything an extraction's content depends on,
/// so a refresh never reuses, or touches, the directory of an earlier generation.
fn generation(
    key: &Sha256Digest,
    kind: &str,
    inputs: &[(Sha256Digest, bool)],
    limits: &Limits,
) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(format!("{FORMAT}\nkind {kind}\nkey {}\n", key.hex()).as_bytes());
    hasher.update(limits_line(limits).as_bytes());
    for (input, present) in inputs {
        hasher.update(format!("\ninput {} {}", input.hex(), presence(*present)).as_bytes());
    }
    Sha256Digest::new(hasher.finalize().into())
}

fn limits_line(limits: &Limits) -> String {
    format!(
        "limits {} {} {} {}",
        limits.max_total_bytes, limits.max_files, limits.max_file_bytes, limits.max_path_bytes
    )
}

/// A composition's key: the SHA-256 of its inputs, in order and by role.
fn composition_key(layers: &[Sha256Digest], package: Option<&Sha256Digest>) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"karst lambda composition 1\n");
    for layer in layers {
        hasher.update(format!("layer {}\n", layer.hex()).as_bytes());
    }
    if let Some(package) = package {
        hasher.update(format!("package {}\n", package.hex()).as_bytes());
    }
    Sha256Digest::new(hasher.finalize().into())
}

// ---- image layers ----------------------------------------------------------------------------

enum LayerFailure {
    Zstd,
    Bad(&'static str),
    Cap(&'static str),
    Disk(CacheError),
}

/// A reader that fails, rather than ending, once more than its budget is read: flate2 never
/// limits its output, so decompression bombs are bounded here, on the decompressed side.
struct Capped<R> {
    inner: R,
    remaining: u64,
    exceeded: bool,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            // At the budget exactly: fine only if the stream ends here too.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => {
                    self.exceeded = true;
                    Err(io::Error::other("the decompressed size cap was exceeded"))
                }
            };
        }
        let max = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(buf.get_mut(..max).unwrap_or_default())?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Hashes everything read through it: the layer's diff ID.
struct Hashing<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }
}

fn describe(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::UnexpectedEof => "the stream is truncated",
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => {
            "the stream is corrupt or fails its checksum"
        }
        _ => "the stream could not be read",
    }
}

/// Applies one layer blob; its diff ID if every byte was read and verified.
fn apply_layer(
    tree: &mut Tree,
    index: usize,
    blob: &Path,
    budget: &mut u64,
) -> Result<String, LayerFailure> {
    let file = File::open(blob).map_err(|e| LayerFailure::Disk(io_error("open", blob)(e)))?;
    let mut buffered = BufReader::new(file);
    let head = buffered
        .fill_buf()
        .map_err(|e| LayerFailure::Disk(io_error("read", blob)(e)))?;
    let stream: Box<dyn Read> = if head.starts_with(&ZSTD_MAGIC) {
        return Err(LayerFailure::Zstd);
    } else if head.starts_with(&GZIP_MAGIC) {
        // Every member, as Go's gzip reader (which wrote nearly every layer) reads them.
        Box::new(MultiGzDecoder::new(buffered))
    } else {
        Box::new(buffered)
    };
    let mut reader = Capped {
        inner: Hashing {
            inner: stream,
            hasher: Sha256::new(),
        },
        remaining: *budget,
        exceeded: false,
    };
    let result = tar::apply(tree, index, &mut reader).and_then(|()| {
        // Past the end-of-archive marker to the end of the stream: a gzip stream's CRC and
        // length are checked only when its decoder returns Ok(0). Until then nothing is
        // verified.
        io::copy(&mut reader, &mut io::sink())
            .map(drop)
            .map_err(|e| TarError::Apply(ApplyError::Read(e)))
    });
    *budget = reader.remaining;
    match result {
        Ok(()) => {
            let digest: [u8; 32] = reader.inner.hasher.finalize().into();
            Ok(Sha256Digest::new(digest).to_string())
        }
        Err(_) if reader.exceeded => Err(LayerFailure::Cap("the total-size cap")),
        Err(TarError::Format(why)) => Err(LayerFailure::Bad(why)),
        Err(TarError::Apply(ApplyError::Read(e))) => Err(LayerFailure::Bad(describe(&e))),
        Err(TarError::Apply(ApplyError::Cap(cap))) => Err(LayerFailure::Cap(cap)),
        Err(TarError::Apply(ApplyError::Disk(e))) => Err(LayerFailure::Disk(e)),
    }
}

// ---- the cache -------------------------------------------------------------------------------

/// A tree being extracted: removed when dropped uncommitted.
struct Staging {
    dir: PathBuf,
    committed: bool,
}

impl Staging {
    fn new(cache: &BlobCache, key: &Sha256Digest) -> Result<Self, ExtractError> {
        let extracted = cache.root().join("extracted");
        ensure_dir(&extracted)?;
        let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let dir = extracted.join(format!(
            "{TEMP_PREFIX}{}-{}-{n}",
            key.hex(),
            std::process::id()
        ));
        let staging = Self {
            dir,
            committed: false,
        };
        for dir in [staging.dir.clone(), staging.root()] {
            DirBuilder::new()
                .mode(DIR_MODE)
                .create(&dir)
                .map_err(io_error("create", &dir))?;
        }
        Ok(staging)
    }

    fn root(&self) -> PathBuf {
        self.dir.join(ROOT)
    }

    /// Writes the map, then renames the staging directory to the key's name and syncs
    /// `extracted/`, so the name is durable. If another process committed the key first, its
    /// tree is returned when it passes the same checks as a cached one ([`load`]); otherwise this
    /// tree is returned from where it is, uncached, and removed when no longer used. A map is
    /// never paired with another extraction's tree.
    fn commit(
        mut self,
        key: &Sha256Digest,
        kind: &str,
        inputs: &[(Sha256Digest, bool)],
        limits: &Limits,
        map: ArchiveMap,
    ) -> Result<Extracted, ExtractError> {
        let map_path = self.dir.join(MAP);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&map_path)
            .map_err(io_error("create", &map_path))?;
        let mut writer = BufWriter::new(file);
        write_map(&mut writer, kind, inputs, limits, &map)
            .and_then(|()| writer.flush())
            .map_err(io_error("write", &map_path))?;
        writer
            .get_ref()
            .sync_all()
            .map_err(io_error("sync", &map_path))?;
        let extracted = cache_extracted(&self.dir).to_path_buf();
        let target = final_dir(&extracted, key);
        match fs::rename(&self.dir, &target) {
            Ok(()) => {
                self.committed = true;
                File::open(&extracted)
                    .and_then(|dir| dir.sync_all())
                    .map_err(io_error("sync", &extracted))?;
                Ok(Extracted {
                    root: target.join(ROOT),
                    map,
                    _uncached: None,
                })
            }
            // Another process committed the same key meanwhile: rename refuses to replace a
            // non-empty directory.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                existing_dir(&target)?;
                if let Some(winner) = load(&target, kind, inputs, limits) {
                    return Ok(winner);
                }
                self.committed = true;
                Ok(Extracted {
                    root: self.root(),
                    map,
                    _uncached: Some(Arc::new(UncachedTree(self.dir.clone()))),
                })
            }
            Err(e) => Err(io_error("store", &target)(e).into()),
        }
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn cache_extracted(staging: &Path) -> &Path {
    staging.parent().unwrap_or(staging)
}

fn final_dir(extracted: &Path, key: &Sha256Digest) -> PathBuf {
    extracted.join(key.hex())
}

/// The cached generation `key`, if it exists and its tree is intact; using it marks it used, for
/// the age sweep. A generation found damaged is moved aside (to a staging name the sweep
/// removes), never deleted under a reader, so it can be extracted again.
fn cached(
    cache: &BlobCache,
    key: &Sha256Digest,
    kind: &str,
    inputs: &[(Sha256Digest, bool)],
    limits: &Limits,
) -> Result<Option<Extracted>, ExtractError> {
    let extracted = cache.root().join("extracted");
    existing_dir(&extracted)?;
    let dir = final_dir(&extracted, key);
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Err(CacheError::NotADirectory { path: dir }.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error("read", &dir)(e).into()),
    }
    if let Some(found) = load(&dir, kind, inputs, limits) {
        if let Ok(handle) = File::open(&dir) {
            let _ = handle.set_modified(std::time::SystemTime::now());
        }
        return Ok(Some(found));
    }
    let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let aside = extracted.join(format!(
        "{TEMP_PREFIX}damaged-{}-{}-{n}",
        key.hex(),
        std::process::id()
    ));
    match fs::rename(&dir, &aside) {
        Ok(()) => Ok(None),
        // Another process moved it first.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_error("move aside", &dir)(e).into()),
    }
}

/// The extraction in `dir`, if its map is complete and well formed, was made from the same
/// inputs (and the same of them missing) with the same limits by this format, and the tree
/// matches it: every regular file the map says is on disk is there with its size, every symlink
/// it says is on disk is a symlink with the target `Tree::finish` created it with, and every
/// directory is a directory. One `lstat` or `readlink` each, never following a link, which
/// catches a tree cut short by a power loss (file contents aren't synced one by one).
fn load(
    dir: &Path,
    kind: &str,
    inputs: &[(Sha256Digest, bool)],
    limits: &Limits,
) -> Option<Extracted> {
    let root = dir.join(ROOT);
    let map_path = dir.join(MAP);
    let usable = fs::symlink_metadata(&root).is_ok_and(|m| m.file_type().is_dir())
        && fs::symlink_metadata(&map_path).is_ok_and(|m| m.file_type().is_file());
    if !usable {
        return None;
    }
    let file = File::open(&map_path).ok()?;
    let map = read_map(BufReader::new(file), kind, inputs, limits)?;
    let at = |path: &[u8]| root.join(OsStr::from_bytes(path));
    let files = map.entries.iter().all(|e| {
        !matches!(e.kind, FileKind::Regular { .. })
            || !e.on_disk
            || fs::symlink_metadata(at(&e.path))
                .is_ok_and(|m| m.file_type().is_file() && m.len() == e.size)
    });
    let directories = map
        .directories
        .iter()
        .all(|d| fs::symlink_metadata(at(&d.path)).is_ok_and(|m| m.file_type().is_dir()));
    // `read_link` fails on anything but a symlink, and never follows one.
    let intact = files
        && directories
        && tree::link_targets(&map).is_some_and(|links| {
            links.iter().all(|(path, target)| {
                fs::read_link(at(path)).is_ok_and(|t| t.as_os_str().as_bytes() == target.as_slice())
            })
        });
    intact.then_some(Extracted {
        root,
        map,
        _uncached: None,
    })
}

// ---- the map file ----------------------------------------------------------------------------
//
// Lines of space-separated fields; every byte string is hex, so nothing an archive names can
// break a line:
//
//   karst-extracted 4
//   kind <zip|image|lambda>
//   limits <max_total_bytes> <max_files> <max_file_bytes> <max_path_bytes>
//   input <sha256 hex> <present|missing>        one per input, in order
//   diff <index> <sha256:hex | ->               images only
//   status <complete|partial|unavailable> [<hex reason>]
//   dir <octal mode> <hex path>                 one per directory
//   entry <r|l|o> <octal mode> <size> <blob hex | -> <source> <on disk 1|0> <hex path>
//         [<hex target>]
//   end

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digits = text.as_bytes();
    let (pairs, _) = digits.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[h, l]| {
            let v = |d: u8| {
                char::from(d)
                    .to_digit(16)
                    .and_then(|v| u8::try_from(v).ok())
            };
            Some((v(h)? << 4) | v(l)?)
        })
        .collect()
}

fn presence(present: bool) -> &'static str {
    if present { "present" } else { "missing" }
}

fn write_map(
    out: &mut impl Write,
    kind: &str,
    inputs: &[(Sha256Digest, bool)],
    limits: &Limits,
    map: &ArchiveMap,
) -> io::Result<()> {
    writeln!(out, "{FORMAT}")?;
    writeln!(out, "kind {kind}")?;
    writeln!(out, "{}", limits_line(limits))?;
    for (input, present) in inputs {
        writeln!(out, "input {} {}", input.hex(), presence(*present))?;
    }
    for (i, diff) in map.diff_ids.iter().enumerate() {
        writeln!(out, "diff {i} {}", diff.as_deref().unwrap_or("-"))?;
    }
    match &map.status {
        FilesStatus::Complete => writeln!(out, "status complete")?,
        FilesStatus::Partial { reason } => {
            writeln!(out, "status partial {}", hex(reason.as_bytes()))?;
        }
        FilesStatus::Unavailable { reason } => {
            writeln!(out, "status unavailable {}", hex(reason.as_bytes()))?;
        }
    }
    for d in &map.directories {
        writeln!(out, "dir {:o} {}", d.mode, hex(&d.path))?;
    }
    for e in &map.entries {
        let (tag, blob, target) = match &e.kind {
            FileKind::Regular { blob } => ("r", blob.map(|b| b.to_string()), None),
            FileKind::Symlink { target } => ("l", None, Some(hex(target))),
            FileKind::Other => ("o", None, None),
        };
        write!(
            out,
            "entry {tag} {:o} {} {} {} {} {}",
            e.mode,
            e.size,
            blob.as_deref().unwrap_or("-"),
            e.source,
            u8::from(e.on_disk),
            hex(&e.path)
        )?;
        if let Some(target) = target {
            write!(out, " {target}")?;
        }
        writeln!(out)?;
    }
    writeln!(out, "end")
}

/// The map in `input`, if it is complete, well formed and was made from the same inputs with
/// the same limits by this format; `None` otherwise.
fn read_map(
    input: impl BufRead,
    kind: &str,
    inputs: &[(Sha256Digest, bool)],
    limits: &Limits,
) -> Option<ArchiveMap> {
    let mut lines = input.lines();
    let mut next = || lines.next()?.ok();
    if next()? != FORMAT || next()? != format!("kind {kind}") {
        return None;
    }
    if next()? != limits_line(limits) {
        return None;
    }
    for (input, present) in inputs {
        if next()? != format!("input {} {}", input.hex(), presence(*present)) {
            return None;
        }
    }
    let mut diff_ids = Vec::new();
    let mut line = next()?;
    while let Some(rest) = line.strip_prefix("diff ") {
        let (index, diff) = rest.split_once(' ')?;
        if index.parse::<usize>().ok()? != diff_ids.len() {
            return None;
        }
        diff_ids.push((diff != "-").then(|| diff.to_owned()));
        line = next()?;
    }
    let reason = |hex: Option<&str>| String::from_utf8(unhex(hex?)?).ok();
    let mut fields = line.split(' ');
    let status = match (fields.next()?, fields.next()?) {
        ("status", "complete") => FilesStatus::Complete,
        ("status", "partial") => FilesStatus::Partial {
            reason: reason(fields.next())?,
        },
        ("status", "unavailable") => FilesStatus::Unavailable {
            reason: reason(fields.next())?,
        },
        _ => return None,
    };
    let mut entries = Vec::new();
    let mut directories = Vec::new();
    loop {
        let line = next()?;
        if line == "end" {
            break;
        }
        let mut f = line.split(' ');
        match f.next()? {
            "entry" => {}
            "dir" => {
                let mode = u32::from_str_radix(f.next()?, 8).ok()?;
                let path = unhex(f.next()?)?;
                directories.push(MapDir { path, mode });
                continue;
            }
            _ => return None,
        }
        let tag = f.next()?;
        let mode = u32::from_str_radix(f.next()?, 8).ok()?;
        let size = f.next()?.parse().ok()?;
        let blob = f.next()?;
        let source = f.next()?.parse().ok()?;
        let on_disk = match f.next()? {
            "1" => true,
            "0" => false,
            _ => return None,
        };
        let path = unhex(f.next()?)?;
        let kind = match tag {
            "r" => FileKind::Regular {
                blob: match blob {
                    "-" => None,
                    text => Some(text.parse::<BlobId>().ok()?),
                },
            },
            "l" => FileKind::Symlink {
                target: unhex(f.next()?)?,
            },
            "o" => FileKind::Other,
            _ => return None,
        };
        entries.push(MapEntry {
            path,
            kind,
            size,
            mode,
            source,
            on_disk,
        });
    }
    Some(ArchiveMap {
        entries,
        directories,
        diff_ids,
        status,
    })
}
