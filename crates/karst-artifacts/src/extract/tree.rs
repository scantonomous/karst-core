//! The tree an extraction builds: a directory on disk and, beside it, an exact map of what is in
//! it. Every extraction rule that concerns where a file lands is enforced here, once, for tar
//! layers, zips and Lambda composition alike.
//!
//! **The invariant.** Every ancestor of every entry in the map is a directory node, and every
//! directory node is a real directory on disk that this tree created. Entries are only ever
//! created at a path whose ancestors were resolved through the map, never through the disk, so
//! no file system call here ever follows a symlink:
//! - a symlink in the archive is recorded in the map with its target as written; when a later
//!   entry's path runs through it, the link is resolved in the map, inside the root (`..` stops
//!   at the root and an absolute target starts from it), the way container runtimes resolve
//!   layer paths. No link exists on disk while the tree is built. [`Tree::finish`] creates each
//!   one with its target rewritten to the relative path, from the link's directory, to its
//!   in-root resolution, which names no symlink; a link that can't be resolved (a loop, an
//!   empty target, a path through a file) is not created. So no link in a finished tree leads
//!   outside it, whoever follows it;
//! - a path that runs through a file (not a directory or a symlink) is refused, never resolved by
//!   deleting the file;
//! - files are created with `O_CREAT | O_EXCL`, which fails on any existing name, a dangling
//!   symlink included;
//! - whatever was at a path is removed (as a name: `remove_file` never follows a link, and
//!   `remove_dir` removes only an empty directory) before the new entry is created.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use karst_base::artifact::{BlobId, FileKind, FilesStatus};
use sha1::{Digest, Sha1};

use super::path::{self, PathError};
use super::{ArchiveMap, Limits, MapDir, MapEntry};
use crate::cache::{CacheError, DIR_MODE, io_error};

/// Symlinks followed while resolving one path, as Linux allows (`MAXSYMLINKS`).
const MAX_LINK_HOPS: u32 = 40;
/// Components processed while resolving one path: bounds the work a chain of links pointing at
/// long paths can cause.
const MAX_RESOLVE_STEPS: usize = 4096;
/// The longest symlink target kept, as Linux allows.
pub(crate) const MAX_LINK_TARGET: usize = 4095;
/// OCI whiteouts (image-spec `layer.md`): `.wh.<name>` deletes `<name>` from lower layers, and
/// `.wh..wh..opq` deletes everything lower layers put in its directory.
const WHITEOUT: &[u8] = b".wh.";
const OPAQUE: &[u8] = b".wh..wh..opq";
/// Other `.wh..wh.` names are AUFS bookkeeping, never content.
const AUFS_META: &[u8] = b".wh..wh.";
/// Nodes all of an artifact's whiteouts may walk, per node `max_files` allows. A whiteout walks
/// everything under its directory and skips what its own layer wrote, so without a cap a layer
/// of files followed by as many opaque whiteouts costs their product.
const WHITEOUT_WORK_PER_FILE: u64 = 4;
/// How often, in entries, the staging directory is touched so a sweep never takes it for an
/// abandoned one.
const HEARTBEAT_EVERY: u64 = 4096;
const COPY_BUFFER: usize = 64 * 1024;

const LOOP: &str = "entries whose paths resolve through too many symlinks";
const FS_REFUSED: &str =
    "entries the file system refused for their names (too long, a loop, a conflict)";
const LONG_REWRITE: &str = "symlinks whose rewritten in-root target is too long to create";
const THROUGH_FILE: &str = "entries whose paths run through a file";
const EMPTY_LINK: &str = "entries whose paths run through a symlink with an empty target";
/// Where a zip entry is written and verified before it replaces anything: in the staging
/// directory, beside the tree.
const INCOMING: &str = "incoming";
const BAD_HARD_LINK: &str =
    "hard links to something that is not a regular file earlier in the artifact";
const BAD_SYMLINK: &str = "symlinks with a NUL byte or an over-long target";
const ROOT_NOT_DIR: &str = "entries that would replace the root";
const EMPTY_WHITEOUT: &str = "whiteouts with no name";
pub(crate) const UNHASHED: &str =
    "regular files over the per-file size cap, listed without a blob ID";

/// The bytes the map holds for a node under a key of `key_len` bytes: the key, and a symlink's
/// target.
fn retained(key_len: usize, node: &Node) -> u64 {
    let target = match &node.kind {
        NodeKind::Symlink(target) => target.len(),
        _ => 0,
    };
    (key_len + target) as u64
}

/// The mode kept for a file: permission and sticky bits, without setuid and setgid.
pub(crate) fn clean_mode(mode: u32) -> u32 {
    mode & 0o7777 & !0o6000
}

#[derive(Debug, Clone)]
pub(crate) enum NodeKind {
    Dir,
    /// `stored` is false for a file over the per-file cap: listed, never written.
    Regular {
        blob: Option<BlobId>,
        stored: bool,
    },
    Symlink(Vec<u8>),
    /// A FIFO or socket: listed, never created.
    Other,
}

#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub(crate) kind: NodeKind,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    /// Which input (image layer, or artifact of a composition) last wrote it.
    pub(crate) layer: usize,
}

/// What an archive entry is, with its content where it has one.
pub(crate) enum Content<'a> {
    Dir,
    /// `data` yields exactly `size` bytes; the caller drains whatever is left unread.
    Regular {
        size: u64,
        data: &'a mut dyn Read,
    },
    /// A regular file whose content was never read, being over a per-file cap where it came
    /// from (a composition's input).
    Unhashed {
        size: u64,
    },
    /// A regular file already written and verified at `from` (in the staging directory), moved
    /// into place only now, so a bad entry never replaces a good one (zip duplicates).
    Staged {
        from: PathBuf,
        blob: BlobId,
        size: u64,
    },
    /// A stored regular file in another extracted tree, hard-linked in (composition).
    Linked {
        from: PathBuf,
        blob: BlobId,
        size: u64,
    },
    Symlink(Vec<u8>),
    /// Archive-relative path of an earlier regular file.
    HardLink(Vec<u8>),
    Fifo,
    /// Character and block devices: dropped.
    Device,
}

/// Why applying an entry stopped the archive. A refused entry is not an error: it is counted
/// and the map becomes partial.
#[derive(Debug)]
pub(crate) enum ApplyError {
    /// Reading the entry's content failed: the archive stream is corrupt or truncated.
    Read(io::Error),
    /// A cap was hit; nothing more of the artifact is read.
    Cap(&'static str),
    /// Writing the tree failed: the whole extraction fails.
    Disk(CacheError),
}

pub(crate) struct Tree {
    disk: PathBuf,
    /// The staging directory holding `disk`: touched as the tree grows, and where zip entries
    /// are verified.
    scratch: PathBuf,
    nodes: BTreeMap<Vec<u8>, Node>,
    limits: Limits,
    whiteouts: bool,
    /// Nodes created, implicit directories included, against `max_files`.
    entries: u64,
    /// Nodes whiteouts walked, against [`WHITEOUT_WORK_PER_FILE`] times `max_files`.
    whiteout_visits: u64,
    /// Bytes of the map's keys and of its symlinks' targets, against `max_path_bytes`: bounds
    /// the memory the map holds.
    path_bytes: u64,
    /// Entries refused, by reason: each makes the map partial.
    skipped: BTreeMap<&'static str, u64>,
    /// Whole-input problems (a layer that couldn't be applied), each making the map partial.
    notes: Vec<String>,
    buffer: Vec<u8>,
}

impl From<CacheError> for ApplyError {
    fn from(e: CacheError) -> Self {
        Self::Disk(e)
    }
}

/// Whether a file system error was caused by the entry's own, archive-chosen name or shape (a
/// name too long once under the staging root, a loop, a name that appeared meanwhile), so the
/// entry is skipped, rather than by the local disk (full, failing), which fails the extraction.
fn entry_caused(kind: io::ErrorKind) -> bool {
    /// `ELOOP` on Linux; its `ErrorKind` has no stable name.
    const ELOOP: i32 = 40;
    matches!(
        kind,
        io::ErrorKind::InvalidFilename
            | io::ErrorKind::AlreadyExists
            | io::ErrorKind::NotADirectory
            | io::ErrorKind::IsADirectory
            | io::ErrorKind::DirectoryNotEmpty
    ) || kind == io::Error::from_raw_os_error(ELOOP).kind()
}

/// Whether `error` should skip the entry rather than fail the extraction.
pub(crate) fn skippable(error: &ApplyError) -> bool {
    matches!(error, ApplyError::Disk(CacheError::Io { kind, .. }) if entry_caused(*kind))
}

fn disk_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> ApplyError {
    let error = io_error(action, path);
    move |e| ApplyError::Disk(error(e))
}

impl Tree {
    /// A tree rooted at the existing, empty directory `disk`, inside the staging directory
    /// `scratch`. `whiteouts` applies OCI whiteout names (image layers); without it they are
    /// ordinary files (zips).
    pub(crate) fn new(disk: PathBuf, scratch: PathBuf, limits: Limits, whiteouts: bool) -> Self {
        Self {
            disk,
            scratch,
            nodes: BTreeMap::new(),
            limits,
            whiteouts,
            entries: 0,
            whiteout_visits: 0,
            path_bytes: 0,
            skipped: BTreeMap::new(),
            notes: Vec::new(),
            buffer: Vec::new(),
        }
    }

    pub(crate) fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Records a whole-input problem; the map becomes partial.
    pub(crate) fn note(&mut self, note: String) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// Records a refused entry; the map becomes partial.
    pub(crate) fn skip(&mut self, reason: &'static str) {
        *self.skipped.entry(reason).or_default() += 1;
    }

    pub(crate) fn touch(&self) {
        if let Ok(handle) = File::open(&self.scratch) {
            let _ = handle.set_modified(SystemTime::now());
        }
    }

    fn disk_path(&self, key: &[u8]) -> PathBuf {
        self.disk.join(OsStr::from_bytes(key))
    }

    /// Applies one entry named `raw` (as the archive spells it) from input `layer`. Returns the
    /// key it was stored under, or `None` if it was refused, dropped, or a whiteout. A
    /// `Content::Regular` is read only as far as this needs: the caller drains the rest.
    ///
    /// A file system error the entry's name caused (see `entry_caused`) skips the entry; only
    /// local disk failures are errors.
    pub(crate) fn apply(
        &mut self,
        raw: &[u8],
        content: Content<'_>,
        mode: u32,
        layer: usize,
    ) -> Result<Option<Vec<u8>>, ApplyError> {
        match self.apply_entry(raw, content, mode, layer) {
            Err(error) if skippable(&error) => {
                self.skip(FS_REFUSED);
                Ok(None)
            }
            other => other,
        }
    }

    /// Counts one more node against `max_files`.
    fn charge(&mut self) -> Result<(), ApplyError> {
        self.entries += 1;
        if self.entries > self.limits.max_files {
            return Err(ApplyError::Cap("the file-count cap"));
        }
        if self.entries.is_multiple_of(HEARTBEAT_EVERY) {
            self.touch();
        }
        Ok(())
    }

    /// Fails if `len` more bytes of keys or link targets would take the map past
    /// `max_path_bytes`.
    fn check_path_bytes(&self, len: usize) -> Result<(), ApplyError> {
        if self.path_bytes.saturating_add(len as u64) > self.limits.max_path_bytes {
            return Err(ApplyError::Cap("the path-bytes cap"));
        }
        Ok(())
    }

    fn insert_node(&mut self, key: Vec<u8>, node: Node) {
        let added = retained(key.len(), &node);
        let len = key.len();
        if let Some(old) = self.nodes.insert(key, node) {
            self.path_bytes -= retained(len, &old);
        }
        self.path_bytes += added;
    }

    fn apply_entry(
        &mut self,
        raw: &[u8],
        content: Content<'_>,
        mode: u32,
        layer: usize,
    ) -> Result<Option<Vec<u8>>, ApplyError> {
        self.charge()?;
        let components = match path::components(raw) {
            Ok(components) => components,
            Err(error) => {
                self.skip(error.reason());
                return Ok(None);
            }
        };
        let Some(last) = components.last() else {
            if !matches!(content, Content::Dir) {
                self.skip(ROOT_NOT_DIR);
            }
            return Ok(None);
        };
        if self.whiteouts && last.starts_with(WHITEOUT) {
            self.whiteout(&components, layer)?;
            return Ok(None);
        }
        let resolved = match self.resolve(&components) {
            Ok(resolved) => resolved,
            Err(reason) => {
                self.skip(reason);
                return Ok(None);
            }
        };
        let key = path::join(&resolved);
        self.check_path_bytes(key.len())?;
        let parents = resolved.split_last().map_or(&[][..], |(_, p)| p);
        let mode = clean_mode(mode);
        let node = |kind: NodeKind, size: u64| Node {
            kind,
            size,
            mode,
            layer,
        };
        match content {
            Content::Dir => {
                self.ensure_dirs(&resolved, layer)?;
                if let Some(dir) = self.nodes.get_mut(&key) {
                    dir.mode = mode;
                    dir.layer = layer;
                }
            }
            Content::Device => {
                // Dropped, but it still replaces whatever an earlier layer had there.
                self.remove(&key)?;
                return Ok(None);
            }
            Content::Fifo => {
                self.replace(parents, &key, layer)?;
                self.insert_node(key.clone(), node(NodeKind::Other, 0));
            }
            Content::Symlink(target) => {
                if target.contains(&0) || target.len() > MAX_LINK_TARGET {
                    self.skip(BAD_SYMLINK);
                    return Ok(None);
                }
                // The target is held in the map like a key: charged against the same cap.
                self.check_path_bytes(key.len() + target.len())?;
                // Created on disk only by `finish`, once every layer is applied.
                self.replace(parents, &key, layer)?;
                let size = target.len() as u64;
                self.insert_node(key.clone(), node(NodeKind::Symlink(target), size));
            }
            Content::HardLink(target) => {
                return self.hard_link(&target, &resolved, key, layer);
            }
            Content::Regular { size, data } => {
                self.replace(parents, &key, layer)?;
                if size > self.limits.max_file_bytes {
                    self.skip(UNHASHED);
                    let kind = NodeKind::Regular {
                        blob: None,
                        stored: false,
                    };
                    self.insert_node(key.clone(), node(kind, size));
                    return Ok(Some(key));
                }
                let at = self.disk_path(&key);
                let blob = self.write_to(&at, size, data, mode)?;
                let kind = NodeKind::Regular {
                    blob: Some(blob),
                    stored: true,
                };
                self.insert_node(key.clone(), node(kind, size));
            }
            Content::Unhashed { size } => {
                self.replace(parents, &key, layer)?;
                self.skip(UNHASHED);
                let kind = NodeKind::Regular {
                    blob: None,
                    stored: false,
                };
                self.insert_node(key.clone(), node(kind, size));
            }
            Content::Staged { from, blob, size } => {
                self.replace(parents, &key, layer)?;
                let at = self.disk_path(&key);
                fs::rename(&from, &at).map_err(disk_error("store", &at))?;
                let kind = NodeKind::Regular {
                    blob: Some(blob),
                    stored: true,
                };
                self.insert_node(key.clone(), node(kind, size));
            }
            Content::Linked { from, blob, size } => {
                self.replace(parents, &key, layer)?;
                // The source is a file Karst wrote in another tree; never a link to elsewhere.
                let is_file = fs::symlink_metadata(&from).is_ok_and(|m| m.file_type().is_file());
                if !is_file {
                    return Err(ApplyError::Disk(CacheError::Io {
                        action: "link from",
                        path: from,
                        kind: io::ErrorKind::InvalidData,
                    }));
                }
                let at = self.disk_path(&key);
                fs::hard_link(&from, &at).map_err(disk_error("link", &at))?;
                let kind = NodeKind::Regular {
                    blob: Some(blob),
                    stored: true,
                };
                self.insert_node(key.clone(), node(kind, size));
            }
        }
        Ok(Some(key))
    }

    /// Removes the entry stored under `key` and everything under it.
    fn discard(&mut self, key: &[u8]) -> Result<(), CacheError> {
        for k in self.subtree(key, true).iter().rev() {
            self.remove_one(k)?;
        }
        Ok(())
    }

    /// Removes every non-directory entry input `layer` wrote: a layer that failed part way is
    /// unverified (its gzip footer was never checked) and unidentified (no diff ID), so none of
    /// its files are kept. What it deleted from lower layers stays deleted; the map is partial.
    pub(crate) fn drop_layer(&mut self, layer: usize) -> Result<(), CacheError> {
        let keys: Vec<Vec<u8>> = self
            .nodes
            .iter()
            .filter(|(_, n)| n.layer == layer && !matches!(n.kind, NodeKind::Dir))
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys {
            self.remove_one(&key)?;
        }
        Ok(())
    }

    fn hard_link(
        &mut self,
        target: &[u8],
        resolved: &[Vec<u8>],
        key: Vec<u8>,
        layer: usize,
    ) -> Result<Option<Vec<u8>>, ApplyError> {
        let target_key = match path::components(target) {
            Ok(components) if !components.is_empty() => match self.resolve(&components) {
                Ok(resolved) => path::join(&resolved),
                Err(reason) => {
                    self.skip(reason);
                    return Ok(None);
                }
            },
            Ok(_) | Err(_) => {
                self.skip(BAD_HARD_LINK);
                return Ok(None);
            }
        };
        if target_key == key {
            return Ok(self.nodes.contains_key(&key).then_some(key));
        }
        let parents = resolved.split_last().map_or(&[][..], |(_, p)| p);
        self.replace(parents, &key, layer)?;
        // Looked up after `replace`, which may have replaced the target (an ancestor of the new
        // path) with a directory.
        let Some(Node {
            kind: NodeKind::Regular { blob, stored },
            size,
            mode,
            ..
        }) = self.nodes.get(&target_key).cloned()
        else {
            self.skip(BAD_HARD_LINK);
            return Ok(None);
        };
        if stored {
            let from = self.disk_path(&target_key);
            let at = self.disk_path(&key);
            fs::hard_link(&from, &at).map_err(disk_error("link", &at))?;
        }
        self.insert_node(
            key.clone(),
            Node {
                kind: NodeKind::Regular { blob, stored },
                size,
                mode,
                layer,
            },
        );
        Ok(Some(key))
    }

    /// Makes `key`'s parents directories and clears `key` itself, for a new non-directory.
    fn replace(&mut self, parents: &[Vec<u8>], key: &[u8], layer: usize) -> Result<(), ApplyError> {
        self.ensure_dirs(parents, layer)?;
        self.remove(key)
    }

    fn whiteout(&mut self, components: &[&[u8]], layer: usize) -> Result<(), ApplyError> {
        let resolved = match self.resolve(components) {
            Ok(resolved) => resolved,
            Err(reason) => {
                self.skip(reason);
                return Ok(());
            }
        };
        let Some((name, parent)) = resolved.split_last() else {
            return Ok(());
        };
        if name.as_slice() == OPAQUE {
            self.ensure_dirs(parent, layer)?;
            return self.remove_lower(&path::join(parent), layer, false);
        }
        if name.starts_with(AUFS_META) {
            return Ok(());
        }
        let Some(target) = name.get(WHITEOUT.len()..).filter(|t| !t.is_empty()) else {
            self.skip(EMPTY_WHITEOUT);
            return Ok(());
        };
        let mut key = path::join(parent);
        if !key.is_empty() {
            key.push(b'/');
        }
        key.extend_from_slice(target);
        self.remove_lower(&key, layer, true)
    }

    /// `components` with every ancestor resolved through the map's symlinks, inside the root;
    /// the last component is kept as it is (a new entry replaces a link, never writes through
    /// it). The result names no symlink but possibly its last component, and every ancestor in
    /// it is a directory or doesn't exist yet.
    fn resolve(&self, components: &[&[u8]]) -> Result<Vec<Vec<u8>>, &'static str> {
        let Some((last, parents)) = components.split_last() else {
            return Ok(Vec::new());
        };
        let queue = parents.iter().map(|c| c.to_vec()).collect();
        let mut current = walk(&self.nodes, Vec::new(), queue, true)?;
        current.push(last.to_vec());
        path::check_length(&current).map_err(PathError::reason)?;
        Ok(current)
    }

    /// Creates every symlink of the finished map on disk, its target rewritten to the relative
    /// path from its directory to its full in-root resolution; returns the keys of links that
    /// could not be resolved, which are not created.
    ///
    /// A rewritten target too long to create, or a link the file system refuses for its name,
    /// is not created either, and makes the map partial.
    fn materialize_links(&mut self) -> Result<Vec<Vec<u8>>, CacheError> {
        let mut unresolved = Vec::new();
        let mut refused: Vec<&'static str> = Vec::new();
        for (key, node) in &self.nodes {
            let NodeKind::Symlink(target) = &node.kind else {
                continue;
            };
            let relative = match rewrite(&self.nodes, key, target) {
                Ok(relative) => relative,
                Err(Unmade::Unresolved) => {
                    unresolved.push(key.clone());
                    continue;
                }
                Err(Unmade::TooLong) => {
                    unresolved.push(key.clone());
                    refused.push(LONG_REWRITE);
                    continue;
                }
            };
            let at = self.disk_path(key);
            match std::os::unix::fs::symlink(OsStr::from_bytes(&relative), &at) {
                Ok(()) => {}
                Err(e) if entry_caused(e.kind()) => {
                    unresolved.push(key.clone());
                    refused.push(FS_REFUSED);
                }
                Err(e) => return Err(io_error("create a symlink at", &at)(e)),
            }
        }
        for reason in refused {
            self.skip(reason);
        }
        Ok(unresolved)
    }

    /// Makes every prefix of `dirs` a directory, replacing any non-directory in the way (a
    /// later layer's directory replaces an earlier layer's file).
    fn ensure_dirs(&mut self, dirs: &[Vec<u8>], layer: usize) -> Result<(), ApplyError> {
        let mut key = Vec::new();
        for (i, component) in dirs.iter().enumerate() {
            if i > 0 {
                key.push(b'/');
            }
            key.extend_from_slice(component);
            match self
                .nodes
                .get(&key)
                .map(|n| matches!(n.kind, NodeKind::Dir))
            {
                Some(true) => continue,
                Some(false) => self.remove(&key)?,
                None => {}
            }
            // Implicit directories are nodes like any other: charged against the caps.
            self.charge()?;
            self.check_path_bytes(key.len())?;
            let at = self.disk_path(&key);
            match DirBuilder::new().mode(DIR_MODE).create(&at) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    // Never adopted: the map says nothing is there, so the disk must agree.
                    let is_dir = fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_dir());
                    if !is_dir {
                        // Something appeared there meanwhile: the entry is skipped.
                        return Err(ApplyError::Disk(CacheError::Io {
                            action: "create",
                            path: at,
                            kind: io::ErrorKind::AlreadyExists,
                        }));
                    }
                }
                Err(e) => return Err(disk_error("create", &at)(e)),
            }
            self.insert_node(
                key.clone(),
                Node {
                    kind: NodeKind::Dir,
                    size: 0,
                    mode: 0o755,
                    layer,
                },
            );
        }
        Ok(())
    }

    /// `key` and everything under it, sorted, so that in reverse every entry comes before its
    /// parent. The empty key is the root: everything.
    fn subtree(&self, key: &[u8], include_self: bool) -> Vec<Vec<u8>> {
        if key.is_empty() {
            return self.nodes.keys().cloned().collect();
        }
        let mut out = Vec::new();
        if include_self && self.nodes.contains_key(key) {
            out.push(key.to_vec());
        }
        let mut prefix = key.to_vec();
        prefix.push(b'/');
        out.extend(
            self.nodes
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(k, _)| k.clone()),
        );
        out
    }

    fn has_children(&self, key: &[u8]) -> bool {
        let mut prefix = key.to_vec();
        prefix.push(b'/');
        self.nodes
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
    }

    /// Removes `key` and everything under it.
    fn remove(&mut self, key: &[u8]) -> Result<(), ApplyError> {
        Ok(self.discard(key)?)
    }

    /// A whiteout: removes what layers below `layer` put at `key` (with `include_self`) and
    /// under it. What this layer wrote stays; so does a directory still holding it.
    fn remove_lower(
        &mut self,
        key: &[u8],
        layer: usize,
        include_self: bool,
    ) -> Result<(), ApplyError> {
        let keys = self.subtree(key, include_self);
        self.whiteout_visits = self.whiteout_visits.saturating_add(keys.len() as u64);
        if self.whiteout_visits > self.limits.max_files.saturating_mul(WHITEOUT_WORK_PER_FILE) {
            return Err(ApplyError::Cap("the whiteout work cap"));
        }
        for k in keys.iter().rev() {
            let Some(node) = self.nodes.get(k) else {
                continue;
            };
            if node.layer >= layer || (matches!(node.kind, NodeKind::Dir) && self.has_children(k)) {
                continue;
            }
            self.remove_one(k)?;
        }
        Ok(())
    }

    /// Removes one node, and its name on disk. Its children must already be gone.
    fn remove_one(&mut self, key: &[u8]) -> Result<(), CacheError> {
        let Some(node) = self.nodes.remove(key) else {
            return Ok(());
        };
        self.path_bytes -= retained(key.len(), &node);
        let at = self.disk_path(key);
        let removed = match node.kind {
            NodeKind::Dir => fs::remove_dir(&at),
            NodeKind::Regular { stored: true, .. } => fs::remove_file(&at),
            // Symlinks exist on disk only once the tree is finished.
            NodeKind::Regular { stored: false, .. } | NodeKind::Symlink(_) | NodeKind::Other => {
                return Ok(());
            }
        };
        match removed {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_error("remove", &at)(e)),
        }
    }

    /// Writes a zip entry's content to the staging directory, for the caller to verify and then
    /// apply as [`Content::Staged`] (or remove with [`Tree::unstage`]).
    pub(crate) fn stage(
        &mut self,
        size: u64,
        data: &mut dyn Read,
        mode: u32,
    ) -> Result<(PathBuf, BlobId), ApplyError> {
        let at = self.scratch.join(INCOMING);
        self.unstage()?;
        let blob = self.write_to(&at, size, data, mode)?;
        Ok((at, blob))
    }

    /// Removes a staged entry, if one is left.
    pub(crate) fn unstage(&self) -> Result<(), CacheError> {
        let at = self.scratch.join(INCOMING);
        match fs::remove_file(&at) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_error("remove", &at)(e)),
            Ok(()) | Err(_) => Ok(()),
        }
    }

    /// Writes exactly `size` bytes from `data` to a new file at `at`, hashing them as a git
    /// blob. On any failure the file is removed and nothing is recorded.
    fn write_to(
        &mut self,
        at: &Path,
        size: u64,
        data: &mut dyn Read,
        mode: u32,
    ) -> Result<BlobId, ApplyError> {
        let at = at.to_path_buf();
        let file_mode = if mode & 0o111 != 0 { 0o700 } else { 0o600 };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(file_mode)
            .open(&at)
            .map_err(disk_error("create", &at))?;
        let mut hasher = Sha1::new();
        hasher.update(format!("blob {size}\0").as_bytes());
        let mut buffer = std::mem::take(&mut self.buffer);
        buffer.resize(COPY_BUFFER, 0);
        let mut written = 0u64;
        let result = loop {
            let n = match data.read(&mut buffer) {
                Ok(0) => break Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(ApplyError::Read(e)),
            };
            let Some(chunk) = buffer.get(..n) else {
                break Err(ApplyError::Read(io::ErrorKind::InvalidData.into()));
            };
            written += n as u64;
            if written > size {
                break Err(ApplyError::Read(io::ErrorKind::InvalidData.into()));
            }
            hasher.update(chunk);
            if let Err(e) = file.write_all(chunk) {
                break Err(disk_error("write", &at)(e));
            }
        };
        self.buffer = buffer;
        let result = result.and_then(|()| {
            if written == size {
                Ok(())
            } else {
                Err(ApplyError::Read(io::ErrorKind::UnexpectedEof.into()))
            }
        });
        if let Err(error) = result {
            drop(file);
            let _ = fs::remove_file(&at);
            return Err(error);
        }
        Ok(BlobId::from_bytes(hasher.finalize().into()))
    }

    /// Creates the symlinks on disk and returns the map: every non-directory entry, sorted by
    /// path, and how complete it is. `unavailable` empties it.
    pub(crate) fn finish(
        mut self,
        diff_ids: Vec<Option<String>>,
        unavailable: Option<String>,
    ) -> Result<ArchiveMap, CacheError> {
        self.unstage()?;
        if let Some(reason) = unavailable {
            return Ok(ArchiveMap {
                entries: Vec::new(),
                directories: Vec::new(),
                diff_ids,
                status: FilesStatus::Unavailable { reason },
            });
        }
        let unresolved = self.materialize_links()?;
        let mut directories = Vec::new();
        let entries = self
            .nodes
            .into_iter()
            .filter_map(|(path, node)| {
                let (kind, on_disk) = match node.kind {
                    NodeKind::Dir => {
                        directories.push(MapDir {
                            path,
                            mode: node.mode,
                        });
                        return None;
                    }
                    NodeKind::Regular { blob, stored } => (FileKind::Regular { blob }, stored),
                    NodeKind::Symlink(target) => {
                        let created = unresolved.binary_search(&path).is_err();
                        (FileKind::Symlink { target }, created)
                    }
                    NodeKind::Other => (FileKind::Other, false),
                };
                Some(MapEntry {
                    path,
                    kind,
                    size: node.size,
                    mode: node.mode,
                    source: node.layer,
                    on_disk,
                })
            })
            .collect();
        let mut reasons = self.notes;
        reasons.extend(
            self.skipped
                .iter()
                .map(|(reason, count)| format!("{reason}: {count}")),
        );
        let status = if reasons.is_empty() {
            FilesStatus::Complete
        } else {
            FilesStatus::Partial {
                reason: reasons.join("; "),
            }
        };
        Ok(ArchiveMap {
            entries,
            directories,
            diff_ids,
            status,
        })
    }
}

/// Resolves `queue` from the directory `start` (a resolved path), following every symlink in
/// `nodes`, inside the root. `trailing` says another component follows the queue, so even its
/// last component must be a directory to pass through.
fn walk(
    nodes: &BTreeMap<Vec<u8>, Node>,
    start: Vec<Vec<u8>>,
    mut queue: VecDeque<Vec<u8>>,
    trailing: bool,
) -> Result<Vec<Vec<u8>>, &'static str> {
    // `key` is `current` joined; `ends[i]` is its length before component `i`.
    let mut ends: Vec<usize> = Vec::with_capacity(start.len());
    let mut key: Vec<u8> = Vec::new();
    for component in &start {
        ends.push(key.len());
        if !key.is_empty() {
            key.push(b'/');
        }
        key.extend_from_slice(component);
    }
    let mut current = start;
    let (mut hops, mut steps) = (0u32, 0usize);
    while let Some(component) = queue.pop_front() {
        steps += 1;
        if steps > MAX_RESOLVE_STEPS {
            return Err(LOOP);
        }
        match component.as_slice() {
            b"" | b"." => continue,
            b".." => {
                if let Some(end) = ends.pop() {
                    key.truncate(end);
                    current.pop();
                }
                continue;
            }
            _ => {}
        }
        ends.push(key.len());
        if !key.is_empty() {
            key.push(b'/');
        }
        key.extend_from_slice(&component);
        current.push(component);
        let intermediate = trailing || !queue.is_empty();
        let target = match nodes.get(&key).map(|n| &n.kind) {
            Some(NodeKind::Symlink(target)) if target.is_empty() => return Err(EMPTY_LINK),
            Some(NodeKind::Symlink(target)) => target.clone(),
            Some(NodeKind::Regular { .. } | NodeKind::Other) if intermediate => {
                return Err(THROUGH_FILE);
            }
            Some(_) | None => continue,
        };
        hops += 1;
        if hops > MAX_LINK_HOPS {
            return Err(LOOP);
        }
        if let Some(end) = ends.pop() {
            key.truncate(end);
            current.pop();
        }
        if target.first() == Some(&b'/') {
            key.clear();
            ends.clear();
            current.clear();
        }
        for part in target.split(|&b| b == b'/').rev() {
            queue.push_front(part.to_vec());
        }
    }
    Ok(current)
}

/// Why a symlink of the map is not created on disk.
enum Unmade {
    /// Its target can't be resolved inside the root: a loop, an empty target, a path through a
    /// file.
    Unresolved,
    /// Its rewritten target is longer than a link's target may be.
    TooLong,
}

/// The target the link at `key`, with archive target `target`, is created with: the relative
/// path from its directory to the target's full in-root resolution through `nodes`.
fn rewrite(nodes: &BTreeMap<Vec<u8>, Node>, key: &[u8], target: &[u8]) -> Result<Vec<u8>, Unmade> {
    if target.is_empty() {
        return Err(Unmade::Unresolved);
    }
    let dir: Vec<Vec<u8>> = key
        .split(|&b| b == b'/')
        .map(<[u8]>::to_vec)
        .collect::<Vec<_>>()
        .split_last()
        .map(|(_, dir)| dir.to_vec())
        .unwrap_or_default();
    let start = if target.first() == Some(&b'/') {
        Vec::new()
    } else {
        dir.clone()
    };
    let queue = target.split(|&b| b == b'/').map(<[u8]>::to_vec).collect();
    let resolved = walk(nodes, start, queue, false).map_err(|_| Unmade::Unresolved)?;
    let common = dir
        .iter()
        .zip(&resolved)
        .take_while(|(a, b)| a == b)
        .count();
    let mut parts: Vec<&[u8]> = vec![b".."; dir.len() - common];
    parts.extend(resolved.iter().skip(common).map(Vec::as_slice));
    let relative = if parts.is_empty() {
        b".".to_vec()
    } else {
        path::join(&parts)
    };
    if relative.len() > MAX_LINK_TARGET {
        return Err(Unmade::TooLong);
    }
    Ok(relative)
}

/// For each symlink `map` lists as on disk, its path and the target [`Tree::finish`] created
/// it with, recomputed from the map alone (which holds every node the tree had). `None` if one
/// of them could not have been created: such a map matches no tree `finish` wrote.
pub(crate) fn link_targets(map: &ArchiveMap) -> Option<Vec<(&[u8], Vec<u8>)>> {
    let linked = |e: &&MapEntry| e.on_disk && matches!(e.kind, FileKind::Symlink { .. });
    if !map.entries.iter().any(|e| linked(&e)) {
        return Some(Vec::new());
    }
    let node = |kind: NodeKind| Node {
        kind,
        size: 0,
        mode: 0,
        layer: 0,
    };
    let mut nodes: BTreeMap<Vec<u8>, Node> = map
        .directories
        .iter()
        .map(|d| (d.path.clone(), node(NodeKind::Dir)))
        .collect();
    for e in &map.entries {
        let kind = match &e.kind {
            FileKind::Regular { blob } => NodeKind::Regular {
                blob: *blob,
                stored: e.on_disk,
            },
            FileKind::Symlink { target } => NodeKind::Symlink(target.clone()),
            FileKind::Other => NodeKind::Other,
        };
        nodes.insert(e.path.clone(), node(kind));
    }
    map.entries
        .iter()
        .filter(linked)
        .map(|e| match &e.kind {
            FileKind::Symlink { target } => rewrite(&nodes, &e.path, target)
                .ok()
                .map(|relative| (e.path.as_slice(), relative)),
            _ => None,
        })
        .collect()
}
