//! The files `pip install --target` puts beside the packages, which Syft can't tie to them.
//!
//! pip installs into a target with the home scheme, in a temporary home: packages go to
//! `<home>/lib/python`, and console scripts, data files and headers to `<home>/bin`,
//! `<home>/share` and `<home>/include`. pip then moves the packages, and every other directory
//! of the home but `lib`, into the target (`_handle_target_dir`). So the target holds
//! `bin/<script>` (and `share/...`, `include/...`) beside the packages, and each package's
//! RECORD lists them as `../../bin/<script>`, relative to the site directory they were
//! installed in. Syft ties a package to its files by looking each RECORD path up from the
//! scanned root (`internal/task/package_task_factory.go`, `packageFileOwnershipRelationships`),
//! and these lead above it: they get no `contains`, so they read as application code, and a
//! deployed Lambda package built this way never matches its repository (it has `bin/` files
//! no commit holds).
//!
//! [`claim`] runs before the mapping, after [`super::detect::read_rpm_databases`]. For each
//! installed Python package (`python-installed-package-cataloger`), each RECORD entry
//! `../../<dir>/<rest>`, `<dir>` not `lib`, with a SHA-256 digest and a size
//! ([`super::syftjson::PipTargetFiles`]) names `<site directory>/<dir>/<rest>`. Karst adds a
//! `files[]` record and a `contains` for it, as Syft would have, only when that file is a
//! regular file of the map whose size and SHA-256 are the RECORD's: what pip wrote and nothing
//! since. A file of the same name holding anything else, the application's own `bin/` script,
//! say, stays unowned and is compared as application code. A path holding U+FFFD is skipped,
//! as the mapping refuses one (Syft writes a byte that isn't UTF-8 that way, so it may name
//! either file).
//!
//! A `pip install --home` install writes the same entries, but leaves the files at
//! `<home>/bin`, two levels above the site directory: Karst looks only beside the site
//! directory, so those stay unowned.
//!
//! **Bounds.** At most [`MAX_FILE_BYTES`] read from one file, [`MAX_READ_BYTES`] from an
//! artifact's and [`MAX_CHECKED`] files checked; each file is opened as the detectors open
//! files (`super::detect`, "Opening"). What the records keep is charged to the parse budget.
//! A file past a bound or the budget, or that can't be opened or read, is left unowned and no
//! gap says so: it reads as application code, the conservative reading, which may make a link
//! weaker but never hides a file.

use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

use karst_base::artifact::{FileKind, is_normalized_path};
use sha2::{Digest, Sha256};

use super::detect::{Opener, map_index};
use super::map::unmappable;
use super::rpmdb::push_capped;
use super::syftjson::{
    Bounded, File, FileLocation, MAX_FILES, MAX_RELATIONSHIPS, Relationship, SyftDoc, Unknowns,
};
use crate::extract::FileMap;

/// The cataloger whose packages' RECORD entries are read.
pub const PYTHON_INSTALLED_CATALOGER: &str = "python-installed-package-cataloger";
/// The largest file read: a console script is a few hundred bytes.
pub const MAX_FILE_BYTES: u64 = 1 << 20;
/// The most bytes read from one artifact's files.
pub const MAX_READ_BYTES: u64 = 64 << 20;
/// The most files checked in one artifact.
pub const MAX_CHECKED: usize = 4096;

const ID_PREFIX: &str = "karst-pip-f";

/// Adds a `contains` for each file pip `--target` put beside the packages in the tree at
/// `tree_root` (map `map`, `prefix` as for [`super::map_catalog`]) whose content is what its
/// package's RECORD says (module docs). Does nothing to a map the mapping will refuse anyway.
pub fn claim(tree_root: &Path, map: &FileMap, prefix: &[u8], doc: &mut SyftDoc) {
    if unmappable(map).is_some() {
        return;
    }
    let mut opener = Opener::new(tree_root);
    let mut checked = 0usize;
    let mut read = 0u64;
    let mut added: HashSet<usize> = HashSet::new();
    let mut files = Vec::new();
    let mut relationships = Vec::new();
    let mut left = doc.retained_left;
    let mut key = Vec::new();
    let mut content = Vec::new();
    'packages: for artifact in &doc.artifacts.items {
        if artifact.found_by.get() != Some(PYTHON_INSTALLED_CATALOGER)
            || artifact.kind.get() != Some("python")
        {
            continue;
        }
        let metadata = &artifact.metadata.0;
        let (Some(parent), Some(site)) = (
            artifact.id.get(),
            metadata
                .site_packages_root_path
                .0
                .as_ref()
                .and_then(Bounded::get),
        ) else {
            continue;
        };
        for record in &metadata.files.0 {
            if checked >= MAX_CHECKED {
                break 'packages;
            }
            // `<site>/<dir>/<rest>`, as Syft writes paths: `/` and the path below the root.
            let syft_path = match site.trim_end_matches('/') {
                "" => format!("/{}", record.path),
                site => format!("{site}/{}", record.path),
            };
            if !is_normalized_path(syft_path.as_bytes())
                || syft_path.contains(char::REPLACEMENT_CHARACTER)
                || record.path.split('/').next() == Some("lib")
            {
                continue;
            }
            let Some(at) = map_index(map, prefix, &syft_path, &mut key) else {
                continue;
            };
            let Some(entry) = map.files.get(at) else {
                continue;
            };
            if !matches!(entry.kind, FileKind::Regular { .. })
                || entry.size != record.size
                || record.size > MAX_FILE_BYTES
                || read.saturating_add(record.size) > MAX_READ_BYTES
            {
                continue;
            }
            checked += 1;
            read += record.size;
            let relative = &syft_path.as_bytes()[1..];
            let Some((handle, size)) = opener.open(relative) else {
                continue;
            };
            content.clear();
            // One byte more than the RECORD's size tells a file that grew from one that didn't.
            if size != record.size
                || (&handle)
                    .take(record.size.saturating_add(1))
                    .read_to_end(&mut content)
                    .is_err()
                || content.len() as u64 != record.size
                || record_digest(&content) != record.sha256.trim_end_matches('=')
            {
                continue;
            }
            let file_id = format!("{ID_PREFIX}{at}");
            if !added.contains(&at) {
                let file = File {
                    id: Bounded::of(&file_id),
                    location: FileLocation {
                        path: Bounded::of(&syft_path),
                    },
                    unknowns: Unknowns::None,
                    map_index: Some(at),
                };
                if !left.take(&file) {
                    break 'packages;
                }
                added.insert(at);
                files.push(file);
            }
            let relationship = Relationship {
                parent: Bounded::of(parent),
                child: Bounded::of(&file_id),
                kind: Bounded::of("contains"),
            };
            if !left.take(&relationship) {
                break 'packages;
            }
            relationships.push(relationship);
        }
    }
    doc.retained_left = left;
    for file in files {
        push_capped(&mut doc.files, MAX_FILES, file);
    }
    for relationship in relationships {
        push_capped(
            &mut doc.artifact_relationships,
            MAX_RELATIONSHIPS,
            relationship,
        );
    }
}

/// A RECORD digest: SHA-256 in URL-safe base64 with no padding (PEP 376, PEP 427).
fn record_digest(content: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digest = Sha256::digest(content);
    let mut out = String::with_capacity(43);
    for chunk in digest.chunks(3) {
        let bytes = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        // One output character per 6 bits the chunk holds: 2, 3 or 4.
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(ALPHABET[index as usize]));
        }
    }
    out
}

#[cfg(test)]
mod tests;
