//! A file map of a fixture tree on disk, as extraction would record it: every regular file and
//! symlink under `root`, at `prefix` plus its path, sorted. Shared by the unit tests (captured
//! syft-json) and `catalog_real` (live karst-syft) through `#[path]`.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use karst_base::artifact::{BlobId, FileEntry, FileKind, FileSource};

pub fn fixture_files(
    root: &Path,
    prefix: &str,
    source: &FileSource,
) -> std::io::Result<Vec<FileEntry>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let meta = std::fs::symlink_metadata(entry.path())?;
            let relative = entry.path();
            let relative = relative
                .strip_prefix(root)
                .map_err(std::io::Error::other)?
                .as_os_str()
                .as_bytes()
                .to_vec();
            let mut path = format!("{prefix}/").into_bytes();
            path.extend_from_slice(&relative);
            let kind = if meta.is_dir() {
                stack.push(entry.path());
                continue;
            } else if meta.file_type().is_symlink() {
                FileKind::Symlink {
                    target: std::fs::read_link(entry.path())?
                        .as_os_str()
                        .as_bytes()
                        .to_vec(),
                }
            } else if meta.is_file() {
                FileKind::Regular {
                    blob: Some(BlobId::of_contents(&std::fs::read(entry.path())?)),
                }
            } else {
                FileKind::Other
            };
            files.push(FileEntry {
                path,
                kind,
                size: meta.len(),
                mode: meta.permissions().mode() & 0o7777,
                source: source.clone(),
                ownership: None,
            });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}
