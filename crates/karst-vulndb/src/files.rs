//! karst-base's private-file helpers, giving this crate's error.

use std::path::{Path, PathBuf};

use karst_base::fs;

use crate::VulnDbError;

pub(crate) use karst_base::fs::{DIR_MODE, FILE_MODE};

pub(crate) fn io(action: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> VulnDbError {
    let map = fs::io(action, path);
    move |source| map(source).into()
}

pub(crate) fn create_dir(dir: &Path) -> Result<(), VulnDbError> {
    Ok(fs::create_dir(dir)?)
}

pub(crate) fn create_new_dir(dir: &Path) -> Result<(), VulnDbError> {
    Ok(fs::create_new_dir(dir)?)
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), VulnDbError> {
    Ok(fs::write_new(path, bytes)?)
}

pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, VulnDbError> {
    Ok(fs::read_json(path)?)
}

pub(crate) fn sorted_entries(dir: &Path) -> Result<Vec<PathBuf>, VulnDbError> {
    Ok(fs::sorted_entries(dir)?)
}

pub(crate) fn sync_dir(dir: &Path) -> Result<(), VulnDbError> {
    Ok(fs::sync_dir(dir)?)
}
