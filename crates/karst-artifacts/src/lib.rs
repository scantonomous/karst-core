//! Artifact extraction and package cataloging: the blob cache, safe extraction and layer
//! composition into the same cache's `extracted/`, and the package catalog's syft-json reader
//! and mapping. Fetching is the caller's.

pub mod cache;
pub mod catalog;
pub mod extract;
#[cfg(test)]
mod test_dir;

pub use cache::{
    BlobCache, CACHE_DIR_VARIABLE, CacheError, CacheLock, Cleared, DiskSpace, MARKER, PendingBlob,
    PurgeError, Sha256Digest, check_purgeable, lock_for_purge, purge, purge_held,
};
pub use extract::{
    ArchiveMap, DirectorySize, EntriesRead, EntryContent, EntryLimits, ExtractError, Extracted,
    ExtractedTree, FileMap, Limits, MapDir, MapEntry, ZIP_ENTRY_COST, ZipReadError, compose_lambda,
    extract_image, extract_zip, read_entries,
};
