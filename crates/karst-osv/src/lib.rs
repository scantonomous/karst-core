//! karst-osv: the vulnerability database's offline half.
//!
//! - [`target`]: which OSV archive and ecosystem hold a package's advisories. `db update` and
//!   `query cve` both use it, so a package is always looked up where its advisories were stored.
//! - [`plan`]: what an update downloads, from the latest snapshot's packages.
//! - [`record`] and [`build`]: OSV records parsed defensively into the store's tables.
//! - [`range`]: whether a version is in an affected package's ranges: what `query cve` matches
//!   with, and what `db update` counts as uncomparable.
//! - [`amazon`]: Amazon Linux's advisories (ALAS), which OSV doesn't carry, parsed from
//!   Amazon's yum repository metadata into the same tables. Those tables are fix-only
//!   ([`Target::fix_only`]).
//!
//! The tables, the manifest and the database directory are `karst-vulndb`'s
//! (`karst_vulndb::VulnDbDir`). The download is `karst-dbupdate`'s (`karst_dbupdate`,
//! `karst_dbupdate::amazon`): this crate never touches the network, and scripts/check_deps.py
//! keeps it that way.

pub mod amazon;
pub mod build;
pub mod delta;
pub mod plan;
pub mod range;
pub mod record;
pub mod target;

use std::fs::File;

use karst_vulndb::{DbGap, TableRecord, TableWriter, VulnDbError, VulnDbUpdate};

pub use build::{ArchiveBuilder, BuiltArchive, BuiltTable, Entry};
pub use plan::{ArtifactEcosystems, Plan, plan};
pub use target::{
    AMAZON_HOST, Archive, ArchiveLimits, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_TARGETS,
    NO_DISTRIBUTION, OSV_HOST, RELEASE_UNKNOWN, Target, Unsupported, target_for,
};

/// SHA-256 over a stream, as lowercase hex: an archive's digest, computed as it is written.
#[derive(Debug, Clone, Default)]
pub struct Sha256Stream(sha2::Sha256);

impl Sha256Stream {
    pub fn update(&mut self, bytes: &[u8]) {
        sha2::Digest::update(&mut self.0, bytes);
    }

    pub fn hex(self) -> String {
        karst_vulndb::hex(&sha2::Digest::finalize(self.0))
    }
}

/// Starts a table in `update` for each of `targets` drawn from `archive`.
pub fn start_tables<'t>(
    update: &mut VulnDbUpdate,
    archive: Archive,
    targets: impl IntoIterator<Item = &'t Target>,
) -> Result<Vec<(Target, TableWriter<File>)>, VulnDbError> {
    let mut writers = Vec::new();
    for target in targets.into_iter().filter(|t| t.archive() == archive) {
        writers.push((
            target.clone(),
            update.table_writer(target.key(), archive.name())?,
        ));
    }
    Ok(writers)
}

/// Finishes each of an archive's tables in `update`, returning their manifest records.
pub fn store_tables(
    update: &mut VulnDbUpdate,
    archive: Archive,
    tables: Vec<BuiltTable<File>>,
) -> Result<Vec<TableRecord>, VulnDbError> {
    let mut records = Vec::with_capacity(tables.len());
    for table in tables {
        let written = update.finish_table(table.writer)?;
        records.push(TableRecord {
            ecosystem: table.target.key().to_owned(),
            archive: archive.name().to_owned(),
            file: written.file,
            advisories: written.advisories,
            uncomparable: table.uncomparable,
            bytes: written.bytes,
            sha256: written.sha256,
        });
    }
    Ok(records)
}

/// The plan's gaps, as the manifest records them.
pub fn manifest_gaps(plan: &Plan) -> Vec<DbGap> {
    plan.gaps
        .iter()
        .map(|(gap, artifacts)| DbGap {
            what: gap.what.clone(),
            reason: gap.reason.clone(),
            artifacts: *artifacts,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::Sha256Stream;

    #[test]
    fn sha256_streams_match_the_published_vectors() {
        // FIPS 180-2 appendix B.1, fed in two pieces.
        let mut digest = Sha256Stream::default();
        digest.update(b"a");
        digest.update(b"bc");
        assert_eq!(
            digest.hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Sha256Stream::default().hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
