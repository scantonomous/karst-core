//! `karst db update`: downloads OSV's archives for a plan's
//! targets, and Amazon Linux's advisories for its Amazon Linux targets (`crate::amazon`),
//! builds the tables, and replaces the local database atomically.
//!
//! **Egress.** Every request goes through the egress-checked [`Fetcher`] with
//! [`db_update_allowlist`]: HTTPS to `osv-vulnerabilities.storage.googleapis.com` and
//! `cdn.amazonlinux.com` on port 443, and nothing else. No grant is offered, so no response can
//! admit another host, and redirects are never followed (a redirect fails the download). The
//! connector is the one every download uses (`karst_fetch::hardened_connector`: rustls with ring,
//! proxies disabled, connect and read timeouts). Nothing about a snapshot is ever sent: a request
//! names only a public archive or repository file, and which are fetched follows from the
//! ecosystems and distributions the snapshot holds.
//!
//! **Limits.** Each archive's download, its inflated entries and each entry are capped
//! (`karst_osv::Archive::limits`, `MAX_ENTRY_BYTES`, `MAX_ENTRIES`). A download fails when the
//! server is silent for [`IDLE`], and when it passes a deadline scaled to the archive's cap
//! (`Timing::for_cap`), so neither a stalled nor a trickling server holds an update for ever.
//!
//! **Trust.** An archive is used whole or not at all: one damaged entry (a CRC or size
//! mismatch, an encrypted or unknown-method entry), or more unparsed entries than
//! [`max_unparsed`] allows, fails the update. Any failure fails the whole update, and the
//! previous database stays as it was: everything is built in the update's own directory, and
//! published by rename only when complete (`karst_vulndb::VulnDbDir`).
//!
//! **Incremental updates** (`karst_osv::delta`). A full download is kept in the database's
//! `base/` with its index. A later update fetches OSV's listing of the archive's records and
//! only the records that changed since that base, and rebuilds the tables from the base plus
//! those records, so a busy archive (Ubuntu's `all.zip` is 820 MB) is downloaded about once a
//! week instead of every update. A base older than `MAX_BASE_AGE_SECS`, one whose files don't
//! match their recorded hashes, a listing Karst can't use, or more than `MAX_CHANGED` changed
//! records mean a full download instead. Any failure to fetch the listing or a record fails
//! the update, as a failed archive download does.
//!
//! **Freshness** is bounded by OSV's cache: every file is served with an hour's `max-age`, so
//! an update reflects OSV as of at most about an hour before it ran, incremental or full.
//! What each incremental update publishes (`karst_osv::delta::PublishedState`) stops the
//! rollbacks only an incremental update could make: building from a fetched record older
//! than the one published, bringing back a removed record from a stale listing, or accepting
//! a listing that gives a record an earlier time than published. Each of those means a full
//! download instead.
//!
//! **Memory** is bounded whatever an archive's size: entries are read one at a time and each
//! kept record goes straight to its table's spill file (`karst_osv::build` has the numbers).
//!
//! The download is async (it runs on the SDK's HTTP stack); building is synchronous, so
//! [`update_db`] takes the download as a closure and the caller drives the runtime.

// Every enum match names each variant.
#![deny(clippy::wildcard_enum_match_arm)]

pub mod amazon;
pub mod signature;

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_smithy_runtime_api::client::http::SharedHttpConnector;
use karst_artifacts::{DirectorySize, EntryContent, EntryLimits, ZipReadError, read_entries};
use karst_base::Timestamp;
use karst_osv::delta::{
    BaseIndex, Delta, Instant, MAX_BASE_AGE_SECS, MAX_LISTING_BYTES, PublishedState, ROW_OVERHEAD,
    delta, entry_name_id, newest, parse_listing,
};
use karst_osv::record::{entry_id, entry_modified};
use karst_osv::{
    Archive, ArchiveBuilder, BuiltArchive, Entry, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_TARGETS, Plan,
    Sha256Stream, Target, manifest_gaps, start_tables, store_tables,
};
use karst_vulndb::{
    ArchiveRecord, BaseRecord, Charge, DeltaRecord, KeepBase, MemoryBudget, Published, TableRecord,
    TableWriter, VULN_DB_FORMAT, VulnDb, VulnDbDir, VulnDbError, VulnDbManifest, VulnDbUpdate,
    create_private_file, file_sha256, finish_private_file,
};
use tokio::sync::mpsc;

use crate::amazon::{AMAZON_KEYS, AmazonKeys, FetchUrl, Trust, build_release};
use karst_fetch::egress::Allowlist;
use karst_fetch::{FetchError, Fetcher, Timing, Validators, hardened_connector};

/// How long a download may go without a byte from the server, before it answers or between
/// chunks, before it fails. Generous for a slow link.
pub const IDLE: Duration = Duration::from_secs(60);

/// Chunks in flight between the download and the file writer.
const CHUNKS_IN_FLIGHT: usize = 16;

/// The most unparsed entries an archive may have and still be used: 100, or 1% of its entries
/// if that is more. OSV's archives parse whole today (2026-11-16); more than this means the
/// download, OSV's format or Karst's parser is wrong, and a table built from it would silently
/// miss advisories.
pub fn max_unparsed(entries: u64) -> u64 {
    (entries / 100).max(100)
}

/// What one download gave: where it came from, and what identifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downloaded {
    pub url: String,
    pub fetched_at: Timestamp,
    pub bytes: u64,
    /// Lowercase hex, of what was written.
    pub sha256: String,
    pub validators: Validators,
}

/// Why an update failed. The previous database is untouched in every case.
#[derive(Debug)]
pub enum UpdateError {
    /// The plan has no target: nothing to download.
    NothingToUpdate,
    /// A download failed (names the host at most).
    Fetch { archive: Archive, error: FetchError },
    /// Writing a download to disk failed.
    Write { archive: Archive, detail: String },
    /// A downloaded archive is not a usable zip, or passed a cap.
    Zip {
        archive: Archive,
        error: ZipReadError,
    },
    /// Entries of the archive are damaged: the download can't be trusted.
    Damaged { archive: Archive, entries: u64 },
    /// Too many of the archive's entries are not usable records.
    TooManyUnparsed {
        archive: Archive,
        unparsed: u64,
        entries: u64,
    },
    /// More targets than one update builds (`karst_osv::MAX_TARGETS`).
    TooManyTargets(usize),
    /// A request of Amazon Linux's chain failed (names the host at most).
    AmazonFetch { url: String, error: FetchError },
    /// An Amazon Linux repository's metadata or advisories can't be used.
    Amazon { repo: String, detail: String },
    /// A download doesn't match the checksum or size its metadata gives.
    Checksum {
        url: String,
        what: &'static str,
        expected: String,
        got: String,
    },
    /// A record fetched as `<ID>.json` says it is another ID.
    Record {
        archive: Archive,
        id: String,
        detail: String,
    },
    /// The database directory: its lock, a table, the manifest, publishing; or the update's
    /// memory budget.
    Store(VulnDbError),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kept = "the previous database is unchanged";
        match self {
            Self::NothingToUpdate => f.write_str(
                "nothing to download: the snapshot has no packages Karst can evaluate, and no \
                 --ecosystem was given",
            ),
            Self::Fetch { archive, error } => {
                write!(f, "downloading OSV's {archive} archive: {error}; {kept}")
            }
            Self::Write { archive, detail } => {
                write!(f, "saving OSV's {archive} archive: {detail}; {kept}")
            }
            Self::Zip { archive, error } => {
                write!(f, "reading OSV's {archive} archive: {error}; {kept}")
            }
            Self::Damaged { archive, entries } => write!(
                f,
                "OSV's {archive} archive has {entries} damaged entries (checksum or size \
                 mismatch, or unreadable): the download can't be trusted; {kept}"
            ),
            Self::TooManyUnparsed {
                archive,
                unparsed,
                entries,
            } => write!(
                f,
                "{unparsed} of the {entries} entries in OSV's {archive} archive are not usable \
                 records, more than the {} allowed; {kept}",
                max_unparsed(*entries)
            ),
            Self::TooManyTargets(n) => write!(
                f,
                "{n} ecosystems to fetch, more than the {MAX_TARGETS} one update builds; {kept}"
            ),
            Self::AmazonFetch { url, error } => {
                write!(f, "downloading Amazon Linux's {url}: {error}; {kept}")
            }
            Self::Amazon { repo, detail } => {
                write!(f, "Amazon Linux's {repo}: {detail}; {kept}")
            }
            Self::Checksum {
                url,
                what,
                expected,
                got,
            } => write!(
                f,
                "{url}: {what} doesn't match its repository metadata (expected {expected}, got \
                 {got}): the download can't be trusted; {kept}"
            ),
            Self::Record {
                archive,
                id,
                detail,
            } => write!(f, "OSV's {archive} record {id}: {detail}; {kept}"),
            Self::Store(error) => write!(f, "{error}; {kept}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<VulnDbError> for UpdateError {
    fn from(error: VulnDbError) -> Self {
        Self::Store(error)
    }
}

/// The allowlist of `db update`: OSV's archive host and Amazon Linux's
/// repository host (`cdn.amazonlinux.com`, for the advisories OSV doesn't carry), over HTTPS
/// on port 443, and nothing else.
pub fn db_update_allowlist() -> Allowlist {
    Allowlist::none().with_hosts([karst_osv::OSV_HOST, karst_osv::AMAZON_HOST])
}

/// Downloads OSV archives: the egress-checked fetcher with `db update`'s allowlist.
#[derive(Debug)]
pub struct OsvClient {
    fetcher: Fetcher,
}

impl OsvClient {
    /// Over `connector`, behind [`db_update_allowlist`]. Tests pass a fake connector.
    pub fn new(connector: SharedHttpConnector) -> Self {
        Self {
            fetcher: Fetcher::new(connector, db_update_allowlist()),
        }
    }

    /// The production client, on the connector every download uses, with its connect and read
    /// timeouts; [`IDLE`] and the deadline also bound each body.
    pub fn https() -> Self {
        Self::new(hardened_connector())
    }

    /// Downloads `archive` to `dest`, a new `0600` file, within the archive's compressed cap.
    pub async fn download(
        &self,
        archive: Archive,
        dest: &Path,
        now: impl Fn() -> Timestamp,
    ) -> Result<Downloaded, UpdateError> {
        let url = archive.url();
        let max_bytes = archive.limits().compressed_bytes;
        let (bytes, sha256, validators) = self
            .download_url(&url, max_bytes, Timing::for_cap(max_bytes, IDLE), dest)
            .await
            .map_err(|e| match e {
                Failed::Fetch(error) => UpdateError::Fetch { archive, error },
                Failed::Write(detail) => UpdateError::Write { archive, detail },
            })?;
        Ok(Downloaded {
            url,
            fetched_at: now(),
            bytes,
            sha256,
            validators,
        })
    }

    /// One file of an OSV archive's directory (its listing, or one record), capped at
    /// `max_bytes`: a failure names the archive.
    pub async fn fetch_osv(
        &self,
        archive: Archive,
        url: &str,
        max_bytes: u64,
        dest: &Path,
        now: impl Fn() -> Timestamp,
    ) -> Result<Downloaded, UpdateError> {
        let (bytes, sha256, validators) = self
            .download_url(url, max_bytes, Timing::for_cap(max_bytes, IDLE), dest)
            .await
            .map_err(|e| match e {
                Failed::Fetch(error) => UpdateError::Fetch { archive, error },
                Failed::Write(detail) => UpdateError::Write { archive, detail },
            })?;
        Ok(Downloaded {
            url: url.to_owned(),
            fetched_at: now(),
            bytes,
            sha256,
            validators,
        })
    }

    /// Downloads one URL of Amazon Linux's chain (`crate::amazon`) to `dest`, a new `0600`
    /// file, within `max_bytes`, an idle timeout and a deadline scaled to the cap.
    pub async fn fetch(
        &self,
        url: &str,
        max_bytes: u64,
        dest: &Path,
        now: impl Fn() -> Timestamp,
    ) -> Result<Downloaded, UpdateError> {
        let (bytes, sha256, validators) = self
            .download_url(url, max_bytes, Timing::for_cap(max_bytes, IDLE), dest)
            .await
            .map_err(|e| match e {
                Failed::Fetch(error) => UpdateError::AmazonFetch {
                    url: url.to_owned(),
                    error,
                },
                Failed::Write(detail) => UpdateError::Amazon {
                    repo: url.to_owned(),
                    detail,
                },
            })?;
        Ok(Downloaded {
            url: url.to_owned(),
            fetched_at: now(),
            bytes,
            sha256,
            validators,
        })
    }

    /// Streams `url` into `dest`, hashing as it writes. `url` must be on the allowlist.
    pub(crate) async fn download_url(
        &self,
        url: &str,
        max_bytes: u64,
        timing: Timing,
        dest: &Path,
    ) -> Result<(u64, String, Validators), Failed> {
        let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(CHUNKS_IN_FLIGHT);
        let path = dest.to_path_buf();
        let writer = tokio::task::spawn_blocking(move || -> Result<(u64, String), String> {
            let mut file = create_private_file(&path).map_err(|e| e.to_string())?;
            let mut digest = Sha256Stream::default();
            let mut written = 0u64;
            while let Some(chunk) = receiver.blocking_recv() {
                file.write_all(&chunk)
                    .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                digest.update(&chunk);
                written = written.saturating_add(chunk.len() as u64);
            }
            finish_private_file(file, &path).map_err(|e| e.to_string())?;
            Ok((written, digest.hex()))
        });
        let fetched = self
            .fetcher
            .get_listed(url, max_bytes, timing, &sender)
            .await;
        drop(sender);
        let written = writer
            .await
            .map_err(|_| Failed::Write("the file writer stopped unexpectedly".to_owned()))?;
        match (fetched, written) {
            // The writer failed first: its error is the cause.
            (Err(FetchError::Write { .. }) | Ok(_), Err(detail)) => Err(Failed::Write(detail)),
            (Err(error), _) => Err(Failed::Fetch(error)),
            (Ok((fetched, validators)), Ok((bytes, sha256))) => {
                if fetched.bytes != bytes {
                    return Err(Failed::Write(format!(
                        "{} bytes arrived but {bytes} were written",
                        fetched.bytes
                    )));
                }
                Ok((bytes, sha256, validators))
            }
        }
    }
}

/// Why [`OsvClient::download_url`] failed.
#[derive(Debug)]
pub(crate) enum Failed {
    Fetch(FetchError),
    Write(String),
}

/// What an incremental build changes in its base: entries whose name IDs are in `skip` are
/// left out, and `records` (`(ID, file)`, each fetched as `<ID>.json`) are added after the
/// base's entries.
#[derive(Debug, Default)]
pub struct Overlay {
    pub skip: HashSet<String>,
    pub records: Vec<(String, PathBuf)>,
}

/// Reads a downloaded archive's entries into `writers` (one per target drawn from `archive`),
/// one entry at a time, charging the builder's per-ID state to `budget` (the update's, which
/// the writers charge too), with `overlay` applied; `collect_index` also indexes it, for a
/// full download kept as a base. Returns what was built and the bytes inflated.
pub fn build_archive(
    archive: Archive,
    writers: Vec<(Target, TableWriter<File>)>,
    zip: &Path,
    budget: MemoryBudget,
    overlay: &Overlay,
    collect_index: bool,
) -> Result<(BuiltArchive<File>, u64), UpdateError> {
    let limits = EntryLimits {
        max_entries: MAX_ENTRIES,
        max_entry_bytes: MAX_ENTRY_BYTES,
        max_total_bytes: archive.limits().inflated_bytes,
    };
    // The zip reader's entry list is charged too, before the directory is read; given back
    // when the archive is read.
    let mut directory = Charge::new(budget.clone());
    let mut refused = None;
    let mut builder = ArchiveBuilder::new(archive, writers, budget)?;
    if collect_index {
        builder = builder.collect_index();
    }
    let mut failed = None;
    let admit = |size: DirectorySize| {
        let bytes = usize::try_from(size.memory()).unwrap_or(usize::MAX);
        match directory.add(bytes, &format!("the {archive} archive's zip directory")) {
            Ok(()) => true,
            Err(e) => {
                refused = Some(e);
                false
            }
        }
    };
    let read = read_entries(zip, &limits, admit, |name, content| {
        if entry_name_id(name).is_some_and(|id| overlay.skip.contains(id)) {
            return std::ops::ControlFlow::Continue(());
        }
        let added = match &content {
            EntryContent::Data(bytes) => builder.add_entry(name, Entry::Data(bytes)),
            EntryContent::Skipped(why) => builder.add_entry(name, Entry::Skipped(why)),
            EntryContent::Damaged(why) => builder.add_entry(name, Entry::Damaged(why)),
        };
        match added {
            Ok(()) => std::ops::ControlFlow::Continue(()),
            Err(e) => {
                failed = Some(e);
                std::ops::ControlFlow::Break(())
            }
        }
    })
    .map_err(|error| match refused.take() {
        Some(e) => UpdateError::from(e),
        None => UpdateError::Zip { archive, error },
    });
    drop(directory);
    let read = read?;
    if let Some(e) = failed {
        return Err(UpdateError::from(e));
    }
    let mut inflated_bytes = read.inflated_bytes;
    for (id, path) in &overlay.records {
        let bytes = read_capped(path, MAX_ENTRY_BYTES)
            .map_err(|detail| UpdateError::Write { archive, detail })?;
        if let Some(said) = entry_id(&bytes)
            && said != *id
        {
            return Err(UpdateError::Record {
                archive,
                id: id.clone(),
                detail: format!("fetched as {id}.json, it says it is {}", escape_id(&said)),
            });
        }
        inflated_bytes = inflated_bytes.saturating_add(bytes.len() as u64);
        if inflated_bytes > limits.max_total_bytes {
            return Err(UpdateError::Write {
                archive,
                detail: format!(
                    "the base and its changed records pass the archive's {}-byte inflated cap",
                    limits.max_total_bytes
                ),
            });
        }
        builder.add_entry(format!("{id}.json").as_bytes(), Entry::Data(&bytes))?;
    }
    Ok((builder.finish(), inflated_bytes))
}

/// A file read whole, refused past `max` bytes.
pub(crate) fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(bytes)
}

/// An ID from a record, for an error message: control characters escaped, at most 256 bytes.
fn escape_id(id: &str) -> String {
    id.chars()
        .take(256)
        .flat_map(char::escape_default)
        .collect()
}

/// One OSV archive's part of an update.
struct ArchiveUpdate<'u> {
    update: &'u mut VulnDbUpdate,
    scratch: &'u Path,
    plan: &'u Plan,
    archive: Archive,
    now: &'u dyn Fn() -> Timestamp,
}

/// The base file names of an archive: `PyPI.zip`, `PyPI.index` and `PyPI.published`.
fn base_names(archive: Archive) -> (String, String, String) {
    let stem = archive.name().replace(' ', "_");
    (
        format!("{stem}.zip"),
        format!("{stem}.index"),
        format!("{stem}.published"),
    )
}

/// The listing, the base's index and what the database published last for the archive (the
/// prior incremental update's published file, checked against its size cap and hash, or the
/// base's index after a full download): `None` when any can't be read, parsed or charged.
fn load_state(
    db: &VulnDb,
    prior: &ArchiveRecord,
    listing_path: &Path,
    index_path: &Path,
    charge: &mut Charge,
) -> Option<(
    std::collections::HashMap<String, Instant>,
    BaseIndex,
    PublishedState,
)> {
    let rows = usize::try_from(MAX_ENTRIES).unwrap_or(usize::MAX);
    let listing = parse_listing(
        &read_charged(listing_path, MAX_LISTING_BYTES, charge).ok()?,
        rows,
    )
    .ok()?;
    let index = BaseIndex::decode(
        &read_charged(index_path, MAX_INDEX_BYTES, charge).ok()?,
        rows,
    )
    .ok()?;
    let published = match prior.delta.as_ref() {
        None => PublishedState::from_base(&index),
        Some(d) => {
            let path = db.base_file(&d.published)?;
            let fits = std::fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_INDEX_BYTES);
            if !fits || !file_sha256(&path).is_ok_and(|got| got == d.published_sha256) {
                return None;
            }
            // Removed IDs add to the rows: at most as many again.
            PublishedState::decode(
                &read_charged(&path, MAX_INDEX_BYTES, charge).ok()?,
                rows.saturating_mul(2),
            )
            .ok()?
        }
    };
    Some((listing, index, published))
}

impl ArchiveUpdate<'_> {
    /// Downloads `all.zip` and builds from it; with `keep`, keeps it and its index as the
    /// archive's base (when every entry's name gave an ID; otherwise none is kept).
    fn full(
        &mut self,
        download: &mut dyn FnMut(Archive, &Path) -> Result<Downloaded, UpdateError>,
        keep: bool,
    ) -> Result<(ArchiveRecord, Vec<TableRecord>), UpdateError> {
        let archive = self.archive;
        let (zip_name, index_name, _) = base_names(archive);
        let zip = self.scratch.join(&zip_name);
        let downloaded = download(archive, &zip)?;
        let writers = start_tables(self.update, archive, &self.plan.targets)?;
        let (mut built, inflated_bytes) = build_archive(
            archive,
            writers,
            &zip,
            self.update.budget().clone(),
            &Overlay::default(),
            keep,
        )?;
        check_trust(&built)?;
        // The index goes to disk before the tables are finished: the builder's charge for it
        // was given back when it finished, so it is held no longer than this.
        let base = match built.index.take() {
            Some(index) => {
                let bytes = index.encode();
                drop(index);
                let mut digest = Sha256Stream::default();
                digest.update(&bytes);
                self.update.keep_base(&zip_name, &zip, KeepBase::Move)?;
                self.update.write_base(&index_name, &bytes)?;
                Some(BaseRecord {
                    zip: zip_name,
                    index: index_name,
                    fetched_at: downloaded.fetched_at,
                    zip_sha256: downloaded.sha256.clone(),
                    index_sha256: digest.hex(),
                    inflated_bytes,
                })
            }
            None => {
                std::fs::remove_file(&zip).map_err(|e| UpdateError::Write {
                    archive,
                    detail: format!("cannot remove {}: {e}", zip.display()),
                })?;
                None
            }
        };
        let tables = store_tables(self.update, archive, std::mem::take(&mut built.tables))?;
        let record = ArchiveRecord {
            name: archive.name().to_owned(),
            url: downloaded.url,
            fetched_at: downloaded.fetched_at,
            bytes: downloaded.bytes,
            sha256: downloaded.sha256,
            etag: downloaded.validators.etag,
            generation: downloaded.validators.generation,
            last_modified: downloaded.validators.last_modified,
            entries: built.entries,
            inflated_bytes,
            unparsed: built.unparsed,
            unparsed_examples: built.unparsed_examples,
            bad_modified: built.bad_modified,
            unparsed_ids: Some(built.unparsed_ids),
            base,
            delta: None,
        };
        Ok((record, tables))
    }

    /// Updates from the current database's base, when it has a usable one: `None` means a
    /// full download is needed (no base, too old, its files changed, the listing can't be
    /// used, or too much changed). Fetch failures fail the update.
    fn incremental(
        &mut self,
        current: Option<&VulnDb>,
        fetch_osv: &mut FetchOsv<'_>,
    ) -> Result<Option<(ArchiveRecord, Vec<TableRecord>)>, UpdateError> {
        let archive = self.archive;
        let Some(db) = current else {
            return Ok(None);
        };
        let Some(prior) = db
            .manifest()
            .archives
            .iter()
            .find(|a| a.name == archive.name())
        else {
            return Ok(None);
        };
        let Some(base) = prior.base.as_ref() else {
            return Ok(None);
        };
        let age = (self.now)()
            .unix_seconds()
            .saturating_sub(base.fetched_at.unix_seconds());
        if !(0..=MAX_BASE_AGE_SECS).contains(&age) {
            return Ok(None);
        }
        let (Some(zip), Some(index_path)) = (db.base_file(&base.zip), db.base_file(&base.index))
        else {
            return Ok(None);
        };
        // A base that can't be read, is larger than its caps allow (checked before hashing,
        // so a damaged file can't make the update read without end), or no longer matches its
        // hashes is replaced by a full download rather than failing the update.
        let fits = |path: &Path, max: u64| std::fs::metadata(path).is_ok_and(|m| m.len() <= max);
        if !fits(&zip, archive.limits().compressed_bytes) || !fits(&index_path, MAX_INDEX_BYTES) {
            return Ok(None);
        }
        let matches = |path: &Path, sha: &str| file_sha256(path).is_ok_and(|got| got == sha);
        if !matches(&zip, &base.zip_sha256) || !matches(&index_path, &base.index_sha256) {
            return Ok(None);
        }
        let Some(listing_url) = archive.listing_url() else {
            return Ok(None);
        };
        let (_, index_name, _) = base_names(archive);
        let listing_path = self.scratch.join(format!("{index_name}.listing"));
        let listing = match fetch_osv(archive, &listing_url, MAX_LISTING_BYTES, &listing_path) {
            Ok(listing) => listing,
            // Past its cap is an unusable listing, not a failed fetch: download in full.
            Err(UpdateError::Fetch {
                error: FetchError::TooLarge { .. },
                ..
            }) => return Ok(None),
            Err(e) => return Err(e),
        };
        // The newest time an earlier incremental update's listing gave: a listing older than
        // that is stale (`delta`).
        let floor = prior.delta.as_ref().map(|d| d.listing_newest);
        // The listing, the base's index and what the database published last, all read
        // whole and charged before parsing, and held (charged) through the build: anything
        // unreadable, unusable or past the budget means a full download.
        let mut charge = Charge::new(self.update.budget().clone());
        let Some((listed, index, published)) =
            load_state(db, prior, &listing_path, &index_path, &mut charge)
        else {
            return Ok(None);
        };
        // A listing older than what was published is a stale response: going on would undo
        // what the database already holds.
        if published.stale_listing(&listed).is_some() {
            return Ok(None);
        }
        let Some(listing_newest) = newest(&listed) else {
            return Ok(None);
        };
        let Delta::Incremental { changed, removed } =
            delta(&index, &listed, base.fetched_at.unix_seconds(), floor)
        else {
            return Ok(None);
        };
        // The IDs, held through the build, twice over with the overlay's skip set.
        let mut held = Charge::new(self.update.budget().clone());
        let ids_bytes = changed
            .iter()
            .map(|(id, _)| id)
            .chain(&removed)
            .map(|id| ROW_OVERHEAD.saturating_add(id.len()))
            .fold(0usize, usize::saturating_add);
        held.add(
            ids_bytes.saturating_mul(2),
            &format!("the {archive} archive's changed and removed IDs"),
        )?;
        let records_dir = self.scratch.join(format!("{index_name}.records"));
        std::fs::create_dir(&records_dir).map_err(|e| UpdateError::Write {
            archive,
            detail: format!("cannot create {}: {e}", records_dir.display()),
        })?;
        let mut records = Vec::with_capacity(changed.len());
        // Each fetched record's time, for what this update publishes.
        let mut fetched_times = std::collections::HashMap::with_capacity(changed.len());
        // The changed records together get the archive's inflated cap, as its entries do in a
        // full download: each is fetched within what is left, and a listing asking for more
        // means a full download instead.
        // The base's entries count against it too, as the build will (it inflates every base
        // entry, left out or not): checked here, before any table is started, so that going
        // over means a full download rather than a failed update.
        let mut left = archive
            .limits()
            .inflated_bytes
            .saturating_sub(base.inflated_bytes);
        for (n, (id, listed)) in changed.iter().enumerate() {
            // Every listed ID passed `valid_id`, which is what `record_url` checks.
            let url = archive.record_url(id).ok_or_else(|| UpdateError::Record {
                archive,
                id: id.clone(),
                detail: "not an ID Karst can fetch".to_owned(),
            })?;
            // Numbered, not named by ID: two IDs differing only in case are two files, even
            // on a case-insensitive file system.
            let path = records_dir.join(format!("{n}.json"));
            let cap = left.min(MAX_ENTRY_BYTES);
            let fetched = match fetch_osv(archive, &url, cap, &path) {
                Ok(fetched) => fetched,
                // Past what is left, or past one entry's cap: a full download, whose zip
                // reader skips an oversized entry (counted unparsed) rather than failing.
                Err(UpdateError::Fetch {
                    error: FetchError::TooLarge { .. },
                    ..
                }) => return Ok(None),
                Err(e) => return Err(e),
            };
            left = left.saturating_sub(fetched.bytes);
            // A record older than the listing says is a stale response (a cache serving an
            // earlier copy): it would replace a newer base copy, so download in full instead.
            // One whose time can't be read is left to the builder, which counts it.
            let bytes =
                read_capped(&path, cap).map_err(|detail| UpdateError::Write { archive, detail })?;
            // Older than what was published is stale too, even when the listing is older still
            // (a record fetched newer than its listing, last time).
            let got = entry_modified(&bytes);
            if got.is_some_and(|got| got < *listed || published.stale_record(id, got)) {
                return Ok(None);
            }
            drop(bytes);
            fetched_times.insert(id.clone(), got);
            records.push((id.clone(), path));
        }
        let overlay = Overlay {
            skip: changed
                .iter()
                .map(|(id, _)| id.clone())
                .chain(removed.iter().cloned())
                .collect(),
            records,
        };
        let writers = start_tables(self.update, archive, &self.plan.targets)?;
        let (mut built, inflated_bytes) = build_archive(
            archive,
            writers,
            &zip,
            self.update.budget().clone(),
            &overlay,
            false,
        )?;
        check_trust(&built)?;
        let tables = store_tables(self.update, archive, std::mem::take(&mut built.tables))?;
        self.update.keep_base(&base.zip, &zip, KeepBase::Link)?;
        self.update
            .keep_base(&base.index, &index_path, KeepBase::Link)?;
        // What this update publishes, for the next one to check against.
        let next = published.next(&index, &listed, &fetched_times, listing_newest);
        drop((listed, index, published, fetched_times));
        let next_bytes = next.encode();
        drop(next);
        charge.add(
            next_bytes.len().saturating_mul(2),
            &format!("the {archive} archive's published index"),
        )?;
        let mut digest = Sha256Stream::default();
        digest.update(&next_bytes);
        let (_, _, published_name) = base_names(archive);
        self.update.write_base(&published_name, &next_bytes)?;
        drop((held, charge, next_bytes));
        let record = ArchiveRecord {
            entries: built.entries,
            inflated_bytes,
            unparsed: built.unparsed,
            unparsed_examples: built.unparsed_examples,
            bad_modified: built.bad_modified,
            unparsed_ids: Some(built.unparsed_ids),
            base: Some(base.clone()),
            delta: Some(DeltaRecord {
                listing_url: listing.url,
                listing_fetched_at: listing.fetched_at,
                listing_bytes: listing.bytes,
                listing_sha256: listing.sha256,
                changed: changed.len() as u64,
                removed: removed.len() as u64,
                listing_newest,
                published: published_name,
                published_sha256: digest.hex(),
            }),
            ..prior.clone()
        };
        Ok(Some((record, tables)))
    }
}

/// The largest base index read: `MAX_ENTRIES` rows of a 256-byte ID and a time.
const MAX_INDEX_BYTES: u64 = 640 << 20;

/// A file read whole within `max` bytes, charged to `charge` first: twice its size (the bytes
/// and the IDs parsed from them), plus [`ROW_OVERHEAD`] per line once read.
fn read_charged(path: &Path, max: u64, charge: &mut Charge) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
        .len();
    if size > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    let what = "an archive's listing and index";
    // Twice the size: the bytes, and the IDs parsed from them, held while both are.
    charge
        .add(
            usize::try_from(size)
                .unwrap_or(usize::MAX)
                .saturating_mul(2),
            what,
        )
        .map_err(|e| e.to_string())?;
    let bytes = read_capped(path, max)?;
    let lines = bytes.iter().filter(|&&b| b == b'\n').count();
    charge
        .add(lines.saturating_mul(ROW_OVERHEAD), what)
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Refuses an archive the update can't trust ([`max_unparsed`], damaged entries).
fn check_trust<S>(built: &BuiltArchive<S>) -> Result<(), UpdateError> {
    if built.damaged > 0 {
        return Err(UpdateError::Damaged {
            archive: built.archive,
            entries: built.damaged,
        });
    }
    let unparsed = built.unparsed_total();
    if unparsed > max_unparsed(built.entries) {
        return Err(UpdateError::TooManyUnparsed {
            archive: built.archive,
            unparsed,
            entries: built.entries,
        });
    }
    Ok(())
}

/// [`update_db_with`] for a plan of OSV targets only: an Amazon Linux target fails the update.
pub fn update_db(
    dir: &VulnDbDir,
    plan: &Plan,
    budget: MemoryBudget,
    now: &dyn Fn() -> Timestamp,
    download: &mut dyn FnMut(Archive, &Path) -> Result<Downloaded, UpdateError>,
) -> Result<Published, UpdateError> {
    update_db_with(dir, plan, budget, now, download, &mut |url, _, _| {
        Err(UpdateError::Amazon {
            repo: url.to_owned(),
            detail: "this update was given no way to fetch Amazon Linux's repositories".to_owned(),
        })
    })
}

/// Runs an update: for each OSV archive the plan needs, `download` it into the update's
/// scratch directory, build its tables, and drop the download; for each Amazon Linux target,
/// read its repositories through `fetch` (`crate::amazon`); then publish everything with its
/// manifest. Any failure before publishing leaves the previous database exactly as it was;
/// anything after it is a warning in [`Published::warnings`].
///
/// `budget` is the one retained-memory budget of the whole update
/// (`karst_vulndb::DEFAULT_UPDATE_BUDGET` in production): every table writer and the archive
/// builder's per-ID state charge it, whatever the number of targets. An archive's share is
/// given back once its tables are on disk, so archives, built one after another, don't add up.
pub fn update_db_with(
    dir: &VulnDbDir,
    plan: &Plan,
    budget: MemoryBudget,
    now: &dyn Fn() -> Timestamp,
    download: &mut dyn FnMut(Archive, &Path) -> Result<Downloaded, UpdateError>,
    fetch: &mut FetchUrl<'_>,
) -> Result<Published, UpdateError> {
    run_update(dir, plan, budget, now, download, fetch, None, &AMAZON_KEYS)
}

/// [`update_db_with`], or [`update_db_incremental`] with `fetch_osv`, checking Amazon's
/// repository signatures with `keys` instead of Amazon's own: for tests, which can't sign with
/// Amazon's key. Production code uses the other two; the manifest names whichever key
/// verified.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn update_db_with_keys(
    dir: &VulnDbDir,
    plan: &Plan,
    budget: MemoryBudget,
    now: &dyn Fn() -> Timestamp,
    download: &mut dyn FnMut(Archive, &Path) -> Result<Downloaded, UpdateError>,
    fetch: &mut FetchUrl<'_>,
    fetch_osv: Option<&mut FetchOsv<'_>>,
    keys: &AmazonKeys,
) -> Result<Published, UpdateError> {
    run_update(dir, plan, budget, now, download, fetch, fetch_osv, keys)
}

/// Fetches one file of an OSV archive's directory: (archive, URL, cap, destination).
pub type FetchOsv<'f> =
    dyn FnMut(Archive, &str, u64, &Path) -> Result<Downloaded, UpdateError> + 'f;

/// [`update_db_with`], keeping each OSV archive as a base and updating from it incrementally
/// (module docs): `fetch_osv` fetches an archive's listing and its changed records.
pub fn update_db_incremental(
    dir: &VulnDbDir,
    plan: &Plan,
    budget: MemoryBudget,
    now: &dyn Fn() -> Timestamp,
    download: &mut dyn FnMut(Archive, &Path) -> Result<Downloaded, UpdateError>,
    fetch: &mut FetchUrl<'_>,
    fetch_osv: &mut FetchOsv<'_>,
) -> Result<Published, UpdateError> {
    run_update(
        dir,
        plan,
        budget,
        now,
        download,
        fetch,
        Some(fetch_osv),
        &AMAZON_KEYS,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_update(
    dir: &VulnDbDir,
    plan: &Plan,
    budget: MemoryBudget,
    now: &dyn Fn() -> Timestamp,
    download: &mut dyn FnMut(Archive, &Path) -> Result<Downloaded, UpdateError>,
    fetch: &mut FetchUrl<'_>,
    mut fetch_osv: Option<&mut FetchOsv<'_>>,
    keys: &AmazonKeys,
) -> Result<Published, UpdateError> {
    if plan.targets.is_empty() {
        return Err(UpdateError::NothingToUpdate);
    }
    if plan.targets.len() > MAX_TARGETS {
        return Err(UpdateError::TooManyTargets(plan.targets.len()));
    }
    let mut update = dir.begin_with_budget(now(), budget)?;
    let scratch = update.scratch()?;
    // Read once, under the update's lock: the database incremental updates build from, and
    // whose Amazon signature times a new update may not go back from. One that can't be read
    // (a damaged manifest) has no usable base or times: full downloads repair it.
    let current = update.current().ok().flatten();
    // The floors so far: the previous manifest's, and (for a database from before they were
    // kept) its repository records' signature times.
    let mut floors = std::collections::BTreeMap::new();
    if let Some(db) = &current {
        floors.extend(db.manifest().signature_floors.clone());
        for r in &db.manifest().amazon {
            if let Some(t) = r.signature_created {
                let floor = floors
                    .entry(karst_vulndb::signature_floor_key(&r.table, &r.repo))
                    .or_insert(t);
                *floor = (*floor).max(t);
            }
        }
    }
    let trust = Trust {
        keys,
        now: now().unix_seconds(),
        floors: &floors,
    };
    let current = if fetch_osv.is_some() { current } else { None };
    let mut archives = Vec::new();
    let mut tables = Vec::new();
    let mut amazon = Vec::new();
    for archive in plan.archives() {
        if !archive.is_osv() {
            for target in plan.targets.iter().filter(|t| t.archive() == archive) {
                let (table, repos) = build_release(target, &mut update, &scratch, fetch, &trust)?;
                tables.push(table);
                amazon.extend(repos);
            }
            continue;
        }
        let mut ctx = ArchiveUpdate {
            update: &mut update,
            scratch: &scratch,
            plan,
            archive,
            now,
        };
        let incremental = match fetch_osv.as_deref_mut() {
            Some(fetch_osv) => ctx.incremental(current.as_ref(), fetch_osv)?,
            None => None,
        };
        let (record, built_tables) = match incremental {
            Some(done) => done,
            None => ctx.full(download, fetch_osv.is_some())?,
        };
        archives.push(record);
        tables.extend(built_tables);
    }
    // This update's verified times raise the floors; the rest carry over unchanged.
    let mut signature_floors = floors.clone();
    for r in &amazon {
        if let Some(t) = r.signature_created {
            let floor = signature_floors
                .entry(karst_vulndb::signature_floor_key(&r.table, &r.repo))
                .or_insert(t);
            *floor = (*floor).max(t);
        }
    }
    let manifest = VulnDbManifest {
        format: VULN_DB_FORMAT,
        karst_version: env!("CARGO_PKG_VERSION").to_owned(),
        updated_at: now(),
        archives,
        tables,
        gaps: manifest_gaps(plan),
        amazon,
        signature_floors,
    };
    Ok(update.publish(&manifest)?)
}
