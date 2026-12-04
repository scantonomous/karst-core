//! `karst db update` for Amazon Linux: Amazon's advisories (ALAS) from its
//! yum repositories on `cdn.amazonlinux.com`, built into the release's table by
//! `karst_osv::amazon`.
//!
//! **Egress.** The same egress-checked fetcher as OSV's archives, with the same allowlist
//! (`crate::db_update_allowlist`: HTTPS on port 443 to the OSV host and `cdn.amazonlinux.com`,
//! nothing else), the same hardened connector, no redirects, and a cap, an idle timeout and a
//! deadline on every request. Every URL is built from constants and checked pieces
//! (`karst_osv::amazon::repo`): nothing a response says can send a request to another host or
//! outside its repository's path. Nothing about a snapshot is sent: which releases are
//! fetched follows from the distributions its images run.
//!
//! **Trust.** For each repository, `updateinfo.xml.gz` must match `repomd.xml`'s `size` and
//! SHA-256 `checksum` as downloaded, and its `open-size` and SHA-256 `open-checksum` once
//! decompressed: any mismatch fails the update, and the previous database stays as it was.
//! AL2023's repositories sign `repomd.xml`: its detached signature (`repomd.xml.asc`) must
//! verify with Amazon Linux 2023's key ([`AmazonKeys`]) before `repomd.xml` is used, or the
//! update fails. AL2 publishes no signature; its manifest records say so. A repository with more unusable advisories than `crate::max_unparsed`
//! allows fails the update too.
//!
//! **Memory.** One repository at a time: its `updateinfo.xml` is charged to the update's
//! budget at its declared `open-size` before it is decompressed, and given back once parsed;
//! the release's advisories are charged as they are read (`karst_osv::amazon` has the table).

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use karst_osv::amazon::{
    EXTRAS_CATALOG_URL, MAX_CATALOG_BYTES, MAX_MIRROR_LIST_BYTES, MAX_REPOMD_BYTES, MAX_UPDATEINFO,
    MAX_UPDATEINFO_GZ, ReleaseBuilder, Repo, UpdateinfoEntry, parse_extras_catalog, parse_repomd,
    repomd_signature_url, repomd_url,
};
use karst_osv::{Sha256Stream, Target};
use karst_vulndb::{
    Charge, SIGNATURE_NOT_VERIFIED, SIGNATURE_VERIFIED, TableRecord, UpdateinfoRecord,
    VulnDbUpdate, YumRepoRecord,
};

use crate::{Downloaded, UpdateError, max_unparsed};

/// Fetches one URL of Amazon's chain into a new `0600` file, within a cap: what
/// [`build_release`] asks of the caller (an `OsvClient::fetch` on a runtime, or a test's).
pub type FetchUrl<'f> = dyn FnMut(&str, u64, &Path) -> Result<Downloaded, UpdateError> + 'f;

/// Downloads go to numbered files in the update's scratch directory, each removed once read.
struct Scratch<'s> {
    dir: &'s Path,
    next: u64,
}

impl Scratch<'_> {
    fn path(&mut self) -> PathBuf {
        self.next += 1;
        self.dir.join(format!("amazon-{}.part", self.next))
    }
}

fn failed(repo: &str, detail: impl Into<String>) -> UpdateError {
    UpdateError::Amazon {
        repo: repo.to_owned(),
        detail: detail.into(),
    }
}

/// Reads a small download back (at most `max` bytes, its cap) and removes it.
fn take_small(path: &Path, max: u64, repo: &str) -> Result<Vec<u8>, UpdateError> {
    let read = crate::read_capped(path, max);
    remove(path, repo)?;
    read.map_err(|detail| failed(repo, detail))
}

fn remove(path: &Path, repo: &str) -> Result<(), UpdateError> {
    std::fs::remove_file(path)
        .map_err(|e| failed(repo, format!("cannot remove {}: {e}", path.display())))
}

/// Fetches `url` and returns its bytes (small files only).
fn fetch_small(
    fetch: &mut FetchUrl<'_>,
    scratch: &mut Scratch<'_>,
    url: &str,
    max: u64,
    repo: &str,
) -> Result<(Vec<u8>, Downloaded), UpdateError> {
    let path = scratch.path();
    let downloaded = match fetch(url, max, &path) {
        Ok(d) => d,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    };
    Ok((take_small(&path, max, repo)?, downloaded))
}

/// What a verified repository's manifest record says: the key named by its fingerprint.
pub fn signature_verified_text(fingerprint: &str) -> String {
    format!("{SIGNATURE_VERIFIED} (key fingerprint {fingerprint})")
}

/// What an Amazon Linux read checks signatures with: the keys, the time, and the newest
/// signature time each repository was verified at before, so nothing older is accepted.
pub struct Trust<'t> {
    pub keys: &'t AmazonKeys,
    pub now: i64,
    /// The newest signature time each repository was verified at
    /// (`VulnDbManifest::signature_floors`).
    pub floors: &'t std::collections::BTreeMap<String, u32>,
}

/// The keys Amazon's repository signatures must verify with.
#[derive(Debug, Clone, Copy)]
pub struct AmazonKeys {
    pub al2023: karst_osv::amazon::pgp::RsaKey,
}

/// Amazon's own: what every production update uses.
pub const AMAZON_KEYS: AmazonKeys = AmazonKeys {
    al2023: karst_osv::amazon::pgp::AL2023_KEY,
};

/// One repository read: its manifest record, before the release's counts are filled in.
fn read_repo(
    repo: &Repo,
    index: usize,
    target: &Target,
    builder: &mut ReleaseBuilder,
    fetch: &mut FetchUrl<'_>,
    scratch: &mut Scratch<'_>,
    trust: &Trust<'_>,
) -> Result<YumRepoRecord, UpdateError> {
    let name = repo.name.as_str();
    let (list, _) = fetch_small(
        fetch,
        scratch,
        &repo.mirror_list,
        MAX_MIRROR_LIST_BYTES,
        name,
    )?;
    let mirror = repo.mirror(&list).map_err(|e| failed(name, e))?;
    let (repomd_bytes, repomd_download) =
        fetch_small(fetch, scratch, &repomd_url(&mirror), MAX_REPOMD_BYTES, name)?;
    // A signed repository's repomd.xml is used only once its signature verifies: before it is
    // even parsed. A missing signature fails as any failed download does.
    let signature_created = if repo.signed {
        let (armored, _) = fetch_small(
            fetch,
            scratch,
            &repomd_signature_url(&mirror),
            karst_osv::amazon::pgp::MAX_SIGNATURE_BYTES,
            name,
        )?;
        // Never older than what the previous update verified for this repository.
        let not_before = trust
            .floors
            .get(&karst_vulndb::signature_floor_key(target.key(), name))
            .copied();
        let created = crate::signature::verify_detached(
            &repomd_bytes,
            &armored,
            &trust.keys.al2023,
            trust.now,
            not_before,
        )
        .map_err(|e| failed(name, format!("repomd.xml's signature: {e}")))?;
        Some(created)
    } else {
        None
    };
    let repomd = parse_repomd(&repomd_bytes).map_err(|e| failed(name, e))?;
    drop(repomd_bytes);
    let updateinfo = match &repomd.updateinfo {
        Some(entry) => Some(read_updateinfo(
            entry, &mirror, name, index, builder, fetch, scratch,
        )?),
        None if repo.updateinfo_required => {
            return Err(failed(
                name,
                "repomd.xml lists no updateinfo, which this repository always has: its \
                 metadata is incomplete or not Amazon's",
            ));
        }
        // An extras topic that has never had an advisory: recorded as `updateinfo: None`.
        None => None,
    };
    Ok(YumRepoRecord {
        table: target.key().to_owned(),
        repo: name.to_owned(),
        mirror_list: repo.mirror_list.clone(),
        mirror,
        fetched_at: repomd_download.fetched_at,
        revision: repomd.revision,
        repomd_bytes: repomd_download.bytes,
        repomd_sha256: repomd_download.sha256,
        updateinfo,
        signature_verified: repo.signed,
        // Names the key that verified it, whichever it was.
        signature: if repo.signed {
            signature_verified_text(trust.keys.al2023.fingerprint)
        } else {
            SIGNATURE_NOT_VERIFIED.to_owned()
        },
        signature_created,
        advisories: 0,
        kept: 0,
        skipped: Default::default(),
        unparsed: Default::default(),
        unparsed_examples: Vec::new(),
    })
}

/// Downloads, checks, decompresses and parses one `updateinfo.xml.gz` into `builder`.
fn read_updateinfo(
    entry: &UpdateinfoEntry,
    mirror: &str,
    name: &str,
    index: usize,
    builder: &mut ReleaseBuilder,
    fetch: &mut FetchUrl<'_>,
    scratch: &mut Scratch<'_>,
) -> Result<UpdateinfoRecord, UpdateError> {
    let (Some(size), Some(open_size)) = (entry.size, entry.open_size) else {
        return Err(failed(
            name,
            "repomd.xml gives no size or open-size for updateinfo, so it can't be checked",
        ));
    };
    if size > MAX_UPDATEINFO_GZ || open_size > MAX_UPDATEINFO {
        return Err(failed(
            name,
            format!(
                "updateinfo is {size} bytes ({open_size} decompressed), past Karst's caps of \
                 {MAX_UPDATEINFO_GZ} ({MAX_UPDATEINFO})"
            ),
        ));
    }
    let url = entry.url(mirror);
    let path = scratch.path();
    let downloaded = match fetch(&url, size, &path) {
        Ok(d) => d,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    };
    let checked = check_download(&downloaded, entry, size);
    let inflated = checked.and_then(|()| inflate(&path, open_size, entry, builder, name));
    remove(&path, name)?;
    let xml = inflated?;
    let parsed = builder.read(index, &xml.bytes);
    drop(xml);
    parsed.map_err(|e| match e {
        Ok(why) => failed(name, why),
        Err(store) => UpdateError::from(store),
    })?;
    Ok(UpdateinfoRecord {
        url,
        timestamp: entry.timestamp.clone(),
        bytes: downloaded.bytes,
        sha256: downloaded.sha256,
        open_bytes: open_size,
        open_sha256: entry.open_sha256.clone(),
    })
}

/// The download against `repomd.xml`: its size and SHA-256.
fn check_download(
    downloaded: &Downloaded,
    entry: &UpdateinfoEntry,
    size: u64,
) -> Result<(), UpdateError> {
    if downloaded.bytes != size || downloaded.sha256 != entry.sha256 {
        return Err(UpdateError::Checksum {
            url: downloaded.url.clone(),
            what: "updateinfo.xml.gz as downloaded",
            expected: format!("{size} bytes, SHA-256 {}", entry.sha256),
            got: format!("{} bytes, SHA-256 {}", downloaded.bytes, downloaded.sha256),
        });
    }
    Ok(())
}

/// A decompressed `updateinfo.xml`, and its charge on the update's budget.
struct Inflated {
    bytes: Vec<u8>,
    _charge: Charge,
}

/// Decompresses `path`, charging `open_size` first, and checks the result against
/// `repomd.xml`'s `open-size` and `open-checksum`.
fn inflate(
    path: &Path,
    open_size: u64,
    entry: &UpdateinfoEntry,
    builder: &ReleaseBuilder,
    name: &str,
) -> Result<Inflated, UpdateError> {
    let reserve = usize::try_from(open_size)
        .map_err(|_| failed(name, "updateinfo's open-size doesn't fit in memory"))?;
    let mut charge = Charge::new(builder.budget().clone());
    charge.add(
        reserve.saturating_add(1),
        &format!("Amazon Linux {name} updateinfo.xml"),
    )?;
    let file = File::open(path)
        .map_err(|e| failed(name, format!("cannot read {}: {e}", path.display())))?;
    let mut decoder = flate2::read::GzDecoder::new(BufReader::new(file));
    let mut bytes = Vec::with_capacity(reserve.saturating_add(1));
    let read = (&mut decoder)
        .take(open_size.saturating_add(1))
        .read_to_end(&mut bytes);
    if read.is_err() {
        return Err(failed(name, "updateinfo.xml.gz isn't valid gzip"));
    }
    let mut digest = Sha256Stream::default();
    digest.update(&bytes);
    let sha256 = digest.hex();
    if bytes.len() as u64 != open_size || sha256 != entry.open_sha256 {
        return Err(UpdateError::Checksum {
            url: entry.href.clone(),
            what: "updateinfo.xml decompressed",
            expected: format!("{open_size} bytes, SHA-256 {}", entry.open_sha256),
            got: format!(
                "{}{} bytes, SHA-256 {sha256}",
                bytes.len(),
                if bytes.len() as u64 > open_size {
                    " or more"
                } else {
                    ""
                }
            ),
        });
    }
    Ok(Inflated {
        bytes,
        _charge: charge,
    })
}

/// Builds one Amazon Linux table (`target`, `Amazon Linux:2` or `:2023`) into `update`: reads
/// its repositories (AL2's extras from the catalog), then writes the table. Returns its
/// manifest records.
pub fn build_release(
    target: &Target,
    update: &mut VulnDbUpdate,
    scratch_dir: &Path,
    fetch: &mut FetchUrl<'_>,
    trust: &Trust<'_>,
) -> Result<(TableRecord, Vec<YumRepoRecord>), UpdateError> {
    let mut scratch = Scratch {
        dir: scratch_dir,
        next: 0,
    };
    let mut repos = Repo::fixed(target);
    if Repo::has_extras(target) {
        let (catalog, _) = fetch_small(
            fetch,
            &mut scratch,
            EXTRAS_CATALOG_URL,
            MAX_CATALOG_BYTES,
            "extras catalog",
        )?;
        let topics = parse_extras_catalog(&catalog).map_err(|e| failed("extras catalog", e))?;
        drop(catalog);
        repos.extend(topics.iter().map(|t| Repo::al2_extras(t)));
    }
    let mut builder = ReleaseBuilder::new(target.clone(), update.budget().clone());
    let mut records = Vec::with_capacity(repos.len());
    for repo in &repos {
        let index = builder.add_repo(&repo.name);
        records.push(read_repo(
            repo,
            index,
            target,
            &mut builder,
            fetch,
            &mut scratch,
            trust,
        )?);
    }
    let mut writer = update.table_writer(target.key(), target.archive().name())?;
    let built = builder.finish(&mut writer)?;
    let written = update.finish_table(writer)?;
    for (record, tally) in records.iter_mut().zip(built.repos) {
        // Every security advisory read is in exactly one of the two counts (`RepoTally`).
        let unparsed = tally.unparsed_total();
        let read = tally.advisories.saturating_add(unparsed);
        let allowed = max_unparsed(read);
        if unparsed > allowed {
            return Err(failed(
                &record.repo,
                format!(
                    "{unparsed} of its {read} security advisories aren't usable, more than the \
                     {allowed} allowed"
                ),
            ));
        }
        record.advisories = tally.advisories;
        record.kept = tally.kept;
        record.skipped = tally.skipped;
        record.unparsed = tally.unparsed;
        record.unparsed_examples = tally.unparsed_examples;
    }
    let table = TableRecord {
        ecosystem: target.key().to_owned(),
        archive: target.archive().name().to_owned(),
        file: written.file,
        advisories: written.advisories,
        uncomparable: built.uncomparable,
        bytes: written.bytes,
        sha256: written.sha256,
    };
    Ok((table, records))
}
