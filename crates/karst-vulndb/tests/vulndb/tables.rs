//! The vulnerability database directory: atomic replace, the
//! manifest, permissions and the update lock.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use karst_base::Timestamp;
use karst_vulndb::{
    Advisory, Affected, ArchiveRecord, BaseRecord, DbGap, KeepBase, MemoryBudget, TableRecord,
    TableWritten, UnparsedIds, VULN_DB_FORMAT, VulnDbDir, VulnDbError, VulnDbManifest,
    VulnDbUpdate,
};

use crate::common::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn at(secs: i64) -> Fallible<Timestamp> {
    Ok(Timestamp::from_unix_seconds(secs)?)
}

fn advisory(id: &str, package: &str) -> Advisory {
    Advisory {
        id: id.to_owned(),
        modified: "2026-11-01T00:00:00Z".to_owned(),
        withdrawn: None,
        aliases: vec![format!("CVE-for-{id}")],
        upstream: Vec::new(),
        summary: Some(format!("{package} is vulnerable")),
        severity: Vec::new(),
        affected: vec![Affected {
            ecosystem: "PyPI".to_owned(),
            name: package.to_owned(),
            key: package.to_owned(),
            purl: None,
            versions: vec!["1.0".to_owned()],
            ranges: Vec::new(),
        }],
    }
}

fn archive(name: &str) -> ArchiveRecord {
    ArchiveRecord {
        name: name.to_owned(),
        url: format!("https://osv-vulnerabilities.storage.googleapis.com/{name}/all.zip"),
        fetched_at: Timestamp::EPOCH,
        bytes: 10,
        sha256: "00".repeat(32),
        etag: Some("\"abc\"".to_owned()),
        generation: Some("1794870249861068".to_owned()),
        last_modified: None,
        entries: 1,
        inflated_bytes: 10,
        unparsed: BTreeMap::from([("not JSON".to_owned(), 1)]),
        unparsed_examples: vec!["bad.json".to_owned()],
        bad_modified: 0,
        unparsed_ids: Some(UnparsedIds {
            ids: Vec::new(),
            unidentified: 1,
        }),
        base: None,
        delta: None,
    }
}

/// Writes one PyPI table of `advisories` into `update`, as `db update` does.
fn write_pypi(update: &mut VulnDbUpdate, advisories: &[Advisory]) -> Fallible<TableWritten> {
    let mut writer = update.table_writer("PyPI", "PyPI")?;
    for a in advisories {
        writer.add(a)?;
    }
    Ok(update.finish_table(writer)?)
}

/// Writes one PyPI table of `advisories` into `update` and returns its manifest.
fn fill(
    update: &mut VulnDbUpdate,
    advisories: &[Advisory],
    updated_at: Timestamp,
) -> Fallible<VulnDbManifest> {
    let written = write_pypi(update, advisories)?;
    Ok(VulnDbManifest {
        format: VULN_DB_FORMAT,
        karst_version: "test".to_owned(),
        updated_at,
        archives: vec![archive("PyPI")],
        tables: vec![TableRecord {
            ecosystem: "PyPI".to_owned(),
            archive: "PyPI".to_owned(),
            file: written.file,
            advisories: written.advisories,
            uncomparable: 0,
            bytes: written.bytes,
            sha256: written.sha256,
        }],
        gaps: vec![DbGap {
            what: "rpm on amzn 2023".to_owned(),
            reason: "OSV publishes no Amazon Linux advisories".to_owned(),
            artifacts: 2,
        }],
        amazon: Vec::new(),
        signature_floors: Default::default(),
    })
}

fn publish(dir: &VulnDbDir, advisories: &[Advisory], secs: i64) -> Fallible<VulnDbManifest> {
    let mut update = dir.begin(at(secs)?)?;
    let manifest = fill(&mut update, advisories, at(secs)?)?;
    let published = update.publish(&manifest)?;
    assert!(published.warnings.is_empty(), "{:?}", published.warnings);
    Ok(manifest)
}

fn mode(path: &Path) -> Fallible<u32> {
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
}

/// Every entry directly under the database root, sorted, as names.
fn listing(dir: &VulnDbDir) -> Fallible<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir.root())? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

#[test]
fn nothing_is_published_before_the_first_update() -> TestResult {
    let root = TempDir::new("vulndb", "empty");
    assert!(VulnDbDir::new(root.path()).open()?.is_none());
    Ok(())
}

#[test]
fn a_published_database_reads_back_with_its_manifest() -> TestResult {
    let root = TempDir::new("vulndb", "publish");
    let dir = VulnDbDir::new(root.path());
    let advisories = [
        advisory("GHSA-1", "requests"),
        advisory("GHSA-2", "urllib3"),
    ];
    let manifest = publish(&dir, &advisories, 1_000)?;
    let db = dir.open()?.ok_or("no database after publishing")?;
    assert_eq!(db.manifest(), &manifest);
    let table = db.table("PyPI")?.ok_or("no PyPI table")?;
    assert_eq!(table.all()?, advisories);
    assert_eq!(table.by_id("CVE-for-GHSA-2")?.len(), 1);
    assert!(db.table("npm")?.is_none());
    // 0700 directories and 0600 files, the lock included.
    assert_eq!(mode(dir.root())?, 0o700);
    for entry in std::fs::read_dir(dir.root())? {
        let path = entry?.path();
        if path.is_dir() {
            assert_eq!(mode(&path)?, 0o700, "{path:?}");
            for file in std::fs::read_dir(&path)? {
                let file = file?.path();
                assert_eq!(mode(&file)?, 0o600, "{file:?}");
            }
        } else {
            assert_eq!(mode(&path)?, 0o600, "{path:?}");
        }
    }
    Ok(())
}

#[test]
fn a_new_update_replaces_the_old_database_whole() -> TestResult {
    let root = TempDir::new("vulndb", "replace");
    let dir = VulnDbDir::new(root.path());
    publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let first = std::fs::read_to_string(dir.root().join("current"))?;
    let manifest = publish(&dir, &[advisory("GHSA-9", "flask")], 2_000)?;
    let db = dir.open()?.ok_or("no database")?;
    assert_eq!(db.manifest().updated_at, manifest.updated_at);
    let table = db.table("PyPI")?.ok_or("no PyPI table")?;
    assert!(table.by_id("GHSA-1")?.is_empty());
    assert_eq!(table.by_id("GHSA-9")?.len(), 1);
    // The database `current` named before is kept, for readers that resolved it just before
    // the switch, and recorded as `previous`.
    assert_eq!(std::fs::read_to_string(dir.root().join("previous"))?, first);
    assert!(
        dir.root()
            .join(first.trim_end())
            .join("manifest.json")
            .is_file()
    );
    let dbs = |names: &[String]| names.iter().filter(|n| n.starts_with("db-")).count();
    let names = listing(&dir)?;
    assert_eq!(dbs(&names), 2, "{names:?}");
    assert!(!names.iter().any(|n| n.starts_with('.')), "{names:?}");
    // One more update removes the oldest: never more than two.
    publish(&dir, &[advisory("GHSA-10", "django")], 3_000)?;
    let names = listing(&dir)?;
    assert_eq!(dbs(&names), 2, "{names:?}");
    assert!(!dir.root().join(first.trim_end()).exists());
    Ok(())
}

#[test]
fn a_reader_that_resolved_current_before_an_update_still_reads_its_tables() -> TestResult {
    let root = TempDir::new("vulndb", "reader");
    let dir = VulnDbDir::new(root.path());
    publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let reader = dir.open()?.ok_or("no database")?;
    publish(&dir, &[advisory("GHSA-2", "flask")], 2_000)?;
    let table = reader.table("PyPI")?.ok_or("no PyPI table")?;
    assert_eq!(table.by_id("GHSA-1")?.len(), 1);
    Ok(())
}

#[test]
fn a_failed_update_leaves_the_previous_database_intact() -> TestResult {
    let root = TempDir::new("vulndb", "failed");
    let dir = VulnDbDir::new(root.path());
    let first = publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let before = listing(&dir)?;

    // An update that wrote a table and a download, then failed: dropped without publishing.
    {
        let mut update = dir.begin(at(2_000)?)?;
        write_pypi(&mut update, &[advisory("GHSA-2", "flask")])?;
        std::fs::write(update.scratch()?.join("PyPI.zip"), b"partial download")?;
    }
    assert_eq!(listing(&dir)?, before);

    // One whose manifest does not match its tables is refused, and changes nothing either.
    let mut update = dir.begin(at(3_000)?)?;
    write_pypi(&mut update, &[advisory("GHSA-3", "django")])?;
    let mut wrong = first.clone();
    wrong.tables.clear();
    assert!(update.publish(&wrong).is_err());
    assert_eq!(listing(&dir)?, before);

    // A table started but never finished can't be published.
    let mut update = dir.begin(at(3_500)?)?;
    let written = write_pypi(&mut update, &[advisory("GHSA-4", "a")])?;
    let _unfinished = update.table_writer("npm", "npm")?;
    let mut manifest = first.clone();
    if let Some(table) = manifest.tables.first_mut() {
        table.file = written.file;
    }
    assert!(update.publish(&manifest).is_err());
    assert_eq!(listing(&dir)?, before);

    // A record the writer refuses fails before anything is published.
    let mut update = dir.begin(at(4_000)?)?;
    let duplicate = [advisory("GHSA-9", "a"), advisory("GHSA-9", "b")];
    assert!(write_pypi(&mut update, &duplicate).is_err());
    drop(update);

    let db = dir.open()?.ok_or("no database")?;
    assert_eq!(db.manifest(), &first);
    let table = db.table("PyPI")?.ok_or("no PyPI table")?;
    assert_eq!(table.by_id("GHSA-1")?.len(), 1);
    assert!(table.by_id("GHSA-2")?.is_empty());
    assert_eq!(listing(&dir)?, before);
    Ok(())
}

#[test]
fn debris_of_an_interrupted_update_is_swept_by_the_next() -> TestResult {
    let root = TempDir::new("vulndb", "sweep");
    let dir = VulnDbDir::new(root.path());
    publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let first = std::fs::read_to_string(dir.root().join("current"))?;
    // What a killed update leaves: its partial directory, a staged pointer, an orphan database.
    std::fs::create_dir(dir.root().join(".partial-db-20200101T000000Z-1-0"))?;
    std::fs::write(dir.root().join(".current-db-20200101T000000Z-1-0"), b"x")?;
    std::fs::create_dir(dir.root().join("db-20200101T000000Z-1-0"))?;
    // And things Karst never names: left alone.
    std::fs::create_dir(dir.root().join("notes"))?;
    std::fs::create_dir(dir.root().join("db-backup"))?;
    std::fs::create_dir(dir.root().join("db-2026"))?;
    std::fs::create_dir(dir.root().join(".partial-db-backup"))?;
    std::fs::create_dir(dir.root().join(".partial-not-ours"))?;
    publish(&dir, &[advisory("GHSA-2", "flask")], 2_000)?;
    let names = listing(&dir)?;
    let current = std::fs::read_to_string(dir.root().join("current"))?;
    let mut expected = vec![
        ".partial-not-ours".to_owned(),
        ".partial-db-backup".to_owned(),
        "db-2026".to_owned(),
        "db-backup".to_owned(),
        "current".to_owned(),
        first.trim_end().to_owned(),
        current.trim_end().to_owned(),
        "lock".to_owned(),
        "notes".to_owned(),
        "previous".to_owned(),
    ];
    expected.sort();
    assert_eq!(names, expected);
    Ok(())
}

#[test]
fn an_unreadable_current_stops_the_update_and_deletes_nothing() -> TestResult {
    let root = TempDir::new("vulndb", "unreadable");
    let dir = VulnDbDir::new(root.path());
    publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let name = std::fs::read_to_string(dir.root().join("current"))?;
    // `current` replaced by something that can't be read as a file: not "no database".
    std::fs::remove_file(dir.root().join("current"))?;
    std::fs::create_dir(dir.root().join("current"))?;
    let before = listing(&dir)?;
    assert!(dir.begin(at(2_000)?).is_err());
    assert!(dir.open().is_err());
    assert_eq!(listing(&dir)?, before);
    assert!(
        dir.root()
            .join(name.trim_end())
            .join("manifest.json")
            .is_file()
    );
    // And content that names no database.
    std::fs::remove_dir(dir.root().join("current"))?;
    std::fs::write(dir.root().join("current"), b"../../home")?;
    assert!(dir.begin(at(3_000)?).is_err());
    assert!(
        dir.root()
            .join(name.trim_end())
            .join("manifest.json")
            .is_file()
    );
    Ok(())
}

#[test]
fn one_update_at_a_time() -> TestResult {
    let root = TempDir::new("vulndb", "lock");
    let dir = VulnDbDir::new(root.path());
    let first = dir.begin(at(1_000)?)?;
    assert!(matches!(
        dir.begin(at(1_001)?),
        Err(VulnDbError::UpdateBusy)
    ));
    drop(first);
    assert!(dir.begin(at(1_002)?).is_ok());
    Ok(())
}

#[test]
fn a_damaged_pointer_or_manifest_is_an_error_not_an_empty_database() -> TestResult {
    let root = TempDir::new("vulndb", "damaged");
    let dir = VulnDbDir::new(root.path());
    publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let pointer = dir.root().join("current");
    let good = std::fs::read(&pointer)?;
    for bad in [&b"../../etc"[..], b"db-a/b", b""] {
        std::fs::write(&pointer, bad)?;
        assert!(dir.open().is_err(), "{bad:?}");
    }
    std::fs::write(&pointer, &good)?;
    let name = String::from_utf8(good)?;
    let manifest = dir.root().join(name.trim_end()).join("manifest.json");
    let text = std::fs::read_to_string(&manifest)?;
    std::fs::write(&manifest, text.replace("\"format\": 1", "\"format\": 99"))?;
    assert!(dir.open().is_err());
    std::fs::write(&manifest, text.replace("PyPI.osv", "../../x.osv"))?;
    assert!(dir.open().is_err());
    Ok(())
}

#[test]
fn a_table_past_its_memory_budget_fails_the_update_and_keeps_the_old_database() -> TestResult {
    let root = TempDir::new("vulndb", "budget");
    let dir = VulnDbDir::new(root.path());
    let first = publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let before = listing(&dir)?;
    let mut update = dir.begin_with_budget(at(2_000)?, MemoryBudget::new(128 * 1024))?;
    let mut writer = update.table_writer("PyPI", "PyPI")?;
    // A hostile archive: every record names thousands of aliases no other record does.
    let mut failed = None;
    for i in 0..1_000 {
        let mut a = advisory(&format!("GHSA-{i}"), "requests");
        a.aliases = (0..2_000).map(|j| format!("A-{i}-{j}")).collect();
        if let Err(e) = writer.add(&a) {
            failed = Some(e);
            break;
        }
    }
    assert!(
        matches!(failed, Some(VulnDbError::VulnTableTooLarge(_))),
        "{failed:?}"
    );
    drop(writer);
    drop(update);
    assert_eq!(listing(&dir)?, before);
    assert_eq!(dir.open()?.map(|db| db.manifest().clone()), Some(first));
    Ok(())
}

#[test]
fn many_tables_that_each_fit_fail_together_and_keep_the_old_database() -> TestResult {
    let root = TempDir::new("vulndb", "shared-budget");
    let dir = VulnDbDir::new(root.path());
    let first = publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    let before = listing(&dir)?;
    let budget = MemoryBudget::new(256 * 1024);
    let mut update = dir.begin_with_budget(at(2_000)?, budget.clone())?;
    // Twenty release tables, each about 50 KB of distinct aliases: one fits the budget many
    // times over, twenty together don't.
    let mut writers = Vec::new();
    let mut failed = None;
    'tables: for release in 0..20 {
        let mut writer = update.table_writer(&format!("Debian:{release}"), "Debian")?;
        let mut a = advisory(&format!("DSA-{release}"), "openssl");
        a.aliases = (0..1_000).map(|j| format!("A-{release}-{j}")).collect();
        if let Err(e) = writer.add(&a) {
            failed = Some(e);
            break 'tables;
        }
        writers.push(writer);
    }
    assert!(
        matches!(failed, Some(VulnDbError::VulnTableTooLarge(_))),
        "{failed:?}"
    );
    assert!(
        writers.len() >= 2,
        "one table alone fits: {}",
        writers.len()
    );
    drop(writers);
    drop(update);
    assert_eq!(budget.used(), 0);
    assert_eq!(listing(&dir)?, before);
    assert_eq!(dir.open()?.map(|db| db.manifest().clone()), Some(first));
    Ok(())
}

#[test]
fn the_first_update_creates_the_database_directory_privately() -> TestResult {
    // The store root itself doesn't exist yet: both it and `osv` are made, and the update
    // succeeds (their parents are synced on the way).
    let root = TempDir::new("vulndb", "first");
    let dir = VulnDbDir::new(&root.path().join("store"));
    publish(&dir, &[advisory("GHSA-1", "requests")], 1_000)?;
    assert_eq!(mode(dir.root())?, 0o700);
    assert!(dir.open()?.is_some());
    Ok(())
}

#[test]
fn bases_are_kept_carried_by_link_and_listed_exactly() -> TestResult {
    let root = TempDir::new("vulndb", "bases");
    let dir = VulnDbDir::new(root.path());
    let a = advisory("GHSA-1", "requests");

    // A base kept in the first database: a moved download and a written index.
    let mut update = dir.begin(at(1)?)?;
    assert!(update.current()?.is_none());
    let download = update.scratch()?.join("PyPI.zip");
    std::fs::write(&download, b"zip bytes")?;
    update.keep_base("PyPI.zip", &download, KeepBase::Move)?;
    update.write_base("PyPI.index", b"GHSA-1\t-\n")?;
    let mut manifest = fill(&mut update, std::slice::from_ref(&a), at(1)?)?;
    let base = BaseRecord {
        zip: "PyPI.zip".to_owned(),
        index: "PyPI.index".to_owned(),
        fetched_at: at(1)?,
        zip_sha256: file_sha256_of(b"zip bytes"),
        index_sha256: file_sha256_of(b"GHSA-1\t-\n"),
        inflated_bytes: 0,
    };
    if let Some(archive) = manifest.archives.first_mut() {
        archive.base = Some(base.clone());
    }
    update.publish(&manifest)?;
    assert!(!download.exists());
    let first = dir.open()?.ok_or("nothing published")?;
    let zip = first.base_file("PyPI.zip").ok_or("no base zip")?;
    assert_eq!(std::fs::read(&zip)?, b"zip bytes");
    assert_eq!(karst_vulndb::file_sha256(&zip)?, base.zip_sha256);
    assert_eq!(mode(&zip)?, 0o600);
    // Only names Karst writes resolve, and only regular files: never a symlink.
    assert!(first.base_file("../manifest.json").is_none());
    assert!(first.base_file("missing.zip").is_none());
    let outside = root.path().join("outside.index");
    std::fs::write(&outside, b"GHSA-1\t-\n")?;
    let outside_mode = mode(&outside)?;
    let linked = zip.with_file_name("Linked.index");
    std::os::unix::fs::symlink(&outside, &linked)?;
    assert!(first.base_file("Linked.index").is_none());
    let mut probe = dir.begin(at(9)?)?;
    assert!(
        probe
            .keep_base("PyPI.index", &linked, KeepBase::Link)
            .is_err()
    );
    drop(probe);
    // The file the link points at is untouched.
    assert_eq!(mode(&outside)?, outside_mode);
    std::fs::remove_file(&linked)?;

    // The next update reads the current database and links its base into its own.
    let mut update = dir.begin(at(2)?)?;
    let current = update.current()?.ok_or("no current database")?;
    let index = current.base_file("PyPI.index").ok_or("no base index")?;
    update.keep_base("PyPI.zip", &zip, KeepBase::Link)?;
    update.keep_base("PyPI.index", &index, KeepBase::Link)?;
    // A name already kept, or one Karst doesn't write, is refused.
    assert!(update.keep_base("PyPI.zip", &zip, KeepBase::Link).is_err());
    assert!(update.write_base("../x", b"").is_err());
    let manifest = fill(&mut update, std::slice::from_ref(&a), at(2)?)?;
    // The manifest must list exactly the base files kept.
    let refused = update.publish(&manifest);
    assert!(refused.is_err(), "published without listing its bases");
    assert_eq!(
        dir.open()?.map(|db| db.manifest().clone()),
        Some(first.manifest().clone())
    );

    let mut update = dir.begin(at(3)?)?;
    let zip = first.base_file("PyPI.zip").ok_or("no base zip")?;
    update.keep_base("PyPI.zip", &zip, KeepBase::Link)?;
    update.keep_base("PyPI.index", &index, KeepBase::Link)?;
    let mut manifest = fill(&mut update, std::slice::from_ref(&a), at(3)?)?;
    if let Some(archive) = manifest.archives.first_mut() {
        archive.base = Some(base.clone());
    }
    update.publish(&manifest)?;
    let third = dir.open()?.ok_or("nothing published")?;
    let carried = third.base_file("PyPI.zip").ok_or("no carried base")?;
    assert_eq!(std::fs::read(&carried)?, b"zip bytes");
    // A `base/` that is a symlink to a directory elsewhere: none of its files is a base.
    let base_dir = carried.parent().ok_or("no base directory")?.to_path_buf();
    let elsewhere = root.path().join("elsewhere");
    std::fs::rename(&base_dir, &elsewhere)?;
    std::os::unix::fs::symlink(&elsewhere, &base_dir)?;
    assert!(third.base_file("PyPI.zip").is_none());
    std::fs::remove_file(&base_dir)?;
    std::fs::rename(&elsewhere, &base_dir)?;
    assert!(third.base_file("PyPI.zip").is_some());
    // The first database is gone (only current and previous are kept), and the base survives
    // in the third.
    assert!(!zip.exists() || zip != carried);
    Ok(())
}

#[test]
fn a_manifest_naming_a_base_file_karst_does_not_write_is_corrupt() -> TestResult {
    let root = TempDir::new("vulndb", "bad-base");
    let dir = VulnDbDir::new(root.path());
    publish(&dir, &[advisory("GHSA-1", "requests")], 1)?;
    let db = dir.open()?.ok_or("nothing published")?;
    let mut manifest = db.manifest().clone();
    if let Some(archive) = manifest.archives.first_mut() {
        archive.base = Some(BaseRecord {
            zip: "../../escape".to_owned(),
            index: "PyPI.index".to_owned(),
            fetched_at: at(1)?,
            zip_sha256: String::new(),
            index_sha256: String::new(),
            inflated_bytes: 0,
        });
    }
    let current = std::fs::read_to_string(dir.root().join("current"))?;
    let path = dir.root().join(current.trim()).join("manifest.json");
    std::fs::remove_file(&path)?;
    std::fs::write(&path, serde_json::to_vec(&manifest)?)?;
    assert!(matches!(
        dir.open(),
        Err(karst_vulndb::VulnDbError::Corrupt { .. })
    ));
    Ok(())
}

fn file_sha256_of(bytes: &[u8]) -> String {
    use sha2::Digest;
    karst_vulndb::hex(&sha2::Sha256::digest(bytes))
}
