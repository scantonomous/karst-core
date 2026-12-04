//! The table format: round trips, lookups, and refusal of what Karst never writes.

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn range(kind: &str, events: Vec<RangeEvent>) -> AffectedRange {
    AffectedRange {
        kind: kind.to_owned(),
        events,
    }
}

fn affected(ecosystem: &str, name: &str, key: &str) -> Affected {
    Affected {
        ecosystem: ecosystem.to_owned(),
        name: name.to_owned(),
        key: key.to_owned(),
        purl: None,
        versions: Vec::new(),
        ranges: vec![range(
            "ECOSYSTEM",
            vec![
                RangeEvent::Introduced("0".to_owned()),
                RangeEvent::Fixed("2.0".to_owned()),
            ],
        )],
    }
}

fn advisory(id: &str) -> Advisory {
    Advisory {
        id: id.to_owned(),
        modified: "2026-11-01T00:00:00Z".to_owned(),
        withdrawn: None,
        aliases: Vec::new(),
        upstream: Vec::new(),
        summary: None,
        severity: Vec::new(),
        affected: Vec::new(),
    }
}

/// A Debian table: a DSA naming two CVEs, a CVE record, and a withdrawn one.
fn debian() -> Vec<Advisory> {
    let mut dsa = advisory("DSA-5000-1");
    dsa.upstream = vec!["CVE-2024-0001".to_owned(), "CVE-2024-0002".to_owned()];
    dsa.summary = Some("openssl security update".to_owned());
    dsa.severity = vec![Severity {
        kind: "CVSS_V3".to_owned(),
        score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_owned(),
    }];
    let mut openssl = affected("Debian:12", "openssl", "openssl");
    openssl.versions = vec!["3.0.1-1".to_owned(), "3.0.2-1".to_owned()];
    openssl.purl = Some("pkg:deb/debian/openssl?arch=source".to_owned());
    dsa.affected = vec![openssl, affected("Debian:12", "libssl-doc", "libssl-doc")];

    let mut cve = advisory("CVE-2024-0001");
    cve.affected = vec![affected("Debian:12", "openssl", "openssl")];

    let mut withdrawn = advisory("CVE-2023-9999");
    withdrawn.withdrawn = Some("2024-01-01T00:00:00Z".to_owned());
    withdrawn.aliases = vec!["GHSA-aaaa-bbbb-cccc".to_owned()];
    withdrawn.affected = vec![affected("Debian:12", "zlib", "zlib")];

    let mut all = vec![dsa, cve, withdrawn];
    all.sort_by(|a, b| a.id.cmp(&b.id));
    all
}

fn table(advisories: &[Advisory]) -> Result<VulnTable, VulnDbError> {
    VulnTable::from_bytes(write_table("Debian:12", "Debian", advisories)?)
}

fn ids(found: &[Advisory]) -> Vec<&str> {
    found.iter().map(|a| a.id.as_str()).collect()
}

#[test]
fn a_table_round_trips() -> TestResult {
    let advisories = debian();
    let table = table(&advisories)?;
    assert_eq!(table.target(), "Debian:12");
    assert_eq!(table.archive(), "Debian");
    assert_eq!(table.len(), 3);
    assert_eq!(table.all()?, advisories);
    Ok(())
}

#[test]
fn lookups_find_ids_aliases_upstream_ids_and_packages() -> TestResult {
    let table = table(&debian())?;
    // A CVE finds its own record and the DSA naming it upstream.
    assert_eq!(
        ids(&table.by_id("CVE-2024-0001")?),
        ["CVE-2024-0001", "DSA-5000-1"]
    );
    assert_eq!(ids(&table.by_id("CVE-2024-0002")?), ["DSA-5000-1"]);
    assert_eq!(ids(&table.by_id("DSA-5000-1")?), ["DSA-5000-1"]);
    assert_eq!(ids(&table.by_id("GHSA-aaaa-bbbb-cccc")?), ["CVE-2023-9999"]);
    assert!(table.by_id("CVE-1999-0001")?.is_empty());
    // Strings in the table that are not IDs find nothing.
    assert!(table.by_id("openssl")?.is_empty());
    assert_eq!(
        ids(&table.by_package("openssl")?),
        ["CVE-2024-0001", "DSA-5000-1"]
    );
    assert_eq!(ids(&table.by_package("libssl-doc")?), ["DSA-5000-1"]);
    assert!(table.by_package("DSA-5000-1")?.is_empty());
    let found = table.by_package("zlib")?;
    assert_eq!(
        found.first().and_then(|a| a.withdrawn.as_deref()),
        Some("2024-01-01T00:00:00Z")
    );
    Ok(())
}

#[test]
fn an_empty_table_round_trips() -> TestResult {
    let table = table(&[])?;
    assert!(table.is_empty());
    assert!(table.by_id("CVE-2024-0001")?.is_empty());
    Ok(())
}

#[test]
fn records_are_stored_in_id_order_whatever_order_they_come_in() -> TestResult {
    let mut advisories = debian();
    advisories.reverse();
    let table = table(&advisories)?;
    advisories.reverse();
    assert_eq!(table.all()?, advisories);
    Ok(())
}

#[test]
fn the_writer_refuses_duplicate_or_oversized_advisories() {
    let duplicate = vec![advisory("A"), advisory("A")];
    assert!(write_table("Debian:12", "Debian", &duplicate).is_err());

    let mut long = advisory("A");
    long.id = "A".repeat(MAX_ADVISORY_ID_BYTES + 1);
    assert!(write_table("Debian:12", "Debian", &[long]).is_err());

    let mut summary = advisory("A");
    summary.summary = Some("x".repeat(MAX_SUMMARY_BYTES + 1));
    assert!(write_table("Debian:12", "Debian", &[summary]).is_err());

    let mut versions = advisory("A");
    let mut package = affected("Debian:12", "p", "p");
    package.versions = vec!["1".to_owned(); MAX_VERSIONS + 1];
    versions.affected = vec![package];
    assert!(write_table("Debian:12", "Debian", &[versions]).is_err());

    let mut unnamed = advisory("A");
    unnamed.affected = vec![affected("Debian:12", "", "")];
    assert!(write_table("Debian:12", "Debian", &[unnamed]).is_err());

    assert!(write_table("", "Debian", &[]).is_err());
}

#[test]
fn advisory_problem_names_the_first_cap_passed() {
    assert_eq!(advisory_problem(&advisory("GHSA-1")), None);
    assert!(advisory_problem(&advisory("")).is_some());
    let mut aliases = advisory("A");
    aliases.upstream = vec!["CVE-1".to_owned(); MAX_ALIASES + 1];
    assert_eq!(advisory_problem(&aliases), Some("too many aliases"));
    let mut events = advisory("A");
    let mut package = affected("PyPI", "p", "p");
    package.ranges = vec![range(
        "ECOSYSTEM",
        vec![RangeEvent::Introduced("0".to_owned()); MAX_EVENTS + 1],
    )];
    events.affected = vec![package];
    assert_eq!(
        advisory_problem(&events),
        Some("too many or too long range events")
    );
}

/// The table's bytes with one byte changed.
fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(b) = out.get_mut(at) {
        *b ^= 0x01;
    }
    out
}

#[test]
fn a_damaged_table_is_refused_wherever_the_damage_is() -> TestResult {
    let bytes = write_table("Debian:12", "Debian", &debian())?;
    // Every byte of the file is covered by the header hash or a section hash.
    for at in 0..bytes.len() {
        assert!(
            VulnTable::from_bytes(flipped(&bytes, at)).is_err(),
            "a change at byte {at} was accepted"
        );
    }
    // Truncated, extended, or not a table at all.
    for cut in [0, 7, 16, bytes.len() / 2, bytes.len() - 1] {
        let short = bytes.get(..cut).unwrap_or_default().to_vec();
        assert!(VulnTable::from_bytes(short).is_err(), "cut at {cut}");
    }
    let mut long = bytes.clone();
    long.extend_from_slice(&[0; 8]);
    assert!(VulnTable::from_bytes(long).is_err());
    let mut other = bytes;
    if let Some(magic) = other.get_mut(..8) {
        magic.copy_from_slice(b"KARSTIDX");
    }
    assert!(VulnTable::from_bytes(other).is_err());
    Ok(())
}

#[test]
fn a_newer_format_is_refused_with_its_version() -> TestResult {
    let mut bytes = write_table("Debian:12", "Debian", &[])?;
    if let Some(version) = bytes.get_mut(8..12) {
        version.copy_from_slice(&2u32.to_le_bytes());
    }
    let error = VulnTable::from_bytes(bytes)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(error.contains("format version 2"), "{error}");
    Ok(())
}

#[test]
fn table_file_names_are_one_safe_path_component() {
    assert_eq!(table_file_name("PyPI"), "PyPI.osv");
    assert_eq!(table_file_name("Debian:12"), "Debian%3A12.osv");
    assert_eq!(
        table_file_name("Red Hat:enterprise_linux:9"),
        "Red%20Hat%3Aenterprise_linux%3A9.osv"
    );
    assert_eq!(table_file_name("../x"), "..%2Fx.osv");
    for name in ["PyPI.osv", "Debian%3A12.osv", "crates.io.osv"] {
        assert!(is_table_file(name), "{name}");
    }
    for name in ["../x.osv", ".osv", "a/b.osv", "x.zip", ".partial.osv"] {
        assert!(!is_table_file(name), "{name}");
    }
}

#[test]
fn database_names_are_checked() {
    assert!(is_db_name("db-20261116T000000Z-12-0"));
    for name in [
        "db-",
        "db-../x",
        "db-a/b",
        "x-1",
        ".partial-db-1",
        "db- 1",
        "db-backup",
        "db-2026",
        "db-20261116T000000Z",
        "db-20261116T000000Z-12",
        "db-20261116T000000Z-12-0-1",
        "db-20261116T000000Z--0",
        "db-20261116X000000Z-12-0",
        "db-2026111T0000000Z-12-0",
        "db-20261116T000000Z-12345678901-0",
        "db-20261116T000000z-12-0",
    ] {
        assert!(!is_db_name(name), "{name}");
    }
    let name = next_db_name(Timestamp::EPOCH);
    assert!(is_db_name(&name), "{name}");
    assert_ne!(name, next_db_name(Timestamp::EPOCH));
}

type Writer = TableWriter<std::io::Cursor<Vec<u8>>>;

fn writer() -> Result<Writer, VulnDbError> {
    TableWriter::new("PyPI", "PyPI", std::io::Cursor::new(Vec::new()))
}

fn finished(writer: Writer) -> Result<VulnTable, VulnDbError> {
    let mut out = std::io::Cursor::new(Vec::new());
    let summary = writer.finish(&mut out)?;
    let bytes = out.into_inner();
    assert_eq!(summary.bytes, bytes.len() as u64);
    VulnTable::from_bytes(bytes)
}

#[test]
fn a_removed_record_and_its_keys_never_reach_the_table() -> TestResult {
    let mut writer = writer()?;
    let mut old = advisory("GHSA-1");
    old.aliases = vec!["CVE-OLD".to_owned()];
    old.affected = vec![affected("PyPI", "old", "old")];
    writer.add(&old)?;
    // The same ID again is refused until the first copy is removed.
    assert!(writer.add(&old).is_err());
    assert!(writer.remove("GHSA-1"));
    assert!(!writer.remove("GHSA-1"));
    assert!(!writer.remove("never-added"));
    let mut new = advisory("GHSA-1");
    new.affected = vec![affected("PyPI", "new", "new")];
    writer.add(&new)?;
    writer.add(&advisory("GHSA-0"))?;
    assert_eq!(writer.len(), 2);
    let table = finished(writer)?;
    assert_eq!(ids(&table.all()?), ["GHSA-0", "GHSA-1"]);
    assert!(table.by_id("CVE-OLD")?.is_empty());
    assert!(table.by_package("old")?.is_empty());
    assert_eq!(table.by_package("new")?, [new]);
    Ok(())
}

#[test]
fn the_writer_keeps_only_index_keys_in_memory() -> TestResult {
    // 1,000 advisories of one package, each listing 500 long versions of its own: about 20 MB
    // of records. What stays in memory is the IDs, one key and the index pairs.
    let mut writer = writer()?;
    for i in 0..1_000 {
        let mut a = advisory(&format!("GHSA-{i:04}"));
        let mut p = affected("PyPI", "requests", "requests");
        p.versions = (0..500)
            .map(|v| format!("{i}.{v}.0+local.build.{v:032}"))
            .collect();
        a.affected = vec![p];
        writer.add(&a)?;
    }
    assert!(
        writer.spilled_bytes() > 20_000_000,
        "{}",
        writer.spilled_bytes()
    );
    let retained = writer.retained_bytes();
    assert!(retained < 512 * 1024, "{retained} bytes retained");
    let table = finished(writer)?;
    assert_eq!(table.len(), 1_000);
    assert_eq!(table.by_package("requests")?.len(), 1_000);
    let first = table.by_id("GHSA-0000")?;
    assert_eq!(
        first
            .first()
            .map(|a| a.affected.iter().map(|p| p.versions.len()).sum::<usize>()),
        Some(500)
    );
    Ok(())
}

#[test]
fn the_size_cap_is_enforced_while_writing() -> TestResult {
    let mut writer = writer_with_cap(4096)?;
    let mut big = advisory("GHSA-big");
    let mut p = affected("PyPI", "p", "p");
    p.versions = (0..200).map(|v| format!("{v}.0.0")).collect();
    big.affected = vec![p];
    let mut result = Ok(());
    for i in 0..10 {
        big.id = format!("GHSA-{i}");
        result = writer.add(&big);
        if result.is_err() {
            break;
        }
    }
    let error = result.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(error.contains("4096-byte cap"), "{error}");
    // Nothing past the cap was spilled for the refused record.
    assert!(writer.spilled_bytes() <= 4096);
    // A table whose indexes push it past the cap is refused when finished.
    let mut tight = writer_with_cap(200)?;
    tight.add(&advisory("GHSA-x"))?;
    let mut out = std::io::Cursor::new(Vec::new());
    assert!(tight.finish(&mut out).is_err());
    Ok(())
}

fn writer_with_cap(cap: u64) -> Result<Writer, VulnDbError> {
    Ok(writer()?.with_limits(TableLimits {
        table_bytes: cap,
        ..TableLimits::DEFAULT
    }))
}

#[test]
fn a_record_at_the_item_limit_round_trips_and_one_past_it_is_refused() -> TestResult {
    // 16 affected packages of 8,191 versions each: exactly MAX_RECORD_ITEMS items as
    // `record_items` counts them, every list within its own cap.
    let mut at_limit = advisory("GHSA-limit");
    at_limit.affected = (0..16)
        .map(|i| {
            let mut p = affected("PyPI", &format!("p{i}"), &format!("p{i}"));
            p.ranges = Vec::new();
            p.versions = vec!["1".to_owned(); 8_191];
            p
        })
        .collect();
    assert_eq!(record_items(&at_limit), MAX_RECORD_ITEMS);
    assert_eq!(advisory_problem(&at_limit), None);
    let table = table(std::slice::from_ref(&at_limit))?;
    assert_eq!(table.by_id("GHSA-limit")?, [at_limit.clone()]);

    let mut past = at_limit;
    past.id = "GHSA-past".to_owned();
    past.aliases = vec!["CVE-1".to_owned()];
    assert_eq!(
        advisory_problem(&past),
        Some("the record holds too many items")
    );
    assert!(write_table("PyPI", "PyPI", &[past]).is_err());
    Ok(())
}

#[test]
fn distinct_aliases_past_the_memory_budget_fail_the_table() -> TestResult {
    let budget = MemoryBudget::new(256 * 1024);
    let mut writer = writer()?.with_budget(budget.clone())?;
    let mut result = Ok(());
    // Each record names 1,000 aliases no other record does: about 40 KB charged per record.
    for i in 0..100 {
        let mut a = advisory(&format!("GHSA-{i}"));
        a.aliases = (0..1_000).map(|j| format!("CVE-{i}-{j}")).collect();
        result = writer.add(&a);
        if result.is_err() {
            break;
        }
    }
    assert!(
        matches!(result, Err(VulnDbError::VulnTableTooLarge(_))),
        "{result:?}"
    );
    assert!(writer.retained_bytes() <= budget.limit());
    assert_eq!(budget.used(), writer.retained_bytes());
    // A finished or abandoned writer gives its share back.
    drop(writer);
    assert_eq!(budget.used(), 0);
    Ok(())
}

#[test]
fn index_entries_past_their_cap_fail_the_table() -> TestResult {
    let mut writer = writer()?.with_limits(TableLimits {
        index_entries: 10,
        ..TableLimits::DEFAULT
    });
    let mut a = advisory("GHSA-1");
    a.aliases = (0..20).map(|j| format!("CVE-{j}")).collect();
    assert!(matches!(
        writer.add(&a),
        Err(VulnDbError::VulnTableTooLarge(_))
    ));
    Ok(())
}

#[test]
fn interned_keys_are_found_whatever_order_they_came_in() -> TestResult {
    let mut writer = writer()?;
    for i in 0..2_000 {
        let mut a = advisory(&format!("GHSA-{i:04}"));
        a.aliases = vec![format!("CVE-{}", i % 7), format!("CVE-x{i}")];
        writer.add(&a)?;
    }
    let table = finished(writer)?;
    assert_eq!(table.by_id("CVE-3")?.len(), 286);
    assert_eq!(ids(&table.by_id("CVE-x1999")?), ["GHSA-1999"]);
    Ok(())
}

#[test]
fn writers_sharing_a_budget_fail_together_where_each_would_fit_alone() -> TestResult {
    let budget = MemoryBudget::new(512 * 1024);
    let records = |w: &mut Writer, tag: &str| -> Result<(), VulnDbError> {
        // About 100 KB of distinct aliases per writer: well inside the budget alone.
        for i in 0..2 {
            let mut a = advisory(&format!("GHSA-{tag}-{i}"));
            a.aliases = (0..1_000).map(|j| format!("A-{tag}-{i}-{j}")).collect();
            w.add(&a)?;
        }
        Ok(())
    };
    let mut alone = writer()?.with_budget(MemoryBudget::new(512 * 1024))?;
    records(&mut alone, "alone")?;
    let mut writers = Vec::new();
    let mut failed = None;
    for t in 0..20 {
        let mut w = writer()?.with_budget(budget.clone())?;
        if let Err(e) = records(&mut w, &t.to_string()) {
            failed = Some(e);
            break;
        }
        writers.push(w);
    }
    assert!(
        matches!(failed, Some(VulnDbError::VulnTableTooLarge(_))),
        "{failed:?}"
    );
    assert!(budget.used() <= budget.limit());
    Ok(())
}

#[test]
fn a_limited_id_lookup_decodes_at_most_its_limits() -> TestResult {
    let table = table(&debian())?;
    let (found, bytes, more) = table.by_id_limited("CVE-2024-0001", 1, usize::MAX)?;
    assert_eq!((ids(&found), more), (vec!["CVE-2024-0001"], true));
    assert!(bytes > 0);
    let (found, all, more) = table.by_id_limited("CVE-2024-0001", 5, usize::MAX)?;
    assert_eq!(
        (ids(&found), more),
        (vec!["CVE-2024-0001", "DSA-5000-1"], false)
    );
    // A byte cap stops before the record that would pass it.
    let (found, used, more) = table.by_id_limited("CVE-2024-0001", 5, all - 1)?;
    assert!(found.len() < 2 && more && used < all);
    let (found, _, more) = table.by_id_limited("CVE-2024-0001", 0, usize::MAX)?;
    assert!(found.is_empty() && more);
    assert_eq!(
        table.by_id_limited("CVE-1999-0001", 5, usize::MAX)?,
        (Vec::new(), 0, false)
    );
    Ok(())
}

fn archive_with(unparsed: u64, unparsed_ids: Option<UnparsedIds>) -> ArchiveRecord {
    ArchiveRecord {
        name: "PyPI".to_owned(),
        url: String::new(),
        fetched_at: Timestamp::EPOCH,
        bytes: 0,
        sha256: String::new(),
        etag: None,
        generation: None,
        last_modified: None,
        entries: 10,
        inflated_bytes: 0,
        unparsed: BTreeMap::from([("a list longer than Karst's cap for it".to_owned(), unparsed)]),
        unparsed_examples: Vec::new(),
        bad_modified: 0,
        base: None,
        delta: None,
        unparsed_ids,
    }
}

#[test]
fn unparsed_entries_limit_only_the_searches_that_could_have_found_them() -> TestResult {
    let ids = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let known = |list: &[&str], unidentified| UnparsedIds {
        ids: ids(list),
        unidentified,
    };
    let manifest = |archive: ArchiveRecord| -> Result<VulnDbManifest, serde_json::Error> {
        let mut m: VulnDbManifest = serde_json::from_str(
            r#"{"format": 1, "karst_version": "0.1.0", "updated_at": "2026-11-17T00:00:00Z",
                "archives": [], "tables": [], "gaps": []}"#,
        )?;
        m.archives.push(archive);
        Ok(m)
    };
    let search = ids(&["CVE-2024-1", "GHSA-a"]);

    // Every entry identified, none naming a searched ID: out of scope.
    let scoped = manifest(archive_with(
        1,
        Some(known(&["CVE-2011-1948", "PYSEC-2011-32"], 0)),
    ))?;
    assert!(scoped.unparsed_sources_for(&search).is_empty());
    // The legacy view still counts it.
    assert_eq!(scoped.unparsed_sources().len(), 1);

    // An entry naming a searched ID (an alias found on the way counts too).
    let named = manifest(archive_with(1, Some(known(&["GHSA-a", "PYSEC-1"], 0))))?;
    let sources = named.unparsed_sources_for(&search);
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].named, ["GHSA-a"]);
    assert_eq!(sources[0].unidentified, 0);
    // Compared exactly, as the table index compares: no case folding.
    assert!(named.unparsed_sources_for(&ids(&["ghsa-a"])).is_empty());

    // An unidentified entry may be anything.
    let unknown = manifest(archive_with(2, Some(known(&["PYSEC-1"], 1))))?;
    let sources = unknown.unparsed_sources_for(&search);
    assert_eq!(sources.len(), 1);
    assert_eq!((sources[0].unparsed, sources[0].unidentified), (2, 1));
    assert!(sources[0].named.is_empty());

    // A manifest from before Karst kept IDs: every unparsed entry is unidentified.
    let mut legacy = manifest(archive_with(3, None))?;
    let sources = legacy.unparsed_sources_for(&search);
    assert_eq!(sources[0].unidentified, 3);
    let json = serde_json::to_string(&legacy)?.replace(",\"unparsed_ids\":null", "");
    assert!(!json.contains("unparsed_ids"));
    let back: VulnDbManifest = serde_json::from_str(&json)?;
    assert_eq!(back.archives[0].unparsed_ids, None);

    // A count past the archive's unparsed total is clipped to it.
    legacy.archives[0].unparsed_ids = Some(known(&[], 9));
    assert_eq!(legacy.unparsed_sources_for(&search)[0].unidentified, 3);

    // No unparsed entries: nothing, whatever the IDs say.
    let none = manifest(archive_with(0, Some(known(&["CVE-2024-1"], 0))))?;
    assert!(none.unparsed_sources_for(&search).is_empty());
    Ok(())
}

#[test]
fn a_manifest_from_before_amazon_linux_reads_and_lists_unusable_sources() -> TestResult {
    // Written before Karst read Amazon Linux: no `amazon` field.
    let old = r#"{"format": 1, "karst_version": "0.1.0", "updated_at": "2026-11-16T00:00:00Z",
        "archives": [], "tables": [], "gaps": []}"#;
    let mut manifest: VulnDbManifest = serde_json::from_str(old)?;
    assert!(manifest.amazon.is_empty());
    assert!(manifest.unparsed_sources().is_empty());
    manifest.amazon.push(YumRepoRecord {
        table: "Amazon Linux:2".to_owned(),
        repo: "core".to_owned(),
        mirror_list: String::new(),
        mirror: String::new(),
        fetched_at: manifest.updated_at,
        revision: None,
        repomd_bytes: 0,
        repomd_sha256: String::new(),
        updateinfo: None,
        signature_verified: false,
        signature: SIGNATURE_NOT_VERIFIED.to_owned(),
        advisories: 3,
        kept: 3,
        skipped: BTreeMap::from([("bugfix".to_owned(), 2)]),
        unparsed: BTreeMap::from([("no usable ID".to_owned(), 1)]),
        unparsed_examples: Vec::new(),
        signature_created: None,
    });
    assert_eq!(
        manifest.unparsed_sources(),
        [("Amazon Linux:2 core repository".to_owned(), 1)]
    );
    // Amazon repositories keep no IDs: their unusable advisories limit every search.
    let any = manifest.unparsed_sources_for(&["CVE-2024-1".to_owned()]);
    assert_eq!(any.len(), 1);
    assert_eq!((any[0].unparsed, any[0].unidentified), (1, 1));
    // And it round-trips.
    let json = serde_json::to_string(&manifest)?;
    let back: VulnDbManifest = serde_json::from_str(&json)?;
    assert_eq!(back, manifest);
    Ok(())
}

/// A table Karst wrote before the tables moved to this crate
/// (`write_table("Debian:12", "Debian", &debian())`): it must still open, and the same
/// advisories must still encode to the same bytes, or databases already on disk stop working.
#[test]
fn opens_a_table_written_before_the_move() -> Result<(), VulnDbError> {
    // The table's bytes as lowercase hex, 32 bytes a line: fixtures are reviewable text.
    const HEX: &str = include_str!("../tests/fixtures/pre-move-debian-12.osv.hex");
    let digits: Vec<u8> = HEX.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let pre_move: Vec<u8> = digits
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    assert_eq!(pre_move.len() * 2, digits.len(), "the fixture is not hex");
    let table = VulnTable::from_bytes(pre_move.clone())?;
    assert_eq!(table.target(), "Debian:12");
    assert_eq!(table.all()?, debian());
    assert_eq!(write_table("Debian:12", "Debian", &debian())?, pre_move);
    Ok(())
}
