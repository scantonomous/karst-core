//! `karst db update`. No test touches the network: OSV is a fake
//! connector serving zips built here, behind the real egress check.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_runtime_api::http::StatusCode;
use aws_smithy_types::body::SdkBody;
use karst_base::Timestamp;
use karst_base::artifact::Distro;
use karst_dbupdate::{Downloaded, OsvClient, UpdateError, update_db};
use karst_fetch::{FetchError, Fetcher, Timing, Validators};
use karst_osv::{Archive, Plan, Sha256Stream, Target, plan};
use karst_vulndb::VulnDbDir;
use serde_json::json;
use tokio::sync::mpsc;

use crate::common::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

// ---- fixtures ------------------------------------------------------------------------------

/// CRC-32 (IEEE), as zip uses it.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A zip of stored (uncompressed) entries: what OSV's archives hold, minus the compression.
fn zip(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        out.extend(0x0403_4b50u32.to_le_bytes());
        out.extend(20u16.to_le_bytes());
        out.extend([0u8; 4]); // flags, method (stored)
        out.extend([0u8; 4]); // time, date
        out.extend(crc.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(name.as_bytes());
        out.extend(data);
        central.extend(0x0201_4b50u32.to_le_bytes());
        central.extend(20u16.to_le_bytes());
        central.extend(20u16.to_le_bytes());
        central.extend([0u8; 4]); // flags, method
        central.extend([0u8; 4]); // time, date
        central.extend(crc.to_le_bytes());
        central.extend(size.to_le_bytes());
        central.extend(size.to_le_bytes());
        central.extend((name.len() as u16).to_le_bytes());
        central.extend([0u8; 12]); // extra, comment, disk, attributes
        central.extend(offset.to_le_bytes());
        central.extend(name.as_bytes());
    }
    let start = out.len() as u32;
    let size = central.len() as u32;
    out.extend(central);
    out.extend(0x0605_4b50u32.to_le_bytes());
    out.extend([0u8; 4]);
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend(size.to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

fn record(id: &str, aliases: &[&str], affected: serde_json::Value) -> Vec<u8> {
    json!({
        "id": id,
        "modified": "2026-11-01T00:00:00Z",
        "aliases": aliases,
        "summary": format!("{id} summary"),
        "affected": affected,
    })
    .to_string()
    .into_bytes()
}

fn package(ecosystem: &str, name: &str, fixed: &str) -> serde_json::Value {
    json!({
        "package": {"ecosystem": ecosystem, "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]
    })
}

/// A PyPI archive: two advisories, one malformed entry, one record nested too deep, and a
/// duplicate ID.
fn pypi_zip() -> Vec<u8> {
    zip(&[
        (
            "GHSA-aaaa.json",
            record(
                "GHSA-aaaa",
                &["CVE-2026-1000"],
                json!([package("PyPI", "Requests", "2.32.0")]),
            ),
        ),
        (
            "PYSEC-1.json",
            record("PYSEC-1", &[], json!([package("PyPI", "flask", "3.0.0")])),
        ),
        ("broken.json", b"{\"id\": ".to_vec()),
        (
            "deep.json",
            format!(
                "{{\"id\": \"X\", \"modified\": \"x\", \"aliases\": {}{}}}",
                "[".repeat(500),
                "]".repeat(500)
            )
            .into_bytes(),
        ),
        (
            "GHSA-aaaa-again.json",
            record(
                "GHSA-aaaa",
                &[],
                json!([package("PyPI", "requests", "1.0")]),
            ),
        ),
    ])
}

/// A Debian archive: one DSA touching Debian 12 and 13.
fn debian_zip() -> Vec<u8> {
    zip(&[(
        "DSA-5000-1.json",
        json!({
            "id": "DSA-5000-1",
            "modified": "2026-11-01T00:00:00Z",
            "upstream": ["CVE-2026-1000"],
            "affected": [
                package("Debian:12", "openssl", "3.0.15-1~deb12u1"),
                package("Debian:13", "openssl", "3.5.1-1")
            ]
        })
        .to_string()
        .into_bytes(),
    )])
}

/// A canned answer: status, headers and body.
type Answer = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// Answers each URL from a table, with headers; records every URL asked.
#[derive(Debug, Clone, Default)]
struct FakeOsv {
    answers: Arc<BTreeMap<String, Answer>>,
    seen: Arc<Mutex<Vec<String>>>,
    count: Arc<AtomicUsize>,
}

impl FakeOsv {
    fn serving(archives: &[(Archive, Vec<u8>)]) -> Self {
        let answers = archives
            .iter()
            .map(|(archive, bytes)| {
                let headers = vec![
                    ("etag", format!("\"etag-{}\"", archive.name())),
                    ("x-goog-generation", "1794870249861068".to_owned()),
                    ("last-modified", "Mon, 16 Nov 2026 23:04:09 GMT".to_owned()),
                    ("content-length", bytes.len().to_string()),
                ];
                (archive.url(), (200, headers, bytes.clone()))
            })
            .collect();
        Self {
            answers: Arc::new(answers),
            ..Self::default()
        }
    }

    fn answer(url: &str, status: u16, headers: Vec<(&'static str, String)>, body: &[u8]) -> Self {
        Self {
            answers: Arc::new(BTreeMap::from([(
                url.to_owned(),
                (status, headers, body.to_vec()),
            )])),
            ..Self::default()
        }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn connector(&self) -> SharedHttpConnector {
        SharedHttpConnector::new(self.clone())
    }
}

impl HttpConnector for FakeOsv {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        self.count.fetch_add(1, Ordering::SeqCst);
        let uri = request.uri().to_owned();
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(uri.clone());
        }
        let (status, headers, body) =
            self.answers
                .get(&uri)
                .cloned()
                .unwrap_or((404, Vec::new(), b"not found".to_vec()));
        let status = match StatusCode::try_from(status) {
            Ok(status) => status,
            Err(e) => {
                return HttpConnectorFuture::ready(Err(ConnectorError::other(e.into(), None)));
            }
        };
        let mut response = HttpResponse::new(status, SdkBody::from(body));
        for (name, value) in headers {
            response.headers_mut().insert(name, value);
        }
        HttpConnectorFuture::ready(Ok(response))
    }
}

fn timing() -> Timing {
    Timing {
        idle: Duration::from_secs(5),
        deadline: Duration::from_secs(30),
    }
}

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(secs).unwrap_or(Timestamp::EPOCH)
}

fn targets(names: &[&str]) -> Fallible<Plan> {
    let mut plan = Plan::default();
    for name in names {
        plan.add(Target::parse(name)?);
    }
    Ok(plan)
}

fn hex(bytes: &[u8]) -> String {
    let mut digest = Sha256Stream::default();
    digest.update(bytes);
    digest.hex()
}

/// Runs `update_db` with downloads through `client`, on a runtime of its own.
fn update_through(
    dir: &VulnDbDir,
    plan: &Plan,
    client: &OsvClient,
    secs: i64,
) -> Result<karst_vulndb::VulnDb, UpdateError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| UpdateError::Store(karst_vulndb::VulnDbError::InvalidInput(e.to_string())))?;
    let now = move || at(secs);
    let published = update_db(
        dir,
        plan,
        karst_vulndb::MemoryBudget::default(),
        &now,
        &mut |archive, dest| runtime.block_on(client.download(archive, dest, now)),
    )?;
    assert!(published.warnings.is_empty(), "{:?}", published.warnings);
    Ok(published.db)
}

// ---- the allowlist -------------------------------------------------------------------------

#[test]
fn db_update_may_contact_the_osv_and_amazon_linux_hosts_only() {
    let allowlist = karst_dbupdate::db_update_allowlist();
    assert!(allowlist.allows("osv-vulnerabilities.storage.googleapis.com"));
    assert!(allowlist.allows("cdn.amazonlinux.com"));
    assert!(allowlist.allows_uri("https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list"));
    assert!(allowlist.allows("OSV-Vulnerabilities.Storage.GoogleAPIs.com."));
    assert!(
        allowlist.allows_uri("https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip")
    );
    for uri in [
        // Plain HTTP, another port, user information.
        "http://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
        "https://osv-vulnerabilities.storage.googleapis.com:8443/PyPI/all.zip",
        // Neighbouring Google hosts, and lookalikes.
        "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
        "https://osv.dev/",
        "https://api.osv.dev/v1/query",
        "https://osv-vulnerabilities.storage.googleapis.com.evil.example/PyPI/all.zip",
        "https://evil.osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
        "https://sts.us-west-2.amazonaws.com/",
        // Amazon Linux: HTTPS on 443 to the CDN only; never its plain-HTTP regional mirrors.
        "http://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list",
        "https://cdn.amazonlinux.com:8443/2/core/latest/x86_64/mirror.list",
        "http://amazonlinux.us-west-2.amazonaws.com/2/core/latest/x86_64/mirror.list",
        "https://amazonlinux.us-west-2.amazonaws.com/2/core/latest/x86_64/mirror.list",
        "https://alas.aws.amazon.com/AL2/alas.rss",
        "https://cdn.amazonlinux.com.evil.example/2/core/",
        "https://evil.cdn.amazonlinux.com/2/core/",
    ] {
        assert!(!allowlist.allows_uri(uri), "{uri} is allowed");
    }
    // Nothing of collect's.
    assert!(!allowlist.allows("sts.amazonaws.com"));
}

#[tokio::test]
async fn a_request_to_any_other_host_is_refused_before_it_is_sent() -> TestResult {
    let fake = FakeOsv::default();
    let fetcher = Fetcher::new(fake.connector(), karst_dbupdate::db_update_allowlist());
    for url in [
        "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
        "https://evil.example/PyPI/all.zip",
        "http://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
        "https://user@osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
        // A presigned S3 URL, which a grant would admit for `collect`: no grant here.
        "https://awslambda-us-west-2-tasks.s3.us-west-2.amazonaws.com/x",
    ] {
        let (sender, _receiver) = mpsc::channel(4);
        let result = fetcher.get_listed(url, 1024, timing(), &sender).await;
        assert!(
            matches!(result, Err(FetchError::NotGranted { .. })),
            "{url}: {result:?}"
        );
    }
    assert_eq!(fake.count.load(Ordering::SeqCst), 0, "{:?}", fake.seen());
    Ok(())
}

#[tokio::test]
async fn a_redirect_is_never_followed() -> TestResult {
    let url = Archive::PyPI.url();
    let fake = FakeOsv::answer(
        &url,
        302,
        vec![("location", "https://evil.example/all.zip".to_owned())],
        b"",
    );
    let root = TempDir::new("osv-redirect");
    std::fs::create_dir_all(root.path())?;
    let client = OsvClient::new(fake.connector());
    let result = client
        .download(Archive::PyPI, &root.path().join("PyPI.zip"), || at(0))
        .await;
    assert!(
        matches!(
            result,
            Err(UpdateError::Fetch {
                error: FetchError::Redirect { .. },
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(fake.seen(), [url]);
    Ok(())
}

#[tokio::test]
async fn downloads_past_their_cap_or_short_of_their_length_fail() -> TestResult {
    let url = Archive::PyPI.url();
    // More than the cap, announced or not.
    for headers in [vec![("content-length", "4096".to_owned())], Vec::new()] {
        let fake = FakeOsv::answer(&url, 200, headers, &[0u8; 4096]);
        let fetcher = Fetcher::new(fake.connector(), karst_dbupdate::db_update_allowlist());
        let (sender, mut receiver) = mpsc::channel(64);
        let drain = tokio::spawn(async move { while receiver.recv().await.is_some() {} });
        let result = fetcher.get_listed(&url, 1024, timing(), &sender).await;
        drop(sender);
        drain.await?;
        assert!(
            matches!(result, Err(FetchError::TooLarge { .. })),
            "{result:?}"
        );
    }
    // Fewer bytes than announced.
    let fake = FakeOsv::answer(
        &url,
        200,
        vec![("content-length", "100".to_owned())],
        b"short",
    );
    let fetcher = Fetcher::new(fake.connector(), karst_dbupdate::db_update_allowlist());
    let (sender, mut receiver) = mpsc::channel(64);
    let drain = tokio::spawn(async move { while receiver.recv().await.is_some() {} });
    let result = fetcher.get_listed(&url, 1024, timing(), &sender).await;
    drop(sender);
    drain.await?;
    assert!(matches!(result, Err(FetchError::Body { .. })), "{result:?}");
    // An error status.
    let fake = FakeOsv::answer(&url, 403, Vec::new(), b"denied");
    let fetcher = Fetcher::new(fake.connector(), karst_dbupdate::db_update_allowlist());
    let (sender, _receiver) = mpsc::channel(64);
    let result = fetcher.get_listed(&url, 1024, timing(), &sender).await;
    assert!(
        matches!(result, Err(FetchError::Status { status: 403, .. })),
        "{result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_download_records_its_size_digest_and_validators() -> TestResult {
    let bytes = pypi_zip();
    let fake = FakeOsv::serving(&[(Archive::PyPI, bytes.clone())]);
    let root = TempDir::new("osv-download");
    std::fs::create_dir_all(root.path())?;
    let dest = root.path().join("PyPI.zip");
    let downloaded = OsvClient::new(fake.connector())
        .download(Archive::PyPI, &dest, || at(1_000))
        .await?;
    assert_eq!(
        downloaded,
        Downloaded {
            url: "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip".to_owned(),
            fetched_at: at(1_000),
            bytes: bytes.len() as u64,
            sha256: hex(&bytes),
            validators: Validators {
                etag: Some("\"etag-PyPI\"".to_owned()),
                generation: Some("1794870249861068".to_owned()),
                last_modified: Some("Mon, 16 Nov 2026 23:04:09 GMT".to_owned()),
            },
        }
    );
    assert_eq!(std::fs::read(&dest)?, bytes);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&dest)?.permissions().mode() & 0o777,
        0o600
    );
    Ok(())
}

// ---- the update ----------------------------------------------------------------------------

#[test]
fn an_update_builds_tables_and_a_manifest_from_the_archives() -> TestResult {
    let root = TempDir::new("osv-update");
    let dir = VulnDbDir::new(root.path());
    let fake = FakeOsv::serving(&[(Archive::PyPI, pypi_zip()), (Archive::Debian, debian_zip())]);
    let mut plan = targets(&["PyPI", "Debian:12"])?;
    // A snapshot gap rides along into the manifest.
    let amzn = plan_with_amazon_linux();
    plan.gaps = amzn.gaps;
    let db = update_through(&dir, &plan, &OsvClient::new(fake.connector()), 5_000)?;

    // Only the two archives the plan needs, each once.
    assert_eq!(fake.seen(), [Archive::PyPI.url(), Archive::Debian.url()]);
    let manifest = db.manifest();
    assert_eq!(manifest.updated_at, at(5_000));
    let pypi = manifest.archives.first().ok_or("no PyPI archive")?;
    assert_eq!(pypi.name, "PyPI");
    assert_eq!(pypi.sha256, hex(&pypi_zip()));
    assert_eq!(pypi.etag.as_deref(), Some("\"etag-PyPI\""));
    assert_eq!(pypi.entries, 5);
    // The broken entry, the deep one and the stale duplicate: counted, with reasons.
    assert_eq!(pypi.unparsed_total(), 3, "{:?}", pypi.unparsed);
    assert!(pypi.unparsed_examples.contains(&"broken.json".to_owned()));
    let tables: Vec<(&str, u64)> = manifest
        .tables
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.advisories))
        .collect();
    assert_eq!(tables, [("PyPI", 2), ("Debian:12", 1)]);
    let gaps: Vec<&str> = manifest.gaps.iter().map(|g| g.what.as_str()).collect();
    assert_eq!(gaps, ["rpm on amzn 2018.03"]);

    // query cve's lookups: a CVE finds the GHSA by alias and the DSA by upstream ID.
    let pypi = db.table("PyPI")?.ok_or("no PyPI table")?;
    let found = pypi.by_id("CVE-2026-1000")?;
    assert_eq!(found.first().map(|a| a.id.as_str()), Some("GHSA-aaaa"));
    // The kept copy is the first (same modified time): `Requests`, keyed as PEP 503 says.
    assert_eq!(pypi.by_package("requests")?.len(), 1);
    let debian = db.table("Debian:12")?.ok_or("no Debian table")?;
    let dsa = debian.by_id("CVE-2026-1000")?;
    let affected: Vec<&str> = dsa
        .iter()
        .flat_map(|a| a.affected.iter().map(|p| p.ecosystem.as_str()))
        .collect();
    assert_eq!(
        affected,
        ["Debian:12"],
        "Debian 13's package stays out of the 12 table"
    );

    // The downloads are gone; only the published database is left.
    let names: Vec<String> = std::fs::read_dir(dir.root())?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !names.iter().any(|n| n.starts_with(".partial")),
        "{names:?}"
    );
    Ok(())
}

fn plan_with_amazon_linux() -> Plan {
    plan([karst_osv::ArtifactEcosystems {
        distro: Some(Distro {
            id: "amzn".to_owned(),
            // Amazon Linux 1: no advisories anywhere, so a gap and nothing to fetch.
            version_id: Some("2018.03".to_owned()),
        }),
        ecosystems: [karst_base::package::Ecosystem::Rpm].into_iter().collect(),
    }])
}

#[test]
fn a_failed_update_leaves_the_previous_database_intact() -> TestResult {
    let root = TempDir::new("osv-update-fails");
    let dir = VulnDbDir::new(root.path());
    let plan = targets(&["PyPI", "Debian:12"])?;
    let good = FakeOsv::serving(&[(Archive::PyPI, pypi_zip()), (Archive::Debian, debian_zip())]);
    let first = update_through(&dir, &plan, &OsvClient::new(good.connector()), 1_000)?;
    let before = first.manifest().clone();

    // The second archive is missing (404), corrupt, or past nothing at all: each fails, and
    // each leaves the first database as it was.
    let truncated = debian_zip();
    let truncated = truncated
        .get(..truncated.len() / 2)
        .unwrap_or_default()
        .to_vec();
    for debian in [None, Some(truncated), Some(b"not a zip".to_vec())] {
        let mut archives = vec![(Archive::PyPI, pypi_zip())];
        if let Some(bytes) = debian {
            archives.push((Archive::Debian, bytes));
        }
        let fake = FakeOsv::serving(&archives);
        let result = update_through(&dir, &plan, &OsvClient::new(fake.connector()), 2_000);
        assert!(result.is_err(), "{result:?}");
        let db = dir.open()?.ok_or("the database is gone")?;
        assert_eq!(db.manifest(), &before);
        assert!(db.table("Debian:12")?.is_some());
    }
    // A download that fails outright, through the closure.
    let now = || at(3_000);
    let result = update_db(
        &dir,
        &plan,
        karst_vulndb::MemoryBudget::default(),
        &now,
        &mut |archive, _| {
            Err(UpdateError::Write {
                archive,
                detail: "disk full".to_owned(),
            })
        },
    );
    assert!(matches!(result, Err(UpdateError::Write { .. })));
    assert_eq!(dir.open()?.map(|db| db.manifest().clone()), Some(before));
    let names: Vec<String> = std::fs::read_dir(dir.root())?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !names.iter().any(|n| n.starts_with(".partial")),
        "{names:?}"
    );
    Ok(())
}

#[test]
fn an_update_with_nothing_to_fetch_changes_nothing() -> TestResult {
    let root = TempDir::new("osv-update-empty");
    let dir = VulnDbDir::new(root.path());
    let now = || at(1);
    let mut asked = 0;
    let result = update_db(
        &dir,
        &plan_with_amazon_linux(),
        karst_vulndb::MemoryBudget::default(),
        &now,
        &mut |archive, _| {
            asked += 1;
            Err(UpdateError::Write {
                archive,
                detail: "never".to_owned(),
            })
        },
    );
    assert!(matches!(result, Err(UpdateError::NothingToUpdate)));
    assert_eq!(asked, 0);
    assert!(dir.open()?.is_none());
    Ok(())
}

#[test]
fn an_archive_the_plan_does_not_need_is_never_fetched() -> TestResult {
    let root = TempDir::new("osv-update-only");
    let dir = VulnDbDir::new(root.path());
    let fake = FakeOsv::serving(&[(Archive::PyPI, pypi_zip())]);
    update_through(
        &dir,
        &targets(&["PyPI"])?,
        &OsvClient::new(fake.connector()),
        1,
    )?;
    assert_eq!(fake.seen(), [Archive::PyPI.url()]);
    Ok(())
}

/// `PyPI` and `Debian:12` published once, then a second update through `fake`, which must fail
/// and leave the first database as it was. Returns the second update's error.
fn second_update_fails(name: &str, fake: &FakeOsv) -> Fallible<UpdateError> {
    let root = TempDir::new(name);
    let dir = VulnDbDir::new(root.path());
    let plan = targets(&["PyPI", "Debian:12"])?;
    let good = FakeOsv::serving(&[(Archive::PyPI, pypi_zip()), (Archive::Debian, debian_zip())]);
    let first = update_through(&dir, &plan, &OsvClient::new(good.connector()), 1_000)?;
    let error = match update_through(&dir, &plan, &OsvClient::new(fake.connector()), 2_000) {
        Ok(_) => return Err("the second update was published".into()),
        Err(error) => error,
    };
    let db = dir.open()?.ok_or("the database is gone")?;
    assert_eq!(db.manifest(), first.manifest());
    assert_eq!(db.table("PyPI")?.map(|t| t.len()), Some(2));
    Ok(error)
}

#[test]
fn one_damaged_entry_fails_the_update() -> TestResult {
    // The first entry's content no longer matches its CRC-32; sizes are unchanged.
    let mut damaged = pypi_zip();
    let first_data = 30 + "GHSA-aaaa.json".len();
    if let Some(b) = damaged.get_mut(first_data) {
        *b ^= 0x01;
    }
    let fake = FakeOsv::serving(&[(Archive::PyPI, damaged), (Archive::Debian, debian_zip())]);
    let error = second_update_fails("osv-damaged", &fake)?;
    assert!(
        matches!(
            error,
            UpdateError::Damaged {
                archive: Archive::PyPI,
                entries: 1
            }
        ),
        "{error}"
    );
    Ok(())
}

/// A PyPI archive of one good record and `garbage` entries that aren't JSON.
fn mostly_garbage(garbage: usize) -> Vec<u8> {
    let mut entries = vec![(
        "GHSA-good.json".to_owned(),
        record("GHSA-good", &[], json!([package("PyPI", "ok", "1.0")])),
    )];
    for i in 0..garbage {
        entries.push((format!("junk-{i}.json"), b"<html>not json</html>".to_vec()));
    }
    let named: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    zip(&named)
}

#[test]
fn an_archive_of_mostly_unparsed_entries_fails_the_update() -> TestResult {
    let fake = FakeOsv::serving(&[
        (Archive::PyPI, mostly_garbage(101)),
        (Archive::Debian, debian_zip()),
    ]);
    let error = second_update_fails("osv-garbage", &fake)?;
    assert!(
        matches!(
            error,
            UpdateError::TooManyUnparsed {
                archive: Archive::PyPI,
                unparsed: 101,
                entries: 102
            }
        ),
        "{error}"
    );
    // At the allowance, the archive is used, and its unparsed entries are counted.
    let root = TempDir::new("osv-garbage-ok");
    let dir = VulnDbDir::new(root.path());
    let fake = FakeOsv::serving(&[(Archive::PyPI, mostly_garbage(100))]);
    let db = update_through(
        &dir,
        &targets(&["PyPI"])?,
        &OsvClient::new(fake.connector()),
        1,
    )?;
    let archive = db.manifest().archives.first().ok_or("no archive")?;
    assert_eq!((archive.entries, archive.unparsed_total()), (101, 100));
    assert_eq!(karst_dbupdate::max_unparsed(101), 100);
    assert_eq!(karst_dbupdate::max_unparsed(1_000_000), 10_000);
    Ok(())
}

#[test]
fn many_targets_that_each_fit_fail_together_on_the_one_update_budget() -> TestResult {
    let root = TempDir::new("osv-shared-budget");
    let dir = VulnDbDir::new(root.path());
    let good = FakeOsv::serving(&[(Archive::PyPI, pypi_zip())]);
    let first = update_through(
        &dir,
        &targets(&["PyPI"])?,
        &OsvClient::new(good.connector()),
        1,
    )?;

    // One record for twenty Debian releases, naming 1,000 aliases: each release's table
    // interns them (about 56 KB), well inside the budget alone, not twenty times over.
    let releases: Vec<String> = (1..=20).map(|r| format!("Debian:{r}")).collect();
    let affected: Vec<serde_json::Value> = releases
        .iter()
        .map(|r| package(r, "openssl", "1.0-1"))
        .collect();
    let aliases: Vec<String> = (0..1_000).map(|j| format!("CVE-2026-{j:05}")).collect();
    let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
    let debian = zip(&[("DSA-1.json", record("DSA-1", &alias_refs, json!(affected)))]);
    let names: Vec<&str> = releases.iter().map(String::as_str).collect();
    let plan = targets(&names)?;
    let fake = FakeOsv::serving(&[(Archive::Debian, debian.clone())]);
    let budget = karst_vulndb::MemoryBudget::new(256 * 1024);
    let now = || at(2);
    let client = OsvClient::new(fake.connector());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = update_db(&dir, &plan, budget.clone(), &now, &mut |archive, dest| {
        runtime.block_on(client.download(archive, dest, now))
    });
    assert!(
        matches!(
            result,
            Err(UpdateError::Store(
                karst_vulndb::VulnDbError::VulnTableTooLarge(_)
            ))
        ),
        "{:?}",
        result.err()
    );
    assert_eq!(budget.used(), 0, "a failed update gives everything back");
    assert_eq!(
        dir.open()?.map(|db| db.manifest().clone()),
        Some(first.manifest().clone())
    );

    // One release of the same archive fits.
    let fake = FakeOsv::serving(&[(Archive::Debian, debian)]);
    let one = update_through(
        &dir,
        &targets(&["Debian:1"])?,
        &OsvClient::new(fake.connector()),
        3,
    )?;
    assert_eq!(one.table("Debian:1")?.map(|t| t.len()), Some(1));
    Ok(())
}

#[test]
fn an_update_of_more_targets_than_it_builds_is_refused_before_any_download() -> TestResult {
    let root = TempDir::new("osv-too-many-targets");
    let dir = VulnDbDir::new(root.path());
    let names: Vec<String> = (1..=karst_osv::MAX_TARGETS + 1)
        .map(|r| format!("Debian:{r}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let now = || at(1);
    let mut asked = 0;
    let result = update_db(
        &dir,
        &targets(&refs)?,
        karst_vulndb::MemoryBudget::default(),
        &now,
        &mut |archive, _| {
            asked += 1;
            Err(UpdateError::Write {
                archive,
                detail: "never".to_owned(),
            })
        },
    );
    assert!(matches!(result, Err(UpdateError::TooManyTargets(n)) if n == 257));
    assert_eq!(asked, 0);
    assert!(dir.open()?.is_none());
    Ok(())
}

#[test]
fn a_zip_directory_past_the_budget_fails_before_it_is_read() -> TestResult {
    // 2,000 entries: their directory alone is charged before any entry is parsed.
    let entries: Vec<(String, Vec<u8>)> = (0..2_000)
        .map(|i| (format!("GHSA-{i:05}.json"), b"{}".to_vec()))
        .collect();
    let named: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    let root = TempDir::new("osv-directory-budget");
    let dir = VulnDbDir::new(root.path());
    let fake = FakeOsv::serving(&[(Archive::PyPI, zip(&named))]);
    let budget = karst_vulndb::MemoryBudget::new(64 * 1024);
    let client = OsvClient::new(fake.connector());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let now = || at(1);
    let result = update_db(
        &dir,
        &targets(&["PyPI"])?,
        budget.clone(),
        &now,
        &mut |a, d| runtime.block_on(client.download(a, d, now)),
    );
    let error = result.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(error.contains("zip directory"), "{error}");
    assert_eq!(budget.used(), 0);
    assert!(dir.open()?.is_none());
    Ok(())
}

// ---- incremental updates ----------------------------------------------------------------------

/// A record with a given `modified` time.
fn record_at(id: &str, modified: &str, name: &str, fixed: &str) -> Vec<u8> {
    json!({
        "id": id,
        "modified": modified,
        "affected": [package("PyPI", name, fixed)],
    })
    .to_string()
    .into_bytes()
}

/// What a fake OSV serves for one archive: its zip, listing and records.
#[derive(Default)]
struct Served {
    zip: Vec<u8>,
    listing: String,
    records: BTreeMap<String, Vec<u8>>,
    /// URLs asked for, in order.
    asked: Vec<String>,
    /// URLs answered as past their cap.
    too_large: Vec<String>,
}

fn written(
    dest: &std::path::Path,
    bytes: &[u8],
    url: String,
    secs: i64,
) -> Result<Downloaded, UpdateError> {
    std::fs::write(dest, bytes).map_err(|e| UpdateError::Write {
        archive: Archive::PyPI,
        detail: e.to_string(),
    })?;
    Ok(Downloaded {
        url,
        fetched_at: at(secs),
        bytes: bytes.len() as u64,
        sha256: hex(bytes),
        validators: karst_fetch::Validators::default(),
    })
}

/// Runs an incremental-capable update at `secs` against `served`.
fn incremental_at(
    dir: &VulnDbDir,
    served: &std::cell::RefCell<Served>,
    secs: i64,
) -> Result<karst_vulndb::VulnDb, UpdateError> {
    let plan = targets(&["PyPI"])
        .map_err(|e| UpdateError::Store(karst_vulndb::VulnDbError::InvalidInput(e.to_string())))?;
    let now = move || at(secs);
    let published = karst_dbupdate::update_db_incremental(
        dir,
        &plan,
        karst_vulndb::MemoryBudget::default(),
        &now,
        &mut |archive, dest| {
            let mut s = served.borrow_mut();
            s.asked.push(archive.url());
            let zip = s.zip.clone();
            written(dest, &zip, archive.url(), secs)
        },
        &mut |url, _, _| {
            Err(UpdateError::Amazon {
                repo: url.to_owned(),
                detail: "not in this test".to_owned(),
            })
        },
        &mut |archive, url, _, dest| {
            let mut s = served.borrow_mut();
            s.asked.push(url.to_owned());
            if s.too_large.iter().any(|u| u == url) {
                return Err(UpdateError::Fetch {
                    archive,
                    error: FetchError::TooLarge {
                        host: "osv-vulnerabilities.storage.googleapis.com".to_owned(),
                        max_bytes: 1,
                    },
                });
            }
            let bytes = if url.ends_with("/modified_id.csv") {
                s.listing.clone().into_bytes()
            } else {
                let id = url
                    .rsplit('/')
                    .next()
                    .and_then(|f| f.strip_suffix(".json"))
                    .unwrap_or_default();
                s.records
                    .get(id)
                    .cloned()
                    .ok_or_else(|| UpdateError::Write {
                        archive,
                        detail: format!("404 {id}"),
                    })?
            };
            written(dest, &bytes, url.to_owned(), secs)
        },
    )?;
    assert!(published.warnings.is_empty(), "{:?}", published.warnings);
    Ok(published.db)
}

fn fixed_versions(db: &karst_vulndb::VulnDb, package: &str) -> Fallible<Vec<(String, String)>> {
    let table = db.table("PyPI")?.ok_or("no PyPI table")?;
    let mut out = Vec::new();
    for a in table.by_package(&karst_base::package::normalize_name(
        &karst_base::package::Ecosystem::PyPI,
        package,
    ))? {
        for p in &a.affected {
            for r in &p.ranges {
                for e in &r.events {
                    if let karst_vulndb::RangeEvent::Fixed(v) = e {
                        out.push((a.id.clone(), v.clone()));
                    }
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

#[test]
fn a_second_update_fetches_only_what_changed_since_the_base() -> TestResult {
    let root = TempDir::new("osv-incremental");
    let dir = VulnDbDir::new(root.path());
    let t1 = "2026-11-01T00:00:00Z";
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[
            ("GHSA-a.json", record_at("GHSA-a", t1, "alpha", "1.0")),
            ("GHSA-b.json", record_at("GHSA-b", t1, "beta", "1.0")),
            ("GHSA-c.json", record_at("GHSA-c", t1, "gamma", "1.0")),
        ]),
        ..Served::default()
    });

    // The first update downloads in full and keeps the archive as the base.
    let first = incremental_at(&dir, &served, 1_000)?;
    let pypi = first.manifest().archives.first().ok_or("no archive")?;
    let base = pypi.base.clone().ok_or("no base kept")?;
    assert_eq!(
        (base.zip.as_str(), base.index.as_str()),
        ("PyPI.zip", "PyPI.index")
    );
    assert!(pypi.delta.is_none());
    assert!(first.base_file("PyPI.zip").is_some() && first.base_file("PyPI.index").is_some());
    assert_eq!(served.borrow().asked, [Archive::PyPI.url()]);

    // Upstream: b changes (a later time, written with a trailing zero), c is removed, d is new,
    // and a is listed with its base time written differently: unchanged.
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.listing = "2026-11-01T00:00:00.000Z,GHSA-a\n\
                     2026-11-05T00:00:00.50Z,GHSA-b\n\
                     2026-11-04T00:00:00Z,GHSA-d\n"
            .to_owned();
        s.records.insert(
            "GHSA-b".to_owned(),
            record_at("GHSA-b", "2026-11-05T00:00:00.500Z", "beta", "2.0"),
        );
        s.records.insert(
            "GHSA-d".to_owned(),
            record_at("GHSA-d", "2026-11-04T00:00:00Z", "delta", "1.0"),
        );
    }
    let second = incremental_at(&dir, &served, 2_000)?;
    let asked = served.borrow().asked.clone();
    assert!(
        !asked.contains(&Archive::PyPI.url()),
        "the zip was downloaded again: {asked:?}"
    );
    assert_eq!(
        asked,
        [
            Archive::PyPI.listing_url().ok_or("no listing URL")?,
            Archive::PyPI.record_url("GHSA-b").ok_or("no URL")?,
            Archive::PyPI.record_url("GHSA-d").ok_or("no URL")?,
        ]
    );
    let pypi = second.manifest().archives.first().ok_or("no archive")?;
    let delta = pypi.delta.clone().ok_or("not incremental")?;
    assert_eq!((delta.changed, delta.removed), (2, 1));
    // Still the first base, carried into the new database.
    assert_eq!(pypi.base.as_ref(), Some(&base));
    assert!(second.base_file("PyPI.zip").is_some());
    assert_eq!(pypi.entries, 3);
    assert_eq!(
        fixed_versions(&second, "alpha")?,
        [("GHSA-a".to_owned(), "1.0".to_owned())]
    );
    assert_eq!(
        fixed_versions(&second, "beta")?,
        [("GHSA-b".to_owned(), "2.0".to_owned())]
    );
    assert!(fixed_versions(&second, "gamma")?.is_empty());
    assert_eq!(
        fixed_versions(&second, "delta")?,
        [("GHSA-d".to_owned(), "1.0".to_owned())]
    );

    // A third update compares with the same base again: b and d are fetched again.
    served.borrow_mut().asked.clear();
    let third = incremental_at(&dir, &served, 3_000)?;
    assert_eq!(served.borrow().asked.len(), 3);
    assert_eq!(
        fixed_versions(&third, "beta")?,
        [("GHSA-b".to_owned(), "2.0".to_owned())]
    );

    // Past the base's age, the zip is downloaded again and becomes the new base.
    served.borrow_mut().asked.clear();
    let later = 1_000 + karst_osv::delta::MAX_BASE_AGE_SECS + 1;
    let fourth = incremental_at(&dir, &served, later)?;
    assert_eq!(served.borrow().asked, [Archive::PyPI.url()]);
    let pypi = fourth.manifest().archives.first().ok_or("no archive")?;
    assert!(pypi.delta.is_none());
    assert_eq!(pypi.base.as_ref().map(|b| b.fetched_at), Some(at(later)));
    Ok(())
}

#[test]
fn a_record_that_names_another_id_fails_the_update() -> TestResult {
    let root = TempDir::new("osv-incremental-mismatch");
    let dir = VulnDbDir::new(root.path());
    let t1 = "2026-11-01T00:00:00Z";
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[("GHSA-a.json", record_at("GHSA-a", t1, "alpha", "1.0"))]),
        ..Served::default()
    });
    let first = incremental_at(&dir, &served, 1_000)?;
    {
        let mut s = served.borrow_mut();
        s.listing = "2026-11-02T00:00:00Z,GHSA-a\n".to_owned();
        s.records.insert(
            "GHSA-a".to_owned(),
            record_at("GHSA-z", "2026-11-02T00:00:00Z", "alpha", "9.0"),
        );
    }
    let result = incremental_at(&dir, &served, 2_000);
    assert!(
        matches!(result, Err(UpdateError::Record { .. })),
        "{:?}",
        result.err()
    );
    // All or nothing: the first database stays.
    assert_eq!(
        dir.open()?.map(|db| db.manifest().clone()),
        Some(first.manifest().clone())
    );
    Ok(())
}

#[test]
fn an_unusable_listing_or_a_changed_base_means_a_full_download() -> TestResult {
    let root = TempDir::new("osv-incremental-fallback");
    let dir = VulnDbDir::new(root.path());
    let t1 = "2026-11-01T00:00:00Z";
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[("GHSA-a.json", record_at("GHSA-a", t1, "alpha", "1.0"))]),
        ..Served::default()
    });
    incremental_at(&dir, &served, 1_000)?;

    // A listing row Karst refuses: the zip again, no record fetched.
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.listing = "2026-11-02T00:00:00Z,../escape\n".to_owned();
    }
    let second = incremental_at(&dir, &served, 2_000)?;
    assert_eq!(
        served.borrow().asked,
        [
            Archive::PyPI.listing_url().ok_or("no listing URL")?,
            Archive::PyPI.url()
        ]
    );
    assert!(
        second
            .manifest()
            .archives
            .first()
            .and_then(|a| a.delta.as_ref())
            .is_none()
    );

    // A base file that no longer matches its hash: the zip again, without asking for the
    // listing.
    let zip_path = second.base_file("PyPI.zip").ok_or("no base")?;
    let mut bytes = std::fs::read(&zip_path)?;
    bytes.push(0);
    std::fs::remove_file(&zip_path)?;
    std::fs::write(&zip_path, &bytes)?;
    served.borrow_mut().asked.clear();
    incremental_at(&dir, &served, 3_000)?;
    assert_eq!(served.borrow().asked, [Archive::PyPI.url()]);
    Ok(())
}

#[test]
fn an_oversized_listing_or_record_means_a_full_download() -> TestResult {
    let root = TempDir::new("osv-incremental-oversized");
    let dir = VulnDbDir::new(root.path());
    let t1 = "2026-11-01T00:00:00Z";
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[("GHSA-a.json", record_at("GHSA-a", t1, "alpha", "1.0"))]),
        ..Served::default()
    });
    incremental_at(&dir, &served, 1_000)?;
    let listing = Archive::PyPI.listing_url().ok_or("no listing URL")?;
    let record = Archive::PyPI.record_url("GHSA-b").ok_or("no URL")?;

    // The listing past its cap: the zip instead, and the update succeeds.
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.too_large = vec![listing.clone()];
    }
    incremental_at(&dir, &served, 2_000)?;
    assert_eq!(
        served.borrow().asked,
        [listing.clone(), Archive::PyPI.url()]
    );

    // A changed record past its cap: the zip instead.
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.too_large = vec![record.clone()];
        s.listing = format!("{t1},GHSA-a\n2026-11-02T00:00:00Z,GHSA-b\n");
    }
    let db = incremental_at(&dir, &served, 3_000)?;
    assert_eq!(
        served.borrow().asked,
        [listing, record, Archive::PyPI.url()]
    );
    assert!(
        db.manifest()
            .archives
            .first()
            .and_then(|a| a.delta.as_ref())
            .is_none()
    );
    Ok(())
}

#[test]
fn a_record_older_than_its_listing_means_a_full_download() -> TestResult {
    let root = TempDir::new("osv-incremental-stale");
    let dir = VulnDbDir::new(root.path());
    let t2 = "2026-11-02T00:00:00Z";
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[("GHSA-a.json", record_at("GHSA-a", t2, "alpha", "2.0"))]),
        ..Served::default()
    });
    incremental_at(&dir, &served, 1_000)?;
    // The listing says A changed at T3, but the record served is T1: stale.
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.listing = "2026-11-03T00:00:00Z,GHSA-a\n".to_owned();
        s.records.insert(
            "GHSA-a".to_owned(),
            record_at("GHSA-a", "2026-11-01T00:00:00Z", "alpha", "1.0"),
        );
    }
    let db = incremental_at(&dir, &served, 2_000)?;
    assert_eq!(
        served.borrow().asked,
        [
            Archive::PyPI.listing_url().ok_or("no listing URL")?,
            Archive::PyPI.record_url("GHSA-a").ok_or("no URL")?,
            Archive::PyPI.url(),
        ]
    );
    // The newer copy, from the zip, stands.
    assert_eq!(
        fixed_versions(&db, "alpha")?,
        [("GHSA-a".to_owned(), "2.0".to_owned())]
    );
    Ok(())
}

#[test]
fn a_listing_older_than_one_already_used_means_a_full_download() -> TestResult {
    let root = TempDir::new("osv-incremental-regressed");
    let dir = VulnDbDir::new(root.path());
    let t1 = "2026-11-01T00:00:00Z";
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[("GHSA-a.json", record_at("GHSA-a", t1, "alpha", "1.0"))]),
        ..Served::default()
    });
    incremental_at(&dir, &served, 1_000)?;
    // A is updated at T2 and published incrementally.
    {
        let mut s = served.borrow_mut();
        s.listing = "2026-11-02T00:00:00Z,GHSA-a\n".to_owned();
        s.records.insert(
            "GHSA-a".to_owned(),
            record_at("GHSA-a", "2026-11-02T00:00:00Z", "alpha", "2.0"),
        );
    }
    let second = incremental_at(&dir, &served, 2_000)?;
    assert_eq!(
        fixed_versions(&second, "alpha")?,
        [("GHSA-a".to_owned(), "2.0".to_owned())]
    );
    // A stale cache then serves the T1 listing: without the floor, nothing would look
    // changed and the rebuild would restore T1. The zip is downloaded instead.
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.listing = format!("{t1},GHSA-a\n");
    }
    incremental_at(&dir, &served, 3_000)?;
    assert_eq!(
        served.borrow().asked,
        [
            Archive::PyPI.listing_url().ok_or("no listing URL")?,
            Archive::PyPI.url()
        ]
    );
    Ok(())
}

#[test]
fn a_stale_listing_cannot_bring_back_a_record_an_update_removed() -> TestResult {
    let root = TempDir::new("osv-incremental-resurrect");
    let dir = VulnDbDir::new(root.path());
    let (t1, t2) = ("2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z");
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[
            ("GHSA-a.json", record_at("GHSA-a", t1, "alpha", "1.0")),
            ("GHSA-b.json", record_at("GHSA-b", t2, "beta", "1.0")),
        ]),
        ..Served::default()
    });
    incremental_at(&dir, &served, 1_000)?;
    // An update whose listing no longer has A: A is removed.
    served.borrow_mut().listing = format!("{t2},GHSA-b\n");
    let second = incremental_at(&dir, &served, 2_000)?;
    assert!(fixed_versions(&second, "alpha")?.is_empty());
    let delta = second
        .manifest()
        .archives
        .first()
        .and_then(|a| a.delta.clone())
        .ok_or("not incremental")?;
    assert_eq!(delta.published, "PyPI.published");
    assert!(second.base_file("PyPI.published").is_some());
    // A stale listing with both: its newest time is unchanged, but A would come back.
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.listing = format!("{t1},GHSA-a\n{t2},GHSA-b\n");
    }
    incremental_at(&dir, &served, 3_000)?;
    assert_eq!(
        served.borrow().asked,
        [
            Archive::PyPI.listing_url().ok_or("no listing URL")?,
            Archive::PyPI.url()
        ]
    );
    Ok(())
}

#[test]
fn a_listing_older_than_a_record_published_means_a_full_download() -> TestResult {
    let root = TempDir::new("osv-incremental-newer");
    let dir = VulnDbDir::new(root.path());
    let t1 = "2026-11-01T00:00:00Z";
    let served = std::cell::RefCell::new(Served {
        zip: zip(&[("GHSA-a.json", record_at("GHSA-a", t1, "alpha", "1.0"))]),
        ..Served::default()
    });
    incremental_at(&dir, &served, 1_000)?;
    // The listing says T2, but the record has moved on to T3 by the time it is fetched.
    {
        let mut s = served.borrow_mut();
        s.listing = "2026-11-02T00:00:00Z,GHSA-a\n".to_owned();
        s.records.insert(
            "GHSA-a".to_owned(),
            record_at("GHSA-a", "2026-11-03T00:00:00Z", "alpha", "3.0"),
        );
    }
    let second = incremental_at(&dir, &served, 2_000)?;
    assert_eq!(
        fixed_versions(&second, "alpha")?,
        [("GHSA-a".to_owned(), "3.0".to_owned())]
    );
    // The same T2 listing again, with a cached T2 record: not built from incrementally. (The
    // full download that follows publishes whatever all.zip holds, as a full download always
    // has: freshness is bounded by OSV's hour-long cache.)
    {
        let mut s = served.borrow_mut();
        s.asked.clear();
        s.records.insert(
            "GHSA-a".to_owned(),
            record_at("GHSA-a", "2026-11-02T00:00:00Z", "alpha", "2.0"),
        );
    }
    incremental_at(&dir, &served, 3_000)?;
    assert_eq!(
        served.borrow().asked,
        [
            Archive::PyPI.listing_url().ok_or("no listing URL")?,
            Archive::PyPI.url()
        ]
    );
    Ok(())
}
