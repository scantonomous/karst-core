//! `karst db update` for Amazon Linux. No test touches the network: the CDN
//! is a fake connector serving mirror lists, `repomd.xml` and `updateinfo.xml.gz` built here
//! from the trimmed fixtures (karst-osv's `tests/fixtures/amazon`), behind the real egress
//! check.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_runtime_api::http::StatusCode;
use aws_smithy_types::body::SdkBody;
use karst_base::Timestamp;
use karst_dbupdate::{OsvClient, UpdateError, update_db_with_keys};
use karst_fetch::FetchError;
use karst_osv::{Plan, Sha256Stream, Target};
use karst_vulndb::{MemoryBudget, VulnDb, VulnDbDir};

use crate::common::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const AL2_CORE: &[u8] =
    include_bytes!("../../../karst-osv/tests/fixtures/amazon/al2-core-updateinfo.xml");
const AL2_K510: &[u8] =
    include_bytes!("../../../karst-osv/tests/fixtures/amazon/al2-kernel-5.10-updateinfo.xml");
const AL2023_CORE: &[u8] =
    include_bytes!("../../../karst-osv/tests/fixtures/amazon/al2023-core-updateinfo.xml");

const CDN: &str = "https://cdn.amazonlinux.com";

// ---- the fake CDN ----------------------------------------------------------------------------

/// Answers each URL from a table (200 with the body), 404 otherwise; records every URL asked.
#[derive(Debug, Clone, Default)]
struct FakeCdn {
    answers: Arc<BTreeMap<String, (u16, Vec<u8>)>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeCdn {
    fn serving(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            answers: Arc::new(files.into_iter().map(|(k, v)| (k, (200, v))).collect()),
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

impl HttpConnector for FakeCdn {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let uri = request.uri().to_owned();
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(uri.clone());
        }
        let (status, body) = self
            .answers
            .get(&uri)
            .cloned()
            .unwrap_or((404, b"not found".to_vec()));
        let status = match StatusCode::try_from(status) {
            Ok(status) => status,
            Err(e) => {
                return HttpConnectorFuture::ready(Err(ConnectorError::other(e.into(), None)));
            }
        };
        let mut response = HttpResponse::new(status, SdkBody::from(body.clone()));
        response
            .headers_mut()
            .insert("content-length", body.len().to_string());
        HttpConnectorFuture::ready(Ok(response))
    }
}

fn gz(bytes: &[u8]) -> Fallible<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

fn sha256(bytes: &[u8]) -> String {
    let mut digest = Sha256Stream::default();
    digest.update(bytes);
    digest.hex()
}

/// `repomd.xml` for an `updateinfo.xml.gz` of `compressed` bytes holding `xml`, or for no
/// updateinfo at all.
fn repomd(updateinfo: Option<(&[u8], &[u8])>) -> String {
    let data = updateinfo.map_or_else(String::new, |(compressed, xml)| {
        format!(
            r#"<data type="updateinfo">
    <checksum type="sha256">{}</checksum>
    <open-checksum type="sha256">{}</open-checksum>
    <location href="repodata/updateinfo.xml.gz" />
    <timestamp>1794442927</timestamp>
    <size>{}</size>
    <open-size>{}</open-size>
  </data>"#,
            sha256(compressed),
            sha256(xml),
            compressed.len(),
            xml.len()
        )
    });
    format!(
        r#"<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <revision>1794442927</revision>
  <data type="primary">
    <checksum type="sha256">{}</checksum>
    <location href="repodata/primary.xml.gz" />
  </data>
  {data}
</repomd>
"#,
        "ab".repeat(32)
    )
}

/// One repository's files: its mirror list naming `mirror`, `repomd.xml`, and its
/// `updateinfo.xml.gz` built from `xml`, if any.
fn repo_files(
    files: &mut BTreeMap<String, Vec<u8>>,
    mirror_list: &str,
    mirror: &str,
    xml: Option<&[u8]>,
) -> Fallible<()> {
    // As served: the mirror, no trailing newline.
    files.insert(mirror_list.to_owned(), mirror.as_bytes().to_vec());
    let base = if mirror.ends_with('/') {
        mirror.to_owned()
    } else {
        format!("{mirror}/")
    };
    let repomd_bytes = match xml {
        Some(xml) => {
            let compressed = gz(xml)?;
            let bytes = repomd(Some((&compressed, xml))).into_bytes();
            files.insert(format!("{base}repodata/updateinfo.xml.gz"), compressed);
            bytes
        }
        None => repomd(None).into_bytes(),
    };
    // AL2023's repositories sign repomd.xml (here with the test-only key); AL2's don't.
    if base.contains("/al2023/") {
        files.insert(
            format!("{base}repodata/repomd.xml.asc"),
            crate::pgp_sign::sign(&repomd_bytes)?,
        );
    }
    files.insert(format!("{base}repodata/repomd.xml"), repomd_bytes);
    Ok(())
}

const AL2_CORE_LIST: &str = "https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list";
const AL2_CORE_MIRROR: &str = "https://cdn.amazonlinux.com/2/core/2.0/x86_64/b74e59fb58d2/";
const CATALOG: &str = "https://cdn.amazonlinux.com/2/extras-catalog.json";

fn topic_list(topic: &str) -> String {
    format!("{CDN}/2/extras/{topic}/latest/x86_64/mirror.list")
}

fn topic_mirror(topic: &str) -> String {
    format!("{CDN}/2/extras/{topic}/stable/x86_64/6d68313ed145")
}

/// AL2: core from the fixture, and the extras catalog's topics, each with its updateinfo.
fn al2(core: &[u8], topics: &[(&str, Option<&[u8]>)]) -> Fallible<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    repo_files(&mut files, AL2_CORE_LIST, AL2_CORE_MIRROR, Some(core))?;
    let names: Vec<String> = topics
        .iter()
        .map(|(t, _)| format!(r#"{{"n": "{t}", "versions": ["stable"]}}"#))
        .collect();
    let catalog = format!(
        r#"{{"motd": "", "status": "ok", "version": 1, "whitelists": [[0, 1]], "topics": [{}]}}"#,
        names.join(", ")
    );
    files.insert(CATALOG.to_owned(), catalog.into_bytes());
    for (topic, xml) in topics {
        repo_files(&mut files, &topic_list(topic), &topic_mirror(topic), *xml)?;
    }
    Ok(files)
}

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(secs).unwrap_or(Timestamp::EPOCH)
}

fn plan(names: &[&str]) -> Fallible<Plan> {
    let mut plan = Plan::default();
    for name in names {
        plan.add(Target::parse(name)?);
    }
    Ok(plan)
}

/// Runs an update of `plan` against `fake`; any OSV archive fails it.
fn update(dir: &VulnDbDir, plan: &Plan, fake: &FakeCdn, secs: i64) -> Result<VulnDb, UpdateError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| UpdateError::Store(karst_vulndb::VulnDbError::InvalidInput(e.to_string())))?;
    let client = OsvClient::new(fake.connector());
    let now = move || at(secs);
    let published = update_db_with_keys(
        dir,
        plan,
        MemoryBudget::default(),
        &now,
        &mut |archive, _| {
            Err(UpdateError::Write {
                archive,
                detail: "no OSV archive in these tests".to_owned(),
            })
        },
        &mut |url, max_bytes, dest| runtime.block_on(client.fetch(url, max_bytes, dest, now)),
        None,
        &crate::pgp_sign::test_keys()
            .map_err(|e| UpdateError::Store(karst_vulndb::VulnDbError::InvalidInput(e)))?,
    )?;
    assert!(published.warnings.is_empty(), "{:?}", published.warnings);
    Ok(published.db)
}

fn no_partial_left(dir: &VulnDbDir) -> Fallible<bool> {
    Ok(!std::fs::read_dir(dir.root())?
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with(".partial")))
}

// ---- the update -------------------------------------------------------------------------------

#[test]
fn an_al2_update_reads_core_and_every_extras_topic() -> TestResult {
    let root = TempDir::new("amazon-al2");
    let dir = VulnDbDir::new(root.path());
    // kernel-5.10 has advisories; nano has none (its repomd lists no updateinfo).
    let fake = FakeCdn::serving(al2(
        AL2_CORE,
        &[("kernel-5.10", Some(AL2_K510)), ("nano", None)],
    )?);
    let db = update(&dir, &plan(&["Amazon Linux:2"])?, &fake, 5_000)?;

    // Only the CDN, over HTTPS, and only the chain's own files.
    let seen = fake.seen();
    assert!(
        seen.iter()
            .all(|u| u.starts_with("https://cdn.amazonlinux.com/")),
        "{seen:?}"
    );
    assert_eq!(seen.first().map(String::as_str), Some(CATALOG));
    assert_eq!(seen.len(), 1 + 3 + 3 + 2, "{seen:?}");

    let manifest = db.manifest();
    let tables: Vec<(&str, &str, u64)> = manifest
        .tables
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.archive.as_str(), t.advisories))
        .collect();
    assert_eq!(tables, [("Amazon Linux:2", "Amazon Linux", 7)]);
    assert!(manifest.archives.is_empty());
    let repos: Vec<(&str, u64, u64, bool)> = manifest
        .amazon
        .iter()
        .map(|r| {
            (
                r.repo.as_str(),
                r.advisories,
                r.kept,
                r.updateinfo.is_some(),
            )
        })
        .collect();
    assert_eq!(
        repos,
        [
            ("core", 5, 5, true),
            ("extras/kernel-5.10", 2, 2, true),
            ("extras/nano", 0, 0, false)
        ]
    );
    let core = manifest.amazon.first().ok_or("no core record")?;
    assert_eq!(core.mirror, AL2_CORE_MIRROR);
    assert_eq!(core.revision.as_deref(), Some("1794442927"));
    assert!(!core.signature_verified && core.signature.contains("not verified"));
    let info = core.updateinfo.as_ref().ok_or("no updateinfo record")?;
    assert_eq!(info.open_sha256, sha256(AL2_CORE));
    assert_eq!(info.open_bytes, AL2_CORE.len() as u64);
    assert_eq!(info.sha256, sha256(&gz(AL2_CORE)?));
    // A mirror list without a trailing slash still makes a well-formed mirror.
    let k510 = manifest.amazon.get(1).ok_or("no kernel-5.10 record")?;
    assert_eq!(k510.mirror, format!("{}/", topic_mirror("kernel-5.10")));

    // query cve's lookups: a CVE finds both streams' advisories.
    let table = db
        .table("Amazon Linux:2")?
        .ok_or("no Amazon Linux 2 table")?;
    let mut ids: Vec<String> = table
        .by_id("CVE-2026-46243")?
        .into_iter()
        .map(|a| a.id)
        .collect();
    ids.sort();
    assert_eq!(ids, ["ALAS2-2026-3374", "ALAS2KERNEL-5.10-2026-122"]);
    assert!(no_partial_left(&dir)?);
    Ok(())
}

#[test]
fn an_al2023_update_reads_core_and_kernel_live_patches() -> TestResult {
    let root = TempDir::new("amazon-al2023");
    let dir = VulnDbDir::new(root.path());
    let mut files = BTreeMap::new();
    repo_files(
        &mut files,
        "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list",
        "https://cdn.amazonlinux.com/al2023/core/guids/707b7dfd96f8/x86_64/",
        Some(AL2023_CORE),
    )?;
    repo_files(
        &mut files,
        "https://cdn.amazonlinux.com/al2023/kernel-livepatch/mirrors/latest/x86_64/mirror.list",
        "https://cdn.amazonlinux.com/al2023/kernel-livepatch/guids/37eff3bb4771/x86_64/",
        Some(&b"<?xml version=\"1.0\" ?>\n<updates></updates>\n"[..]),
    )?;
    let fake = FakeCdn::serving(files);
    let db = update(&dir, &plan(&["Amazon Linux:2023"])?, &fake, 5_000)?;
    // No extras catalog for AL2023.
    assert!(!fake.seen().iter().any(|u| u.contains("extras")));
    let repos: Vec<&str> = db
        .manifest()
        .amazon
        .iter()
        .map(|r| r.repo.as_str())
        .collect();
    assert_eq!(repos, ["core", "kernel-livepatch"]);
    // Both repomd.xml signatures were fetched and verified before either was used.
    assert!(db.manifest().amazon.iter().all(|r| r.signature_verified
        && r.signature.starts_with(karst_vulndb::SIGNATURE_VERIFIED)
        && r.signature_created == Some(crate::pgp_sign::SIGNED_AT)));
    assert_eq!(
        fake.seen()
            .iter()
            .filter(|u| u.ends_with("repomd.xml.asc"))
            .count(),
        2
    );
    let table = db.table("Amazon Linux:2023")?.ok_or("no AL2023 table")?;
    let found = table.by_id("CVE-2025-15467")?;
    let alas = found.first().ok_or("no ALAS2023-2026-1406")?;
    assert_eq!(
        alas.severity.first().map(|s| s.score.as_str()),
        Some("important")
    );
    Ok(())
}

/// Publishes a good AL2 database, then runs a second update against `fake`, which must fail
/// and leave the first database exactly as it was. Returns the second update's error.
fn second_update_fails(name: &str, fake: &FakeCdn) -> Fallible<UpdateError> {
    let root = TempDir::new(name);
    let dir = VulnDbDir::new(root.path());
    let al2 = plan(&["Amazon Linux:2"])?;
    let good = FakeCdn::serving(al2_files(AL2_CORE)?);
    let first = update(&dir, &al2, &good, 1_000)?;
    let error = match update(&dir, &al2, fake, 2_000) {
        Ok(_) => return Err("the second update was published".into()),
        Err(error) => error,
    };
    let db = dir.open()?.ok_or("the database is gone")?;
    assert_eq!(db.manifest(), first.manifest());
    assert_eq!(db.table("Amazon Linux:2")?.map(|t| t.len()), Some(7));
    assert!(no_partial_left(&dir)?);
    Ok(error)
}

fn al2_files(core: &[u8]) -> Fallible<BTreeMap<String, Vec<u8>>> {
    al2(core, &[("kernel-5.10", Some(AL2_K510))])
}

#[test]
fn a_download_that_doesnt_match_repomd_keeps_the_previous_database() -> TestResult {
    let core_gz = format!("{AL2_CORE_MIRROR}repodata/updateinfo.xml.gz");
    let core_repomd = format!("{AL2_CORE_MIRROR}repodata/repomd.xml");

    // A stale repomd.xml, or a corrupted download: same size, another SHA-256.
    let mut files = al2_files(AL2_CORE)?;
    if let Some(byte) = files.get_mut(&core_gz).and_then(|b| b.get_mut(20)) {
        *byte ^= 0x01;
    }
    let error = second_update_fails("amazon-bad-gz", &FakeCdn::serving(files))?;
    assert!(
        matches!(
            &error,
            UpdateError::Checksum {
                what: "updateinfo.xml.gz as downloaded",
                ..
            }
        ),
        "{error}"
    );

    // The download matches, but decompressed it isn't what repomd.xml's open-checksum says.
    let mut files = al2_files(AL2_CORE)?;
    let original = files.get(&core_repomd).cloned().unwrap_or_default();
    let tampered = String::from_utf8(original)?.replacen(&sha256(AL2_CORE), &"0".repeat(64), 1);
    files.insert(core_repomd.clone(), tampered.into_bytes());
    let error = second_update_fails("amazon-bad-open", &FakeCdn::serving(files))?;
    assert!(
        matches!(
            &error,
            UpdateError::Checksum {
                what: "updateinfo.xml decompressed",
                ..
            }
        ),
        "{error}"
    );

    // More bytes than repomd.xml declares: refused at its declared size.
    let mut files = al2_files(AL2_CORE)?;
    if let Some(body) = files.get_mut(&core_gz) {
        body.extend_from_slice(b"trailing");
    }
    let error = second_update_fails("amazon-long-gz", &FakeCdn::serving(files))?;
    assert!(
        matches!(
            &error,
            UpdateError::AmazonFetch {
                error: FetchError::TooLarge { .. },
                ..
            }
        ),
        "{error}"
    );
    Ok(())
}

#[test]
fn hostile_or_broken_metadata_fails_the_update() -> TestResult {
    // A DTD in updateinfo.xml, checksums and all correct: the parser refuses it.
    let hostile = format!(
        "<!DOCTYPE updates [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{}",
        String::from_utf8_lossy(AL2_CORE)
            .trim_start_matches("<?xml version=\"1.0\" ?>")
            .trim_start()
    );
    let error = second_update_fails(
        "amazon-dtd",
        &FakeCdn::serving(al2_files(hostile.as_bytes())?),
    )?;
    assert!(
        matches!(&error, UpdateError::Amazon { detail, .. } if detail.contains("DTD")),
        "{error}"
    );

    // Truncated XML.
    let truncated = AL2_CORE.get(..AL2_CORE.len() / 2).unwrap_or_default();
    let error = second_update_fails("amazon-truncated", &FakeCdn::serving(al2_files(truncated)?))?;
    assert!(
        matches!(&error, UpdateError::Amazon { detail, .. } if detail.contains("truncated")),
        "{error}"
    );

    // A mirror list naming another repository's path, or another host: refused before any
    // request goes there.
    for mirror in [
        "https://cdn.amazonlinux.com/al2023/core/guids/x/x86_64/",
        "https://evil.example/2/core/2.0/x86_64/x/",
        "http://cdn.amazonlinux.com/2/core/2.0/x86_64/x/",
    ] {
        let mut files = al2_files(AL2_CORE)?;
        files.insert(AL2_CORE_LIST.to_owned(), mirror.as_bytes().to_vec());
        let fake = FakeCdn::serving(files);
        let error = second_update_fails("amazon-mirror", &fake)?;
        assert!(
            matches!(&error, UpdateError::Amazon { repo, .. } if repo == "core"),
            "{error}"
        );
        assert!(
            !fake.seen().iter().any(|u| u.starts_with(mirror)),
            "{mirror}"
        );
    }

    // Core's repomd.xml without updateinfo: core always has advisories, so this is broken
    // metadata, never "no advisories" (an extras topic may lack it).
    let mut files = al2_files(AL2_CORE)?;
    files.insert(
        format!("{AL2_CORE_MIRROR}repodata/repomd.xml"),
        repomd(None).into_bytes(),
    );
    let error = second_update_fails("amazon-core-no-updateinfo", &FakeCdn::serving(files))?;
    assert!(
        matches!(&error, UpdateError::Amazon { repo, detail }
            if repo == "core" && detail.contains("lists no updateinfo")),
        "{error}"
    );

    // An extras catalog past its cap: no topic is requested.
    let mut files = al2_files(AL2_CORE)?;
    let topics: Vec<String> = (0..=karst_osv::amazon::MAX_EXTRAS_TOPICS)
        .map(|i| format!(r#"{{"n": "t{i}"}}"#))
        .collect();
    files.insert(
        CATALOG.to_owned(),
        format!(r#"{{"topics": [{}]}}"#, topics.join(",")).into_bytes(),
    );
    let fake = FakeCdn::serving(files);
    let error = second_update_fails("amazon-catalog", &fake)?;
    assert!(
        matches!(&error, UpdateError::Amazon { detail, .. } if detail.contains("more than 128")),
        "{error}"
    );
    assert!(!fake.seen().iter().any(|u| u.contains("/2/extras/")));

    // A topic whose mirror list is missing (404).
    let mut files = al2_files(AL2_CORE)?;
    files.remove(&topic_list("kernel-5.10"));
    let error = second_update_fails("amazon-404", &FakeCdn::serving(files))?;
    assert!(
        matches!(
            &error,
            UpdateError::AmazonFetch {
                error: FetchError::Status { status: 404, .. },
                ..
            }
        ),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn an_amazon_request_off_the_allowlist_is_never_sent() -> TestResult {
    let fake = FakeCdn::default();
    let client = OsvClient::new(fake.connector());
    let root = TempDir::new("amazon-egress");
    std::fs::create_dir_all(root.path())?;
    for url in [
        "http://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list",
        "http://amazonlinux.us-west-2.amazonaws.com/2/core/latest/x86_64/mirror.list",
        "https://alas.aws.amazon.com/AL2/alas.rss",
    ] {
        let result = client
            .fetch(url, 1024, &root.path().join("x"), || at(0))
            .await;
        assert!(
            matches!(
                result,
                Err(UpdateError::AmazonFetch {
                    error: FetchError::NotGranted { .. },
                    ..
                })
            ),
            "{url}: {result:?}"
        );
    }
    assert!(fake.seen().is_empty(), "{:?}", fake.seen());
    Ok(())
}

/// AL2023's two repositories, signed, for the signature tests.
fn al2023_files() -> Fallible<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    repo_files(
        &mut files,
        "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list",
        "https://cdn.amazonlinux.com/al2023/core/guids/707b7dfd96f8/x86_64/",
        Some(AL2023_CORE),
    )?;
    repo_files(
        &mut files,
        "https://cdn.amazonlinux.com/al2023/kernel-livepatch/mirrors/latest/x86_64/mirror.list",
        "https://cdn.amazonlinux.com/al2023/kernel-livepatch/guids/37eff3bb4771/x86_64/",
        Some(&b"<?xml version=\"1.0\" ?>\n<updates></updates>\n"[..]),
    )?;
    Ok(files)
}

const AL2023_CORE_REPOMD: &str =
    "https://cdn.amazonlinux.com/al2023/core/guids/707b7dfd96f8/x86_64/repodata/repomd.xml";

#[test]
fn an_al2023_repomd_whose_signature_fails_keeps_the_previous_database() -> TestResult {
    let root = TempDir::new("amazon-al2023-signature");
    let dir = VulnDbDir::new(root.path());
    let first = update(
        &dir,
        &plan(&["Amazon Linux:2023"])?,
        &FakeCdn::serving(al2023_files()?),
        5_000,
    )?;

    // repomd.xml changed after it was signed (one byte of its revision): refused.
    let mut files = al2023_files()?;
    let original = files.get(AL2023_CORE_REPOMD).cloned().unwrap_or_default();
    let tampered = String::from_utf8(original)?.replacen("1794442927", "1794442928", 1);
    files.insert(AL2023_CORE_REPOMD.to_owned(), tampered.into_bytes());
    let result = update(
        &dir,
        &plan(&["Amazon Linux:2023"])?,
        &FakeCdn::serving(files),
        6_000,
    );
    let Err(UpdateError::Amazon { repo, detail }) = &result else {
        return Err(format!("expected a signature failure, got {:?}", result.map(|_| ())).into());
    };
    assert_eq!(repo, "core");
    assert!(detail.contains("signature"), "{detail}");
    assert_eq!(
        dir.open()?.map(|db| db.manifest().clone()),
        Some(first.manifest().clone())
    );

    // No signature at all: refused too, as any missing download is.
    let mut files = al2023_files()?;
    files.remove(&format!("{AL2023_CORE_REPOMD}.asc"));
    assert!(
        update(
            &dir,
            &plan(&["Amazon Linux:2023"])?,
            &FakeCdn::serving(files),
            7_000
        )
        .is_err()
    );

    // A signature by another key (Amazon's, over another document): refused.
    let mut files = al2023_files()?;
    files.insert(
        format!("{AL2023_CORE_REPOMD}.asc"),
        include_bytes!("../../../karst-osv/tests/fixtures/amazon/al2023-core-repomd.xml.asc")
            .to_vec(),
    );
    assert!(
        update(
            &dir,
            &plan(&["Amazon Linux:2023"])?,
            &FakeCdn::serving(files),
            8_000
        )
        .is_err()
    );
    // A genuinely signed but older snapshot (a replayed mirror list): refused, since the
    // previous update verified a newer signature.
    let mut files = al2023_files()?;
    let repomd = files.get(AL2023_CORE_REPOMD).cloned().unwrap_or_default();
    files.insert(
        format!("{AL2023_CORE_REPOMD}.asc"),
        crate::pgp_sign::sign_at(&repomd, crate::pgp_sign::SIGNED_AT - 86_400)?.0,
    );
    let result = update(
        &dir,
        &plan(&["Amazon Linux:2023"])?,
        &FakeCdn::serving(files),
        9_000,
    );
    let Err(UpdateError::Amazon { detail, .. }) = &result else {
        return Err(format!("expected a rollback refusal, got {:?}", result.map(|_| ())).into());
    };
    assert!(detail.contains("older"), "{detail}");
    assert!(no_partial_left(&dir)?);
    Ok(())
}

#[test]
fn a_signature_floor_survives_an_update_that_skips_al2023() -> TestResult {
    let root = TempDir::new("amazon-al2023-floor");
    let dir = VulnDbDir::new(root.path());
    update(
        &dir,
        &plan(&["Amazon Linux:2023"])?,
        &FakeCdn::serving(al2023_files()?),
        5_000,
    )?;
    // An update of Amazon Linux 2 only: its manifest has no AL2023 records, but keeps the floor.
    let al2_only = update(
        &dir,
        &plan(&["Amazon Linux:2"])?,
        &FakeCdn::serving(al2(AL2_CORE, &[])?),
        6_000,
    )?;
    assert!(
        al2_only
            .manifest()
            .amazon
            .iter()
            .all(|r| r.table == "Amazon Linux:2")
    );
    assert_eq!(
        al2_only
            .manifest()
            .signature_floors
            .get("Amazon Linux:2023 core")
            .copied(),
        Some(crate::pgp_sign::SIGNED_AT)
    );
    // So an older AL2023 snapshot is still refused.
    let mut files = al2023_files()?;
    let repomd = files.get(AL2023_CORE_REPOMD).cloned().unwrap_or_default();
    files.insert(
        format!("{AL2023_CORE_REPOMD}.asc"),
        crate::pgp_sign::sign_at(&repomd, crate::pgp_sign::SIGNED_AT - 86_400)?.0,
    );
    assert!(
        update(
            &dir,
            &plan(&["Amazon Linux:2023"])?,
            &FakeCdn::serving(files),
            7_000
        )
        .is_err()
    );
    Ok(())
}
