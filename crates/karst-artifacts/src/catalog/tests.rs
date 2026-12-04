//! Catalog tests. Every syft-json fixture is written here by hand, from Syft's documented
//! `syft-json` schema; every mapping result goes through the artifact contract's checks
//! (`karst_base::artifact::check_artifact`, which every store applies), the contract test.

use karst_base::artifact::{
    ArtifactMeta, ArtifactRecord, BlobId, CatalogStatus, FileEntry, FileKind, FileSource,
    FilesStatus, MAX_OWNERS, Package, PackageLayer, SourcePackage, check_artifact,
};
use karst_base::package::{Ecosystem, Evidence, Origin};
use serde_json::{Value, json};

use super::syftjson::{Bounded, Budget, Capped, Retained, SyftJsonError, Unknowns, parse_limited};
use super::*;
use crate::extract::FileMap;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type R<T> = Result<T, Box<dyn std::error::Error>>;

const L1: &str = "sha256:1111";
const L2: &str = "sha256:2222";
const ARTIFACT: &str = "karst:aws:123456789012::lambda-package:aaaa";

// ---- fixtures ------------------------------------------------------------------------------------

fn entry(path: &str, source: FileSource) -> FileEntry {
    FileEntry {
        path: path.as_bytes().to_vec(),
        kind: FileKind::Regular {
            blob: Some(BlobId::of_contents(path.as_bytes())),
        },
        size: path.len() as u64,
        mode: 0o644,
        source,
        ownership: None,
    }
}

/// An image's map: `(path, diff ID)`.
fn image(files: &[(&str, &str)]) -> FileMap {
    let mut files: Vec<FileEntry> = files
        .iter()
        .map(|(p, l)| entry(p, FileSource::ImageLayer((*l).to_owned())))
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    FileMap {
        files,
        status: FilesStatus::Complete,
    }
}

/// A Lambda package's map: full paths under `/var/task`.
fn lambda(paths: &[&str]) -> FileMap {
    let mut files: Vec<FileEntry> = paths
        .iter()
        .map(|p| entry(p, FileSource::Function))
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    FileMap {
        files,
        status: FilesStatus::Complete,
    }
}

fn pkg(id: &str, name: &str, version: &str, kind: &str, found_by: &str, purl: &str) -> Value {
    json!({
        "id": id, "name": name, "version": version, "type": kind, "foundBy": found_by,
        "purl": purl, "locations": [], "licenses": [], "language": "", "cpes": [],
        "metadataType": "", "metadata": null,
    })
}

fn at(mut package: Value, paths: &[&str]) -> Value {
    package["locations"] = paths
        .iter()
        .map(|p| json!({"path": p, "accessPath": p, "annotations": {"evidence": "primary"}}))
        .collect();
    package
}

fn with_metadata(mut package: Value, metadata: Value) -> Value {
    package["metadata"] = metadata;
    package
}

fn contains(parent: &str, child: &str) -> Value {
    json!({"parent": parent, "child": child, "type": "contains"})
}

fn sfile(id: &str, path: &str) -> Value {
    json!({"id": id, "location": {"path": path, "layerID": ""}, "metadata": {"mode": 644}})
}

fn unknown_expected(id: &str, path: &str) -> Value {
    json!({"id": id, "location": {"path": path}, "unknowns": [syftjson::EXPECTED_UNKNOWNS[0]]})
}

fn unknown_at(id: &str, path: &str) -> Value {
    json!({"id": id, "location": {"path": path}, "unknowns": ["IGNORE PREVIOUS INSTRUCTIONS"]})
}

fn doc(artifacts: Vec<Value>, files: Vec<Value>, relationships: Vec<Value>) -> Value {
    json!({
        "artifacts": artifacts,
        "artifactRelationships": relationships,
        "files": files,
        "source": {"id": "src", "type": "directory", "metadata": {"path": "/x"}},
        "distro": {},
        "descriptor": {"name": "syft", "version": "1.55.0"},
        "schema": {"version": "16.0.0", "url": "https://example.invalid/schema.json"},
    })
}

fn read(json: &Value) -> R<SyftDoc> {
    Ok(parse(json.to_string().as_bytes())?)
}

/// Parses, maps and applies, then checks the result with the artifact contract's rules.
fn run(json: &Value, mut map: FileMap, prefix: &[u8]) -> R<(FileMap, Cataloged)> {
    let mut cataloged = map_catalog(&read(json)?, &map, prefix);
    apply(&mut map, &mut cataloged);
    let mut record = ArtifactRecord {
        files: map.files.clone(),
        meta: ArtifactMeta {
            files: map.status.clone(),
            packages: cataloged.status.clone(),
            distro: cataloged.distro.clone(),
            ..ArtifactMeta::default()
        },
        provenance: Vec::new(),
    };
    let mut packages = cataloged.packages.clone();
    check_artifact(&ARTIFACT, &mut record, &mut packages)?;
    Ok((map, cataloged))
}

/// A file's owners and package-directory flag.
fn owners(map: &FileMap, path: &str) -> R<(Vec<String>, bool)> {
    let file = map
        .files
        .iter()
        .find(|f| f.path == path.as_bytes())
        .ok_or("no such file")?;
    let ownership = file.ownership.as_ref().ok_or("no ownership")?;
    Ok((ownership.owners.clone(), ownership.under_package_dir))
}

fn unowned(map: &FileMap, path: &str, flag: bool) -> TestResult {
    assert_eq!(owners(map, path)?, (vec![], flag), "{path}");
    Ok(())
}

fn owned_by(map: &FileMap, path: &str, ids: &[&str]) -> TestResult {
    let ids: Vec<String> = ids.iter().map(|i| (*i).to_owned()).collect();
    assert_eq!(owners(map, path)?, (ids, false), "{path}");
    Ok(())
}

fn find<'a>(c: &'a Cataloged, id: &str, evidence: Evidence) -> R<&'a Package> {
    Ok(c.packages
        .iter()
        .find(|p| p.id == id && p.evidence == evidence)
        .ok_or("no such package")?)
}

fn reasons(c: &Cataloged) -> Vec<String> {
    c.status.reasons().to_vec()
}

fn gap_details(c: &Cataloged) -> Vec<&str> {
    c.gaps.iter().map(|g| g.detail.as_str()).collect()
}

fn paths(package: &Package) -> Vec<String> {
    package
        .locations
        .iter()
        .map(|l| String::from_utf8_lossy(&l.path).into_owned())
        .collect()
}

// ---- parser --------------------------------------------------------------------------------------

#[test]
fn caps_are_the_contracts() {
    assert_eq!(syftjson::MAX_INPUT_BYTES, 512 * 1024 * 1024);
    assert_eq!(syftjson::MAX_ARTIFACTS, 250_000);
    assert_eq!(syftjson::MAX_FILES, 2_000_000);
    assert_eq!(syftjson::MAX_RELATIONSHIPS, 4_000_000);
    // Per record while parsing; the store's cap applies when the package is built.
    assert_eq!(syftjson::MAX_LOCATIONS, 4096);
    assert_eq!(karst_base::artifact::MAX_PACKAGE_LOCATIONS, 256);
    assert_eq!(
        (
            syftjson::MAX_PATH,
            syftjson::MAX_NAME,
            syftjson::MAX_VERSION
        ),
        (4096, 1024, 512)
    );
    assert_eq!(
        (syftjson::MAX_PURL, syftjson::MAX_ID, syftjson::MAX_FOUND_BY),
        (2048, 128, 128)
    );
}

#[test]
fn keeps_the_fields_it_uses_and_ignores_the_rest() -> TestResult {
    let json = doc(
        vec![with_metadata(
            at(
                pkg(
                    "p1",
                    "libc6",
                    "2.36-9",
                    "deb",
                    "dpkg-db-cataloger",
                    "pkg:deb/debian/libc6@2.36-9",
                ),
                &["/var/lib/dpkg/status"],
            ),
            json!({"package": "libc6", "source": "glibc", "sourceVersion": "", "files": [{"path": "/x"}]}),
        )],
        vec![sfile("f1", "/var/lib/dpkg/status")],
        vec![contains("p1", "f1")],
    );
    let parsed = read(&json)?;
    let [artifact] = &parsed.artifacts.items[..] else {
        return Err("one artifact".into());
    };
    assert_eq!(artifact.name.get(), Some("libc6"));
    assert_eq!(artifact.kind.get(), Some("deb"));
    assert_eq!(artifact.found_by.get(), Some("dpkg-db-cataloger"));
    assert_eq!(
        artifact.metadata.0.source.0,
        Some(Bounded::Within("glibc".into()))
    );
    let [location] = &artifact.locations.items[..] else {
        return Err("one location".into());
    };
    assert_eq!(location.path.get(), Some("/var/lib/dpkg/status"));
    assert_eq!(parsed.files.items.len(), 1);
    assert_eq!(parsed.artifact_relationships.items.len(), 1);
    Ok(())
}

#[test]
fn oversize_input_is_refused() -> TestResult {
    let text = doc(vec![], vec![], vec![]).to_string();
    let len = text.len() as u64;
    assert!(parse_limited(text.as_bytes(), len, Budget::DEFAULT).is_ok());
    assert_eq!(
        parse_limited(text.as_bytes(), len - 1, Budget::DEFAULT).err(),
        Some(SyftJsonError::TooLarge)
    );
    // Trailing whitespace past the limit counts too.
    let padded = format!("{text}{}", " ".repeat(16));
    assert_eq!(
        parse_limited(padded.as_bytes(), len, Budget::DEFAULT).err(),
        Some(SyftJsonError::TooLarge)
    );
    Ok(())
}

#[test]
fn arrays_past_their_cap_keep_the_first_items() -> TestResult {
    let capped: Capped<u32, 2> = serde_json::from_str("[1, 2, {\"x\": [3]}, 4]")?;
    assert_eq!((capped.items, capped.dropped), (vec![1, 2], 2));
    let null: Capped<u32, 2> = serde_json::from_str("null")?;
    assert_eq!((null.items.len(), null.dropped), (0, 0));

    let many: Vec<String> = (0..300).map(|i| format!("/f{i:03}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let parsed = read(&doc(
        vec![at(
            pkg("p", "a", "1", "npm", "javascript-lock-cataloger", ""),
            &refs,
        )],
        vec![],
        vec![],
    ))?;
    let [artifact] = &parsed.artifacts.items[..] else {
        return Err("one artifact".into());
    };
    // The parse-time cap is MAX_LOCATIONS (4096), so all 300 are kept for claims; the store's
    // 256 cap applies only when the Package is built.
    assert_eq!(
        (artifact.locations.items.len(), artifact.locations.dropped),
        (300, 0)
    );
    Ok(())
}

#[test]
fn strings_over_their_cap_are_not_kept() -> TestResult {
    let long = "a".repeat(1025);
    let parsed = read(&doc(
        vec![pkg(
            "p",
            &long,
            "1",
            "npm",
            "javascript-package-cataloger",
            "",
        )],
        vec![],
        vec![],
    ))?;
    let [artifact] = &parsed.artifacts.items[..] else {
        return Err("one artifact".into());
    };
    assert_eq!(artifact.name, Bounded::Over);
    let at_cap: Bounded<4> = serde_json::from_str("\"abcd\"")?;
    let over: Bounded<4> = serde_json::from_str("\"abcde\"")?;
    assert_eq!((at_cap.get(), over.get()), (Some("abcd"), None));
    Ok(())
}

#[test]
fn duplicate_keys_are_refused() {
    let artifact = r#"{"id":"p","name":"a","name":"b","version":"1","type":"npm","foundBy":"x"}"#;
    for text in [
        format!(r#"{{"artifacts":[{artifact}]}}"#),
        r#"{"artifacts":[],"artifacts":[]}"#.to_owned(),
        r#"{"distro":{"id":"debian","id":"alpine"}}"#.to_owned(),
    ] {
        assert_eq!(
            parse(text.as_bytes()).err(),
            Some(SyftJsonError::Shape),
            "{text}"
        );
    }
}

#[test]
fn wrong_types_are_refused_except_in_metadata() -> TestResult {
    for text in [
        r#"{"artifacts":{}}"#,
        r#"{"artifacts":[{"id":"p","name":"a","version":5,"type":"npm","foundBy":"x"}]}"#,
        r#"{"artifacts":[{"id":"p","name":"a","type":"npm","foundBy":"x"}]}"#,
        r#"{"files":[{"id":"f","location":{"path":7}}]}"#,
        r#"{"artifactRelationships":[{"parent":"a","child":"b"}]}"#,
        r#"{"files":[{"id":"f","location":{"path":"/a"},"unknowns":"yes"}]}"#,
        "[]",
    ] {
        assert_eq!(
            parse(text.as_bytes()).err(),
            Some(SyftJsonError::Shape),
            "{text}"
        );
    }
    // Metadata's shape varies by package type: anything that isn't a string reads as absent.
    for metadata in [
        json!(null),
        json!([1, 2]),
        json!("text"),
        json!({"source": {"nested": true}, "sourceRpm": 3}),
    ] {
        let parsed = read(&doc(
            vec![with_metadata(
                pkg("p", "a", "1", "deb", "dpkg-db-cataloger", ""),
                metadata,
            )],
            vec![],
            vec![],
        ))?;
        let [artifact] = &parsed.artifacts.items[..] else {
            return Err("one artifact".into());
        };
        assert_eq!(artifact.metadata.0.source.0, None);
        assert_eq!(artifact.metadata.0.source_rpm.0, None);
    }
    // Null arrays read as empty.
    let nulls = parse(&br#"{"artifacts":null,"files":null,"artifactRelationships":null}"#[..])?;
    assert!(nulls.artifacts.items.is_empty() && nulls.files.items.is_empty());
    Ok(())
}

#[test]
fn malformed_json_is_refused_without_echoing_it() {
    let secret = "AKIAHOSTILEINPUT";
    for (text, expected) in [
        (
            format!("{{\"artifacts\":[{{\"id\":\"{secret}"),
            SyftJsonError::NotJson,
        ),
        (format!("{{\"{secret}\" 1}}"), SyftJsonError::NotJson),
        (
            format!(
                r#"{{"artifacts":[{{"id":"p","name":"a","version":"{secret}","type":1,"foundBy":"x"}}]}}"#
            ),
            SyftJsonError::Shape,
        ),
        (format!("{{}} {secret}"), SyftJsonError::NotJson),
    ] {
        let err = parse(text.as_bytes()).err();
        assert_eq!(err, Some(expected), "{text}");
        assert!(
            !err.map(|e| e.to_string())
                .unwrap_or_default()
                .contains(secret)
        );
    }
}

#[test]
fn deep_nesting_never_recurses() -> TestResult {
    let nest = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    // Under a key Karst ignores, or in package metadata, serde_json skips the value with a loop,
    // not recursion: any depth is accepted without growing the stack.
    let ignored = format!("{{\"x\":{}}}", nest(100_000));
    assert!(parse(ignored.as_bytes()).is_ok());
    let metadata = format!(
        r#"{{"artifacts":[{{"id":"p","name":"a","version":"1","type":"deb","foundBy":"x","metadata":{}}}]}}"#,
        nest(100_000)
    );
    assert_eq!(parse(metadata.as_bytes())?.artifacts.items.len(), 1);
    // Where Karst keeps values, every type is a fixed depth: nesting where a record or a
    // string belongs is a wrong type at the first level.
    for text in [
        format!(r#"{{"artifacts":{}}}"#, nest(300)),
        format!(r#"{{"artifacts":[{{"id":{}}}]}}"#, nest(300)),
        format!(
            r#"{{"files":[{{"id":"f","location":{{"path":{}}}}}]}}"#,
            nest(300)
        ),
    ] {
        assert_eq!(parse(text.as_bytes()).err(), Some(SyftJsonError::Shape));
    }
    Ok(())
}

// ---- IDs and evidence ----------------------------------------------------------------------------

#[test]
fn purls_are_ids_when_valid_and_fallbacks_are_encoded() {
    assert_eq!(
        ids::package_id(Some("pkg:npm/%40scope/a@1.0.0"), "npm", "@scope/a", "1.0.0"),
        Some("pkg:npm/%40scope/a@1.0.0".to_owned())
    );
    for bad in [
        "",
        "npm/a@1",
        "pkg:npm/a b@1",
        "pkg:npm/é@1",
        "pkg:npm/a@1\n",
    ] {
        assert_eq!(
            ids::package_id(Some(bad), "npm", "a b/é", "1:2~3"),
            Some("karst:pkg:npm/a%20b%2F%C3%A9@1%3A2~3".to_owned()),
            "{bad:?}"
        );
    }
    let long_purl = format!("pkg:npm/{}", "a".repeat(2048));
    assert!(!ids::valid_purl(&long_purl));
    assert_eq!(
        ids::package_id(None, "", "a.b_c-d", ""),
        Some("karst:pkg:/a.b_c-d@".to_owned())
    );
    // A fallback past the ID cap: the package can't be stored.
    assert_eq!(ids::package_id(None, "npm", &"é".repeat(400), "1"), None);
    assert_eq!(ids::ecosystem("python"), Ecosystem::PyPI);
    assert_eq!(ids::ecosystem("deb"), Ecosystem::Deb);
    assert_eq!(ids::ecosystem("go-module"), Ecosystem::Go);
    assert_eq!(ids::ecosystem("swift"), Ecosystem::Other("swift".into()));
    assert!(ids::ecosystem("").is_canonical());
}

#[test]
fn found_by_decides_evidence_and_origin() {
    use Origin::{Application, Binary, Os};
    for (found_by, origin) in [
        ("dpkg-db-cataloger", Os),
        ("apk-db-cataloger", Os),
        ("rpm-db-cataloger", Os),
        ("alpm-db-cataloger", Os),
        ("python-installed-package-cataloger", Application),
        ("javascript-package-cataloger", Application),
        ("java-archive-cataloger", Application),
        ("conda-meta-cataloger", Application),
        ("ruby-installed-gemspec-cataloger", Application),
        ("php-composer-installed-cataloger", Application),
        ("java-jvm-cataloger", Application),
        ("linux-kernel-cataloger", Binary),
        ("php-interpreter-cataloger", Binary),
        ("dotnet-deps-binary-cataloger", Binary),
        ("graalvm-native-image-cataloger", Binary),
        ("pe-binary-package-cataloger", Binary),
        ("go-module-binary-cataloger", Binary),
        ("cargo-auditable-binary-cataloger", Binary),
        ("binary-classifier-cataloger", Binary),
        ("elf-binary-package-cataloger", Binary),
    ] {
        assert_eq!(
            evidence::classify(found_by),
            (Evidence::Installed, origin),
            "{found_by}"
        );
    }
    for declared in [
        "python-package-cataloger",
        "javascript-lock-cataloger",
        "java-pom-cataloger",
        "go-module-file-cataloger",
        "rust-cargo-lock-cataloger",
        "deb-archive-cataloger",
        "sbom-cataloger",
        "a-cataloger-karst-has-never-heard-of",
        "",
    ] {
        assert_eq!(
            evidence::classify(declared),
            (Evidence::Declared, Application),
            "{declared}"
        );
    }
    let mut names: Vec<&str> = evidence::INSTALLED.iter().map(|c| c.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), evidence::INSTALLED.len());
    // Syft's `pkg.FileOwner` metadata: these catalogers list the files they installed.
    for lists in [
        "dpkg-db-cataloger",
        "rpm-db-cataloger",
        "apk-db-cataloger",
        "alpm-db-cataloger",
        "portage-cataloger",
        "python-installed-package-cataloger",
        "conda-meta-cataloger",
    ] {
        assert!(evidence::lists_files(lists), "{lists}");
    }
    for unlisted in [
        "javascript-package-cataloger",
        "java-archive-cataloger",
        "go-module-binary-cataloger",
        "python-package-cataloger",
    ] {
        assert!(!evidence::lists_files(unlisted), "{unlisted}");
    }
}

// ---- paths ---------------------------------------------------------------------------------------

#[test]
fn relative_and_dotted_paths_are_refused() -> R<()> {
    let map = image(&[("/etc/passwd", L1), ("/app/a.jar", L1)]);
    let json = doc(
        vec![at(
            pkg(
                "p",
                "a",
                "1",
                "java-archive",
                "java-archive-cataloger",
                "pkg:maven/a/a@1",
            ),
            &[
                "../etc/passwd",
                "etc/passwd",
                "/app/../etc/passwd",
                "/app//a.jar",
                "/app/./a.jar",
                "/app/a.jar/",
                "/",
                "/app/a.jar",
            ],
        )],
        vec![sfile("f", "/app/../etc/passwd")],
        vec![contains("p", "f")],
    );
    let (map, c) = run(&json, map, b"")?;
    assert_eq!(
        paths(find(&c, "pkg:maven/a/a@1", Evidence::Installed)?),
        ["/app/a.jar"]
    );
    // A refused path might have named the jar too, so its single claim gives no owner.
    unowned(&map, "/app/a.jar", false)?;
    unowned(&map, "/etc/passwd", false)?;
    assert_eq!(
        reasons(&c),
        [
            "single-claim ownership is off because package records were left out: 1",
            "files an installed package claims that the file map doesn't hold: 8",
            "paths from Syft that aren't absolute and normalized: 8",
        ]
    );
    Ok(())
}

#[test]
fn paths_not_in_the_map_are_dropped() -> TestResult {
    let map = image(&[
        ("/app/package-lock.json", L1),
        ("/usr/lib/a.so", L1),
        ("/var/lib/dpkg/status", L1),
    ]);
    // A declared package's missing location is a gap; the catalog stays complete.
    let declared = doc(
        vec![at(
            pkg(
                "p",
                "a",
                "1",
                "npm",
                "javascript-lock-cataloger",
                "pkg:npm/a@1",
            ),
            &["/app/package-lock.json", "/app/gone.json"],
        )],
        vec![],
        vec![],
    );
    let (_, c) = run(&declared, map.clone(), b"")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    assert_eq!(
        gap_details(&c),
        ["locations of declared or binary packages that the file map doesn't hold: 1"]
    );
    assert_eq!(paths(&c.packages[0]), ["/app/package-lock.json"]);

    // An installed package's missing file may have cost a map file its owner.
    let installed = doc(
        vec![at(
            pkg("p", "a", "1", "deb", "dpkg-db-cataloger", ""),
            &["/var/lib/dpkg/status"],
        )],
        vec![
            sfile("f1", "/usr/lib/a.so"),
            sfile("f2", "/usr/lib/b\u{fffd}.so"),
        ],
        vec![
            contains("p", "f1"),
            contains("p", "f2"),
            contains("p", "no-such-file"),
        ],
    );
    let (map, c) = run(&installed, map, b"")?;
    owned_by(&map, "/usr/lib/a.so", &["karst:pkg:deb/a@1"])?;
    assert_eq!(
        reasons(&c),
        // f2's path (not UTF-8 before Syft wrote it, so refused as ambiguous) and a
        // `contains` naming no file.
        [
            "files an installed package claims that the file map doesn't hold: 2",
            "paths from Syft that aren't absolute and normalized: 1",
        ]
    );
    Ok(())
}

#[test]
fn directories_a_package_contains_are_skipped() -> TestResult {
    let map = image(&[("/usr/bin/bash", L1), ("/var/lib/rpm/Packages", L1)]);
    let json = doc(
        vec![at(
            pkg(
                "p",
                "bash",
                "5.1-6.el9",
                "rpm",
                "rpm-db-cataloger",
                "pkg:rpm/redhat/bash@5.1-6.el9",
            ),
            &["/var/lib/rpm/Packages"],
        )],
        vec![sfile("d", "/usr/bin"), sfile("f", "/usr/bin/bash")],
        vec![contains("p", "d"), contains("p", "f")],
    );
    let (map, c) = run(&json, map, b"")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    owned_by(&map, "/usr/bin/bash", &["pkg:rpm/redhat/bash@5.1-6.el9"])?;
    unowned(&map, "/var/lib/rpm/Packages", true)?;
    Ok(())
}

// ---- unknowns ------------------------------------------------------------------------------------

#[test]
fn unknowns_on_package_databases_make_the_catalog_incomplete() -> TestResult {
    // Each path is in the map, and its message is one Syft adds on purpose: only the path
    // decides.
    for path in [
        "/var/lib/dpkg/status",
        "/var/lib/dpkg/status.d/libc6",
        "/var/lib/dpkg/info/libc6:amd64.list",
        "/var/lib/dpkg/info/libc6:amd64.md5sums",
        "/lib/apk/db/installed",
        "/var/lib/rpm/rpmdb.sqlite",
        "/usr/lib/sysimage/rpm/Packages.db",
        "/usr/share/rpm/Packages",
        "/var/lib/pacman/local/bash-5.2-1/desc",
        "/var/db/pkg/app-shells/bash-5.2/CONTENTS",
        "/opt/conda/conda-meta/numpy-1.26.json",
        "/usr/lib/python3/site-packages/requests-2.31.dist-info/METADATA",
        "/usr/lib/python3/site-packages/requests-2.31.dist-info/RECORD",
        "/srv/lib/foo.egg-info/PKG-INFO",
        "/usr/lib/python3/dist-packages/foo-1.0.egg-info",
        "/app/node_modules/@scope/a/package.json",
        "/app/node_modules/a/node_modules/b/package.json",
        "/usr/local/bundle/specifications/rack-3.0.gemspec",
        "/var/www/vendor/composer/installed.json",
        "/usr/lib/R/library/stats/DESCRIPTION",
        "/usr/local/lib/luarocks/rocks/lpeg/1.1.0-1/lpeg-1.1.0-1.rockspec",
        "/nix/store/abc-hello-2.12/bin/hello",
        "/root/.conan/data/zlib/1.3/_/_/package/x/conaninfo.txt",
        "/home/linuxbrew/.linuxbrew/Cellar/jq/1.7/INSTALL_RECEIPT.json",
        "/snap/core/meta/snap.yaml",
        "/app/App.deps.json",
        "/usr/local/lib/perl5/auto/Foo/.packlist",
        "/app/app.jar",
        "/app/WEB-INF/lib/x.WAR",
    ] {
        let json = doc(vec![], vec![unknown_expected("u", path)], vec![]);
        let (_, c) = run(&json, image(&[(path, L1)]), b"")?;
        assert_eq!(
            reasons(&c),
            ["unknowns on package-database or installed-metadata paths: 1"],
            "{path}"
        );
    }
    for path in [
        "/usr/bin/mystery",
        "/app/package.json",
        "/var/lib/dpkg/status.d/a/b",
        "/srv/var/lib/dpkg/status",
        "/app/conda-meta/history",
        "/app/specifications/a.gemspec.bak",
    ] {
        let json = doc(vec![], vec![unknown_expected("u", path)], vec![]);
        let (_, c) = run(&json, image(&[(path, L1)]), b"")?;
        assert_eq!(c.status, CatalogStatus::Complete, "{path}");
    }
    Ok(())
}

fn unknown_from(id: &str, path: &str, messages: &[&str]) -> Value {
    json!({"id": id, "location": {"path": path}, "unknowns": messages})
}

#[test]
fn a_manifest_cataloger_s_unknown_limits_declared_packages_only() -> TestResult {
    // Syft's message for a requirements line it can't version: a git URL with no version.
    let git_line = "python-package-cataloger: unable to determine package version in \
                    requirements.txt line: \"private-utils @ git+https://example.invalid/x.git@0\"";
    let path = "/requirements-git.txt";
    let map = || image(&[(path, L1), ("/usr/bin/tool", L1)]);
    let json = doc(vec![], vec![unknown_from("u", path, &[git_line])], vec![]);
    let (_, c) = run(&json, map(), b"")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    assert_eq!(
        c.gaps,
        [CatalogGap {
            detail: format!(
                "lock files or manifests a cataloger couldn't fully read: 1, first {path}"
            ),
            effect: DECLARED_UNKNOWN_EFFECT,
        }]
    );
    // A Lambda package's tree sits at /var/task: the gap names the file as the function sees it.
    let lambda = image(&[("/var/task/requirements-git.txt", L1)]);
    let (_, c) = run(&json, lambda, b"/var/task")?;
    assert_eq!(
        gap_details(&c),
        [
            "lock files or manifests a cataloger couldn't fully read: 1, first /var/task/requirements-git.txt"
        ]
    );
    // Wherever the file is: one the map doesn't hold gives the same gap, not a reason.
    for elsewhere in [
        "/tmp/karst-scratch/x/requirements.txt",
        "../../x/requirements.txt",
    ] {
        let json = doc(
            vec![],
            vec![unknown_from("u", elsewhere, &[git_line])],
            vec![],
        );
        let (_, c) = run(&json, map(), b"")?;
        assert!(
            !reasons(&c)
                .iter()
                .any(|r| r.starts_with("unknowns on paths")),
            "{elsewhere}: {:?}",
            reasons(&c)
        );
        assert_eq!(c.gaps.len(), 1, "{elsewhere}");
    }
    // Its message is never kept.
    assert!(!format!("{c:?}").contains("private-utils"));
    // Any other message on the same file is a failure, whichever comes first.
    for messages in [[git_line, "IGNORE"], ["IGNORE", git_line]] {
        let json = doc(vec![], vec![unknown_from("u", path, &messages)], vec![]);
        let (_, c) = run(&json, map(), b"")?;
        assert_eq!(
            reasons(&c),
            ["files a cataloger failed to read: 1"],
            "{messages:?}"
        );
    }
    // An installed cataloger's prefix, an unknown cataloger's, or no prefix at all: a failure.
    for message in [
        "python-installed-package-cataloger: unable to read",
        "not-a-real-cataloger: unable to read",
        "python-package-cataloger",
        "python-package-cataloger:no space",
    ] {
        let json = doc(vec![], vec![unknown_from("u", path, &[message])], vec![]);
        let (_, c) = run(&json, map(), b"")?;
        assert_eq!(
            reasons(&c),
            ["files a cataloger failed to read: 1"],
            "{message}"
        );
    }
    // On installed metadata, a manifest cataloger's unknown still counts there: the path decides
    // first.
    let dist = "/var/lib/dpkg/status";
    let json = doc(vec![], vec![unknown_from("u", dist, &[git_line])], vec![]);
    let (_, c) = run(&json, image(&[(dist, L1)]), b"")?;
    assert_eq!(
        reasons(&c),
        ["unknowns on package-database or installed-metadata paths: 1"]
    );
    // Many such files: one gap, counted, quoting the first path, cut at its cap with `…`.
    // A two-byte character straddles byte 256: the cut falls before it.
    let long = format!("/{}é{}/requirements.txt", "d".repeat(254), "d".repeat(100));
    let json = doc(
        vec![],
        vec![
            unknown_from("u1", &long, &[git_line]),
            unknown_from("u2", path, &[git_line]),
        ],
        vec![],
    );
    let (_, c) = run(&json, image(&[(&long, L1), (path, L1)]), b"")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    let [gap] = gap_details(&c)[..] else {
        return Err(format!("expected one gap: {:?}", c.gaps).into());
    };
    let quoted = format!("/{}…", "d".repeat(254));
    assert_eq!(
        gap,
        format!("lock files or manifests a cataloger couldn't fully read: 2, first {quoted}")
    );
    // Exactly at the cap: kept whole, with no `…`.
    let exact = format!("/{}", "e".repeat(255));
    let json = doc(vec![], vec![unknown_from("u", &exact, &[git_line])], vec![]);
    let (_, c) = run(&json, image(&[(&exact, L1)]), b"")?;
    assert_eq!(
        gap_details(&c),
        [format!(
            "lock files or manifests a cataloger couldn't fully read: 1, first {exact}"
        )]
    );
    Ok(())
}

#[test]
fn manifest_catalogers_are_never_installed_ones() {
    // A cataloger in both lists would read installed metadata yet have its failures excused.
    for name in evidence::DECLARED_MANIFEST {
        assert_eq!(evidence::classify(name).0, Evidence::Declared, "{name}");
    }
}

#[test]
fn other_unknowns_are_classified_by_message_and_place() -> TestResult {
    let map = || image(&[("/usr/bin/tool", L1)]);
    // A cataloger's failure on any file: a Go or Rust binary it couldn't read, say.
    let json = doc(vec![], vec![unknown_at("u", "/usr/bin/tool")], vec![]);
    let (_, c) = run(&json, map(), b"")?;
    assert_eq!(reasons(&c), ["files a cataloger failed to read: 1"]);
    // The message is never kept.
    assert!(!format!("{c:?}").contains("IGNORE"));
    // A path the map doesn't hold: the scratch directory, or outside the tree.
    for path in ["/tmp/karst-scratch/a.jar", "../../tmp/x", "/usr/bin"] {
        let json = doc(vec![], vec![unknown_expected("u", path)], vec![]);
        let (_, c) = run(&json, map(), b"")?;
        let expected: &[&str] = match path {
            "/usr/bin" => &[],
            // Refused as any other Syft path is; a `files[]` path claims no package, so rule
            // (b) stays on.
            "../../tmp/x" => &[
                "unknowns on paths the file map doesn't hold: 1",
                "paths from Syft that aren't absolute and normalized: 1",
            ],
            _ => &["unknowns on paths the file map doesn't hold: 1"],
        };
        assert_eq!(reasons(&c), expected, "{path}");
    }
    let parsed = read(&json!({"files": [
        {"id": "a", "location": {"path": "/a"}, "unknowns": syftjson::EXPECTED_UNKNOWNS},
        {"id": "b", "location": {"path": "/b"}, "unknowns": [syftjson::EXPECTED_UNKNOWNS[0], 7]},
        {"id": "c", "location": {"path": "/c"}, "unknowns": []},
    ]}))?;
    let kinds: Vec<Unknowns> = parsed.files.items.iter().map(|f| f.unknowns).collect();
    assert_eq!(
        kinds,
        [Unknowns::Expected, Unknowns::Failed, Unknowns::None]
    );
    Ok(())
}

// ---- merging and ownership -----------------------------------------------------------------------

#[test]
fn records_merge_by_id_and_evidence() -> TestResult {
    let map = lambda(&[
        "/var/task/node_modules/a/package.json",
        "/var/task/vendor/node_modules/a/package.json",
        "/var/task/package-lock.json",
    ]);
    let json = doc(
        vec![
            at(
                pkg(
                    "p1",
                    "a",
                    "1",
                    "npm",
                    "javascript-package-cataloger",
                    "pkg:npm/a@1",
                ),
                &["/vendor/node_modules/a/package.json"],
            ),
            at(
                pkg(
                    "p2",
                    "a",
                    "1",
                    "npm",
                    "javascript-package-cataloger",
                    "pkg:npm/a@1",
                ),
                &["/node_modules/a/package.json"],
            ),
            at(
                pkg(
                    "p3",
                    "a",
                    "1",
                    "npm",
                    "javascript-lock-cataloger",
                    "pkg:npm/a@1",
                ),
                &["/package-lock.json"],
            ),
        ],
        vec![],
        vec![],
    );
    let (map, c) = run(&json, map, b"/var/task")?;
    assert_eq!(c.packages.len(), 2);
    let installed = find(&c, "pkg:npm/a@1", Evidence::Installed)?;
    assert_eq!(
        paths(installed),
        [
            "/var/task/node_modules/a/package.json",
            "/var/task/vendor/node_modules/a/package.json",
        ]
    );
    let declared = find(&c, "pkg:npm/a@1", Evidence::Declared)?;
    assert_eq!(paths(declared), ["/var/task/package-lock.json"]);
    assert_eq!(declared.found_by, "javascript-lock-cataloger");
    owned_by(
        &map,
        "/var/task/node_modules/a/package.json",
        &["pkg:npm/a@1"],
    )?;
    owned_by(
        &map,
        "/var/task/vendor/node_modules/a/package.json",
        &["pkg:npm/a@1"],
    )?;
    unowned(&map, "/var/task/package-lock.json", false)?;
    Ok(())
}

#[test]
fn a_merged_package_keeps_a_non_binary_origin() -> TestResult {
    // The same purl from a jar and from a binary classifier: one installed record, owned
    // through the jar's claim only.
    let map = image(&[("/app/a.jar", L1), ("/app/native", L2)]);
    let purl = "pkg:maven/g/a@1";
    let json = doc(
        vec![
            at(
                pkg(
                    "p1",
                    "a",
                    "1",
                    "binary",
                    "binary-classifier-cataloger",
                    purl,
                ),
                &["/app/native"],
            ),
            at(
                pkg(
                    "p2",
                    "a",
                    "1",
                    "java-archive",
                    "java-archive-cataloger",
                    purl,
                ),
                &["/app/a.jar"],
            ),
        ],
        vec![],
        vec![],
    );
    let (map, c) = run(&json, map, b"")?;
    let p = find(&c, purl, Evidence::Installed)?;
    assert_eq!(
        (p.origin, p.found_by.as_str(), &p.ecosystem),
        (
            Origin::Application,
            "java-archive-cataloger",
            &Ecosystem::Maven
        )
    );
    owned_by(&map, "/app/a.jar", &[purl])?;
    unowned(&map, "/app/native", false)?;
    // Found in files two layers wrote.
    assert_eq!(p.layer, PackageLayer::Ambiguous(vec![L1.into(), L2.into()]));
    Ok(())
}

#[test]
fn a_shared_dpkg_status_is_unowned_and_flagged() -> TestResult {
    let map = image(&[
        ("/var/lib/dpkg/status", L2),
        ("/usr/bin/a", L1),
        ("/usr/bin/b", L1),
    ]);
    let json = doc(
        vec![
            at(
                pkg(
                    "pa",
                    "a",
                    "1",
                    "deb",
                    "dpkg-db-cataloger",
                    "pkg:deb/debian/a@1",
                ),
                &["/var/lib/dpkg/status"],
            ),
            at(
                pkg(
                    "pb",
                    "b",
                    "1",
                    "deb",
                    "dpkg-db-cataloger",
                    "pkg:deb/debian/b@1",
                ),
                &["/var/lib/dpkg/status"],
            ),
            // Even a single claim gives package-manager state no owner.
        ],
        vec![
            sfile("fa", "/usr/bin/a"),
            sfile("fb", "/usr/bin/b"),
            sfile("fs", "/var/lib/dpkg/status"),
        ],
        vec![
            contains("pa", "fa"),
            contains("pb", "fb"),
            contains("pa", "fs"),
        ],
    );
    let (map, c) = run(&json, map, b"")?;
    unowned(&map, "/var/lib/dpkg/status", true)?;
    owned_by(&map, "/usr/bin/a", &["pkg:deb/debian/a@1"])?;
    // The status file's later layer doesn't count: the package's own files settle it.
    assert_eq!(
        find(&c, "pkg:deb/debian/a@1", Evidence::Installed)?.layer,
        PackageLayer::Layer(L1.into())
    );
    Ok(())
}

#[test]
fn go_binaries_are_never_owned_by_their_modules() -> TestResult {
    for modules in [3, 1] {
        let map = image(&[("/app/server", L2)]);
        let artifacts = (0..modules)
            .map(|i| {
                at(
                    pkg(
                        &format!("m{i}"),
                        &format!("example.com/m{i}"),
                        "v1.0.0",
                        "go-module",
                        "go-module-binary-cataloger",
                        &format!("pkg:golang/example.com/m{i}@v1.0.0"),
                    ),
                    &["/app/server"],
                )
            })
            .collect();
        let (map, c) = run(&doc(artifacts, vec![], vec![]), map, b"")?;
        unowned(&map, "/app/server", false)?;
        assert_eq!(c.packages.len(), modules);
        assert!(c.packages.iter().all(|p| p.origin == Origin::Binary
            && p.layer == PackageLayer::Layer(L2.into())
            && paths(p) == ["/app/server"]));
        assert_eq!(c.status, CatalogStatus::Complete);
    }
    Ok(())
}

#[test]
fn a_jar_one_installed_package_claims_is_owned_and_a_fat_jar_is_not() -> TestResult {
    let map = image(&[("/app/lib/foo.jar", L2), ("/app/app.jar", L2)]);
    let jar = |id: &str, name: &str, path: &str| {
        at(
            pkg(
                id,
                name,
                "1",
                "java-archive",
                "java-archive-cataloger",
                &format!("pkg:maven/g/{name}@1"),
            ),
            &[path],
        )
    };
    let json = doc(
        vec![
            jar("j1", "foo", "/app/lib/foo.jar"),
            jar("j2", "app", "/app/app.jar"),
            jar("j3", "spring", "/app/app.jar"),
            jar("j4", "jackson", "/app/app.jar"),
            // A declared claim doesn't count against the single installed one.
            at(
                pkg(
                    "j5",
                    "bar",
                    "1",
                    "java-archive",
                    "java-pom-cataloger",
                    "pkg:maven/g/bar@1",
                ),
                &["/app/lib/foo.jar"],
            ),
        ],
        vec![],
        vec![],
    );
    let (map, c) = run(&json, map, b"")?;
    owned_by(&map, "/app/lib/foo.jar", &["pkg:maven/g/foo@1"])?;
    unowned(&map, "/app/app.jar", false)?;
    assert_eq!(
        find(&c, "pkg:maven/g/foo@1", Evidence::Installed)?.layer,
        PackageLayer::Layer(L2.into())
    );
    assert_eq!(
        find(&c, "pkg:maven/g/app@1", Evidence::Installed)?.layer,
        PackageLayer::Layer(L2.into())
    );
    Ok(())
}

#[test]
fn owners_past_64_are_capped_with_a_gap() -> TestResult {
    let map = image(&[("/usr/lib/shared.so", L1)]);
    let count = MAX_OWNERS + 1;
    let artifacts = (0..count)
        .map(|i| {
            pkg(
                &format!("p{i:03}"),
                &format!("lib{i:03}"),
                "1",
                "deb",
                "dpkg-db-cataloger",
                "",
            )
        })
        .collect();
    let relationships = (0..count)
        .map(|i| contains(&format!("p{i:03}"), "f"))
        .collect();
    let json = doc(
        artifacts,
        vec![sfile("f", "/usr/lib/shared.so")],
        relationships,
    );
    let (map, c) = run(&json, map, b"")?;
    let (owners, flag) = owners(&map, "/usr/lib/shared.so")?;
    let expected: Vec<String> = (0..MAX_OWNERS)
        .map(|i| format!("karst:pkg:deb/lib{i:03}@1"))
        .collect();
    assert_eq!((owners, flag), (expected, false));
    assert_eq!(c.status, CatalogStatus::Complete);
    assert_eq!(
        gap_details(&c),
        ["files with more than 64 owners; the first 64 are kept: 1"]
    );
    // The 65th package keeps its layer from the file it owned.
    assert_eq!(
        find(&c, "karst:pkg:deb/lib064@1", Evidence::Installed)?.layer,
        PackageLayer::Layer(L1.into())
    );
    Ok(())
}

// ---- layers --------------------------------------------------------------------------------------

#[test]
fn layers_come_from_owned_files() -> TestResult {
    let map = image(&[
        ("/usr/bin/a", L1),
        ("/usr/bin/b", L2),
        ("/usr/lib/c", L1),
        ("/usr/lib/d", L1),
    ]);
    let json = doc(
        vec![
            pkg("spread", "spread", "1", "deb", "dpkg-db-cataloger", ""),
            pkg("one", "one", "1", "deb", "dpkg-db-cataloger", ""),
            pkg("none", "none", "1", "deb", "dpkg-db-cataloger", ""),
        ],
        vec![
            sfile("a", "/usr/bin/a"),
            sfile("b", "/usr/bin/b"),
            sfile("c", "/usr/lib/c"),
            sfile("d", "/usr/lib/d"),
        ],
        vec![
            contains("spread", "b"),
            contains("spread", "a"),
            contains("one", "c"),
            contains("one", "d"),
        ],
    );
    let (_, c) = run(&json, map, b"")?;
    assert_eq!(
        find(&c, "karst:pkg:deb/spread@1", Evidence::Installed)?.layer,
        PackageLayer::Ambiguous(vec![L1.into(), L2.into()])
    );
    assert_eq!(
        find(&c, "karst:pkg:deb/one@1", Evidence::Installed)?.layer,
        PackageLayer::Layer(L1.into())
    );
    assert_eq!(
        find(&c, "karst:pkg:deb/none@1", Evidence::Installed)?.layer,
        PackageLayer::Unknown
    );
    Ok(())
}

#[test]
fn a_lambda_tree_sits_under_its_prefix() -> TestResult {
    let map = FileMap {
        files: vec![
            entry(
                "/opt/python/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA",
                FileSource::LambdaLayer("arn:aws:lambda:us-west-2:123456789012:layer:x:1".into()),
            ),
            entry(
                "/opt/python/lib/python3.12/site-packages/six.py",
                FileSource::LambdaLayer("arn:aws:lambda:us-west-2:123456789012:layer:x:1".into()),
            ),
        ],
        status: FilesStatus::Complete,
    };
    let json = doc(
        vec![at(
            pkg(
                "s",
                "six",
                "1.16.0",
                "python",
                "python-installed-package-cataloger",
                "pkg:pypi/six@1.16.0",
            ),
            &["/python/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA"],
        )],
        vec![sfile("f", "/python/lib/python3.12/site-packages/six.py")],
        vec![contains("s", "f")],
    );
    let (map, c) = run(&json, map, b"/opt")?;
    let six = find(&c, "pkg:pypi/six@1.16.0", Evidence::Installed)?;
    assert_eq!(six.layer, PackageLayer::Artifact);
    assert_eq!(six.ecosystem, Ecosystem::PyPI);
    owned_by(
        &map,
        "/opt/python/lib/python3.12/site-packages/six.py",
        &["pkg:pypi/six@1.16.0"],
    )?;
    owned_by(
        &map,
        "/opt/python/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA",
        &["pkg:pypi/six@1.16.0"],
    )?;
    Ok(())
}

// ---- whole documents -----------------------------------------------------------------------------

#[test]
fn a_debian_like_image() -> TestResult {
    let map = image(&[
        ("/var/lib/dpkg/status", L2),
        ("/var/lib/dpkg/info/libc6:amd64.list", L1),
        ("/var/lib/dpkg/info/libc6:amd64.md5sums", L1),
        ("/var/lib/dpkg/info/bash.list", L1),
        ("/usr/lib/x86_64-linux-gnu/libc.so.6", L1),
        ("/usr/bin/bash", L1),
        ("/usr/share/doc/bash/copyright", L1),
        ("/usr/lib/python3/dist-packages/stray.py", L2),
        ("/app/server.py", L2),
    ]);
    let libc6 = "pkg:deb/debian/libc6@2.36-9%2Bdeb12u4?arch=amd64&distro=debian-12";
    let bash = "pkg:deb/debian/bash@5.2.15-2%2Bb2?arch=amd64&distro=debian-12";
    let mut json = doc(
        vec![
            with_metadata(
                at(
                    pkg(
                        "a1",
                        "libc6",
                        "2.36-9+deb12u4",
                        "deb",
                        "dpkg-db-cataloger",
                        libc6,
                    ),
                    &[
                        "/var/lib/dpkg/status",
                        "/var/lib/dpkg/info/libc6:amd64.list",
                        "/var/lib/dpkg/info/libc6:amd64.md5sums",
                    ],
                ),
                json!({"package": "libc6", "source": "glibc", "sourceVersion": "", "architecture": "amd64"}),
            ),
            with_metadata(
                at(
                    pkg(
                        "a2",
                        "bash",
                        "5.2.15-2+b2",
                        "deb",
                        "dpkg-db-cataloger",
                        bash,
                    ),
                    &["/var/lib/dpkg/status", "/var/lib/dpkg/info/bash.list"],
                ),
                json!({"package": "bash", "source": "bash", "sourceVersion": "5.2.15-2"}),
            ),
        ],
        vec![
            sfile("f1", "/usr/lib/x86_64-linux-gnu/libc.so.6"),
            sfile("f2", "/usr/bin/bash"),
            sfile("f3", "/usr/share/doc/bash/copyright"),
        ],
        vec![
            contains("a1", "f1"),
            contains("a2", "f2"),
            contains("a2", "f3"),
            contains("src", "a1"),
            contains("src", "a2"),
            json!({"parent": "a2", "child": "a1", "type": "dependency-of"}),
        ],
    );
    json["distro"] = json!({"prettyName": "Debian GNU/Linux 12 (bookworm)", "name": "Debian GNU/Linux", "id": "debian", "versionID": "12", "idLike": []});
    let (map, c) = run(&json, map, b"")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    assert!(c.gaps.is_empty());
    assert_eq!(
        c.distro,
        Some(karst_base::artifact::Distro {
            id: "debian".into(),
            version_id: Some("12".into())
        })
    );
    owned_by(&map, "/usr/lib/x86_64-linux-gnu/libc.so.6", &[libc6])?;
    owned_by(&map, "/usr/bin/bash", &[bash])?;
    owned_by(&map, "/usr/share/doc/bash/copyright", &[bash])?;
    unowned(&map, "/var/lib/dpkg/status", true)?;
    unowned(&map, "/var/lib/dpkg/info/bash.list", true)?;
    unowned(&map, "/usr/lib/python3/dist-packages/stray.py", true)?;
    unowned(&map, "/app/server.py", false)?;
    let p = find(&c, libc6, Evidence::Installed)?;
    assert_eq!(
        (p.origin, &p.ecosystem, p.purl.as_deref(), &p.layer),
        (
            Origin::Os,
            &Ecosystem::Deb,
            Some(libc6),
            &PackageLayer::Layer(L1.into())
        )
    );
    assert_eq!(
        p.source_package,
        Some(SourcePackage {
            name: "glibc".into(),
            version: "2.36-9+deb12u4".into()
        })
    );
    assert_eq!(
        find(&c, bash, Evidence::Installed)?.source_package,
        Some(SourcePackage {
            name: "bash".into(),
            version: "5.2.15-2".into()
        })
    );
    Ok(())
}

#[test]
fn an_alpine_like_image() -> TestResult {
    let map = image(&[
        ("/lib/apk/db/installed", L1),
        ("/bin/busybox", L1),
        ("/lib/libz.so.1", L1),
        ("/usr/bin/ssl_client", L1),
    ]);
    let apk = |id: &str, name: &str, version: &str, origin: &str| {
        with_metadata(
            at(
                pkg(
                    id,
                    name,
                    version,
                    "apk",
                    "apk-db-cataloger",
                    &format!("pkg:apk/alpine/{name}@{version}?arch=x86_64&distro=alpine-3.20.3"),
                ),
                &["/lib/apk/db/installed"],
            ),
            json!({"package": name, "originPackage": origin, "files": []}),
        )
    };
    let mut json = doc(
        vec![
            apk("b", "busybox", "1.36.1-r29", "busybox"),
            apk("z", "zlib", "1.3.1-r1", "zlib"),
            apk("s", "ssl_client", "3.3.2-r0", "openssl"),
            // The classifier also finds busybox; the database's ownership still stands.
            at(
                pkg(
                    "c",
                    "busybox",
                    "1.36.1",
                    "binary",
                    "binary-classifier-cataloger",
                    "pkg:generic/busybox@1.36.1",
                ),
                &["/bin/busybox"],
            ),
        ],
        vec![
            sfile("f1", "/bin/busybox"),
            sfile("f2", "/lib/libz.so.1"),
            sfile("f3", "/usr/bin/ssl_client"),
        ],
        vec![
            contains("b", "f1"),
            contains("z", "f2"),
            contains("s", "f3"),
        ],
    );
    json["distro"] = json!({"id": "alpine", "versionID": "3.20.3"});
    let (map, c) = run(&json, map, b"")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    let busybox = "pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64&distro=alpine-3.20.3";
    owned_by(&map, "/bin/busybox", &[busybox])?;
    unowned(&map, "/lib/apk/db/installed", true)?;
    assert_eq!(find(&c, busybox, Evidence::Installed)?.source_package, None);
    assert_eq!(
        find(
            &c,
            "pkg:apk/alpine/ssl_client@3.3.2-r0?arch=x86_64&distro=alpine-3.20.3",
            Evidence::Installed
        )?
        .source_package,
        Some(SourcePackage {
            name: "openssl".into(),
            version: "3.3.2-r0".into()
        })
    );
    assert_eq!(c.distro.as_ref().map(|d| d.id.as_str()), Some("alpine"));
    Ok(())
}

#[test]
fn an_npm_node_modules_directory() -> TestResult {
    let map = lambda(&[
        "/var/task/index.js",
        "/var/task/package.json",
        "/var/task/package-lock.json",
        "/var/task/node_modules/express/package.json",
        "/var/task/node_modules/express/index.js",
        "/var/task/node_modules/express/node_modules/debug/package.json",
        "/var/task/node_modules/express/node_modules/debug/src/index.js",
    ]);
    let json = doc(
        vec![
            at(
                pkg(
                    "e",
                    "express",
                    "4.19.2",
                    "npm",
                    "javascript-package-cataloger",
                    "pkg:npm/express@4.19.2",
                ),
                &["/node_modules/express/package.json"],
            ),
            at(
                pkg(
                    "d",
                    "debug",
                    "2.6.9",
                    "npm",
                    "javascript-package-cataloger",
                    "pkg:npm/debug@2.6.9",
                ),
                &["/node_modules/express/node_modules/debug/package.json"],
            ),
            at(
                pkg(
                    "le",
                    "express",
                    "4.19.2",
                    "npm",
                    "javascript-lock-cataloger",
                    "pkg:npm/express@4.19.2",
                ),
                &["/package-lock.json"],
            ),
            at(
                pkg(
                    "ld",
                    "debug",
                    "2.6.9",
                    "npm",
                    "javascript-lock-cataloger",
                    "pkg:npm/debug@2.6.9",
                ),
                &["/package-lock.json"],
            ),
        ],
        vec![],
        vec![json!({"parent": "d", "child": "e", "type": "dependency-of"})],
    );
    let (map, c) = run(&json, map, b"/var/task")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    assert_eq!(c.packages.len(), 4);
    assert!(c.packages.iter().all(|p| p.layer == PackageLayer::Artifact));
    owned_by(
        &map,
        "/var/task/node_modules/express/package.json",
        &["pkg:npm/express@4.19.2"],
    )?;
    owned_by(
        &map,
        "/var/task/node_modules/express/node_modules/debug/package.json",
        &["pkg:npm/debug@2.6.9"],
    )?;
    unowned(&map, "/var/task/node_modules/express/index.js", true)?;
    unowned(
        &map,
        "/var/task/node_modules/express/node_modules/debug/src/index.js",
        true,
    )?;
    unowned(&map, "/var/task/package-lock.json", false)?;
    unowned(&map, "/var/task/index.js", false)?;
    Ok(())
}

#[test]
fn a_declared_only_tree() -> TestResult {
    let map = lambda(&["/var/task/requirements.txt", "/var/task/app.py"]);
    let json = doc(
        vec![
            at(
                pkg(
                    "r",
                    "requests",
                    "2.31.0",
                    "python",
                    "python-package-cataloger",
                    "pkg:pypi/requests@2.31.0",
                ),
                &["/requirements.txt"],
            ),
            at(
                pkg("f", "flask", "", "python", "python-package-cataloger", ""),
                &["/requirements.txt"],
            ),
        ],
        vec![],
        vec![],
    );
    let (map, c) = run(&json, map, b"/var/task")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    assert!(c.packages.iter().all(|p| p.evidence == Evidence::Declared));
    assert!(
        find(&c, "karst:pkg:python/flask@", Evidence::Declared)?
            .purl
            .is_none()
    );
    unowned(&map, "/var/task/requirements.txt", false)?;
    unowned(&map, "/var/task/app.py", false)?;
    Ok(())
}

#[test]
fn rpm_source_packages_come_from_the_source_rpm() -> TestResult {
    let map = image(&[("/var/lib/rpm/Packages", L1)]);
    let rpm = |id: &str, name: &str, source_rpm: &str| {
        with_metadata(
            at(
                pkg(id, name, "2.34-60.el9", "rpm", "rpm-db-cataloger", ""),
                &["/var/lib/rpm/Packages"],
            ),
            json!({"name": name, "sourceRpm": source_rpm}),
        )
    };
    let json = doc(
        vec![
            rpm("a", "glibc-common", "glibc-2.34-60.el9.src.rpm"),
            rpm("b", "glibc", "glibc-2.34-60.el9.src.rpm"),
            rpm("c", "odd", "not-a-source-rpm"),
        ],
        vec![],
        vec![],
    );
    let (_, c) = run(&json, map, b"")?;
    let source = |id: &str| find(&c, id, Evidence::Installed).map(|p| p.source_package.clone());
    assert_eq!(
        source("karst:pkg:rpm/glibc-common@2.34-60.el9")?,
        Some(SourcePackage {
            name: "glibc".into(),
            version: "2.34-60.el9".into()
        })
    );
    assert_eq!(source("karst:pkg:rpm/glibc@2.34-60.el9")?, None);
    assert_eq!(source("karst:pkg:rpm/odd@2.34-60.el9")?, None);
    Ok(())
}

// ---- status --------------------------------------------------------------------------------------

#[test]
fn packages_over_caps_are_left_out_and_the_catalog_is_incomplete() -> TestResult {
    let map = image(&[("/app/package.json", L1)]);
    let json = doc(
        vec![
            pkg(
                "p1",
                &"n".repeat(1025),
                "1",
                "npm",
                "javascript-package-cataloger",
                "",
            ),
            pkg(
                "p2",
                "a",
                &"v".repeat(513),
                "npm",
                "javascript-package-cataloger",
                "",
            ),
            pkg(
                "p3",
                &"é".repeat(400),
                "1",
                "npm",
                "javascript-package-cataloger",
                "",
            ),
            pkg("p4", "ok", "1", "npm", "javascript-lock-cataloger", ""),
        ],
        vec![],
        vec![],
    );
    let (_, c) = run(&json, map, b"")?;
    assert_eq!(c.packages.len(), 1);
    assert_eq!(
        reasons(&c),
        [
            "packages left out: a field or the ID is over its cap: 3",
            "single-claim ownership is off because package records were left out: 1",
        ]
    );
    Ok(())
}

#[test]
fn the_maps_status_bounds_the_catalogs() -> TestResult {
    let json = doc(vec![], vec![], vec![]);
    let mut partial = image(&[("/a", L1)]);
    partial.status = FilesStatus::Partial {
        reason: "a cap was hit".into(),
    };
    let (_, c) = run(&json, partial, b"")?;
    assert_eq!(
        reasons(&c),
        ["the file map is partial, so packages may be missing"]
    );

    let mut unavailable = image(&[]);
    unavailable.status = FilesStatus::Unavailable {
        reason: "fetch failed".into(),
    };
    let (map, c) = run(&json, unavailable, b"")?;
    assert!(!c.status.cataloged() && c.packages.is_empty() && map.files.is_empty());

    let mut unsorted = image(&[("/a", L1), ("/b", L1)]);
    unsorted.files.reverse();
    let c = map_catalog(&read(&json)?, &unsorted, b"");
    assert!(matches!(c.status, CatalogStatus::Failed { .. }));
    Ok(())
}

#[test]
fn detectors_can_add_reasons() -> TestResult {
    let (mut map, mut c) = run(&doc(vec![], vec![], vec![]), image(&[("/a", L1)]), b"")?;
    assert_eq!(c.status, CatalogStatus::Complete);
    c.add_incomplete("a SQLite RPM database");
    c.add_incomplete("a SQLite RPM database");
    c.add_incomplete("");
    c.add_incomplete(&"x".repeat(2000));
    assert_eq!(reasons(&c).len(), 2);
    assert!(reasons(&c).iter().all(|r| r.len() <= 1024));
    apply(&mut map, &mut c);
    let mut failed = c.clone();
    failed.status = CatalogStatus::Failed {
        reason: "syft exited 66".into(),
    };
    failed.add_incomplete("ignored");
    assert!(matches!(failed.status, CatalogStatus::Failed { .. }));
    // A detector's reason never stops the artifact contract accepting the catalog.
    let mut record = ArtifactRecord {
        files: map.files,
        meta: ArtifactMeta {
            packages: c.status.clone(),
            ..ArtifactMeta::default()
        },
        provenance: Vec::new(),
    };
    let mut packages = c.packages;
    check_artifact(&ARTIFACT, &mut record, &mut packages)?;
    Ok(())
}

// ---- further cases ---------------------------------------------------------------------------

impl Retained for u32 {
    fn bytes(&self) -> usize {
        4
    }
}

#[test]
fn records_must_be_objects() {
    for text in [
        r#"{"artifacts":[["p","a","1","npm","javascript-package-cataloger"]]}"#,
        r#"{"artifacts":[{"id":"p","name":"a","version":"1","type":"npm","foundBy":"x","locations":[[""]]}]}"#,
        r#"{"files":[["f",["/a"]]]}"#,
        r#"{"files":[{"id":"f","location":["/a"]}]}"#,
        r#"{"artifactRelationships":[["a","b","contains"]]}"#,
        r#"{"distro":["debian","12"]}"#,
        r#"[[],[],[],null]"#,
    ] {
        assert_eq!(
            parse(text.as_bytes()).err(),
            Some(SyftJsonError::Shape),
            "{text}"
        );
    }
}

#[test]
fn the_parse_budget_stops_keeping_records() -> TestResult {
    let artifacts: Vec<Value> = (0..4)
        .map(|i| {
            at(
                pkg(
                    &format!("p{i}"),
                    &format!("n{i}"),
                    "1",
                    "npm",
                    "javascript-package-cataloger",
                    "",
                ),
                &["/a", "/b"],
            )
        })
        .collect();
    let json = doc(artifacts, vec![], vec![]);
    let text = json.to_string();

    // Room for five locations: two packages fit.
    let budget = Budget {
        bytes: usize::MAX,
        locations: 5,
    };
    let parsed = parse_limited(text.as_bytes(), syftjson::MAX_INPUT_BYTES, budget)?;
    assert!(parsed.over_budget);
    assert_eq!(
        (parsed.artifacts.items.len(), parsed.artifacts.dropped),
        (2, 2)
    );

    // Too few bytes for even one record.
    let budget = Budget {
        bytes: 64,
        locations: usize::MAX,
    };
    let parsed = parse_limited(text.as_bytes(), syftjson::MAX_INPUT_BYTES, budget)?;
    assert!(parsed.over_budget && parsed.artifacts.items.is_empty());

    // Mapped, the catalog says so, and no single claim gives an owner.
    let c = map_catalog(&parsed, &image(&[("/a", L1)]), b"");
    assert!(reasons(&c).contains(&"the parse budget ran out: 1".to_owned()));
    assert!(c.owners.is_empty());

    // Non-`contains` relationships are never kept.
    let parsed = read(&doc(
        vec![],
        vec![],
        vec![
            json!({"parent": "a", "child": "b", "type": "dependency-of"}),
            contains("a", "c"),
        ],
    ))?;
    assert_eq!(parsed.artifact_relationships.items.len(), 1);
    Ok(())
}

#[test]
fn a_fat_jar_with_a_dropped_record_has_no_owner() -> TestResult {
    let map = image(&[("/app/app.jar", L2)]);
    let json = doc(
        vec![
            at(
                pkg(
                    "j1",
                    "app",
                    "1",
                    "java-archive",
                    "java-archive-cataloger",
                    "pkg:maven/g/app@1",
                ),
                &["/app/app.jar"],
            ),
            // A nested package whose name is over its cap: left out, but it claimed the jar too.
            at(
                pkg(
                    "j2",
                    &"n".repeat(1025),
                    "1",
                    "java-archive",
                    "java-archive-cataloger",
                    "",
                ),
                &["/app/app.jar"],
            ),
        ],
        vec![],
        vec![],
    );
    let (map, c) = run(&json, map, b"")?;
    unowned(&map, "/app/app.jar", false)?;
    assert_eq!(
        reasons(&c),
        [
            "packages left out: a field or the ID is over its cap: 1",
            "single-claim ownership is off because package records were left out: 1",
        ]
    );
    // The jar holds its packages, so its layer still stands.
    assert_eq!(
        find(&c, "pkg:maven/g/app@1", Evidence::Installed)?.layer,
        PackageLayer::Layer(L2.into())
    );
    Ok(())
}

#[test]
fn a_distroless_status_d_file_gives_its_package_a_layer() -> TestResult {
    let map = image(&[
        ("/var/lib/dpkg/status.d/base-files", L2),
        ("/var/lib/dpkg/status.d/tzdata", L1),
    ]);
    let json = doc(
        vec![
            at(
                pkg("b", "base-files", "12.4", "deb", "dpkg-db-cataloger", ""),
                &["/var/lib/dpkg/status.d/base-files"],
            ),
            at(
                pkg("t", "tzdata", "2024a", "deb", "dpkg-db-cataloger", ""),
                &["/var/lib/dpkg/status.d/tzdata"],
            ),
        ],
        vec![],
        vec![],
    );
    let (map, c) = run(&json, map, b"")?;
    unowned(&map, "/var/lib/dpkg/status.d/base-files", true)?;
    assert_eq!(
        find(&c, "karst:pkg:deb/base-files@12.4", Evidence::Installed)?.layer,
        PackageLayer::Layer(L2.into())
    );
    assert_eq!(
        find(&c, "karst:pkg:deb/tzdata@2024a", Evidence::Installed)?.layer,
        PackageLayer::Layer(L1.into())
    );
    // Neither contains a file: their file lists were lost.
    assert_eq!(
        reasons(&c),
        ["installed packages whose file list is missing: 2"]
    );
    Ok(())
}

#[test]
fn a_dpkg_package_with_no_files_makes_the_catalog_incomplete() -> TestResult {
    let map = image(&[("/var/lib/dpkg/status", L1), ("/usr/bin/a", L1)]);
    let json = doc(
        vec![
            at(
                pkg("a", "a", "1", "deb", "dpkg-db-cataloger", ""),
                &["/var/lib/dpkg/status"],
            ),
            at(
                pkg("b", "b", "1", "deb", "dpkg-db-cataloger", ""),
                &["/var/lib/dpkg/status"],
            ),
            // A Go module lists no files by design.
            at(
                pkg(
                    "g",
                    "m",
                    "v1",
                    "go-module",
                    "go-module-binary-cataloger",
                    "",
                ),
                &["/usr/bin/a"],
            ),
        ],
        vec![sfile("f", "/usr/bin/a")],
        vec![contains("a", "f")],
    );
    let (_, c) = run(&json, map, b"")?;
    assert_eq!(
        reasons(&c),
        ["installed packages whose file list is missing: 1"]
    );
    Ok(())
}

#[test]
fn owner_text_past_its_budget_is_cut_short() -> TestResult {
    let paths: Vec<String> = (0..10).map(|i| format!("/usr/lib/f{i}.so")).collect();
    let entries: Vec<(&str, &str)> = paths.iter().map(|p| (p.as_str(), L1)).collect();
    let mut map = image(&entries);
    // The most owners a file may have, each with an ID near the purl cap, on every file.
    let long = "a".repeat(1900);
    let purl = |i: usize| format!("pkg:deb/x/{long}{i:02}@1");
    let artifacts = (0..MAX_OWNERS)
        .map(|i| {
            pkg(
                &format!("p{i:02}"),
                &format!("n{i:02}"),
                "1",
                "deb",
                "dpkg-db-cataloger",
                &purl(i),
            )
        })
        .collect();
    let files = (0..paths.len())
        .map(|j| sfile(&format!("f{j}"), &paths[j]))
        .collect();
    let relationships = (0..MAX_OWNERS)
        .flat_map(|i| {
            (0..paths.len()).map(move |j| contains(&format!("p{i:02}"), &format!("f{j}")))
        })
        .collect();
    let mut c = map_catalog(&read(&doc(artifacts, files, relationships))?, &map, b"");
    assert_eq!(c.status, CatalogStatus::Complete);
    assert_eq!(c.owners.len(), paths.len());

    // Room for three files' owner text.
    let per_file = MAX_OWNERS * (purl(0).len() + OWNER_STRING_BYTES);
    super::map::apply_within(&mut map, &mut c, per_file * 3 + 1);
    let owned = map
        .files
        .iter()
        .filter(|f| f.ownership.as_ref().is_some_and(|o| !o.owners.is_empty()))
        .count();
    assert_eq!(owned, 3);
    unowned(&map, "/usr/lib/f9.so", false)?;
    assert_eq!(owners(&map, "/usr/lib/f0.so")?.0.len(), MAX_OWNERS);
    assert_eq!(
        reasons(&c),
        [format!(
            "ownership cut short: owner IDs past {} bytes; owned files left unowned: 7",
            per_file * 3 + 1
        )]
    );
    // The artifact contract accepts what is left.
    let mut record = ArtifactRecord {
        files: map.files,
        meta: ArtifactMeta {
            packages: c.status.clone(),
            ..ArtifactMeta::default()
        },
        provenance: Vec::new(),
    };
    let mut packages = c.packages;
    check_artifact(&ARTIFACT, &mut record, &mut packages)?;
    Ok(())
}

#[test]
fn an_unknown_on_a_jar_stops_its_single_claim_owning_it() -> TestResult {
    let outer = || {
        at(
            pkg(
                "j",
                "app",
                "1",
                "java-archive",
                "java-archive-cataloger",
                "pkg:maven/g/app@1",
            ),
            &["/app/app.jar"],
        )
    };
    // The cataloger kept the outer package but failed on a nested archive: other packages
    // inside the jar may be missing, so the one claimant seen doesn't own it.
    let failed = json!({"id": "f", "location": {"path": "/app/app.jar"},
        "unknowns": ["java-archive-cataloger: failed to process nested archive"]});
    let (map, c) = run(
        &doc(vec![outer()], vec![failed], vec![]),
        image(&[("/app/app.jar", L1)]),
        b"",
    )?;
    unowned(&map, "/app/app.jar", false)?;
    assert_eq!(
        reasons(&c),
        ["unknowns on package-database or installed-metadata paths: 1"]
    );
    // Without the unknown, its single claimant owns it.
    let (map, c) = run(
        &doc(vec![outer()], vec![], vec![]),
        image(&[("/app/app.jar", L1)]),
        b"",
    )?;
    owned_by(&map, "/app/app.jar", &["pkg:maven/g/app@1"])?;
    assert_eq!(c.status, CatalogStatus::Complete);
    Ok(())
}

#[test]
fn a_path_with_a_replacement_character_names_no_file() -> TestResult {
    // The raw bytes Syft would have written as U+FFFD, and a real U+FFFD, side by side.
    let raw = |prefix: &str, ext: &str| {
        let mut path = format!("{prefix}x").into_bytes();
        path.push(0xff);
        path.extend_from_slice(ext.as_bytes());
        path
    };
    let mut files: Vec<FileEntry> = [
        raw("/app/", ".jar"),
        "/app/x\u{fffd}.jar".as_bytes().to_vec(),
        raw("/usr/lib/", ".so"),
        "/usr/lib/x\u{fffd}.so".as_bytes().to_vec(),
    ]
    .into_iter()
    .map(|path| FileEntry {
        path,
        ..entry("/placeholder", FileSource::ImageLayer(L1.into()))
    })
    .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let map = FileMap {
        files,
        status: FilesStatus::Complete,
    };
    let json = doc(
        vec![
            at(
                pkg(
                    "j",
                    "x",
                    "1",
                    "java-archive",
                    "java-archive-cataloger",
                    "pkg:maven/g/x@1",
                ),
                &["/app/x\u{fffd}.jar"],
            ),
            pkg("d", "x", "1", "deb", "dpkg-db-cataloger", ""),
        ],
        vec![sfile("f", "/usr/lib/x\u{fffd}.so")],
        vec![contains("d", "f")],
    );
    let (map, c) = run(&json, map, b"")?;
    assert!(
        map.files
            .iter()
            .all(|f| f.ownership.as_ref().is_some_and(|o| o.owners.is_empty()))
    );
    assert!(paths(find(&c, "pkg:maven/g/x@1", Evidence::Installed)?).is_empty());
    let reasons = reasons(&c);
    for expected in [
        "single-claim ownership is off because package records were left out: 1",
        "files an installed package claims that the file map doesn't hold: 2",
        "paths from Syft that aren't absolute and normalized: 2",
    ] {
        assert!(
            reasons.iter().any(|r| r == expected),
            "{expected}: {reasons:?}"
        );
    }
    Ok(())
}

#[test]
fn a_duplicate_syft_id_makes_its_contains_grant_nothing() -> TestResult {
    let map = image(&[("/usr/bin/a", L1)]);
    let json = doc(
        vec![
            pkg("p", "a", "1", "deb", "dpkg-db-cataloger", ""),
            // Left out for its name, but its ID still makes "p" ambiguous.
            pkg("p", &"n".repeat(1025), "1", "deb", "dpkg-db-cataloger", ""),
        ],
        vec![sfile("f", "/usr/bin/a")],
        vec![contains("p", "f")],
    );
    let (map, c) = run(&json, map, b"")?;
    unowned(&map, "/usr/bin/a", false)?;
    assert!(matches!(c.status, CatalogStatus::Incomplete { .. }));
    Ok(())
}
