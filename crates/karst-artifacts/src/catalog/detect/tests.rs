//! Detector tests on trees written under `<target>/tmp` (the crate's `TestDir`).

use std::path::Path;

use karst_base::artifact::{
    BlobId, CatalogStatus, FileEntry, FileKind, FileSource, FilesStatus, PackageLayer,
    SourcePackage,
};
use karst_base::package::{Ecosystem, Evidence, Origin};
use serde_json::{Value, json};

use super::*;
use crate::catalog::syftjson::{SQLITE_RPM_CATALOGER, SQLITE_RPM_UNKNOWN};
use crate::catalog::{apply, map_catalog, parse};
use crate::test_dir::TestDir;

type R<T> = Result<T, Box<dyn std::error::Error>>;

const UNCLAIMED: &str = "archives no package claims, which may hold unseen packages";

/// Writes each `(path, contents)` under `root` and returns their map (an image's, prefix "").
fn tree(root: &Path, files: &[(&str, &[u8])]) -> R<FileMap> {
    let mut entries = Vec::new();
    for (path, contents) in files {
        let on_disk = root.join(path.trim_start_matches('/'));
        if let Some(parent) = on_disk.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&on_disk, contents)?;
        entries.push(regular(path, contents.len()));
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(FileMap {
        files: entries,
        status: FilesStatus::Complete,
    })
}

fn regular(path: &str, size: usize) -> FileEntry {
    FileEntry {
        path: path.as_bytes().to_vec(),
        kind: FileKind::Regular {
            blob: Some(BlobId::of_contents(path.as_bytes())),
        },
        size: size as u64,
        mode: 0o644,
        source: FileSource::ImageLayer("sha256:1111".to_owned()),
        ownership: None,
    }
}

/// A syft-json document with this distribution ID (`None`: none found), packages and
/// relationships, mapped onto `map`.
fn mapped(
    map: &FileMap,
    distro: Option<&str>,
    artifacts: Value,
    rels: Value,
    files: Value,
) -> R<Cataloged> {
    let distro = distro.map_or(json!({}), |id| json!({"id": id, "versionID": "1"}));
    let doc = json!({
        "artifacts": artifacts,
        "artifactRelationships": rels,
        "files": files,
        "distro": distro,
    });
    Ok(map_catalog(&parse(doc.to_string().as_bytes())?, map, b""))
}

fn plain(map: &FileMap, distro: Option<&str>) -> R<Cataloged> {
    mapped(map, distro, json!([]), json!([]), json!([]))
}

fn reasons(c: &Cataloged) -> Vec<String> {
    c.status.reasons().to_vec()
}

fn padded(magic: &[u8], at: usize) -> Vec<u8> {
    let mut bytes = vec![b'x'; at];
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(b"rest of the file");
    bytes
}

#[test]
fn a_sqlite_rpm_database_is_found_by_its_header_at_rpm_paths_only() -> R<()> {
    let dir = TestDir::new("detect-sqlite")?;
    let header = b"SQLite format 3\0and then pages";
    let map = tree(
        &dir,
        &[
            ("/var/lib/rpm/rpmdb.sqlite", header),
            ("/usr/lib/sysimage/rpm/rpmdb.sqlite", header),
            ("/srv/app/rpmdb.sqlite", header),
            ("/var/lib/rpm/Packages", b"\0\0\0\0 a Berkeley DB"),
        ],
    )?;
    let mut c = plain(&map, Some("rhel"))?;
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    assert_eq!(reasons(&c), [SQLITE_RPM_REASON]);

    // Only an application file with the header: nothing.
    let other = TestDir::new("detect-sqlite-app")?;
    let map = tree(
        &other,
        &[("/srv/app/rpmdb.sqlite", header), ("/srv/app/db", header)],
    )?;
    let mut c = plain(&map, Some("rhel"))?;
    detect(&other, &map, b"", CatalogMode::Image, &mut c);
    assert_eq!(c.status, CatalogStatus::Complete);
    Ok(())
}

#[test]
fn syft_s_sqlite_unknown_and_the_header_give_one_reason() -> R<()> {
    let dir = TestDir::new("detect-sqlite-dedupe")?;
    let map = tree(&dir, &[("/var/lib/rpm/rpmdb.sqlite", b"SQLite format 3\0")])?;
    let unknown = format!(
        "{}{}",
        crate::catalog::syftjson::SQLITE_RPM_CATALOGER,
        crate::catalog::syftjson::SQLITE_RPM_UNKNOWN
    );
    let files = json!([{
        "id": "f1",
        "location": {"path": "/var/lib/rpm/rpmdb.sqlite"},
        "unknowns": [unknown],
    }]);
    let mut c = mapped(&map, Some("rhel"), json!([]), json!([]), files)?;
    assert_eq!(reasons(&c), [SQLITE_RPM_REASON], "the map's own reason");
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    assert_eq!(reasons(&c), [SQLITE_RPM_REASON]);
    Ok(())
}

#[test]
fn the_sqlite_unknown_counts_only_prefixed_and_on_an_rpm_database() -> R<()> {
    use crate::catalog::syftjson::{SQLITE_RPM_CATALOGER, SQLITE_RPM_UNKNOWN};
    let dir = TestDir::new("detect-sqlite-strict")?;
    let map = tree(
        &dir,
        &[
            ("/var/lib/rpm/rpmdb.sqlite", b"not sqlite"),
            ("/srv/app/data.db", b"not sqlite"),
        ],
    )?;
    let prefixed = format!("{SQLITE_RPM_CATALOGER}{SQLITE_RPM_UNKNOWN}");
    let cases = [
        // No prefix: an ordinary unknown on a package database.
        (
            "/var/lib/rpm/rpmdb.sqlite",
            SQLITE_RPM_UNKNOWN.to_owned(),
            "unknowns on package-database or installed-metadata paths: 1",
        ),
        // Prefixed, but not an RPM database: a cataloger's failure.
        (
            "/srv/app/data.db",
            prefixed,
            "files a cataloger failed to read: 1",
        ),
    ];
    for (path, message, want) in cases {
        let files = json!([{"id": "f", "location": {"path": path}, "unknowns": [message]}]);
        let mut c = mapped(&map, Some("rhel"), json!([]), json!([]), files)?;
        detect(&dir, &map, b"", CatalogMode::Image, &mut c);
        assert_eq!(reasons(&c), [want], "{path}");
    }
    Ok(())
}

#[test]
fn upx_packed_elf_files_are_counted() -> R<()> {
    let dir = TestDir::new("detect-upx")?;
    let mut packed = b"\x7fELF\x02\x01\x01".to_vec();
    packed.resize(1000, 0);
    packed.extend_from_slice(b"UPX!");
    let mut late = b"\x7fELF\x02\x01\x01".to_vec();
    late.resize(5000, 0);
    late.extend_from_slice(b"UPX!");
    let map = tree(
        &dir,
        &[
            ("/usr/bin/packed", &packed),
            ("/usr/bin/packed-too", &packed),
            ("/usr/bin/late-marker", &late),
            ("/usr/bin/plain", b"\x7fELF\x02\x01\x01 nothing packed"),
            ("/usr/share/upx.txt", b"UPX! but not an ELF file"),
        ],
    )?;
    let mut c = plain(&map, Some("debian"))?;
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    assert_eq!(
        reasons(&c),
        ["UPX-packed executables, whose packages are unseen: 2"]
    );
    Ok(())
}

#[test]
fn images_without_a_real_distribution_may_hide_os_packages() -> R<()> {
    let dir = TestDir::new("detect-distro")?;
    let map = tree(&dir, &[("/etc/hostname", b"box\n")])?;
    for (distro, mode, want) in [
        (None, CatalogMode::Image, vec![NO_DISTRO_REASON]),
        (Some("busybox"), CatalogMode::Image, vec![BUSYBOX_REASON]),
        (Some("alpine"), CatalogMode::Image, vec![]),
        (None, CatalogMode::Directory, vec![]),
        (Some("busybox"), CatalogMode::Directory, vec![]),
    ] {
        let mut c = plain(&map, distro)?;
        detect(&dir, &map, b"", mode, &mut c);
        assert_eq!(reasons(&c), want, "{distro:?} {mode:?}");
    }
    // An empty ID is no distribution.
    let mut c = plain(&map, Some(""))?;
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    assert_eq!(reasons(&c), [NO_DISTRO_REASON]);
    Ok(())
}

#[test]
fn a_distribution_over_its_caps_is_not_no_distribution() -> R<()> {
    let dir = TestDir::new("detect-distro-caps")?;
    let map = tree(&dir, &[("/etc/hostname", b"box\n")])?;
    let long = |n: usize| "x".repeat(n);
    let cases = [
        // The ID over its cap: a gap from the mapping, not "no distribution".
        (
            json!({"id": long(crate::catalog::syftjson::MAX_NAME + 1), "versionID": "1"}),
            vec![],
        ),
        // busybox whose version is over its cap: still busybox.
        (
            json!({"id": "busybox", "versionID": long(crate::catalog::syftjson::MAX_VERSION + 1)}),
            vec![BUSYBOX_REASON],
        ),
    ];
    for (distro, want) in cases {
        let doc = json!({"artifacts": [], "distro": distro});
        let mut c = map_catalog(&parse(doc.to_string().as_bytes())?, &map, b"");
        assert!(c.distro.is_none());
        assert!(!c.gaps.is_empty());
        detect(&dir, &map, b"", CatalogMode::Image, &mut c);
        assert_eq!(reasons(&c), want);
    }
    Ok(())
}

#[test]
fn archives_past_the_store_s_location_cap_are_still_claimed() -> R<()> {
    let dir = TestDir::new("detect-claimed-cap")?;
    let count = karst_base::artifact::MAX_PACKAGE_LOCATIONS + 10;
    let names: Vec<String> = (0..count).map(|i| format!("/opt/lib/{i:04}.jar")).collect();
    let files: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), b"PK\x03\x04jar".as_slice()))
        .collect();
    let map = tree(&dir, &files)?;
    let locations: Vec<Value> = names.iter().map(|n| json!({"path": n})).collect();
    let artifacts = json!([{"id": "j", "name": "fat", "version": "1", "type": "java-archive",
        "foundBy": "java-archive-cataloger", "purl": "pkg:maven/x/fat@1",
        "locations": locations}]);
    let mut c = mapped(&map, Some("debian"), artifacts, json!([]), json!([]))?;
    let kept = c.packages.first().map_or(0, |p| p.locations.len());
    assert!(kept < count, "the store's cap applied: {kept}");
    assert_eq!(c.claimed.len(), count);
    let before = reasons(&c);
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    let added: Vec<String> = reasons(&c)
        .into_iter()
        .filter(|r| !before.contains(r))
        .collect();
    assert!(added.is_empty(), "{added:?}");
    Ok(())
}

#[test]
fn unclaimed_archives_are_counted_once_per_artifact_without_paths() -> R<()> {
    let dir = TestDir::new("detect-archives")?;
    let tar = padded(b"ustar\x0000", 257);
    let map = tree(
        &dir,
        &[
            ("/srv/a.zip", b"PK\x03\x04zip"),
            ("/srv/b.gz", b"\x1f\x8bgzip"),
            ("/srv/c.xz", b"\xfd7zXZ\x00xz"),
            ("/srv/d.bz2", b"BZh91AY"),
            ("/srv/e.zst", b"\x28\xb5\x2f\xfdzstd"),
            ("/srv/f.7z", b"7z\xbc\xaf\x27\x1c7z"),
            ("/srv/g.tar", &tar),
            ("/srv/not-an-archive", b"plain text"),
            ("/srv/short", b"P"),
            ("/srv/late-tar", &padded(b"ustar", 300)),
            // Claimed: a package's location, and a file a package contains.
            ("/opt/app/lib.jar", b"PK\x03\x04jar"),
            ("/usr/share/man/man1/x.1.gz", b"\x1f\x8bman"),
        ],
    )?;
    let artifacts = json!([
        {"id": "j", "name": "lib", "version": "1", "type": "java-archive",
         "foundBy": "java-archive-cataloger", "purl": "pkg:maven/x/lib@1",
         "locations": [{"path": "/opt/app/lib.jar"}]},
        {"id": "d", "name": "x", "version": "1", "type": "deb",
         "foundBy": "dpkg-db-cataloger", "purl": "pkg:deb/debian/x@1",
         "locations": [], "metadata": {}},
    ]);
    let files = json!([{"id": "m", "location": {"path": "/usr/share/man/man1/x.1.gz"}}]);
    let rels = json!([{"parent": "d", "child": "m", "type": "contains"}]);
    let mut c = mapped(&map, Some("debian"), artifacts, rels, files)?;
    let before = reasons(&c);
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    let added: Vec<String> = reasons(&c)
        .into_iter()
        .filter(|r| !before.contains(r))
        .collect();
    assert_eq!(added, [format!("{UNCLAIMED}: 7")]);
    for reason in reasons(&c) {
        assert!(!reason.contains("/srv"), "{reason}");
    }
    Ok(())
}

#[test]
fn a_lambda_tree_is_read_below_its_prefix() -> R<()> {
    let dir = TestDir::new("detect-prefix")?;
    fs::create_dir_all(dir.join("vendor"))?;
    fs::write(dir.join("vendor/deps.tar.gz"), b"\x1f\x8bgz")?;
    let map = FileMap {
        files: vec![regular("/var/task/vendor/deps.tar.gz", 4)],
        status: FilesStatus::Complete,
    };
    let doc = parse(json!({"artifacts": []}).to_string().as_bytes())?;
    let mut c = map_catalog(&doc, &map, b"/var/task");
    detect(&dir, &map, b"/var/task", CatalogMode::Directory, &mut c);
    assert_eq!(reasons(&c), [format!("{UNCLAIMED}: 1")]);
    Ok(())
}

#[test]
fn symlinks_are_never_followed() -> R<()> {
    let dir = TestDir::new("detect-symlinks")?;
    let outside = TestDir::new("detect-symlinks-outside")?;
    fs::create_dir_all(&*outside)?;
    fs::write(outside.join("secret.gz"), b"\x1f\x8boutside")?;
    let map = tree(&dir, &[("/srv/ok.txt", b"text")])?;
    // The map says regular files; on disk, one is a symlink and one is under a linked directory.
    std::os::unix::fs::symlink(outside.join("secret.gz"), dir.join("srv/file.gz"))?;
    std::os::unix::fs::symlink(&*outside, dir.join("linked"))?;
    let mut map = map;
    map.files.push(regular("/srv/file.gz", 10));
    map.files.push(regular("/linked/secret.gz", 10));
    map.files.push(regular("/missing/file", 10));
    map.files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut c = plain(&map, Some("debian"))?;
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    assert_eq!(
        reasons(&c),
        ["files Karst couldn't read to check for archives and packed executables: 3"]
    );
    Ok(())
}

#[test]
fn a_catalog_that_did_not_run_is_left_alone() -> R<()> {
    let dir = TestDir::new("detect-not-run")?;
    let map = tree(&dir, &[("/srv/a.zip", b"PK\x03\x04")])?;
    let mut c = crate::catalog::Failure::Crashed.cataloged();
    let before = c.clone();
    detect(&dir, &map, b"", CatalogMode::Image, &mut c);
    assert_eq!(c, before);
    Ok(())
}

#[test]
fn paths_and_magic_helpers() {
    assert!(is_rpm_database(b"var/lib/rpm/rpmdb.sqlite"));
    assert!(is_rpm_database(b"usr/lib/sysimage/rpm/Packages.db"));
    assert!(!is_rpm_database(b"rpmdb.sqlite"));
    assert!(!is_rpm_database(b"var/lib/rpm/other"));
    assert_eq!(
        relative(b"/var/task/a", b"/var/task"),
        Some(b"a".as_slice())
    );
    assert_eq!(relative(b"/var/taskx/a", b"/var/task"), None);
    assert_eq!(relative(b"/a/b", b""), Some(b"a/b".as_slice()));
    assert_eq!(relative(b"/var/task", b"/var/task"), None);
    assert!(is_archive(&padded(b"ustar", TAR_MAGIC_AT)));
    assert!(!is_archive(b"PK\x05\x06"));
}

// ---- SQLite RPM databases, read by Karst ---------------------------------------------------------

/// A real database from `tests/fixtures/rpmdb/` (see its README), decompressed.
fn rpmdb(name: &str) -> R<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rpmdb")
        .join(format!("{name}.rpmdb.sqlite.gz"));
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(fs::read(path)?.as_slice()).read_to_end(&mut out)?;
    Ok(out)
}

fn symlink(dir: &Path, map: &mut FileMap, path: &str, target: &str) -> R<()> {
    std::os::unix::fs::symlink(target, dir.join(path.trim_start_matches('/')))?;
    map.files.push(FileEntry {
        kind: FileKind::Symlink {
            target: target.as_bytes().to_vec(),
        },
        ..regular(path, target.len())
    });
    map.files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(())
}

/// Syft's document for an AL2023 tree: its unknown at the database, and these artifacts.
fn al2023_doc(db: &str, artifacts: Value) -> R<crate::catalog::SyftDoc> {
    let unknown = format!("{SQLITE_RPM_CATALOGER}{SQLITE_RPM_UNKNOWN}");
    let doc = json!({
        "artifacts": artifacts,
        "artifactRelationships": [],
        "files": [{"id": "f1", "location": {"path": db}, "unknowns": [unknown]}],
        "distro": {"id": "amzn", "versionID": "2023"},
    });
    Ok(parse(doc.to_string().as_bytes())?)
}

/// The pipeline as `collect` runs it: read the databases, map, detect, apply.
fn catalog(dir: &Path, map: &mut FileMap, mut doc: crate::catalog::SyftDoc) -> Cataloged {
    read_rpm_databases(dir, map, b"", &mut doc);
    let mut c = map_catalog(&doc, map, b"");
    detect(dir, map, b"", CatalogMode::Image, &mut c);
    apply(map, &mut c);
    c
}

fn owners(map: &FileMap, path: &str) -> Vec<String> {
    map.files
        .iter()
        .find(|f| f.path == path.as_bytes())
        .and_then(|f| f.ownership.as_ref())
        .map(|o| o.owners.clone())
        .unwrap_or_default()
}

const GMP: &str = "pkg:rpm/amzn/gmp@6.2.1-2.amzn2023.0.2?arch=x86_64&distro=amzn-2023&epoch=1&\
                   upstream=gmp-6.2.1-2.amzn2023.0.2.src.rpm";

#[test]
fn sqlite_rpm_databases_past_the_cap_are_not_read() -> R<()> {
    // Each database's work is bounded, so their number must be too: past the cap, the rest
    // are a reason, not read.
    let dir = TestDir::new("detect-rpmdb-many")?;
    let db = rpmdb("al2023")?;
    let paths: Vec<String> = (0..=MAX_SQLITE_RPM_DATABASES)
        .map(|i| format!("/c{i:02}/var/lib/rpm/rpmdb.sqlite"))
        .collect();
    let files: Vec<(&str, &[u8])> = paths.iter().map(|p| (p.as_str(), db.as_slice())).collect();
    let mut map = tree(&dir, &files)?;
    let c = catalog(&dir, &mut map, al2023_doc(&paths[0], json!([]))?);
    let why = reasons(&c);
    assert!(
        why.iter()
            .any(|r| r.contains("more SQLite RPM databases than")),
        "{why:?}"
    );
    // The ones within the cap were read.
    assert!(!c.packages.is_empty());
    Ok(())
}

#[test]
fn a_sqlite_rpm_database_is_read_into_the_catalog_as_syft_would() -> R<()> {
    let dir = TestDir::new("detect-rpmdb-al2023")?;
    let db = rpmdb("al2023")?;
    let mut map = tree(
        &dir,
        &[
            ("/var/lib/rpm/rpmdb.sqlite", &db),
            // AL2023's image ships an empty log beside it: no changes held there.
            ("/var/lib/rpm/rpmdb.sqlite-wal", b""),
            ("/usr/bin/bash", b"\x7fELF bash"),
            ("/usr/lib64/libgmp.so.10.4.1", b"\x7fELF gmp"),
        ],
    )?;
    // gmp lists the link and its target; filesystem lists /lib64, a link to a directory.
    symlink(
        &dir,
        &mut map,
        "/usr/lib64/libgmp.so.10",
        "libgmp.so.10.4.1",
    )?;
    symlink(&dir, &mut map, "/lib64", "usr/lib64")?;
    let c = catalog(
        &dir,
        &mut map,
        al2023_doc("/var/lib/rpm/rpmdb.sqlite", json!([]))?,
    );

    assert_eq!(c.packages.len(), 106);
    for p in &c.packages {
        assert_eq!(
            (p.evidence, p.origin, p.found_by.as_str()),
            (Evidence::Installed, Origin::Os, "rpm-db-cataloger"),
            "{}",
            p.name
        );
        assert_eq!(p.ecosystem, Ecosystem::Rpm);
        assert_eq!(p.id, p.purl.clone().unwrap_or_default());
        assert_eq!(
            p.locations
                .iter()
                .map(|l| l.path.as_slice())
                .collect::<Vec<_>>(),
            [b"/var/lib/rpm/rpmdb.sqlite".as_slice()]
        );
    }
    let gmp = c
        .packages
        .iter()
        .find(|p| p.name == "gmp")
        .ok_or("no gmp")?;
    assert_eq!(gmp.id, GMP);
    assert_eq!(gmp.version, "1:6.2.1-2.amzn2023.0.2");
    assert_eq!(
        gmp.source_package,
        Some(SourcePackage {
            name: "gmp".into(),
            version: "6.2.1-2.amzn2023.0.2".into(),
        })
    );
    assert_eq!(gmp.layer, PackageLayer::Layer("sha256:1111".into()));

    // Ownership as Syft gives it: a listed link resolves to its target, which gets the owner;
    // the link itself and a directory get none; the database is package-manager state.
    assert_eq!(owners(&map, "/usr/lib64/libgmp.so.10.4.1"), [GMP]);
    assert!(owners(&map, "/usr/lib64/libgmp.so.10").is_empty());
    assert!(owners(&map, "/lib64").is_empty());
    let bash = owners(&map, "/usr/bin/bash");
    assert_eq!(bash.len(), 1);
    assert!(bash[0].starts_with("pkg:rpm/amzn/bash@"), "{bash:?}");
    assert!(owners(&map, "/var/lib/rpm/rpmdb.sqlite").is_empty());
    let rpm = owners(&map, "/var/lib/rpm/rpmdb.sqlite-wal");
    assert!(
        rpm.len() == 1 && rpm[0].starts_with("pkg:rpm/amzn/rpm@"),
        "{rpm:?}"
    );

    // Read whole: no SQLite reason. Of 106 packages only bash, gmp and rpm contain a file of
    // this small tree; the mapping flags the rest as it would Syft's (basesystem and
    // gpg-pubkey list no files at all).
    assert_eq!(
        reasons(&c),
        ["installed packages whose file list is missing: 103"]
    );
    Ok(())
}

#[test]
fn a_database_with_changes_beside_it_is_refused_whole() -> R<()> {
    let db = rpmdb("al2023")?;
    for (sidecar, contents, why) in [
        (
            "/var/lib/rpm/rpmdb.sqlite-wal",
            b"pending".as_slice(),
            "a write-ahead log beside it isn't empty",
        ),
        (
            "/var/lib/rpm/rpmdb.sqlite-journal",
            b"pending".as_slice(),
            "a rollback journal beside it isn't empty",
        ),
    ] {
        let dir = TestDir::new("detect-rpmdb-wal")?;
        let mut map = tree(
            &dir,
            &[("/var/lib/rpm/rpmdb.sqlite", &db), (sidecar, contents)],
        )?;
        let c = catalog(
            &dir,
            &mut map,
            al2023_doc("/var/lib/rpm/rpmdb.sqlite", json!([]))?,
        );
        assert!(c.packages.is_empty());
        assert_eq!(reasons(&c), [format!("{SQLITE_RPM_REASON} ({why})")]);
    }
    Ok(())
}

#[test]
fn a_hostile_database_is_refused_whole_with_its_reason() -> R<()> {
    let db = rpmdb("al2023")?;
    // Cut short; a b-tree page pointing back at itself (the Packages root is page 2, whose
    // right-most child is at offset 8 of its header); header bytes only.
    let mut looped = db.clone();
    looped[4096 + 8..4096 + 12].copy_from_slice(&2u32.to_be_bytes());
    let cases: [(&[u8], &str); 3] = [
        (
            &db[..db.len() - 4096 + 1],
            "the database's length doesn't match its pages",
        ),
        (&looped, "a page is used twice: a loop or shared pages"),
        (
            b"SQLite format 3\0",
            "the database's length doesn't match its pages",
        ),
    ];
    for (bytes, why) in cases {
        let dir = TestDir::new("detect-rpmdb-hostile")?;
        let mut map = tree(&dir, &[("/usr/lib/sysimage/rpm/rpmdb.sqlite", bytes)])?;
        let doc = al2023_doc("/usr/lib/sysimage/rpm/rpmdb.sqlite", json!([]))?;
        let c = catalog(&dir, &mut map, doc);
        assert!(c.packages.is_empty());
        assert_eq!(reasons(&c), [format!("{SQLITE_RPM_REASON} ({why})")]);
    }
    Ok(())
}

#[test]
fn a_database_syft_reported_is_not_read_again() -> R<()> {
    let dir = TestDir::new("detect-rpmdb-syft")?;
    let db = rpmdb("al2023")?;
    let mut map = tree(&dir, &[("/var/lib/rpm/rpmdb.sqlite", &db)])?;
    let syft = json!([{"id": "s1", "name": "bash", "version": "5.2-1", "type": "rpm",
        "foundBy": "rpm-db-cataloger", "purl": "pkg:rpm/amzn/bash@5.2-1",
        "locations": [{"path": "/var/lib/rpm/rpmdb.sqlite"}]}]);
    let doc = parse(
        json!({"artifacts": syft, "distro": {"id": "amzn", "versionID": "2023"}})
            .to_string()
            .as_bytes(),
    )?;
    let c = catalog(&dir, &mut map, doc);
    assert_eq!(
        c.packages.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["pkg:rpm/amzn/bash@5.2-1"]
    );
    assert!(reasons(&c).contains(&SQLITE_RPM_SYFT_REASON.to_owned()));
    Ok(())
}

#[test]
fn a_database_where_syft_doesn_t_look_is_not_read() -> R<()> {
    let dir = TestDir::new("detect-rpmdb-elsewhere")?;
    let db = rpmdb("al2023")?;
    let mut map = tree(&dir, &[("/opt/vendor/rpm/rpmdb.sqlite", &db)])?;
    let c = catalog(&dir, &mut map, plain_doc()?);
    assert!(c.packages.is_empty());
    assert_eq!(reasons(&c), [SQLITE_RPM_ELSEWHERE_REASON]);
    Ok(())
}

#[test]
fn a_database_reached_through_a_symlinked_directory_is_not_read() -> R<()> {
    let dir = TestDir::new("detect-rpmdb-symlink")?;
    let outside = TestDir::new("detect-rpmdb-symlink-outside")?;
    fs::create_dir_all(outside.join("rpm"))?;
    fs::write(outside.join("rpm/rpmdb.sqlite"), rpmdb("al2023")?)?;
    fs::create_dir_all(dir.join("var/lib"))?;
    std::os::unix::fs::symlink(outside.join("rpm"), dir.join("var/lib/rpm"))?;
    // The map says a regular file; on disk, its directory is a link out of the tree.
    let mut map = FileMap {
        files: vec![regular("/var/lib/rpm/rpmdb.sqlite", 10)],
        status: FilesStatus::Complete,
    };
    let c = catalog(&dir, &mut map, plain_doc()?);
    assert!(c.packages.is_empty());
    assert_eq!(
        reasons(&c),
        ["files Karst couldn't read to check for archives and packed executables: 1"]
    );
    Ok(())
}

fn plain_doc() -> R<crate::catalog::SyftDoc> {
    let doc = json!({"artifacts": [], "distro": {"id": "amzn", "versionID": "2023"}});
    Ok(parse(doc.to_string().as_bytes())?)
}

#[test]
fn syft_s_rpm_paths() {
    for path in [
        "var/lib/rpm/rpmdb.sqlite",
        "usr/lib/sysimage/rpm/Packages.db",
        "usr/share/rpm/Packages",
        "srv/chroot/var/lib/rpm/rpmdb.sqlite",
    ] {
        assert!(is_syft_rpm_database(path.as_bytes()), "{path}");
    }
    for path in [
        "rpmdb.sqlite",
        "rpm/rpmdb.sqlite",
        "opt/rpm/rpmdb.sqlite",
        "xvar/lib/rpm/rpmdb.sqlite",
        "var/lib/rpm/other",
        "var/lib/rpm/sub/rpmdb.sqlite",
    ] {
        assert!(!is_syft_rpm_database(path.as_bytes()), "{path}");
    }
}

#[test]
fn many_databases_drop_their_unknowns_in_one_pass() -> R<()> {
    // 3,000 header-only databases at distinct paths Syft's cataloger reads, each with Syft's
    // unknown: every unknown is dropped in one pass at the end, matched by map index (the old
    // per-database scan of every files[] record was quadratic in this), and each database is
    // refused on its own.
    let dir = TestDir::new("detect-rpmdb-many")?;
    let count = 3000;
    let paths: Vec<String> = (0..count)
        .map(|i| format!("/srv/c{i}/var/lib/rpm/rpmdb.sqlite"))
        .collect();
    let header = b"SQLite format 3\0".as_slice();
    let entries: Vec<(&str, &[u8])> = paths.iter().map(|p| (p.as_str(), header)).collect();
    let map = tree(&dir, &entries)?;
    let unknown = format!("{SQLITE_RPM_CATALOGER}{SQLITE_RPM_UNKNOWN}");
    let files: Vec<Value> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| json!({"id": format!("f{i}"), "location": {"path": p}, "unknowns": [&unknown]}))
        .collect();
    let mut doc = parse(
        json!({"artifacts": [], "files": files})
            .to_string()
            .as_bytes(),
    )?;
    read_rpm_databases(&dir, &map, b"", &mut doc);
    assert_eq!(doc.sqlite_rpm.handled.len(), count);
    // The ones read lose Syft's unknown; the ones past the cap keep it.
    let kept = doc
        .files
        .items
        .iter()
        .filter(|f| f.unknowns != Unknowns::None)
        .count();
    assert_eq!(kept, count - MAX_SQLITE_RPM_DATABASES);
    // The same reason thousands of times is kept once: the reader's reasons are distinct and
    // capped. Past the first MAX_SQLITE_RPM_DATABASES, the rest aren't read: one more reason.
    assert_eq!(doc.sqlite_rpm.reasons.len(), 2);
    let c = map_catalog(&doc, &map, b"");
    // One reason for each kind: the store's reasons are deduplicated. Syft's own unknowns at
    // the unread ones give the plain reason.
    let mut expected = [
        SQLITE_RPM_REASON.to_owned(),
        format!("{SQLITE_RPM_REASON} (the database's length doesn't match its pages)"),
        format!(
            "{SQLITE_RPM_REASON} (more SQLite RPM databases than the \
             {MAX_SQLITE_RPM_DATABASES} read in one tree)"
        ),
    ];
    let mut got = reasons(&c);
    got.sort();
    expected.sort();
    assert_eq!(got, expected);
    Ok(())
}
