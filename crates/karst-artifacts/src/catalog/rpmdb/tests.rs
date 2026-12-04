//! The reader on real databases (`tests/fixtures/rpmdb/`, whose README gives their sources and how the
//! expected values were made), Syft's purl cases, and symlink resolution over a file map.

#![allow(clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;

use karst_base::artifact::{BlobId, FileSource, FilesStatus};
use serde_json::{Value, json};

use super::header::{PackageInfo, PathBudget};
use super::*;
use crate::catalog::{map_catalog, parse};
use crate::extract::FileMap;

type R<T> = Result<T, Box<dyn std::error::Error>>;

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rpmdb")
}

/// A fixture database, decompressed.
fn database(name: &str) -> R<Vec<u8>> {
    let gz = std::fs::read(data_dir().join(format!("{name}.rpmdb.sqlite.gz")))?;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(gz.as_slice()).read_to_end(&mut out)?;
    Ok(out)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// One row's header, copied out of the blob it borrows from.
struct Row {
    name: Vec<u8>,
    version: Vec<u8>,
    release: Vec<u8>,
    epoch: Option<i32>,
    arch: Vec<u8>,
    source_rpm: Vec<u8>,
    license: Vec<u8>,
    vendor: Vec<u8>,
    size: i32,
    /// Its distinct file paths; `None` for an invalid file list.
    files: Option<BTreeSet<String>>,
}

/// Every row's header, through the two readers directly.
fn headers(bytes: &[u8]) -> R<Vec<Row>> {
    let mut out = Vec::new();
    let mut budget = PathBudget::default();
    sqlite::read_packages(bytes, |blob| -> Result<(), ReadError> {
        let p = header::parse(blob)?;
        let files = match p.file_names(&mut budget)? {
            FileList::Paths(paths) => Some(paths.iter().map(|p| text(p)).collect()),
            FileList::Invalid => None,
        };
        out.push(Row {
            name: p.name.to_vec(),
            version: p.version.to_vec(),
            release: p.release.to_vec(),
            epoch: p.epoch,
            arch: p.arch.to_vec(),
            source_rpm: p.source_rpm.to_vec(),
            license: p.license.to_vec(),
            vendor: p.vendor.to_vec(),
            size: p.size,
            files,
        });
        Ok(())
    })?;
    Ok(out)
}

fn unique_paths(p: &Row) -> R<BTreeSet<String>> {
    p.files
        .clone()
        .ok_or_else(|| format!("{}: invalid file list", text(&p.name)).into())
}

#[test]
fn real_databases_match_their_expected_packages() -> R<()> {
    for (name, rows) in [
        ("fedora35", 138),
        ("rockylinux-9", 142),
        ("cbl-mariner-2.0", 129),
        ("al2023", 106),
    ] {
        let got = headers(&database(name)?)?;
        let expected: Value = serde_json::from_slice(&std::fs::read(
            data_dir().join(format!("{name}.expected.json")),
        )?)?;
        let want = expected["packages"].as_array().ok_or("no packages")?;
        assert_eq!(got.len(), rows, "{name}");
        assert_eq!(want.len(), rows, "{name}");
        for (i, (p, w)) in got.iter().zip(want).enumerate() {
            let at = format!("{name} row {i}");
            assert_eq!(text(&p.name), w["name"], "{at}");
            assert_eq!(text(&p.version), w["version"], "{at}");
            assert_eq!(text(&p.release), w["release"], "{at}");
            assert_eq!(p.epoch.map(i64::from), w["epoch"].as_i64(), "{at}");
            assert_eq!(text(&p.arch), w["arch"], "{at}");
            assert_eq!(text(&p.source_rpm), w["sourceRpm"], "{at}");
            assert_eq!(Some(i64::from(p.size)), w["size"].as_i64(), "{at}");
            assert_eq!(text(&p.license), w["license"], "{at}");
            assert_eq!(text(&p.vendor), w["vendor"], "{at}");
            let files = unique_paths(p)?.len() as u64;
            assert_eq!(Some(files), w["files"].as_u64(), "{at}");
        }
    }
    Ok(())
}

#[test]
fn go_rpmdb_s_own_file_lists_match() -> R<()> {
    // go-rpmdb v0.2.2 `pkg/rpmdb_testcase_test.go`: `Rockylinux9HostnameFileNames` and
    // `Mariner2CurlInstalledFileNames` (MIT).
    let hostname = [
        "/usr/bin/dnsdomainname",
        "/usr/bin/domainname",
        "/usr/bin/hostname",
        "/usr/bin/nisdomainname",
        "/usr/bin/ypdomainname",
        "/usr/lib/.build-id",
        "/usr/lib/.build-id/32",
        "/usr/lib/.build-id/32/2d92d5e3853c3ef53bcbdee3666eff79eeca92",
        "/usr/lib/systemd/system/nis-domainname.service",
        "/usr/libexec/hostname",
        "/usr/libexec/hostname/nis-domainname",
        "/usr/share/doc/hostname",
        "/usr/share/doc/hostname/COPYRIGHT",
        "/usr/share/licenses/hostname",
        "/usr/share/licenses/hostname/gpl-2.0.txt",
        "/usr/share/man/man1/dnsdomainname.1.gz",
        "/usr/share/man/man1/domainname.1.gz",
        "/usr/share/man/man1/hostname.1.gz",
        "/usr/share/man/man1/nisdomainname.1.gz",
        "/usr/share/man/man1/ypdomainname.1.gz",
    ];
    let curl = [
        "/usr/bin/curl",
        "/usr/bin/curl-config",
        "/usr/share/licenses/curl",
        "/usr/share/licenses/curl/COPYING",
        "/usr/share/man/man1/curl-config.1.gz",
        "/usr/share/man/man1/curl.1.gz",
    ];
    for (db, package, want) in [
        ("rockylinux-9", "hostname", hostname.as_slice()),
        ("cbl-mariner-2.0", "curl", curl.as_slice()),
    ] {
        let all = headers(&database(db)?)?;
        let p = all
            .iter()
            .find(|p| p.name == package.as_bytes())
            .ok_or("package not found")?;
        let got: Vec<String> = unique_paths(p)?.into_iter().collect();
        assert_eq!(got, want, "{db} {package}");
    }
    // `TestRpmDB_Package`'s CBL-Mariner curl entry, the fields Karst keeps.
    let all = headers(&database("cbl-mariner-2.0")?)?;
    let curl = all.iter().find(|p| p.name == b"curl").ok_or("no curl")?;
    assert_eq!(
        (
            text(&curl.version),
            text(&curl.release),
            text(&curl.arch),
            curl.size
        ),
        ("7.76.0".into(), "6.cm2".into(), "x86_64".into(), 326_023)
    );
    assert_eq!(curl.source_rpm, b"curl-7.76.0-6.cm2.src.rpm");
    assert_eq!(curl.license, b"MIT");
    assert_eq!(curl.vendor, b"Microsoft Corporation");
    Ok(())
}

#[test]
fn a_database_reads_into_syft_s_packages() -> R<()> {
    let release = Release {
        id: "amzn".into(),
        version_id: "2023".into(),
        build_id: String::new(),
    };
    let db = read_database(
        database("al2023")?.as_slice(),
        Some(&release),
        MAX_DATABASE_KEPT_BYTES,
        |_| Ok(None),
    )?;
    assert_eq!(db.packages.len(), 106);
    assert_eq!(
        (db.no_name, db.invalid_file_lists, db.relative_paths),
        (0, 0, 0)
    );
    let find = |name: &str| db.packages.iter().find(|p| p.name.get() == Some(name));
    // Purls by hand from Syft's `packageURL` and packageurl-go's `ToString`.
    let gmp = find("gmp").ok_or("no gmp")?;
    assert_eq!(gmp.version.get(), Some("1:6.2.1-2.amzn2023.0.2"));
    assert_eq!(
        gmp.purl.get(),
        Some(
            "pkg:rpm/amzn/gmp@6.2.1-2.amzn2023.0.2?arch=x86_64&distro=amzn-2023&epoch=1&\
             upstream=gmp-6.2.1-2.amzn2023.0.2.src.rpm"
        )
    );
    assert_eq!(
        gmp.source_rpm.get(),
        Some("gmp-6.2.1-2.amzn2023.0.2.src.rpm")
    );
    let key = find("gpg-pubkey").ok_or("no gpg-pubkey")?;
    assert_eq!(key.version.get(), Some("d832c631-6515c85e"));
    assert_eq!(
        key.purl.get(),
        Some("pkg:rpm/amzn/gpg-pubkey@d832c631-6515c85e?distro=amzn-2023")
    );
    assert_eq!(key.source_rpm.get(), Some(""));
    // Rows in rowid order: the first is the first row Python's sqlite3 gives.
    assert_eq!(
        db.packages.first().and_then(|p| p.name.get()),
        Some("python3-setuptools-wheel")
    );
    Ok(())
}

#[test]
fn every_truncation_of_a_real_database_fails_whole() -> R<()> {
    // Every page boundary and a few bytes past each, of the smallest fixture: never a panic,
    // never rows from part of a file.
    let bytes = database("al2023")?;
    for cut in (0..bytes.len())
        .step_by(4096)
        .flat_map(|p| [p, p + 1, p + 100])
    {
        let cut = cut.min(bytes.len() - 1);
        let got = read_database(&bytes[..cut], None, MAX_DATABASE_KEPT_BYTES, |_| Ok(None));
        assert!(got.is_err(), "cut at {cut}");
    }
    Ok(())
}

#[test]
fn syft_s_purl_cases() {
    // Syft v1.55.0, `syft/pkg/cataloger/redhat/package_test.go` (`Test_packageURL`) and
    // `parse_rpm_db_test.go` (the `dive` package), Apache-2.0.
    let release = |id: &str, version: &str| Release {
        id: id.into(),
        version_id: version.into(),
        build_id: String::new(),
    };
    fn info<'a>(arch: &'a str, epoch: Option<i32>, srpm: &'a str) -> PackageInfo<'a> {
        PackageInfo {
            name: b"p",
            version: b"v",
            release: b"r",
            arch: arch.as_bytes(),
            epoch,
            source_rpm: srpm.as_bytes(),
            ..PackageInfo::default()
        }
    }
    let cases = [
        (
            info("", None, ""),
            Some(release("rhel", "8.4")),
            "pkg:rpm/redhat/p@v-r?distro=rhel-8.4",
        ),
        (
            info("a", Some(1), ""),
            Some(release("centos", "7")),
            "pkg:rpm/centos/p@v-r?arch=a&distro=centos-7&epoch=1",
        ),
        (info("", None, ""), None, "pkg:rpm/p@v-r"),
        (
            info("", None, ""),
            Some(release("hummingbird", "1.0")),
            "pkg:rpm/redhat/p@v-r?distro=hummingbird-1.0",
        ),
        (
            info("", None, "sourcerpm"),
            Some(release("rhel", "8.4")),
            "pkg:rpm/redhat/p@v-r?distro=rhel-8.4&upstream=sourcerpm",
        ),
    ];
    for (p, r, want) in cases {
        assert_eq!(purl(&p, r.as_ref()), want);
    }
    let dive = PackageInfo {
        name: b"dive",
        version: b"0.9.2",
        release: b"1",
        arch: b"x86_64",
        source_rpm: b"dive-0.9.2-1.src.rpm",
        ..PackageInfo::default()
    };
    assert_eq!(
        purl(&dive, None),
        "pkg:rpm/dive@0.9.2-1?arch=x86_64&upstream=dive-0.9.2-1.src.rpm"
    );
    // A build ID stands in for a missing version ID; opensuse* reads `opensuse`; anything
    // outside packageurl-go's unreserved set is percent-encoded, a space as %20.
    let odd = PackageInfo {
        name: b"a b+c\xff",
        version: b"1~2",
        release: b"r/1",
        epoch: Some(-1),
        ..PackageInfo::default()
    };
    let build = Release {
        id: "opensuse-leap".into(),
        version_id: String::new(),
        build_id: "b1".into(),
    };
    assert_eq!(
        purl(&odd, Some(&build)),
        "pkg:rpm/opensuse/a%20b%2Bc%FF@1~2-r%2F1?distro=opensuse-leap-b1&epoch=-1"
    );
    assert_eq!(el_version(Some(0), b"1", b"2"), b"0:1-2");
    assert_eq!(el_version(None, b"1", b"2"), b"1-2");
}

#[test]
fn text_that_isn_t_utf8_reads_as_go_writes_it() {
    assert_eq!(go_lossy(b"plain"), "plain");
    assert_eq!(go_lossy("é✓".as_bytes()), "é✓");
    assert_eq!(go_lossy(b"a\xffb"), "a\u{FFFD}b");
    // A truncated 4-byte sequence: one U+FFFD a byte, as Go's encoder writes.
    assert_eq!(go_lossy(b"\xf0\x9f\x98x"), "\u{FFFD}\u{FFFD}\u{FFFD}x");
}

fn entry(path: &str, kind: FileKind) -> FileEntry {
    FileEntry {
        path: path.as_bytes().to_vec(),
        kind,
        size: 1,
        mode: 0o644,
        source: FileSource::ImageLayer("sha256:1111".into()),
        ownership: None,
    }
}

fn regular(path: &str) -> FileEntry {
    entry(
        path,
        FileKind::Regular {
            blob: Some(BlobId::of_contents(path.as_bytes())),
        },
    )
}

fn link(path: &str, target: &str) -> FileEntry {
    entry(
        path,
        FileKind::Symlink {
            target: target.as_bytes().to_vec(),
        },
    )
}

fn tree(prefix: &str) -> Vec<FileEntry> {
    let p = |path: &str| format!("{prefix}{path}");
    let mut files = vec![
        link(&p("/bin"), "usr/bin"),
        link(&p("/lib64"), "/usr/lib64"),
        regular(&p("/usr/bin/bash")),
        link(&p("/usr/bin/sh"), "bash"),
        link(&p("/usr/bin/up"), "../../usr/./bin/bash"),
        link(&p("/usr/bin/escape"), "../../../../usr/bin/bash"),
        link(&p("/usr/bin/libdir"), "../lib64"),
        regular(&p("/usr/lib64/libc.so.6")),
        link(&p("/usr/lib64/libc.so"), "libc.so.6"),
        regular(&p("/etc/passwd")),
        link(&p("/loop/a"), "b"),
        link(&p("/loop/b"), "a"),
        link(&p("/dangling"), "/nowhere"),
        link(&p("/empty"), ""),
    ];
    // A chain of links: /chain/0 -> 1 -> ... -> 101 -> /usr/bin/bash.
    for i in 0..=101 {
        files.push(link(&p(&format!("/chain/{i}")), &format!("{}", i + 1)));
    }
    files.push(link(&p("/chain/102"), "/usr/bin/bash"));
    files.sort_by(|a, b| a.path.cmp(&b.path));
    files
}

#[test]
fn listed_paths_follow_symlinks_as_stereoscope_does() {
    for prefix in ["", "/var/task"] {
        let files = tree(prefix);
        let mut resolver = Resolver::new(&files, prefix.as_bytes());
        let at = |path: &str| {
            let full = format!("{prefix}{path}");
            files.iter().position(|f| f.path == full.as_bytes())
        };
        let bash = at("/usr/bin/bash");
        let libc = at("/usr/lib64/libc.so.6");
        let cases = [
            ("/usr/bin/bash", bash),
            ("/bin/bash", bash),
            ("/usr/bin/sh", bash),
            ("/bin/sh", bash),
            ("/usr/bin/up", bash),
            // `..` past the root stays at the root: links are rooted at the tree.
            ("/usr/bin/escape", bash),
            ("/lib64/libc.so.6", libc),
            ("/lib64/libc.so", libc),
            ("/usr/bin/libdir/libc.so.6", libc),
            ("/etc/passwd", at("/etc/passwd")),
            // A link with nothing to follow is itself.
            ("/empty", at("/empty")),
            // Directories, missing paths, a file used as a directory, loops, dangling links.
            ("/usr/bin", None),
            ("/bin", None),
            ("/usr/bin/libdir", None),
            ("/", None),
            ("/missing", None),
            ("/usr/bin/missing", None),
            ("/etc/passwd/x", None),
            ("/etc/passwd/x/y", None),
            ("/loop/a", None),
            ("/loop/a/b", None),
            ("/dangling", None),
            // 100 links followed (/chain/3 to 102, then bash), but not 101.
            ("/chain/3", bash),
            ("/chain/2", None),
        ];
        // Twice: the second time from the directory cache, with the same answers.
        for _ in 0..2 {
            for (path, want) in cases {
                assert_eq!(
                    resolver.resolve(path.as_bytes()),
                    Ok(want),
                    "{prefix} {path}"
                );
            }
        }
    }
}

#[test]
fn a_directory_is_resolved_once_and_each_file_costs_one_lookup() -> R<()> {
    // 1,000 files in a directory 50 components deep, reached through a link at the top.
    let deep: String = (0..50).map(|i| format!("/d{i}")).collect();
    let mut files = vec![link("/top", &format!("real{deep}"))];
    for i in 0..1000 {
        files.push(regular(&format!("/real{deep}/f{i}")));
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut resolver = Resolver::new(&files, b"");
    let before = resolver.work_left();
    for i in 0..1000 {
        let found = resolver.resolve(format!("/top/f{i}").as_bytes())?;
        assert!(found.is_some(), "f{i}");
    }
    let used = before - resolver.work_left();
    // The walk of the directory once (a few KB), then about two path lengths a file; without
    // the cache each file would walk all 50 components again (about 100 KB a file).
    let path = format!("/real{deep}/f999").len() as u64;
    assert!(used < 20_000 + 1000 * 4 * path, "{used}");
    Ok(())
}

#[test]
fn resolving_has_a_work_budget_that_fails_the_database() {
    // A link to itself, and many files listed under it: each directory walks the loop up to
    // the link cap. Past the budget, an error, not a shorter answer.
    let files = vec![link("/l", "l"), regular("/x")];
    let mut resolver = Resolver::with_work(&files, b"", 50_000);
    let mut outcome = Ok(None);
    for i in 0..1000 {
        outcome = resolver.resolve(format!("/l/d{i}/f").as_bytes());
        if outcome.is_err() {
            break;
        }
    }
    assert_eq!(outcome, Err(ReadError::ResolveWork));
    // With the default budget, one such path is just not found.
    let mut resolver = Resolver::new(&files, b"");
    assert_eq!(resolver.resolve(b"/l/d/f"), Ok(None));
    assert!(MAX_RESOLVE_WORK - resolver.work_left() < 100_000);
}

#[test]
fn a_build_id_over_its_cap_matters_only_without_a_version_id() {
    let over = || Some(Bounded::Over);
    let doc = |version: Option<Bounded<{ crate::catalog::syftjson::MAX_VERSION }>>| DistroDoc {
        id: Some(Bounded::of("fedora")),
        version_id: version,
        build_id: over(),
    };
    let release = Release::from_doc(Some(&doc(Some(Bounded::of("40")))));
    assert_eq!(
        release,
        Ok(Some(Release {
            id: "fedora".into(),
            version_id: "40".into(),
            build_id: String::new(),
        }))
    );
    assert_eq!(Release::from_doc(Some(&doc(None))), Err(ReadError::Distro));
    assert_eq!(
        Release::from_doc(Some(&doc(Some(Bounded::of(""))))),
        Err(ReadError::Distro)
    );
    assert_eq!(
        Release::from_doc(Some(&doc(over()))),
        Err(ReadError::Distro)
    );
}

#[test]
fn ownership_is_exact_for_names_that_aren_t_utf8() -> R<()> {
    // Two files whose names differ only in bytes that aren't UTF-8: Syft's text for both is
    // the same, so only the map index can tell which one the package owns.
    let mut files = vec![
        regular("/var/lib/rpm/rpmdb.sqlite"),
        entry_bytes(b"/usr/bin/a\xff"),
        entry_bytes(b"/usr/bin/a\xfe"),
    ];
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let owned = files
        .iter()
        .position(|f| f.path == b"/usr/bin/a\xff")
        .ok_or("not in the map")?;
    let db = Database {
        packages: vec![RpmPackage {
            name: Bounded::of("a"),
            version: Bounded::of("1-1"),
            purl: Bounded::of("pkg:rpm/a@1-1"),
            source_rpm: Bounded::of(""),
            contains: [owned].into_iter().collect(),
        }],
        ..Database::default()
    };
    let mut doc = parse(json!({"artifacts": []}).to_string().as_bytes())?;
    add_to_doc(
        &mut doc,
        &db,
        "/var/lib/rpm/rpmdb.sqlite",
        0,
        &files,
        b"",
        &mut HashSet::new(),
    )?;
    let map = FileMap {
        files,
        status: FilesStatus::Complete,
    };
    let c = map_catalog(&doc, &map, b"");
    assert_eq!(
        c.owners.get(b"/usr/bin/a\xff".as_slice()),
        Some(&vec![0u32])
    );
    assert_eq!(c.owners.get(b"/usr/bin/a\xfe".as_slice()), None);
    assert!(!c.status.reasons().iter().any(|r| r.contains("normalized")));
    Ok(())
}

fn entry_bytes(path: &[u8]) -> FileEntry {
    FileEntry {
        path: path.to_vec(),
        ..regular("/placeholder")
    }
}

#[test]
fn records_go_into_the_document_once_per_file_and_within_its_caps() -> R<()> {
    let files = tree("");
    let at = |path: &str| {
        files
            .iter()
            .position(|f| f.path == path.as_bytes())
            .ok_or("not in the tree")
    };
    let (bash, passwd) = (at("/usr/bin/bash")?, at("/etc/passwd")?);
    let package = |name: &str, contains: &[usize]| RpmPackage {
        name: Bounded::of(name),
        version: Bounded::of("1-1"),
        purl: Bounded::of(&format!("pkg:rpm/{name}@1-1")),
        source_rpm: Bounded::of(&format!("{name}-1-1.src.rpm")),
        contains: contains.iter().copied().collect(),
    };
    let db = Database {
        packages: vec![package("a", &[bash, passwd]), package("b", &[passwd])],
        ..Database::default()
    };
    let mut doc = SyftDoc::default();
    let mut added = HashSet::new();
    add_to_doc(
        &mut doc,
        &db,
        "/var/lib/rpm/rpmdb.sqlite",
        0,
        &files,
        b"",
        &mut added,
    )?;
    assert_eq!(doc.artifacts.items.len(), 2);
    let a = &doc.artifacts.items[0];
    assert_eq!(a.id.get(), Some("karst-rpmdb-0-0"));
    assert_eq!(a.kind.get(), Some("rpm"));
    assert_eq!(a.found_by.get(), Some(RPM_DB_CATALOGER));
    assert_eq!(a.purl.as_ref().and_then(|p| p.get()), Some("pkg:rpm/a@1-1"));
    assert_eq!(
        a.locations.items.first().and_then(|l| l.path.get()),
        Some("/var/lib/rpm/rpmdb.sqlite")
    );
    assert_eq!(
        a.metadata.0.source_rpm.0.as_ref().and_then(|s| s.get()),
        Some("a-1-1.src.rpm")
    );
    // /etc/passwd is shared: one files[] entry, a relationship from each package.
    let paths: Vec<_> = doc
        .files
        .items
        .iter()
        .filter_map(|f| f.location.path.get())
        .collect();
    assert_eq!(paths, ["/etc/passwd", "/usr/bin/bash"]);
    let rels: Vec<_> = doc
        .artifact_relationships
        .items
        .iter()
        .map(|r| (r.parent.get(), r.child.get(), r.kind.get()))
        .collect();
    let file = |at: usize| format!("karst-rpmdb-f{at}");
    let (fb, fp) = (file(bash), file(passwd));
    assert_eq!(
        rels,
        [
            (Some("karst-rpmdb-0-0"), Some(fp.as_str()), Some("contains")),
            (Some("karst-rpmdb-0-0"), Some(fb.as_str()), Some("contains")),
            (Some("karst-rpmdb-0-1"), Some(fp.as_str()), Some("contains")),
        ]
    );

    // Past a cap, records are counted as dropped, as the parser counts Syft's.
    let mut capped: Capped<u8, 4> = Capped::default();
    for i in 0..3 {
        push_capped(&mut capped, 2, i);
    }
    assert_eq!((capped.items, capped.dropped), (vec![0, 1], 1));
    Ok(())
}

#[test]
fn karst_s_records_are_charged_to_the_document_s_retained_budget() -> R<()> {
    use crate::catalog::syftjson::{Budget, MAX_RETAINED_BYTES, parse_limited};
    let files = tree("");
    let bash = files
        .iter()
        .position(|f| f.path == b"/usr/bin/bash")
        .ok_or("no bash")?;
    let package = |name: &str| RpmPackage {
        name: Bounded::of(name),
        version: Bounded::of("1-1"),
        purl: Bounded::of(&format!("pkg:rpm/{name}@1-1")),
        source_rpm: Bounded::of(""),
        contains: [bash].into_iter().collect(),
    };
    let db = Database {
        packages: vec![package("a"), package("b")],
        ..Database::default()
    };
    // A long database path: each artifact keeps its own copy, and is charged for it.
    let db_path = format!("/{}/var/lib/rpm/rpmdb.sqlite", "x".repeat(3900));
    let add = |doc: &mut SyftDoc, added: &mut HashSet<usize>| {
        add_to_doc(doc, &db, &db_path, 0, &files, b"", added)
    };

    // What the two packages, their file and two relationships cost.
    let mut full = SyftDoc::default();
    add(&mut full, &mut HashSet::new())?;
    let cost = Budget::DEFAULT.bytes - full.retained_left.bytes;
    assert!(cost > 2 * 3900, "{cost}");
    assert_eq!(Budget::DEFAULT.locations - full.retained_left.locations, 2);

    // A byte short, or a location short: nothing is added, nothing is charged.
    for short in [
        Budget {
            bytes: cost - 1,
            locations: 2,
        },
        Budget {
            bytes: cost,
            locations: 1,
        },
    ] {
        let mut doc = SyftDoc {
            retained_left: short,
            ..SyftDoc::default()
        };
        let mut added = HashSet::new();
        assert_eq!(add(&mut doc, &mut added), Err(ReadError::Retained));
        assert!(doc.artifacts.items.is_empty() && doc.files.items.is_empty());
        assert!(doc.artifact_relationships.items.is_empty() && added.is_empty());
        assert_eq!(doc.retained_left, short);
    }
    // Exactly enough: all of it, and the budget spent.
    let mut doc = SyftDoc {
        retained_left: Budget {
            bytes: cost,
            locations: 2,
        },
        ..SyftDoc::default()
    };
    add(&mut doc, &mut HashSet::new())?;
    assert_eq!(doc.artifacts.items.len(), 2);
    assert_eq!(doc.retained_left.bytes, 0);

    // The budget is what Syft's own records left: a parse that used it up leaves nothing.
    let syft = json!({"artifacts": [{"id": "s", "name": "n", "version": "1", "type": "rpm",
        "foundBy": "rpm-db-cataloger", "locations": [{"path": "/x"}]}]});
    let parsed = parse(syft.to_string().as_bytes())?;
    assert!(parsed.retained_left.bytes < MAX_RETAINED_BYTES);
    let tiny = Budget {
        bytes: 10,
        locations: 10,
    };
    let mut spent = parse_limited(syft.to_string().as_bytes(), 1 << 20, tiny)?;
    assert!(spent.over_budget);
    assert_eq!(
        add(&mut spent, &mut HashSet::new()),
        Err(ReadError::Retained)
    );
    Ok(())
}

#[test]
fn package_texts_past_their_caps_are_never_built() {
    use crate::catalog::syftjson::{MAX_NAME, MAX_PURL};
    // A 32 MiB name of bytes that aren't UTF-8 would be 96 MiB converted and escaped: past
    // its cap on its raw length, it is over without being converted.
    let huge = vec![0xffu8; 32 * 1024 * 1024];
    let info = PackageInfo {
        name: &huge,
        version: &huge,
        release: b"1",
        source_rpm: &huge,
        ..PackageInfo::default()
    };
    let p = package(&info, None, BTreeSet::new());
    assert_eq!(
        (p.name, p.version, p.purl, p.source_rpm),
        (Bounded::Over, Bounded::Over, Bounded::Over, Bounded::Over)
    );
    // Within the raw cap but over it once converted: one U+FFFD (3 bytes) a byte.
    let third = vec![0xffu8; MAX_NAME / 3 + 1];
    assert_eq!(bounded_text::<MAX_NAME>(&third), Bounded::Over);
    let fits = vec![b'a'; MAX_NAME];
    assert!(bounded_text::<MAX_NAME>(&fits).get().is_some());
    // The purl from raw fields within its cap is built and checked as Syft's would be.
    let name = vec![b'n'; MAX_PURL / 2];
    let info = PackageInfo {
        name: &name,
        version: b"1",
        release: b"1",
        ..PackageInfo::default()
    };
    let p = package(&info, None, BTreeSet::new());
    assert!(p.purl.get().is_some_and(|u| u.len() <= MAX_PURL));
}

#[test]
fn a_database_s_packages_are_charged_as_they_are_read() -> R<()> {
    // The AL2023 fixture's 106 packages, with less room than they need: refused whole.
    let bytes = database("al2023")?;
    let release = None;
    assert_eq!(
        read_database(bytes.as_slice(), release, 10_000, |_| Ok(None)),
        Err(ReadError::Kept)
    );
    // Room for them: read, as before.
    let db = read_database(bytes.as_slice(), release, 1_000_000, |_| Ok(None))?;
    assert_eq!(db.packages.len(), 106);
    Ok(())
}
