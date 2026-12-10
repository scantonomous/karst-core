//! syft-json captured from real karst-syft runs (2026-11-16, the linux/arm64 build pinned in
//! this crate's `karst-syft.sha256`) on the synthetic fixture trees under `tests/fixtures/roots/`,
//! with the local paths in `source` and the Maven configuration replaced. Each is parsed,
//! mapped onto a map of the same tree, run through the detectors and the artifact contract's
//! checks. `tests/catalog_real.rs` asserts the same of a live run.

use std::path::{Path, PathBuf};

use karst_base::artifact::{
    ArtifactMeta, ArtifactRecord, CatalogStatus, FileSource, check_artifact,
};
use karst_base::package::{Evidence, Origin};

use super::detect::{SQLITE_RPM_REASON, detect, read_rpm_databases};
use super::pip_target;
use super::*;
use crate::extract::FileMap;

#[path = "../../tests/common/fixture_map.rs"]
mod fixture_map;

type R<T> = Result<T, Box<dyn std::error::Error>>;

const ARTIFACT: &str = "karst:aws:123456789012::lambda-package:aaaa";
const LAYER: &str = "sha256:1111";

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Parses the captured output for `name`, maps it onto the fixture tree, detects and applies.
fn end_to_end(name: &str, mode: CatalogMode) -> R<(FileMap, Cataloged)> {
    let json = std::fs::read(
        crate_dir()
            .join("tests/fixtures/syft-json")
            .join(format!("{name}.json")),
    )?;
    let root = crate_dir().join("tests/fixtures/roots").join(name);
    let (prefix, source) = match mode {
        CatalogMode::Image => ("", FileSource::ImageLayer(LAYER.to_owned())),
        CatalogMode::Directory => ("/var/task", FileSource::Function),
    };
    let mut map = FileMap {
        files: fixture_map::fixture_files(&root, prefix, &source)?,
        status: karst_base::artifact::FilesStatus::Complete,
    };
    let mut doc = parse(json.as_slice())?;
    read_rpm_databases(&root, &map, prefix.as_bytes(), &mut doc);
    pip_target::claim(&root, &map, prefix.as_bytes(), &mut doc);
    let mut cataloged = map_catalog(&doc, &map, prefix.as_bytes());
    detect(&root, &map, prefix.as_bytes(), mode, &mut cataloged);
    apply(&mut map, &mut cataloged);
    check_with_contract(&map, &cataloged)?;
    Ok((map, cataloged))
}

fn check_with_contract(map: &FileMap, cataloged: &Cataloged) -> R<()> {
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
    Ok(())
}

/// `(name, version, evidence, origin)`, sorted.
fn summary(c: &Cataloged) -> Vec<(String, String, Evidence, Origin)> {
    let mut all: Vec<_> = c
        .packages
        .iter()
        .map(|p| (p.name.clone(), p.version.clone(), p.evidence, p.origin))
        .collect();
    all.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    all
}

/// The file's owners and flag; panics in the test's favour as an error.
fn ownership(map: &FileMap, path: &str) -> R<(Vec<String>, bool)> {
    let file = map
        .files
        .iter()
        .find(|f| f.path == path.as_bytes())
        .ok_or_else(|| format!("{path} isn't in the map"))?;
    let o = file.ownership.as_ref().ok_or("no ownership")?;
    Ok((o.owners.clone(), o.under_package_dir))
}

fn id_of(c: &Cataloged, name: &str) -> R<String> {
    Ok(c.packages
        .iter()
        .find(|p| p.name == name && p.evidence == Evidence::Installed)
        .ok_or_else(|| format!("no installed {name}"))?
        .id
        .clone())
}

fn owned_by(map: &FileMap, c: &Cataloged, path: &str, name: &str) -> R<()> {
    assert_eq!(
        ownership(map, path)?,
        (vec![id_of(c, name)?], false),
        "{path}"
    );
    Ok(())
}

fn s(text: &str) -> String {
    text.to_owned()
}

#[test]
fn captured_debian() -> R<()> {
    let (map, c) = end_to_end("debian", CatalogMode::Image)?;
    let (i, os) = (Evidence::Installed, Origin::Os);
    assert_eq!(
        summary(&c),
        [
            (s("base-files"), s("12.4+deb12u5"), i, os),
            (s("hello"), s("2.10-3"), i, os),
            (s("libkarst1"), s("2.3-1+b2"), i, os),
        ]
    );
    let libkarst = c.packages.iter().find(|p| p.name == "libkarst1");
    assert_eq!(
        libkarst
            .and_then(|p| p.source_package.as_ref())
            .map(|s| (s.name.as_str(), s.version.as_str())),
        Some(("karst-src", "2.3-1"))
    );
    owned_by(&map, &c, "/usr/bin/hello", "hello")?;
    owned_by(&map, &c, "/usr/share/doc/hello/copyright", "hello")?;
    owned_by(
        &map,
        &c,
        "/usr/lib/aarch64-linux-gnu/libkarst.so.1",
        "libkarst1",
    )?;
    owned_by(&map, &c, "/etc/debian_version", "base-files")?;
    assert_eq!(ownership(&map, "/var/lib/dpkg/status")?, (vec![], true));
    assert_eq!(ownership(&map, "/usr/bin/app.sh")?, (vec![], false));
    assert_eq!(c.distro.as_ref().map(|d| d.id.as_str()), Some("debian"));
    // srv/bundle.bin starts with zip magic and no package claims it.
    assert_eq!(
        c.status,
        CatalogStatus::Incomplete {
            reasons: vec![s(
                "archives no package claims, which may hold unseen packages: 1"
            )]
        }
    );
    Ok(())
}

#[test]
fn captured_alpine() -> R<()> {
    let (map, c) = end_to_end("alpine", CatalogMode::Image)?;
    let (i, os) = (Evidence::Installed, Origin::Os);
    assert_eq!(
        summary(&c),
        [
            (s("busybox-binsh"), s("1.36.1-r15"), i, os),
            (s("musl"), s("1.2.4_git20230717-r4"), i, os),
        ]
    );
    owned_by(&map, &c, "/lib/ld-musl-aarch64.so.1", "musl")?;
    owned_by(&map, &c, "/usr/bin/karst-tool", "busybox-binsh")?;
    assert_eq!(ownership(&map, "/lib/apk/db/installed")?, (vec![], true));
    assert_eq!(c.distro.as_ref().map(|d| d.id.as_str()), Some("alpine"));
    assert_eq!(c.status, CatalogStatus::Complete);
    Ok(())
}

#[test]
fn captured_ubi9_sqlite_rpm_database_is_one_reason() -> R<()> {
    // The fixture's database is SQLite's header and nothing more: Karst's reader refuses it
    // and says why, in place of Syft's unknown, and the header detector leaves it alone.
    let (map, c) = end_to_end("ubi9", CatalogMode::Image)?;
    assert!(c.packages.is_empty());
    assert_eq!(c.distro.as_ref().map(|d| d.id.as_str()), Some("rhel"));
    assert_eq!(
        c.status,
        CatalogStatus::Incomplete {
            reasons: vec![format!(
                "{SQLITE_RPM_REASON} (the database's length doesn't match its pages)"
            )]
        }
    );
    assert_eq!(
        ownership(&map, "/var/lib/rpm/rpmdb.sqlite")?,
        (vec![], true)
    );
    Ok(())
}

#[test]
fn captured_npm_installed_tree() -> R<()> {
    let (map, c) = end_to_end("npm", CatalogMode::Directory)?;
    let (i, app) = (Evidence::Installed, Origin::Application);
    assert_eq!(
        summary(&c),
        [
            (s("@scope/util"), s("0.2.0"), i, app),
            (s("karst-fixture-app"), s("1.0.0"), i, app),
            (s("left-pad"), s("1.3.0"), i, app),
            (s("lodash"), s("4.17.21"), i, app),
        ]
    );
    owned_by(
        &map,
        &c,
        "/var/task/node_modules/lodash/package.json",
        "lodash",
    )?;
    // Syft lists only package.json for an npm package: the rest is under node_modules.
    assert_eq!(
        ownership(&map, "/var/task/node_modules/lodash/lodash.js")?,
        (vec![], true)
    );
    assert_eq!(ownership(&map, "/var/task/index.js")?, (vec![], false));
    assert_eq!(c.status, CatalogStatus::Complete);
    Ok(())
}

#[test]
fn captured_pip_target_files_are_owned_when_pip_wrote_them() -> R<()> {
    // `pip install --target`: each package's RECORD lists its console script as
    // `../../bin/<script>` and its data files as `../../share/...`, which Syft can't tie to it
    // (catalog::pip_target).
    let (map, c) = end_to_end("piptarget", CatalogMode::Directory)?;
    let (i, app) = (Evidence::Installed, Origin::Application);
    assert_eq!(
        summary(&c),
        [
            (s("kfcli"), s("1.0.0"), i, app),
            (s("kftool"), s("2.0.0"), i, app),
        ]
    );
    // Karst's check: the script holds what kfcli's RECORD says.
    owned_by(&map, &c, "/var/task/bin/kfcli", "kfcli")?;
    owned_by(&map, &c, "/var/task/share/man/man1/kfcli.1", "kfcli")?;
    owned_by(&map, &c, "/var/task/kfcli/cli.py", "kfcli")?;
    // kftool's RECORD names bin/kftool, but the application's own script replaced it.
    assert_eq!(ownership(&map, "/var/task/bin/kftool")?, (vec![], false));
    owned_by(&map, &c, "/var/task/kftool/__init__.py", "kftool")?;
    // No RECORD names it.
    assert_eq!(
        ownership(&map, "/var/task/bin/deploy-hook")?,
        (vec![], false)
    );
    assert_eq!(ownership(&map, "/var/task/app.py")?, (vec![], false));
    assert_eq!(c.status, CatalogStatus::Complete);
    Ok(())
}

#[test]
fn captured_declared_only_owns_nothing() -> R<()> {
    let (map, c) = end_to_end("declared", CatalogMode::Directory)?;
    let (d, app) = (Evidence::Declared, Origin::Application);
    assert_eq!(
        summary(&c),
        [
            (s("express"), s("4.19.2"), d, app),
            (s("karst-declared"), s("1.0.0"), d, app),
            (s("requests"), s("2.31.0"), d, app),
            (s("urllib3"), s("2.0.7"), d, app),
        ]
    );
    for path in [
        "/var/task/requirements.txt",
        "/var/task/package-lock.json",
        "/var/task/app.py",
    ] {
        assert_eq!(ownership(&map, path)?, (vec![], false), "{path}");
    }
    assert_eq!(c.status, CatalogStatus::Complete);
    Ok(())
}

#[test]
fn captured_outputs_have_no_file_digests() -> R<()> {
    // Karst's build turns Syft's file hashers off (syft/minimal/main.go).
    for name in ["debian", "alpine", "ubi9", "npm", "declared", "piptarget"] {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/syft-json")
                .join(format!("{name}.json")),
        )?;
        assert!(!text.contains("\"digests\""), "{name}");
    }
    Ok(())
}
