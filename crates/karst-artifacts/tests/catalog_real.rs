//! Real karst-syft, contained, on the synthetic fixture trees. `#[ignore]`: run it with
//! `KARST_TEST_SYFT` naming a karst-syft binary whose SHA-256 is the pinned one.
//!
//! Each tree is cataloged live, mapped, run through the detectors and the store's checks, and
//! must give exactly what the syft-json captured from the same build gives
//! (`tests/fixtures/syft-json/`, whose results the gate's unit tests check in detail). A few
//! facts are asserted directly too, so a change to both cannot pass unnoticed.
//!
//! Not covered: Amazon Linux 2's Berkeley DB RPM database is binary and can't be a committed
//! fixture (fixtures are text).

use std::path::{Path, PathBuf};

use karst_artifacts::FileMap;
use karst_artifacts::catalog::detect::{SQLITE_RPM_REASON, detect, read_rpm_databases};
use karst_artifacts::catalog::pip_target;
use karst_artifacts::catalog::runner::pinned_sha256;
use karst_artifacts::catalog::{
    CatalogMode, CatalogOutcome, Cataloged, Cataloger, RunLimits, SyftBinary, apply, map_catalog,
    parse,
};
use karst_base::artifact::{
    ArtifactMeta, ArtifactRecord, CatalogStatus, FileSource, FilesStatus, check_artifact,
};

#[path = "common/fixture_map.rs"]
mod fixture_map;

type R<T> = Result<T, Box<dyn std::error::Error>>;

const ARTIFACT: &str = "karst:aws:123456789012::lambda-package:aaaa";

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_map(root: &Path, mode: CatalogMode) -> R<(FileMap, &'static str)> {
    let (prefix, source) = match mode {
        CatalogMode::Image => ("", FileSource::ImageLayer("sha256:1111".to_owned())),
        CatalogMode::Directory => ("/var/task", FileSource::Function),
    };
    let files = fixture_map::fixture_files(root, prefix, &source)?;
    Ok((
        FileMap {
            files,
            status: FilesStatus::Complete,
        },
        prefix,
    ))
}

/// Maps a syft-json document onto the tree's map, detects, applies, and checks with the store.
fn finish(json: impl std::io::Read, root: &Path, mode: CatalogMode) -> R<(FileMap, Cataloged)> {
    let (mut map, prefix) = fixture_map(root, mode)?;
    let mut doc = parse(json)?;
    read_rpm_databases(root, &map, prefix.as_bytes(), &mut doc);
    pip_target::claim(root, &map, prefix.as_bytes(), &mut doc);
    let mut cataloged = map_catalog(&doc, &map, prefix.as_bytes());
    detect(root, &map, prefix.as_bytes(), mode, &mut cataloged);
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

fn cataloger() -> R<(Cataloger, PathBuf)> {
    let path = std::env::var_os("KARST_TEST_SYFT").ok_or("set KARST_TEST_SYFT to karst-syft")?;
    let binary = SyftBinary {
        path: std::fs::canonicalize(path)?,
        sha256: pinned_sha256()?,
    };
    let work = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("karst-catalog-real-{}", std::process::id()));
    let cataloger = Cataloger::new(binary, work.clone(), None).with_limits(RunLimits {
        // The fixtures need little; 4 GiB would need that much free on the runner.
        max_total_bytes: 1 << 30,
        ..RunLimits::default()
    });
    Ok((cataloger, work))
}

/// Live and captured runs of one fixture, which must agree.
fn live(cataloger: &Cataloger, name: &str, mode: CatalogMode) -> R<(FileMap, Cataloged)> {
    let root = std::fs::canonicalize(crate_dir().join("tests/fixtures/roots").join(name))?;
    let output = match cataloger.catalog(&root, mode) {
        CatalogOutcome::Ok(output) => output,
        CatalogOutcome::Failed(failure) => return Err(format!("{name}: {failure}").into()),
    };
    let (map, cataloged) = finish(output, &root, mode)?;
    let captured = std::fs::File::open(
        crate_dir()
            .join("tests/fixtures/syft-json")
            .join(format!("{name}.json")),
    )?;
    let (captured_map, captured_cataloged) = finish(captured, &root, mode)?;
    if cataloged != captured_cataloged {
        return Err(format!(
            "{name}: the live catalog differs from the captured one\nlive: {cataloged:#?}\n\
             captured: {captured_cataloged:#?}"
        )
        .into());
    }
    if map.files != captured_map.files {
        return Err(format!("{name}: the live ownership differs from the captured one").into());
    }
    Ok((map, cataloged))
}

fn names(c: &Cataloged) -> Vec<&str> {
    let mut names: Vec<&str> = c.packages.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    names
}

#[test]
#[ignore = "needs karst-syft (KARST_TEST_SYFT) and Landlock"]
fn karst_syft_catalogs_the_fixture_trees_contained() -> R<()> {
    let (cataloger, work) = cataloger()?;
    let result = (|| -> R<()> {
        let (_, debian) = live(&cataloger, "debian", CatalogMode::Image)?;
        assert_eq!(names(&debian), ["base-files", "hello", "libkarst1"]);
        assert_eq!(
            debian.distro.as_ref().map(|d| d.id.as_str()),
            Some("debian")
        );

        let (_, alpine) = live(&cataloger, "alpine", CatalogMode::Image)?;
        assert_eq!(names(&alpine), ["busybox-binsh", "musl"]);
        assert_eq!(alpine.status, CatalogStatus::Complete);

        let (_, ubi9) = live(&cataloger, "ubi9", CatalogMode::Image)?;
        assert!(ubi9.packages.is_empty());
        assert_eq!(
            ubi9.status,
            CatalogStatus::Incomplete {
                reasons: vec![format!(
                    "{SQLITE_RPM_REASON} (the database's length doesn't match its pages)"
                )]
            }
        );

        let (_, npm) = live(&cataloger, "npm", CatalogMode::Directory)?;
        assert_eq!(
            names(&npm),
            ["@scope/util", "karst-fixture-app", "left-pad", "lodash"]
        );

        let (_, piptarget) = live(&cataloger, "piptarget", CatalogMode::Directory)?;
        assert_eq!(names(&piptarget), ["kfcli", "kftool"]);

        let (_, declared) = live(&cataloger, "declared", CatalogMode::Directory)?;
        assert_eq!(
            names(&declared),
            ["express", "karst-declared", "requests", "urllib3"]
        );
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}
