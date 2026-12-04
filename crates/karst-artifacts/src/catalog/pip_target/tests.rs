//! The pip `--target` check, on trees written under `<target>/tmp`.

use std::fs;
use std::path::Path;

use karst_base::artifact::{BlobId, FileEntry, FileKind, FileSource, FilesStatus};
use serde_json::{Value, json};

use super::*;
use crate::catalog::{Cataloged, apply, map_catalog, parse};
use crate::test_dir::TestDir;

type R<T> = Result<T, Box<dyn std::error::Error>>;

/// A Lambda package's prefix: the map holds `/var/task/...`, Syft's paths are below the root.
const PREFIX: &str = "/var/task";
const SCRIPT: &[u8] = b"#!/var/lang/bin/python3.13\nfrom kfcli.cli import main\nmain()\n";

/// Writes each `(path below the root, contents)` under `root`; returns the map.
fn tree(root: &Path, files: &[(&str, &[u8])]) -> R<FileMap> {
    let mut entries = Vec::new();
    for (path, contents) in files {
        let on_disk = root.join(path);
        if let Some(parent) = on_disk.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&on_disk, contents)?;
        entries.push(FileEntry {
            path: format!("{PREFIX}/{path}").into_bytes(),
            kind: FileKind::Regular {
                blob: Some(BlobId::of_contents(contents)),
            },
            size: contents.len() as u64,
            mode: 0o755,
            source: FileSource::Function,
            ownership: None,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(FileMap {
        files: entries,
        status: FilesStatus::Complete,
    })
}

/// An installed Python package as Syft writes it, with these RECORD entries.
fn package(id: &str, name: &str, site: &str, files: Value) -> Value {
    json!({
        "id": id, "name": name, "version": "1.0.0", "type": "python",
        "foundBy": PYTHON_INSTALLED_CATALOGER,
        "purl": format!("pkg:pypi/{name}@1.0.0"),
        "locations": [{"path": format!("{}{name}-1.0.0.dist-info/METADATA",
                                       site.trim_end_matches('/').to_owned() + "/")}],
        "metadata": {"name": name, "sitePackagesRootPath": site, "files": files},
    })
}

/// A script the check must claim, in every tree: proof that it ran.
const CONTROL: (&str, &[u8]) = ("bin/control", SCRIPT);

fn control() -> Value {
    entry("../../bin/control", SCRIPT)
}

fn entry(path: &str, content: &[u8]) -> Value {
    json!({
        "path": path,
        "digest": {"algorithm": "sha256", "value": record_digest(content)},
        "size": content.len().to_string(),
    })
}

/// The pipeline as `collect` runs it, from the check on: claim, map, apply.
fn catalog(root: &Path, map: &mut FileMap, artifacts: Value) -> R<Cataloged> {
    let doc = json!({"artifacts": artifacts, "artifactRelationships": [], "files": []});
    let mut doc = parse(doc.to_string().as_bytes())?;
    claim(root, map, PREFIX.as_bytes(), &mut doc);
    let mut cataloged = map_catalog(&doc, map, PREFIX.as_bytes());
    apply(map, &mut cataloged);
    Ok(cataloged)
}

/// The names of the packages that own the file at `path` below the root.
fn owners(map: &FileMap, c: &Cataloged, path: &str) -> Vec<String> {
    let full = format!("{PREFIX}/{path}");
    let ids = map
        .files
        .iter()
        .find(|f| f.path == full.as_bytes())
        .and_then(|f| f.ownership.as_ref())
        .map(|o| o.owners.clone())
        .unwrap_or_default();
    ids.iter()
        .filter_map(|id| c.packages.iter().find(|p| &p.id == id))
        .map(|p| p.name.clone())
        .collect()
}

#[test]
fn a_script_whose_content_is_the_records_is_its_packages() -> R<()> {
    let dir = TestDir::new("pip-claim")?;
    let mut map = tree(
        &dir,
        &[("bin/kfcli", SCRIPT), ("kfcli/__init__.py", b"x = 1\n")],
    )?;
    let c = catalog(
        &dir,
        &mut map,
        json!([package(
            "p1",
            "kfcli",
            "/",
            json!([
                entry("../../bin/kfcli", SCRIPT),
                {"path": "../../bin/__pycache__/kfcli.cpython-313.pyc"},
                entry("kfcli/__init__.py", b"x = 1\n"),
            ])
        )]),
    )?;
    assert_eq!(owners(&map, &c, "bin/kfcli"), ["kfcli"]);
    // Syft's own `contains` gave the package's other files; none were given here.
    assert!(owners(&map, &c, "kfcli/__init__.py").is_empty());
    Ok(())
}

#[test]
fn a_script_holding_anything_else_stays_unowned() -> R<()> {
    let dir = TestDir::new("pip-other")?;
    // Same size, other bytes: the application's own script by the same name.
    let mut other = SCRIPT.to_vec();
    if let Some(last) = other.last_mut() {
        *last = b' ';
    }
    let mut map = tree(
        &dir,
        &[
            ("bin/same-size", &other),
            ("bin/grown", &[SCRIPT, b"# more\n"].concat()),
            CONTROL,
        ],
    )?;
    let c = catalog(
        &dir,
        &mut map,
        json!([package(
            "p1",
            "kfcli",
            "/",
            json!([
                entry("../../bin/same-size", SCRIPT),
                entry("../../bin/grown", SCRIPT),
                entry("../../bin/missing", SCRIPT),
                control(),
            ])
        )]),
    )?;
    assert_eq!(owners(&map, &c, "bin/control"), ["kfcli"]);
    assert!(owners(&map, &c, "bin/same-size").is_empty());
    assert!(owners(&map, &c, "bin/grown").is_empty());
    Ok(())
}

#[test]
fn a_file_that_changed_after_the_map_was_taken_stays_unowned() -> R<()> {
    let dir = TestDir::new("pip-changed")?;
    let mut map = tree(&dir, &[("bin/kfcli", b"something else\n"), CONTROL])?;
    // The map says the RECORD's size; the file on disk isn't what pip wrote.
    if let Some(entry) = map.files.iter_mut().find(|f| f.path.ends_with(b"/kfcli")) {
        entry.size = SCRIPT.len() as u64;
    }
    let c = catalog(
        &dir,
        &mut map,
        json!([package(
            "p1",
            "kfcli",
            "/",
            json!([entry("../../bin/kfcli", SCRIPT), control()])
        )]),
    )?;
    assert_eq!(owners(&map, &c, "bin/control"), ["kfcli"]);
    assert!(owners(&map, &c, "bin/kfcli").is_empty());
    Ok(())
}

#[test]
fn a_symlink_is_never_opened() -> R<()> {
    let dir = TestDir::new("pip-symlink")?;
    let mut map = tree(&dir, &[("real", SCRIPT), CONTROL])?;
    fs::create_dir_all(dir.join("bin"))?;
    std::os::unix::fs::symlink("../real", dir.join("bin/kfcli"))?;
    // The map calls it a regular file of the right size: only the open can tell.
    map.files.push(FileEntry {
        path: format!("{PREFIX}/bin/kfcli").into_bytes(),
        kind: FileKind::Regular {
            blob: Some(BlobId::of_contents(SCRIPT)),
        },
        size: SCRIPT.len() as u64,
        mode: 0o755,
        source: FileSource::Function,
        ownership: None,
    });
    map.files.sort_by(|a, b| a.path.cmp(&b.path));
    let c = catalog(
        &dir,
        &mut map,
        json!([package(
            "p1",
            "kfcli",
            "/",
            json!([entry("../../bin/kfcli", SCRIPT), control()])
        )]),
    )?;
    assert_eq!(owners(&map, &c, "bin/control"), ["kfcli"]);
    assert!(owners(&map, &c, "bin/kfcli").is_empty());
    Ok(())
}

#[test]
fn a_layers_site_directory_has_its_own_bin() -> R<()> {
    // A layer built with `pip install --target python`: `/opt/python/bin/<script>`.
    let dir = TestDir::new("pip-layer")?;
    let mut map = tree(&dir, &[("python/bin/kfcli", SCRIPT), ("bin/kfcli", SCRIPT)])?;
    let c = catalog(
        &dir,
        &mut map,
        json!([package(
            "p1",
            "kfcli",
            "/python",
            json!([entry("../../bin/kfcli", SCRIPT)])
        )]),
    )?;
    assert_eq!(owners(&map, &c, "python/bin/kfcli"), ["kfcli"]);
    // Not the one beside the site directory's parent.
    assert!(owners(&map, &c, "bin/kfcli").is_empty());
    Ok(())
}

#[test]
fn only_installed_python_packages_and_paths_inside_the_target_are_read() -> R<()> {
    let dir = TestDir::new("pip-scope")?;
    let mut map = tree(
        &dir,
        &[
            ("bin/declared", SCRIPT),
            ("bin/md5", SCRIPT),
            ("etc/passwd", SCRIPT),
            ("bin/dotted", SCRIPT),
            CONTROL,
        ],
    )?;
    let mut declared = package(
        "p1",
        "declared",
        "/",
        json!([entry("../../bin/declared", SCRIPT)]),
    );
    declared["foundBy"] = json!("python-package-cataloger");
    let md5 = package(
        "p2",
        "md5",
        "/",
        json!([{"path": "../../bin/md5",
                "digest": {"algorithm": "md5", "value": "x"}, "size": "57"}]),
    );
    let escape = package(
        "p3",
        "escape",
        "/",
        json!([
            entry("../../bin/../etc/passwd", SCRIPT),
            entry("../../bin/./dotted", SCRIPT),
            control(),
        ]),
    );
    let c = catalog(&dir, &mut map, json!([declared, md5, escape]))?;
    assert_eq!(owners(&map, &c, "bin/control"), ["escape"]);
    for path in ["bin/declared", "bin/md5", "etc/passwd", "bin/dotted"] {
        assert!(owners(&map, &c, path).is_empty(), "{path}");
    }
    Ok(())
}

#[test]
fn record_entries_of_any_shape_never_fail_the_document() -> R<()> {
    let dir = TestDir::new("pip-shapes")?;
    let mut map = tree(&dir, &[("bin/kfcli", SCRIPT)])?;
    let files = json!([
        "a string",
        7,
        null,
        {"path": 7},
        {"path": "../../bin/kfcli", "digest": "sha256=x", "size": "57"},
        {"path": "../../bin/kfcli", "digest": {"algorithm": 1}, "size": "57"},
        {"path": "../../bin/kfcli", "digest": {"algorithm": "sha256", "value": []}},
        {"path": "../../bin/kfcli", "digest": {"algorithm": "sha256", "value": "x"}, "size": "+57"},
        {"path": "../../bin/kfcli", "digest": {"algorithm": "sha256", "value": "x"}, "size": 57},
        entry("../../bin/kfcli", SCRIPT),
    ]);
    let c = catalog(&dir, &mut map, json!([package("p1", "kfcli", "/", files)]))?;
    assert_eq!(owners(&map, &c, "bin/kfcli"), ["kfcli"]);
    // `files` that isn't an array, as another package type might write it.
    for files in [json!({"a": 1}), json!("x"), json!(3)] {
        let mut map = tree(&dir, &[("bin/kfcli", SCRIPT)])?;
        let c = catalog(&dir, &mut map, json!([package("p1", "kfcli", "/", files)]))?;
        assert!(owners(&map, &c, "bin/kfcli").is_empty());
    }
    Ok(())
}

#[test]
fn record_digests_are_unpadded_url_safe_base64() {
    // SHA-256 of nothing and of `abc`: each digest uses both URL-safe characters.
    assert_eq!(
        record_digest(b""),
        "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
    );
    assert_eq!(
        record_digest(b"abc"),
        "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    );
}

#[test]
fn data_files_and_headers_beside_the_packages_are_claimed_but_never_lib() -> R<()> {
    // pip moves every directory of its home but `lib` into the target.
    let dir = TestDir::new("pip-data")?;
    let page: &[u8] = b".TH KFCLI 1\n";
    let header: &[u8] = b"#define KFCLI 1\n";
    let mut map = tree(
        &dir,
        &[
            ("share/man/man1/kfcli.1", page),
            ("include/python/kfcli/kfcli.h", header),
            ("lib/python/kfcli.py", SCRIPT),
            ("kfcli\u{fffd}", SCRIPT),
            CONTROL,
        ],
    )?;
    let c = catalog(
        &dir,
        &mut map,
        json!([package(
            "p1",
            "kfcli",
            "/",
            json!([
                entry("../../share/man/man1/kfcli.1", page),
                entry("../../include/python/kfcli/kfcli.h", header),
                entry("../../lib/python/kfcli.py", SCRIPT),
                // Syft writes a byte that isn't UTF-8 as U+FFFD: it may name either file.
                entry("../../kfcli\u{fffd}", SCRIPT),
                control(),
            ])
        )]),
    )?;
    assert_eq!(owners(&map, &c, "bin/control"), ["kfcli"]);
    assert_eq!(owners(&map, &c, "share/man/man1/kfcli.1"), ["kfcli"]);
    assert_eq!(owners(&map, &c, "include/python/kfcli/kfcli.h"), ["kfcli"]);
    assert!(owners(&map, &c, "lib/python/kfcli.py").is_empty());
    assert!(owners(&map, &c, "kfcli\u{fffd}").is_empty());
    Ok(())
}

#[test]
fn a_repeated_key_keeps_its_first_value() -> R<()> {
    // serde's derive would refuse the document; a repeat in any package's `files` must not.
    let dir = TestDir::new("pip-repeat")?;
    let mut map = tree(&dir, &[CONTROL, ("bin/second", SCRIPT)])?;
    let digest = record_digest(SCRIPT);
    let size = SCRIPT.len();
    let text = format!(
        r#"{{"artifacts":[{{"id":"p1","name":"kfcli","version":"1.0.0","type":"python",
            "foundBy":"{PYTHON_INSTALLED_CATALOGER}","locations":[],
            "metadata":{{"sitePackagesRootPath":"/","files":[
              {{"path":"../../bin/control","path":"../../bin/second",
                "digest":{{"algorithm":"sha256","algorithm":"md5","value":"{digest}","value":"x"}},
                "size":"{size}","size":"1"}},
              {{"path":"/usr/bin/a","path":"/usr/bin/b"}}]}}}}],
          "artifactRelationships":[],"files":[]}}"#
    );
    let mut doc = parse(text.as_bytes())?;
    claim(&dir, &map, PREFIX.as_bytes(), &mut doc);
    let mut c = map_catalog(&doc, &map, PREFIX.as_bytes());
    apply(&mut map, &mut c);
    assert_eq!(owners(&map, &c, "bin/control"), ["kfcli"]);
    assert!(owners(&map, &c, "bin/second").is_empty());
    Ok(())
}
