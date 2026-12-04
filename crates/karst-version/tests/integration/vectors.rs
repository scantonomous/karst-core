//! Each scheme against its reference implementation's own test vectors (tests/fixtures; every
//! file names its source, version and licence).
//!
//! A fixture holds any of:
//! - `valid` / `invalid`: strings the reference accepts / rejects;
//! - `deviations`: `{"input": ..., "reason": ...}` objects, strings the reference accepts
//!   and Karst deliberately rejects;
//! - `ordered`, or several lists in `ordered_lists`: groups in ascending order, the strings
//!   in a group equal; every pair is checked both ways;
//! - `compare`: `[a, op, b]` with op `<`, `=` or `>`;
//! - `compare_invalid_operand`: comparisons the reference makes on a version it calls
//!   invalid; Karst must reject an operand.

use std::cmp::Ordering;
use std::path::PathBuf;

use karst_version::Scheme;
use serde_json::Value;

use crate::TestResult;

/// Every fixture, so a deleted file fails the test instead of skipping its vectors.
const FIXTURES: [&str; 14] = [
    "semver-spec.json",
    "node-semver.json",
    "rust-semver.json",
    "go-semver.json",
    "pep440-packaging.json",
    "maven-comparableversion.json",
    "dpkg.json",
    "rpm.json",
    "apk-tools2.json",
    "apk-tools3.json",
    "go-stdlib-tags.json",
    "rubygems.json",
    "nuget-versioning.json",
    "composer-semver.json",
];

fn fixture(name: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

fn strings(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn op(symbol: &str) -> Result<Ordering, String> {
    match symbol {
        "<" => Ok(Ordering::Less),
        "=" => Ok(Ordering::Equal),
        ">" => Ok(Ordering::Greater),
        other => Err(format!("unknown operator {other:?}")),
    }
}

/// Checks every vector in one fixture against one scheme; returns how many were checked.
fn check(name: &str, doc: &Value, scheme: Scheme) -> Result<usize, String> {
    let mut checked = 0;
    let mut failures = Vec::new();
    let mut fail = |msg: String| failures.push(format!("{name} [{scheme}]: {msg}"));

    for v in strings(doc.get("valid")) {
        checked += 1;
        if let Err(e) = scheme.parse(v) {
            fail(format!("{v:?} should parse: {e}"));
        }
    }
    for v in strings(doc.get("invalid")) {
        checked += 1;
        if scheme.parse(v).is_ok() {
            fail(format!("{v:?} should be rejected"));
        }
    }
    for d in doc
        .get("deviations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        checked += 1;
        // An object with a string `input`: anything else is a malformed fixture, never a
        // silent test of "".
        let Some(input) = d.get("input").and_then(Value::as_str) else {
            fail(format!("a deviation without a string input: {d}"));
            continue;
        };
        if scheme.parse(input).is_ok() {
            fail(format!(
                "{input:?} should be rejected (documented deviation)"
            ));
        }
    }

    let mut lists: Vec<&Value> = doc.get("ordered").into_iter().collect();
    lists.extend(
        doc.get("ordered_lists")
            .and_then(Value::as_array)
            .into_iter()
            .flatten(),
    );
    for list in lists {
        let groups: Vec<Vec<&str>> = list
            .as_array()
            .into_iter()
            .flatten()
            .map(|g| strings(Some(g)))
            .collect();
        let flat: Vec<(usize, &str)> = groups
            .iter()
            .enumerate()
            .flat_map(|(i, g)| g.iter().map(move |v| (i, *v)))
            .collect();
        for &(gi, a) in &flat {
            for &(gj, b) in &flat {
                checked += 1;
                let want = gi.cmp(&gj);
                match scheme.compare_str(a, b) {
                    Ok(got) if got == want => {}
                    Ok(got) => fail(format!("{a:?} vs {b:?}: got {got:?}, want {want:?}")),
                    Err(e) => fail(format!("{a:?} vs {b:?}: {e}")),
                }
            }
        }
    }

    for row in doc
        .get("compare")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let row = strings(Some(row));
        let [a, symbol, b] = row[..] else {
            fail(format!("malformed compare row {row:?}"));
            continue;
        };
        let want = op(symbol)?;
        for (x, y, want) in [(a, b, want), (b, a, want.reverse())] {
            checked += 1;
            match scheme.compare_str(x, y) {
                Ok(got) if got == want => {}
                Ok(got) => fail(format!("{x:?} vs {y:?}: got {got:?}, want {want:?}")),
                Err(e) => fail(format!("{x:?} vs {y:?}: {e}")),
            }
        }
    }

    for row in doc
        .get("compare_invalid_operand")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        checked += 1;
        let row = strings(Some(row));
        let [a, _, b] = row[..] else {
            fail(format!("malformed compare row {row:?}"));
            continue;
        };
        if scheme.parse(a).is_ok() && scheme.parse(b).is_ok() {
            fail(format!("{a:?} or {b:?} should be rejected"));
        }
    }

    if failures.is_empty() {
        Ok(checked)
    } else {
        Err(failures.join("\n"))
    }
}

#[test]
fn reference_vectors() -> TestResult {
    let mut failures = Vec::new();
    let mut covered = Vec::new();
    for name in FIXTURES {
        let doc = fixture(name)?;
        for source_field in ["project", "files", "version", "license"] {
            if doc
                .get("source")
                .and_then(|s| s.get(source_field))
                .is_none()
            {
                failures.push(format!("{name}: source.{source_field} is missing"));
            }
        }
        for scheme_name in strings(doc.get("schemes")) {
            let scheme = Scheme::from_name(scheme_name)
                .ok_or_else(|| format!("{name}: unknown scheme {scheme_name}"))?;
            covered.push(scheme);
            match check(name, &doc, scheme) {
                Ok(0) => failures.push(format!("{name} [{scheme}]: no vectors")),
                Ok(_) => {}
                Err(e) => failures.push(e),
            }
        }
    }
    for scheme in Scheme::ALL {
        if !covered.contains(&scheme) {
            failures.push(format!("no reference vectors for {scheme}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// Every `.json` file in tests/fixtures is in `FIXTURES`, so none is silently skipped.
#[test]
fn every_fixture_is_checked() -> TestResult {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".json") {
            assert!(FIXTURES.contains(&name.as_ref()), "{name} is not checked");
        }
    }
    Ok(())
}
