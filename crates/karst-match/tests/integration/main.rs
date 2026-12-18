//! The karst-match program, run with piped input.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use karst_match::MAX_LINE_BYTES;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Runs the program with `input` on standard input. The input is written from another thread,
/// so a long output can't block it.
fn run(input: Vec<u8>) -> Result<Output, Box<dyn std::error::Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_karst-match"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no standard input")?;
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output()?;
    writer.join().map_err(|_| "the input writer panicked")??;
    Ok(output)
}

/// Each line of `text` as JSON.
fn json_lines(text: &[u8]) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut values = Vec::new();
    for line in std::str::from_utf8(text)?.lines() {
        values.push(serde_json::from_str(line)?);
    }
    Ok(values)
}

fn fixture(name: &str) -> std::io::Result<Vec<u8>> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
}

#[test]
fn smoke_fixture_matches() -> TestResult {
    let input = fixture("smoke.jsonl")?;
    let expected = json_lines(&fixture("smoke.expected.jsonl")?)?;
    assert_eq!(json_lines(&input)?.len(), expected.len());
    let output = run(input)?;
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(json_lines(&output.stdout)?, expected);
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
fn second_line_malformed_stops_with_status_2() -> TestResult {
    let good = r#"{"ecosystem": "npm", "name": "pkg", "versions": ["1.0.0"], "advisories": []}"#;
    let bad = r#"{"ecosystem": "npm", "name": "leaky-name", "versions": "leaky-version"}"#;
    let output = run(format!("{good}\n{bad}\n{good}\n").into_bytes())?;
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.starts_with("line 2: "), "{stderr}");
    assert!(!stderr.contains("leaky"), "{stderr}");
    Ok(())
}

#[test]
fn empty_input_is_success() -> TestResult {
    let output = run(Vec::new())?;
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
fn oversized_line_is_refused() -> TestResult {
    let output = run(vec![b' '; MAX_LINE_BYTES + 1])?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}
