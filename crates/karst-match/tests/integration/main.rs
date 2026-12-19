//! The karst-match program, run with piped input.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The program's line limit, `MAX_LINE_BYTES` in `src/matcher.rs`. The program has no library
/// to import it from; a unit test there fails if the limit stops being this number.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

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

/// A valid line padded with trailing spaces, which JSON allows, to `len` bytes.
fn padded(len: usize) -> Vec<u8> {
    let mut line =
        br#"{"ecosystem": "npm", "name": "pkg", "versions": ["1.0.0"], "advisories": []}"#.to_vec();
    line.resize(len, b' ');
    line
}

#[test]
fn oversized_line_is_refused() -> TestResult {
    // Valid but for its length: only the cap can refuse it.
    let output = run(padded(MAX_LINE_BYTES + 1))?;
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.starts_with(&format!("line 1: longer than {MAX_LINE_BYTES} bytes")),
        "{stderr}"
    );

    // At the cap, with its newline, the line is read.
    let mut input = padded(MAX_LINE_BYTES);
    input.push(b'\n');
    let output = run(input)?;
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(json_lines(&output.stdout)?.len(), 1);
    Ok(())
}

#[test]
fn answer_is_written_while_input_stays_open() -> TestResult {
    let mut child = Command::new(env!("CARGO_BIN_EXE_karst-match"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no standard input")?;
    let stdout = child.stdout.take().ok_or("no standard output")?;
    let (send, receive) = mpsc::channel();
    // Ends when the program writes a line or its output closes, so killing the program ends it.
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        send.send(BufReader::new(stdout).read_line(&mut line).map(|_| line))
    });
    let input = br#"{"ecosystem": "npm", "name": "pkg", "versions": [], "advisories": []}"#;
    let written = stdin.write_all(input).and_then(|()| stdin.write_all(b"\n"));
    let answer = receive.recv_timeout(Duration::from_secs(5));
    // Standard input is still open here; the program is stopped and reaped either way.
    let killed = child.kill();
    let reaped = child.wait();
    drop(stdin);
    reader
        .join()
        .map_err(|_| "the output reader panicked")?
        .map_err(|_| "the output reader could not pass on what it read")?;
    written?;
    killed?;
    reaped?;
    let line = answer.map_err(|_| "no answer while standard input was open")??;
    let value: Value = serde_json::from_str(&line)?;
    assert_eq!(value["name"], "pkg");
    Ok(())
}
