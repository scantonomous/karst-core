//! karst-match: reads one JSON line per package on standard input and writes one JSON line per
//! input line on standard output, in the same order (the [`matcher`] module's docs give both
//! shapes and the rules).
//!
//! On the first line it refuses, it writes `line {n}: {message}` to standard error and exits
//! with status 2; the message never repeats the line. A line longer than `MAX_LINE_BYTES` is
//! refused before it is read whole. Each answer is written before the next line is read, so a
//! caller may send one line and wait for its answer. It takes no arguments and opens no file and
//! no socket.

use std::io::{self, BufRead, BufWriter, Read, Write};
use std::process::ExitCode;

mod matcher;

use matcher::{MAX_LINE_BYTES, match_line};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((n, message)) => {
            eprintln!("line {n}: {message}");
            ExitCode::from(2)
        }
    }
}

/// Every line in, every answer out; the first error, with its line number.
fn run() -> Result<(), (u64, String)> {
    let mut input = io::stdin().lock();
    let mut output = BufWriter::new(io::stdout().lock());
    let mut line = Vec::new();
    let mut n: u64 = 0;
    loop {
        n += 1;
        line.clear();
        // At most the longest line and its newline.
        let read = (&mut input)
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| (n, "standard input could not be read".to_owned()))?;
        if read == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        } else if line.len() > MAX_LINE_BYTES {
            return Err((n, format!("longer than {MAX_LINE_BYTES} bytes")));
        }
        let text = std::str::from_utf8(&line).map_err(|_| (n, "not UTF-8".to_owned()))?;
        let answer = match_line(text).map_err(|message| (n, message))?;
        writeln!(output, "{answer}")
            .and_then(|()| output.flush())
            .map_err(|_| (n, "standard output could not be written".to_owned()))?;
    }
    Ok(())
}
