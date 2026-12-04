//! RubyGems' `Gem::Version` (rubygems commit ddc6412c, lib/rubygems/version.rb), parsing and
//! order alike.
//!
//! - Grammar (`ANCHORED_VERSION_PATTERN`): `\A\s*([0-9]+(?>\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+
//!   (\.[0-9A-Za-z-]+)*)?)?\s*\z`, where Ruby's `\s` is `[ \t\n\v\f\r]`. The version is
//!   stripped and every `-` becomes `.pre.`.
//! - `canonical_segments` applies two substitutions, ported here by hand: the trailing run of
//!   `.` and `0` that follows a letter or a dot is dropped (`(?<=[a-zA-Z.])[.0]+\z`), then, for
//!   a prerelease (a version with a letter), the first run of `0` and `.` that starts the
//!   version or follows a dot and is followed by a letter is dropped
//!   (`(?<=\.|\A)[0.]+(?=[a-zA-Z])`).
//! - Segments are `/\d+|[a-z]+/i`: numbers of any size, and strings, kept in their case.
//! - `<=>` compares segment by segment: numbers numerically, strings bytewise, and a string
//!   before a number. When one side runs out, its missing segments act as `0`: the other side
//!   is greater at its first non-zero number, smaller at its first string. (`sort_key`, the
//!   fast path for plain releases, is the same order.)
//!
//! One deviation: a blank version, which `Gem::Version` reads as `0`, is refused (an unknown
//! version must never land inside a range starting at 0). Ruby's pattern and `\s` are
//! ASCII-only, so the shared non-ASCII check rejects nothing RubyGems accepts.

use std::cmp::Ordering;

use crate::cmp_digits;
use crate::cursor::Cursor;

#[derive(Debug, Clone)]
pub(crate) struct Gem {
    /// `canonical_segments`.
    segments: Vec<Segment>,
}

#[derive(Debug, Clone)]
enum Segment {
    /// Digits, as written.
    Number(Box<[u8]>),
    Text(Box<[u8]>),
}

/// Ruby's `\s`.
fn is_ruby_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// The input without surrounding Ruby whitespace (what `strip` leaves of a valid version).
pub(crate) fn trim_ruby(s: &[u8]) -> &[u8] {
    let start = s.iter().take_while(|&&c| is_ruby_space(c)).count();
    let s = s.get(start..).unwrap_or_default();
    let end = s.len() - s.iter().rev().take_while(|&&c| is_ruby_space(c)).count();
    s.get(..end).unwrap_or_default()
}

pub(crate) fn parse(input: &[u8]) -> Result<Gem, &'static str> {
    let s = trim_ruby(input);
    if s.is_empty() {
        // Gem::Version reads a blank version as `0`. Karst refuses it: a blank version is one
        // the catalog didn't find, and reading it as `0` would put it inside every range that
        // starts at `introduced: 0`.
        return Err("a blank version");
    }
    if !matches_pattern(s) {
        return Err("not a RubyGems version");
    }
    // gsub("-", ".pre.")
    let mut version = Vec::with_capacity(s.len());
    for &c in s {
        if c == b'-' {
            version.extend_from_slice(b".pre.");
        } else {
            version.push(c);
        }
    }
    Ok(Gem {
        segments: canonical_segments(version),
    })
}

/// `VERSION_PATTERN`, anchored, on a stripped string. Each part's character class excludes
/// what may follow it, so taking every run greedily is the regex's own answer.
fn matches_pattern(s: &[u8]) -> bool {
    let mut c = Cursor::new(s);
    if c.digits().is_none() {
        return false;
    }
    while c.peek() == Some(b'.') && c.at(1).is_some_and(|b| b.is_ascii_alphanumeric()) {
        c.pos += 1;
        c.take_while(|b| b.is_ascii_alphanumeric());
    }
    let pre = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if c.eat(b'-') {
        if c.take_while(pre).is_empty() {
            return false;
        }
        while c.peek() == Some(b'.') && c.at(1).is_some_and(pre) {
            c.pos += 1;
            c.take_while(pre);
        }
    }
    c.at_end()
}

fn is_zero_or_dot(c: u8) -> bool {
    c == b'0' || c == b'.'
}

/// `canonical_segments`: both substitutions, then `partition_segments`.
fn canonical_segments(mut v: Vec<u8>) -> Vec<Segment> {
    let prerelease = v.iter().any(u8::is_ascii_alphabetic);

    // sub(/(?<=[a-zA-Z.])[.0]+\z/, ""): the leftmost start, inside the trailing run of `.` and
    // `0`, whose preceding character is a letter or a dot.
    let run = v.iter().rev().take_while(|&&c| is_zero_or_dot(c)).count();
    let tail = v.len() - run;
    let cut = (tail.max(1)..v.len()).find(|&p| {
        v.get(p - 1)
            .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'.')
    });
    if let Some(p) = cut {
        v.truncate(p);
    }

    // sub!(/(?<=\.|\A)[0.]+(?=[a-zA-Z])/, "") for a prerelease: in the first maximal run of `0`
    // and `.` followed by a letter that has a start at the beginning or after a dot, drop the
    // run from that start.
    if prerelease {
        let mut i = 0;
        while i < v.len() {
            if !v.get(i).copied().is_some_and(is_zero_or_dot) {
                i += 1;
                continue;
            }
            let start = i;
            let end = start
                + v.get(start..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|&&c| is_zero_or_dot(c))
                    .count();
            if v.get(end).is_some_and(u8::is_ascii_alphabetic) {
                // The run is maximal, so the byte before it is not a dot: a match starts at the
                // run's start only at the beginning, else just after its first dot.
                let from = if start == 0 {
                    Some(0)
                } else {
                    (start..end)
                        .find(|&k| v.get(k) == Some(&b'.'))
                        .map(|k| k + 1)
                        .filter(|&p| p < end)
                };
                if let Some(from) = from {
                    v.drain(from..end);
                    break;
                }
            }
            i = end;
        }
    }

    // partition_segments: scan(/\d+|[a-z]+/i).
    let mut segments = Vec::new();
    let mut c = Cursor::new(&v);
    while !c.at_end() {
        if let Some(d) = c.digits() {
            segments.push(Segment::Number(d.into()));
        } else {
            let t = c.take_while(|b| b.is_ascii_alphabetic());
            if t.is_empty() {
                c.pos += 1;
            } else {
                segments.push(Segment::Text(t.into()));
            }
        }
    }
    segments
}

fn is_zero(s: &Segment) -> bool {
    matches!(s, Segment::Number(d) if d.iter().all(|&c| c == b'0'))
}

/// `<=>`: segment by segment, then the longer side's rest against implicit zeros.
pub(crate) fn compare(a: &Gem, b: &Gem) -> Ordering {
    let (x, y) = (&a.segments, &b.segments);
    for (l, r) in x.iter().zip(y) {
        let order = match (l, r) {
            (Segment::Number(l), Segment::Number(r)) => cmp_digits(l, r),
            (Segment::Text(l), Segment::Text(r)) => l.cmp(r),
            (Segment::Text(_), Segment::Number(_)) => Ordering::Less,
            (Segment::Number(_), Segment::Text(_)) => Ordering::Greater,
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    let n = x.len().min(y.len());
    // The longer side against zeros: its first string makes it smaller, its first non-zero
    // number larger.
    let rest = |s: &[Segment]| {
        s.get(n..)
            .unwrap_or_default()
            .iter()
            .find(|seg| !is_zero(seg))
            .map_or(Ordering::Equal, |seg| match seg {
                Segment::Text(_) => Ordering::Less,
                Segment::Number(_) => Ordering::Greater,
            })
    };
    match x.len().cmp(&y.len()) {
        Ordering::Greater => rest(x),
        Ordering::Less => rest(y).reverse(),
        Ordering::Equal => Ordering::Equal,
    }
}
