//! Composer (Packagist) versions: composer/semver's `VersionParser::normalize` (commit
//! e6f8ac79, src/VersionParser.php), then PHP's `version_compare` on the normalized strings
//! (php-src commit eb6f0ded, ext/standard/versioning.c), as Composer orders the versions it
//! resolves.
//!
//! `normalize`, in order: trim; drop an alias (`1.0 as 2.0`) and a stability flag (`@dev`);
//! `master`, `trunk`, `default` and `dev-*` are branches; drop build metadata (`+...`); then
//! one of
//!
//! - classical: `v?` up to 5 digits and up to three `.N`, padded to four numbers;
//! - date: `v?` `YYYY` then 1-6 two-digit and 0-2 one-to-three-digit groups, each optionally
//!   after `.`, `:` or `-`, which become dots;
//! - either one followed by the modifier `[._-]?(stable|beta|b|RC|alpha|a|patch|pl|p)` with
//!   numbers `([.-]?\d+)*`, then `[.-]?dev`, case-insensitive: `a`, `b`, `p`/`pl` and `rc`
//!   become alpha, beta, patch and RC, and exactly `stable` drops the whole modifier;
//! - a numeric branch `1.x-dev`, `1.2.*-dev`, its wildcards becoming 9999999.
//!
//! `version_compare` canonicalizes (`-`, `_`, `+` and other punctuation become one `.`, and a
//! `.` separates digits from letters), then compares dot-separated parts: numbers
//! numerically; words by their special form, matched as a prefix: dev < alpha = a < beta = b <
//! RC = rc < (a number) < pl = p, any other word below dev. Where one version runs out, a
//! number left on the other side makes it greater and a word compares against the number
//! form.
//!
//! Deviations, each a parse error, so "cannot compare":
//! - `dev-*` branches (and `master`, `trunk`, `default`): Composer only ever finds a branch
//!   equal to the same branch, and orders it against a release only by comparing the branch
//!   name as text, which says nothing about the code in it.
//! - A number over 2^63 - 1: PHP reads numbers with `strtol`, which saturates, so PHP calls
//!   all such numbers equal.
//! - NUL anywhere (PHP's `trim` strips it) and any other control character inside the version
//!   (PHP's regular expressions let a newline end a version or start a branch name).

use std::cmp::Ordering;

use crate::cmp_digits;
use crate::cursor::Cursor;

#[derive(Debug, Clone)]
pub(crate) struct Composer {
    /// The parts of the canonicalized normalized version.
    parts: Vec<Part>,
}

#[derive(Debug, Clone)]
enum Part {
    /// Digits.
    Number(Box<[u8]>),
    /// A word's special form (`compare_special_version_forms`).
    Word(i8),
}

/// The special form of a number (`#N#`).
const NUMBER_FORM: i8 = 4;

/// The largest number PHP's `strtol` reads exactly.
const LONG_MAX: &[u8] = b"9223372036854775807";

/// PHP's `trim`: space, tab, newline, carriage return, NUL and vertical tab.
fn is_php_trim(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\0' | b'\x0b')
}

/// PCRE's `\s`.
fn is_pcre_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

fn trim_php(s: &[u8]) -> &[u8] {
    let start = s.iter().take_while(|&&c| is_php_trim(c)).count();
    let s = s.get(start..).unwrap_or_default();
    let end = s.len() - s.iter().rev().take_while(|&&c| is_php_trim(c)).count();
    s.get(..end).unwrap_or_default()
}

/// The version `normalize` reads: trimmed, without an alias or a stability flag.
pub(crate) fn parsed_text(input: &[u8]) -> &[u8] {
    strip_flag(strip_alias(trim_php(input)))
}

/// `^([^,\s]++) ++as ++([^,\s]++)$`: the version before the alias, or the whole string.
fn strip_alias(s: &[u8]) -> &[u8] {
    let token = |c: &u8| *c != b',' && !is_pcre_space(*c);
    let first = s.iter().take_while(|c| token(c)).count();
    let rest = s.get(first..).unwrap_or_default();
    let spaces = rest.iter().take_while(|&&c| c == b' ').count();
    let Some(rest) = rest.get(spaces..).and_then(|r| r.strip_prefix(b"as")) else {
        return s;
    };
    let spaces_after = rest.iter().take_while(|&&c| c == b' ').count();
    let alias = rest.get(spaces_after..).unwrap_or_default();
    if first > 0 && spaces > 0 && spaces_after > 0 && !alias.is_empty() && alias.iter().all(token) {
        s.get(..first).unwrap_or_default()
    } else {
        s
    }
}

/// `@(?:stable|RC|beta|alpha|dev)$`, case-insensitive.
fn strip_flag(s: &[u8]) -> &[u8] {
    const FLAGS: [&[u8]; 5] = [b"stable", b"rc", b"beta", b"alpha", b"dev"];
    for flag in FLAGS {
        let Some(at) = s.len().checked_sub(flag.len() + 1) else {
            continue;
        };
        if s.get(at) == Some(&b'@')
            && s.get(at + 1..)
                .is_some_and(|f| f.eq_ignore_ascii_case(flag))
        {
            return s.get(..at).unwrap_or_default();
        }
    }
    s
}

pub(crate) fn parse(input: &[u8]) -> Result<Composer, &'static str> {
    if input.contains(&b'\0') {
        return Err("NUL");
    }
    let trimmed = trim_php(input);
    if trimmed.iter().any(u8::is_ascii_control) {
        return Err("control character");
    }
    let normalized = normalize(parsed_text(trimmed))?;
    // PHP's strtol saturates: every number must be one it reads exactly.
    let mut c = Cursor::new(&normalized);
    while !c.at_end() {
        match c.digits() {
            Some(d) if cmp_digits(d, LONG_MAX) == Ordering::Greater => {
                return Err("a number over 2^63 - 1");
            }
            Some(_) => {}
            None => c.pos += 1,
        }
    }
    Ok(Composer {
        parts: canonical_parts(&normalized),
    })
}

/// `VersionParser::normalize` after the alias and the stability flag are gone.
fn normalize(version: &[u8]) -> Result<Vec<u8>, &'static str> {
    if matches!(version, b"master" | b"trunk" | b"default")
        || version
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"dev-"))
    {
        return Err("a dev- branch, which has no order against releases");
    }
    let version = strip_metadata(version);
    if let Some(v) = classical(version).or_else(|| date(version)) {
        return Ok(v);
    }
    // `(.*?)[.-]?dev$`, case-insensitive: a numeric branch.
    if let Some(at) = version.len().checked_sub(3)
        && version
            .get(at..)
            .is_some_and(|d| d.eq_ignore_ascii_case(b"dev"))
    {
        let mut name = version.get(..at).unwrap_or_default();
        if let Some((&last, rest)) = name.split_last()
            && (last == b'.' || last == b'-')
        {
            name = rest;
        }
        if let Some(v) = numeric_branch(name) {
            return Ok(v);
        }
    }
    Err("not a Composer version")
}

/// `^([^,\s+]++)\+[^\s]++$`: the version without its build metadata.
fn strip_metadata(s: &[u8]) -> &[u8] {
    let first = s
        .iter()
        .take_while(|&&c| c != b',' && c != b'+' && !is_pcre_space(c))
        .count();
    let metadata = s.get(first..).and_then(|r| r.strip_prefix(b"+"));
    match metadata {
        Some(m) if first > 0 && !m.is_empty() && !m.iter().any(|&c| is_pcre_space(c)) => {
            s.get(..first).unwrap_or_default()
        }
        _ => s,
    }
}

/// An optional `v` or `V`.
fn skip_v(c: &mut Cursor<'_>) {
    if matches!(c.peek(), Some(b'v' | b'V')) {
        c.pos += 1;
    }
}

/// `^v?(\d{1,5}+)(\.\d++)?(\.\d++)?(\.\d++)?` then the modifier.
fn classical(s: &[u8]) -> Option<Vec<u8>> {
    let mut c = Cursor::new(s);
    skip_v(&mut c);
    let major = c.digits()?;
    // `\d{1,5}+` takes five digits of a longer run, and nothing after it reads a digit.
    if major.len() > 5 {
        return None;
    }
    let mut out = major.to_vec();
    let mut parts = 1;
    while parts < 4 && c.peek() == Some(b'.') && c.at(1).is_some_and(|b| b.is_ascii_digit()) {
        c.pos += 1;
        out.push(b'.');
        out.extend_from_slice(c.digits().unwrap_or_default());
        parts += 1;
    }
    for _ in parts..4 {
        out.extend_from_slice(b".0");
    }
    let m = modifier(c.rest())?;
    Some(with_modifier(out, &m))
}

/// `^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})` then the modifier, its non-digits
/// becoming dots.
fn date(s: &[u8]) -> Option<Vec<u8>> {
    let mut c = Cursor::new(s);
    skip_v(&mut c);
    let rest = c.rest();
    let run = rest
        .iter()
        .take_while(|&&b| b.is_ascii_digit() || matches!(b, b'.' | b':' | b'-'))
        .count();
    // The modifier never reads a digit or `:`, and reads at most two separators (`.-dev`)
    // before a word or the end, so the date ends at the run's end or one or two bytes before.
    for drop in 0..=2 {
        let Some(len) = run.checked_sub(drop) else {
            break;
        };
        let (Some(d), Some(tail)) = (rest.get(..len), rest.get(len..)) else {
            break;
        };
        if date_shape(d)
            && let Some(m) = modifier(tail)
        {
            let out = d
                .iter()
                .map(|&b| if b.is_ascii_digit() { b } else { b'.' })
                .collect();
            return Some(with_modifier(out, &m));
        }
    }
    None
}

/// Whether `d` is exactly `\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2}`. That pattern
/// reads at most 30 bytes, so the search over (position, groups) is bounded.
fn date_shape(d: &[u8]) -> bool {
    const MAX: usize = 30;
    if d.len() > MAX || !d.get(..4).is_some_and(|y| y.iter().all(u8::is_ascii_digit)) {
        return false;
    }
    // reach[pos][two][short]: `d[..pos]` read with `two` two-digit groups and `short` shorter
    // ones.
    let mut reach = [[[false; 3]; 7]; MAX + 1];
    if let Some(r) = reach
        .get_mut(4)
        .and_then(|r| r.get_mut(0))
        .and_then(|r| r.get_mut(0))
    {
        *r = true;
    }
    let digits_at = |pos: usize, n: usize| {
        d.get(pos..pos + n)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
    };
    for pos in 4..d.len() {
        for two in 0..=6 {
            for short in 0..=2 {
                let reached = reach
                    .get(pos)
                    .and_then(|r| r.get(two))
                    .and_then(|r| r.get(short))
                    .copied()
                    .unwrap_or(false);
                if !reached {
                    continue;
                }
                let starts = if matches!(d.get(pos), Some(b'.' | b':' | b'-')) {
                    [Some(pos), Some(pos + 1)]
                } else {
                    [Some(pos), None]
                };
                for start in starts.into_iter().flatten() {
                    if short == 0 && two < 6 && digits_at(start, 2) {
                        mark(&mut reach, start + 2, two + 1, 0);
                    }
                    if two >= 1 && short < 2 {
                        for n in 1..=3 {
                            if digits_at(start, n) {
                                mark(&mut reach, start + n, two, short + 1);
                            }
                        }
                    }
                }
            }
        }
    }
    reach
        .get(d.len())
        .is_some_and(|r| r.iter().skip(1).any(|s| s.iter().any(|&b| b)))
}

fn mark(reach: &mut [[[bool; 3]; 7]], pos: usize, two: usize, short: usize) {
    if let Some(r) = reach
        .get_mut(pos)
        .and_then(|r| r.get_mut(two))
        .and_then(|r| r.get_mut(short))
    {
        *r = true;
    }
}

struct Modifier<'a> {
    stability: Option<&'a [u8]>,
    numbers: &'a [u8],
    dev: bool,
}

/// The stability words in the pattern's alternation order.
const STABILITIES: [&[u8]; 9] = [
    b"stable", b"beta", b"b", b"rc", b"alpha", b"a", b"patch", b"pl", b"p",
];

/// `[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\d+)*+)?)?([.-]?dev)?$`,
/// case-insensitive, on the whole of `s`. Taking a leading separator is never worse than
/// leaving it (only `[.-]?dev` could read it, and `dev` alone matches then), and each
/// alternative is tried in order, as the regex backtracks.
fn modifier(s: &[u8]) -> Option<Modifier<'_>> {
    let s = match s.first() {
        Some(b'.' | b'_' | b'-') => s.get(1..).unwrap_or_default(),
        _ => s,
    };
    for word in STABILITIES {
        let Some(after) = s
            .get(..word.len())
            .filter(|w| w.eq_ignore_ascii_case(word))
            .and_then(|_| s.get(word.len()..))
        else {
            continue;
        };
        let mut c = Cursor::new(after);
        loop {
            let start = c.pos;
            if matches!(c.peek(), Some(b'.' | b'-')) {
                c.pos += 1;
            }
            if c.digits().is_none() {
                c.pos = start;
                break;
            }
        }
        let numbers = after.get(..c.pos).unwrap_or_default();
        if let Some(dev) = dev_suffix(c.rest()) {
            return Some(Modifier {
                stability: s.get(..word.len()),
                numbers,
                dev,
            });
        }
    }
    dev_suffix(s).map(|dev| Modifier {
        stability: None,
        numbers: b"",
        dev,
    })
}

/// `([.-]?dev)?$`, case-insensitive: whether `dev` is there, or `None` when it doesn't match.
fn dev_suffix(s: &[u8]) -> Option<bool> {
    if s.is_empty() {
        return Some(false);
    }
    let s = match s.first() {
        Some(b'.' | b'-') => s.get(1..).unwrap_or_default(),
        _ => s,
    };
    s.eq_ignore_ascii_case(b"dev").then_some(true)
}

/// `normalize`'s "add version modifiers".
fn with_modifier(mut out: Vec<u8>, m: &Modifier<'_>) -> Vec<u8> {
    if let Some(word) = m.stability {
        // Compared exactly: `STABLE` falls through and is appended.
        if word == b"stable" {
            return out;
        }
        out.push(b'-');
        let lower = word.to_ascii_lowercase();
        let expanded: &[u8] = match lower.as_slice() {
            b"a" => b"alpha",
            b"b" => b"beta",
            b"p" | b"pl" => b"patch",
            b"rc" => b"RC",
            other => other,
        };
        out.extend_from_slice(expanded);
        let skip = m
            .numbers
            .iter()
            .take_while(|&&c| c == b'.' || c == b'-')
            .count();
        out.extend_from_slice(m.numbers.get(skip..).unwrap_or_default());
    }
    if m.dev {
        out.extend_from_slice(b"-dev");
    }
    out
}

/// `normalizeBranch` when it yields a number: `^v?(\d++)(\.(?:\d++|[xX*])){0,3}$` on the
/// trimmed name, missing parts and wildcards becoming 9999999, then `-dev`.
fn numeric_branch(name: &[u8]) -> Option<Vec<u8>> {
    let mut c = Cursor::new(trim_php(name));
    skip_v(&mut c);
    let mut out = c.digits()?.to_vec();
    let mut parts = 1;
    while parts < 4 && c.eat(b'.') {
        out.push(b'.');
        if let Some(d) = c.digits() {
            out.extend_from_slice(d);
        } else if matches!(c.peek(), Some(b'x' | b'X' | b'*')) {
            c.pos += 1;
            out.extend_from_slice(b"9999999");
        } else {
            return None;
        }
        parts += 1;
    }
    if !c.at_end() {
        return None;
    }
    for _ in parts..4 {
        out.extend_from_slice(b".9999999");
    }
    out.extend_from_slice(b"-dev");
    Some(out)
}

/// `php_canonicalize_version`, then the dot-separated parts.
fn canonical_parts(version: &[u8]) -> Vec<Part> {
    let is_dig = |c: u8| c.is_ascii_digit();
    let is_ndig = |c: u8| !c.is_ascii_digit() && c != b'.';
    let mut buf = Vec::with_capacity(version.len() * 2);
    if let Some((&first, rest)) = version.split_first() {
        buf.push(first);
        let mut lp = first;
        for &p in rest {
            let lq = buf.last().copied().unwrap_or(b'.');
            if matches!(p, b'-' | b'_' | b'+') {
                if lq != b'.' {
                    buf.push(b'.');
                }
            } else if (is_ndig(lp) && is_dig(p)) || (is_dig(lp) && is_ndig(p)) {
                if lq != b'.' {
                    buf.push(b'.');
                }
                buf.push(p);
            } else if !p.is_ascii_alphanumeric() {
                if lq != b'.' {
                    buf.push(b'.');
                }
            } else {
                buf.push(p);
            }
            lp = p;
        }
        if buf.last() == Some(&b'.') {
            buf.pop();
        }
    }
    buf.split(|&c| c == b'.')
        .map(|part| {
            if part.first().is_some_and(u8::is_ascii_digit) {
                Part::Number(part.into())
            } else {
                Part::Word(special_form(part))
            }
        })
        .collect()
}

/// `compare_special_version_forms`' table: the first name the part starts with.
fn special_form(part: &[u8]) -> i8 {
    const FORMS: [(&[u8], i8); 10] = [
        (b"dev", 0),
        (b"alpha", 1),
        (b"a", 1),
        (b"beta", 2),
        (b"b", 2),
        (b"RC", 3),
        (b"rc", 3),
        (b"#", NUMBER_FORM),
        (b"pl", 5),
        (b"p", 5),
    ];
    FORMS
        .iter()
        .find(|(name, _)| part.starts_with(name))
        .map_or(-1, |&(_, order)| order)
}

fn compare_parts(a: &Part, b: &Part) -> Ordering {
    match (a, b) {
        (Part::Number(x), Part::Number(y)) => cmp_digits(x, y),
        (Part::Word(x), Part::Word(y)) => x.cmp(y),
        (Part::Number(_), Part::Word(y)) => NUMBER_FORM.cmp(y),
        (Part::Word(x), Part::Number(_)) => x.cmp(&NUMBER_FORM),
    }
}

/// `php_version_compare`: part by part, then the longer side's rest against `#N#`.
pub(crate) fn compare(a: &Composer, b: &Composer) -> Ordering {
    let (x, y) = (&a.parts, &b.parts);
    for (l, r) in x.iter().zip(y) {
        let order = compare_parts(l, r);
        if order != Ordering::Equal {
            return order;
        }
    }
    let n = x.len().min(y.len());
    match x.len().cmp(&y.len()) {
        Ordering::Greater => rest_against_number(x.get(n..).unwrap_or_default()),
        Ordering::Less => rest_against_number(y.get(n..).unwrap_or_default()).reverse(),
        Ordering::Equal => Ordering::Equal,
    }
}

/// The rest of the longer version against `#N#`: a number there is greater, and a word
/// compares by its form. (A word never has the number form: only a part starting with `#`
/// would, and canonicalizing turns `#` into a separator; so PHP's recursion never happens.)
fn rest_against_number(rest: &[Part]) -> Ordering {
    match rest.first() {
        Some(Part::Number(_)) => Ordering::Greater,
        Some(Part::Word(form)) => form.cmp(&NUMBER_FORM),
        None => Ordering::Equal,
    }
}
