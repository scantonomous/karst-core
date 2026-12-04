//! PEP 440, as `packaging.version.Version` (packaging 26) parses and orders it.
//!
//! packaging matches `\s*` VERSION_PATTERN `\s*` case-insensitively, with possessive groups:
//! once the pre-release, post-release, dev-release or local group has matched, it is never
//! given back. This parser takes each group greedily in the same order and never backtracks
//! into one, which is that semantics, and runs in one pass.
//!
//! - `v` prefix; epoch `N!`; release `N(.N)*`;
//! - pre-release `[._-]?(alpha|a|beta|b|preview|pre|c|rc)[._-]?N?`, normalized to a, b, rc;
//! - post-release `-N`, or `[._-]?(post|rev|r)[._-]?N?`;
//! - dev-release `[._-]?dev[._-]?N?`;
//! - local `+seg([._-]seg)*`, segments of `[a-z0-9]`, compared numerically when all digits,
//!   else as lower-case strings (strings before numbers).
//!
//! The order is packaging's `_cmpkey`: epoch, release without trailing zeros, then
//! (pre, post, dev) with a dev-only release before every pre-release, then local (absent
//! first). Numbers have no bound. Deviation: packaging also strips non-ASCII whitespace;
//! Karst rejects any non-ASCII input.

use std::cmp::Ordering;

use crate::cursor::Cursor;
use crate::{cmp_digits, digit_run};

#[derive(Debug, Clone)]
pub(crate) struct Pep440 {
    epoch: Box<[u8]>,
    /// The release segment without trailing zeros.
    release: Vec<Box<[u8]>>,
    /// Rank (a = 0, b = 1, rc = 2) and number.
    pre: Option<(u8, Box<[u8]>)>,
    post: Option<Box<[u8]>>,
    dev: Option<Box<[u8]>>,
    local: Option<Vec<Local>>,
}

#[derive(Debug, Clone)]
enum Local {
    Str(Box<[u8]>),
    Num(Box<[u8]>),
}

/// Pre-release spellings in the pattern's alternation order, and each one's rank.
const PRE: [&[u8]; 8] = [
    b"alpha", b"a", b"beta", b"b", b"preview", b"pre", b"c", b"rc",
];
const PRE_RANK: [u8; 8] = [0, 0, 1, 1, 2, 2, 2, 2];
const POST: [&[u8]; 3] = [b"post", b"rev", b"r"];

pub(crate) fn parse(input: &[u8]) -> Result<Pep440, &'static str> {
    let s = trim_python(input);
    let mut c = Cursor::new(s);
    if matches!(c.peek(), Some(b'v' | b'V')) {
        c.pos += 1;
    }

    // Epoch: digits then `!`, or no epoch at all.
    let mut epoch: Box<[u8]> = Box::from(&b"0"[..]);
    let start = c.pos;
    if let Some(n) = c.digits()
        && c.peek() == Some(b'!')
    {
        epoch = n.into();
        c.pos += 1;
    } else {
        c.pos = start;
    }

    // Release: N(.N)*
    let mut release: Vec<Box<[u8]>> = Vec::new();
    match c.digits() {
        Some(n) => release.push(n.into()),
        None => return Err("expected a release number"),
    }
    while c.peek() == Some(b'.') && c.at(1).is_some_and(|b| b.is_ascii_digit()) {
        c.pos += 1;
        if let Some(n) = c.digits() {
            release.push(n.into());
        }
    }
    while release.last().is_some_and(|n| n.iter().all(|&d| d == b'0')) {
        release.pop();
    }

    // Pre-release.
    let mut pre = None;
    let start = c.pos;
    separator(&mut c);
    if let Some(i) = c.word_ignore_case(&PRE) {
        separator(&mut c);
        let rank = PRE_RANK.get(i).copied().unwrap_or(2);
        pre = Some((rank, number_or_zero(c.digits())));
    } else {
        c.pos = start;
    }

    // Post-release: `-N`, or the spelled-out form.
    let mut post = None;
    let start = c.pos;
    if c.peek() == Some(b'-') && c.at(1).is_some_and(|b| b.is_ascii_digit()) {
        c.pos += 1;
        post = Some(number_or_zero(c.digits()));
    } else {
        separator(&mut c);
        if c.word_ignore_case(&POST).is_some() {
            separator(&mut c);
            post = Some(number_or_zero(c.digits()));
        } else {
            c.pos = start;
        }
    }

    // Dev-release.
    let mut dev = None;
    let start = c.pos;
    separator(&mut c);
    if c.word_ignore_case(&[b"dev"]).is_some() {
        separator(&mut c);
        dev = Some(number_or_zero(c.digits()));
    } else {
        c.pos = start;
    }

    // Local version.
    let mut local_version = None;
    if c.eat(b'+') {
        local_version = Some(local(&mut c)?);
    }

    if !c.at_end() {
        return Err("not a PEP 440 version");
    }
    Ok(Pep440 {
        epoch,
        release,
        pre,
        post,
        dev,
        local: local_version,
    })
}

fn number_or_zero(n: Option<&[u8]>) -> Box<[u8]> {
    Box::from(n.unwrap_or(b"0"))
}

/// Python's `\s` among ASCII characters: what `str.isspace` accepts.
fn is_python_space(c: u8) -> bool {
    matches!(
        c,
        b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c' | b'\x1c'..=b'\x1f'
    )
}

pub(crate) fn trim_python(s: &[u8]) -> &[u8] {
    let start = s.iter().take_while(|&&c| is_python_space(c)).count();
    let s = s.get(start..).unwrap_or_default();
    let end = s.len() - s.iter().rev().take_while(|&&c| is_python_space(c)).count();
    s.get(..end).unwrap_or_default()
}

/// An optional `.`, `_` or `-`.
fn separator(c: &mut Cursor<'_>) {
    if matches!(c.peek(), Some(b'.' | b'_' | b'-')) {
        c.pos += 1;
    }
}

/// `seg([._-]seg)*` with segments of `[A-Za-z0-9]+`, split and normalized.
fn local(c: &mut Cursor<'_>) -> Result<Vec<Local>, &'static str> {
    let mut segments = Vec::new();
    loop {
        let seg = c.take_while(|b| b.is_ascii_alphanumeric());
        if seg.is_empty() {
            return Err("empty local version segment");
        }
        segments.push(if digit_run(seg) == seg.len() {
            Local::Num(seg.into())
        } else {
            Local::Str(seg.to_ascii_lowercase().into())
        });
        // A separator continues the local version only when a segment follows it.
        if matches!(c.peek(), Some(b'.' | b'_' | b'-'))
            && c.at(1).is_some_and(|b| b.is_ascii_alphanumeric())
        {
            c.pos += 1;
        } else {
            return Ok(segments);
        }
    }
}

/// packaging's suffix tuple: (pre rank, pre number, post rank, post number, dev rank, dev
/// number), with ranks as small integers and numbers as digit strings.
fn suffix(v: &Pep440) -> (i8, &[u8], u8, &[u8], u8, &[u8]) {
    let (pre_rank, pre_n): (i8, &[u8]) = match &v.pre {
        None if v.post.is_none() && v.dev.is_some() => (-1, b"0"),
        None => (3, b"0"),
        Some((rank, n)) => (i8::try_from(*rank).unwrap_or(i8::MAX), n),
    };
    let (post_rank, post_n): (u8, &[u8]) = match &v.post {
        None => (0, b"0"),
        Some(n) => (1, n),
    };
    let (dev_rank, dev_n): (u8, &[u8]) = match &v.dev {
        None => (1, b"0"),
        Some(n) => (0, n),
    };
    (pre_rank, pre_n, post_rank, post_n, dev_rank, dev_n)
}

pub(crate) fn compare(a: &Pep440, b: &Pep440) -> Ordering {
    let (sa, sb) = (suffix(a), suffix(b));
    cmp_digits(&a.epoch, &b.epoch)
        .then_with(|| cmp_seq(&a.release, &b.release, |x, y| cmp_digits(x, y)))
        .then_with(|| sa.0.cmp(&sb.0))
        .then_with(|| cmp_digits(sa.1, sb.1))
        .then_with(|| sa.2.cmp(&sb.2))
        .then_with(|| cmp_digits(sa.3, sb.3))
        .then_with(|| sa.4.cmp(&sb.4))
        .then_with(|| cmp_digits(sa.5, sb.5))
        .then_with(|| match (&a.local, &b.local) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(x), Some(y)) => cmp_seq(x, y, cmp_local),
        })
}

fn cmp_local(a: &Local, b: &Local) -> Ordering {
    match (a, b) {
        (Local::Num(x), Local::Num(y)) => cmp_digits(x, y),
        (Local::Str(_), Local::Num(_)) => Ordering::Less,
        (Local::Num(_), Local::Str(_)) => Ordering::Greater,
        (Local::Str(x), Local::Str(y)) => x.cmp(y),
    }
}

/// Python's tuple order: element by element, then the shorter first.
fn cmp_seq<T>(a: &[T], b: &[T], cmp: impl Fn(&T, &T) -> Ordering) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let order = cmp(x, y);
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}
