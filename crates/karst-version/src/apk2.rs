//! Alpine versions before 3.23: apk-tools 2's `apk_version_validate` and
//! `apk_version_compare` (apk-tools 2.14.13, src/version.c, commit 179aba9f).
//!
//! This is a port of the reference's token state machine (`get_token`, `next_token`), run the
//! same way for validation and comparison, so its quirks carry over. Where apk-tools 3
//! differs:
//!
//! - a letter may be followed by digits (`1.0a1`);
//! - after a `.`, leading zeros are a token of their own, worth minus (zeros - 1), before the
//!   remaining digits: `1.05` < `1.010`, where apk-tools 3 compares `05` and `010` as strings;
//! - suffixes match by prefix, numbers of 18 or more digits are invalid, and there is no
//!   `~hash` token;
//! - `1.`, `1.a` and `1.0-r` are valid.
//!
//! Deviation: apk-tools 2 accepts the empty string; Karst rejects it.

use std::cmp::Ordering;

// Token types (`enum PARTS`), in order.
const INVALID: i8 = -1;
const DIGIT_OR_ZERO: i8 = 0;
const DIGIT: i8 = 1;
const LETTER: i8 = 2;
const SUFFIX: i8 = 3;
const SUFFIX_NO: i8 = 4;
const REVISION_NO: i8 = 5;
const END: i8 = 6;

const PRE_SUFFIXES: [&[u8]; 4] = [b"alpha", b"beta", b"pre", b"rc"];
const POST_SUFFIXES: [&[u8]; 5] = [b"cvs", b"svn", b"git", b"hg", b"p"];

#[derive(Debug, Clone)]
pub(crate) struct Apk2 {
    text: Box<[u8]>,
}

pub(crate) fn parse(s: &[u8]) -> Result<Apk2, &'static str> {
    if s.is_empty() {
        return Err("empty");
    }
    // apk-tools 2 reads a C string, so a NUL ends the version early there; Karst refuses any
    // control byte instead of silently comparing a truncated version.
    if s.iter().any(u8::is_ascii_control) {
        return Err("a control character");
    }
    let mut t = DIGIT;
    let mut b = s;
    while t != END && t != INVALID {
        get_token(&mut t, &mut b);
    }
    if t == END {
        Ok(Apk2 { text: s.into() })
    } else {
        Err("not an apk-tools 2 version")
    }
}

/// `next_token`: the type of the token at `b`, consuming its separator.
fn next_token(t: &mut i8, b: &mut &[u8]) {
    let mut n = INVALID;
    match b.first() {
        None | Some(0) => n = END,
        Some(c) if (*t == DIGIT || *t == DIGIT_OR_ZERO) && c.is_ascii_lowercase() => n = LETTER,
        Some(c) if *t == LETTER && c.is_ascii_digit() => n = DIGIT,
        Some(c) if *t == SUFFIX && c.is_ascii_digit() => n = SUFFIX_NO,
        Some(&c) => {
            match c {
                b'.' => n = DIGIT_OR_ZERO,
                b'_' => n = SUFFIX,
                b'-' if b.get(1) == Some(&b'r') => {
                    n = REVISION_NO;
                    *b = b.get(1..).unwrap_or_default();
                }
                _ => {}
            }
            *b = b.get(1..).unwrap_or_default();
        }
    }
    if n < *t
        && !((n == DIGIT_OR_ZERO && *t == DIGIT)
            || (n == SUFFIX && *t == SUFFIX_NO)
            || (n == DIGIT && *t == LETTER))
    {
        n = INVALID;
    }
    *t = n;
}

/// `get_token`: the value of the token of type `t` at `b`; advances `b` and sets `t` to the
/// next token's type.
fn get_token(t: &mut i8, b: &mut &[u8]) -> i64 {
    if b.is_empty() {
        *t = END;
        return 0;
    }
    let mut i = 0;
    let mut nt = INVALID;
    let mut v: i64 = 0;
    match *t {
        DIGIT_OR_ZERO if b.first() == Some(&b'0') => {
            // Leading zeros: all but the last are one token, worth minus their count.
            while b.get(i + 1) == Some(&b'0') {
                i += 1;
            }
            nt = DIGIT;
            v = -i64::try_from(i).unwrap_or(i64::MAX);
        }
        DIGIT_OR_ZERO | DIGIT | SUFFIX_NO | REVISION_NO => {
            while let Some(d) = b.get(i).filter(|d| d.is_ascii_digit()) {
                v = v.wrapping_mul(10).wrapping_add(i64::from(d - b'0'));
                i += 1;
            }
            if i >= 18 {
                *t = INVALID;
                return -1;
            }
        }
        LETTER => {
            v = b.first().map_or(0, |&c| i64::from(c));
            i = 1;
        }
        SUFFIX => {
            let pre = (0_i64..).zip(PRE_SUFFIXES).find(|(_, s)| b.starts_with(s));
            let post = (0_i64..).zip(POST_SUFFIXES).find(|(_, s)| b.starts_with(s));
            match (pre, post) {
                (Some((k, s)), _) => {
                    v = k - 4;
                    i = s.len();
                }
                (None, Some((k, s))) => {
                    v = k;
                    i = s.len();
                }
                (None, None) => {
                    *t = INVALID;
                    return -1;
                }
            }
        }
        _ => {
            *t = INVALID;
            return -1;
        }
    }
    *b = b.get(i..).unwrap_or_default();
    if b.is_empty() {
        *t = END;
    } else if nt != INVALID {
        *t = nt;
    } else {
        next_token(t, b);
    }
    v
}

/// `apk_version_compare_blob_fuzzy` without fuzzy matching.
pub(crate) fn compare(a: &Apk2, b: &Apk2) -> Ordering {
    let (mut sa, mut sb): (&[u8], &[u8]) = (&a.text, &b.text);
    let (mut at, mut bt) = (DIGIT, DIGIT);
    let (mut av, mut bv) = (0, 0);
    while at == bt && at != END && at != INVALID && av == bv {
        av = get_token(&mut at, &mut sa);
        bv = get_token(&mut bt, &mut sb);
    }
    if av != bv {
        return av.cmp(&bv);
    }
    if at == bt {
        return Ordering::Equal;
    }
    // Equal so far: the longer version is newer, unless it continues with a pre-release
    // suffix.
    let (mut ta, mut tb) = (at, bt);
    if at == SUFFIX && get_token(&mut ta, &mut sa) < 0 {
        return Ordering::Less;
    }
    if bt == SUFFIX && get_token(&mut tb, &mut sb) < 0 {
        return Ordering::Greater;
    }
    bt.cmp(&at)
}
