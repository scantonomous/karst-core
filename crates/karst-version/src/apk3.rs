//! Alpine versions: apk-tools 3's `apk_version_validate` and `apk_version_compare`
//! (apk-tools 3.0.9, src/version.c).
//!
//! Grammar: `digits{.digits}...{letter}{_suffix{digits}}...{~hash}{-rdigits}`, where a suffix
//! is one of alpha, beta, pre, rc (pre-releases, before the bare version) or cvs, svn, git, hg,
//! p (after it), the hash is lower-case hex, and the letter is a single `a`-`z`. Numbers above
//! 2^64 - 1 are invalid.
//!
//! Versions compare token by token while both have the same kind of token: numbers
//! numerically (but a component after a `.` with a leading zero on either side compares as a
//! string), the letter and the hash as strings, suffixes by the order above. When one version
//! runs out or the kinds differ, a pre-release suffix sorts first, then whichever token kind
//! comes earlier in the grammar sorts last (more components is newer; the end of the string
//! sorts before `-r1`).
//!
//! apk compares invalid versions too, token by token; Karst rejects them (cannot compare).
//! Alpine 3.23 and later ship apk-tools 3; earlier releases use apk-tools 2 (apk2.rs), which
//! orders some versions differently.

use std::cmp::Ordering;

use crate::digit_run;

/// Token kinds, in the grammar's order (`enum PARTS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    InitialDigit,
    Digit,
    Letter,
    Suffix,
    SuffixNo,
    CommitHash,
    RevisionNo,
    End,
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    /// The token's text: digits, the letter, the suffix or the hash.
    value: Box<[u8]>,
    /// For number tokens.
    number: u64,
    /// For suffix tokens: the index in `SUFFIXES`.
    suffix: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct Apk {
    tokens: Vec<Token>,
}

/// Suffixes in order; `SUFFIX_NONE` (the bare version) sits between the pre-release ones and
/// the rest.
const SUFFIXES: [&[u8]; 9] = [
    b"alpha", b"beta", b"pre", b"rc", b"cvs", b"svn", b"git", b"hg", b"p",
];
const SUFFIX_NONE: usize = 4;

pub(crate) fn parse(s: &[u8]) -> Result<Apk, &'static str> {
    let mut tokens = Vec::new();
    let mut pos = 0;
    let (number, len) = digits(s).ok_or("must start with a number")?;
    tokens.push(Token {
        kind: Kind::InitialDigit,
        value: s.get(..len).unwrap_or_default().into(),
        number,
        suffix: 0,
    });
    pos += len;
    while let Some(&c) = s.get(pos) {
        let last = tokens.last().map_or(Kind::InitialDigit, |t| t.kind);
        let rest = s.get(pos..).unwrap_or_default();
        let token = match c {
            b'a'..=b'z' => {
                if last > Kind::Digit {
                    return Err("letter out of place");
                }
                pos += 1;
                text_token(Kind::Letter, rest.get(..1).unwrap_or_default())
            }
            b'.' | b'0'..=b'9' => {
                let mut digits_at = rest;
                if c == b'.' {
                    if last > Kind::Digit {
                        return Err("'.' out of place");
                    }
                    pos += 1;
                    digits_at = rest.get(1..).unwrap_or_default();
                }
                let kind = match last {
                    Kind::InitialDigit | Kind::Digit => Kind::Digit,
                    Kind::Suffix => Kind::SuffixNo,
                    Kind::Letter
                    | Kind::SuffixNo
                    | Kind::CommitHash
                    | Kind::RevisionNo
                    | Kind::End => return Err("number out of place"),
                };
                let (number, len) = digits(digits_at).ok_or("expected a number")?;
                pos += len;
                Token {
                    kind,
                    value: digits_at.get(..len).unwrap_or_default().into(),
                    number,
                    suffix: 0,
                }
            }
            b'_' => {
                if last > Kind::SuffixNo {
                    return Err("suffix out of place");
                }
                let name = rest.get(1..).unwrap_or_default();
                let len = name.iter().take_while(|c| c.is_ascii_lowercase()).count();
                let name = name.get(..len).unwrap_or_default();
                let suffix = SUFFIXES
                    .iter()
                    .position(|s| *s == name)
                    .ok_or("unknown suffix")?;
                pos += 1 + len;
                Token {
                    suffix,
                    ..text_token(Kind::Suffix, name)
                }
            }
            b'~' => {
                if last >= Kind::CommitHash {
                    return Err("hash out of place");
                }
                let hash = rest.get(1..).unwrap_or_default();
                let len = hash
                    .iter()
                    .take_while(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
                    .count();
                if len == 0 {
                    return Err("empty hash");
                }
                pos += 1 + len;
                text_token(Kind::CommitHash, hash.get(..len).unwrap_or_default())
            }
            b'-' => {
                if last >= Kind::RevisionNo || rest.get(1) != Some(&b'r') {
                    return Err("expected -r and a revision");
                }
                let digits_at = rest.get(2..).unwrap_or_default();
                let (number, len) = digits(digits_at).ok_or("expected a revision number")?;
                pos += 2 + len;
                Token {
                    kind: Kind::RevisionNo,
                    value: digits_at.get(..len).unwrap_or_default().into(),
                    number,
                    suffix: 0,
                }
            }
            _ => return Err("unexpected character"),
        };
        tokens.push(token);
    }
    Ok(Apk { tokens })
}

fn text_token(kind: Kind, value: &[u8]) -> Token {
    Token {
        kind,
        value: value.into(),
        number: 0,
        suffix: 0,
    }
}

/// `apk_blob_pull_uint`: one or more digits, as a number that must fit in 64 bits.
fn digits(s: &[u8]) -> Option<(u64, usize)> {
    let len = digit_run(s);
    if len == 0 {
        return None;
    }
    let mut value: u64 = 0;
    for &d in s.get(..len)? {
        value = value.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    Some((value, len))
}

fn token_cmp(a: &Token, b: &Token) -> Ordering {
    match a.kind {
        Kind::Digit if a.value.first() == Some(&b'0') || b.value.first() == Some(&b'0') => {
            a.value.cmp(&b.value)
        }
        Kind::Digit | Kind::InitialDigit | Kind::SuffixNo | Kind::RevisionNo => {
            a.number.cmp(&b.number)
        }
        Kind::Letter | Kind::CommitHash | Kind::End => a.value.cmp(&b.value),
        Kind::Suffix => a.suffix.cmp(&b.suffix),
    }
}

pub(crate) fn compare(a: &Apk, b: &Apk) -> Ordering {
    let kind = |t: Option<&Token>| t.map_or(Kind::End, |t| t.kind);
    let mut i = 0;
    let (mut ta, mut tb) = (a.tokens.first(), b.tokens.first());
    while kind(ta) == kind(tb) && kind(ta) != Kind::End {
        if let (Some(x), Some(y)) = (ta, tb) {
            let order = token_cmp(x, y);
            if order != Ordering::Equal {
                return order;
            }
        }
        i += 1;
        ta = a.tokens.get(i);
        tb = b.tokens.get(i);
    }
    let (ka, kb) = (kind(ta), kind(tb));
    if ka == kb {
        return Ordering::Equal;
    }
    // A pre-release suffix sorts before whatever the other version has here.
    if let Some(t) = ta
        && t.kind == Kind::Suffix
        && t.suffix < SUFFIX_NONE
    {
        return Ordering::Less;
    }
    if let Some(t) = tb
        && t.kind == Kind::Suffix
        && t.suffix < SUFFIX_NONE
    {
        return Ordering::Greater;
    }
    // Otherwise the version whose next token comes later in the grammar is older.
    kb.cmp(&ka)
}
