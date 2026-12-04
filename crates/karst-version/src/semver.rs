//! SemVer 2.0.0 precedence (semver.org §11) for npm, crates.io and Go.
//!
//! The three ecosystems share the grammar and the order; they differ only in what the parser
//! accepts around it:
//!
//! - **npm** (node-semver, strict mode): at most 256 characters; surrounding whitespace is
//!   trimmed and one leading `v` allowed; major, minor and patch at most 2^53 - 1
//!   (`Number.MAX_SAFE_INTEGER`). node-semver compares a numeric pre-release identifier above
//!   2^53 - 1 as a rounded float, so Karst rejects one rather than guess.
//! - **crates.io** (the `semver` crate): no `v`, no whitespace; major, minor and patch at most
//!   2^64 - 1.
//! - **Go** (golang.org/x/mod/semver): `v1` and `v1.2` are shorthands for `v1.0.0` and
//!   `v1.2.0`, without a pre-release or build; numbers have no bound. Pseudo-versions are
//!   ordinary pre-releases and `+incompatible` is build metadata, so neither needs a rule of
//!   its own. The `v` is optional here, because OSV writes Go versions without it.
//!
//! Build metadata is checked and then ignored: it has no precedence.

use std::cmp::Ordering;

use crate::cursor::Cursor;
use crate::{cmp_digits, digit_run};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavor {
    Npm,
    Crates,
    Go,
}

#[derive(Debug, Clone)]
pub(crate) struct SemVer {
    major: Box<[u8]>,
    minor: Box<[u8]>,
    patch: Box<[u8]>,
    pre: Vec<Ident>,
}

#[derive(Debug, Clone)]
enum Ident {
    /// Only digits, without a leading zero (or exactly `0`).
    Numeric(Box<[u8]>),
    /// Any other identifier: compared as ASCII bytes.
    Alphanumeric(Box<[u8]>),
}

/// node-semver's `MAX_LENGTH`, which `Scheme::parse` enforces.
pub(crate) const NPM_MAX_LENGTH: usize = 256;
/// `Number.MAX_SAFE_INTEGER`.
const NPM_MAX_SAFE: &[u8] = b"9007199254740991";
const U64_MAX: &[u8] = b"18446744073709551615";

pub(crate) fn parse(input: &[u8], flavor: Flavor) -> Result<SemVer, &'static str> {
    let mut s = input;
    match flavor {
        Flavor::Npm => {
            // JavaScript's String.prototype.trim, restricted to ASCII.
            s = trim_js(s);
            s = s.strip_prefix(b"v").unwrap_or(s);
        }
        Flavor::Go => {
            if s.starts_with(b"go") {
                // The whole input is checked before anything after the tag is dropped.
                if !s.iter().all(|&c| c == b' ' || c.is_ascii_graphic()) {
                    return Err("control character in a Go release tag");
                }
                let semver = go_tag_to_semver(go_tag(s)).ok_or("not a Go release tag")?;
                return parse_core(semver.get(1..).unwrap_or_default(), flavor);
            }
            s = s.strip_prefix(b"v").unwrap_or(s);
        }
        Flavor::Crates => {}
    }
    parse_core(s, flavor)
}

fn parse_core(s: &[u8], flavor: Flavor) -> Result<SemVer, &'static str> {
    if s.is_empty() {
        return Err("empty");
    }
    let mut cur = Cursor::new(s);
    let major = number(&mut cur)?;
    let short = flavor == Flavor::Go;
    let zero: Box<[u8]> = Box::from(&b"0"[..]);
    if short && cur.at_end() {
        return Ok(SemVer {
            major: major.into(),
            minor: zero.clone(),
            patch: zero,
            pre: Vec::new(),
        });
    }
    expect_dot(&mut cur)?;
    let minor = number(&mut cur)?;
    if short && cur.at_end() {
        return Ok(SemVer {
            major: major.into(),
            minor: minor.into(),
            patch: zero,
            pre: Vec::new(),
        });
    }
    expect_dot(&mut cur)?;
    let patch = number(&mut cur)?;
    let mut pre = Vec::new();
    if cur.eat(b'-') {
        for ident in identifiers(&mut cur).split(|&c| c == b'.') {
            pre.push(prerelease_ident(ident, flavor)?);
        }
    }
    if cur.eat(b'+') {
        for ident in identifiers(&mut cur).split(|&c| c == b'.') {
            if ident.is_empty() {
                return Err("empty build identifier");
            }
        }
    }
    if !cur.at_end() {
        return Err("unexpected character");
    }
    let limit = match flavor {
        Flavor::Npm => Some(NPM_MAX_SAFE),
        Flavor::Crates => Some(U64_MAX),
        Flavor::Go => None,
    };
    if let Some(limit) = limit {
        for n in [major, minor, patch] {
            if cmp_digits(n, limit) == Ordering::Greater {
                return Err("number too large");
            }
        }
    }
    Ok(SemVer {
        major: major.into(),
        minor: minor.into(),
        patch: patch.into(),
        pre,
    })
}

/// golang.org/x/vuln `internal/semver.GoTagToSemver` (commit e672cbe8): a Go release tag
/// (`go1.22.1`, `go1.21rc2`, `go1.20-pre4`, `go1`) as the semver it stands for (`v1.22.1`,
/// `v1.21.0-rc.2`, `v1.20.0-pre.4`, `v1.0.0`). Only the tag's first whitespace-separated field
/// counts (`strings.Fields(tag)[0]`); the pattern is
/// `^go(\d+\.\d+)(\.\d+|)((beta|rc|-pre)(\d+))?$`, and `go1.0` maps to nothing.
fn go_tag_to_semver(tag: &[u8]) -> Option<Vec<u8>> {
    match tag {
        b"go1" => return Some(b"v1.0.0".to_vec()),
        b"go1.0" => return None,
        _ => {}
    }
    let mut c = Cursor::new(tag.strip_prefix(b"go")?);
    let major = c.digits()?;
    if !c.eat(b'.') {
        return None;
    }
    let minor = c.digits()?;
    let patch = if c.eat(b'.') { Some(c.digits()?) } else { None };
    let kinds: [&[u8]; 3] = [b"beta", b"rc", b"-pre"];
    let pre = match kinds.iter().find(|k| c.rest().starts_with(k)) {
        Some(&kind) => {
            c.pos += kind.len();
            Some((kind, c.digits()?))
        }
        None => None,
    };
    if !c.at_end() {
        return None;
    }
    let mut v = b"v".to_vec();
    v.extend_from_slice(major);
    v.push(b'.');
    v.extend_from_slice(minor);
    v.push(b'.');
    v.extend_from_slice(patch.unwrap_or(b"0"));
    if let Some((kind, n)) = pre {
        if !kind.starts_with(b"-") {
            v.push(b'-');
        }
        v.extend_from_slice(kind);
        v.push(b'.');
        v.extend_from_slice(n);
    }
    Some(v)
}

/// The part of `input` the scheme reads, which is what a [`crate::Version`] keeps: a Go
/// release tag's first whitespace-separated field (`strings.Fields(tag)[0]`), npm's input
/// without surrounding whitespace, and otherwise all of it.
pub(crate) fn parsed_text(input: &[u8], flavor: Flavor) -> &[u8] {
    match flavor {
        Flavor::Go if input.starts_with(b"go") => go_tag(input),
        Flavor::Npm => trim_js(input),
        Flavor::Go | Flavor::Crates => input,
    }
}

/// A Go tag's first field. Go's `unicode.IsSpace`, among ASCII characters, separates fields.
fn go_tag(input: &[u8]) -> &[u8] {
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
    Cursor::new(input).take_while(|c| !space(c))
}

/// Trims the whitespace JavaScript's `trim` removes, among ASCII characters.
fn trim_js(s: &[u8]) -> &[u8] {
    let space = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
    let start = s.iter().take_while(|c| space(c)).count();
    let s = s.get(start..).unwrap_or_default();
    let end = s.len() - s.iter().rev().take_while(|c| space(c)).count();
    s.get(..end).unwrap_or_default()
}

fn prerelease_ident(ident: &[u8], flavor: Flavor) -> Result<Ident, &'static str> {
    if ident.is_empty() {
        return Err("empty pre-release identifier");
    }
    if digit_run(ident) == ident.len() {
        if ident.len() > 1 && ident.first() == Some(&b'0') {
            return Err("leading zero in a numeric pre-release identifier");
        }
        if flavor == Flavor::Npm && cmp_digits(ident, NPM_MAX_SAFE) == Ordering::Greater {
            return Err("numeric pre-release identifier above 2^53 - 1");
        }
        return Ok(Ident::Numeric(ident.into()));
    }
    Ok(Ident::Alphanumeric(ident.into()))
}

fn expect_dot(cur: &mut Cursor<'_>) -> Result<(), &'static str> {
    if cur.eat(b'.') {
        Ok(())
    } else {
        Err("expected major.minor.patch")
    }
}

/// A version number: `0`, or digits without a leading zero.
fn number<'a>(cur: &mut Cursor<'a>) -> Result<&'a [u8], &'static str> {
    let n = cur.digits().ok_or("expected a number")?;
    if n.len() > 1 && n.first() == Some(&b'0') {
        return Err("leading zero in a version number");
    }
    Ok(n)
}

/// Dot-separated identifiers of `[0-9A-Za-z-]`, up to `+` or the end. Empty identifiers are
/// left for the caller to reject.
fn identifiers<'a>(cur: &mut Cursor<'a>) -> &'a [u8] {
    cur.take_while(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
}

pub(crate) fn compare(a: &SemVer, b: &SemVer) -> Ordering {
    cmp_digits(&a.major, &b.major)
        .then_with(|| cmp_digits(&a.minor, &b.minor))
        .then_with(|| cmp_digits(&a.patch, &b.patch))
        .then_with(|| compare_pre(&a.pre, &b.pre))
}

fn compare_pre(a: &[Ident], b: &[Ident]) -> Ordering {
    // A version without a pre-release has the higher precedence.
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (x, y) in a.iter().zip(b) {
        let order = match (x, y) {
            (Ident::Numeric(x), Ident::Numeric(y)) => cmp_digits(x, y),
            (Ident::Numeric(_), Ident::Alphanumeric(_)) => Ordering::Less,
            (Ident::Alphanumeric(_), Ident::Numeric(_)) => Ordering::Greater,
            (Ident::Alphanumeric(x), Ident::Alphanumeric(y)) => x.cmp(y),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}
