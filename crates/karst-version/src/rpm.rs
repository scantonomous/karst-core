//! RPM versions: `[epoch:]version[-release]`, segments compared with `rpmvercmp`
//! (rpm 6.1.0, commit f832c7e6).
//!
//! The epoch is the leading digits when a `:` follows them (an empty one is `0`; a missing one
//! counts as `0`); the release is everything after the last `-` (`parseEVR`,
//! rpmio/rpmver.cc lines 23-57).
//!
//! Two orders, both rpm's:
//!
//! - [`compare`] is `rpmverCmp` (rpmio/rpmver.cc lines 104-127, unchanged since rpm 4.16):
//!   epoch, version, release, each with `rpmvercmp`, where `compare_values` puts a version
//!   with a release after the same version without one. This is the sort order.
//! - [`overlaps`] is `rpmverOverlap` (lines 59-102), which decides whether a package (sense
//!   `=`) satisfies a dependency bound, and depends on the operator, so it cannot be a single
//!   order. When the versions are equal and only the package has a release, the package
//!   matches when the bound's operator includes `=`; when only the bound has a release, the
//!   package matches whatever the operator (`1.2.3` satisfies `< 1.2.3-4.el9`). Constraints
//!   use it.
//!
//! `rpmvercmp` splits on anything that is not an ASCII letter or digit, compares digit runs
//! as numbers (any length) and letter runs as strings, puts a digit run above a letter run,
//! sorts `~` before everything (even the end) and `^` after the end but before anything
//! else.
//!
//! Deviations, for hostile input: Karst rejects an empty version or release, and any byte
//! outside printable ASCII (rpm treats non-ASCII bytes as separators, so `1.α` equals `1.β`).

use std::cmp::Ordering;

use crate::digit_run;

#[derive(Debug, Clone)]
pub(crate) struct Evr {
    epoch: Option<Box<[u8]>>,
    version: Box<[u8]>,
    release: Option<Box<[u8]>>,
}

pub(crate) fn parse(s: &[u8]) -> Result<Evr, &'static str> {
    if s.is_empty() {
        return Err("empty");
    }
    if !s.iter().all(u8::is_ascii_graphic) {
        return Err("not printable ASCII");
    }
    // parseEVR: the epoch is the leading digits when a ':' follows them.
    let digits = digit_run(s);
    let (epoch, rest) = if s.get(digits) == Some(&b':') {
        let epoch = s.get(..digits).unwrap_or_default();
        let epoch: &[u8] = if epoch.is_empty() { b"0" } else { epoch };
        (Some(epoch.into()), s.get(digits + 1..).unwrap_or_default())
    } else {
        (None, s)
    };
    let (version, release) = match rest.iter().rposition(|&c| c == b'-') {
        Some(hyphen) => (
            rest.get(..hyphen).unwrap_or_default(),
            Some(rest.get(hyphen + 1..).unwrap_or_default()),
        ),
        None => (rest, None),
    };
    if version.is_empty() {
        return Err("empty version");
    }
    if release.is_some_and(<[u8]>::is_empty) {
        return Err("empty release");
    }
    Ok(Evr {
        epoch,
        version: version.into(),
        release: release.map(Into::into),
    })
}

/// `rpmverCmp`: the sort order.
pub(crate) fn compare(a: &Evr, b: &Evr) -> Ordering {
    compare_epoch_version(a, b).then_with(|| match (&a.release, &b.release) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (Some(x), Some(y)) => rpmvercmp(x, y),
    })
}

/// The sense flags of a dependency bound (`RPMSENSE_LESS`, `_GREATER`, `_EQUAL`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sense {
    pub(crate) less: bool,
    pub(crate) greater: bool,
    pub(crate) equal: bool,
}

/// `rpmverOverlap(v1, RPMSENSE_EQUAL, v2, f2)` (rpmio/rpmver.cc lines 59-102, rpm-6.1.0):
/// whether the package version `v1` satisfies the bound `f2 v2`.
pub(crate) fn overlaps(v1: &Evr, v2: &Evr, f2: Sense) -> bool {
    // Lines 65-70: epochs compare only when both are present; otherwise a positive epoch on
    // one side decides.
    let positive = |e: &Option<Box<[u8]>>| {
        e.as_deref()
            .is_some_and(|d| !d.is_empty() && d.iter().any(|&c| c != b'0'))
    };
    let mut sense = match (&v1.epoch, &v2.epoch) {
        (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => rpmvercmp(x, y),
        _ if positive(&v1.epoch) => Ordering::Greater,
        _ if positive(&v2.epoch) => Ordering::Less,
        _ => Ordering::Equal,
    };
    // Lines 72-86.
    if sense == Ordering::Equal {
        sense = rpmvercmp(&v1.version, &v2.version);
        if sense == Ordering::Equal {
            match (&v1.release, &v2.release) {
                (Some(x), Some(y)) => sense = rpmvercmp(x, y),
                // v1's sense is RPMSENSE_EQUAL, so a release on v2 alone always matches.
                (Some(_), None) if f2.equal => return true,
                (None, Some(_)) => return true,
                _ => {}
            }
        }
    }
    // Lines 88-98, with f1 = RPMSENSE_EQUAL.
    match sense {
        Ordering::Less => f2.less,
        Ordering::Greater => f2.greater,
        Ordering::Equal => f2.equal,
    }
}

fn compare_epoch_version(a: &Evr, b: &Evr) -> Ordering {
    let zero: &[u8] = b"0";
    let ea = a.epoch.as_deref().unwrap_or(zero);
    let eb = b.epoch.as_deref().unwrap_or(zero);
    rpmvercmp(ea, eb).then_with(|| rpmvercmp(&a.version, &b.version))
}

fn rpmvercmp(a: &[u8], b: &[u8]) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let separator = |c: &u8| !c.is_ascii_alphanumeric() && *c != b'~' && *c != b'^';
    let (mut one, mut two) = (a, b);
    while !one.is_empty() || !two.is_empty() {
        one = skip(one, separator);
        two = skip(two, separator);

        // `~` sorts before everything, the end of the string included.
        let (c1, c2) = (one.first().copied(), two.first().copied());
        if c1 == Some(b'~') || c2 == Some(b'~') {
            if c1 != Some(b'~') {
                return Ordering::Greater;
            }
            if c2 != Some(b'~') {
                return Ordering::Less;
            }
            one = one.get(1..).unwrap_or_default();
            two = two.get(1..).unwrap_or_default();
            continue;
        }
        // `^` sorts after the end of the string but before anything else.
        if c1 == Some(b'^') || c2 == Some(b'^') {
            if c1.is_none() {
                return Ordering::Less;
            }
            if c2.is_none() {
                return Ordering::Greater;
            }
            if c1 != Some(b'^') {
                return Ordering::Greater;
            }
            if c2 != Some(b'^') {
                return Ordering::Less;
            }
            one = one.get(1..).unwrap_or_default();
            two = two.get(1..).unwrap_or_default();
            continue;
        }
        if one.is_empty() || two.is_empty() {
            break;
        }

        // The first all-digit or all-letter segment of each.
        let numeric = one.first().is_some_and(u8::is_ascii_digit);
        let class = |c: &u8| {
            if numeric {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        let n1 = one.iter().take_while(|c| class(c)).count();
        let n2 = two.iter().take_while(|c| class(c)).count();
        // A numeric segment is newer than an alphabetic one.
        if n2 == 0 {
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let (mut seg1, mut seg2) = (
            one.get(..n1).unwrap_or_default(),
            two.get(..n2).unwrap_or_default(),
        );
        if numeric {
            seg1 = skip(seg1, |c| *c == b'0');
            seg2 = skip(seg2, |c| *c == b'0');
            let by_length = seg1.len().cmp(&seg2.len());
            if by_length != Ordering::Equal {
                return by_length;
            }
        }
        let order = seg1.cmp(seg2);
        if order != Ordering::Equal {
            return order;
        }
        one = one.get(n1..).unwrap_or_default();
        two = two.get(n2..).unwrap_or_default();
    }
    match (one.is_empty(), two.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, _) => Ordering::Greater,
    }
}

fn skip(s: &[u8], pred: impl Fn(&u8) -> bool) -> &[u8] {
    let n = s.iter().take_while(|c| pred(c)).count();
    s.get(n..).unwrap_or_default()
}
