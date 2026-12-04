//! Debian versions: dpkg's `parseversion` and `verrevcmp` (dpkg 1.23).
//!
//! `[epoch:]upstream[-revision]`: the epoch is everything before the first `:`, the revision
//! everything after the last `-`. Surrounding spaces and tabs are trimmed; one inside is an
//! error, as are an empty upstream version or revision, and an epoch that is empty, not a
//! number, negative or above 2^31 - 1.
//!
//! dpkg itself only warns when the upstream version does not start with a digit, or when
//! either part holds a character outside the policy's sets (upstream `[A-Za-z0-9.+~:-]`,
//! revision `[A-Za-z0-9.+~]`), and compares anyway. Dpkg::Version rejects both, and so does
//! Karst: such a version is "cannot compare".
//!
//! `verrevcmp` alternates non-digit and digit runs. Non-digits compare by a weight: `~` before
//! the end of the string, the end before letters, letters (by ASCII) before everything else.
//! Digit runs compare as numbers, of any length.

use std::cmp::Ordering;

#[derive(Debug, Clone)]
pub(crate) struct Dpkg {
    epoch: u32,
    upstream: Box<[u8]>,
    revision: Box<[u8]>,
}

pub(crate) fn parse(input: &[u8]) -> Result<Dpkg, &'static str> {
    if input.is_empty() {
        return Err("empty");
    }
    let s = trim_blanks(input);
    if s.iter().any(|&c| c == b' ' || c == b'\t') {
        return Err("embedded space");
    }

    let (epoch, rest) = match s.iter().position(|&c| c == b':') {
        Some(colon) => {
            let epoch = parse_epoch(s.get(..colon).unwrap_or_default())?;
            let rest = s.get(colon + 1..).unwrap_or_default();
            if rest.is_empty() {
                return Err("nothing after the epoch");
            }
            (epoch, rest)
        }
        None => (0, s),
    };
    let (upstream, revision) = match rest.iter().rposition(|&c| c == b'-') {
        Some(hyphen) => {
            let revision = rest.get(hyphen + 1..).unwrap_or_default();
            if revision.is_empty() {
                return Err("empty revision");
            }
            (rest.get(..hyphen).unwrap_or_default(), revision)
        }
        None => (rest, &b""[..]),
    };
    match upstream.first() {
        None => return Err("empty upstream version"),
        Some(c) if !c.is_ascii_digit() => {
            return Err("upstream version does not start with a digit");
        }
        Some(_) => {}
    }
    if !upstream
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || b".-+~:".contains(&c))
    {
        return Err("invalid character in the upstream version");
    }
    if !revision
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || b".+~".contains(&c))
    {
        return Err("invalid character in the revision");
    }
    Ok(Dpkg {
        epoch,
        upstream: upstream.into(),
        revision: revision.into(),
    })
}

/// `input` without leading and trailing spaces and tabs (dpkg's `c_isblank`).
pub(crate) fn trim_blanks(input: &[u8]) -> &[u8] {
    let blank = |c: &u8| *c == b' ' || *c == b'\t';
    let start = input.iter().take_while(|c| blank(c)).count();
    let s = input.get(start..).unwrap_or_default();
    let end = s.len() - s.iter().rev().take_while(|c| blank(c)).count();
    s.get(..end).unwrap_or_default()
}

/// The epoch as `strtol` reads it: an optional sign, then digits, and nothing else.
fn parse_epoch(s: &[u8]) -> Result<u32, &'static str> {
    let (negative, digits) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err("epoch is not a number");
    }
    let mut value: u32 = 0;
    for &d in digits {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(d - b'0')))
            .filter(|&v| v <= 0x7fff_ffff)
            .ok_or("epoch too big")?;
    }
    if negative && value != 0 {
        return Err("negative epoch");
    }
    Ok(value)
}

pub(crate) fn compare(a: &Dpkg, b: &Dpkg) -> Ordering {
    a.epoch
        .cmp(&b.epoch)
        .then_with(|| verrevcmp(&a.upstream, &b.upstream))
        .then_with(|| verrevcmp(&a.revision, &b.revision))
}

/// dpkg's `order`: the weight of a character in a non-digit run; `None` is the end.
fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(b'~') => -1,
        Some(c) => i32::from(c) + 256,
    }
}

fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let digit_at = |s: &[u8], i: usize| s.get(i).is_some_and(u8::is_ascii_digit);
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !digit_at(a, i)) || (j < b.len() && !digit_at(b, j)) {
            let (ac, bc) = (order(a.get(i).copied()), order(b.get(j).copied()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while digit_at(a, i) && digit_at(b, j) {
            if first_diff == Ordering::Equal {
                first_diff = a.get(i).cmp(&b.get(j));
            }
            i += 1;
            j += 1;
        }
        if digit_at(a, i) {
            return Ordering::Greater;
        }
        if digit_at(b, j) {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}
