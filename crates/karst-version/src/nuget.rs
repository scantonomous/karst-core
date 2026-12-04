//! NuGet's `NuGetVersion` (NuGet.Client commit 0d428c03, src/NuGet.Core/NuGet.Versioning):
//! `NuGetVersion.TryParse` and `VersionComparer.Default`.
//!
//! - The input is trimmed (`string.Trim`), then split at the first `-` or `+` into the version,
//!   the release labels and the build metadata (`SemanticVersion.ParseSections`).
//! - The version is 1 to 4 numbers separated by dots, each at most `int.MaxValue`, leading
//!   zeros allowed, with whitespace allowed around each number (`TryGetNormalizedVersion`);
//!   missing numbers are 0.
//! - Release labels and metadata are dot-separated, non-empty `[0-9A-Za-z-]+`; an all-digit
//!   release label may not have a leading zero (`IsValidPart`).
//! - `VersionComparer.Default` orders major, minor, patch, revision; then a version without
//!   release labels after one with them; then the labels one by one, a longer list after its
//!   prefix. A label is numeric when `int.TryParse` reads it (an optional `-` and digits within
//!   `int`'s range, so `-1` is numeric and `99999999999` is not); numeric labels compare as
//!   numbers and before the others, which compare ignoring ASCII case. Metadata is ignored.
//!   `VersionRelease` orders the same way; only `VersionReleaseMetadata` reads the metadata.
//!
//! Deviation: `string.Trim` also strips Unicode whitespace (U+00A0, U+0085, U+2000 and so on);
//! Karst rejects any non-ASCII input. Labels are read as `int.TryParse` reads them under an
//! invariant or English culture, whose negative sign is `-`.

use std::cmp::Ordering;

#[derive(Debug, Clone)]
pub(crate) struct NuGet {
    /// Major, minor, patch, revision.
    numbers: [u32; 4],
    /// `None` for a release.
    labels: Option<Vec<Label>>,
}

#[derive(Debug, Clone)]
enum Label {
    /// What `int.TryParse` reads.
    Number(i32),
    /// Upper-cased, as `OrdinalIgnoreCase` compares.
    Text(Box<[u8]>),
}

/// `char.IsWhiteSpace` among ASCII characters.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// The input without surrounding whitespace, as `string.Trim` leaves it.
pub(crate) fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().take_while(|&&c| is_space(c)).count();
    let s = s.get(start..).unwrap_or_default();
    let end = s.len() - s.iter().rev().take_while(|&&c| is_space(c)).count();
    s.get(..end).unwrap_or_default()
}

pub(crate) fn parse(input: &[u8]) -> Result<NuGet, &'static str> {
    let value = trim(input);
    let (version, labels, metadata) = sections(value);
    let version = version.filter(|v| !v.is_empty()).ok_or("no version")?;
    let numbers = normalized_version(version).ok_or("not a NuGet version")?;
    let labels = match labels {
        None => None,
        Some(l) => {
            let mut out = Vec::new();
            for part in l.split(|&c| c == b'.') {
                if !valid_part(part, false) {
                    return Err("invalid release label");
                }
                out.push(label(part));
            }
            Some(out)
        }
    };
    if let Some(m) = metadata
        && !m.split(|&c| c == b'.').all(|part| valid_part(part, true))
    {
        return Err("invalid build metadata");
    }
    Ok(NuGet { numbers, labels })
}

type Sections<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, Option<&'a [u8]>);

/// `SemanticVersion.ParseSections`, line for line: the version ends at the first `-` or `+`
/// (or includes the last character), the labels at the next `+` (or include the last
/// character), and the metadata is the rest.
fn sections(value: &[u8]) -> Sections<'_> {
    let mut version = None;
    let mut labels = None;
    let mut metadata = None;
    let mut version_end: Option<usize> = None;
    let mut plus: Option<usize> = None;
    for (i, &c) in value.iter().enumerate() {
        let end = i + 1 == value.len();
        let end_pos = i + usize::from(end);
        match (version_end, plus) {
            (None, _) => {
                if end || c == b'-' || c == b'+' {
                    version = value.get(..end_pos);
                    version_end = Some(i);
                    if c == b'+' {
                        plus = Some(i);
                    }
                }
            }
            (Some(v), None) => {
                if end || c == b'+' {
                    labels = Some(value.get(v + 1..end_pos).unwrap_or_default());
                    plus = Some(i);
                }
            }
            (Some(_), Some(p)) => {
                if end {
                    metadata = Some(value.get(p + 1..end_pos).unwrap_or_default());
                }
            }
        }
    }
    (version, labels, metadata)
}

/// `TryGetNormalizedVersion`: up to four sections, which must use the whole string.
fn normalized_version(s: &[u8]) -> Option<[u32; 4]> {
    if s.iter().all(|&c| is_space(c)) {
        return None;
    }
    let mut numbers = [0; 4];
    let mut pos = 0;
    for n in &mut numbers {
        let (end, value) = section(s, pos)?;
        *n = value;
        pos = end;
    }
    (pos == s.len()).then_some(numbers)
}

/// `ParseSection`: whitespace, digits, whitespace, then a `.` that something must follow.
/// Returns where the next section starts, and the number.
fn section(s: &[u8], start: usize) -> Option<(usize, u32)> {
    if start == s.len() {
        return Some((start, 0));
    }
    let mut end = start;
    while let Some(&c) = s.get(end) {
        if !is_space(c) {
            if c.is_ascii_digit() {
                break;
            }
            return None;
        }
        end += 1;
    }
    let mut done = false;
    let mut digit_found = false;
    let mut value: u32 = 0;
    while let Some(&c) = s.get(end) {
        if c.is_ascii_digit() {
            digit_found = true;
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u32::from(c - b'0')))
                .filter(|&v| v <= i32::MAX.unsigned_abs())?;
        } else if c == b'.' {
            end += 1;
            if end == s.len() {
                return None;
            }
            done = true;
            break;
        } else if is_space(c) {
            break;
        } else {
            return None;
        }
        end += 1;
    }
    if !digit_found {
        return None;
    }
    if end == s.len() {
        done = true;
    }
    if !done {
        while let Some(&c) = s.get(end) {
            if !is_space(c) {
                if c == b'.' {
                    end += 1;
                    if end == s.len() {
                        return None;
                    }
                    break;
                }
                return None;
            }
            end += 1;
        }
    }
    Some((end, value))
}

/// `IsValidPart`: non-empty `[0-9A-Za-z-]`, and (for labels) no leading zero on a number.
fn valid_part(s: &[u8], allow_leading_zeros: bool) -> bool {
    if s.is_empty() {
        return false;
    }
    if !allow_leading_zeros
        && s.len() > 1
        && s.first() == Some(&b'0')
        && s.iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    s.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
}

/// A label as `CompareRelease` sees it: `int.TryParse` (an optional `-`, then digits, within
/// `int`'s range) or text.
fn label(s: &[u8]) -> Label {
    let (negative, digits) = match s.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
        // Bounded: any value past 2^31 is not an int, so stop accumulating there.
        let mut value: i64 = 0;
        for &d in digits {
            value = value * 10 + i64::from(d - b'0');
            if value > 1 << 31 {
                break;
            }
        }
        let value = if negative { -value } else { value };
        if let Ok(n) = i32::try_from(value) {
            return Label::Number(n);
        }
    }
    Label::Text(s.to_ascii_uppercase().into())
}

fn compare_label(a: &Label, b: &Label) -> Ordering {
    match (a, b) {
        (Label::Number(x), Label::Number(y)) => x.cmp(y),
        (Label::Number(_), Label::Text(_)) => Ordering::Less,
        (Label::Text(_), Label::Number(_)) => Ordering::Greater,
        (Label::Text(x), Label::Text(y)) => x.cmp(y),
    }
}

/// `VersionComparer.Default.Compare`.
pub(crate) fn compare(a: &NuGet, b: &NuGet) -> Ordering {
    a.numbers
        .cmp(&b.numbers)
        .then_with(|| match (&a.labels, &b.labels) {
            (None, None) => Ordering::Equal,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(x), Some(y)) => {
                for (l, r) in x.iter().zip(y) {
                    let order = compare_label(l, r);
                    if order != Ordering::Equal {
                        return order;
                    }
                }
                x.len().cmp(&y.len())
            }
        })
}
