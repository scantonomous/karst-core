//! Amazon Linux advisories (ALAS), offline: Amazon's yum repository metadata parsed into the
//! same OSV-shaped tables every other ecosystem has, so `query cve` matches Amazon Linux
//! packages the way it matches the rest. The download is karst-dbupdate's (`amazon`).
//!
//! **Source.** OSV has no Amazon Linux. Each repository of a release publishes its advisories
//! as `repodata/updateinfo.xml.gz` on [`AMAZON_HOST`] ([`repo`] has the chain): AL2's core and
//! every extras topic in its catalog, AL2023's core and kernel live patches. Only x86_64
//! metadata is read; it lists every architecture's packages.
//!
//! **Trust.** TLS to [`AMAZON_HOST`], then `repomd.xml`'s SHA-256 of `updateinfo.xml.gz`, both
//! as served (`checksum`) and decompressed (`open-checksum`), and its sizes when given: a
//! mismatch fails the update and keeps the previous database. AL2023's repositories also sign
//! `repomd.xml` (a detached OpenPGP signature): it must verify with Amazon's key, pinned in
//! [`pgp`], or the update fails. AL2 publishes no signature, and its manifest records say so
//! (`karst_vulndb::SIGNATURE_NOT_VERIFIED`).
//!
//! **Parsing** is defensive throughout: [`xml`] is a bounded reader for exactly what yum
//! metadata uses (no DTDs, no entities beyond XML's five, every size capped); [`updateinfo`]
//! reads it into advisories, counting what it can't use; [`convert`] makes the records.
//!
//! **Fix-only.** Amazon publishes which versions fix a CVE, never which releases or packages a
//! CVE doesn't affect, and no "not fixed" state. So in an Amazon table, a package no record
//! names is unknown, never "not affected" (`Target::fix_only`; `query cve` reports such
//! instances as "cannot evaluate"), and so is an installed version whose stream key no fix of
//! a record naming its package shares ([`stream_key`]).
//!
//! **Caps** (observed on 2026-11-17 in brackets):
//!
//! | What | Cap |
//! |---|---|
//! | mirror list | `repo::MAX_MIRROR_LIST_BYTES` 4 KiB (130 B) |
//! | `repomd.xml` | `repo::MAX_REPOMD_BYTES` 64 KiB (3.7 KiB) |
//! | extras catalog | `repo::MAX_CATALOG_BYTES` 32 MiB (3.1 MiB), `repo::MAX_EXTRAS_TOPICS` 128 topics (73) |
//! | `updateinfo.xml.gz` | [`MAX_UPDATEINFO_GZ`] 32 MiB (2.0 MiB) |
//! | `updateinfo.xml` | [`MAX_UPDATEINFO`] 128 MiB (18.6 MiB), `updateinfo::MAX_UPDATES` 100,000 updates (2,563) |
//! | XML | `xml::Limits::DEFAULT`: depth 16 (5), 16 attributes (5), names 64 B (13), values 4 KiB, text runs 1 MiB (74 KiB), 4M elements (170k) |
//! | one advisory | the store's caps: `MAX_AFFECTED` packages (677), `MAX_ALIASES` CVEs (481) |
//!
//! **Memory**, charged to the update's one `MemoryBudget` or bounded by a constant:
//!
//! | Allocation | Bound |
//! |---|---|
//! | a downloaded `updateinfo.xml.gz` | on disk, streamed through the decoder, never held |
//! | its decompressed `updateinfo.xml` | charged at its declared `open-size` (at most [`MAX_UPDATEINFO`]) before it is inflated; one repository at a time, freed once parsed |
//! | the XML reader | the open-element stack (16 names, borrowed); one decoded value at a time (within its cap) |
//! | the release's advisories | charged per advisory as read (`updateinfo::cost`), given back when replaced or written |
//! | merging copies of one ID | the merged record charged, the copies given back |
//! | the table writer | charges its own index state, as for OSV |
//! | the mirror list, `repomd.xml`, the catalog | their caps above, one at a time |

pub mod convert;
pub mod pgp;
pub mod repo;
pub mod updateinfo;
pub mod xml;

use karst_vulndb::{Affected, RangeEvent};

pub use convert::{BuiltRelease, ReleaseBuilder, RepoTally, SEVERITY_KIND};
pub use repo::{
    EXTRAS_CATALOG_URL, MAX_CATALOG_BYTES, MAX_EXTRAS_TOPICS, MAX_MIRROR_LIST_BYTES,
    MAX_REPOMD_BYTES, Repo, Repomd, UpdateinfoEntry, parse_extras_catalog, parse_repomd,
    repomd_signature_url, repomd_url,
};

pub use crate::target::AMAZON_HOST;
use crate::target::Target;

/// One repository's `updateinfo.xml.gz` as served, at most: 2.0 MiB for AL2023 core on
/// 2026-11-17, so 16x.
pub const MAX_UPDATEINFO_GZ: u64 = 32 << 20;
/// One repository's `updateinfo.xml` decompressed, at most: 18.6 MiB for AL2023 core on
/// 2026-11-17, so about 7x. Held whole while parsed, and charged.
pub const MAX_UPDATEINFO: u64 = 128 << 20;

/// A version's stream key: its epoch and the leading `.`-separated components of its version
/// that name the stream, the last component (the patch level) left out: the first
/// min(n − 1, 2) of its n components, or the one component of a one-component version
/// (`0:5.10` for `5.10.215-1.amzn2`, `0:4.14`, `1:1.0` for openssl `1:1.0.2k-…`, `0:10` for
/// postgresql `10.17-…`, `0:9.2` for `9.2.24`, `0:2.0` for `2.0.1.3`, `0:2024a` for `2024a`).
/// Precisely, for `[epoch:]version[-release]` split as rpm splits it (the epoch is the leading
/// digits when a `:` follows them; the release is after the last `-`):
/// - the epoch, `0` when absent or empty, leading zeros removed;
/// - the version's first min(n − 1, 2) components, or its only one;
/// - a component of digits only loses its leading zeros (`5.010` keys `0:5.10`, as rpm
///   compares it); any other component is kept exactly as written (`2k`, `10~rc1`).
///
/// `query cve` uses an Amazon fix only for an installed version with the same key: a stream
/// is exactly a key, never inferred from neighbouring versions. Grouping errs only one way: an
/// installed version whose key no fix shares (a new kernel stream with no advisory yet, or an
/// older minor such as 2.4.9 when only 2.5.3 is fixed) is "cannot evaluate", never "not in
/// range". `None` for an empty version.
///
/// **Known edge.** Two streams of one name whose versions differ only in their last component
/// share a key: with two-component versions, a `1.2` stream in one repository and a `1.3`
/// stream in another both key `0:1`, so a fix in one is compared with the other's versions.
/// None was seen in Amazon's repositories on 2026-11-17 (their streams differ in a leading
/// component: kernel 4.14 / 5.10, postgresql 9.2 / 10), but the key can't rule it out.
pub fn stream_key(evr: &str) -> Option<String> {
    let digits = evr.bytes().take_while(u8::is_ascii_digit).count();
    let (epoch, rest) = match (evr.get(..digits), evr.get(digits..)) {
        (Some(e), Some(r)) if r.starts_with(':') => (e, r.get(1..).unwrap_or_default()),
        _ => ("", evr),
    };
    let version = rest.rsplit_once('-').map_or(rest, |(v, _)| v);
    if version.is_empty() {
        return None;
    }
    let number = |c: &str| -> String {
        if !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()) {
            let trimmed = c.trim_start_matches('0');
            if trimmed.is_empty() { "0" } else { trimmed }.to_owned()
        } else {
            c.to_owned()
        }
    };
    let n = version.split('.').count();
    let parts: Vec<String> = version
        .split('.')
        .take(n.saturating_sub(1).clamp(1, 2))
        .map(number)
        .collect();
    Some(format!(
        "{}:{}",
        if epoch.is_empty() {
            "0".to_owned()
        } else {
            number(epoch)
        },
        parts.join(".")
    ))
}

/// `p`, an Amazon table's affected package, with only the fixes in `version`'s stream key
/// ([`stream_key`]): what decides that installed version. Its ranges are empty when no fix is
/// in that stream (the record says nothing about it); `None` when the version has no key.
pub fn in_stream(p: &Affected, version: &str) -> Option<Affected> {
    let key = stream_key(version)?;
    let ranges = p
        .ranges
        .iter()
        .filter(|r| {
            r.events.iter().any(|e| match e {
                RangeEvent::Fixed(fixed) => stream_key(fixed).as_deref() == Some(key.as_str()),
                _ => false,
            })
        })
        .cloned()
        .collect();
    Some(Affected {
        ranges,
        ..p.clone()
    })
}

/// Whether an installed rpm's version is an Amazon Linux build for `target`'s release: its
/// release (after the last `-`) holds `amzn<release>` not followed by another digit
/// (`24.amzn2.0.4`, `1.amzn2023.0.12`). A package from another vendor's repository can share an
/// Amazon package's name; Amazon's advisories don't cover it.
pub fn amazon_build(target: &Target, version: &str) -> bool {
    let Some(release) = target.release_id() else {
        return false;
    };
    let Some((_, rpm_release)) = version.rsplit_once('-') else {
        return false;
    };
    let marker = format!("amzn{release}");
    let mut rest = rpm_release;
    while let Some(at) = rest.find(&marker) {
        let after = rest.get(at + marker.len()..).unwrap_or_default();
        if !after.starts_with(|c: char| c.is_ascii_digit()) {
            return true;
        }
        rest = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use karst_vulndb::AffectedRange;

    use super::*;

    #[test]
    fn stream_keys_are_the_epoch_and_the_leading_version_components() {
        for (evr, key) in [
            ("0:5.10.215-1.amzn2", "0:5.10"),
            ("5.10.250-250.1000.amzn2", "0:5.10"),
            ("4.14.355-287.760.amzn2", "0:4.14"),
            ("6.1.15-28.43.amzn2023", "0:6.1"),
            ("1:1.0.2k-24.amzn2.0.12", "1:1.0"),
            // Two components: the first. Four: the first two.
            ("10.17-1.amzn2", "0:10"),
            ("10.16-1.amzn2", "0:10"),
            ("2.0.1.3-1", "0:2.0"),
            ("9.2.24-8.amzn2.0.4", "0:9.2"),
            ("9.6.24-1.amzn2", "0:9.6"),
            ("25.0.8-1.amzn2", "0:25.0"),
            // One component; a non-numeric one kept as written.
            ("2024a-1.amzn2", "0:2024a"),
            ("7-1", "0:7"),
            ("1.0~rc1-1", "0:1"),
            ("1.2~rc1.3-1", "0:1.2~rc1"),
            // Leading zeros go, as rpm compares digits; an empty epoch is 0.
            ("005.010.1-1", "0:5.10"),
            ("00:5.1.2-1", "0:5.1"),
            (":5.1-1", "0:5"),
            ("12:3.0", "12:3"),
        ] {
            assert_eq!(stream_key(evr).as_deref(), Some(key), "{evr}");
        }
        assert_eq!(stream_key("0:-1"), None);
        assert_eq!(stream_key(""), None);
    }

    #[test]
    fn a_fix_decides_only_its_own_stream() {
        let fixed = |v: &str| AffectedRange {
            kind: "ECOSYSTEM".to_owned(),
            events: vec![
                RangeEvent::Introduced("0".to_owned()),
                RangeEvent::Fixed(v.to_owned()),
            ],
        };
        let kernel = Affected {
            ecosystem: "Amazon Linux:2".to_owned(),
            name: "kernel".to_owned(),
            key: "kernel".to_owned(),
            purl: None,
            versions: Vec::new(),
            ranges: vec![fixed("0:4.14.355-282.amzn2"), fixed("0:5.10.255-253.amzn2")],
        };
        let only = |v: &str| {
            in_stream(&kernel, v).map(|p| {
                p.ranges
                    .iter()
                    .flat_map(|r| r.events.iter().map(|e| e.value().to_owned()))
                    .filter(|v| v != "0")
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            only("5.10.250-1.amzn2"),
            Some(vec!["0:5.10.255-253.amzn2".to_owned()])
        );
        assert_eq!(
            only("4.14.300-1.amzn2"),
            Some(vec!["0:4.14.355-282.amzn2".to_owned()])
        );
        // A stream no fix is in: nothing decides it.
        assert_eq!(only("6.1.100-1.amzn2"), Some(Vec::new()));
    }

    #[test]
    fn amazon_builds_carry_their_release_marker() -> Result<(), String> {
        let al2 = Target::parse("Amazon Linux:2")?;
        let al2023 = Target::parse("Amazon Linux:2023")?;
        assert!(amazon_build(&al2, "1:1.0.2k-24.amzn2.0.4"));
        assert!(amazon_build(&al2, "4.14.355-280.664.amzn2"));
        assert!(!amazon_build(&al2, "3.0.8-1.amzn2023.0.1"));
        assert!(amazon_build(&al2023, "3.0.8-1.amzn2023.0.1"));
        assert!(!amazon_build(&al2023, "1.0-1.amzn2"));
        assert!(!amazon_build(&al2, "1.0-1.el7"));
        assert!(!amazon_build(&al2, "1.0"));
        Ok(())
    }
}
