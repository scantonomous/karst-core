//! Incremental updates: which records of an archive changed since the copy Karst keeps.
//!
//! A full update downloads an archive's `all.zip` and keeps it as the archive's *base*, with
//! an *index* of what it holds: each entry's ID and `modified` time. A later update fetches
//! OSV's `<ecosystem>/modified_id.csv` (every record's `modified` time and ID, a few MB) and
//! compares it with the index:
//! - **changed**: an ID the base lacks, an ID whose listed time is later than the base's, and
//!   an ID whose base time is unknown (its entry didn't parse, or was too large to read) when
//!   the listing's time is after the base was downloaded, less [`EXPORT_LAG_SECS`]: such an
//!   entry is otherwise what the base holds, and fetching it again would fail the same way;
//! - **removed**: an ID the base holds that the listing doesn't.
//!
//! The update then fetches each changed record (`<ecosystem>/<ID>.json`) and rebuilds the
//! tables from the base minus changed and removed IDs, plus the fetched records: the same
//! builder, the same counts and checks as a full update. The base and its index stay as they
//! are, so every update is compared with the same base, until a full download replaces it:
//! when the base is older than [`MAX_BASE_AGE_SECS`], when more than [`MAX_CHANGED`] records
//! changed or were removed, or when the listing can't be used (an empty one among them: OSV
//! never publishes an empty archive, and one would remove every advisory).
//!
//! Times are compared as instants, not text: the listing writes `...24.97777Z` where the
//! record says `...24.977770Z` (2026-11-17, Go archive).
//!
//! Everything here is offline: the listing and records arrive as bytes.

use std::collections::{HashMap, HashSet};

use karst_vulndb::MAX_ADVISORY_ID_BYTES;

use crate::build::rfc3339;

/// An instant: seconds since the epoch, and nanoseconds.
pub type Instant = (i64, u32);

/// A listing larger than this is refused (a full download follows). Observed: 3.6 MB (Ubuntu,
/// 74,000 records, 2026-11-17).
pub const MAX_LISTING_BYTES: u64 = 64 << 20;
/// More changed records than this and a full download is cheaper than fetching each one.
pub const MAX_CHANGED: usize = 2_000;
/// A base older than this is replaced by a full download: a week of changes stays within
/// [`MAX_CHANGED`] for the busiest archive (Ubuntu, a few hundred records a day).
pub const MAX_BASE_AGE_SECS: i64 = 7 * 24 * 60 * 60;
/// How long before its download a base's `all.zip` may have been exported: a record whose
/// base entry has no time is fetched again when the listing says it changed after the
/// download less this. Observed: the Go archive's zip was 3 minutes newer than its newest
/// listed record (2026-11-17).
pub const EXPORT_LAG_SECS: i64 = 24 * 60 * 60;
/// What one row of a listing or an index costs in memory beyond its ID's bytes: the map
/// entry and the `String`. Callers charge it before parsing.
pub const ROW_OVERHEAD: usize = 64;

/// Whether `id` can name a record file: 1 to `MAX_ADVISORY_ID_BYTES` of ASCII letters,
/// digits, `.`, `_`, `-` and `:`, not starting with `.`. Nothing in it needs escaping in a URL
/// path, and it can't be a path of its own (no `/`, no `..`).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ADVISORY_ID_BYTES
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

/// Parses OSV's `modified_id.csv`: one `<RFC 3339 time>,<ID>` row per line, every record of
/// the archive. Refused whole, with the reason, for a row that isn't one, an ID that isn't
/// [`valid_id`], an ID listed twice, or more than `max_rows` rows.
pub fn parse_listing(
    bytes: &[u8],
    max_rows: usize,
) -> Result<HashMap<String, Instant>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "the listing isn't UTF-8")?;
    let mut rows = HashMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (time, id) = line.split_once(',').ok_or("a listing row has no comma")?;
        let time = rfc3339(time).ok_or("a listing row's time isn't RFC 3339")?;
        if !valid_id(id) {
            return Err("a listing row's ID can't name a record");
        }
        if rows.len() >= max_rows {
            return Err("the listing has more rows than the archive may hold");
        }
        if rows.insert(id.to_owned(), time).is_some() {
            return Err("the listing names an ID twice");
        }
    }
    Ok(rows)
}

/// A base's index: each entry's ID (its name without `.json`) and `modified` time, `None`
/// when the entry didn't parse or its time isn't RFC 3339.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaseIndex(pub HashMap<String, Option<Instant>>);

impl BaseIndex {
    /// One line per entry, sorted: `<ID>\t<seconds>.<nanoseconds>` or `<ID>\t-`.
    pub fn encode(&self) -> Vec<u8> {
        let mut ids: Vec<&String> = self.0.keys().collect();
        ids.sort();
        let mut out = Vec::new();
        for id in ids {
            out.extend_from_slice(id.as_bytes());
            match self.0.get(id).copied().flatten() {
                Some((secs, nanos)) => {
                    out.extend_from_slice(format!("\t{secs}.{nanos}\n").as_bytes())
                }
                None => out.extend_from_slice(b"\t-\n"),
            }
        }
        out
    }

    /// Reads [`encode`](Self::encode)'s output, refusing anything else and more than
    /// `max_rows` rows.
    pub fn decode(bytes: &[u8], max_rows: usize) -> Result<Self, &'static str> {
        let text = std::str::from_utf8(bytes).map_err(|_| "the index isn't UTF-8")?;
        let mut rows = HashMap::new();
        for line in text.lines() {
            let (id, time) = line.split_once('\t').ok_or("an index row has no tab")?;
            if !valid_id(id) {
                return Err("an index row's ID can't name a record");
            }
            let time = match time {
                "-" => None,
                t => {
                    let (secs, nanos) = t
                        .split_once('.')
                        .ok_or("an index row's time is malformed")?;
                    let secs: i64 = secs
                        .parse()
                        .map_err(|_| "an index row's time is malformed")?;
                    let nanos: u32 = nanos
                        .parse()
                        .map_err(|_| "an index row's time is malformed")?;
                    if nanos >= 1_000_000_000 {
                        return Err("an index row's time is malformed");
                    }
                    Some((secs, nanos))
                }
            };
            if rows.len() >= max_rows {
                return Err("the index has more rows than the archive may hold");
            }
            if rows.insert(id.to_owned(), time).is_some() {
                return Err("the index names an ID twice");
            }
        }
        Ok(Self(rows))
    }
}

/// What the database last published for one ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// A record with this `modified` time.
    Time(Instant),
    /// A record whose time couldn't be read.
    Unknown,
    /// Removed: the listing that dropped it had this newest time.
    Deleted(Instant),
}

/// What the database last published for each ID of an archive: the time of each record it
/// built from, and a marker for each ID it removed. OSV serves every file with an hour's
/// cache, so any response may be stale; an incremental update compares the listing and every
/// fetched record with this and downloads in full rather than step back from it. A full
/// download starts it afresh from its base's index (with no markers), since it publishes what
/// that zip holds.
///
/// **The guarantee is bounded by OSV's cache.** An update reflects OSV as of at most about an
/// hour before it ran, as a full download always has: a stale `all.zip`, or a stale listing
/// that omits records added since (indistinguishable from their removal), can't be detected
/// from record times. What this rules out is what only an incremental update could do: build
/// from a fetched record older than the one published, bring back a removed record from a
/// stale listing, or accept a listing that gives a record an earlier time than published.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishedState(pub HashMap<String, Seen>);

impl PublishedState {
    /// What a full download publishes: its base's index.
    pub fn from_base(base: &BaseIndex) -> Self {
        Self(
            base.0
                .iter()
                .map(|(id, t)| (id.clone(), t.map_or(Seen::Unknown, Seen::Time)))
                .collect(),
        )
    }

    /// Why `listing` is older than what was published, if it is: an ID listed earlier than
    /// its published record, or a removed ID listed no later than the listing that removed
    /// it (a stale listing bringing a deleted record back).
    pub fn stale_listing(&self, listing: &HashMap<String, Instant>) -> Option<&'static str> {
        listing.iter().find_map(|(id, t)| match self.0.get(id) {
            Some(Seen::Time(published)) if t < published => {
                Some("the listing gives a record an earlier time than the one published")
            }
            Some(Seen::Deleted(at)) if t <= at => {
                Some("the listing brings back a record removed by a newer listing")
            }
            _ => None,
        })
    }

    /// Whether a fetched record with time `got` is older than what was published for `id`.
    pub fn stale_record(&self, id: &str, got: Instant) -> bool {
        matches!(self.0.get(id), Some(Seen::Time(published)) if got < *published)
    }

    /// What this update publishes: every listed ID with the time of the record built for it
    /// (`fetched` for the changed ones, the base's for the rest), and a marker for every ID
    /// published before or held by the base that the listing no longer has, stamped with
    /// `listing_newest` unless it was removed earlier.
    pub fn next(
        &self,
        base: &BaseIndex,
        listing: &HashMap<String, Instant>,
        fetched: &HashMap<String, Option<Instant>>,
        listing_newest: Instant,
    ) -> Self {
        let mut next = HashMap::with_capacity(listing.len());
        for id in listing.keys() {
            let time = match fetched.get(id) {
                Some(t) => *t,
                None => base.0.get(id).copied().flatten(),
            };
            next.insert(id.clone(), time.map_or(Seen::Unknown, Seen::Time));
        }
        for id in self.0.keys().chain(base.0.keys()) {
            if next.contains_key(id) {
                continue;
            }
            // Never lower than what was published for it: a record published at 100 and
            // removed by a listing whose newest time is 30 is marked at 100, so a stale copy at
            // 50 can't come back.
            let at = match self.0.get(id) {
                Some(Seen::Deleted(at)) => *at,
                Some(Seen::Time(published)) => (*published).max(listing_newest),
                Some(Seen::Unknown) | None => listing_newest,
            };
            next.insert(id.clone(), Seen::Deleted(at));
        }
        Self(next)
    }

    /// One line per ID, sorted: `<ID>\t<seconds>.<nanoseconds>`, `<ID>\t-`, or
    /// `<ID>\tx<seconds>.<nanoseconds>` for a removed ID.
    pub fn encode(&self) -> Vec<u8> {
        let mut ids: Vec<&String> = self.0.keys().collect();
        ids.sort();
        let mut out = Vec::new();
        for id in ids {
            out.extend_from_slice(id.as_bytes());
            let line = match self.0.get(id) {
                Some(Seen::Time((s, n))) => format!("\t{s}.{n}\n"),
                Some(Seen::Deleted((s, n))) => format!("\tx{s}.{n}\n"),
                Some(Seen::Unknown) | None => "\t-\n".to_owned(),
            };
            out.extend_from_slice(line.as_bytes());
        }
        out
    }

    /// Reads [`encode`](Self::encode)'s output, refusing anything else and more than
    /// `max_rows` rows.
    pub fn decode(bytes: &[u8], max_rows: usize) -> Result<Self, &'static str> {
        let text = std::str::from_utf8(bytes).map_err(|_| "the published index isn't UTF-8")?;
        let mut rows = HashMap::new();
        for line in text.lines() {
            let (id, value) = line.split_once('\t').ok_or("a published row has no tab")?;
            if !valid_id(id) {
                return Err("a published row's ID can't name a record");
            }
            let malformed = "a published row's time is malformed";
            let seen = match value {
                "-" => Seen::Unknown,
                v => match v.strip_prefix('x') {
                    Some(t) => Seen::Deleted(instant(t).ok_or(malformed)?),
                    None => Seen::Time(instant(v).ok_or(malformed)?),
                },
            };
            if rows.len() >= max_rows {
                return Err("the published index has more rows than allowed");
            }
            if rows.insert(id.to_owned(), seen).is_some() {
                return Err("the published index names an ID twice");
            }
        }
        Ok(Self(rows))
    }
}

/// `<seconds>.<nanoseconds>`, as the indexes write an instant.
fn instant(text: &str) -> Option<Instant> {
    let (secs, nanos) = text.split_once('.')?;
    let secs: i64 = secs.parse().ok()?;
    let nanos: u32 = nanos.parse().ok()?;
    (nanos < 1_000_000_000).then_some((secs, nanos))
}

/// What an update does with an archive whose base is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delta {
    /// Download `all.zip` again, and why.
    Full(&'static str),
    /// Fetch `changed` (sorted by ID, each with the time the listing gives it: a record
    /// fetched older than that is a stale response), and build from the base without
    /// `changed` and `removed`.
    Incremental {
        changed: Vec<(String, Instant)>,
        removed: HashSet<String>,
    },
}

/// The newest time a listing gives, or `None` for an empty one.
pub fn newest(listing: &HashMap<String, Instant>) -> Option<Instant> {
    listing.values().copied().max()
}

/// Compares `listing` with `base`, downloaded at `base_fetched` (seconds since the epoch), as
/// the module docs describe. `floor` is the newest time already used: the base's newest
/// record, and the newest time an earlier incremental update's listing gave. A listing whose
/// newest time is older is a stale response (a cache serving an earlier copy), which would
/// quietly undo what was published since: a full download instead.
pub fn delta(
    base: &BaseIndex,
    listing: &HashMap<String, Instant>,
    base_fetched: i64,
    floor: Option<Instant>,
) -> Delta {
    let Some(listed_newest) = newest(listing) else {
        return Delta::Full("the listing is empty");
    };
    let base_newest = base.0.values().flatten().copied().max();
    if base_newest.max(floor).is_some_and(|f| listed_newest < f) {
        return Delta::Full("the listing is older than one already used");
    }
    let since = base_fetched.saturating_sub(EXPORT_LAG_SECS);
    let mut changed: Vec<(String, Instant)> = Vec::new();
    for (id, time) in listing {
        let stale = match base.0.get(id) {
            None => true,
            Some(None) => time.0 >= since,
            Some(Some(was)) => time > was,
        };
        if stale {
            if changed.len() >= MAX_CHANGED {
                return Delta::Full("more records changed than fetching each one is worth");
            }
            changed.push((id.clone(), *time));
        }
    }
    changed.sort();
    let mut removed = HashSet::new();
    for id in base.0.keys().filter(|id| !listing.contains_key(*id)) {
        if removed.len() >= MAX_CHANGED {
            return Delta::Full("more records were removed than an update expects");
        }
        removed.insert(id.clone());
    }
    Delta::Incremental { changed, removed }
}

/// The ID an archive entry's name gives (`GHSA-x.json` is `GHSA-x`), when it names one.
pub fn entry_name_id(name: &[u8]) -> Option<&str> {
    let id = std::str::from_utf8(name).ok()?.strip_suffix(".json")?;
    valid_id(id).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(rows: &[(&str, &str)]) -> HashMap<String, Instant> {
        let text: String = rows.iter().map(|(t, id)| format!("{t},{id}\n")).collect();
        parse_listing(text.as_bytes(), 100).unwrap_or_default()
    }

    #[test]
    fn listings_parse_and_compare_as_instants() {
        let rows = listing(&[
            ("2026-03-09T21:01:24.97777Z", "GHSA-a"),
            ("2026-11-17T18:30:33.793721603Z", "USN-8961-1"),
        ]);
        assert_eq!(rows.len(), 2);
        let base = BaseIndex(HashMap::from([
            // The same instant, written with a trailing zero: unchanged.
            ("GHSA-a".to_owned(), rfc3339("2026-03-09T21:01:24.977770Z")),
            ("USN-8961-1".to_owned(), rfc3339("2026-11-17T18:30:33Z")),
            ("GONE-1".to_owned(), rfc3339("2026-01-01T00:00:00Z")),
            ("BROKEN-1".to_owned(), None),
        ]));
        let mut with_broken = rows.clone();
        with_broken.insert("BROKEN-1".to_owned(), (0, 0));
        assert_eq!(
            delta(&base, &with_broken, 0, None),
            Delta::Incremental {
                // Later, and unknown in the base.
                changed: vec![
                    ("BROKEN-1".to_owned(), (0, 0)),
                    ("USN-8961-1".to_owned(), (1_794_940_233, 793_721_603)),
                ],
                removed: HashSet::from(["GONE-1".to_owned()]),
            }
        );
    }

    #[test]
    fn an_id_the_base_lacks_is_changed() {
        let rows = listing(&[("2020-01-01T00:00:00Z", "NEW-1")]);
        assert_eq!(
            delta(&BaseIndex::default(), &rows, 0, None),
            Delta::Incremental {
                changed: vec![("NEW-1".to_owned(), (1_577_836_800, 0))],
                removed: HashSet::new(),
            }
        );
    }

    #[test]
    fn too_many_changes_mean_a_full_download() {
        let rows: HashMap<String, Instant> = (0..=MAX_CHANGED)
            .map(|i| (format!("ID-{i}"), (1, 0)))
            .collect();
        assert!(matches!(
            delta(&BaseIndex::default(), &rows, 0, None),
            Delta::Full(_)
        ));
        let fits: HashMap<String, Instant> = (0..MAX_CHANGED)
            .map(|i| (format!("ID-{i}"), (1, 0)))
            .collect();
        assert!(matches!(
            delta(&BaseIndex::default(), &fits, 0, None),
            Delta::Incremental { .. }
        ));
    }

    #[test]
    fn an_unparsed_base_entry_is_fetched_only_when_it_changed_after_the_download() {
        let base = BaseIndex(HashMap::from([("BIG-1".to_owned(), None)]));
        let fetched = 1_000_000;
        // Listed before the download, less the export lag: the base's copy is current.
        let old = HashMap::from([("BIG-1".to_owned(), (fetched - EXPORT_LAG_SECS - 1, 0))]);
        assert_eq!(
            delta(&base, &old, fetched, None),
            Delta::Incremental {
                changed: Vec::new(),
                removed: HashSet::new(),
            }
        );
        let new = HashMap::from([("BIG-1".to_owned(), (fetched - EXPORT_LAG_SECS, 0))]);
        assert_eq!(
            delta(&base, &new, fetched, None),
            Delta::Incremental {
                changed: vec![("BIG-1".to_owned(), (fetched - EXPORT_LAG_SECS, 0))],
                removed: HashSet::new(),
            }
        );
    }

    #[test]
    fn an_empty_listing_or_mass_removal_means_a_full_download() {
        let base =
            |n: usize| BaseIndex((0..n).map(|i| (format!("ID-{i}"), Some((1, 0)))).collect());
        assert!(matches!(
            delta(&base(1), &HashMap::new(), 0, None),
            Delta::Full(_)
        ));
        // One record left: every other one removed, one more than the cap.
        let one = HashMap::from([("ID-0".to_owned(), (1, 0))]);
        assert!(matches!(
            delta(&base(MAX_CHANGED + 2), &one, 0, None),
            Delta::Full(_)
        ));
        // Exactly the cap removed: still incremental.
        assert!(matches!(
            delta(&base(MAX_CHANGED + 1), &one, 0, None),
            Delta::Incremental { .. }
        ));
    }

    #[test]
    fn a_listing_older_than_one_already_used_means_a_full_download() {
        let base = BaseIndex(HashMap::from([("A".to_owned(), Some((10, 0)))]));
        // Older than the base's newest record.
        let stale = HashMap::from([("A".to_owned(), (9, 0))]);
        assert!(matches!(delta(&base, &stale, 0, None), Delta::Full(_)));
        // Older than an earlier listing, though not than the base.
        let replay = HashMap::from([("A".to_owned(), (10, 0))]);
        assert!(matches!(
            delta(&base, &replay, 0, Some((20, 0))),
            Delta::Full(_)
        ));
        assert!(matches!(
            delta(&base, &replay, 0, Some((10, 0))),
            Delta::Incremental { .. }
        ));
    }

    #[test]
    fn a_stale_listing_cannot_bring_back_a_deleted_record() {
        // The base holds A@10 and B@20; an update's listing drops A.
        let base = BaseIndex(HashMap::from([
            ("A".to_owned(), Some((10, 0))),
            ("B".to_owned(), Some((20, 0))),
        ]));
        let first = PublishedState::from_base(&base);
        let listing = HashMap::from([("B".to_owned(), (20, 0))]);
        let published = first.next(&base, &listing, &HashMap::new(), (20, 0));
        assert_eq!(published.0.get("A"), Some(&Seen::Deleted((20, 0))));
        // The stale listing with both: its newest time is unchanged, but A is back.
        let replay = HashMap::from([("A".to_owned(), (10, 0)), ("B".to_owned(), (20, 0))]);
        assert!(published.stale_listing(&replay).is_some());
        // A genuinely re-added A has a newer time.
        let readded = HashMap::from([("A".to_owned(), (30, 0)), ("B".to_owned(), (20, 0))]);
        assert!(published.stale_listing(&readded).is_none());
        // The marker keeps its time through later updates.
        let later = published.next(&base, &listing, &HashMap::new(), (40, 0));
        assert_eq!(later.0.get("A"), Some(&Seen::Deleted((20, 0))));
        // A record published newer than the listing that removes it keeps its own time.
        let newer = PublishedState(HashMap::from([
            ("A".to_owned(), Seen::Time((100, 0))),
            ("B".to_owned(), Seen::Time((30, 0))),
        ]));
        let removed = newer.next(
            &base,
            &HashMap::from([("B".to_owned(), (30, 0))]),
            &HashMap::new(),
            (30, 0),
        );
        assert_eq!(removed.0.get("A"), Some(&Seen::Deleted((100, 0))));
        let stale = HashMap::from([("A".to_owned(), (50, 0)), ("B".to_owned(), (30, 0))]);
        assert!(removed.stale_listing(&stale).is_some());
    }

    #[test]
    fn a_record_published_newer_than_its_listing_cannot_be_undone() {
        let base = BaseIndex(HashMap::from([("A".to_owned(), Some((10, 0)))]));
        let listing = HashMap::from([("A".to_owned(), (20, 0))]);
        // The listing said 20; the record fetched was already 30.
        let fetched = HashMap::from([("A".to_owned(), Some((30, 0)))]);
        let published = PublishedState::from_base(&base).next(&base, &listing, &fetched, (20, 0));
        assert_eq!(published.0.get("A"), Some(&Seen::Time((30, 0))));
        // The same listing again is older than what was published.
        assert!(published.stale_listing(&listing).is_some());
        // And a cached 20 record would be refused too.
        assert!(published.stale_record("A", (20, 0)));
        assert!(!published.stale_record("A", (30, 0)));
    }

    #[test]
    fn a_published_index_round_trips_and_refuses_anything_else() {
        let published = PublishedState(HashMap::from([
            ("A".to_owned(), Seen::Time((5, 1))),
            ("B".to_owned(), Seen::Unknown),
            ("C".to_owned(), Seen::Deleted((7, 0))),
        ]));
        let bytes = published.encode();
        assert_eq!(bytes, b"A\t5.1\nB\t-\nC\tx7.0\n");
        assert_eq!(PublishedState::decode(&bytes, 10), Ok(published));
        for bad in [&b"A\tx\n"[..], b"A\ty1.0\n", b"A\t-\nA\t-\n", b"../a\t-\n"] {
            assert!(PublishedState::decode(bad, 10).is_err(), "{bad:?}");
        }
        assert!(PublishedState::decode(b"A\t-\nB\t-\n", 1).is_err());
    }

    #[test]
    fn a_bad_listing_is_refused_whole() {
        for bad in [
            "2026-01-01T00:00:00Z\n",
            "yesterday,GHSA-a\n",
            "2026-01-01T00:00:00Z,../etc/passwd\n",
            "2026-01-01T00:00:00Z,a/b\n",
            "2026-01-01T00:00:00Z,.hidden\n",
            "2026-01-01T00:00:00Z,a b\n",
            "2026-01-01T00:00:00Z,\n",
            "2026-01-01T00:00:00Z,A\n2026-01-02T00:00:00Z,A\n",
        ] {
            assert!(parse_listing(bad.as_bytes(), 100).is_err(), "{bad:?}");
        }
        assert!(parse_listing(b"\xff,A\n", 100).is_err());
        let three = "2026-01-01T00:00:00Z,A\n2026-01-01T00:00:00Z,B\n2026-01-01T00:00:00Z,C\n";
        assert!(parse_listing(three.as_bytes(), 2).is_err());
        assert_eq!(parse_listing(three.as_bytes(), 3).map(|r| r.len()), Ok(3));
    }

    #[test]
    fn an_index_round_trips_and_refuses_anything_else() {
        let index = BaseIndex(HashMap::from([
            ("A".to_owned(), Some((1_700_000_000, 5))),
            ("B:1".to_owned(), None),
        ]));
        let bytes = index.encode();
        assert_eq!(bytes, b"A\t1700000000.5\nB:1\t-\n");
        assert_eq!(BaseIndex::decode(&bytes, 10), Ok(index));
        for bad in [
            &b"A\n"[..],
            b"A\t1\n",
            b"A\tx.1\n",
            b"A\t1.1000000000\n",
            b"a/b\t-\n",
            b"A\t-\nA\t-\n",
        ] {
            assert!(BaseIndex::decode(bad, 10).is_err(), "{bad:?}");
        }
        assert!(BaseIndex::decode(b"A\t-\nB\t-\n", 1).is_err());
    }

    #[test]
    fn entry_names_give_ids() {
        assert_eq!(entry_name_id(b"GHSA-x.json"), Some("GHSA-x"));
        assert_eq!(entry_name_id(b"dir/GHSA-x.json"), None);
        assert_eq!(entry_name_id(b"GHSA-x"), None);
        assert_eq!(entry_name_id(b"\xff.json"), None);
    }
}
