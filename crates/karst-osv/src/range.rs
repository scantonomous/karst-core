//! Whether a version is in an OSV affected package's ranges: the one evaluator `query cve`
//! matches with and `db update` counts uncomparable packages with ([`AffectedRanges::comparable`]),
//! so the two never disagree.
//!
//! **Reference.** OSV schema 1.9.2, "Evaluation" (<https://ossf.github.io/osv-schema/#evaluation>):
//!
//! ```text
//! IsVulnerable(v, affected): IncludedInVersions(v, affected.versions) || IncludedInRanges(...)
//! for range in ranges: if BeforeLimits(v, range) and the range includes v: affected
//! for evt in sorted(range.events):
//!     if evt.introduced is present && v >= evt.introduced:          vulnerable = true
//!     else if evt.fixed is present && v >= evt.fixed:                vulnerable = false
//!     else if evt.last_affected is present && v > evt.last_affected: vulnerable = false
//! BeforeLimits: true when there are no limit events (an implicit "*"), or v < some limit
//! ```
//!
//! with `introduced: "0"` sorting before every version, `limit: "*"` meaning infinity, "there
//! must be at least one `introduced`", and a range holding `fixed` or `last_affected` events
//! "but not both". The schema gives no sort key for events at the same version, and recommends
//! but doesn't require that `events` be sorted.
//!
//! **Ties, and why no ordering can produce a false "not affected".** Three readings of one
//! range:
//! - **A**, the widest: events sorted stably by version, and at one version closers (`fixed`,
//!   `last_affected`) before `introduced`, then the walk above. Closing before reopening is how
//!   touching sub-ranges are written (`introduced 1.0, fixed 2.0, introduced 2.0, fixed 3.0`
//!   covers 2.5), and at any version it leaves the range open whenever any order of the tied
//!   events would, so A includes every version any tie order includes.
//! - **B**, the schema's walk over a stable sort by version alone (ties in record order).
//! - **C**, the record read as written: each `introduced` paired with the next closer, as
//!   intervals; only when the record alternates like that and each pair is ordered.
//!
//! A version A excludes is not affected under any tie order. One A includes is affected when B
//! or C agrees, and otherwise "cannot evaluate" (the record is ambiguous there, as
//! `introduced 1.0, fixed 1.0` is above 1.0). osv.dev's matcher, which this follows on sorted
//! well-formed records, is not quoted here: the reference is the schema.
//!
//! **Other decisions.**
//! - SEMVER ranges compare with SemVer 2.0.0: npm, Go and crates.io with their own scheme (each
//!   a SemVer reading), every other ecosystem with the crates.io scheme (plain SemVer 2.0.0).
//! - GIT ranges compare commits, which Karst can't. A GIT range with a fix (a `fixed`,
//!   `last_affected` or finite `limit` event) is left to the record's `ECOSYSTEM` or `SEMVER`
//!   ranges (PyPI records carry both kinds for one package), but listed versions alone don't
//!   decide beside it, since the list may not enumerate every version it covers. A GIT range
//!   with no fix may cover every later version: "cannot evaluate" unless something includes
//!   the version.
//! - A malformed range (no events, no `introduced`, both `fixed` and `last_affected`), an
//!   unknown range type, and an event or installed version the scheme can't parse are "cannot
//!   evaluate".
//! - **Invariant.** The listed versions and the ranges are a union: a version is affected
//!   when it equals a listed version or any range includes it, and either decides alone.
//!   "Not affected" needs every part to exclude the version decidably: every range
//!   well-formed, fully parsed and excluding it (a GIT range only when it has a fix and a
//!   version range is present), and every listed version parsed and not equal to it, with
//!   at least one range or a list to do the excluding. Any undecidable part (an unparsed
//!   listed version, an installed version that doesn't parse, a malformed or unknown range,
//!   an ambiguous tie, a GIT range with no fix) with no positive match is "cannot evaluate".
//! - Listed versions match when equal under the scheme, or byte for byte when either side
//!   doesn't parse.
//! - rpm compares with `rpmverCmp`, rpm's sort order, as OSV's own matching does; the
//!   dependency-overlap rule (`karst_version::Constraint`) is for `--versions` only.

use std::cmp::Ordering;

use karst_version::{Scheme, Version};
use karst_vulndb::{Affected, AffectedRange, RangeEvent};

/// The verdict for one version against one affected package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// In a range, or listed: `because` says which.
    Affected { because: String },
    /// Outside every range, and not listed. A statement about this version only.
    NotAffected,
    /// Karst can't tell, and why.
    CannotEvaluate { reason: String },
}

/// What closes the version ranges of one affected entry that contain a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closing {
    /// No version range contains it. A listed version or a GIT range may still match it.
    Outside,
    /// Every range that contains it has a later `fixed` event: one per range, in range order.
    Fixed(Vec<String>),
    /// A range that contains it has no later `fixed` event.
    Unfixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Introduced,
    Fixed,
    LastAffected,
}

/// An event's version: `introduced: "0"` is below every version.
#[derive(Debug, Clone)]
enum Bound {
    Zero,
    At(Version),
}

#[derive(Debug, Clone)]
struct Ordered {
    scheme: Scheme,
    /// Every non-limit event in record order.
    events: Vec<(Bound, Kind)>,
    /// Reading A's and B's orders: indexes into `events`.
    widest: Vec<usize>,
    stable: Vec<usize>,
    /// Reading C's intervals, when the record alternates: (start, end, end inclusive).
    as_written: Option<Vec<(usize, Option<usize>)>>,
    /// Finite limits; `None` when there are none or one is `*`.
    limits: Option<Vec<Version>>,
    text: String,
}

#[derive(Debug, Clone)]
enum Prepared {
    Ordered(Box<Ordered>),
    /// A GIT range: `bounded` when it has a fixed, last_affected or finite limit event.
    Git {
        bounded: bool,
    },
    CannotEvaluate(String),
}

/// One affected package, its versions and events parsed once, ready to evaluate many
/// installed versions.
#[derive(Debug, Clone)]
pub struct AffectedRanges {
    scheme: Option<Scheme>,
    /// Each listed version as written, and parsed when it parses.
    listed: Vec<(String, Option<Version>)>,
    ranges: Vec<Prepared>,
}

/// The SemVer scheme for a SEMVER range in an ecosystem whose scheme is `scheme`.
fn semver_scheme(scheme: Scheme) -> Scheme {
    match scheme {
        Scheme::Npm | Scheme::Go | Scheme::Crates => scheme,
        Scheme::Pep440
        | Scheme::Maven
        | Scheme::Dpkg
        | Scheme::Rpm
        | Scheme::Apk2
        | Scheme::Apk3
        | Scheme::RubyGems
        | Scheme::NuGet
        | Scheme::Composer => Scheme::Crates,
    }
}

fn order(scheme: Scheme, a: &Bound, b: &Bound) -> Ordering {
    match (a, b) {
        (Bound::Zero, Bound::Zero) => Ordering::Equal,
        (Bound::Zero, Bound::At(_)) => Ordering::Less,
        (Bound::At(_), Bound::Zero) => Ordering::Greater,
        // Both parsed by `scheme`, so there is an order; `Equal` is never taken.
        (Bound::At(x), Bound::At(y)) => scheme.compare(x, y).unwrap_or(Ordering::Equal),
    }
}

/// `v` against a bound.
fn cmp_v(scheme: Scheme, v: &Version, b: &Bound) -> Ordering {
    match b {
        Bound::Zero => Ordering::Greater,
        Bound::At(x) => scheme.compare(v, x).unwrap_or(Ordering::Equal),
    }
}

/// Why a range is malformed under the schema's rules, whatever its type: no events, no
/// `introduced`, or both `fixed` and `last_affected`.
fn malformed(range: &AffectedRange) -> Option<&'static str> {
    let has = |f: fn(&RangeEvent) -> bool| range.events.iter().any(f);
    if range.events.is_empty() {
        Some("it has no events")
    } else if !has(|e| matches!(e, RangeEvent::Introduced(_))) {
        Some("it has no introduced event")
    } else if has(|e| matches!(e, RangeEvent::Fixed(_)))
        && has(|e| matches!(e, RangeEvent::LastAffected(_)))
    {
        Some("it has both fixed and last_affected events")
    } else {
        None
    }
}

fn prepare(scheme: Scheme, range: &AffectedRange) -> Prepared {
    // The schema's rules first, for every type (GIT included): a malformed range is
    // undecidable before anything reads its events.
    if let Some(why) = malformed(range) {
        return Prepared::CannotEvaluate(format!("a malformed {} range: {why}", range.kind));
    }
    let scheme = match range.kind.as_str() {
        "ECOSYSTEM" => scheme,
        "SEMVER" => semver_scheme(scheme),
        "GIT" => {
            return Prepared::Git {
                bounded: range.events.iter().any(|e| match e {
                    RangeEvent::Fixed(_) | RangeEvent::LastAffected(_) => true,
                    RangeEvent::Limit(v) => v != "*",
                    RangeEvent::Introduced(_) => false,
                }),
            };
        }
        _ => {
            return Prepared::CannotEvaluate(format!(
                "a range of type {:?}, which Karst doesn't evaluate",
                range.kind
            ));
        }
    };
    let mut events = Vec::with_capacity(range.events.len());
    let mut limits = Some(Vec::new());
    let mut text = Vec::with_capacity(range.events.len());
    for event in &range.events {
        let value = event.value();
        let (name, kind) = match event {
            RangeEvent::Introduced(_) => ("introduced", Some(Kind::Introduced)),
            RangeEvent::Fixed(_) => ("fixed", Some(Kind::Fixed)),
            RangeEvent::LastAffected(_) => ("last_affected", Some(Kind::LastAffected)),
            RangeEvent::Limit(_) => ("limit", None),
        };
        text.push(format!("{name} {value}"));
        let parsed = || {
            scheme
                .parse(value)
                .map_err(|e| format!("a {} range's {name} event: {e}", range.kind))
        };
        match kind {
            Some(Kind::Introduced) if value == "0" => events.push((Bound::Zero, Kind::Introduced)),
            Some(kind) => match parsed() {
                Ok(v) => events.push((Bound::At(v), kind)),
                Err(e) => return Prepared::CannotEvaluate(e),
            },
            None if value == "*" => limits = None,
            None => match parsed() {
                Ok(v) => {
                    if let Some(l) = limits.as_mut() {
                        l.push(v);
                    }
                }
                Err(e) => return Prepared::CannotEvaluate(e),
            },
        }
    }
    let by_version = |a: &usize, b: &usize| -> Ordering {
        match (events.get(*a), events.get(*b)) {
            (Some((x, _)), Some((y, _))) => order(scheme, x, y),
            _ => Ordering::Equal,
        }
    };
    let mut stable: Vec<usize> = (0..events.len()).collect();
    stable.sort_by(by_version);
    let opener = |i: &usize| matches!(events.get(*i), Some((_, Kind::Introduced)));
    let mut widest: Vec<usize> = (0..events.len()).collect();
    widest.sort_by(|a, b| by_version(a, b).then(opener(a).cmp(&opener(b))));
    // Reading C: alternating introduced and closer, in record order, each pair ordered.
    let mut as_written = Some(Vec::new());
    let mut open: Option<usize> = None;
    for (i, (bound, kind)) in events.iter().enumerate() {
        match (kind, open) {
            (Kind::Introduced, None) => open = Some(i),
            (Kind::Fixed | Kind::LastAffected, Some(start)) => {
                let ordered = events
                    .get(start)
                    .is_some_and(|(s, _)| order(scheme, s, bound) != Ordering::Greater);
                match (&mut as_written, ordered) {
                    (Some(pairs), true) => pairs.push((start, Some(i))),
                    _ => as_written = None,
                }
                open = None;
            }
            _ => as_written = None,
        }
    }
    if let (Some(pairs), Some(start)) = (as_written.as_mut(), open) {
        pairs.push((start, None));
    }
    Prepared::Ordered(Box::new(Ordered {
        scheme,
        events,
        widest,
        stable,
        as_written,
        limits: limits.filter(|l| !l.is_empty()),
        text: format!("{} range [{}]", range.kind, text.join(", ")),
    }))
}

impl Ordered {
    /// The schema's walk over `events` taken in `order`.
    fn walk(&self, v: &Version, order: &[usize]) -> bool {
        let mut vulnerable = false;
        for (bound, kind) in order.iter().filter_map(|&i| self.events.get(i)) {
            let c = cmp_v(self.scheme, v, bound);
            match kind {
                Kind::Introduced if c != Ordering::Less => vulnerable = true,
                Kind::Fixed if c != Ordering::Less => vulnerable = false,
                Kind::LastAffected if c == Ordering::Greater => vulnerable = false,
                _ => {}
            }
        }
        vulnerable
    }

    /// Reading C: `None` when the record doesn't alternate.
    fn in_written_pairs(&self, v: &Version) -> Option<bool> {
        let pairs = self.as_written.as_ref()?;
        Some(pairs.iter().any(|&(start, end)| {
            let after_start = self
                .events
                .get(start)
                .is_some_and(|(b, _)| cmp_v(self.scheme, v, b) != Ordering::Less);
            let before_end = match end.and_then(|e| self.events.get(e)) {
                None => true,
                Some((b, Kind::LastAffected)) => cmp_v(self.scheme, v, b) != Ordering::Greater,
                Some((b, _)) => cmp_v(self.scheme, v, b) == Ordering::Less,
            };
            after_start && before_end
        }))
    }

    fn before_limits(&self, v: &Version) -> bool {
        match &self.limits {
            None => true,
            Some(limits) => limits
                .iter()
                .any(|l| self.scheme.compare(v, l) == Some(Ordering::Less)),
        }
    }

    /// `Ok(true)` affected, `Ok(false)` excluded, `Err` ambiguous at `v`.
    fn includes(&self, v: &Version) -> Result<bool, String> {
        if !self.before_limits(v) || !self.walk(v, &self.widest) {
            return Ok(false);
        }
        if self.walk(v, &self.stable) || self.in_written_pairs(v) == Some(true) {
            return Ok(true);
        }
        Err(format!(
            "the {} has events at one version that can be read two ways, and only one includes \
             this version",
            self.text
        ))
    }

    /// The lowest `fixed` event above `v`.
    fn next_fixed(&self, v: &Version) -> Option<&Version> {
        // Every event was parsed by `scheme`, so there is an order; `Equal` is never taken.
        self.events
            .iter()
            .filter_map(|(bound, kind)| match (bound, kind) {
                (Bound::At(x), Kind::Fixed)
                    if self.scheme.compare(x, v) == Some(Ordering::Greater) =>
                {
                    Some(x)
                }
                _ => None,
            })
            .min_by(|a, b| self.scheme.compare(a, b).unwrap_or(Ordering::Equal))
    }
}

impl AffectedRanges {
    /// Parses `affected`'s listed versions and range events with `scheme`, the table's; `None`
    /// when Karst has no comparator for it (every version is then "cannot evaluate").
    pub fn new(affected: &Affected, scheme: Option<Scheme>) -> Self {
        let Some(scheme) = scheme else {
            return Self {
                scheme: None,
                listed: Vec::new(),
                ranges: Vec::new(),
            };
        };
        Self {
            scheme: Some(scheme),
            listed: affected
                .versions
                .iter()
                .map(|v| (v.clone(), scheme.parse(v).ok()))
                .collect(),
            ranges: affected.ranges.iter().map(|r| prepare(scheme, r)).collect(),
        }
    }

    /// Whether every parseable installed version gets an answer other than "cannot evaluate"
    /// (ambiguous ties aside): a scheme, no malformed or unknown range, every listed version
    /// parsed, and an ordered range, or listed versions with no GIT range beside them.
    pub fn comparable(&self) -> bool {
        let ordered = self
            .ranges
            .iter()
            .filter(|r| matches!(r, Prepared::Ordered(_)))
            .count();
        let git = self
            .ranges
            .iter()
            .any(|r| matches!(r, Prepared::Git { .. }));
        self.scheme.is_some()
            && !self.ranges.iter().any(|r| {
                matches!(
                    r,
                    Prepared::CannotEvaluate(_) | Prepared::Git { bounded: false }
                )
            })
            && self.listed.iter().all(|(_, v)| v.is_some())
            && (ordered > 0 || (!self.listed.is_empty() && !git))
    }

    /// The verdict for `installed`, a version as cataloged (module docs: the listed versions
    /// and the ranges are a union, and "not affected" needs every part to exclude decidably).
    pub fn evaluate(&self, installed: &str) -> Verdict {
        let Some(scheme) = self.scheme else {
            return Verdict::CannotEvaluate {
                reason: "Karst has no version comparator for this ecosystem".to_owned(),
            };
        };
        let parsed = scheme.parse(installed);
        // Positive matches first: any part that includes the version decides.
        for (text, version) in &self.listed {
            let equal = match (&parsed, version) {
                (Ok(v), Some(listed)) => scheme.compare(v, listed) == Some(Ordering::Equal),
                _ => text == installed,
            };
            if equal {
                return Verdict::Affected {
                    because: format!("version {text} is listed as affected"),
                };
            }
        }
        // Then every part must exclude the version decidably.
        let mut cannot = Vec::new();
        let mut excluded_by_range = false;
        let mut git = false;
        for range in &self.ranges {
            match range {
                Prepared::Git { bounded: true } => git = true,
                Prepared::Git { bounded: false } => {
                    git = true;
                    cannot.push(
                        "a GIT range with no fix, so later versions may be affected".to_owned(),
                    );
                }
                Prepared::CannotEvaluate(reason) => cannot.push(reason.clone()),
                Prepared::Ordered(r) => {
                    let v = if r.scheme == scheme {
                        parsed.clone()
                    } else {
                        r.scheme.parse(installed)
                    };
                    match v.map_err(|e| format!("the installed version: {e}")) {
                        Ok(v) => match r.includes(&v) {
                            Ok(true) => {
                                return Verdict::Affected {
                                    because: format!("in the {}", r.text),
                                };
                            }
                            Ok(false) => excluded_by_range = true,
                            Err(why) => cannot.push(why),
                        },
                        Err(why) => cannot.push(why),
                    }
                }
            }
        }
        if !self.listed.is_empty() {
            if let Err(e) = &parsed {
                cannot.push(format!(
                    "the installed version can't be compared with the listed versions: {e}"
                ));
            }
            if self.listed.iter().any(|(_, v)| v.is_none()) {
                cannot.push(
                    "a listed version doesn't parse, so it may equal this version".to_owned(),
                );
            }
        }
        if cannot.is_empty() && !excluded_by_range {
            // No version range excludes it: only the listed versions could, and not beside a
            // GIT range, whose versions the list may not enumerate.
            if git {
                cannot.push(
                    "the advisory gives GIT ranges (commits), which Karst can't compare, and \
                     no version range"
                        .to_owned(),
                );
            } else if self.listed.is_empty() {
                cannot.push("the advisory lists no versions or ranges for this package".to_owned());
            }
        }
        if cannot.is_empty() {
            Verdict::NotAffected
        } else {
            cannot.sort();
            cannot.dedup();
            Verdict::CannotEvaluate {
                reason: cannot.join("; "),
            }
        }
    }

    /// What closes the version ranges that contain `version`, a version as cataloged. Only a
    /// range that includes it decidably contains it: one that excludes it or is ambiguous at
    /// it, a GIT range, a range that can't be evaluated and a version the range's scheme
    /// can't parse don't. The listed versions play no part. With no scheme there are no
    /// ranges, so it is `Outside`.
    pub fn closing(&self, version: &str) -> Closing {
        let mut fixes = Vec::new();
        for range in &self.ranges {
            let Prepared::Ordered(r) = range else {
                continue;
            };
            let Ok(v) = r.scheme.parse(version) else {
                continue;
            };
            if r.includes(&v) != Ok(true) {
                continue;
            }
            match r.next_fixed(&v) {
                Some(fix) => fixes.push(fix.as_str().to_owned()),
                None => return Closing::Unfixed,
            }
        }
        if fixes.is_empty() {
            Closing::Outside
        } else {
            Closing::Fixed(fixes)
        }
    }
}

#[cfg(test)]
mod tests;
