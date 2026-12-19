//! Range evaluation against the OSV schema's evaluation rules (module docs).

use super::*;

fn ev(kind: &str, value: &str) -> RangeEvent {
    let v = value.to_owned();
    match kind {
        "introduced" => RangeEvent::Introduced(v),
        "fixed" => RangeEvent::Fixed(v),
        "last_affected" => RangeEvent::LastAffected(v),
        _ => RangeEvent::Limit(v),
    }
}

fn range(kind: &str, events: &[(&str, &str)]) -> AffectedRange {
    AffectedRange {
        kind: kind.to_owned(),
        events: events.iter().map(|(k, v)| ev(k, v)).collect(),
    }
}

fn package(versions: &[&str], ranges: Vec<AffectedRange>) -> Affected {
    Affected {
        ecosystem: "PyPI".to_owned(),
        name: "pkg".to_owned(),
        key: "pkg".to_owned(),
        purl: None,
        versions: versions.iter().map(|v| (*v).to_owned()).collect(),
        ranges,
    }
}

fn ranges(scheme: Scheme, versions: &[&str], ranges: Vec<AffectedRange>) -> AffectedRanges {
    AffectedRanges::new(&package(versions, ranges), Some(scheme))
}

fn eco(events: &[(&str, &str)]) -> AffectedRanges {
    ranges(Scheme::Pep440, &[], vec![range("ECOSYSTEM", events)])
}

fn affected(r: &AffectedRanges, v: &str) -> bool {
    matches!(r.evaluate(v), Verdict::Affected { .. })
}

fn cannot(r: &AffectedRanges, v: &str) -> bool {
    matches!(r.evaluate(v), Verdict::CannotEvaluate { .. })
}

fn not_affected(r: &AffectedRanges, v: &str) -> bool {
    r.evaluate(v) == Verdict::NotAffected
}

#[test]
fn multiple_introduced_fixed_pairs() {
    let r = eco(&[
        ("introduced", "1.0"),
        ("fixed", "1.2"),
        ("introduced", "2.0"),
        ("fixed", "2.3"),
    ]);
    for (v, want) in [
        ("0.9", false),
        ("1.0", true),
        ("1.1.5", true),
        ("1.2", false),
        ("1.5", false),
        ("2.0", true),
        ("2.2.9", true),
        ("2.3", false),
        ("3.0", false),
    ] {
        assert_eq!(affected(&r, v), want, "{v}");
        assert_eq!(not_affected(&r, v), !want, "{v}");
    }
}

#[test]
fn touching_sub_ranges_cover_the_shared_bound() {
    // The case a tie rule of "introduced first" got wrong: 2.5 is in [2.0, 3.0).
    let r = eco(&[
        ("introduced", "1.0"),
        ("fixed", "2.0"),
        ("introduced", "2.0"),
        ("fixed", "3.0"),
    ]);
    for v in ["1.0", "1.5", "2.0", "2.5", "2.9"] {
        assert!(affected(&r, v), "{v}");
    }
    for v in ["0.5", "3.0", "4.0"] {
        assert!(not_affected(&r, v), "{v}");
    }
    // The same, unsorted.
    let r = eco(&[
        ("introduced", "2.0"),
        ("fixed", "3.0"),
        ("introduced", "1.0"),
        ("fixed", "2.0"),
    ]);
    assert!(affected(&r, "2.5") && affected(&r, "1.5"));
    assert!(not_affected(&r, "3.0"));
}

#[test]
fn last_affected_then_introduced_at_one_version() {
    let r = eco(&[
        ("introduced", "1.0"),
        ("last_affected", "2.0"),
        ("introduced", "2.0"),
        ("last_affected", "3.0"),
    ]);
    for v in ["1.0", "2.0", "2.5", "3.0"] {
        assert!(affected(&r, v), "{v}");
    }
    assert!(not_affected(&r, "3.0.1"));
}

#[test]
fn introduced_and_fixed_at_one_version_never_reads_not_affected_above_it() {
    let r = eco(&[("introduced", "1.0"), ("fixed", "1.0")]);
    assert!(not_affected(&r, "0.9"));
    // Read in record order the range is empty; with the closer first it is open from 1.0.
    // Ambiguous, so never "not affected".
    assert!(cannot(&r, "1.0"));
    assert!(cannot(&r, "5.0"));
}

#[test]
fn introduced_zero_is_below_every_version() {
    let r = ranges(
        Scheme::Npm,
        &[],
        vec![range(
            "SEMVER",
            &[("introduced", "0"), ("fixed", "4.17.21")],
        )],
    );
    assert!(affected(&r, "0.0.1"));
    assert!(affected(&r, "4.17.21-rc.1"));
    assert!(not_affected(&r, "4.17.21"));
}

#[test]
fn last_affected_includes_its_version() {
    let r = eco(&[("introduced", "1.0"), ("last_affected", "1.4")]);
    assert!(affected(&r, "1.4"));
    assert!(affected(&r, "1.4.0"));
    assert!(not_affected(&r, "1.4.1"));
    assert!(not_affected(&r, "0.9"));
}

#[test]
fn a_limit_bounds_the_range() {
    let r = eco(&[("introduced", "0"), ("limit", "2.0")]);
    assert!(affected(&r, "1.9"));
    assert!(not_affected(&r, "2.0"));
    let r = eco(&[("introduced", "0"), ("limit", "2.0"), ("limit", "3.0")]);
    assert!(affected(&r, "2.5"));
    assert!(not_affected(&r, "3.0"));
    // `*` is infinity.
    let r = eco(&[("introduced", "0"), ("limit", "*")]);
    assert!(affected(&r, "99"));
}

#[test]
fn unsorted_events_are_sorted_with_the_schemes_comparator() {
    let r = eco(&[
        ("fixed", "1.10"),
        ("introduced", "1.9"),
        ("fixed", "1.2"),
        ("introduced", "1.0"),
    ]);
    assert!(affected(&r, "1.1"));
    assert!(not_affected(&r, "1.5"));
    assert!(affected(&r, "1.9.3"));
    assert!(not_affected(&r, "1.10"));
}

#[test]
fn multiple_ranges_any_includes() {
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![
            range("ECOSYSTEM", &[("introduced", "1.0"), ("fixed", "1.1")]),
            range("ECOSYSTEM", &[("introduced", "2.0"), ("fixed", "2.1")]),
        ],
    );
    assert!(affected(&r, "1.0") && affected(&r, "2.0"));
    assert!(not_affected(&r, "1.5"));
}

#[test]
fn malformed_ranges_cannot_be_evaluated() {
    for events in [
        &[][..],
        &[("fixed", "2.0")][..],
        &[("last_affected", "2.0"), ("limit", "3.0")][..],
        &[
            ("introduced", "0"),
            ("fixed", "2.0"),
            ("last_affected", "3.0"),
        ][..],
    ] {
        let r = eco(events);
        for v in ["0.5", "1.0", "2.5", "9"] {
            assert!(cannot(&r, v), "{events:?} at {v}");
        }
        assert!(!r.comparable());
    }
}

#[test]
fn an_event_that_does_not_parse_cannot_be_evaluated() {
    let r = eco(&[("introduced", "0"), ("fixed", "not a version!")]);
    assert!(cannot(&r, "1.0"));
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![
            range(
                "ECOSYSTEM",
                &[("introduced", "0"), ("fixed", "not a version!")],
            ),
            range("ECOSYSTEM", &[("introduced", "1.0"), ("fixed", "2.0")]),
        ],
    );
    assert!(affected(&r, "1.5"));
    assert!(cannot(&r, "2.5"));
}

#[test]
fn an_installed_version_that_does_not_parse_cannot_be_evaluated() {
    let r = eco(&[("introduced", "0"), ("fixed", "2.0")]);
    assert!(cannot(&r, "^1.2"));
    assert!(cannot(&r, ""));
}

#[test]
fn git_ranges_never_leave_a_version_not_affected_on_their_own() {
    let git = range("GIT", &[("introduced", "0"), ("fixed", "abc123")]);
    let r = ranges(Scheme::Pep440, &[], vec![git.clone()]);
    assert!(cannot(&r, "1.0"));
    assert!(!r.comparable());
    // An ECOSYSTEM range beside it decides.
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![
            git.clone(),
            range("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")]),
        ],
    );
    assert!(affected(&r, "1.0"));
    assert!(not_affected(&r, "2.0"));
    assert!(r.comparable());
    // Listed versions beside it: listed is affected, unlisted can't be decided.
    let r = ranges(Scheme::Pep440, &["1.0", "1.1"], vec![git]);
    assert!(affected(&r, "1.1"));
    assert!(cannot(&r, "1.2"));
    assert!(!r.comparable());
}

#[test]
fn unknown_range_types_cannot_be_evaluated() {
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![range("CALVER", &[("introduced", "0"), ("fixed", "2.0")])],
    );
    assert!(cannot(&r, "1.0"));
}

#[test]
fn listed_versions_match_under_the_scheme() {
    let r = ranges(Scheme::Dpkg, &["0:1.2-3", "1.4-1"], vec![]);
    assert!(affected(&r, "1.2-3"));
    assert!(affected(&r, "1.4-1"));
    assert!(not_affected(&r, "1.3-1"));
    assert!(r.comparable());
    let r = ranges(Scheme::Pep440, &["weird!"], vec![]);
    assert!(affected(&r, "weird!"));
    assert!(cannot(&r, "other!"));
    assert!(cannot(&r, "1.0"));
}

#[test]
fn semver_ranges_use_semver_whatever_the_ecosystem() {
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![range(
            "SEMVER",
            &[("introduced", "1.0.0"), ("fixed", "1.2.0")],
        )],
    );
    assert!(affected(&r, "1.1.0"));
    assert!(cannot(&r, "1.1"));
    let r = ranges(
        Scheme::Go,
        &[],
        vec![range("SEMVER", &[("introduced", "0"), ("fixed", "1.2.0")])],
    );
    assert!(affected(&r, "v1.1.0"));
}

#[test]
fn rpm_compares_with_rpms_sort_order() {
    let r = ranges(
        Scheme::Rpm,
        &[],
        vec![range(
            "ECOSYSTEM",
            &[("introduced", "0"), ("fixed", "0:3.0.7-24.el9")],
        )],
    );
    assert!(affected(&r, "3.0.7-18.el9"));
    assert!(not_affected(&r, "3.0.7-24.el9"));
    assert!(not_affected(&r, "1:1.0-1.el9"));
}

#[test]
fn nothing_to_compare_and_no_scheme_cannot_be_evaluated() {
    let r = ranges(Scheme::Pep440, &[], vec![]);
    assert!(cannot(&r, "1.0"));
    let r = AffectedRanges::new(&package(&["1.0"], vec![]), None);
    assert!(cannot(&r, "1.0"));
}

// ---- which fixed event closes the range a version is in ----------------------------------------

fn fixed(versions: &[&str]) -> Closing {
    Closing::Fixed(versions.iter().map(|v| (*v).to_owned()).collect())
}

#[test]
fn closing_below_the_fix_gives_the_fix() {
    let r = eco(&[("introduced", "0"), ("fixed", "4.17.21")]);
    assert_eq!(r.closing("4.17.20"), fixed(&["4.17.21"]));
}

#[test]
fn closing_at_the_fix_is_outside() {
    let r = eco(&[("introduced", "0"), ("fixed", "4.17.21")]);
    assert_eq!(r.closing("4.17.21"), Closing::Outside);
}

fn two_pairs() -> AffectedRanges {
    eco(&[
        ("introduced", "1.0"),
        ("fixed", "1.2"),
        ("introduced", "2.0"),
        ("fixed", "2.3"),
    ])
}

#[test]
fn closing_in_the_first_of_two_pairs_gives_its_fix() {
    assert_eq!(two_pairs().closing("1.1"), fixed(&["1.2"]));
}

#[test]
fn closing_in_the_second_of_two_pairs_gives_its_fix() {
    assert_eq!(two_pairs().closing("2.1"), fixed(&["2.3"]));
}

#[test]
fn closing_between_two_pairs_is_outside() {
    assert_eq!(two_pairs().closing("1.5"), Closing::Outside);
}

#[test]
fn closing_at_a_shared_bound_gives_the_later_fix() {
    let r = eco(&[
        ("introduced", "1.0"),
        ("fixed", "2.0"),
        ("introduced", "2.0"),
        ("fixed", "3.0"),
    ]);
    assert_eq!(r.closing("2.0"), fixed(&["3.0"]));
}

#[test]
fn closing_below_a_last_affected_is_unfixed() {
    let r = eco(&[("introduced", "0"), ("last_affected", "1.2.3")]);
    assert_eq!(r.closing("1.0"), Closing::Unfixed);
}

#[test]
fn closing_with_no_closer_is_unfixed() {
    let r = eco(&[("introduced", "1.0")]);
    assert_eq!(r.closing("5.0"), Closing::Unfixed);
}

#[test]
fn closing_in_two_fixed_ranges_gives_both_fixes_in_range_order() {
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![
            range("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")]),
            range("ECOSYSTEM", &[("introduced", "1.0"), ("fixed", "3.0")]),
        ],
    );
    assert_eq!(r.closing("1.5"), fixed(&["2.0", "3.0"]));
}

#[test]
fn closing_in_a_fixed_and_an_unfixed_range_is_unfixed() {
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![
            range("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")]),
            range("ECOSYSTEM", &[("introduced", "1.0")]),
        ],
    );
    assert_eq!(r.closing("1.5"), Closing::Unfixed);
}

#[test]
fn closing_a_listed_version_with_no_range_is_outside() {
    let r = ranges(Scheme::Pep440, &["1.0"], vec![]);
    assert_eq!(r.closing("1.0"), Closing::Outside);
    assert!(affected(&r, "1.0"));
}

#[test]
fn closing_a_version_that_does_not_parse_is_outside() {
    let r = eco(&[("introduced", "0"), ("fixed", "2.0")]);
    assert_eq!(r.closing("not a version"), Closing::Outside);
}

#[test]
fn closing_where_the_range_is_ambiguous_is_outside() {
    // Above 1.0 the range is open or empty depending on the tie order.
    let r = eco(&[("introduced", "1.0"), ("fixed", "1.0")]);
    assert_eq!(r.closing("1.5"), Closing::Outside);
}

#[test]
fn closing_a_git_range_is_outside() {
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![range("GIT", &[("introduced", "abc"), ("fixed", "def")])],
    );
    assert_eq!(r.closing("1.0"), Closing::Outside);
}

#[test]
fn closing_with_no_scheme_is_outside() {
    let r = AffectedRanges::new(
        &package(&[], vec![range("ECOSYSTEM", &[("introduced", "0")])]),
        None,
    );
    assert_eq!(r.closing("1.0"), Closing::Outside);
}

// ---- properties over shuffled events -----------------------------------------------------------

/// xorshift64: a fixed, dependency-free stream for shuffling.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

const GRID: [&str; 12] = [
    "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6",
];

/// Sorted, touching or gapped introduced/closer pairs over 1..=6.
fn well_formed(rng: &mut Rng) -> Vec<(&'static str, String)> {
    let closer = if rng.below(2) == 0 {
        "fixed"
    } else {
        "last_affected"
    };
    let mut events = Vec::new();
    let mut at = 1 + rng.below(2);
    while at < 6 {
        events.push(("introduced", at.to_string()));
        let end = at + 1 + rng.below(2);
        if end > 6 || rng.below(4) == 0 {
            break;
        }
        events.push((closer, end.to_string()));
        // Touching (the next starts at this end) or a gap.
        at = end + rng.below(2);
    }
    events
}

fn evaluate(events: &[(&str, String)], v: &str) -> Verdict {
    let refs: Vec<(&str, &str)> = events.iter().map(|(k, v)| (*k, v.as_str())).collect();
    eco(&refs).evaluate(v)
}

#[test]
fn shuffling_well_formed_events_never_turns_affected_into_not_affected() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..300 {
        let sorted = well_formed(&mut rng);
        let mut shuffled = sorted.clone();
        rng.shuffle(&mut shuffled);
        for v in GRID {
            let canonical = evaluate(&sorted, v);
            assert!(
                !matches!(canonical, Verdict::CannotEvaluate { .. }),
                "{sorted:?} at {v}: {canonical:?}"
            );
            if matches!(canonical, Verdict::Affected { .. }) {
                assert_ne!(
                    evaluate(&shuffled, v),
                    Verdict::NotAffected,
                    "{sorted:?} shuffled to {shuffled:?} at {v}"
                );
            }
        }
    }
}

#[test]
fn malformed_events_never_read_not_affected() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..300 {
        let mut events = well_formed(&mut rng);
        match round % 4 {
            // No introduced at all.
            0 => events.retain(|(k, _)| *k != "introduced"),
            // Both closer kinds.
            1 => {
                events.push(("fixed", "4".to_owned()));
                events.push(("last_affected", "5".to_owned()));
            }
            // An unparseable event.
            2 => events.push(("fixed", "x!y".to_owned())),
            // No events.
            _ => events.clear(),
        }
        rng.shuffle(&mut events);
        for v in GRID {
            assert_ne!(
                evaluate(&events, v),
                Verdict::NotAffected,
                "{events:?} at {v}"
            );
        }
    }
}

#[test]
fn an_unparsed_listed_version_keeps_an_excluding_range_from_deciding() {
    let r = ranges(
        Scheme::Pep440,
        &["release-3"],
        vec![range("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")])],
    );
    assert!(affected(&r, "1.0"));
    assert!(cannot(&r, "3.0"));
    assert!(!r.comparable());
    // Fully parsed and unequal: the union excludes it.
    let r = ranges(
        Scheme::Pep440,
        &["2.5"],
        vec![range("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")])],
    );
    assert!(affected(&r, "2.5"));
    assert!(not_affected(&r, "3.0"));
}

#[test]
fn a_git_range_with_no_fix_keeps_a_version_range_from_deciding() {
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![
            range("GIT", &[("introduced", "abc123")]),
            range("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")]),
        ],
    );
    assert!(affected(&r, "1.0"));
    assert!(cannot(&r, "2.0"));
    assert!(!r.comparable());
}

/// A list of 0-2 parsed versions on the grid, and maybe one that doesn't parse.
fn listed(rng: &mut Rng, unparsed: bool) -> Vec<String> {
    let mut out: Vec<String> = (0..rng.below(3))
        .map(|_| GRID[rng.below(GRID.len())].to_owned())
        .collect();
    if unparsed {
        out.push("release-3".to_owned());
    }
    rng.shuffle(&mut out);
    out
}

fn evaluate_mixed(events: &[(&str, String)], versions: &[String], v: &str) -> Verdict {
    let refs: Vec<(&str, &str)> = events.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let versions: Vec<&str> = versions.iter().map(String::as_str).collect();
    ranges(Scheme::Pep440, &versions, vec![range("ECOSYSTEM", &refs)]).evaluate(v)
}

#[test]
fn mixed_lists_and_ranges_are_a_union_and_undecidable_parts_never_exclude() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for round in 0..300 {
        let sorted = well_formed(&mut rng);
        let unparsed = round % 2 == 0;
        let versions = listed(&mut rng, unparsed);
        let mut shuffled = sorted.clone();
        rng.shuffle(&mut shuffled);
        for v in GRID {
            let in_list = versions.iter().any(|l| l == v);
            let in_range = matches!(evaluate(&sorted, v), Verdict::Affected { .. });
            let got = evaluate_mixed(&shuffled, &versions, v);
            if in_list || in_range {
                assert_ne!(got, Verdict::NotAffected, "{sorted:?} {versions:?} at {v}");
            }
            if unparsed && !in_list {
                // An unparsed listed version: never "not affected".
                assert_ne!(got, Verdict::NotAffected, "{sorted:?} {versions:?} at {v}");
            }
            if in_list {
                assert!(
                    matches!(got, Verdict::Affected { .. }),
                    "{versions:?} at {v}"
                );
            }
        }
    }
}

fn with_git(events: &[(&str, String)], git: &[(&str, &str)], v: &str) -> Verdict {
    let refs: Vec<(&str, &str)> = events.iter().map(|(k, v)| (*k, v.as_str())).collect();
    ranges(
        Scheme::Pep440,
        &[],
        vec![range("GIT", git), range("ECOSYSTEM", &refs)],
    )
    .evaluate(v)
}

#[test]
fn malformed_git_ranges_never_read_not_affected_and_fixed_ones_defer() {
    let malformed: [&[(&str, &str)]; 4] = [
        &[],
        &[("fixed", "c0ffee")],
        &[
            ("introduced", "0"),
            ("fixed", "c0ffee"),
            ("last_affected", "beef"),
        ],
        &[("last_affected", "beef"), ("limit", "cafe")],
    ];
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    for round in 0..300 {
        let sorted = well_formed(&mut rng);
        let mut git: Vec<(&str, &str)> = malformed[round % malformed.len()].to_vec();
        rng.shuffle(&mut git);
        for v in GRID {
            assert_ne!(
                with_git(&sorted, &git, v),
                Verdict::NotAffected,
                "{git:?} beside {sorted:?} at {v}"
            );
            // A well-formed GIT range with a fix leaves the version range to decide.
            let alone = evaluate(&sorted, v);
            let fixed = with_git(&sorted, &[("fixed", "c0ffee"), ("introduced", "0")], v);
            assert_eq!(
                matches!(alone, Verdict::NotAffected),
                matches!(fixed, Verdict::NotAffected),
                "{sorted:?} at {v}"
            );
        }
    }
    // A GIT range with no introduced, alone, is malformed, not "only GIT".
    let r = ranges(
        Scheme::Pep440,
        &[],
        vec![range("GIT", &[("fixed", "c0ffee")])],
    );
    assert!(
        matches!(r.evaluate("1.0"), Verdict::CannotEvaluate { reason } if reason.contains("malformed"))
    );
}
