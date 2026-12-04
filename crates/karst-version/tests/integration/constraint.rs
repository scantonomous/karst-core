//! `--versions` constraints: comma-separated clauses, all of which must hold.

use karst_version::{
    Constraint, ConstraintError, MAX_CLAUSES, MAX_CONSTRAINT_BYTES, Op, Scheme, scheme_for,
};

use crate::TestResult;

fn pep440() -> Scheme {
    scheme_for(&karst_base::package::Ecosystem::PyPI, None).unwrap_or(Scheme::Pep440)
}

#[test]
fn a_range_holds_between_its_bounds() -> TestResult {
    let c = Constraint::parse(pep440(), ">=1.0, <2.0")?;
    assert_eq!(c.clauses().len(), 2);
    for (version, expected) in [
        ("0.9", false),
        ("1.0rc1", false),
        ("1.0", true),
        ("1", true),
        ("1.5.post1", true),
        ("2.0.dev1", true),
        ("2.0", false),
        ("2.0.0", false),
    ] {
        assert_eq!(c.matches_str(version)?, expected, "{version}");
    }
    Ok(())
}

#[test]
fn every_operator_and_the_default() -> TestResult {
    let dpkg = Scheme::Dpkg;
    for (text, version, expected) in [
        ("1:2.0-1", "1:2.0-1", true),
        ("=1:2.0-1", "1:2.00-1", true),
        ("==1:2.0-1", "2.0-1", false),
        ("!=1:2.0-1", "2.0-1", true),
        ("<1:2.0-1", "2.0-1", true),
        ("<=1:2.0-1", "1:2.0-1", true),
        (">1:2.0-1", "1:2.0-1", false),
        (">= 1:2.0-1", "1:2.0~rc1-1", false),
        ("  >=  2.0-1 ,  < 2.0-3  ", "2.0-2", true),
    ] {
        let c = Constraint::parse(dpkg, text)?;
        assert_eq!(c.matches_str(version)?, expected, "{text} on {version}");
    }
    assert!(Op::Le.holds(std::cmp::Ordering::Equal));
    assert!(!Op::Lt.holds(std::cmp::Ordering::Equal));
    assert_eq!(Op::Ge.as_str(), ">=");
    Ok(())
}

#[test]
fn malformed_constraints_are_errors() {
    let npm = Scheme::Npm;
    for (text, expected) in [
        ("", ConstraintError::MissingVersion { clause: 0 }),
        ("<", ConstraintError::MissingVersion { clause: 0 }),
        (">=1.0.0,", ConstraintError::MissingVersion { clause: 1 }),
        (
            ">=1.0.0,,<2.0.0",
            ConstraintError::MissingVersion { clause: 1 },
        ),
    ] {
        assert_eq!(
            Constraint::parse(npm, text).err(),
            Some(expected),
            "{text:?}"
        );
    }
    assert!(matches!(
        Constraint::parse(npm, ">=1.0.0, <two"),
        Err(ConstraintError::Version { clause: 1, .. })
    ));
    assert!(matches!(
        Constraint::parse(npm, "=>1.0.0"),
        Err(ConstraintError::Malformed { clause: 0 })
    ));
    let many = vec!["1.0.0"; MAX_CLAUSES + 1].join(",");
    assert_eq!(
        Constraint::parse(npm, &many).err(),
        Some(ConstraintError::TooManyClauses)
    );
    let long = "1".repeat(MAX_CONSTRAINT_BYTES + 1);
    assert_eq!(
        Constraint::parse(npm, &long).err(),
        Some(ConstraintError::TooLong)
    );
}

#[test]
fn a_version_from_another_scheme_cannot_be_checked() -> TestResult {
    let c = Constraint::parse(Scheme::Npm, ">=1.0.0")?;
    let other = Scheme::Crates.parse("2.0.0")?;
    assert_eq!(c.matches(&other), None);
    assert!(c.matches_str("not a version").is_err());
    Ok(())
}

/// Mistyped operators and other tools' range syntax fail before any scheme sees them, even
/// where the scheme would accept the rest (rpm and Maven read almost anything).
#[test]
fn range_syntax_and_bad_operators_are_rejected() {
    for scheme in [Scheme::Rpm, Scheme::Maven] {
        for (text, clause) in [
            ("=>1.0", 0),
            ("[1.0,2.0)", 0),
            ("(1.0,2.0]", 0),
            ("~>1.0", 0),
            ("<<1.0", 0),
            (">>1.0", 0),
            ("!1.0", 0),
            ("^1.0", 0),
            (">=1.0, <2.0 3.0", 1),
            (">= 1.0 , < 2.0 )", 1),
        ] {
            assert_eq!(
                Constraint::parse(scheme, text).err(),
                Some(ConstraintError::Malformed { clause }),
                "{scheme}: {text:?}"
            );
        }
    }
}

/// rpm decides each clause as `rpmverOverlap` (rpmio/rpmver.cc lines 59-102, rpm-6.1.0)
/// decides a package (sense `=`) against a dependency: the answer depends on the operator,
/// and on which side lacks a release.
#[test]
fn rpm_clauses_follow_rpmveroverlap() -> TestResult {
    for (text, version, expected) in [
        // The bound has no release: the package matches when the operator includes `=`.
        ("=1.2.3", "1.2.3-4.el9", true),
        ("<=1.2.3", "1.2.3-4.el9", true),
        (">=1.2.3", "1.2.3-4.el9", true),
        ("<1.2.3", "1.2.3-4.el9", false),
        (">1.2.3", "1.2.3-4.el9", false),
        ("!=1.2.3", "1.2.3-4.el9", false),
        // The package has no release: it matches whatever the operator (lines 79-83).
        ("<1.2.3-4.el9", "1.2.3", true),
        ("<=1.2.3-4.el9", "1.2.3", true),
        (">1.2.3-4.el9", "1.2.3", true),
        (">=1.2.3-4.el9", "1.2.3", true),
        ("=1.2.3-4.el9", "1.2.3", true),
        ("!=1.2.3-4.el9", "1.2.3", false),
        // Both or neither have a release: an ordinary comparison.
        ("=1.2.3-4.el9", "1.2.3-5.el9", false),
        ("<1.2.3-5.el9", "1.2.3-4.el9", true),
        ("<1.2.3", "1.2.3", false),
        ("<=1.2.3", "1.2.3", true),
        ("<1.2.4", "1.2.3", true),
        (">1.2.4", "1.2.3-4.el9", false),
        // Epochs compare only when both are given; otherwise a positive one decides.
        (">=1:1.2.3", "1.2.3-4.el9", false),
        ("=0:1.2.3", "1.2.3-4.el9", true),
        ("<2:1.0", "1:9.9-1", true),
    ] {
        let c = Constraint::parse(Scheme::Rpm, text)?;
        assert_eq!(c.matches_str(version)?, expected, "{text} on {version}");
    }
    // The sort order is rpmverCmp's: a release sorts after none.
    assert_eq!(
        Scheme::Rpm.compare_str("1.2.3-4.el9", "1.2.3")?,
        std::cmp::Ordering::Greater
    );
    Ok(())
}
