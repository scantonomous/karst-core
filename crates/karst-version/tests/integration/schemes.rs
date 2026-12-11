//! Karst's own rules around the reference comparators: which ecosystem (and Alpine release)
//! gets which scheme, the differences between the three SemVer parsers, Go release tags, and
//! the RPM epoch-version-release split.
//! (Each comparator's behaviour is in vectors.rs, from the reference test suites.)

use std::cmp::Ordering;

use karst_base::package::Ecosystem;
use karst_version::{Distro, Scheme, scheme_for};

use crate::TestResult;

#[test]
fn every_ecosystem_maps_to_its_scheme_or_none() {
    let expected = [
        (Ecosystem::Npm, Some(Scheme::Npm)),
        (Ecosystem::Crates, Some(Scheme::Crates)),
        (Ecosystem::Go, Some(Scheme::Go)),
        (Ecosystem::PyPI, Some(Scheme::Pep440)),
        (Ecosystem::Maven, Some(Scheme::Maven)),
        (Ecosystem::Deb, Some(Scheme::Dpkg)),
        (Ecosystem::Rpm, Some(Scheme::Rpm)),
        (Ecosystem::Apk, Some(Scheme::Apk3)),
        (Ecosystem::Alpm, None),
        (Ecosystem::RubyGems, Some(Scheme::RubyGems)),
        (Ecosystem::Packagist, Some(Scheme::Composer)),
        (Ecosystem::NuGet, Some(Scheme::NuGet)),
        (Ecosystem::Conda, None),
        (Ecosystem::Binary, None),
        (Ecosystem::Other("hackage".into()), None),
        // A non-canonical Other holding a known name maps like the name.
        (Ecosystem::Other("pypi".into()), Some(Scheme::Pep440)),
        (Ecosystem::Other("packagist".into()), Some(Scheme::Composer)),
    ];
    let alpine = Some(Distro {
        id: "alpine",
        version_id: Some("3.23.0"),
    });
    for (ecosystem, scheme) in expected {
        assert_eq!(scheme_for(&ecosystem, alpine), scheme, "{ecosystem}");
    }
    for named in Ecosystem::NAMED {
        // Every named ecosystem is decided above: a new one must be added deliberately.
        assert!(
            expected_names().contains(&named.as_str()),
            "{named} has no expectation"
        );
    }
}

fn expected_names() -> [&'static str; 14] {
    [
        "npm",
        "crates",
        "go",
        "pypi",
        "maven",
        "deb",
        "rpm",
        "apk",
        "alpm",
        "rubygems",
        "packagist",
        "nuget",
        "conda",
        "binary",
    ]
}

/// apk-tools 3 arrived with Alpine 3.23; anything that isn't a numeric Alpine release or a
/// release candidate is "cannot compare".
#[test]
fn apk_scheme_follows_the_alpine_release() {
    let apk = |id, version_id| {
        scheme_for(
            &Ecosystem::Apk,
            Some(Distro {
                id,
                version_id: Some(version_id),
            }),
        )
    };
    assert_eq!(apk("alpine", "3.18"), Some(Scheme::Apk2));
    assert_eq!(apk("alpine", "3.22.2"), Some(Scheme::Apk2));
    assert_eq!(apk("alpine", "3.23"), Some(Scheme::Apk3));
    assert_eq!(apk("alpine", "3.23.0"), Some(Scheme::Apk3));
    assert_eq!(apk("alpine", "4.0"), Some(Scheme::Apk3));
    // A release candidate compares like its release.
    assert_eq!(apk("alpine", "3.22.0_rc1"), Some(Scheme::Apk2));
    assert_eq!(apk("alpine", "3.25.0_rc12"), Some(Scheme::Apk3));
    for unknown in [
        "3",
        "3.23.0_alpha20250108",
        "3.25.0_rc",
        "3.25_rc1",
        "3.25.0_rc1x",
        "3.25.0_rc1_rc2",
        "3.25.0_rc-1",
        "3.25.1_rc1",
        "3.12345",
        "edge",
        "",
        "3.x",
        "3.22.1.1",
        "v3.22",
    ] {
        assert_eq!(apk("alpine", unknown), None, "{unknown:?}");
    }
    assert_eq!(apk("wolfi", "20230201"), None);
    assert_eq!(scheme_for(&Ecosystem::Apk, None), None);
    assert_eq!(
        scheme_for(
            &Ecosystem::Apk,
            Some(Distro {
                id: "alpine",
                version_id: None
            })
        ),
        None
    );
    // Other ecosystems don't depend on the distro.
    assert_eq!(scheme_for(&Ecosystem::Deb, None), Some(Scheme::Dpkg));
    assert_eq!(scheme_for(&Ecosystem::Rpm, None), Some(Scheme::Rpm));
}

/// Where apk-tools 2 and 3 disagree (apk-tools 2.14.13 and 3.0.9 version.c).
#[test]
fn apk_tools_2_and_3_differ() -> TestResult {
    assert_eq!(order(Scheme::Apk2, "1.05", "1.010"), Ordering::Less);
    assert_eq!(order(Scheme::Apk3, "1.05", "1.010"), Ordering::Greater);
    assert!(Scheme::Apk2.parse("1.0a1")?.as_str() == "1.0a1");
    assert!(Scheme::Apk3.parse("1.0a1").is_err());
    assert!(Scheme::Apk2.parse("1.0~abc").is_err());
    assert!(Scheme::Apk3.parse("1.0~abc").is_ok());
    assert!(Scheme::Apk2.parse("").is_err());
    Ok(())
}

#[test]
fn scheme_names_round_trip() {
    for scheme in Scheme::ALL {
        assert_eq!(Scheme::from_name(scheme.name()), Some(scheme));
    }
    assert_eq!(Scheme::from_name("semver"), None);
}

#[test]
fn versions_of_different_schemes_do_not_compare() -> TestResult {
    let npm = Scheme::Npm.parse("1.2.3")?;
    let crates = Scheme::Crates.parse("1.2.3")?;
    assert_eq!(Scheme::Npm.compare(&npm, &crates), None);
    assert_eq!(Scheme::Crates.compare(&npm, &crates), None);
    assert_eq!(Scheme::Npm.compare(&npm, &npm), Some(Ordering::Equal));
    assert_eq!(npm.scheme(), Scheme::Npm);
    assert_eq!(npm.as_str(), "1.2.3");
    // A version keeps only what its scheme read.
    assert_eq!(Scheme::Npm.parse(" v1.2.3\t")?.as_str(), "v1.2.3");
    assert_eq!(Scheme::Pep440.parse(" 1.0 ")?.as_str(), "1.0");
    assert_eq!(Scheme::Dpkg.parse("\t1:2.0-1 ")?.as_str(), "1:2.0-1");
    assert_eq!(Scheme::RubyGems.parse("\n1.0 ")?.as_str(), "1.0");
    assert_eq!(
        Scheme::NuGet.parse("  1.022-Beta\t")?.as_str(),
        "1.022-Beta"
    );
    // Composer ignores an alias and a stability flag.
    assert_eq!(
        Scheme::Composer.parse(" 1.0.0+foo as 2.0 ")?.as_str(),
        "1.0.0+foo"
    );
    assert_eq!(Scheme::Composer.parse("1.0@dev")?.as_str(), "1.0");
    Ok(())
}

#[test]
fn parse_errors_name_the_scheme_but_never_echo_the_input() {
    let hostile = "1.2.3\u{1b}[31m-evil";
    for scheme in Scheme::ALL {
        if let Err(e) = scheme.parse(hostile) {
            assert_eq!(e.scheme(), scheme);
            let message = e.to_string();
            assert!(message.contains(scheme.name()), "{message}");
            assert!(!message.contains("evil"), "{message}");
        }
    }
}

fn order(scheme: Scheme, a: &str, b: &str) -> Ordering {
    scheme
        .compare_str(a, b)
        .unwrap_or_else(|e| unreachable!("{a:?} vs {b:?}: {e}"))
}

#[test]
fn semver_parsers_differ_only_where_their_references_do() {
    let cases: [(&str, [bool; 3]); 10] = [
        // [npm, crates, go]
        ("1.2.3", [true, true, true]),
        ("v1.2.3", [true, false, true]),
        (" 1.2.3\t", [true, false, false]),
        ("1.2", [false, false, true]),
        ("1", [false, false, true]),
        ("1.2-pre", [false, false, false]),
        ("9007199254740991.0.0", [true, true, true]),
        ("9007199254740992.0.0", [false, true, true]),
        ("18446744073709551616.0.0", [false, false, true]),
        ("1.0.0-9007199254740992", [false, true, true]),
    ];
    for (input, [npm, crates, go]) in cases {
        assert_eq!(Scheme::Npm.parse(input).is_ok(), npm, "npm {input:?}");
        assert_eq!(
            Scheme::Crates.parse(input).is_ok(),
            crates,
            "crates {input:?}"
        );
        assert_eq!(Scheme::Go.parse(input).is_ok(), go, "go {input:?}");
    }
    assert!(
        Scheme::Npm
            .parse(&format!("1.0.0-{}", "a".repeat(251)))
            .is_err(),
        "npm caps versions at 256 characters"
    );
}

/// Go standard library versions as Syft reports them, mapped as golang.org/x/vuln's
/// `GoTagToSemver` does (internal/semver/semver.go).
#[test]
fn go_release_tags() {
    for (tag, semver) in [
        ("go1.22.1", "v1.22.1"),
        ("go1.21.0", "v1.21.0"),
        ("go1.22", "v1.22.0"),
        ("go1.21rc2", "v1.21.0-rc.2"),
        ("go1.20beta1", "v1.20.0-beta.1"),
        ("go1.20-pre4", "v1.20.0-pre.4"),
        ("go1", "v1.0.0"),
        ("go1.22.1 X:boringcrypto", "v1.22.1"),
        ("go1.22.1  extra", "v1.22.1"),
    ] {
        assert_eq!(order(Scheme::Go, tag, semver), Ordering::Equal, "{tag}");
    }
    let ascending = ["go1.21beta1", "go1.21rc2", "go1.21.0", "go1.21.1", "go1.22"];
    for (i, a) in ascending.iter().enumerate() {
        for (j, b) in ascending.iter().enumerate() {
            assert_eq!(order(Scheme::Go, a, b), i.cmp(&j), "{a} vs {b}");
        }
    }
    for invalid in [
        "go1.0",
        "go",
        "go1.",
        "go1.21RC2",
        "go1.21-rc2",
        "go1.21rc",
        "go1.21.x",
        "gopher",
    ] {
        assert!(Scheme::Go.parse(invalid).is_err(), "{invalid:?}");
    }
    // The whole input is checked before the first field is taken, and only that field is
    // kept.
    for hostile in [
        "go1.22.1 \u{0}",
        "go1.22.1 \u{1b}[31m",
        "go1.22.1\tX",
        "go1.22.1 \u{7f}",
    ] {
        assert!(Scheme::Go.parse(hostile).is_err(), "{hostile:?}");
    }
    assert!(
        Scheme::Go
            .parse("go1.22.1 X:boringcrypto")
            .is_ok_and(|v| v.as_str() == "go1.22.1" && v.to_string() == "go1.22.1")
    );
    // Only Go: the other SemVer schemes don't know tags.
    assert!(Scheme::Npm.parse("go1.22.1").is_err());
    assert!(Scheme::Crates.parse("go1.22.1").is_err());
}

#[test]
fn go_takes_versions_with_or_without_v() {
    assert_eq!(order(Scheme::Go, "v1.2.3", "1.2.3"), Ordering::Equal);
    assert_eq!(order(Scheme::Go, "v1.2", "1.2.0"), Ordering::Equal);
    assert!(Scheme::Go.parse("vv1.2.3").is_err());
    assert!(Scheme::Go.parse("(devel)").is_err());
}

/// Pseudo-versions and `+incompatible`, in the forms the Go modules reference defines
/// (go.dev/ref/mod, "Pseudo-versions" and "Compatibility with non-module repositories").
/// Karst-authored: golang.org/x/mod/semver's own tests have none.
#[test]
fn go_pseudo_versions_and_incompatible() {
    let ascending = [
        "v0.0.0-20191109021931-daa7c04131f5",
        "v0.0.0-20191110000000-0123456789ab",
        "v0.0.1",
        "v1.2.3-pre",
        "v1.2.3-pre.0.20191109021931-daa7c04131f5",
        "v1.2.3",
        "v1.2.4-0.20191109021931-daa7c04131f5",
        "v1.2.4",
        "v2.0.0+incompatible",
        "v2.0.1-0.20200101000000-0123456789ab+incompatible",
    ];
    for (i, a) in ascending.iter().enumerate() {
        for (j, b) in ascending.iter().enumerate() {
            assert_eq!(order(Scheme::Go, a, b), i.cmp(&j), "{a} vs {b}");
        }
    }
    assert_eq!(
        order(Scheme::Go, "v2.0.0+incompatible", "v2.0.0"),
        Ordering::Equal
    );
}

/// The epoch-version-release split around `rpmvercmp` (rpm 6.1 `parseEVR` and `rpmverCmp`).
/// Karst-authored: rpm's rpmvercmp.at compares bare versions only.
#[test]
fn rpm_epoch_version_release() {
    let ascending = [
        "1.0~rc1-1",
        "1.0",
        "1.0-1",
        "1.0-1.el9",
        "1.0-2",
        "1.0-10",
        "1.0.1-1",
        "1:0.1-1",
        "2:0.1-1",
    ];
    for (i, a) in ascending.iter().enumerate() {
        for (j, b) in ascending.iter().enumerate() {
            assert_eq!(order(Scheme::Rpm, a, b), i.cmp(&j), "{a} vs {b}");
        }
    }
    assert_eq!(order(Scheme::Rpm, "0:1.0-1", "1.0-1"), Ordering::Equal);
    assert_eq!(order(Scheme::Rpm, ":1.0-1", "1.0-1"), Ordering::Equal);
    assert_eq!(order(Scheme::Rpm, "00:1.0-1", "0:1.0-1"), Ordering::Equal);
    // The release is after the last '-'.
    assert_eq!(
        order(Scheme::Rpm, "1.0-rc1-2", "1.0-rc1-10"),
        Ordering::Less
    );
    for invalid in ["", "1.0-", "1:", "1:-1", "1.0 -1", "1.0-1\n"] {
        assert!(Scheme::Rpm.parse(invalid).is_err(), "{invalid:?}");
    }
}

/// apk revisions, suffixes and letters, the same under apk-tools 2 and 3.
#[test]
fn apk_revisions() {
    let ascending = [
        "1.2.3_rc1",
        "1.2.3",
        "1.2.3-r0",
        "1.2.3-r1",
        "1.2.3-r10",
        "1.2.3_p1-r0",
        "1.2.3a",
        "1.2.4",
    ];
    for (i, a) in ascending.iter().enumerate() {
        for (j, b) in ascending.iter().enumerate() {
            for scheme in [Scheme::Apk2, Scheme::Apk3] {
                assert_eq!(order(scheme, a, b), i.cmp(&j), "{scheme}: {a} vs {b}");
            }
        }
    }
}
