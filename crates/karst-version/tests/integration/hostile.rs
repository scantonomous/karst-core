//! Versions come from Syft output, which an attacker who controls an image's files shapes.
//! Every scheme bounds its input, rejects what it cannot read, and never panics; comparison
//! is reflexive, antisymmetric and transitive on whatever parses, so sorting by it is safe.

use std::cmp::Ordering;

use karst_version::{MAX_VERSION_BYTES, Scheme, Version};

use crate::TestResult;

/// A valid version of exactly `len` bytes for each scheme (npm's own cap is 256).
fn long_valid(scheme: Scheme, len: usize) -> String {
    let pad = |prefix: &str, fill: &str| {
        let mut s = prefix.to_owned();
        while s.len() + fill.len() <= len {
            s.push_str(fill);
        }
        while s.len() < len {
            s.push('0');
        }
        s
    };
    match scheme {
        Scheme::Npm | Scheme::Crates | Scheme::Go => pad("1.2.3-a", ".a"),
        Scheme::Pep440 => pad("1", ".1"),
        Scheme::Maven => pad("1", "-1"),
        Scheme::Dpkg => pad("1:1", ".1"),
        Scheme::Rpm => pad("1", ".1"),
        Scheme::Apk2 | Scheme::Apk3 => pad("1", ".1"),
        Scheme::RubyGems => pad("1", ".1"),
        Scheme::NuGet => pad("1.0.0-a", ".a"),
        Scheme::Composer => pad("1.0.0-beta", ".1"),
    }
}

#[test]
fn input_over_the_cap_is_rejected() -> TestResult {
    for scheme in Scheme::ALL {
        let cap = if scheme == Scheme::Npm {
            256
        } else {
            MAX_VERSION_BYTES
        };
        let at_cap = long_valid(scheme, cap);
        assert_eq!(at_cap.len(), cap);
        scheme.parse(&at_cap)?;
        let over = long_valid(scheme, cap + 1);
        assert_eq!(over.len(), cap + 1);
        assert!(
            scheme.parse(&over).is_err(),
            "{scheme}: {} bytes",
            over.len()
        );
        assert!(
            scheme.parse(&"1".repeat(1 << 20)).is_err(),
            "{scheme}: 1 MiB"
        );
    }
    Ok(())
}

#[test]
fn non_ascii_and_nul_are_rejected() {
    for scheme in Scheme::ALL {
        for input in [
            "1.0\u{0}",
            "\u{0}",
            "1.\u{3b1}",
            "\u{663}.0.0",
            "1.0\u{202f}",
            "1.0+\u{130}",
        ] {
            assert!(scheme.parse(input).is_err(), "{scheme}: {input:?}");
        }
    }
}

/// Inputs that maximize nesting, run lengths or token counts.
#[test]
fn pathological_shapes_parse_or_fail_cleanly() {
    let shapes = [
        "1-".repeat(256),
        "a1".repeat(256),
        "1a".repeat(256),
        "-".repeat(512),
        ".".repeat(512),
        "~".repeat(512),
        "^".repeat(512),
        "0".repeat(512),
        "9".repeat(512),
        format!("1{}", "_p1".repeat(127)),
        format!("1{}", "_alpha".repeat(85)),
        format!("1.0{}", ".post1".repeat(84)),
        format!("1:{}", ":".repeat(510)),
        format!("1.0.0-{}", "0.".repeat(253)),
        format!("1+{}", "a.".repeat(255)),
    ];
    for scheme in Scheme::ALL {
        for shape in &shapes {
            if let Ok(v) = scheme.parse(shape) {
                assert_eq!(
                    scheme.compare(&v, &v),
                    Some(Ordering::Equal),
                    "{scheme}: {shape}"
                );
            }
        }
    }
}

/// A small deterministic generator (no dependencies): strings over the characters every
/// grammar cares about.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        let i = usize::try_from(self.next()).unwrap_or(0) % items.len().max(1);
        items.get(i).copied().unwrap_or_default()
    }

    /// A version-shaped string: three small numbers and an optional suffix.
    fn structured(&mut self) -> String {
        const NUMBERS: [&str; 6] = ["0", "1", "2", "10", "01", "9"];
        const SUFFIXES: [&str; 14] = [
            "",
            "",
            "-alpha",
            "-beta.2",
            "-rc.1",
            "-1",
            "-0.3",
            "-x-y",
            "a",
            "_p1",
            "~rc1",
            "^git1",
            ".post1",
            "-SNAPSHOT",
        ];
        format!(
            "{}.{}.{}{}",
            self.pick(&NUMBERS),
            self.pick(&NUMBERS),
            self.pick(&NUMBERS),
            self.pick(&SUFFIXES)
        )
    }

    /// A Maven-shaped string heavy in qualifiers, aliases and zeros, the inputs on which
    /// Maven's own order is not transitive.
    fn qualifier_heavy(&mut self) -> String {
        const STARTS: [&str; 3] = ["1", "0", "2"];
        const SEPARATORS: [&str; 3] = [".", "-", ""];
        const TOKENS: [&str; 18] = [
            "1",
            "0",
            "2",
            "ga",
            "final",
            "sp",
            "x",
            "alpha",
            "a1",
            "b2",
            "m3",
            "rc",
            "cr",
            "snapshot",
            "release",
            "jre",
            "00",
            "0000000000000000000",
        ];
        let mut s = self.pick(&STARTS).to_owned();
        for _ in 0..self.next() % 5 {
            s.push_str(self.pick(&SEPARATORS));
            s.push_str(self.pick(&TOKENS));
        }
        s
    }

    fn string(&mut self) -> String {
        const ALPHABET: &[u8] = b"0123456789..--__~~^^++::!abcdeprvtlgmsAZ \t";
        let len = usize::try_from(self.next() % 24).unwrap_or(0);
        (0..len)
            .map(|_| {
                let i = usize::try_from(self.next()).unwrap_or(0) % ALPHABET.len();
                char::from(ALPHABET.get(i).copied().unwrap_or(b'0'))
            })
            .collect()
    }
}

#[test]
fn random_inputs_never_panic_and_order_consistently() {
    let mut rng = Lcg(0x5ca5_1200_0000_0001);
    let inputs: Vec<String> = (0..3000).map(|_| rng.string()).collect();
    for scheme in Scheme::ALL {
        let parsed: Vec<_> = inputs.iter().filter_map(|s| scheme.parse(s).ok()).collect();
        for pair in parsed.windows(2) {
            let [a, b] = pair else { continue };
            let ab = scheme.compare(a, b);
            let ba = scheme.compare(b, a);
            assert_eq!(ab.map(Ordering::reverse), ba, "{scheme}: {a} vs {b}");
            assert_eq!(scheme.compare(a, a), Some(Ordering::Equal), "{scheme}: {a}");
        }
    }
}

/// Up to `n` versions the scheme parses, from random, version-shaped and qualifier-heavy
/// inputs in turn.
fn sample(scheme: Scheme, n: usize) -> Vec<Version> {
    let mut rng = Lcg(0x5ca5_1200_0000_0002);
    let mut out = Vec::new();
    for k in 0..20_000 {
        if out.len() >= n {
            break;
        }
        let s = match k % 3 {
            0 => rng.string(),
            1 => rng.structured(),
            _ => rng.qualifier_heavy(),
        };
        if let Ok(v) = scheme.parse(&s) {
            out.push(v);
        }
    }
    out
}

/// Every triple of a 60-version sample: `a <= b <= c` implies `a <= c`, strictly when either
/// step is strict, and equal when both are equal.
#[test]
fn comparison_is_transitive() {
    for scheme in Scheme::ALL {
        let vs = sample(scheme, 60);
        assert!(vs.len() >= 20, "{scheme}: only {} samples", vs.len());
        let cmp = |a: &Version, b: &Version| scheme.compare(a, b).unwrap_or(Ordering::Equal);
        for a in &vs {
            for b in &vs {
                let ab = cmp(a, b);
                if ab == Ordering::Greater {
                    continue;
                }
                for c in &vs {
                    let bc = cmp(b, c);
                    if bc == Ordering::Greater {
                        continue;
                    }
                    let want = if ab == Ordering::Equal {
                        bc
                    } else {
                        Ordering::Less
                    };
                    assert_eq!(cmp(a, c), want, "{scheme}: {a} {ab:?} {b} {bc:?} {c}");
                }
            }
        }
    }
}

/// Sorting with the comparator never panics (the standard sort may panic on an order that
/// isn't total) and leaves the versions in order.
#[test]
fn sorting_by_compare_works() {
    for scheme in Scheme::ALL {
        let mut vs = sample(scheme, 400);
        vs.sort_by(|a, b| scheme.compare(a, b).unwrap_or(Ordering::Equal));
        for pair in vs.windows(2) {
            let [a, b] = pair else { continue };
            assert_ne!(
                scheme.compare(a, b),
                Some(Ordering::Greater),
                "{scheme}: {a} > {b}"
            );
        }
    }
}

/// Maven's own order is cyclic on these (ComparableVersion 3.9.16): `1-alpha` > `1.ga.1` >
/// `1` > `1-alpha`, and `1x` > `1` > `1-0a1` > `1x`. Karst rejects the versions that close
/// each cycle, so what it does accept stays ordered.
#[test]
fn maven_cycles_are_cut_by_rejecting_their_shapes() -> crate::TestResult {
    let maven = Scheme::Maven;
    for rejected in ["1.ga.1", "1.final.1", "1-0a1", "1.x-x", "r09", "1-0.alpha"] {
        assert!(maven.parse(rejected).is_err(), "{rejected}");
    }
    assert_eq!(maven.compare_str("1-alpha", "1")?, Ordering::Less);
    assert_eq!(maven.compare_str("1", "1x")?, Ordering::Less);
    assert_eq!(maven.compare_str("1-alpha", "1x")?, Ordering::Less);
    for accepted in [
        "31.1-jre",
        "9.4.51.v20230217",
        "1.0-1",
        "4.1.100.Final",
        "2.0b4",
        "1.0.0-alpha.1",
        "1.0-alpha-1-SNAPSHOT",
        "5.3.20.RELEASE",
    ] {
        maven.parse(accepted)?;
    }
    Ok(())
}
