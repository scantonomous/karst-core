//! karst-version: version comparison per package ecosystem.
//!
//! Each [`Scheme`] reimplements one reference comparator and is tested against that
//! implementation's own test vectors (`tests/fixtures`, sources cited in each file):
//!
//! | Scheme | Ecosystems | Reference |
//! |---|---|---|
//! | [`Scheme::Npm`] | npm | node-semver, strict mode |
//! | [`Scheme::Crates`] | crates.io | SemVer 2.0.0 precedence, parsed as the `semver` crate does |
//! | [`Scheme::Go`] | Go modules, Go standard library | golang.org/x/mod/semver; x/vuln `GoTagToSemver` |
//! | [`Scheme::Pep440`] | PyPI | `packaging.version` |
//! | [`Scheme::Maven`] | Maven | maven-artifact `ComparableVersion` (3.9) |
//! | [`Scheme::Dpkg`] | Debian, Ubuntu | dpkg `parseversion` and `verrevcmp` |
//! | [`Scheme::Rpm`] | Amazon Linux, the RHEL family | rpm `rpmverCmp` and `rpmvercmp` (6.1) |
//! | [`Scheme::Apk2`] | Alpine before 3.23 | apk-tools 2.14 `apk_version_compare` |
//! | [`Scheme::Apk3`] | Alpine 3.23 and later | apk-tools 3 `apk_version_compare` |
//! | [`Scheme::RubyGems`] | RubyGems | `Gem::Version` |
//! | [`Scheme::NuGet`] | NuGet | NuGet.Versioning `NuGetVersion`, `VersionComparer.Default` |
//! | [`Scheme::Composer`] | Packagist | composer/semver `VersionParser::normalize`, then PHP `version_compare` |
//!
//! Versions come from Syft output and advisories, so they are hostile input. Every parser
//! rejects input over [`MAX_VERSION_BYTES`] and anything that is not ASCII, runs in time
//! linear in its input, and never panics. Whatever a scheme cannot parse is a [`ParseError`],
//! which callers report as "cannot compare", never as an answer. An ecosystem (or Alpine
//! release) without a known scheme gets `None` from [`scheme_for`] for the same reason.
//!
//! No I/O and no network code: scripts/check_deps.py keeps this crate's dependencies to an
//! allowlist (scripts/offline_crates.txt).

mod apk2;
mod apk3;
mod composer;
mod constraint;
mod cursor;
mod dpkg;
mod maven;
mod nuget;
mod pep440;
mod rpm;
mod rubygems;
mod semver;

use std::cmp::Ordering;
use std::fmt;

use karst_base::package::Ecosystem;

pub use constraint::{Constraint, ConstraintError, MAX_CLAUSES, MAX_CONSTRAINT_BYTES, Op};

/// The longest version string any scheme parses, in bytes: the store's cap on a package
/// version.
pub const MAX_VERSION_BYTES: usize = karst_base::package::MAX_PACKAGE_VERSION_BYTES;

/// The first Alpine release that ships apk-tools 3.
const ALPINE_APK3: (u32, u32) = (3, 23);

/// The comparison schemes Karst implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scheme {
    /// npm: SemVer 2.0.0 as node-semver parses it in strict mode (a leading `v` and surrounding
    /// whitespace allowed, at most 256 characters, numbers up to 2^53 - 1).
    Npm,
    /// crates.io: SemVer 2.0.0 as the `semver` crate parses it (no `v`, no whitespace,
    /// major, minor and patch up to 2^64 - 1).
    Crates,
    /// Go modules: golang.org/x/mod/semver (`v1` and `v1.2` shorthands; `+incompatible` is
    /// build metadata). The leading `v` is optional, since OSV writes Go versions without it,
    /// and Go release tags (`go1.21rc2`, the standard library's version) map to semver as
    /// golang.org/x/vuln does.
    Go,
    /// PyPI: PEP 440 as `packaging.version.Version` parses and orders it.
    Pep440,
    /// Maven: `org.apache.maven.artifact.versioning.ComparableVersion` (maven-artifact 3.9).
    Maven,
    /// Debian packages: dpkg's `[epoch:]upstream[-revision]`, compared with `verrevcmp`.
    Dpkg,
    /// RPM packages: `[epoch:]version[-release]`, compared with `rpmvercmp`.
    Rpm,
    /// Alpine packages before 3.23: apk-tools 2's version grammar and comparison.
    Apk2,
    /// Alpine packages from 3.23: apk-tools 3's version grammar and comparison.
    Apk3,
    /// RubyGems: `Gem::Version`'s grammar, canonical segments and `<=>`.
    RubyGems,
    /// NuGet: what `NuGetVersion.TryParse` accepts, ordered by `VersionComparer.Default`
    /// (build metadata ignored).
    NuGet,
    /// Packagist: composer/semver's `VersionParser::normalize`, then PHP's `version_compare`
    /// on the normalized versions. `dev-` branches are rejected: they have no order against
    /// releases.
    Composer,
}

/// The operating system an artifact's catalog found (`/etc/os-release`), as the store records
/// it (`karst_base::artifact::Distro`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distro<'a> {
    /// `ID`, for example `alpine`.
    pub id: &'a str,
    /// `VERSION_ID`, for example `3.22.2`.
    pub version_id: Option<&'a str>,
}

impl Scheme {
    /// Every scheme.
    pub const ALL: [Self; 12] = [
        Self::Npm,
        Self::Crates,
        Self::Go,
        Self::Pep440,
        Self::Maven,
        Self::Dpkg,
        Self::Rpm,
        Self::Apk2,
        Self::Apk3,
        Self::RubyGems,
        Self::NuGet,
        Self::Composer,
    ];

    /// The scheme's name, as error messages and test fixtures write it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Crates => "crates",
            Self::Go => "go",
            Self::Pep440 => "pep440",
            Self::Maven => "maven",
            Self::Dpkg => "dpkg",
            Self::Rpm => "rpm",
            Self::Apk2 => "apk2",
            Self::Apk3 => "apk3",
            Self::RubyGems => "rubygems",
            Self::NuGet => "nuget",
            Self::Composer => "composer",
        }
    }

    /// The scheme with this [`name`](Self::name).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// Parses a version. Anything the reference implementation would reject, and anything
    /// over [`MAX_VERSION_BYTES`] (npm: 256) or not ASCII, is an error.
    pub fn parse(self, s: &str) -> Result<Version, ParseError> {
        let invalid = |reason| ParseError {
            scheme: self,
            kind: ErrorKind::Invalid(reason),
        };
        let cap = match self {
            Self::Npm => semver::NPM_MAX_LENGTH,
            _ => MAX_VERSION_BYTES,
        };
        if s.len() > cap {
            return Err(ParseError {
                scheme: self,
                kind: ErrorKind::TooLong(cap),
            });
        }
        if !s.is_ascii() {
            return Err(invalid("not ASCII"));
        }
        let b = s.as_bytes();
        let repr = match self {
            Self::Npm => Repr::SemVer(semver::parse(b, semver::Flavor::Npm).map_err(invalid)?),
            Self::Crates => {
                Repr::SemVer(semver::parse(b, semver::Flavor::Crates).map_err(invalid)?)
            }
            Self::Go => Repr::SemVer(semver::parse(b, semver::Flavor::Go).map_err(invalid)?),
            Self::Pep440 => Repr::Pep440(pep440::parse(b).map_err(invalid)?),
            Self::Maven => Repr::Maven(maven::parse(b).map_err(invalid)?),
            Self::Dpkg => Repr::Dpkg(dpkg::parse(b).map_err(invalid)?),
            Self::Rpm => Repr::Rpm(rpm::parse(b).map_err(invalid)?),
            Self::Apk2 => Repr::Apk2(apk2::parse(b).map_err(invalid)?),
            Self::Apk3 => Repr::Apk3(apk3::parse(b).map_err(invalid)?),
            Self::RubyGems => Repr::RubyGems(rubygems::parse(b).map_err(invalid)?),
            Self::NuGet => Repr::NuGet(nuget::parse(b).map_err(invalid)?),
            Self::Composer => Repr::Composer(composer::parse(b).map_err(invalid)?),
        };
        // Keep only what was parsed, so Display never shows text the scheme ignored.
        let text = match self {
            Self::Npm => semver::parsed_text(b, semver::Flavor::Npm),
            Self::Go => semver::parsed_text(b, semver::Flavor::Go),
            Self::Pep440 => pep440::trim_python(b),
            Self::Dpkg => dpkg::trim_blanks(b),
            Self::RubyGems => rubygems::trim_ruby(b),
            Self::NuGet => nuget::trim(b),
            Self::Composer => composer::parsed_text(b),
            Self::Crates | Self::Maven | Self::Rpm | Self::Apk2 | Self::Apk3 => b,
        };
        Ok(Version {
            scheme: self,
            text: std::str::from_utf8(text).unwrap_or_default().into(),
            repr,
        })
    }

    /// Orders two versions this scheme parsed. `None` when either came from another scheme:
    /// versions of different schemes have no order.
    pub fn compare(self, a: &Version, b: &Version) -> Option<Ordering> {
        if a.scheme != self || b.scheme != self {
            return None;
        }
        match (&a.repr, &b.repr) {
            (Repr::SemVer(x), Repr::SemVer(y)) => Some(semver::compare(x, y)),
            (Repr::Pep440(x), Repr::Pep440(y)) => Some(pep440::compare(x, y)),
            (Repr::Maven(x), Repr::Maven(y)) => Some(maven::compare(x, y)),
            (Repr::Dpkg(x), Repr::Dpkg(y)) => Some(dpkg::compare(x, y)),
            (Repr::Rpm(x), Repr::Rpm(y)) => Some(rpm::compare(x, y)),
            (Repr::Apk2(x), Repr::Apk2(y)) => Some(apk2::compare(x, y)),
            (Repr::Apk3(x), Repr::Apk3(y)) => Some(apk3::compare(x, y)),
            (Repr::RubyGems(x), Repr::RubyGems(y)) => Some(rubygems::compare(x, y)),
            (Repr::NuGet(x), Repr::NuGet(y)) => Some(nuget::compare(x, y)),
            (Repr::Composer(x), Repr::Composer(y)) => Some(composer::compare(x, y)),
            _ => None,
        }
    }

    /// Parses both strings and orders them.
    pub fn compare_str(self, a: &str, b: &str) -> Result<Ordering, ParseError> {
        let a = self.parse(a)?;
        let b = self.parse(b)?;
        // Both were parsed by this scheme, so `compare` has an answer; the fallback is never
        // taken.
        self.compare(&a, &b).ok_or(ParseError {
            scheme: self,
            kind: ErrorKind::Invalid("versions of different schemes"),
        })
    }

    /// Whether `candidate` satisfies `op bound`. `op.holds(compare)`, except under rpm, which
    /// decides with `rpmverOverlap` (see rpm.rs). `None` when either version came from another
    /// scheme.
    pub(crate) fn satisfies(self, candidate: &Version, op: Op, bound: &Version) -> Option<bool> {
        if candidate.scheme != self || bound.scheme != self {
            return None;
        }
        match (&candidate.repr, &bound.repr) {
            (Repr::Rpm(x), Repr::Rpm(y)) => {
                let sense = |less, equal, greater| rpm::Sense {
                    less,
                    greater,
                    equal,
                };
                // rpm has no `!=`: it is the negation of `=`.
                Some(match op {
                    Op::Eq => rpm::overlaps(x, y, sense(false, true, false)),
                    Op::Ne => !rpm::overlaps(x, y, sense(false, true, false)),
                    Op::Lt => rpm::overlaps(x, y, sense(true, false, false)),
                    Op::Le => rpm::overlaps(x, y, sense(true, true, false)),
                    Op::Gt => rpm::overlaps(x, y, sense(false, false, true)),
                    Op::Ge => rpm::overlaps(x, y, sense(false, true, true)),
                })
            }
            _ => self.compare(candidate, bound).map(|order| op.holds(order)),
        }
    }

    /// The scheme an ecosystem's versions follow, or `None` when Karst has none: the caller
    /// then reports "cannot compare".
    ///
    /// Only Alpine needs `distro`: apk-tools 2 (Alpine before 3.23) and apk-tools 3 order some
    /// versions differently, so an apk package needs `ID=alpine` and a release's `VERSION_ID`
    /// (`3.22`, `3.22.2`, or a release candidate `3.22.0_rc1`; see [`alpine_release`]); any
    /// other distro, or none, is `None`. dpkg, rpm and the language
    /// ecosystems have one comparator wherever they run, so `distro` does not change them.
    pub fn for_ecosystem(ecosystem: &Ecosystem, distro: Option<Distro<'_>>) -> Option<Self> {
        match ecosystem {
            Ecosystem::Npm => Some(Self::Npm),
            Ecosystem::Crates => Some(Self::Crates),
            Ecosystem::Go => Some(Self::Go),
            Ecosystem::PyPI => Some(Self::Pep440),
            Ecosystem::Maven => Some(Self::Maven),
            Ecosystem::Deb => Some(Self::Dpkg),
            Ecosystem::Rpm => Some(Self::Rpm),
            Ecosystem::RubyGems => Some(Self::RubyGems),
            Ecosystem::NuGet => Some(Self::NuGet),
            Ecosystem::Packagist => Some(Self::Composer),
            Ecosystem::Apk => {
                let distro = distro?;
                if distro.id != "alpine" {
                    return None;
                }
                if alpine_release(distro.version_id?)? >= ALPINE_APK3 {
                    Some(Self::Apk3)
                } else {
                    Some(Self::Apk2)
                }
            }
            Ecosystem::Alpm | Ecosystem::Conda | Ecosystem::Binary => None,
            // A non-canonical `Other` holding a known name maps like that name.
            Ecosystem::Other(name) => match Ecosystem::parse(name) {
                Ecosystem::Other(_) => None,
                known => Self::for_ecosystem(&known, distro),
            },
        }
    }
}

/// An Alpine `VERSION_ID` as (major, minor): `3.22` or `3.22.2`, or a release candidate
/// `3.22.0_rc1`, mapped to the release it is a candidate for. Each part is digits, at most 4,
/// as every release Karst reads. Anything else (an edge snapshot such as
/// `3.23.0_alpha20250108`, which belongs to no release) is `None`.
pub fn alpine_release(version_id: &str) -> Option<(u32, u32)> {
    let number = |s: &str| -> Option<u32> {
        if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let (release, candidate) = match version_id.split_once("_rc") {
        Some((release, n)) => {
            number(n)?;
            (release, true)
        }
        None => (version_id, false),
    };
    let parts: Vec<&str> = release.split('.').collect();
    match parts.as_slice() {
        [x, y] if !candidate => Some((number(x)?, number(y)?)),
        [x, y, patch] if !candidate || *patch == "0" => {
            number(patch)?;
            Some((number(x)?, number(y)?))
        }
        _ => None,
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The comparator for an ecosystem's versions, or `None` when Karst has none (the caller
/// reports "cannot compare", never a guess). See [`Scheme::for_ecosystem`].
pub fn scheme_for(ecosystem: &Ecosystem, distro: Option<Distro<'_>>) -> Option<Scheme> {
    Scheme::for_ecosystem(ecosystem, distro)
}

/// A parsed version. Only the scheme that parsed it can order it.
#[derive(Debug, Clone)]
pub struct Version {
    scheme: Scheme,
    text: Box<str>,
    repr: Repr,
}

impl Version {
    /// The scheme that parsed this version.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The version as parsed: the input without what the scheme ignores (surrounding
    /// whitespace; anything after a Go release tag's first field; a Composer alias and
    /// stability flag).
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[derive(Debug, Clone)]
enum Repr {
    SemVer(semver::SemVer),
    Pep440(pep440::Pep440),
    Maven(maven::Item),
    Dpkg(dpkg::Dpkg),
    Rpm(rpm::Evr),
    Apk2(apk2::Apk2),
    Apk3(apk3::Apk),
    RubyGems(rubygems::Gem),
    NuGet(nuget::NuGet),
    Composer(composer::Composer),
}

/// A string a scheme cannot parse: the caller reports "cannot compare". The message never
/// repeats the input, which is hostile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    scheme: Scheme,
    kind: ErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ErrorKind {
    /// Over the scheme's length cap, in bytes.
    TooLong(usize),
    Invalid(&'static str),
}

impl ParseError {
    /// The scheme that rejected the input.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a valid {} version: ", self.scheme)?;
        match self.kind {
            ErrorKind::TooLong(cap) => write!(f, "longer than {cap} bytes"),
            ErrorKind::Invalid(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for ParseError {}

/// Orders two non-negative decimal numbers written as ASCII digits, of any length.
fn cmp_digits(a: &[u8], b: &[u8]) -> Ordering {
    let a = strip_zeros(a);
    let b = strip_zeros(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// `s` without its leading `0` digits (empty for zero).
fn strip_zeros(s: &[u8]) -> &[u8] {
    let zeros = s.iter().take_while(|&&c| c == b'0').count();
    s.get(zeros..).unwrap_or_default()
}

/// The length of the run of ASCII digits at the start of `s`.
fn digit_run(s: &[u8]) -> usize {
    s.iter().take_while(|c| c.is_ascii_digit()).count()
}
