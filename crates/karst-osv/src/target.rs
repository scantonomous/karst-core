//! Which OSV archive, and which ecosystem in it, holds the advisories for a package.
//! `karst db update` uses this to choose what to download, and `query cve` to choose the
//! table a package is looked up in: one mapping, so the two never disagree.
//!
//! OSV publishes one `all.zip` per top-level ecosystem
//! (`https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`). Distribution
//! releases are not separate archives: `Debian:12/all.zip` and `Ubuntu:22.04:LTS/all.zip` exist
//! but stopped updating in October 2024 (their `Last-Modified`, checked 2026-11-16), so Karst
//! downloads `Debian/all.zip` and keeps the `Debian:12` packages from it. Names checked against
//! OSV's `ecosystems.txt` and the archives' records on 2026-11-16.
//!
//! **Amazon Linux** is not in OSV. Its advisories (ALAS) come from Amazon's own yum repository
//! metadata on [`AMAZON_HOST`] ([`crate::amazon`]), into tables named as OSV would name them
//! (`Amazon Linux:2`, `Amazon Linux:2023`). Those tables are *fix-only*
//! ([`Target::fix_only`]): Amazon publishes the versions that fix a CVE, never which releases a
//! CVE doesn't affect, so a package with no record is unknown, never "not affected".

use std::fmt;

use karst_base::artifact::Distro;
use karst_base::package::Ecosystem;
use karst_version::Scheme;

/// The OSV host every archive is downloaded from: the only destination `db update` may contact.
pub const OSV_HOST: &str = "osv-vulnerabilities.storage.googleapis.com";

/// Amazon Linux's repository host (CloudFront, HTTPS only): the only other destination `db
/// update` may contact. The regional `amazonlinux.<region>.amazonaws.com` mirrors are plain
/// HTTP and never used.
pub const AMAZON_HOST: &str = "cdn.amazonlinux.com";

/// An OSV archive Karst downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Archive {
    PyPI,
    Npm,
    Go,
    CratesIo,
    Maven,
    RubyGems,
    NuGet,
    Packagist,
    Debian,
    Ubuntu,
    Alpine,
    RedHat,
    Rocky,
    Alma,
    /// Not an OSV archive: Amazon's ALAS, from its yum repositories' `updateinfo.xml`
    /// ([`crate::amazon`]). [`Archive::is_osv`] tells the two apart.
    AmazonLinux,
}

/// What one archive may take. Each archive's limits are set from its size on 2026-11-16 (from
/// the bucket's `Content-Length` and the zip's central directory), with headroom for years of
/// growth: about 5x the compressed size and 6x the inflated size, rounded up to a power of two
/// (64 MiB at least). An archive past a limit fails the update and leaves the previous database
/// in place; it never becomes a partial table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// The download.
    pub compressed_bytes: u64,
    /// All entries inflated together.
    pub inflated_bytes: u64,
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// One entry inflated: the largest observed is 4.5 MB (an Ubuntu kernel notice listing every
/// kernel binary package); a larger entry is skipped and counted as unparsed. It also bounds the
/// memory one record's parse takes.
pub const MAX_ENTRY_BYTES: u64 = 32 * MIB;

/// Entries in one archive: the largest archive Karst downloads (npm) has 232,560, and
/// OSV's largest of all (Chainguard) 1.39 million. The zip reader's 64 MiB central directory
/// cap bounds this too.
pub const MAX_ENTRIES: u64 = 2_000_000;

/// Targets one update may build tables for: a snapshot's images run a few distribution releases
/// (dozens at most), and each target costs a writer and a spill file while its archive is built.
pub const MAX_TARGETS: usize = 256;

impl Archive {
    pub const ALL: [Self; 15] = [
        Self::PyPI,
        Self::Npm,
        Self::Go,
        Self::CratesIo,
        Self::Maven,
        Self::RubyGems,
        Self::NuGet,
        Self::Packagist,
        Self::Debian,
        Self::Ubuntu,
        Self::Alpine,
        Self::RedHat,
        Self::Rocky,
        Self::Alma,
        Self::AmazonLinux,
    ];

    /// Whether the archive is one of OSV's `all.zip` archives (every one but Amazon Linux).
    pub fn is_osv(self) -> bool {
        self != Self::AmazonLinux
    }

    /// OSV's name for the ecosystem, as in `ecosystems.txt`.
    pub fn name(self) -> &'static str {
        match self {
            Self::PyPI => "PyPI",
            Self::Npm => "npm",
            Self::Go => "Go",
            Self::CratesIo => "crates.io",
            Self::Maven => "Maven",
            Self::RubyGems => "RubyGems",
            Self::NuGet => "NuGet",
            Self::Packagist => "Packagist",
            Self::Debian => "Debian",
            Self::Ubuntu => "Ubuntu",
            Self::Alpine => "Alpine",
            Self::RedHat => "Red Hat",
            Self::Rocky => "Rocky Linux",
            Self::Alma => "AlmaLinux",
            Self::AmazonLinux => "Amazon Linux",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// The archive's URL. The name is percent-encoded as a path segment (`Red%20Hat`). For
    /// Amazon Linux, which is many repositories, the host's root: each repository's URLs are
    /// [`crate::amazon::Repo`]'s.
    pub fn url(self) -> String {
        if self == Self::AmazonLinux {
            return format!("https://{AMAZON_HOST}/");
        }
        let segment = self.name().replace(' ', "%20");
        format!("https://{OSV_HOST}/{segment}/all.zip")
    }

    /// OSV's listing of the archive's records, each with its `modified` time
    /// (`crate::delta`). `None` for Amazon Linux, which isn't in OSV.
    pub fn listing_url(self) -> Option<String> {
        self.is_osv().then(|| {
            let segment = self.name().replace(' ', "%20");
            format!("https://{OSV_HOST}/{segment}/modified_id.csv")
        })
    }

    /// One record of the archive, by an ID [`crate::delta::valid_id`] accepts (nothing in
    /// it needs escaping). `None` for Amazon Linux, or an ID it refuses.
    pub fn record_url(self, id: &str) -> Option<String> {
        (self.is_osv() && crate::delta::valid_id(id)).then(|| {
            let segment = self.name().replace(' ', "%20");
            format!("https://{OSV_HOST}/{segment}/{id}.json")
        })
    }

    /// The archive's limits. Sizes on 2026-11-16, compressed / inflated:
    pub fn limits(self) -> ArchiveLimits {
        let (compressed_bytes, inflated_bytes) = match self {
            // 36 MiB / 79 MiB.
            Self::PyPI => (256 * MIB, 512 * MIB),
            // 211 MiB / 375 MiB: most entries are malicious-package (MAL-) records.
            Self::Npm => (2 * GIB, 4 * GIB),
            // 12 MiB / 27 MiB.
            Self::Go => (64 * MIB, 256 * MIB),
            // 3.7 MiB / 7.4 MiB.
            Self::CratesIo => (64 * MIB, 64 * MIB),
            // 10 MiB / 25 MiB.
            Self::Maven => (64 * MIB, 256 * MIB),
            // 2026-11-17, compressed / inflated: RubyGems 4.5 / 9.5 MiB, NuGet 2.4 / 12.5 MiB,
            // Packagist 9.8 / 25.8 MiB.
            Self::RubyGems | Self::NuGet | Self::Packagist => (64 * MIB, 256 * MIB),
            // 78 MiB / 261 MiB.
            Self::Debian => (512 * MIB, 2 * GIB),
            // 780 MiB / 8.0 GiB: every Ubuntu release, each notice listing every binary package
            // and affected version. Inflated one entry at a time, never held whole.
            Self::Ubuntu => (4 * GIB, 64 * GIB),
            // 8.8 MiB / 42 MiB.
            Self::Alpine => (64 * MIB, 256 * MIB),
            // 28 MiB / 272 MiB.
            Self::RedHat => (256 * MIB, 2 * GIB),
            // 5.7 MiB / 19 MiB.
            Self::Rocky => (64 * MIB, 128 * MIB),
            // 6.9 MiB / 36 MiB.
            Self::Alma => (64 * MIB, 256 * MIB),
            // One repository's `updateinfo.xml.gz`, compressed / decompressed: the largest is
            // AL2023 core's, 2.0 MiB / 18.6 MiB (2026-11-17); AL2 core's is 1.6 / 15.2, and the
            // largest AL2 extras topic's (kernel-5.10) 0.3 / 2.1.
            Self::AmazonLinux => (
                crate::amazon::MAX_UPDATEINFO_GZ,
                crate::amazon::MAX_UPDATEINFO,
            ),
        };
        ArchiveLimits {
            compressed_bytes,
            inflated_bytes,
        }
    }
}

impl fmt::Display for Archive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One table of the database: an archive, and for a distribution, the release whose packages
/// it keeps. Its [`key`](Target::key) is the table's name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    archive: Archive,
    /// The distribution release: Debian `12`, Ubuntu `22.04`, Alpine `3.20`, the RHEL family's
    /// major version. `None` for a language ecosystem.
    release: Option<String>,
    /// The table's name, computed once from the two above.
    key: String,
}

/// Why a package has no table: `query cve` reports it as "cannot evaluate", never as "no
/// advisories".
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unsupported {
    /// What needed advisories: `conda`, `rpm on amzn 2023`, `deb with no distribution`.
    pub what: String,
    pub reason: String,
}

/// [`Unsupported::reason`] for an OS package whose artifact has no distribution: a table
/// may exist, but which one can't be chosen.
pub const NO_DISTRIBUTION: &str =
    "the artifact's distribution (/etc/os-release) is unknown, so its release can't be chosen";
/// [`Unsupported::reason`] for a distribution Karst has tables for whose release is missing or
/// unknown: a table may exist, but which one can't be chosen.
pub const RELEASE_UNKNOWN: &str =
    "the distribution's release (VERSION_ID) is missing or not one Karst knows";

impl Unsupported {
    /// The artifact has no distribution: its OS packages' table can't be chosen.
    pub fn distribution_unknown(&self) -> bool {
        self.reason == NO_DISTRIBUTION
    }

    /// The distribution is one Karst has tables for, but its release is missing or unknown.
    pub fn release_unknown(&self) -> bool {
        self.reason == RELEASE_UNKNOWN
    }
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.what, self.reason)
    }
}

impl Target {
    fn language(archive: Archive) -> Self {
        Self::of(archive, None)
    }

    fn release(archive: Archive, release: String) -> Self {
        Self::of(archive, Some(release))
    }

    fn of(archive: Archive, release: Option<String>) -> Self {
        let r = release.as_deref().unwrap_or_default();
        let key = match archive {
            Archive::PyPI
            | Archive::Npm
            | Archive::Go
            | Archive::CratesIo
            | Archive::Maven
            | Archive::RubyGems
            | Archive::NuGet
            | Archive::Packagist => archive.name().to_owned(),
            Archive::Debian => format!("Debian:{r}"),
            Archive::Ubuntu => format!("Ubuntu:{r}"),
            Archive::Alpine => format!("Alpine:v{r}"),
            Archive::RedHat => format!("Red Hat:enterprise_linux:{r}"),
            Archive::Rocky => format!("Rocky Linux:{r}"),
            Archive::Alma => format!("AlmaLinux:{r}"),
            Archive::AmazonLinux => format!("Amazon Linux:{r}"),
        };
        Self {
            archive,
            release,
            key,
        }
    }

    pub fn archive(&self) -> Archive {
        self.archive
    }

    /// The table's name, in OSV's spelling: `PyPI`, `Debian:12`, `Ubuntu:22.04`,
    /// `Alpine:v3.20`, `Red Hat:enterprise_linux:9`, `Rocky Linux:9`, `AlmaLinux:9`; and, in
    /// the same style, `Amazon Linux:2` and `Amazon Linux:2023`.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The distribution release, for a distribution's table.
    pub fn release_id(&self) -> Option<&str> {
        self.release.as_deref()
    }

    /// Whether the table's source publishes fixes only (Amazon Linux): a package its records
    /// don't name, or a version whose stream key no fix shares
    /// ([`crate::amazon::stream_key`]), is unknown, never "not affected". OSV's distribution
    /// tables say which releases a vulnerability affects, so there a missing record is no
    /// claim at all, as before.
    pub fn fix_only(&self) -> bool {
        self.archive == Archive::AmazonLinux
    }

    /// The Karst ecosystem of the table's packages: what the dependency index keys them by.
    pub fn ecosystem(&self) -> Ecosystem {
        match self.archive {
            Archive::PyPI => Ecosystem::PyPI,
            Archive::Npm => Ecosystem::Npm,
            Archive::Go => Ecosystem::Go,
            Archive::CratesIo => Ecosystem::Crates,
            Archive::Maven => Ecosystem::Maven,
            Archive::RubyGems => Ecosystem::RubyGems,
            Archive::NuGet => Ecosystem::NuGet,
            Archive::Packagist => Ecosystem::Packagist,
            Archive::Debian | Archive::Ubuntu => Ecosystem::Deb,
            Archive::Alpine => Ecosystem::Apk,
            Archive::RedHat | Archive::Rocky | Archive::Alma | Archive::AmazonLinux => {
                Ecosystem::Rpm
            }
        }
    }

    /// The comparator for the table's versions. Every target has one: a package whose versions
    /// Karst can't compare gets no target (see [`target_for`]).
    pub fn scheme(&self) -> Option<Scheme> {
        let release = self.release.as_deref();
        let distro = match self.archive {
            Archive::Alpine => Some(karst_version::Distro {
                id: "alpine",
                version_id: release,
            }),
            _ => None,
        };
        Scheme::for_ecosystem(&self.ecosystem(), distro)
    }

    /// Whether a record's `affected[].package.ecosystem` belongs in this table.
    ///
    /// - Ubuntu: `Ubuntu:22.04` and `Ubuntu:22.04:LTS`. Not the Ubuntu Pro, FIPS, Realtime or
    ///   BlueField streams (`Ubuntu:Pro:22.04:LTS`): their fixes ship only to those
    ///   subscriptions, and an image Syft catalogs doesn't say which it has.
    /// - Red Hat: `Red Hat:enterprise_linux:9` and its repositories
    ///   (`Red Hat:enterprise_linux:9::appstream`); not the EUS, E4S or other product streams.
    /// - Everything else: exactly the key.
    pub fn holds(&self, record_ecosystem: &str) -> bool {
        let key = self.key.as_str();
        match self.archive {
            Archive::Ubuntu => {
                record_ecosystem == key
                    || record_ecosystem
                        .strip_prefix(key)
                        .is_some_and(|rest| rest == ":LTS")
            }
            Archive::RedHat => {
                record_ecosystem == key
                    || record_ecosystem
                        .strip_prefix(key)
                        .is_some_and(|rest| rest.starts_with("::"))
            }
            _ => record_ecosystem == key,
        }
    }

    /// The target an OSV ecosystem name names, for `db update --ecosystem`: a language
    /// ecosystem (`PyPI`), or a distribution release as OSV spells it (`Debian:12`,
    /// `Ubuntu:22.04` or `Ubuntu:22.04:LTS`, `Alpine:v3.20`, `Red Hat:enterprise_linux:9`,
    /// `Rocky Linux:9`, `AlmaLinux:9`), or Amazon Linux in the same style (`Amazon Linux:2`,
    /// `Amazon Linux:2023`).
    pub fn parse(name: &str) -> Result<Self, String> {
        let unsupported = || {
            format!(
                "{name:?} is not an ecosystem Karst can evaluate; one of PyPI, npm, Go, \
                 crates.io, Maven, RubyGems, NuGet, Packagist, Debian:<release>, Ubuntu:<YY.MM>, Alpine:v<X.Y>, \
                 Red Hat:enterprise_linux:<major>, Rocky Linux:<major>, AlmaLinux:<major>, \
                 Amazon Linux:2, Amazon Linux:2023"
            )
        };
        if let Some(archive) = Archive::from_name(name) {
            return match archive {
                Archive::PyPI
                | Archive::Npm
                | Archive::Go
                | Archive::CratesIo
                | Archive::Maven
                | Archive::RubyGems
                | Archive::NuGet
                | Archive::Packagist => Ok(Self::language(archive)),
                _ => Err(format!("{name} needs a release, as in {name}:<release>")),
            };
        }
        let parsed = if let Some(release) = name.strip_prefix("Debian:") {
            major(release).map(|r| Self::release(Archive::Debian, r))
        } else if let Some(release) = name.strip_prefix("Ubuntu:") {
            let release = release.strip_suffix(":LTS").unwrap_or(release);
            ubuntu(release).map(|r| Self::release(Archive::Ubuntu, r))
        } else if let Some(release) = name.strip_prefix("Alpine:v") {
            alpine(release)
                .filter(|r| r == release)
                .map(|r| Self::release(Archive::Alpine, r))
        } else if let Some(release) = name.strip_prefix("Red Hat:enterprise_linux:") {
            major(release).map(|r| Self::release(Archive::RedHat, r))
        } else if let Some(release) = name.strip_prefix("Rocky Linux:") {
            major(release).map(|r| Self::release(Archive::Rocky, r))
        } else if let Some(release) = name.strip_prefix("AlmaLinux:") {
            major(release).map(|r| Self::release(Archive::Alma, r))
        } else if let Some(release) = name.strip_prefix("Amazon Linux:") {
            amazon(release).map(|r| Self::release(Archive::AmazonLinux, r))
        } else {
            None
        };
        let target = parsed.ok_or_else(unsupported)?;
        if target.scheme().is_none() {
            return Err(unsupported());
        }
        Ok(target)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key)
    }
}

/// A release that is a major version only: digits, at most 4 (`12`, `9`). Debian's
/// `VERSION_ID` is already one; the RHEL family's (`9.4`) is cut to its major by the caller.
fn major(release: &str) -> Option<String> {
    (!release.is_empty() && release.len() <= 4 && release.bytes().all(|b| b.is_ascii_digit()))
        .then(|| release.to_owned())
}

/// An Ubuntu release: `YY.MM`.
fn ubuntu(release: &str) -> Option<String> {
    let (year, month) = release.split_once('.')?;
    let two = |s: &str| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit());
    (two(year) && two(month)).then(|| release.to_owned())
}

/// An Alpine release `X.Y` from a `VERSION_ID`, as the apk comparator reads it (see
/// [`karst_version::alpine_release`]): a release or a release candidate. An edge snapshot
/// (`3.23.0_alpha20250108`) has none.
fn alpine(version_id: &str) -> Option<String> {
    karst_version::alpine_release(version_id).map(|(x, y)| format!("{x}.{y}"))
}

/// An Amazon Linux release Karst has advisories for: `VERSION_ID` `2` (Amazon Linux 2) or
/// `2023`. Amazon Linux 1 (`2018.03`) and AL2022 previews are end of life and have none.
fn amazon(version_id: &str) -> Option<String> {
    matches!(version_id, "2" | "2023").then(|| version_id.to_owned())
}

/// The major version of a `VERSION_ID` such as `9.4` or `9`.
fn major_of(version_id: &str) -> Option<String> {
    major(version_id.split('.').next().unwrap_or_default())
}

/// The table holding advisories for packages of `ecosystem` in an artifact whose distribution
/// is `distro`, or why there is none. A language package's table doesn't depend on the
/// distribution; an OS package's needs it, and needs it to match the package type.
pub fn target_for(ecosystem: &Ecosystem, distro: Option<&Distro>) -> Result<Target, Unsupported> {
    let ecosystem = Ecosystem::parse(ecosystem.as_str());
    let unsupported = |what: String, reason: &str| Unsupported {
        what,
        reason: reason.to_owned(),
    };
    let on = |distro: &Distro| match distro.version_id.as_deref() {
        Some(version) => format!("{ecosystem} on {} {version}", distro.id),
        None => format!("{ecosystem} on {}", distro.id),
    };
    let target = match &ecosystem {
        Ecosystem::PyPI => Target::language(Archive::PyPI),
        Ecosystem::Npm => Target::language(Archive::Npm),
        Ecosystem::Go => Target::language(Archive::Go),
        Ecosystem::Crates => Target::language(Archive::CratesIo),
        Ecosystem::Maven => Target::language(Archive::Maven),
        Ecosystem::RubyGems => Target::language(Archive::RubyGems),
        Ecosystem::NuGet => Target::language(Archive::NuGet),
        Ecosystem::Packagist => Target::language(Archive::Packagist),
        Ecosystem::Conda | Ecosystem::Alpm | Ecosystem::Binary | Ecosystem::Other(_) => {
            return Err(unsupported(
                ecosystem.to_string(),
                "OSV has no advisories Karst can match to this kind of package",
            ));
        }
        Ecosystem::Deb | Ecosystem::Apk | Ecosystem::Rpm => {
            let Some(distro) = distro else {
                return Err(unsupported(
                    format!("{ecosystem} with no distribution"),
                    NO_DISTRIBUTION,
                ));
            };
            let version = distro.version_id.as_deref();
            let release = match (&ecosystem, distro.id.as_str()) {
                (Ecosystem::Deb, "debian") => version
                    .and_then(major_of)
                    .map(|r| Target::release(Archive::Debian, r)),
                (Ecosystem::Deb, "ubuntu") => version
                    .and_then(ubuntu)
                    .map(|r| Target::release(Archive::Ubuntu, r)),
                (Ecosystem::Apk, "alpine") => version
                    .and_then(alpine)
                    .map(|r| Target::release(Archive::Alpine, r)),
                (Ecosystem::Rpm, "rhel") => version
                    .and_then(major_of)
                    .map(|r| Target::release(Archive::RedHat, r)),
                (Ecosystem::Rpm, "rocky") => version
                    .and_then(major_of)
                    .map(|r| Target::release(Archive::Rocky, r)),
                (Ecosystem::Rpm, "almalinux") => version
                    .and_then(major_of)
                    .map(|r| Target::release(Archive::Alma, r)),
                (Ecosystem::Rpm, "amzn") => match version {
                    None => None,
                    Some(v) => match amazon(v) {
                        Some(r) => Some(Target::release(Archive::AmazonLinux, r)),
                        // A release with no advisories anywhere (Amazon Linux 1, a preview):
                        // no table can exist, so nothing can be missed.
                        None => {
                            return Err(unsupported(
                                on(distro),
                                "Amazon publishes advisories Karst reads for Amazon Linux 2 and \
                                 2023 only",
                            ));
                        }
                    },
                },
                (_, "debian" | "ubuntu" | "alpine" | "rhel" | "rocky" | "almalinux" | "amzn") => {
                    return Err(unsupported(
                        on(distro),
                        "the package type doesn't match the distribution",
                    ));
                }
                _ => {
                    return Err(unsupported(
                        on(distro),
                        "Karst has no OSV advisories or version comparator for this distribution",
                    ));
                }
            };
            release.ok_or_else(|| unsupported(on(distro), RELEASE_UNKNOWN))?
        }
    };
    if target.scheme().is_none() {
        return Err(unsupported(
            target.key().to_owned(),
            "Karst has no version comparator for this release",
        ));
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn distro(id: &str, version: Option<&str>) -> Distro {
        Distro {
            id: id.to_owned(),
            version_id: version.map(str::to_owned),
        }
    }

    fn key(ecosystem: Ecosystem, distro: Option<&Distro>) -> Result<String, Unsupported> {
        target_for(&ecosystem, distro).map(|t| t.key().to_owned())
    }

    #[test]
    fn language_packages_map_to_their_archive_whatever_the_distribution() {
        let debian = distro("debian", Some("12"));
        for (ecosystem, osv) in [
            (Ecosystem::PyPI, "PyPI"),
            (Ecosystem::Npm, "npm"),
            (Ecosystem::Go, "Go"),
            (Ecosystem::Crates, "crates.io"),
            (Ecosystem::Maven, "Maven"),
            (Ecosystem::RubyGems, "RubyGems"),
            (Ecosystem::NuGet, "NuGet"),
            (Ecosystem::Packagist, "Packagist"),
        ] {
            assert_eq!(key(ecosystem.clone(), None).as_deref(), Ok(osv));
            assert_eq!(key(ecosystem, Some(&debian)).as_deref(), Ok(osv));
        }
        // A non-canonical Other holding a known name maps like the name.
        assert_eq!(
            key(Ecosystem::Other("pypi".to_owned()), None).as_deref(),
            Ok("PyPI")
        );
    }

    #[test]
    fn os_packages_map_to_their_release() {
        for (ecosystem, id, version, osv) in [
            (Ecosystem::Deb, "debian", "12", "Debian:12"),
            (Ecosystem::Deb, "debian", "11.9", "Debian:11"),
            (Ecosystem::Deb, "ubuntu", "22.04", "Ubuntu:22.04"),
            (Ecosystem::Apk, "alpine", "3.20.3", "Alpine:v3.20"),
            (Ecosystem::Apk, "alpine", "3.23", "Alpine:v3.23"),
            // A release candidate maps to the release it is a candidate for.
            (Ecosystem::Apk, "alpine", "3.25.0_rc1", "Alpine:v3.25"),
            (Ecosystem::Apk, "alpine", "3.21.0_rc12", "Alpine:v3.21"),
            (Ecosystem::Rpm, "rhel", "9.4", "Red Hat:enterprise_linux:9"),
            (Ecosystem::Rpm, "rocky", "9.3", "Rocky Linux:9"),
            (Ecosystem::Rpm, "almalinux", "8", "AlmaLinux:8"),
            (Ecosystem::Rpm, "amzn", "2", "Amazon Linux:2"),
            (Ecosystem::Rpm, "amzn", "2023", "Amazon Linux:2023"),
        ] {
            let d = distro(id, Some(version));
            assert_eq!(
                key(ecosystem, Some(&d)).as_deref(),
                Ok(osv),
                "{id} {version}"
            );
        }
    }

    #[test]
    fn what_has_no_table_says_why() {
        let gap = |ecosystem: Ecosystem, d: Option<Distro>| {
            target_for(&ecosystem, d.as_ref())
                .err()
                .unwrap_or_else(|| Unsupported {
                    what: "mapped".to_owned(),
                    reason: String::new(),
                })
        };
        let amzn = gap(Ecosystem::Rpm, Some(distro("amzn", Some("2018.03"))));
        assert_eq!(amzn.what, "rpm on amzn 2018.03");
        assert!(amzn.reason.contains("Amazon Linux 2 and 2023 only"));
        assert!(!amzn.release_unknown() && !amzn.distribution_unknown());
        // An Amazon Linux image with no VERSION_ID: a table exists, but which can't be told.
        assert!(
            gap(Ecosystem::Rpm, Some(distro("amzn", None))).release_unknown(),
            "amzn with no VERSION_ID"
        );
        // Amazon Linux runs rpm only.
        assert!(
            gap(Ecosystem::Deb, Some(distro("amzn", Some("2"))))
                .reason
                .contains("doesn't match")
        );
        assert_eq!(gap(Ecosystem::Deb, None).what, "deb with no distribution");
        // Debian testing and sid have no VERSION_ID; an Alpine edge snapshot isn't X.Y[.Z].
        assert!(
            gap(Ecosystem::Deb, Some(distro("debian", None)))
                .reason
                .contains("VERSION_ID")
        );
        for snapshot in [
            "3.23.0_alpha20250108",
            // Not a release candidate either: no number, a missing or non-zero patch, a stray
            // suffix; nor a release past 4 digits.
            "3.25.0_rc",
            "3.25_rc1",
            "3.25.0_rc1x",
            "3.25.0_rc1_rc2",
            "3.25.1_rc1",
            "3.12345",
        ] {
            assert!(
                gap(Ecosystem::Apk, Some(distro("alpine", Some(snapshot))))
                    .reason
                    .contains("VERSION_ID"),
                "{snapshot}"
            );
        }
        // A package type its distribution doesn't use.
        assert!(
            gap(Ecosystem::Rpm, Some(distro("debian", Some("12"))))
                .reason
                .contains("doesn't match")
        );
        // Wolfi and Chainguard use apk, but Karst's apk comparators are Alpine's.
        assert!(
            gap(Ecosystem::Apk, Some(distro("wolfi", Some("20230201"))))
                .reason
                .contains("no OSV advisories or version comparator")
        );
        for ecosystem in [
            Ecosystem::Conda,
            Ecosystem::Binary,
            Ecosystem::Alpm,
            Ecosystem::Other("swift".to_owned()),
        ] {
            assert!(gap(ecosystem, None).reason.contains("no advisories"));
        }
    }

    #[test]
    fn tables_hold_only_their_own_ecosystem() -> Result<(), String> {
        let ubuntu = Target::parse("Ubuntu:22.04")?;
        assert!(ubuntu.holds("Ubuntu:22.04:LTS"));
        assert!(ubuntu.holds("Ubuntu:22.04"));
        for other in [
            "Ubuntu:Pro:22.04:LTS",
            "Ubuntu:Pro:FIPS-updates:22.04:LTS",
            "Ubuntu:24.04:LTS",
            "Ubuntu:22.04:LTSX",
            "Ubuntu",
        ] {
            assert!(!ubuntu.holds(other), "{other}");
        }
        let rhel = Target::parse("Red Hat:enterprise_linux:9")?;
        assert!(rhel.holds("Red Hat:enterprise_linux:9::appstream"));
        assert!(rhel.holds("Red Hat:enterprise_linux:9"));
        for other in [
            "Red Hat:enterprise_linux:90::appstream",
            "Red Hat:rhel_eus:9.4::baseos",
            "Red Hat:enterprise_linux:8::appstream",
        ] {
            assert!(!rhel.holds(other), "{other}");
        }
        let debian = Target::parse("Debian:12")?;
        assert!(debian.holds("Debian:12"));
        assert!(!debian.holds("Debian:13") && !debian.holds("Debian:12:x"));
        assert!(Target::parse("PyPI")?.holds("PyPI"));
        assert!(!Target::parse("PyPI")?.holds("pypi"));
        Ok(())
    }

    #[test]
    fn ecosystem_names_parse_as_osv_spells_them() -> Result<(), String> {
        for (name, key) in [
            ("PyPI", "PyPI"),
            ("npm", "npm"),
            ("crates.io", "crates.io"),
            ("Debian:12", "Debian:12"),
            ("Ubuntu:22.04:LTS", "Ubuntu:22.04"),
            ("Ubuntu:24.10", "Ubuntu:24.10"),
            ("Alpine:v3.20", "Alpine:v3.20"),
            ("Red Hat:enterprise_linux:9", "Red Hat:enterprise_linux:9"),
            ("Rocky Linux:9", "Rocky Linux:9"),
            ("AlmaLinux:10", "AlmaLinux:10"),
            ("Amazon Linux:2", "Amazon Linux:2"),
            ("Amazon Linux:2023", "Amazon Linux:2023"),
        ] {
            assert_eq!(Target::parse(name)?.key(), key, "{name}");
        }
        let al2 = Target::parse("Amazon Linux:2")?;
        assert!(al2.fix_only() && al2.holds("Amazon Linux:2"));
        assert!(!al2.holds("Amazon Linux:2023") && !al2.holds("Amazon Linux:2:extras"));
        assert_eq!(al2.scheme(), Some(Scheme::Rpm));
        assert!(!Target::parse("Debian:12")?.fix_only());
        for bad in [
            "",
            "pypi",
            "Debian",
            "Debian:bookworm",
            "Ubuntu:Pro:22.04:LTS",
            "Alpine:3.20",
            "Alpine:v3.20.1",
            "rubygems",
            "Amazon Linux",
            "Amazon Linux:1",
            "Amazon Linux:2022",
            "Amazon Linux:2.0",
            "Amazon Linux:2023:extras",
            "Debian:12/../x",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn listing_and_record_urls_name_only_safe_ids() {
        assert_eq!(
            Archive::RedHat.listing_url().as_deref(),
            Some("https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/modified_id.csv")
        );
        assert_eq!(
            Archive::Ubuntu.record_url("USN-8961-1").as_deref(),
            Some("https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/USN-8961-1.json")
        );
        for bad in ["", "../all", "a/b", "a?b", "a#b", "a%2fb", ".x"] {
            assert_eq!(Archive::Ubuntu.record_url(bad), None, "{bad:?}");
        }
        assert_eq!(Archive::AmazonLinux.listing_url(), None);
        assert_eq!(Archive::AmazonLinux.record_url("ALAS-1"), None);
    }

    #[test]
    fn archive_urls_are_on_the_osv_host_only() {
        assert_eq!(
            Archive::PyPI.url(),
            "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
        );
        assert_eq!(
            Archive::RedHat.url(),
            "https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip"
        );
        assert_eq!(Archive::AmazonLinux.url(), "https://cdn.amazonlinux.com/");
        for archive in Archive::ALL {
            assert_eq!(archive.is_osv(), archive != Archive::AmazonLinux);
            if archive.is_osv() {
                assert!(
                    archive
                        .url()
                        .starts_with("https://osv-vulnerabilities.storage.googleapis.com/")
                );
            }
            assert_eq!(Archive::from_name(archive.name()), Some(archive));
            let limits = archive.limits();
            assert!(limits.compressed_bytes >= 32 * MIB && limits.inflated_bytes >= 64 * MIB);
        }
    }

    #[test]
    fn every_target_has_a_comparator() -> Result<(), String> {
        for name in [
            "PyPI",
            "Debian:12",
            "Ubuntu:22.04",
            "Alpine:v3.20",
            "Rocky Linux:9",
        ] {
            assert!(Target::parse(name)?.scheme().is_some(), "{name}");
        }
        Ok(())
    }
}
