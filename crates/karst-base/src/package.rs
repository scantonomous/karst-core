//! What a package catalog says about a package: its ecosystem,
//! whether it is installed or only declared, and what kind of software it is. Consumed by an
//! artifact files index and a dependency index.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::schema::string_schema;

/// The longest package version, source package version, or distro version ID, in bytes: the
/// cap Karst's store and the version comparators (`karst-version`) share.
pub const MAX_PACKAGE_VERSION_BYTES: usize = 512;

/// A package's ecosystem. Serialized as its name (`deb`, `pypi`, ...); any other name is
/// [`Ecosystem::Other`], so a name this list knows never parses as `Other`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum Ecosystem {
    Deb,
    Apk,
    Rpm,
    Alpm,
    PyPI,
    Npm,
    Maven,
    Go,
    Crates,
    RubyGems,
    Packagist,
    NuGet,
    Conda,
    /// A binary Karst identified without a package manager's record.
    Binary,
    /// Any other ecosystem, by the cataloger's name for it.
    Other(String),
}

impl Ecosystem {
    /// Every ecosystem but `Other`. The order is `files.karst`'s ecosystem codes: append
    /// only, never reorder (`named_ecosystems_keep_their_stored_order` pins it).
    pub const NAMED: [Self; 14] = [
        Self::Deb,
        Self::Apk,
        Self::Rpm,
        Self::Alpm,
        Self::PyPI,
        Self::Npm,
        Self::Maven,
        Self::Go,
        Self::Crates,
        Self::RubyGems,
        Self::Packagist,
        Self::NuGet,
        Self::Conda,
        Self::Binary,
    ];

    /// The ecosystem's name: what it serializes as.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Deb => "deb",
            Self::Apk => "apk",
            Self::Rpm => "rpm",
            Self::Alpm => "alpm",
            Self::PyPI => "pypi",
            Self::Npm => "npm",
            Self::Maven => "maven",
            Self::Go => "go",
            Self::Crates => "crates",
            Self::RubyGems => "rubygems",
            Self::Packagist => "packagist",
            Self::NuGet => "nuget",
            Self::Conda => "conda",
            Self::Binary => "binary",
            Self::Other(name) => name,
        }
    }

    /// The ecosystem named `name`: a named one when the list knows it, else `Other`.
    pub fn parse(name: &str) -> Self {
        Self::NAMED
            .iter()
            .find(|e| e.as_str() == name)
            .map_or_else(|| Self::Other(name.to_owned()), Clone::clone)
    }

    /// Whether this value is what [`Ecosystem::parse`] gives for its own name: false only for
    /// an `Other` holding a name the list knows.
    pub fn is_canonical(&self) -> bool {
        Self::parse(self.as_str()) == *self
    }
}

impl From<String> for Ecosystem {
    fn from(name: String) -> Self {
        Self::parse(&name)
    }
}

impl From<Ecosystem> for String {
    fn from(ecosystem: Ecosystem) -> Self {
        ecosystem.as_str().to_owned()
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl JsonSchema for Ecosystem {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Ecosystem".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        string_schema(
            "A package's ecosystem: deb, apk, rpm, alpm, pypi, npm, maven, go, crates, \
             rubygems, packagist, nuget, conda, binary, or another cataloger's name.",
            r"^[\s\S]*$",
            None,
        )
    }
}

/// How the catalog knows the package. Ordered: `Installed < Declared`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Evidence {
    /// A package manager's record of an installed package: its files are in the artifact.
    Installed,
    /// Only a manifest or lock file names it: it may or may not be installed.
    Declared,
}

/// What kind of software a package is.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// Installed by the operating system's package manager.
    Os,
    /// An application dependency: a language ecosystem's package.
    Application,
    /// Identified from a binary itself.
    Binary,
}

/// A package's key name in its ecosystem: PyPI by PEP 503 (lowercased, runs of
/// `-`, `_` and `.` made one `-`); Crates lowercased with `_` made `-` (Cargo treats them
/// alike); deb, rpm, apk and Go exactly; Maven by the artifact ID (the part after the last
/// `:`, exactly); any other ecosystem lowercased.
// Any ecosystem not named is lowercased, including ones added later: the wildcard is the rule.
#[allow(clippy::wildcard_enum_match_arm)]
pub fn normalize_name(ecosystem: &Ecosystem, name: &str) -> String {
    match ecosystem {
        Ecosystem::PyPI => {
            let mut out = String::with_capacity(name.len());
            let mut separator = false;
            for c in name.chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !separator {
                        out.push('-');
                    }
                    separator = true;
                } else {
                    separator = false;
                    out.extend(c.to_lowercase());
                }
            }
            out
        }
        Ecosystem::Crates => name.to_lowercase().replace('_', "-"),
        Ecosystem::Deb | Ecosystem::Rpm | Ecosystem::Apk | Ecosystem::Go => name.to_owned(),
        Ecosystem::Maven => name.rsplit_once(':').map_or(name, |(_, a)| a).to_owned(),
        _ => name.to_lowercase(),
    }
}

/// A Maven purl's namespace (the group ID), percent-decoded; `None` when the purl isn't a
/// Maven one with a namespace, an escape isn't `%` and two hex digits, or the namespace (or a
/// `/`-separated part of it) is empty (`pkg:maven//app@1`): an empty group is unknown, never
/// a group of its own that a comparison could read as "different". `lookup` filters a
/// `group:artifact` query with it, and `query cve` matches Maven advisories with it.
pub fn maven_namespace(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:maven/")?;
    let path = rest.get(..rest.find(['@', '?', '#']).unwrap_or(rest.len()))?;
    let (namespace, _) = path.rsplit_once('/')?;
    percent_decoded(namespace)
        .filter(|n| !n.is_empty() && n.split('/').all(|part| !part.is_empty()))
}

/// `text` with each `%XX` (exactly two hex digits) decoded, or `None` for a malformed escape
/// or bytes that aren't UTF-8.
fn percent_decoded(text: &str) -> Option<String> {
    let hex = |digit: u8| char::from(digit).to_digit(16).map(|v| v as u8);
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let high = hex(*bytes.get(i + 1)?)?;
            let low = hex(*bytes.get(i + 2)?)?;
            out.push(high * 16 + low);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystems_round_trip_by_name() -> Result<(), serde_json::Error> {
        for (ecosystem, json) in [
            (Ecosystem::PyPI, "\"pypi\""),
            (Ecosystem::Other("swift".into()), "\"swift\""),
        ] {
            assert_eq!(serde_json::to_string(&ecosystem)?, json);
            assert_eq!(serde_json::from_str::<Ecosystem>(json)?, ecosystem);
        }
        // A known name never parses as `Other`, and `Other` holding one isn't canonical.
        assert_eq!(
            serde_json::from_str::<Ecosystem>("\"deb\"")?,
            Ecosystem::Deb
        );
        assert!(!Ecosystem::Other("deb".into()).is_canonical());
        assert!(Ecosystem::NAMED.iter().all(Ecosystem::is_canonical));
        assert_eq!(serde_json::to_string(&Evidence::Declared)?, "\"declared\"");
        assert_eq!(serde_json::to_string(&Origin::Os)?, "\"os\"");
        Ok(())
    }

    #[test]
    fn names_normalize_per_ecosystem() {
        for (ecosystem, name, key) in [
            (Ecosystem::PyPI, "Zope.Interface", "zope-interface"),
            (Ecosystem::PyPI, "a__b-._c", "a-b-c"),
            (Ecosystem::PyPI, "Typing_Extensions", "typing-extensions"),
            (Ecosystem::Deb, "LibSSL3", "LibSSL3"),
            (Ecosystem::Rpm, "Perl-Foo_Bar", "Perl-Foo_Bar"),
            (Ecosystem::Apk, "Busybox", "Busybox"),
            (
                Ecosystem::Go,
                "github.com/Azure/go-autorest",
                "github.com/Azure/go-autorest",
            ),
            (Ecosystem::Maven, "Log4J-Core", "Log4J-Core"),
            (Ecosystem::Maven, "org.apache:Log4J-Core", "Log4J-Core"),
            (Ecosystem::Npm, "@Types/Node", "@types/node"),
            (Ecosystem::Other("swift".into()), "Alamofire", "alamofire"),
        ] {
            assert_eq!(normalize_name(&ecosystem, name), key, "{ecosystem} {name}");
        }
        for (name, key) in [("Serde_JSON", "serde-json"), ("tokio-util", "tokio-util")] {
            assert_eq!(normalize_name(&Ecosystem::Crates, name), key);
        }
    }

    #[test]
    fn maven_namespace_reads_the_purl_group() {
        assert_eq!(
            maven_namespace("pkg:maven/org.example%2Bx/app@1?type=jar").as_deref(),
            Some("org.example+x")
        );
        assert_eq!(maven_namespace("pkg:maven/app@1"), None);
        // An empty group is unknown, not a group.
        assert_eq!(maven_namespace("pkg:maven//log4j-core@2.14.1"), None);
        assert_eq!(maven_namespace("pkg:maven/a//b/app@1"), None);
        assert_eq!(maven_namespace("pkg:maven/%2F/app@1"), None);
    }

    #[test]
    fn percent_escapes_are_strict() {
        for (namespace, decoded) in [
            ("org.example", Some("org.example")),
            ("org%2Eexample", Some("org.example")),
            ("org%2eexample", Some("org.example")),
            ("org%2", None),
            ("org%+2x", None),
            ("org%-1x", None),
            ("org%zzx", None),
            ("org%ff", None),
        ] {
            assert_eq!(
                maven_namespace(&format!("pkg:maven/{namespace}/app@1")).as_deref(),
                decoded,
                "{namespace}"
            );
        }
    }

    /// `NAMED`'s order is each ecosystem's code in Karst's binary files (`files.karst`,
    /// `index.karst`): reordering it misreads every file already written.
    #[test]
    fn named_ecosystems_keep_their_stored_order() {
        let names: Vec<&str> = Ecosystem::NAMED.iter().map(Ecosystem::as_str).collect();
        assert_eq!(
            names,
            [
                "deb",
                "apk",
                "rpm",
                "alpm",
                "pypi",
                "npm",
                "maven",
                "go",
                "crates",
                "rubygems",
                "packagist",
                "nuget",
                "conda",
                "binary",
            ]
        );
    }
}
