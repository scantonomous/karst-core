//! A defensive reader for the `syft-json` file Karst's Syft build writes.
//!
//! Syft runs contained, but it reads hostile trees, so its output is untrusted: this reader
//! keeps only the fields the catalog mapping uses and bounds everything while parsing.
//!
//! - **Input:** at most [`MAX_INPUT_BYTES`]; a larger file is refused.
//! - **Counts:** arrays past their cap ([`MAX_ARTIFACTS`], [`MAX_FILES`],
//!   [`MAX_RELATIONSHIPS`], [`MAX_LOCATIONS`] per package) keep their first items and count the
//!   rest, which are parsed and discarded, so the mapping can mark the catalog incomplete
//!   rather than fail it. Relationships other than `contains`
//!   are discarded as they are read and count toward nothing.
//! - **Budget:** what is kept across the document is charged, as it is parsed, against
//!   [`MAX_RETAINED_BYTES`] (each kept record's own size, plus each kept string's bytes and an
//!   allocation's overhead) and [`MAX_RETAINED_LOCATIONS`]. Past either, nothing more is kept
//!   and [`SyftDoc::over_budget`] is set. So for any input, what this reader holds once parsing
//!   ends is at most the budget, plus up to as much again of unused `Vec` capacity, about 1 GiB
//!   in all. While parsing, `serde_json` also holds the longest single string in the input
//!   (at most the input itself, 512 MiB), and the largest single record before it is charged.
//! - **Strings:** each kept string has a cap ([`Bounded`]). A longer one is not kept; the
//!   mapping leaves its record out and says so.
//! - **Shape:** every record must be a JSON object: serde's array form of a struct, which
//!   would make a record a few bytes long, is refused. serde's duplicate-field rejection and
//!   `serde_json`'s recursion limit stay on. A wrong type is an error, except in package
//!   `metadata`, whose shape varies by package type: there a field that isn't a string reads as
//!   absent.
//! - **Unknowns:** only classified, never kept ([`Unknowns`]).
//! - **Python RECORD entries:** of a package's `metadata.files`, only the entries for files pip
//!   `--target` put beside the packages (console scripts, data files, headers;
//!   [`PipTargetFiles`]) are kept, at most [`MAX_PIP_TARGET_FILES`] a package, for Karst's own
//!   check of them (`super::pip_target`). A key an entry repeats keeps its first value.
//!
//! Errors are fixed messages ([`SyftJsonError`]) and never repeat any of the input.

use std::cell::Cell;
use std::fmt;
use std::io::{BufReader, Read};
use std::marker::PhantomData;
use std::mem::size_of;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::detect::SqliteRpmRead;

/// The largest syft-json file read, in bytes.
pub const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
/// The most packages kept: the store's cap per artifact.
pub const MAX_ARTIFACTS: usize = karst_base::artifact::MAX_PACKAGES;
/// The most `files[]` entries kept.
pub const MAX_FILES: usize = 2_000_000;
/// The most `contains` relationships kept.
pub const MAX_RELATIONSHIPS: usize = 4_000_000;
/// The most locations kept per package. Claims are computed from all of them; the store's
/// smaller cap ([`karst_base::artifact::MAX_PACKAGE_LOCATIONS`]) applies only to the package
/// record.
pub const MAX_LOCATIONS: usize = 4096;
/// The most locations kept across the document.
pub const MAX_RETAINED_LOCATIONS: usize = 4_000_000;
/// The most bytes kept across the document: records and their strings.
pub const MAX_RETAINED_BYTES: usize = 512 * 1024 * 1024;
/// The longest path kept, in bytes.
pub const MAX_PATH: usize = karst_base::artifact::MAX_PATH_BYTES;
/// The longest package name or source package name kept, in bytes.
pub const MAX_NAME: usize = karst_base::artifact::MAX_PACKAGE_NAME_BYTES;
/// The longest version kept, in bytes.
pub const MAX_VERSION: usize = karst_base::artifact::MAX_PACKAGE_VERSION_BYTES;
/// The longest purl kept, in bytes.
pub const MAX_PURL: usize = karst_base::artifact::MAX_PURL_BYTES;
/// The longest Syft ID, package type or relationship type kept, in bytes. Syft's IDs are 16
/// hex digits.
pub const MAX_ID: usize = 128;
/// The longest cataloger name kept, in bytes.
pub const MAX_FOUND_BY: usize = karst_base::artifact::MAX_FOUND_BY_BYTES;
/// The most RECORD entries for files pip `--target` put beside the packages kept per package
/// ([`PipTargetFiles`]).
pub const MAX_PIP_TARGET_FILES: usize = 256;
/// What a RECORD entry for a file pip `--target` put beside the packages starts with: pip
/// installs with the home scheme, so its home is `../..` from the site directory
/// (`<home>/lib/python`), and the home's directories are then moved into the target.
pub const PIP_TARGET_PREFIX: &str = "../../";
/// The longest RECORD digest kept: SHA-256 in URL-safe base64 is 43 characters.
const MAX_RECORD_DIGEST: usize = 64;

/// What each kept string is charged beyond its bytes: an allocation's overhead.
const ALLOCATION_BYTES: usize = 16;

/// The unknowns Karst's Syft configuration adds on purpose, which say nothing
/// failed. Source: Syft v1.55.0, `internal/task/unknowns_tasks.go` (`IncludeExecutablesWithoutPackages`,
/// `IncludeUnexpandedArchives`). Any other message is a cataloger's failure.
pub const EXPECTED_UNKNOWNS: &[&str] = &[
    "unknowns-labeler: no package identified in executable file",
    "archive not cataloged",
];

/// The error Karst's Syft build gives for a SQLite RPM database, which it has no driver for
/// (`syft/patch_syft.py`). Syft records it as an unknown at the database's path, prefixed with
/// the cataloger's name ([`SQLITE_RPM_CATALOGER`]); Karst reports the database itself
/// ([`Unknowns::SqliteRpm`]), as the tree detector does from the file's header.
pub const SQLITE_RPM_UNKNOWN: &str =
    "karst: SQLite RPM databases are not supported by this build of syft";
/// The prefix Syft puts on [`SQLITE_RPM_UNKNOWN`]: the RPM cataloger's name.
pub const SQLITE_RPM_CATALOGER: &str = "rpm-db-cataloger: ";

/// Why a syft-json file couldn't be read. Every message is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyftJsonError {
    TooLarge,
    Read,
    NotJson,
    Shape,
}

impl fmt::Display for SyftJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(
                f,
                "the syft-json output is larger than {} MiB",
                MAX_INPUT_BYTES / 1024 / 1024
            ),
            Self::Read => f.write_str("the syft-json output couldn't be read"),
            Self::NotJson => {
                f.write_str("the syft-json output is not JSON, ends early or nests too deeply")
            }
            Self::Shape => {
                f.write_str("the syft-json output doesn't have the expected fields and types")
            }
        }
    }
}

impl std::error::Error for SyftJsonError {}

/// What a parse may keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budget {
    pub bytes: usize,
    pub locations: usize,
}

impl Budget {
    pub(crate) const DEFAULT: Self = Self {
        bytes: MAX_RETAINED_BYTES,
        locations: MAX_RETAINED_LOCATIONS,
    };

    /// Takes what `item` keeps from this budget: false, and nothing taken, when it doesn't fit.
    pub(crate) fn take(&mut self, item: &impl Retained) -> bool {
        match (
            self.bytes.checked_sub(item.bytes()),
            self.locations.checked_sub(item.locations()),
        ) {
            (Some(bytes), Some(locations)) => {
                *self = Self { bytes, locations };
                true
            }
            _ => false,
        }
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The current parse's budget left, and whether it ran out. `None` outside [`parse`].
#[derive(Debug, Clone, Copy)]
struct Charged {
    left: Budget,
    exhausted: bool,
}

thread_local! {
    static BUDGET: Cell<Option<Charged>> = const { Cell::new(None) };
}

/// Charges a record to the current parse's budget: false, and the budget marked exhausted,
/// when it doesn't fit or the budget already ran out.
fn charge(bytes: usize, locations: usize) -> bool {
    BUDGET.with(|cell| {
        let Some(mut charged) = cell.get() else {
            return true;
        };
        let fits = !charged.exhausted
            && bytes <= charged.left.bytes
            && locations <= charged.left.locations;
        if fits {
            charged.left.bytes -= bytes;
            charged.left.locations -= locations;
        } else {
            charged.exhausted = true;
        }
        cell.set(Some(charged));
        fits
    })
}

/// Reads a syft-json document of at most [`MAX_INPUT_BYTES`].
pub fn parse(reader: impl Read) -> Result<SyftDoc, SyftJsonError> {
    parse_limited(reader, MAX_INPUT_BYTES, Budget::DEFAULT)
}

/// As [`parse`], with other limits.
pub(crate) fn parse_limited(
    reader: impl Read,
    max_bytes: u64,
    budget: Budget,
) -> Result<SyftDoc, SyftJsonError> {
    // One byte past the limit tells a file of exactly `max_bytes` from a longer one.
    let mut input = BufReader::new(reader.take(max_bytes.saturating_add(1)));
    BUDGET.with(|cell| {
        cell.set(Some(Charged {
            left: budget,
            exhausted: false,
        }));
    });
    let parsed = {
        let mut de = serde_json::Deserializer::from_reader(&mut input);
        // The trait's, which takes only an object, not the derived one.
        <SyftDoc as Deserialize>::deserialize(&mut de).and_then(|doc| de.end().map(|()| doc))
    };
    let charged = BUDGET.with(Cell::take);
    let exhausted = charged.is_some_and(|c| c.exhausted);
    if input.get_ref().limit() == 0 {
        return Err(SyftJsonError::TooLarge);
    }
    let mut doc = parsed.map_err(|e| match e.classify() {
        serde_json::error::Category::Io => SyftJsonError::Read,
        serde_json::error::Category::Syntax | serde_json::error::Category::Eof => {
            SyftJsonError::NotJson
        }
        serde_json::error::Category::Data => SyftJsonError::Shape,
    })?;
    doc.over_budget = exhausted;
    doc.retained_left = match charged {
        Some(c) if !c.exhausted => c.left,
        _ => Budget {
            bytes: 0,
            locations: 0,
        },
    };
    Ok(doc)
}

/// Implements `Deserialize` for a record that derives it with `#[serde(remote = "Self")]`,
/// accepting only a JSON object: never serde's array form of a struct.
macro_rules! object_only {
    ($t:ty) => {
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $t;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("an object")
                    }
                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<$t, A::Error> {
                        <$t>::deserialize(de::value::MapAccessDeserializer::new(map))
                    }
                }
                deserializer.deserialize_map(V)
            }
        }
    };
}

/// The parts of a syft-json document Karst uses.
#[derive(Debug, Default, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase")]
pub struct SyftDoc {
    #[serde(default)]
    pub artifacts: Capped<Artifact, MAX_ARTIFACTS, true>,
    #[serde(default)]
    pub artifact_relationships: Capped<Relationship, MAX_RELATIONSHIPS, true>,
    #[serde(default)]
    pub files: Capped<File, MAX_FILES, true>,
    #[serde(default)]
    pub distro: Option<DistroDoc>,
    /// Records were left out because the parse budget ran out.
    #[serde(skip)]
    pub over_budget: bool,
    /// What Karst's own reader made of the tree's SQLite RPM databases, whose packages it
    /// added to `artifacts` ([`super::detect::read_rpm_databases`]).
    #[serde(skip)]
    pub sqlite_rpm: SqliteRpmRead,
    /// What the parse budget has left once Syft's records are kept. Records Karst adds itself
    /// (its RPM database reader's) are charged to it too, so the document as a whole stays
    /// within [`MAX_RETAINED_BYTES`] and [`MAX_RETAINED_LOCATIONS`]. The whole budget for a
    /// document not parsed (tests).
    #[serde(skip)]
    pub(crate) retained_left: Budget,
}
object_only!(SyftDoc);

/// One package Syft found.
#[derive(Debug, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase")]
pub struct Artifact {
    pub id: Bounded<MAX_ID>,
    pub name: Bounded<MAX_NAME>,
    pub version: Bounded<MAX_VERSION>,
    /// Syft's package type (`deb`, `python`, `go-module`, ...).
    #[serde(rename = "type")]
    pub kind: Bounded<MAX_ID>,
    pub found_by: Bounded<MAX_FOUND_BY>,
    #[serde(default)]
    pub purl: Option<Bounded<MAX_PURL>>,
    #[serde(default)]
    pub locations: Capped<Location, MAX_LOCATIONS>,
    #[serde(default)]
    pub metadata: Metadata,
}
object_only!(Artifact);

/// A file that records or declares a package: its real path, `/` plus the path relative to
/// the scanned root. Primary and supporting evidence claim the package alike.
#[derive(Debug, Deserialize)]
#[serde(remote = "Self")]
pub struct Location {
    pub path: Bounded<MAX_PATH>,
}
object_only!(Location);

/// The package metadata fields that name a distribution's source package, and a Python
/// package's site directory and the files pip `--target` put beside it. A field that isn't a string
/// (or, for `files`, of the shape [`PipTargetFiles`] reads), or is over its cap, reads as absent,
/// and metadata that isn't an object reads as empty: its shape depends on the package type.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataFields {
    /// dpkg: the source package's name.
    #[serde(default)]
    pub source: Lenient<MAX_NAME>,
    /// dpkg: the source package's version, when it differs from the package's.
    #[serde(default)]
    pub source_version: Lenient<MAX_VERSION>,
    /// RPM: the source RPM's file name (`<name>-<version>-<release>.src.rpm`).
    #[serde(default)]
    pub source_rpm: Lenient<MAX_NAME>,
    /// apk: the origin package.
    #[serde(default)]
    pub origin_package: Lenient<MAX_NAME>,
    /// Python installed packages: the site directory, as a Syft path.
    #[serde(default)]
    pub site_packages_root_path: Lenient<MAX_PATH>,
    /// Python installed packages: the RECORD entries for files pip `--target` put beside the
    /// packages.
    #[serde(default)]
    pub files: PipTargetFiles,
}

/// A Python package's RECORD entries under [`PIP_TARGET_PREFIX`] with a SHA-256 digest and a
/// size: the rest of the path, the digest as RECORD writes it (URL-safe base64, no padding)
/// and the size. Any other entry, an entry or field of another shape, and a `files` value that
/// isn't an array are skipped: the field's shape depends on the package type. A key an entry
/// repeats keeps its first value. Only these entries' paths are copied. Entries past
/// [`MAX_PIP_TARGET_FILES`] are skipped too, and those files stay unowned.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PipTargetFiles(pub Vec<PipTargetFile>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipTargetFile {
    /// The path below the target, as RECORD writes it after [`PIP_TARGET_PREFIX`].
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

impl PipTargetFiles {
    fn heap(&self) -> usize {
        self.0.capacity() * size_of::<PipTargetFile>()
            + self
                .0
                .iter()
                .map(|s| s.path.len() + s.sha256.len() + 2 * ALLOCATION_BYTES)
                .sum::<usize>()
    }
}

/// One `metadata.files` entry, read leniently.
#[derive(Default)]
struct RecordEntry {
    path: Option<RecordPath>,
    digest: Option<LenientObject<RecordDigest>>,
    size: Option<RecordSize>,
}

#[derive(Default)]
struct RecordDigest {
    sha256: Option<bool>,
    value: Option<Lenient<MAX_RECORD_DIGEST>>,
}

/// A RECORD path: what follows [`PIP_TARGET_PREFIX`], when it starts with it and is within
/// [`MAX_PATH`]; any other path, or value, is not copied.
#[derive(Default)]
struct RecordPath(Option<String>);

/// Whether a digest's algorithm is `sha256`.
#[derive(Default)]
struct IsSha256(bool);

/// A RECORD size, which Syft writes as a string of digits. Anything else reads as absent.
#[derive(Default)]
struct RecordSize(Option<u64>);

/// The keys of a `metadata.files` entry and its digest that are read.
enum RecordKey {
    Path,
    Digest,
    Size,
    Algorithm,
    Value,
    Other,
}

impl RecordEntry {
    fn pip_target_file(self) -> Option<PipTargetFile> {
        let digest = self.digest?.0?;
        if !digest.sha256? {
            return None;
        }
        Some(PipTargetFile {
            path: self.path?.0?,
            sha256: digest.value?.0?.get()?.to_owned(),
            size: self.size?.0?,
        })
    }
}

#[derive(Debug, Default)]
pub struct Metadata(pub MetadataFields);

/// `{parent, child, type}`; only `contains` (package to file) is kept.
#[derive(Debug, Deserialize)]
#[serde(remote = "Self")]
pub struct Relationship {
    pub parent: Bounded<MAX_ID>,
    pub child: Bounded<MAX_ID>,
    #[serde(rename = "type")]
    pub kind: Bounded<MAX_ID>,
}
object_only!(Relationship);

/// One `files[]` entry: its ID (what `contains` names), its path, and what its unknowns say.
#[derive(Debug, Deserialize)]
#[serde(remote = "Self")]
pub struct File {
    pub id: Bounded<MAX_ID>,
    pub location: FileLocation,
    #[serde(default)]
    pub unknowns: Unknowns,
    /// The map entry this record is, when Karst made the record itself and knows it exactly
    /// (its own RPM database reader, `super::rpmdb`); never from Syft's JSON. The mapping uses
    /// it in place of the path, which is text and may have lost bytes that weren't UTF-8.
    #[serde(skip)]
    pub map_index: Option<usize>,
}
object_only!(File);

#[derive(Debug, Deserialize)]
#[serde(remote = "Self")]
pub struct FileLocation {
    pub path: Bounded<MAX_PATH>,
}
object_only!(FileLocation);

/// The distribution Syft found (`/etc/os-release`).
#[derive(Debug, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase")]
pub struct DistroDoc {
    #[serde(default)]
    pub id: Option<Bounded<MAX_NAME>>,
    #[serde(rename = "versionID", default)]
    pub version_id: Option<Bounded<MAX_VERSION>>,
    /// Used in RPM purls when there is no `versionID` (Syft's `PURLQualifiers`).
    #[serde(rename = "buildID", default)]
    pub build_id: Option<Bounded<MAX_VERSION>>,
}
object_only!(DistroDoc);

// ---- budget --------------------------------------------------------------------------------------

/// What a kept record costs the parse budget.
pub trait Retained {
    /// Its own size and the heap bytes it holds.
    fn bytes(&self) -> usize;
    /// The locations it holds.
    fn locations(&self) -> usize {
        0
    }
    /// Whether it is kept at all.
    fn keep(&self) -> bool {
        true
    }
}

impl Retained for Artifact {
    fn bytes(&self) -> usize {
        let m = &self.metadata.0;
        size_of::<Self>()
            + self.id.heap()
            + self.name.heap()
            + self.version.heap()
            + self.kind.heap()
            + self.found_by.heap()
            + self.purl.as_ref().map_or(0, Bounded::heap)
            + m.source.heap()
            + m.source_version.heap()
            + m.source_rpm.heap()
            + m.origin_package.heap()
            + m.site_packages_root_path.heap()
            + m.files.heap()
            + self
                .locations
                .items
                .iter()
                .map(Retained::bytes)
                .sum::<usize>()
    }

    fn locations(&self) -> usize {
        self.locations.items.len()
    }
}

impl Retained for Location {
    fn bytes(&self) -> usize {
        size_of::<Self>() + self.path.heap()
    }
}

impl Retained for Relationship {
    fn bytes(&self) -> usize {
        size_of::<Self>() + self.parent.heap() + self.child.heap() + self.kind.heap()
    }

    /// Only `contains`, or a type too long to tell.
    fn keep(&self) -> bool {
        self.kind.get().is_none_or(|kind| kind == "contains")
    }
}

impl Retained for File {
    fn bytes(&self) -> usize {
        size_of::<Self>() + self.id.heap() + self.location.path.heap()
    }
}

// ---- bounded values ------------------------------------------------------------------------------

/// A string of at most `N` bytes, or the fact that it was longer (its text is not kept).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bounded<const N: usize> {
    Within(String),
    Over,
}

impl<const N: usize> Bounded<N> {
    pub fn get(&self) -> Option<&str> {
        match self {
            Self::Within(text) => Some(text),
            Self::Over => None,
        }
    }

    pub(crate) fn of(text: &str) -> Self {
        if text.len() <= N {
            Self::Within(text.to_owned())
        } else {
            Self::Over
        }
    }

    /// The heap bytes it holds, with an allocation's overhead.
    pub(crate) fn heap(&self) -> usize {
        match self {
            Self::Within(text) if !text.is_empty() => text.len() + ALLOCATION_BYTES,
            Self::Within(_) | Self::Over => 0,
        }
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bounded<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<const N: usize> Visitor<'_> for V<N> {
            type Value = Bounded<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Bounded::of(v))
            }
        }
        deserializer.deserialize_str(V::<N>)
    }
}

/// As [`Bounded`], but any JSON value that isn't a string reads as absent (`None`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lenient<const N: usize>(pub Option<Bounded<N>>);

impl<const N: usize> Lenient<N> {
    fn heap(&self) -> usize {
        self.0.as_ref().map_or(0, Bounded::heap)
    }
}

/// A visitor's methods that turn every JSON scalar (and `null`) into `Default`.
macro_rules! default_for_scalars {
    () => {
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Self::Value::default())
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Self::Value::default())
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Self::Value::default())
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Self::Value::default())
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Self::Value::default())
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Self::Value::default())
        }
    };
}

/// A visitor that turns every JSON value but those it overrides into `Default`, draining
/// arrays and objects unread.
macro_rules! default_for_others {
    () => {
        default_for_scalars!();
        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
            drain_seq(seq).map(|()| Self::Value::default())
        }
    };
}

impl<'de, const N: usize> Deserialize<'de> for Lenient<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for V<N> {
            type Value = Lenient<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Lenient(Some(Bounded::of(v))))
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map).map(|()| Lenient(None))
            }
            default_for_others!();
        }
        deserializer.deserialize_any(V::<N>)
    }
}

impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Metadata;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                MetadataFields::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(Metadata)
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(Metadata::default())
            }
            default_for_others!();
        }
        deserializer.deserialize_any(V)
    }
}

/// An array's first `N` items that [`Retained::keep`] keeps, and how many more it had. With
/// `CHARGE`, each kept item is charged to the parse budget, and one that doesn't fit is
/// counted as dropped. `null` reads as empty.
#[derive(Debug)]
pub struct Capped<T, const N: usize, const CHARGE: bool = false> {
    pub items: Vec<T>,
    /// Items past the cap or the budget: parsed, then discarded.
    pub dropped: usize,
}

impl<T, const N: usize, const CHARGE: bool> Default for Capped<T, N, CHARGE> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            dropped: 0,
        }
    }
}

/// An object read as `T`, or `None` for any other JSON value.
#[derive(Debug)]
struct LenientObject<T>(Option<T>);

impl<T> Default for LenientObject<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for LenientObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = LenientObject<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(|t| LenientObject(Some(t)))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientObject(None))
            }
            default_for_others!();
        }
        deserializer.deserialize_any(V(PhantomData))
    }
}

impl<'de> Deserialize<'de> for RecordSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RecordSize;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                // Digits only: `u64::from_str` would also take a leading `+`.
                let digits = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
                Ok(RecordSize(digits.then(|| v.parse().ok()).flatten()))
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map).map(|()| RecordSize(None))
            }
            default_for_others!();
        }
        deserializer.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for RecordKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = RecordKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "path" => RecordKey::Path,
                    "digest" => RecordKey::Digest,
                    "size" => RecordKey::Size,
                    "algorithm" => RecordKey::Algorithm,
                    "value" => RecordKey::Value,
                    _ => RecordKey::Other,
                })
            }
        }
        deserializer.deserialize_identifier(V)
    }
}

/// Reads `field`'s value into `slot` the first time it is seen; a repeat is skipped unread.
fn first<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
    map: &mut A,
    slot: &mut Option<T>,
) -> Result<(), A::Error> {
    if slot.is_none() {
        *slot = Some(map.next_value()?);
    } else {
        map.next_value::<IgnoredAny>()?;
    }
    Ok(())
}

impl<'de> Deserialize<'de> for RecordEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RecordEntry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entry = RecordEntry::default();
                while let Some(key) = map.next_key::<RecordKey>()? {
                    match key {
                        RecordKey::Path => first(&mut map, &mut entry.path)?,
                        RecordKey::Digest => first(&mut map, &mut entry.digest)?,
                        RecordKey::Size => first(&mut map, &mut entry.size)?,
                        _ => map.next_value::<IgnoredAny>().map(drop)?,
                    }
                }
                Ok(entry)
            }
        }
        deserializer.deserialize_map(V)
    }
}

impl<'de> Deserialize<'de> for RecordDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RecordDigest;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut digest = RecordDigest::default();
                let mut sha256 = None;
                while let Some(key) = map.next_key::<RecordKey>()? {
                    match key {
                        RecordKey::Algorithm => first(&mut map, &mut sha256)?,
                        RecordKey::Value => first(&mut map, &mut digest.value)?,
                        _ => map.next_value::<IgnoredAny>().map(drop)?,
                    }
                }
                digest.sha256 = sha256.map(|IsSha256(is)| is);
                Ok(digest)
            }
        }
        deserializer.deserialize_map(V)
    }
}

impl<'de> Deserialize<'de> for RecordPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RecordPath;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RecordPath(
                    v.strip_prefix(PIP_TARGET_PREFIX)
                        .filter(|_| v.len() <= MAX_PATH)
                        .map(str::to_owned),
                ))
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map).map(|()| RecordPath(None))
            }
            default_for_others!();
        }
        deserializer.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for IsSha256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = IsSha256;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(IsSha256(v == "sha256"))
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map).map(|()| IsSha256(false))
            }
            default_for_others!();
        }
        deserializer.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for PipTargetFiles {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PipTargetFiles;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut scripts = Vec::new();
                while let Some(entry) = seq.next_element::<LenientObject<RecordEntry>>()? {
                    if scripts.len() < MAX_PIP_TARGET_FILES
                        && let Some(file) = entry.0.and_then(RecordEntry::pip_target_file)
                    {
                        scripts.push(file);
                    }
                }
                Ok(PipTargetFiles(scripts))
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map).map(|()| PipTargetFiles::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(PipTargetFiles::default())
            }
            default_for_scalars!();
        }
        deserializer.deserialize_any(V)
    }
}

impl<'de, T, const N: usize, const CHARGE: bool> Deserialize<'de> for Capped<T, N, CHARGE>
where
    T: Deserialize<'de> + Retained,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Seq<T, const N: usize, const CHARGE: bool>(PhantomData<T>);
        impl<'de, T, const N: usize, const CHARGE: bool> Visitor<'de> for Seq<T, N, CHARGE>
        where
            T: Deserialize<'de> + Retained,
        {
            type Value = Capped<T, N, CHARGE>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array or null")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Capped::default())
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Capped::default())
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                d.deserialize_seq(self)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut capped = Capped::default();
                while capped.items.len() < N {
                    let Some(item) = seq.next_element::<T>()? else {
                        return Ok(capped);
                    };
                    if !item.keep() {
                        continue;
                    }
                    if CHARGE && !charge(item.bytes(), item.locations()) {
                        capped.dropped = capped.dropped.saturating_add(1);
                        continue;
                    }
                    capped.items.push(item);
                }
                // Past the cap: skipped unread (JSON syntax is still checked) and counted, even
                // an item `keep` would have discarded: the count only ever overstates a loss.
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    capped.dropped = capped.dropped.saturating_add(1);
                }
                Ok(capped)
            }
        }
        deserializer.deserialize_option(Seq::<T, N, CHARGE>(PhantomData))
    }
}

/// What a file's unknowns say. Their text is classified as it is read and never kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unknowns {
    /// None.
    #[default]
    None,
    /// Only [`EXPECTED_UNKNOWNS`]: nothing failed.
    Expected,
    /// A lock-file or manifest cataloger ([`super::evidence::DECLARED_MANIFEST`]) couldn't read
    /// the file, and otherwise only expected ones: declared packages may be missing, installed
    /// ones are not.
    Declared,
    /// [`SQLITE_RPM_CATALOGER`] then [`SQLITE_RPM_UNKNOWN`], and otherwise only expected ones:
    /// a SQLite RPM database, if the file is at an RPM database path (the mapping checks).
    SqliteRpm,
    /// At least one other: a cataloger failed on the file.
    Failed,
}

impl<'de> Deserialize<'de> for Unknowns {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// One message, classified (any JSON value). Anything but a string is a failure.
        struct Message(Unknowns);
        impl Default for Message {
            fn default() -> Self {
                Self(Unknowns::Failed)
            }
        }
        impl<'de> Deserialize<'de> for Message {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = Message;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("any value")
                    }
                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Message, E> {
                        // Only with the RPM cataloger's prefix; the mapping also requires an
                        // RPM database path.
                        let sqlite =
                            v.strip_prefix(SQLITE_RPM_CATALOGER) == Some(SQLITE_RPM_UNKNOWN);
                        Ok(Message(if EXPECTED_UNKNOWNS.contains(&v) {
                            Unknowns::Expected
                        } else if super::evidence::from_declared_manifest(v) {
                            Unknowns::Declared
                        } else if sqlite {
                            Unknowns::SqliteRpm
                        } else {
                            Unknowns::Failed
                        }))
                    }
                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Message, A::Error> {
                        drain_map(map).map(|()| Message(Unknowns::Failed))
                    }
                    default_for_others!();
                }
                deserializer.deserialize_any(V)
            }
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unknowns;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array or null")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Unknowns::None)
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Unknowns::None)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                d.deserialize_seq(self)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut seen = Unknowns::None;
                while let Some(Message(this)) = seq.next_element::<Message>()? {
                    seen = seen.max(this);
                }
                Ok(seen)
            }
        }
        deserializer.deserialize_option(V)
    }
}

fn drain_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}
