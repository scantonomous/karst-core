//! The image rules: manifest parsing, the platform choice, the size limits, and the rule that an
//! image configuration is never fetched as a layer. No transport is in here: whoever fetches the bytes verifies them against their digest, then
//! hands them to these rules.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use karst_base::Sha256Digest;
use serde_json::Value;

use crate::digest::parse_digest;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// The largest manifest or index Karst accepts.
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// The largest image config blob Karst reads. Configs are a few KiB, and rarely a few hundred
/// (a long build history, many labels); this leaves ten times the largest seen while bounding
/// what one read holds in memory, as bytes and then parsed, the same bound as a manifest's.
pub const MAX_CONFIG_BYTES: u64 = 4 * MIB;

/// The largest layer Karst downloads.
pub const MAX_LAYER_BYTES: u64 = 4 * GIB;

/// The manifest types asked for: a platform's image manifest, or an index of them. Docker
/// schema 1 is not accepted: ECR answers it with `UnsupportedImageType`.
pub const ACCEPTED_MEDIA_TYPES: [&str; 4] = [
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.index.v1+json",
];

/// The CPU architecture an image is run on, which picks its manifest from an index. Always
/// Linux: ECS, Lambda and App Runner run Linux images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Architecture {
    Amd64,
    Arm64,
}

impl Architecture {
    /// From an ECS task definition's `runtimePlatform.cpuArchitecture`: `ARM64` is arm64;
    /// `X86_64`, or none, is amd64.
    pub fn of_ecs(cpu_architecture: Option<&str>) -> Self {
        match cpu_architecture {
            Some(a) if a.eq_ignore_ascii_case("ARM64") => Self::Arm64,
            _ => Self::Amd64,
        }
    }

    /// From a Lambda function's `Architectures`: `arm64`, else `x86_64` (amd64).
    pub fn of_lambda(architectures: &[String]) -> Self {
        if architectures.iter().any(|a| a == "arm64") {
            Self::Arm64
        } else {
            Self::Amd64
        }
    }

    /// The OCI `platform.architecture`.
    pub fn oci(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "linux/{}", self.oci())
    }
}

/// A layer, as its manifest describes it.
#[derive(Debug, Clone)]
pub struct Layer {
    pub digest: Sha256Digest,
    /// Declared, not trusted: a download is refused past it.
    pub size: u64,
    pub media_type: String,
}

impl Layer {
    /// A layer registries must not redistribute: Docker's foreign layers, OCI's
    /// non-distributable ones. Its content is elsewhere (`urls`), and is not fetched.
    pub fn is_foreign(&self) -> bool {
        self.media_type.contains(".foreign.") || self.media_type.contains("nondistributable")
    }
}

/// An image's config blob, as its manifest describes it.
#[derive(Debug, Clone)]
pub struct ConfigBlob {
    pub digest: Sha256Digest,
    /// Declared, not trusted: a download is refused past it. `None` when the manifest
    /// declares none, and then it is not read.
    pub size: Option<u64>,
    pub media_type: Option<String>,
}

/// The config media types that are a container image's configuration. Anything else (an OCI
/// artifact's, `application/vnd.oci.empty.v1+json`, a Helm chart's) is not reduced.
pub const IMAGE_CONFIG_MEDIA_TYPES: [&str; 2] = [
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
];

/// A media type fit to put in a gap: a short `type/subtype` of token characters. Anything else
/// is replaced, so a manifest's text never reaches a gap.
pub fn media_type_text(media_type: &str) -> &str {
    let token = media_type.len() <= 128
        && media_type.split_once('/').is_some_and(|(kind, subtype)| {
            !kind.is_empty()
                && !subtype.is_empty()
                && media_type.bytes().filter(|&b| b == b'/').count() == 1
        })
        && media_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_' | b'/'));
    if token { media_type } else { "(unrecognized)" }
}

/// A verified manifest, parsed.
#[derive(Debug)]
pub enum Manifest {
    /// An index: each entry's digest, if valid, and platform.
    Index(Vec<IndexEntry>),
    /// One platform's image: its config blob, if the manifest names one with a SHA-256 digest,
    /// and its layers, in order.
    Image {
        config: Option<ConfigBlob>,
        layers: Vec<Layer>,
    },
}

#[derive(Debug)]
pub struct IndexEntry {
    pub digest: Option<Sha256Digest>,
    pub os: String,
    pub architecture: String,
}

/// Parses a manifest whose digest has been verified.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| "the manifest is not JSON".to_owned())?;
    if embeds_data(&value) {
        return Err(
            "the manifest embeds descriptor data (a `data` field), which Karst does not store: \
             it can hold the image's configuration, environment variable values included"
                .to_owned(),
        );
    }
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).unwrap_or("").to_owned();
    // Read as an index it names one image, and read as a manifest another; a runtime decides by
    // content type where Karst decides by shape, so it could scan something other than what
    // runs.
    if value.get("manifests").is_some()
        && (value.get("layers").is_some() || value.get("config").is_some())
    {
        return Err(
            "the document is both an index (it has `manifests`) and an image manifest (it has \
             `layers` or `config`)"
                .to_owned(),
        );
    }
    if let Some(entries) = value.get("manifests").and_then(Value::as_array) {
        return Ok(Manifest::Index(
            entries
                .iter()
                .map(|e| {
                    let platform = e.get("platform").unwrap_or(&Value::Null);
                    IndexEntry {
                        digest: e
                            .get("digest")
                            .and_then(Value::as_str)
                            .and_then(parse_digest),
                        os: text(platform, "os"),
                        architecture: text(platform, "architecture"),
                    }
                })
                .collect(),
        ));
    }
    let Some(layers) = value.get("layers").and_then(Value::as_array) else {
        return Err("the manifest is neither an image manifest nor an index".to_owned());
    };
    let config = value.get("config").and_then(|c| {
        Some(ConfigBlob {
            digest: c
                .get("digest")
                .and_then(Value::as_str)
                .and_then(parse_digest)?,
            size: c.get("size").and_then(Value::as_u64),
            media_type: c
                .get("mediaType")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    });
    layers
        .iter()
        .map(|l| {
            let digest = l
                .get("digest")
                .and_then(Value::as_str)
                .and_then(parse_digest);
            let size = l.get("size").and_then(Value::as_u64);
            match (digest, size) {
                (Some(digest), Some(size)) => Ok(Layer {
                    digest,
                    size,
                    media_type: text(l, "mediaType"),
                }),
                _ => Err("a layer has no SHA-256 digest or no size".to_owned()),
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|layers| Manifest::Image { config, layers })
}

/// Whether any descriptor in a manifest (its config, layers, subject, an index's manifests, or
/// any other object outside annotations) carries embedded content in a `data` field. Such a
/// manifest is never stored or used: the content can be the image config itself.
fn embeds_data(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| key == "data" || (key != "annotations" && embeds_data(value))),
        Value::Array(items) => items.iter().any(embeds_data),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// The index entry for `architecture` on Linux: the first that matches.
pub fn choose(entries: &[IndexEntry], architecture: Architecture) -> Option<Sha256Digest> {
    entries
        .iter()
        .filter(|e| e.os == "linux" && e.architecture == architecture.oci())
        .find_map(|e| e.digest)
}

/// The image manifest an image digest stands for on one architecture: the digest's own
/// manifest, or its index's entry for the platform ([`choose`]).
pub struct Chosen {
    pub manifest: Sha256Digest,
    pub config: Option<ConfigBlob>,
    pub layers: Vec<Layer>,
    /// How many Linux architectures the index it was chosen from lists; 0 for no index.
    pub platforms: usize,
}

/// Why no image manifest could be chosen.
pub enum Unchosen<E> {
    /// `manifest` could not produce a manifest the choice needs.
    Manifest(E),
    /// The index has no entry for the architecture.
    NoEntry,
    /// The architecture's entry of the index is another index.
    NestedIndex,
}

/// The image manifest `digest` stands for on `architecture`, from the manifests `manifest`
/// returns: the one rule a download and the extraction that reads its layers share.
pub fn choose_image<E>(
    digest: Sha256Digest,
    architecture: Architecture,
    manifest: impl Fn(Sha256Digest) -> Result<Arc<Manifest>, E>,
) -> Result<Chosen, Unchosen<E>> {
    match &*manifest(digest).map_err(Unchosen::Manifest)? {
        Manifest::Image { config, layers } => Ok(Chosen {
            manifest: digest,
            config: config.clone(),
            layers: layers.clone(),
            platforms: 0,
        }),
        Manifest::Index(entries) => {
            let child = choose(entries, architecture).ok_or(Unchosen::NoEntry)?;
            let platforms: HashSet<&str> = entries
                .iter()
                .filter(|e| e.os == "linux")
                .map(|e| e.architecture.as_str())
                .collect();
            match &*manifest(child).map_err(Unchosen::Manifest)? {
                Manifest::Image { config, layers } => Ok(Chosen {
                    manifest: child,
                    config: config.clone(),
                    layers: layers.clone(),
                    platforms: platforms.len(),
                }),
                Manifest::Index(_) => Err(Unchosen::NestedIndex),
            }
        }
    }
}

/// The configuration digest of every image manifest read. A
/// layer with one of these digests is never fetched: its bytes would pass the digest check,
/// being the configuration's own, and the configuration, which can hold environment variable
/// values, would land in the layer cache.
#[derive(Debug, Default)]
pub struct ConfigDigests(HashSet<Sha256Digest>);

impl ConfigDigests {
    /// Records the configuration digest `manifest` names, if it is an image manifest that
    /// names one.
    pub fn record(&mut self, manifest: &Manifest) {
        if let Manifest::Image {
            config: Some(config),
            ..
        } = manifest
        {
            self.0.insert(config.digest);
        }
    }

    /// Whether some manifest read names `digest` as its configuration.
    pub fn is_config(&self, digest: &Sha256Digest) -> bool {
        self.0.contains(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn platforms_come_from_ecs_and_lambda() {
        assert_eq!(Architecture::of_ecs(None), Architecture::Amd64);
        assert_eq!(Architecture::of_ecs(Some("X86_64")), Architecture::Amd64);
        assert_eq!(Architecture::of_ecs(Some("ARM64")), Architecture::Arm64);
        assert_eq!(
            Architecture::of_lambda(&["arm64".to_owned()]),
            Architecture::Arm64
        );
        assert_eq!(
            Architecture::of_lambda(&["x86_64".to_owned()]),
            Architecture::Amd64
        );
        assert_eq!(Architecture::of_lambda(&[]), Architecture::Amd64);
    }

    #[test]
    fn an_index_entry_is_chosen_by_platform() -> Result<(), String> {
        let a = D.replace("0123", "aaaa");
        let b = D.replace("0123", "bbbb");
        let index = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[
              {{"digest":"{a}","size":1,"platform":{{"os":"linux","architecture":"amd64"}}}},
              {{"digest":"{D}","size":1,"platform":{{"os":"unknown","architecture":"unknown"}}}},
              {{"digest":"{b}","size":1,"platform":{{"os":"linux","architecture":"arm64","variant":"v8"}}}}]}}"#
        );
        let Manifest::Index(entries) = parse_manifest(index.as_bytes())? else {
            return Err("not an index".to_owned());
        };
        assert_eq!(choose(&entries, Architecture::Amd64), parse_digest(&a));
        assert_eq!(choose(&entries, Architecture::Arm64), parse_digest(&b));
        let amd64_only = format!(
            r#"{{"manifests":[{{"digest":"{a}","platform":{{"os":"linux","architecture":"amd64"}}}}]}}"#
        );
        let Manifest::Index(entries) = parse_manifest(amd64_only.as_bytes())? else {
            return Err("not an index".to_owned());
        };
        assert_eq!(choose(&entries, Architecture::Arm64), None);
        Ok(())
    }

    #[test]
    fn manifests_need_digests_and_sizes() {
        let missing_size = format!(r#"{{"layers":[{{"digest":"{D}"}}]}}"#);
        assert!(parse_manifest(missing_size.as_bytes()).is_err());
        assert!(parse_manifest(br#"{"schemaVersion":1,"fsLayers":[]}"#).is_err());
        assert!(parse_manifest(b"not json").is_err());
    }

    #[test]
    fn foreign_layers_are_recognized() {
        let layer = |media_type: &str| Layer {
            digest: Sha256Digest::of(b"x"),
            size: 1,
            media_type: media_type.to_owned(),
        };
        assert!(layer("application/vnd.docker.image.rootfs.foreign.diff.tar.gzip").is_foreign());
        assert!(layer("application/vnd.oci.image.layer.nondistributable.v1.tar+gzip").is_foreign());
        assert!(!layer("application/vnd.oci.image.layer.v1.tar+zstd").is_foreign());
        assert!(!layer("application/vnd.docker.image.rootfs.diff.tar.gzip").is_foreign());
    }

    #[test]
    fn a_document_that_is_both_an_index_and_an_image_is_refused() {
        let both = [
            format!(r#"{{"manifests":[],"layers":[{{"digest":"{D}","size":1}}]}}"#),
            format!(r#"{{"manifests":[],"config":{{"digest":"{D}","size":1}}}}"#),
            r#"{"manifests":"x","layers":[]}"#.to_owned(),
        ];
        for document in both {
            assert!(parse_manifest(document.as_bytes()).is_err(), "{document}");
        }
        let index = format!(r#"{{"manifests":[{{"digest":"{D}"}}]}}"#);
        assert!(matches!(
            parse_manifest(index.as_bytes()),
            Ok(Manifest::Index(_))
        ));
    }
}
