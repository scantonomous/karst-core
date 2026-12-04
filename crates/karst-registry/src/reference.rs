//! Image references, split the way Docker splits them, and private ECR's registry hosts
//! recognised.
//!
//! [`Reference`] is stricter: it is what a registry is asked for, so it admits only references
//! in this module's grammar, whose parts join into a URL without escaping.

use karst_base::Sha256Digest;

use crate::digest::{digest_text, parse_digest};

/// An image reference named by tag, split into its registry host, repository and tag.
#[derive(Debug, PartialEq, Eq)]
pub struct TagRef<'a> {
    pub host: &'a str,
    pub repository: &'a str,
    pub tag: &'a str,
}

/// Splits an image reference the way Docker does: the first path component is a registry host
/// only if it holds a `.` or a `:` or is `localhost`; otherwise the image is on Docker Hub. A
/// reference without a tag means `latest`. `None` for a reference by digest, which needs no
/// resolving.
pub fn tag_ref(image: &str) -> Option<TagRef<'_>> {
    if image.contains('@') {
        return None;
    }
    let (host, rest) = split_host(image);
    let (repository, tag) = match rest.rsplit_once(':') {
        Some((repository, tag)) if !tag.contains('/') => (repository, tag),
        _ => (rest, "latest"),
    };
    (!repository.is_empty() && !tag.is_empty()).then_some(TagRef {
        host,
        repository,
        tag,
    })
}

/// An image reference's registry host and the rest, the way Docker splits them: the first
/// path component is a host only if it holds a `.` or a `:` or is `localhost`; otherwise the
/// image is on Docker Hub.
fn split_host(image: &str) -> (&str, &str) {
    match image.split_once('/') {
        Some((first, rest)) if first.contains(['.', ':']) || first == "localhost" => (first, rest),
        _ => ("docker.io", image),
    }
}

/// The registry host an image reference names, by tag or by digest.
pub fn registry_host(image: &str) -> &str {
    split_host(image).0
}

/// The account and region of a private ECR registry host, or `None` for any other registry
/// (public ECR included).
pub fn ecr_registry(host: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = host.split('.').collect();
    let (account, region) = match parts.as_slice() {
        [
            account,
            "dkr",
            "ecr" | "ecr-fips",
            region,
            "amazonaws",
            "com",
        ]
        | [
            account,
            "dkr",
            "ecr" | "ecr-fips",
            region,
            "amazonaws",
            "com",
            "cn",
        ]
        | [account, "dkr-ecr", region, "on", "aws"] => (*account, *region),
        _ => return None,
    };
    (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()))
        .then_some((account, region))
}

/// A private ECR image reference, split: the registry's account and region, and the
/// repository. The tag or digest it names is not part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcrImage<'a> {
    pub registry_id: &'a str,
    pub region: &'a str,
    pub repository: &'a str,
}

/// The private ECR registry and repository an image reference names, by tag or by digest;
/// `None` for any other registry (public ECR included).
pub fn ecr_image(image: &str) -> Option<EcrImage<'_>> {
    let (host, rest) = image.split_once('/')?;
    let (registry_id, region) = ecr_registry(host)?;
    let rest = rest.split_once('@').map_or(rest, |(name, _)| name);
    let repository = match rest.rsplit_once(':') {
        Some((repository, tag)) if !tag.contains('/') => repository,
        _ => rest,
    };
    (!repository.is_empty()).then_some(EcrImage {
        registry_id,
        region,
        repository,
    })
}

// ---- references a registry is asked for -------------------------------------------

/// The longest image reference accepted.
pub const MAX_REFERENCE_BYTES: usize = 512;
const MAX_HOST_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;
const MAX_REPOSITORY_BYTES: usize = 255;
const MAX_TAG_BYTES: usize = 128;

/// Docker Hub, as it is written.
pub const DOCKER_HUB: &str = "docker.io";
/// Docker Hub's API host.
const DOCKER_HUB_API: &str = "registry-1.docker.io";
/// The names that all mean Docker Hub.
const DOCKER_HUB_NAMES: [&str; 3] = [DOCKER_HUB, "index.docker.io", DOCKER_HUB_API];

/// Why a reference or a registry name was refused: a fixed description that never repeats the
/// text, which is hostile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadReference(pub &'static str);

impl std::fmt::Display for BadReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// A registry, as a reference's host or the operator names it: lowercase, without a port, and
/// Docker Hub always written `docker.io`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Registry(String);

impl Registry {
    /// A registry the operator names (`--allow-registry`): a host in this module's grammar, with
    /// no port.
    pub fn named(text: &str) -> Result<Self, BadReference> {
        if text.contains(':') {
            return Err(BadReference("a registry is named without a port"));
        }
        Self::of_host(text)
    }

    /// A reference's host, which may carry `:443`; any other port is refused.
    fn of_reference(text: &str) -> Result<Self, BadReference> {
        let host = match text.split_once(':') {
            Some((host, "443")) => host,
            Some(_) => return Err(BadReference("a registry on a port other than 443")),
            None => text,
        };
        Self::of_host(host)
    }

    fn of_host(text: &str) -> Result<Self, BadReference> {
        let host = text.to_ascii_lowercase();
        check_host(&host)?;
        if DOCKER_HUB_NAMES.contains(&host.as_str()) {
            return Ok(Self(DOCKER_HUB.to_owned()));
        }
        Ok(Self(host))
    }

    /// The registry as it is written.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The host its API answers on: Docker Hub's is `registry-1.docker.io`.
    pub fn api_host(&self) -> &str {
        if self.is_docker_hub() {
            DOCKER_HUB_API
        } else {
            &self.0
        }
    }

    pub fn is_docker_hub(&self) -> bool {
        self.0 == DOCKER_HUB
    }
}

impl std::fmt::Display for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A host name in this module's grammar: DNS labels of letters, digits and hyphens (never at a
/// label's start or end) joined by dots, lowercase. An IP address is refused, and so is a host
/// whose last label is a number, which URL parsers read as an IP address.
pub(crate) fn check_host(host: &str) -> Result<(), BadReference> {
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return Err(BadReference(
            "a host name is empty or longer than 253 bytes",
        ));
    }
    for label in host.split('.') {
        let ldh = !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ldh {
            return Err(BadReference(
                "a host name is not DNS labels of letters, digits and hyphens",
            ));
        }
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    let hex = last
        .strip_prefix("0x")
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    if last.bytes().all(|b| b.is_ascii_digit()) || hex {
        return Err(BadReference(
            "a host whose last label is a number, which is read as an IP address",
        ));
    }
    Ok(())
}

/// What a reference names in its repository: a tag, or a digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    Tag(&'a str),
    Digest(Sha256Digest),
}

/// A repository in a registry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Repository {
    registry: Registry,
    /// In the distribution specification's grammar: nothing in it needs escaping in a URL.
    name: String,
}

impl Repository {
    /// A repository named apart from a reference (a source Karst queued): the name is checked
    /// as a reference's would be, and Docker Hub's one-component names get `library/`.
    pub fn new(registry: Registry, name: &str) -> Result<Self, BadReference> {
        let name = if registry.is_docker_hub() && !name.contains('/') {
            format!("library/{name}")
        } else {
            name.to_owned()
        };
        check_repository(&name)?;
        Ok(Self { registry, name })
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The repository's name, `library/` included for Docker Hub's official images.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The URL path of a manifest request.
    pub(crate) fn manifest_path(&self, target: Target<'_>) -> String {
        match target {
            Target::Tag(tag) => format!("/v2/{}/manifests/{tag}", self.name),
            Target::Digest(digest) => {
                format!("/v2/{}/manifests/{}", self.name, digest_text(&digest))
            }
        }
    }

    /// The URL path of a blob request.
    pub(crate) fn blob_path(&self, digest: &Sha256Digest) -> String {
        format!("/v2/{}/blobs/{}", self.name, digest_text(digest))
    }
}

impl std::fmt::Display for Repository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.registry, self.name)
    }
}

/// An image reference a registry can be asked for. Built only by [`Reference::parse`],
/// which refuses anything outside the grammar, so its parts join into a URL without escaping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    repository: Repository,
    /// The tag; `latest` when the reference names neither a tag nor a digest. With a digest
    /// too, it is kept only to show.
    tag: Option<String>,
    digest: Option<Sha256Digest>,
}

impl Reference {
    /// Parses a reference the way Docker splits one, refusing anything outside this module's
    /// rules. A private ECR host is not special here: the caller recognises it first.
    pub fn parse(text: &str) -> Result<Self, BadReference> {
        if text.is_empty() || text.len() > MAX_REFERENCE_BYTES {
            return Err(BadReference(
                "a reference is empty or longer than 512 bytes",
            ));
        }
        let (name, digest) = match text.split_once('@') {
            Some((name, digest)) => (
                name,
                Some(parse_digest(digest).ok_or(BadReference(
                    "a digest is not sha256: and 64 lowercase hexadecimal digits",
                ))?),
            ),
            None => (text, None),
        };
        let (host, rest) = split_host(name);
        let (repository, tag) = match rest.rsplit_once(':') {
            Some((repository, tag)) if !tag.contains('/') => (repository, Some(tag)),
            _ => (rest, None),
        };
        if let Some(tag) = tag {
            check_tag(tag)?;
        }
        let registry = Registry::of_reference(host)?;
        let repository = Repository::new(registry, repository)?;
        let tag = match (tag, digest) {
            (None, None) => Some("latest".to_owned()),
            (tag, _) => tag.map(str::to_owned),
        };
        Ok(Self {
            repository,
            tag,
            digest,
        })
    }

    pub fn repository(&self) -> &Repository {
        &self.repository
    }

    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    pub fn digest(&self) -> Option<Sha256Digest> {
        self.digest
    }

    /// What the registry is asked for: the digest when there is one, else the tag.
    pub fn target(&self) -> Target<'_> {
        match (&self.digest, &self.tag) {
            (Some(digest), _) => Target::Digest(*digest),
            (None, Some(tag)) => Target::Tag(tag),
            (None, None) => Target::Tag("latest"),
        }
    }
}

impl std::fmt::Display for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{}", digest_text(digest))?;
        }
        Ok(())
    }
}

/// The distribution specification's repository grammar: lowercase components of letters and
/// digits separated by `.`, `_`, `__` or hyphens, joined by `/`, at most 255 bytes.
fn check_repository(name: &str) -> Result<(), BadReference> {
    const BAD: BadReference = BadReference(
        "a repository is not lowercase components of letters and digits separated by `.`, `_`, \
         `__` or hyphens",
    );
    if name.is_empty() || name.len() > MAX_REPOSITORY_BYTES {
        return Err(BadReference(
            "a repository is empty or longer than 255 bytes",
        ));
    }
    for component in name.split('/') {
        let bytes = component.as_bytes();
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
            return Err(BAD);
        };
        if !alnum(first) || !alnum(last) {
            return Err(BAD);
        }
        // Between alphanumeric runs: exactly `.`, `_` or `__`, or one or more hyphens.
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            if alnum(b) {
                i += 1;
                continue;
            }
            let start = i;
            while bytes.get(i).is_some_and(|&b| !alnum(b)) {
                i += 1;
            }
            let separator = bytes.get(start..i).unwrap_or_default();
            let ok =
                matches!(separator, b"." | b"_" | b"__") || separator.iter().all(|&b| b == b'-');
            if !ok {
                return Err(BAD);
            }
        }
    }
    Ok(())
}

/// A tag: a letter, digit or `_`, then up to 127 letters, digits, `.`, `_` or `-`.
pub(crate) fn check_tag(tag: &str) -> Result<(), BadReference> {
    let bytes = tag.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_');
    let rest_ok = bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if first_ok && rest_ok && bytes.len() <= MAX_TAG_BYTES {
        Ok(())
    } else {
        Err(BadReference(
            "a tag is not a letter, digit or `_` followed by up to 127 letters, digits, `.`, \
             `_` or `-`",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_private_ecr_references_into_registry_and_repository() {
        let image = |registry_id, region, repository| {
            Some(EcrImage {
                registry_id,
                region,
                repository,
            })
        };
        assert_eq!(
            ecr_image("123456789012.dkr.ecr.us-west-2.amazonaws.com/team/app:1.4"),
            image("123456789012", "us-west-2", "team/app")
        );
        assert_eq!(
            ecr_image("123456789012.dkr.ecr.eu-west-1.amazonaws.com/web@sha256:ab"),
            image("123456789012", "eu-west-1", "web")
        );
        assert_eq!(
            ecr_image("123456789012.dkr.ecr.eu-west-1.amazonaws.com/web:v1@sha256:ab"),
            image("123456789012", "eu-west-1", "web")
        );
        assert_eq!(
            ecr_image("123456789012.dkr.ecr.us-west-2.amazonaws.com/web"),
            image("123456789012", "us-west-2", "web")
        );
        assert_eq!(ecr_image("nginx:1.25"), None);
        assert_eq!(registry_host("nginx@sha256:ab"), "docker.io");
        assert_eq!(
            registry_host("public.ecr.aws/nginx/nginx@sha256:ab"),
            "public.ecr.aws"
        );
        assert_eq!(
            registry_host("localhost:5000/app@sha256:ab"),
            "localhost:5000"
        );
        assert_eq!(ecr_image("public.ecr.aws/nginx/nginx:1"), None);
        assert_eq!(
            ecr_image("123456789012.dkr.ecr.us-west-2.amazonaws.com/"),
            None
        );
    }

    #[test]
    fn splits_image_references_like_docker() {
        let ecr = "123456789012.dkr.ecr.us-west-2.amazonaws.com/team/app:1.4";
        assert_eq!(
            tag_ref(ecr),
            Some(TagRef {
                host: "123456789012.dkr.ecr.us-west-2.amazonaws.com",
                repository: "team/app",
                tag: "1.4"
            })
        );
        assert_eq!(
            tag_ref("nginx"),
            Some(TagRef {
                host: "docker.io",
                repository: "nginx",
                tag: "latest"
            })
        );
        assert_eq!(
            tag_ref("library/redis:7"),
            Some(TagRef {
                host: "docker.io",
                repository: "library/redis",
                tag: "7"
            })
        );
        assert_eq!(
            tag_ref("localhost:5000/app"),
            Some(TagRef {
                host: "localhost:5000",
                repository: "app",
                tag: "latest"
            })
        );
        assert_eq!(tag_ref("nginx@sha256:abc"), None);
        assert_eq!(tag_ref("ghcr.io/org/app:v1@sha256:abc"), None);
    }

    #[test]
    fn recognizes_only_private_ecr_hosts() {
        assert_eq!(
            ecr_registry("123456789012.dkr.ecr.us-west-2.amazonaws.com"),
            Some(("123456789012", "us-west-2"))
        );
        assert_eq!(
            ecr_registry("123456789012.dkr.ecr-fips.us-gov-west-1.amazonaws.com"),
            Some(("123456789012", "us-gov-west-1"))
        );
        assert_eq!(
            ecr_registry("123456789012.dkr-ecr.eu-west-1.on.aws"),
            Some(("123456789012", "eu-west-1"))
        );
        assert_eq!(
            ecr_registry("123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn"),
            Some(("123456789012", "cn-north-1"))
        );
        assert_eq!(ecr_registry("public.ecr.aws"), None);
        assert_eq!(ecr_registry("docker.io"), None);
        assert_eq!(ecr_registry("12345.dkr.ecr.us-west-2.amazonaws.com"), None);
        assert_eq!(
            ecr_registry("123456789012.dkr.ecr.us-west-2.amazonaws.com.evil.example"),
            None
        );
    }

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn parsed(text: &str) -> Reference {
        match Reference::parse(text) {
            Ok(r) => r,
            Err(why) => unreachable!("{text} was refused: {why}"),
        }
    }

    #[test]
    fn references_parse_as_docker_splits_them() {
        let alpine = parsed("alpine");
        assert_eq!(alpine.repository.registry.as_str(), "docker.io");
        assert_eq!(
            alpine.repository.registry.api_host(),
            "registry-1.docker.io"
        );
        assert_eq!(alpine.repository.name, "library/alpine");
        assert_eq!(alpine.target(), Target::Tag("latest"));
        assert_eq!(alpine.to_string(), "docker.io/library/alpine:latest");
        for same in [
            "docker.io/library/alpine:latest",
            "index.docker.io/alpine",
            "registry-1.docker.io/library/alpine",
            "Docker.IO:443/alpine",
        ] {
            assert_eq!(parsed(same), alpine, "{same}");
        }
        let app = parsed(&format!("GHCR.io:443/org/team/app:v1.2_3@sha256:{HEX}"));
        assert_eq!(app.repository.registry.as_str(), "ghcr.io");
        assert_eq!(app.repository.name, "org/team/app");
        assert_eq!(app.tag.as_deref(), Some("v1.2_3"));
        assert!(matches!(app.target(), Target::Digest(_)));
        assert_eq!(
            app.repository.manifest_path(app.target()),
            format!("/v2/org/team/app/manifests/sha256:{HEX}")
        );
        let local = parsed("localhost/app");
        assert_eq!(local.repository.registry.as_str(), "localhost");
        assert_eq!(
            parsed("example.com/a.b-c__d---e/x").repository.name,
            "a.b-c__d---e/x"
        );
    }

    #[test]
    fn references_outside_the_grammar_are_refused() {
        let long = format!("example.com/{}", "a".repeat(MAX_REFERENCE_BYTES));
        for bad in [
            "",
            long.as_str(),
            "example.com:5000/app",
            "10.0.0.1/app",
            "example.123/app",
            "example.0xff/app",
            "[::1]/app",
            "user@example.com/app",
            "example.com/App",
            "example.com/app/",
            "example.com/a..b",
            "example.com/a___b",
            "example.com/-a",
            "example.com/app:-tag",
            "example.com/app:ta/g",
            "example.com/app@sha512:abc",
            "example.com/app@sha256:ABC",
            "example.com/app?x=1",
            "example.com/app#x",
            "example.com/a%2fb",
            "exa_mple.com/app",
            "-example.com/app",
        ] {
            assert!(Reference::parse(bad).is_err(), "{bad}");
        }
        let tag = format!("app:{}", "t".repeat(MAX_TAG_BYTES + 1));
        assert!(Reference::parse(&tag).is_err());
        assert!(Reference::parse(&format!("app:{}", "t".repeat(MAX_TAG_BYTES))).is_ok());
    }

    #[test]
    fn registries_are_named_without_a_port() {
        assert_eq!(
            Registry::named("Docker.io").map(|r| r.to_string()),
            Ok("docker.io".to_owned())
        );
        assert_eq!(
            Registry::named("index.docker.io").map(|r| r.to_string()),
            Ok("docker.io".to_owned())
        );
        assert!(Registry::named("ghcr.io:443").is_err());
        assert!(Registry::named("192.168.0.1").is_err());
        assert!(Registry::named("*.example.com").is_err());
    }

    /// xorshift64*: generated strings without a dependency.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state >> 12;
        *state ^= *state << 25;
        *state ^= *state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[test]
    fn whatever_is_accepted_builds_exactly_the_manifest_path() {
        const PIECES: [&str; 18] = [
            "a",
            "z9",
            "Ab",
            ".",
            "_",
            "__",
            "-",
            "/",
            ":",
            "@",
            "sha256:",
            HEX,
            "example.com",
            "localhost",
            ":443",
            ":80",
            "%",
            "?",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut accepted = 0;
        for _ in 0..20_000 {
            let len = 1 + next(&mut state) % 8;
            let text: String = (0..len)
                .map(|_| PIECES[(next(&mut state) % PIECES.len() as u64) as usize])
                .collect();
            let Ok(reference) = Reference::parse(&text) else {
                continue;
            };
            accepted += 1;
            let path = reference.repository.manifest_path(reference.target());
            let target = match reference.target() {
                Target::Tag(tag) => tag.to_owned(),
                Target::Digest(digest) => digest_text(&digest),
            };
            assert_eq!(
                path,
                format!("/v2/{}/manifests/{target}", reference.repository.name),
                "{text}"
            );
            assert!(
                path.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-:".contains(&b)),
                "{text}"
            );
            assert!(
                !reference.repository.registry.as_str().contains(':'),
                "{text}"
            );
            // Capitals in the host and a `:443` name the same registry.
            if let Some((host, rest)) = text.split_once('/')
                && host.contains('.')
                && !host.contains(':')
            {
                let respelled = format!("{}:443/{rest}", host.to_ascii_uppercase());
                assert_eq!(
                    Reference::parse(&respelled).map(|r| r.repository),
                    Ok(reference.repository.clone()),
                    "{text}"
                );
            }
        }
        assert!(
            accepted > 100,
            "only {accepted} generated references were accepted"
        );
    }
}
