//! Registry credentials: a user name and a secret per registry, sent as HTTP Basic
//! authentication on the token request and nowhere else.
//!
//! A credential goes only to a token service whose host the operator can see in the
//! credentials file: the registry's own host, the entry's `token_host`, or Docker Hub's token
//! service for `docker.io`. To any other token service the exchange is anonymous, and a login
//! it then needs says why.
//!
//! A secret is never logged, printed, put in an error or written anywhere: [`Credential`]'s
//! `Debug` hides it, and nothing here formats it except the `Authorization` header.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::reference::{Registry, check_host};

/// The largest credentials file read.
pub const MAX_CREDENTIALS_BYTES: u64 = 64 * 1024;
/// The longest user name accepted.
const MAX_USER_BYTES: usize = 256;
/// The longest secret accepted: an access token fits.
const MAX_SECRET_BYTES: usize = 8 * 1024;
/// Docker Hub's token service, the one built-in pairing.
const DOCKER_HUB_TOKEN_HOST: &str = "auth.docker.io";

/// One registry's login.
#[derive(Clone)]
pub struct Credential {
    user: String,
    secret: String,
    token_host: Option<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("token_host", &self.token_host)
            .finish_non_exhaustive()
    }
}

impl Credential {
    /// The `Authorization` header value: `Basic` and the base64 of `user:secret`.
    pub(crate) fn basic(&self) -> String {
        format!(
            "Basic {}",
            base64(format!("{}:{}", self.user, self.secret).as_bytes())
        )
    }
}

/// Why a credentials file was refused. It names allowed registries and rules, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadCredentials(pub String);

impl fmt::Display for BadCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The logins the operator gave, by registry.
#[derive(Debug, Clone, Default)]
pub struct Credentials(BTreeMap<Registry, Credential>);

/// Whether a token request may carry a registry's credential.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Login<'a> {
    /// No credential for the registry: the exchange is anonymous, as it always was.
    None,
    /// The token service's host is one the credential may go to.
    Send(&'a Credential),
    /// There is a credential, and the token service's host is not one it may go to.
    Withheld,
}

impl Credentials {
    /// Parses a credentials file: a JSON object keyed by registry host (as `--allow-registry`
    /// names it), each value an object with `username`, `secret` and, optionally,
    /// `token_host`, the host of the token service the registry's challenge names when it is
    /// not the registry's own:
    ///
    /// ```json
    /// {"ghcr.io": {"username": "me", "secret": "ghp_..."},
    ///  "registry.example.com": {"username": "me", "secret": "...",
    ///                           "token_host": "auth.example.com"}}
    /// ```
    ///
    /// Every key must be a registry in `allowed`. Any other field, and a key or field given
    /// twice, is refused. An error never shows a value, a field name or a key that is not an
    /// allowed registry, any of which could be a pasted secret, and it is never the JSON
    /// parser's own message, which may quote the file.
    pub fn parse(bytes: &[u8], allowed: &BTreeSet<Registry>) -> Result<Self, BadCredentials> {
        let bad = |why: &str| Err(BadCredentials(why.to_owned()));
        if bytes.len() as u64 > MAX_CREDENTIALS_BYTES {
            return bad("the file is larger than 64 KiB");
        }
        let Ok(node) = serde_json::from_slice::<Node>(bytes) else {
            return bad("the file is not JSON");
        };
        let Node::Object(entries) = node else {
            return bad("the file is not a JSON object keyed by registry host");
        };
        let mut credentials = BTreeMap::new();
        for (key, entry) in entries {
            let Some(registry) = Registry::named(&key)
                .ok()
                .filter(|registry| allowed.contains(registry))
            else {
                return bad(
                    "a key is not a registry opted into with --allow-registry (keys are not \
                     shown: one may be a secret pasted in the wrong place)",
                );
            };
            let at = |why: &str| BadCredentials(format!("the entry for {registry}: {why}"));
            if credentials.contains_key(&registry) {
                return Err(at("given twice"));
            }
            let Node::Object(fields) = entry else {
                return Err(at("not an object"));
            };
            let mut values: BTreeMap<&str, Node> = BTreeMap::new();
            for (name, value) in fields {
                let Some(known) = ["username", "secret", "token_host"]
                    .into_iter()
                    .find(|known| *known == name)
                else {
                    return Err(at(
                        "an unknown field (the fields are username, secret and token_host)",
                    ));
                };
                if values.insert(known, value).is_some() {
                    return Err(at(&format!("{known} is given twice")));
                }
            }
            let text = |name: &str, max: usize| -> Result<Option<String>, BadCredentials> {
                let Some(value) = values.get(name) else {
                    return Ok(None);
                };
                let Node::Text(value) = value else {
                    return Err(at(&format!("{name} is not a string")));
                };
                if value.is_empty() || value.len() > max {
                    return Err(at(&format!("{name} is empty or longer than {max} bytes")));
                }
                if value.chars().any(char::is_control) {
                    return Err(at(&format!("{name} holds a control character")));
                }
                Ok(Some(value.clone()))
            };
            let user = text("username", MAX_USER_BYTES)?.ok_or_else(|| at("no username"))?;
            // HTTP Basic authentication ends the user name at the first colon (RFC 7617).
            if user.contains(':') {
                return Err(at("username holds a colon"));
            }
            let secret = text("secret", MAX_SECRET_BYTES)?.ok_or_else(|| at("no secret"))?;
            let token_host = match text("token_host", 253)? {
                None => None,
                Some(host) => {
                    let host = host.to_ascii_lowercase();
                    if host.contains(':') {
                        return Err(at("token_host is a host name, without a port"));
                    }
                    check_host(&host).map_err(|why| at(&format!("token_host: {why}")))?;
                    Some(host)
                }
            };
            credentials.insert(
                registry,
                Credential {
                    user,
                    secret,
                    token_host,
                },
            );
        }
        Ok(Self(credentials))
    }

    /// The registries a credential is given for.
    pub fn registries(&self) -> impl Iterator<Item = &Registry> {
        self.0.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a token request to `host` for `registry` may carry its credential.
    pub(crate) fn login(&self, registry: &Registry, host: &str) -> Login<'_> {
        let Some(credential) = self.0.get(registry) else {
            return Login::None;
        };
        let allowed = host == registry.api_host()
            || host == registry.as_str()
            || credential.token_host.as_deref() == Some(host)
            || (registry.is_docker_hub() && host == DOCKER_HUB_TOKEN_HOST);
        if allowed {
            Login::Send(credential)
        } else {
            Login::Withheld
        }
    }
}

/// A JSON value as the file is read: every object's members in order, a key given twice
/// included, which `serde_json::Value` would silently collapse into the last.
enum Node {
    Object(Vec<(String, Node)>),
    Text(String),
    Other,
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NodeVisitor)
    }
}

struct NodeVisitor;

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut members = Vec::new();
        while let Some(member) = map.next_entry::<String, Node>()? {
            members.push(member);
        }
        Ok(Node::Object(members))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        while seq.next_element::<Node>()?.is_some() {}
        Ok(Node::Other)
    }

    fn visit_str<E>(self, text: &str) -> Result<Node, E> {
        Ok(Node::Text(text.to_owned()))
    }

    fn visit_string<E>(self, text: String) -> Result<Node, E> {
        Ok(Node::Text(text))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
        Ok(Node::Other)
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Other)
    }
}

/// Standard base64 with padding (RFC 4648 §4).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), String>;

    #[test]
    fn base64_matches_rfc_4648() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain}");
        }
        assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
    }

    fn parse(text: &str) -> Result<Credentials, String> {
        let allowed = ["docker.io", "ghcr.io", "registry.example.com"]
            .into_iter()
            .filter_map(|r| Registry::named(r).ok())
            .collect();
        Credentials::parse(text.as_bytes(), &allowed).map_err(|e| e.0)
    }

    fn registry(name: &str) -> Result<Registry, String> {
        Registry::named(name).map_err(|e| e.0.to_owned())
    }

    #[test]
    fn a_file_is_parsed_and_a_secret_never_shows() -> TestResult {
        let credentials = parse(
            r#"{"ghcr.io": {"username": "me", "secret": "s3cret"},
                "Registry.Example.com": {"username": "me", "secret": "s3cret",
                                         "token_host": "Auth.Example.com"},
                "index.docker.io": {"username": "me", "secret": "s3cret"}}"#,
        )?;
        let names: Vec<&str> = credentials.registries().map(Registry::as_str).collect();
        assert_eq!(names, ["docker.io", "ghcr.io", "registry.example.com"]);
        let shown = format!("{credentials:?}");
        assert!(
            !shown.contains("s3cret") && !shown.contains("me\""),
            "{shown}"
        );
        let Login::Send(ghcr) = credentials.login(&registry("ghcr.io")?, "ghcr.io") else {
            return Err("ghcr.io's own host gets its credential".to_owned());
        };
        // "me:s3cret"
        assert_eq!(ghcr.basic(), "Basic bWU6czNjcmV0");
        // A token host is a host name, in any case.
        assert!(matches!(
            credentials.login(&registry("registry.example.com")?, "auth.example.com"),
            Login::Send(_)
        ));
        Ok(())
    }

    #[test]
    fn a_credential_goes_only_to_a_token_host_the_file_shows() -> TestResult {
        let credentials = parse(
            r#"{"docker.io": {"username": "u", "secret": "s"},
                "registry.example.com": {"username": "u", "secret": "s",
                                         "token_host": "auth.example.com"},
                "ghcr.io": {"username": "u", "secret": "s"}}"#,
        )?;
        let sent = |registry: &Registry, host: &str| {
            matches!(credentials.login(registry, host), Login::Send(_))
        };
        let (hub, example, ghcr) = (
            registry("docker.io")?,
            registry("registry.example.com")?,
            registry("ghcr.io")?,
        );
        assert!(sent(&hub, "auth.docker.io"));
        assert!(sent(&hub, "registry-1.docker.io"));
        assert!(sent(&example, "auth.example.com"));
        assert!(sent(&example, "registry.example.com"));
        assert!(sent(&ghcr, "ghcr.io"));
        for (registry, host) in [
            (&hub, "auth.example.com"),
            (&example, "auth.docker.io"),
            (&ghcr, "auth.example.com"),
            (&ghcr, "ghcr.io.example.com"),
        ] {
            assert!(
                matches!(credentials.login(registry, host), Login::Withheld),
                "{registry} -> {host}"
            );
        }
        assert!(matches!(
            credentials.login(&registry("quay.io")?, "quay.io"),
            Login::None
        ));
        Ok(())
    }

    #[test]
    fn a_bad_file_is_refused_without_showing_a_value() {
        let key = "a key is not a registry opted into with --allow-registry (keys are not \
                   shown: one may be a secret pasted in the wrong place)";
        let unknown = "the entry for ghcr.io: an unknown field (the fields are username, secret and \
             token_host)";
        for (text, why) in [
            ("not json s3cret", "the file is not JSON"),
            ("[]", "the file is not a JSON object keyed by registry host"),
            (r#"{"s3cret": {"username": "u", "secret": "s"}}"#, key),
            (r#"{"my s3cret!": {"username": "u", "secret": "s"}}"#, key),
            (r#"{"ghcr.io:443": {"username": "u", "secret": "s"}}"#, key),
            (r#"{"quay.io": {"username": "u", "secret": "s"}}"#, key),
            (
                r#"{"ghcr.io": "s3cret"}"#,
                "the entry for ghcr.io: not an object",
            ),
            (
                r#"{"ghcr.io": {"username": "u"}}"#,
                "the entry for ghcr.io: no secret",
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": 12345}}"#,
                "the entry for ghcr.io: secret is not a string",
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": ""}}"#,
                "the entry for ghcr.io: secret is empty or longer than 8192 bytes",
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": "s3\ncret"}}"#,
                "the entry for ghcr.io: secret holds a control character",
            ),
            (
                r#"{"ghcr.io": {"username": "u:s3cret", "secret": "s"}}"#,
                "the entry for ghcr.io: username holds a colon",
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": "s", "password": "s3cret"}}"#,
                unknown,
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": "s", "s3cret": 1}}"#,
                unknown,
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": "s", "secret": "s3cret"}}"#,
                "the entry for ghcr.io: secret is given twice",
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": "s", "token_host": "auth:443"}}"#,
                "the entry for ghcr.io: token_host is a host name, without a port",
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": "s", "token_host": "10.0.0.1"}}"#,
                "the entry for ghcr.io: token_host: a host whose last label is a number, \
                 which is read as an IP address",
            ),
            (
                r#"{"docker.io": {"username": "u", "secret": "s"},
                    "index.docker.io": {"username": "u", "secret": "s"}}"#,
                "the entry for docker.io: given twice",
            ),
            (
                r#"{"ghcr.io": {"username": "u", "secret": "old"},
                    "ghcr.io": {"username": "u", "secret": "new"}}"#,
                "the entry for ghcr.io: given twice",
            ),
        ] {
            let refused = parse(text).err();
            assert_eq!(refused.as_deref(), Some(why), "{text}");
            assert!(refused.is_some_and(|r| !r.contains("s3cret")), "{text}");
        }
        let big = format!(
            r#"{{"ghcr.io": {{"username": "u", "secret": "{}"}}}}"#,
            "s".repeat(64 * 1024)
        );
        assert_eq!(
            parse(&big).err().as_deref(),
            Some("the file is larger than 64 KiB")
        );
    }
}
