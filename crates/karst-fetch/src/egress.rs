//! The egress allowlist: the exact destinations a command may contact, and the
//! per-URL grants that admit a host a trusted response named.

use std::collections::BTreeSet;
use std::fmt;

/// One destination: scheme, host and port must all match.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Destination {
    https: bool,
    pub(crate) host: String,
    port: u16,
}

impl Destination {
    /// HTTPS to `host` on port 443.
    pub fn https(host: &str) -> Self {
        Self {
            https: true,
            host: normalize(host),
            port: 443,
        }
    }

    /// Plain HTTP to `host` on `port`.
    pub fn http(host: &str, port: u16) -> Self {
        Self {
            https: false,
            host: normalize(host),
            port,
        }
    }

    /// The destination of an absolute `http` or `https` URI.
    pub fn of(uri: &http::Uri) -> Option<Self> {
        let https = match uri.scheme_str()? {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let host = normalize(uri.host()?);
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        Some(Self { https, host, port })
    }

    pub fn is_https(&self) -> bool {
        self.https
    }

    /// The host, normalized (see [`normalize`]).
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// The destinations a command may contact. Matching is exact on scheme, host and port, ignoring
/// ASCII case, a trailing dot and IPv6 brackets in the host; there are no wildcards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowlist {
    destinations: BTreeSet<Destination>,
}

impl Allowlist {
    /// Nothing at all: for commands that never touch the network.
    pub fn none() -> Self {
        Self::default()
    }

    /// Whether HTTPS to `host` on port 443 is allowed.
    pub fn allows(&self, host: &str) -> bool {
        self.destinations.contains(&Destination::https(host))
    }

    /// Adds HTTPS on port 443 to each of `hosts`: the registries the operator opted into, by
    /// the name given and by their API host.
    #[must_use]
    pub fn with_hosts<'h>(mut self, hosts: impl IntoIterator<Item = &'h str>) -> Self {
        self.destinations
            .extend(hosts.into_iter().map(Destination::https));
        self
    }

    /// Adds each of `destinations`, whatever its scheme and port.
    #[must_use]
    pub fn with_destinations(
        mut self,
        destinations: impl IntoIterator<Item = Destination>,
    ) -> Self {
        self.destinations.extend(destinations);
        self
    }

    /// Whether a request to this destination is allowed.
    pub fn allows_destination(&self, destination: &Destination) -> bool {
        self.destinations.contains(destination)
    }

    /// Whether a request to this URI is allowed: scheme, host and port.
    pub fn allows_uri(&self, uri: &str) -> bool {
        uri.parse::<http::Uri>()
            .ok()
            .as_ref()
            .and_then(Destination::of)
            .is_some_and(|d| self.destinations.contains(&d))
    }
}

// ---- per-URL grants --------------------------------------------------------------------------

/// What vouches for a URL that is not on the allowlist: the response that named it.
/// [`grant_destination`] admits only HTTPS on port 443, with no user information and a host
/// that is a name, not an IP address; a grant then checks that the host has the shape its
/// source allows, so a response can never send the fetcher anywhere else.
pub trait Grant: fmt::Debug + Send + Sync {
    /// Ok if `host` (already normalized; HTTPS, port 443, no user information, not an IP
    /// literal) has the shape this grant allows.
    fn check_host(&self, host: &str) -> Result<(), &'static str>;
}

/// A host an opted-in registry named. It has no shape to check: a registry may name any host,
/// and the grant records which registry vouched for it.
///
/// So it is safe only on a [`Fetcher`](crate::Fetcher) whose connector resolves names through
/// [`PublicResolver`](crate::resolver::PublicResolver)
/// ([`hardened_connector_with_resolver`](crate::hardened_connector_with_resolver)): that is
/// what refuses a named host that resolves to a private or link-local address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryGrant {
    /// The token service an opted-in registry's challenge named. `registry` is the registry as
    /// the operator named it.
    Token { registry: String },
    /// A host a redirect sent a request to an opted-in registry on to: a download host, or
    /// another registry. `registry` is the registry as the operator named it.
    Redirect { registry: String },
}

impl Grant for RegistryGrant {
    /// Checked by [`grant_destination`]: HTTPS, port 443, no user information, no IP literal.
    /// Whether the host resolves only to public addresses is checked when it is connected to
    /// ([`crate::resolver`]).
    fn check_host(&self, _host: &str) -> Result<(), &'static str> {
        Ok(())
    }
}

/// The destination `uri` may reach under `grant`, if it fits the shape `grant` allows.
pub fn grant_destination(grant: &dyn Grant, uri: &http::Uri) -> Result<Destination, &'static str> {
    if uri.scheme_str() != Some("https") {
        return Err("the URL is not HTTPS");
    }
    let authority = uri.authority().ok_or("the URL has no host")?;
    if authority.as_str().contains('@') {
        return Err("the URL carries user information");
    }
    if uri.port_u16().is_some_and(|port| port != 443) {
        return Err("the URL is not on port 443");
    }
    let host = normalize(authority.host());
    // A numeric last label is an IPv4 address in another spelling to a resolver (`127.1`,
    // `2130706433`, `0x7f000001`), and never a name: no top-level domain is numeric.
    let last = host.rsplit('.').next().unwrap_or_default();
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if host.parse::<std::net::IpAddr>().is_ok() || numeric {
        return Err("the URL's host is an IP address");
    }
    grant.check_host(&host)?;
    Ok(Destination::https(&host))
}

/// A host as the allowlist compares it: ASCII lowercase, without IPv6 brackets or a trailing
/// dot.
pub fn normalize(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// A request to a destination that is not on the allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRefused {
    /// The request's scheme, host and port, for example `https://sts.us-west-2.amazonaws.com:443`.
    pub destination: String,
}

impl fmt::Display for EgressRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "refused to contact {:?}: not on this command's allowlist",
            self.destination
        )
    }
}

impl std::error::Error for EgressRefused {}

#[cfg(test)]
mod tests {
    use super::{Destination, RegistryGrant, grant_destination};

    fn granted(url: &str) -> Result<Destination, String> {
        let uri = url.parse::<http::Uri>().map_err(|e| e.to_string())?;
        let grant = RegistryGrant::Token {
            registry: "r".to_owned(),
        };
        grant_destination(&grant, &uri).map_err(str::to_owned)
    }

    #[test]
    fn registry_grant_refuses_http() {
        assert_eq!(
            granted("http://auth.example.org/token"),
            Err("the URL is not HTTPS".to_owned())
        );
    }

    #[test]
    fn registry_grant_refuses_port_8443() {
        assert_eq!(
            granted("https://auth.example.org:8443/token"),
            Err("the URL is not on port 443".to_owned())
        );
    }

    #[test]
    fn registry_grant_refuses_userinfo() {
        assert_eq!(
            granted("https://user@auth.example.org/token"),
            Err("the URL carries user information".to_owned())
        );
    }

    #[test]
    fn registry_grant_refuses_ipv4_literal() {
        assert_eq!(
            granted("https://10.0.0.1/token"),
            Err("the URL's host is an IP address".to_owned())
        );
    }

    #[test]
    fn registry_grant_refuses_numeric_host() {
        assert_eq!(
            granted("https://2130706433/"),
            Err("the URL's host is an IP address".to_owned())
        );
    }

    #[test]
    fn registry_grant_accepts_public_name() {
        assert_eq!(
            granted("https://auth.example.org/token"),
            Ok(Destination::https("auth.example.org"))
        );
    }

    #[test]
    fn a_registry_named_host_is_granted_on_https_443_without_userinfo_or_ip() {
        for grant in [
            RegistryGrant::Token {
                registry: "docker.io".to_owned(),
            },
            RegistryGrant::Redirect {
                registry: "docker.io".to_owned(),
            },
        ] {
            let granted = |url: &str| -> Result<String, String> {
                let uri = url.parse::<http::Uri>().map_err(|e| e.to_string())?;
                grant_destination(&grant, &uri)
                    .map(|d| d.host)
                    .map_err(str::to_owned)
            };
            for (url, host) in [
                (
                    "https://auth.docker.io/token?service=registry.docker.io",
                    "auth.docker.io",
                ),
                (
                    "https://Production.Cloudflare.Docker.com.:443/registry-v2/x?sig=a",
                    "production.cloudflare.docker.com",
                ),
            ] {
                assert_eq!(granted(url), Ok(host.to_owned()), "{url}");
            }
            for url in [
                "http://auth.docker.io/token",
                "https://gitlab.example.com:9000/x",
                "https://user@auth.docker.io/token",
                "https://auth.docker.io@evil.example/token",
                "https://10.0.0.1/token",
                "https://[fd00::1]/token",
                "https://127.1/token",
                "https://2130706433/token",
                "https://0x7f000001/token",
                "https://example.0X7F/token",
                "/relative",
            ] {
                assert!(granted(url).is_err(), "{url} was granted");
            }
        }
    }
}
