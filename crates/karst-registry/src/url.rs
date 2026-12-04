//! The few URLs the client handles that a registry wrote: a token realm and a redirect's
//! `Location`. No URL crate: only `https` on port 443 is accepted, with a host in the reference
//! grammar ([`crate::reference`]), so what is parsed here is small, and everything else is refused
//! with the rule it broke.

use crate::reference::check_host;

/// An `https` URL on port 443 with a named host and no user information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    /// Lowercase, no port.
    host: String,
    /// The path, starting with `/`.
    path: String,
    /// The query, without its `?`.
    query: Option<String>,
}

/// The rule a URL broke, naming no part of it.
pub(crate) type Broken = &'static str;

impl Url {
    /// Parses an absolute URL. A fragment is dropped: it never reaches a server.
    pub(crate) fn parse(text: &str) -> Result<Self, Broken> {
        Self::parse_keeping_fragment(text).map(|(url, _)| url)
    }

    /// Parses an absolute URL, and says whether it had a fragment.
    pub(crate) fn parse_keeping_fragment(text: &str) -> Result<(Self, bool), Broken> {
        if !text.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err("the URL holds a space, a control character or a non-ASCII byte");
        }
        let (scheme, rest) = text.split_once("://").ok_or("the URL is not absolute")?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err("the URL is not HTTPS");
        }
        let (rest, fragment) = match rest.split_once('#') {
            Some((rest, _)) => (rest, true),
            None => (rest, false),
        };
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let host = authority_host(authority)?;
        let (path, query) = match tail.split_once('?') {
            Some((path, query)) => (path, Some(query.to_owned())),
            None => (tail, None),
        };
        let path = if path.is_empty() { "/" } else { path };
        Ok((
            Self {
                host,
                path: path.to_owned(),
                query,
            },
            fragment,
        ))
    }

    /// `reference` resolved against this URL (RFC 3986 §5.2), as a `Location` is. A reference
    /// with a scheme must be `https`; one starting `//` names a host and keeps `https`.
    pub(crate) fn join(&self, reference: &str) -> Result<Self, Broken> {
        if !reference.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err("the URL holds a space, a control character or a non-ASCII byte");
        }
        let reference = reference.split_once('#').map_or(reference, |(r, _)| r);
        let scheme_end = reference.find(':');
        let first_delimiter = reference.find(['/', '?']);
        if let Some(colon) = scheme_end
            && first_delimiter.is_none_or(|d| colon < d)
        {
            return Self::parse(reference);
        }
        if let Some(network) = reference.strip_prefix("//") {
            return Self::parse(&format!("https://{network}"));
        }
        let (path, query) = match reference.split_once('?') {
            Some((path, query)) => (path, Some(query.to_owned())),
            None => (reference, None),
        };
        let path = if path.is_empty() {
            return Ok(Self {
                host: self.host.clone(),
                path: self.path.clone(),
                query: query.or_else(|| self.query.clone()),
            });
        } else if path.starts_with('/') {
            remove_dot_segments(path)
        } else {
            let directory = self.path.rsplit_once('/').map_or("", |(d, _)| d);
            remove_dot_segments(&format!("{directory}/{path}"))
        };
        Ok(Self {
            host: self.host.clone(),
            path,
            query,
        })
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn has_query(&self) -> bool {
        self.query.is_some()
    }

    /// This URL with `query` as its whole query.
    pub(crate) fn with_query(&self, query: String) -> Self {
        Self {
            query: Some(query),
            ..self.clone()
        }
    }

    /// An `https` URL on `host` with `path` (which the caller built from checked parts).
    pub(crate) fn on(host: &str, path: String) -> Self {
        Self {
            host: host.to_owned(),
            path,
            query: None,
        }
    }

    /// The whole URL, as it is sent. It may carry a signed query: it is a credential, and is
    /// never stored, logged or put in an error.
    pub(crate) fn as_string(&self) -> String {
        match &self.query {
            Some(query) => format!("https://{}{}?{query}", self.host, self.path),
            None => format!("https://{}{}", self.host, self.path),
        }
    }
}

/// The host of an authority: no user information, no IP literal, port 443 or none, a host in
/// the reference grammar ([`crate::reference`]).
fn authority_host(authority: &str) -> Result<String, Broken> {
    if authority.contains('@') {
        return Err("the URL carries user information");
    }
    if authority.starts_with('[') {
        return Err("the URL's host is an IP address");
    }
    let host = match authority.rsplit_once(':') {
        Some((host, "443")) => host,
        Some(_) => return Err("the URL is on a port other than 443"),
        None => authority,
    };
    let host = host.to_ascii_lowercase();
    if host
        .split('.')
        .all(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("the URL's host is an IP address");
    }
    check_host(&host).map_err(|bad| bad.0)?;
    Ok(host)
}

/// RFC 3986 §5.2.4.
fn remove_dot_segments(path: &str) -> String {
    let mut output: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    let last = segments.len().saturating_sub(1);
    let mut trailing = false;
    for (i, segment) in segments.iter().enumerate() {
        match *segment {
            "." => trailing = i == last,
            ".." => {
                output.pop();
                trailing = i == last;
            }
            other => {
                output.push(other);
                trailing = false;
            }
        }
    }
    let mut out = String::new();
    for segment in &output {
        out.push('/');
        out.push_str(segment);
    }
    if trailing || out.is_empty() {
        out.push('/');
    }
    out
}

/// Percent-encodes a query value: every byte but RFC 3986's unreserved characters.
pub(crate) fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        match Url::parse(text) {
            Ok(url) => url,
            Err(why) => unreachable!("{text} did not parse: {why}"),
        }
    }

    #[test]
    fn only_https_on_443_with_a_named_host_is_accepted() {
        assert_eq!(
            url("https://Auth.Docker.IO:443/token").as_string(),
            "https://auth.docker.io/token"
        );
        for (bad, rule) in [
            ("http://example.com/", "the URL is not HTTPS"),
            (
                "https://example.com:9000/",
                "the URL is on a port other than 443",
            ),
            (
                "https://user:pw@example.com/",
                "the URL carries user information",
            ),
            ("https://10.0.0.1/", "the URL's host is an IP address"),
            ("https://[::1]/", "the URL's host is an IP address"),
            (
                "https://example.0x7f/",
                "a host whose last label is a number, which is read as an IP address",
            ),
            (
                "https://exa mple.com/",
                "the URL holds a space, a control character or a non-ASCII byte",
            ),
            ("example.com/x", "the URL is not absolute"),
        ] {
            assert_eq!(Url::parse(bad), Err(rule), "{bad}");
        }
    }

    #[test]
    fn locations_resolve_against_the_url_asked() -> Result<(), Broken> {
        let base = url("https://registry.example/v2/app/blobs/sha256:ab?x=1");
        assert_eq!(
            base.join("https://cdn.example/a?sig=1")?.as_string(),
            "https://cdn.example/a?sig=1"
        );
        assert_eq!(
            base.join("//cdn.example/a")?.as_string(),
            "https://cdn.example/a"
        );
        assert_eq!(
            base.join("/v2/other/blobs/x")?.as_string(),
            "https://registry.example/v2/other/blobs/x"
        );
        assert_eq!(
            base.join("../../x/./y?z")?.as_string(),
            "https://registry.example/v2/x/y?z"
        );
        assert_eq!(
            base.join("http://cdn.example/a"),
            Err("the URL is not HTTPS")
        );
        assert_eq!(
            base.join("//cdn.example:9000/a"),
            Err("the URL is on a port other than 443")
        );
        Ok(())
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(
            encode("repository:library/alpine:pull"),
            "repository%3Alibrary%2Falpine%3Apull"
        );
        assert_eq!(encode("registry.docker.io"), "registry.docker.io");
    }
}
