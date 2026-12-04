//! `WWW-Authenticate` challenges. A response may offer several challenges, in one
//! header or several; the first `Bearer` one is used. Values may be quoted or bare. A header
//! longer than [`MAX_CHALLENGE_BYTES`] is treated as no challenge.

/// The longest `WWW-Authenticate` header read.
pub const MAX_CHALLENGE_BYTES: usize = 4 * 1024;

/// The longest `service` a challenge may name.
pub const MAX_SERVICE_BYTES: usize = 256;

/// What a 401's challenges offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Offered {
    /// A `Bearer` challenge: its realm and service, as written. Neither is checked yet.
    Bearer {
        realm: Option<String>,
        service: Option<String>,
    },
    /// Only a `Basic` challenge, which is not supported.
    Basic,
    /// Nothing usable.
    Nothing,
}

/// Reads the challenges of every `WWW-Authenticate` header, in order.
pub(crate) fn offered<'a>(headers: impl IntoIterator<Item = &'a str>) -> Offered {
    let mut basic = false;
    for header in headers {
        if header.len() > MAX_CHALLENGE_BYTES {
            continue;
        }
        for challenge in parse(header) {
            if challenge.scheme.eq_ignore_ascii_case("bearer") {
                let param = |name: &str| {
                    challenge
                        .params
                        .iter()
                        .find(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value.clone())
                };
                return Offered::Bearer {
                    realm: param("realm"),
                    service: param("service"),
                };
            }
            basic |= challenge.scheme.eq_ignore_ascii_case("basic");
        }
    }
    if basic {
        Offered::Basic
    } else {
        Offered::Nothing
    }
}

#[derive(Debug)]
struct Challenge {
    scheme: String,
    params: Vec<(String, String)>,
}

/// RFC 9110 §11.6.1's `challenge`s, comma-separated: `scheme [ token68 / #auth-param ]`. A
/// token after a parameter's comma is a new challenge's scheme unless `=` follows it.
fn parse(header: &str) -> Vec<Challenge> {
    let mut lexer = Lexer {
        bytes: header.as_bytes(),
        at: 0,
    };
    let mut challenges: Vec<Challenge> = Vec::new();
    loop {
        lexer.skip(|b| b == b',' || is_space(b));
        let Some(token) = lexer.token() else {
            return challenges;
        };
        let mark = lexer.at;
        lexer.skip(is_space);
        if lexer.peek() == Some(b'=')
            && let Some(current) = challenges.last_mut()
        {
            // A parameter of the current challenge.
            lexer.at += 1;
            lexer.skip(is_space);
            let Some(value) = lexer.value() else {
                return challenges;
            };
            current.params.push((token, value));
            continue;
        }
        lexer.at = mark;
        challenges.push(Challenge {
            scheme: token,
            params: Vec::new(),
        });
        // A token68 (`Basic dXNlcg==`) is skipped: no supported scheme uses one.
        lexer.skip(is_space);
        let after_space = lexer.at;
        if lexer.token68() && !matches!(lexer.peek(), Some(b'=')) {
            lexer.skip(is_space);
            if matches!(lexer.peek(), None | Some(b',')) {
                continue;
            }
        }
        lexer.at = after_space;
    }
}

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

struct Lexer<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Lexer<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip(&mut self, while_: impl Fn(u8) -> bool) {
        while self.peek().is_some_and(&while_) {
            self.at += 1;
        }
    }

    /// The next token, skipping any byte that cannot start one, so parsing always moves on.
    fn token(&mut self) -> Option<String> {
        loop {
            let start = self.at;
            self.skip(is_tchar);
            let token = self.bytes.get(start..self.at)?;
            if !token.is_empty() {
                return Some(String::from_utf8_lossy(token).into_owned());
            }
            self.peek()?;
            self.at += 1;
        }
    }

    /// A token68 and its `=` padding; whether one was read.
    fn token68(&mut self) -> bool {
        let start = self.at;
        self.skip(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b));
        let read = self.at > start;
        if read {
            self.skip(|b| b == b'=');
        }
        read
    }

    /// A quoted string (with `\` escapes) or a token.
    fn value(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            let start = self.at;
            self.skip(is_tchar);
            return Some(String::from_utf8_lossy(self.bytes.get(start..self.at)?).into_owned());
        }
        self.at += 1;
        let mut out = Vec::new();
        loop {
            match self.peek()? {
                b'"' => {
                    self.at += 1;
                    return Some(String::from_utf8_lossy(&out).into_owned());
                }
                b'\\' => {
                    self.at += 1;
                    out.push(self.peek()?);
                    self.at += 1;
                }
                b => {
                    out.push(b);
                    self.at += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bearer(realm: &str, service: &str) -> Offered {
        Offered::Bearer {
            realm: Some(realm.to_owned()),
            service: Some(service.to_owned()),
        }
    }

    #[test]
    fn quoted_and_bare_values_are_read() {
        assert_eq!(
            offered([
                r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#
            ]),
            bearer("https://auth.docker.io/token", "registry.docker.io")
        );
        assert_eq!(
            offered([r#"Bearer realm="https://gcr.io/v2/token",service=gcr.io"#]),
            bearer("https://gcr.io/v2/token", "gcr.io")
        );
        assert_eq!(
            offered([r#"bearer realm = "https://a.example/t" , service = "x\"y""#]),
            bearer("https://a.example/t", "x\"y")
        );
    }

    #[test]
    fn the_first_bearer_challenge_is_used() {
        assert_eq!(
            offered([r#"Basic realm="x", Bearer realm="https://a.example/t",service="s""#]),
            bearer("https://a.example/t", "s")
        );
        assert_eq!(
            offered([r#"Basic dXNlcjpwdw==, Bearer realm="https://a.example/t",service="s""#]),
            bearer("https://a.example/t", "s")
        );
        assert_eq!(
            offered([
                r#"Basic realm="registry""#,
                r#"Bearer realm="https://b.example/t""#
            ]),
            Offered::Bearer {
                realm: Some("https://b.example/t".to_owned()),
                service: None
            }
        );
        assert_eq!(offered([r#"Basic realm="registry""#]), Offered::Basic);
        assert_eq!(offered(["Negotiate", ""]), Offered::Nothing);
        assert_eq!(offered(Vec::<&str>::new()), Offered::Nothing);
    }

    #[test]
    fn an_oversized_header_is_no_challenge() {
        let long = format!(
            r#"Bearer realm="https://a.example/t",service="{}""#,
            "s".repeat(MAX_CHALLENGE_BYTES)
        );
        assert_eq!(offered([long.as_str()]), Offered::Nothing);
    }

    #[test]
    fn garbage_never_loops_or_panics() {
        for header in [
            "\"",
            "=",
            ",,,",
            "Bearer =",
            "Bearer realm=\"unterminated",
            "Bearer realm=\\",
            "Bearer ,realm=x",
            "Basic ===",
            "\u{1}\u{2}",
            "Bearer realm=\"a\\",
        ] {
            let _ = offered([header]);
        }
    }
}
