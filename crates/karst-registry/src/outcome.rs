//! How a request ended, when it did not succeed. The user turns each into a gap,
//! a coverage entry or an exit status. Every text names hosts, digests, HTTP statuses and
//! registry error codes only: never a URL's path or query, a header's value, or an error
//! message a registry wrote.

use std::fmt;

/// The longest error body read, for its error code.
pub const MAX_ERROR_BODY_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The registry is not opted in. Nothing was sent.
    NotAllowed { registry: String },
    /// The reference grammar ([`crate::reference`]) refused the reference. Nothing was sent.
    BadReference { why: &'static str },
    /// 404 for the manifest or blob.
    NotFound { host: String, code: Option<String> },
    /// The registry answers 401 after a token exchange, or 403; its challenge offers no
    /// `Bearer`; or its token service refuses.
    NeedsLogin {
        host: String,
        why: &'static str,
        code: Option<String>,
        /// The token service's host, when the registry has a credential that may not go
        /// there, so the exchange was anonymous.
        withheld: Option<String>,
    },
    /// 429 from the registry, its token service or a redirect target, or a request the crate
    /// did not send because the registry rate limited an earlier one.
    RateLimited {
        host: String,
        /// Seconds, when the answer said so.
        retry_after: Option<u64>,
        /// Whether this request was sent; `false` when an earlier rate limit stopped it.
        sent: bool,
    },
    /// A realm or redirect target that breaks the token, redirect or egress rules.
    RefusedDestination { host: String, rule: &'static str },
    /// A digest mismatch, an oversized body, a content encoding, or a manifest the parser
    /// refuses.
    WrongContent {
        host: String,
        why: String,
        /// The bytes were verified against their digest and then refused by the parser:
        /// every source would serve the same bytes.
        verified: bool,
    },
    /// A 5xx, a dropped connection, a timeout, or a 401 or 403 from a redirect target. The
    /// only outcome worth retrying soon.
    Unavailable { host: String, why: String },
    /// Anything else: a status the table does not list, a redirect without a usable
    /// `Location`, or a fourth redirect.
    Unexpected {
        host: String,
        status: u16,
        why: &'static str,
    },
}

impl Outcome {
    /// A short code for a call record.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAllowed { .. } => "NotAllowed",
            Self::BadReference { .. } => "BadReference",
            Self::NotFound { .. } => "NotFound",
            Self::NeedsLogin { .. } => "NeedsLogin",
            Self::RateLimited { .. } => "RateLimited",
            Self::RefusedDestination { .. } => "RefusedDestination",
            Self::WrongContent { .. } => "WrongContent",
            Self::Unavailable { .. } => "Unavailable",
            Self::Unexpected { .. } => "UnexpectedAnswer",
        }
    }

    /// Whether trying again soon may succeed.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = |code: &Option<String>| match code {
            Some(code) => format!(" ({code})"),
            None => String::new(),
        };
        match self {
            Self::NotAllowed { registry } => write!(
                f,
                "the registry {registry} is not contacted: collect with --allow-registry \
                 {registry} to opt in"
            ),
            Self::BadReference { why } => write!(f, "not a valid image reference: {why}"),
            Self::NotFound { host, code: c } => write!(f, "{host} answered 404{}", code(c)),
            Self::NeedsLogin {
                host,
                why,
                code: c,
                withheld,
            } => {
                write!(f, "{host} needs a login: {why}{}", code(c))?;
                match withheld {
                    Some(token_host) => write!(
                        f,
                        "; its credential was not sent to the token service {token_host}, \
                         which is neither the registry's host nor its token_host in the \
                         credentials file"
                    ),
                    None => Ok(()),
                }
            }
            Self::RateLimited {
                host,
                retry_after,
                sent,
            } => {
                if *sent {
                    write!(f, "{host} answered 429 (rate limited)")?;
                } else {
                    write!(f, "not asked: {host} rate limited an earlier request")?;
                }
                match retry_after {
                    Some(seconds) => write!(f, "; retry after {seconds} seconds"),
                    None => Ok(()),
                }
            }
            Self::RefusedDestination { host, rule } => {
                write!(f, "the destination {host} is refused: {rule}")
            }
            Self::WrongContent { host, why, .. } => write!(f, "{host} served {why}"),
            Self::Unavailable { host, why } => write!(f, "{host} is unavailable: {why}"),
            Self::Unexpected { host, status, why } => {
                write!(f, "{host} gave an unexpected answer (HTTP {status}): {why}")
            }
        }
    }
}

/// The first error's `code` in a distribution-specification error body, if it is 1 to 64
/// capital letters and underscores. Anything else, a message included, is never kept.
pub(crate) fn error_code(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code = value
        .get("errors")?
        .as_array()?
        .first()?
        .get("code")?
        .as_str()?;
    let fits =
        (1..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
    fits.then(|| code.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_error_code_is_kept() {
        assert_eq!(
            error_code(br#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"secret path"}]}"#),
            Some("MANIFEST_UNKNOWN".to_owned())
        );
        assert_eq!(error_code(br#"{"errors":[{"code":"bad code"}]}"#), None);
        assert_eq!(error_code(br#"{"errors":[{"code":""}]}"#), None);
        assert_eq!(error_code(b"Too Many Requests"), None);
        assert_eq!(error_code(br#"{"errors":[]}"#), None);
    }
}
