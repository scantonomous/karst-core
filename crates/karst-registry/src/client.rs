//! The registry protocol: the pull part of the OCI distribution specification and
//! Docker's bearer-token authentication, over a [`Transport`] the user supplies.
//!
//! - **Opt-in**: a registry the client was not built with is never asked anything.
//! - **Authentication**: a request goes out without `Authorization`; a 401 with a
//!   `Bearer` challenge starts one token exchange, with a scope the client builds itself, and
//!   the request is sent again with the token. A second 401 is final.
//! - **Redirects**: followed by the client, at most [`MAX_REDIRECTS`], each target
//!   `https` on port 443 with a named host and no user information. The token goes only to the
//!   registry's own host: the first hop elsewhere drops it for the rest of the chain.
//! - **Verification**: every manifest and blob is hashed and compared with its
//!   digest before it is used; a manifest is then parsed by [`parse_manifest`].
//! - **Rate limits**: a 429 on a request that begins an image stops new images on that
//!   registry; a 429 on one that continues an image stops everything to it. The client never
//!   waits and never retries on its own.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use karst_base::Sha256Digest;
use sha2::{Digest as _, Sha256};

use crate::challenge::{self, MAX_SERVICE_BYTES, Offered};
use crate::credentials::{Credentials, Login};
use crate::digest::{digest_text, parse_digest};
use crate::image::{
    ACCEPTED_MEDIA_TYPES, ConfigDigests, MAX_CONFIG_BYTES, MAX_LAYER_BYTES, MAX_MANIFEST_BYTES,
    Manifest, parse_manifest,
};
use crate::outcome::{MAX_ERROR_BODY_BYTES, Outcome, error_code};
use crate::reference::{Registry, Repository, Target, check_tag};
use crate::transport::{
    Body, Headers, Method, Operation, Purpose, Request, Response, Sink, Transport, TransportError,
};
use crate::url::{Url, encode};

/// Redirects followed for one request.
pub const MAX_REDIRECTS: usize = 3;
/// The longest `Location` followed.
pub const MAX_LOCATION_BYTES: usize = 8 * 1024;
/// The largest token response read.
pub const MAX_TOKEN_RESPONSE_BYTES: u64 = 64 * 1024;
/// The longest token accepted.
pub const MAX_TOKEN_CHARS: usize = 16_384;
/// A token's lifetime when its response states none (the token specification's default).
const DEFAULT_TOKEN_SECONDS: u64 = 60;
/// The longest lifetime honoured.
const MAX_TOKEN_SECONDS: u64 = 60 * 60;
/// How long before its stated expiry a kept token stops being used, at most.
const TOKEN_MARGIN_SECONDS: u64 = 10;

/// Whether a request begins an image or continues one already begun. Resolving a
/// tag, and fetching the manifest a reference names, begin one; a platform's manifest named by
/// a verified index, and a configuration or layer named by a verified manifest, continue one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Begins,
    Continues,
}

/// What a tag resolved to.
#[derive(Debug)]
pub struct TagDigest {
    /// From the `Docker-Content-Digest` header, a claim until bytes hash to it; or the SHA-256
    /// of the manifest the registry served for the tag.
    pub digest: Sha256Digest,
    /// That manifest, parsed, when the digest came from it: it is verified for the digest, so
    /// it need not be fetched again. `None` also when the parser refused it.
    pub manifest: Option<FetchedManifest>,
    /// The request whose answer gave the digest: `HeadManifest`, or `GetManifest` when the
    /// `HEAD` named no digest, whether or not the parser then took the manifest.
    pub operation: Operation,
}

/// A manifest fetched by digest: its bytes, verified, and parsed.
#[derive(Debug)]
pub struct FetchedManifest {
    pub bytes: Vec<u8>,
    pub manifest: Manifest,
}

/// The registry client. Owns the tokens it was issued and each registry's rate-limit state for
/// its lifetime, so one client should serve a whole run.
pub struct Client<T> {
    transport: T,
    user_agent: String,
    allowed: BTreeSet<Registry>,
    /// Sent only on a token request, and only to a token host the operator can see.
    credentials: Credentials,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// Kept in memory only, never written anywhere.
    tokens: HashMap<Repository, Token>,
    limits: HashMap<Registry, Limit>,
    /// The last `ratelimit-remaining` each registry sent.
    remaining: HashMap<Registry, String>,
    configs: ConfigDigests,
}

#[derive(Clone)]
struct Token {
    value: String,
    until: Instant,
    /// The token host the registry's credential was kept from when this token was issued
    /// anonymously, for a later refusal to say so.
    withheld: Option<String>,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(..)")
    }
}

/// A registry's rate-limit state, with the last `Retry-After` it gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    /// A request that began an image was rate limited: none begins any more.
    NoNewImages(Option<u64>),
    /// A request that continued an image was rate limited: nothing is sent any more.
    Stopped(Option<u64>),
}

/// What one request is: the same for every hop of its redirects.
#[derive(Debug, Clone, Copy)]
struct Call {
    step: Step,
    method: Method,
    operation: Operation,
    max_body: u64,
    /// The layer a blob request is for: never sent once its digest is known as an image
    /// configuration's.
    layer: Option<Sha256Digest>,
}

/// A final answer, after redirects: its host, and whether any hop of its chain left the
/// registry's host (the token was then dropped for the rest of the chain, so a 401 or 403 at
/// the end is the redirect target's, even back on the registry's host).
struct Answer<B> {
    host: String,
    left: bool,
    response: Response<B>,
}

impl<T: Transport> Client<T> {
    /// A client for the registries in `allowed`. `user_agent` names the program and its
    /// version.
    pub fn new(
        transport: T,
        user_agent: String,
        allowed: impl IntoIterator<Item = Registry>,
    ) -> Self {
        Self {
            transport,
            user_agent,
            allowed: allowed.into_iter().collect(),
            credentials: Credentials::default(),
            state: Mutex::new(State::default()),
        }
    }

    /// This client, logging in with `credentials`: each as HTTP Basic
    /// authentication on its registry's token request, and nowhere else.
    #[must_use]
    pub fn with_credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Whether the operator opted `registry` in.
    pub fn is_allowed(&self, registry: &Registry) -> bool {
        self.allowed.contains(registry)
    }

    /// The registries the operator opted in.
    pub fn allowed(&self) -> impl Iterator<Item = &Registry> {
        self.allowed.iter()
    }

    /// The last `ratelimit-remaining` value `registry` sent, as it sent it. Reported, never
    /// acted on.
    pub fn rate_limit_remaining(&self, registry: &Registry) -> Option<String> {
        self.lock().remaining.get(registry).cloned()
    }

    /// Notes a manifest read some other way (a cache): its configuration's digest is never
    /// fetched as a layer.
    pub fn record_manifest(&self, manifest: &Manifest) {
        self.lock().configs.record(manifest);
    }

    /// Resolves a tag: `HEAD`, and the `Docker-Content-Digest` header if it is a valid SHA-256
    /// digest. A 2xx answer without one is followed by `GET` for the tag, and the digest is the
    /// SHA-256 of the manifest received. Any other answer to the `HEAD` is the tag's outcome, and
    /// no `GET` follows. A tag outside the reference grammar ([`crate::reference`]) is refused
    /// unsent.
    pub async fn resolve_tag(
        &self,
        repository: &Repository,
        tag: &str,
    ) -> Result<TagDigest, Outcome> {
        check_tag(tag).map_err(|bad| Outcome::BadReference { why: bad.0 })?;
        let path = repository.manifest_path(Target::Tag(tag));
        let max = MAX_MANIFEST_BYTES as u64;
        // A HEAD's answer announces the manifest's length: the limit is a manifest's.
        let answer = self
            .request(
                repository,
                Call {
                    step: Step::Begins,
                    operation: Operation::HeadManifest,
                    method: Method::Head,
                    max_body: max,
                    layer: None,
                },
                &path,
            )
            .await?;
        if let Some(digest) = answer
            .response
            .headers
            .get("docker-content-digest")
            .and_then(|d| parse_digest(d.trim()))
        {
            return Ok(TagDigest {
                digest,
                manifest: None,
                operation: Operation::HeadManifest,
            });
        }
        drop(answer);
        let answer = self
            .request(
                repository,
                Call {
                    step: Step::Begins,
                    operation: Operation::GetManifest,
                    method: Method::Get,
                    max_body: max,
                    layer: None,
                },
                &path,
            )
            .await?;
        let bytes = read_content(answer, max).await?;
        let digest = Sha256Digest::new(Sha256::digest(&bytes).into());
        // Verified for its digest by construction. One the parser refuses is not handed on:
        // fetched again by digest, it gets the refusal there.
        let manifest = parse_manifest(&bytes).ok().map(|manifest| {
            self.record_manifest(&manifest);
            FetchedManifest { bytes, manifest }
        });
        Ok(TagDigest {
            digest,
            manifest,
            operation: Operation::GetManifest,
        })
    }

    /// Fetches the manifest or index `digest` from `repository`, verifies it, and parses it.
    /// The `Docker-Content-Digest` header is ignored.
    pub async fn manifest(
        &self,
        repository: &Repository,
        digest: Sha256Digest,
        step: Step,
    ) -> Result<FetchedManifest, Outcome> {
        let path = repository.manifest_path(Target::Digest(digest));
        let max = MAX_MANIFEST_BYTES as u64;
        let answer = self
            .request(
                repository,
                Call {
                    step,
                    operation: Operation::GetManifest,
                    method: Method::Get,
                    max_body: max,
                    layer: None,
                },
                &path,
            )
            .await?;
        let host = answer.host.clone();
        let bytes = read_content(answer, max).await?;
        verify(&bytes, digest, &host, "manifest")?;
        let manifest = parse_manifest(&bytes).map_err(|why| Outcome::WrongContent {
            host,
            why: format!(
                "the manifest {}, which Karst refuses: {why}",
                digest_text(&digest)
            ),
            verified: true,
        })?;
        self.record_manifest(&manifest);
        Ok(FetchedManifest { bytes, manifest })
    }

    /// Fetches an image configuration into memory, refusing more than its declared `size` or
    /// [`MAX_CONFIG_BYTES`], and verifies it. Its bytes are the caller's to reduce and drop;
    /// they are never written anywhere.
    pub async fn config(
        &self,
        repository: &Repository,
        digest: Sha256Digest,
        size: u64,
    ) -> Result<Vec<u8>, Outcome> {
        if size > MAX_CONFIG_BYTES {
            return Err(over_cap(repository, size, MAX_CONFIG_BYTES));
        }
        let max = size;
        let path = repository.blob_path(&digest);
        let answer = self
            .request(
                repository,
                Call {
                    step: Step::Continues,
                    operation: Operation::GetBlob,
                    method: Method::Get,
                    max_body: max,
                    layer: None,
                },
                &path,
            )
            .await?;
        let host = answer.host.clone();
        let bytes = read_content(answer, max).await?;
        verify(&bytes, digest, &host, "configuration")?;
        Ok(bytes)
    }

    /// Fetches a layer into `sink`, refusing more than its declared `size` or
    /// [`MAX_LAYER_BYTES`], hashing it on the way. Returns the bytes written; on any error the
    /// sink's content must be discarded. A layer whose digest some manifest read names as an
    /// image configuration is never fetched.
    pub async fn blob(
        &self,
        repository: &Repository,
        digest: Sha256Digest,
        size: u64,
        sink: &mut impl Sink,
    ) -> Result<u64, Outcome> {
        self.refuse_config(repository, digest)?;
        if size > MAX_LAYER_BYTES {
            return Err(over_cap(repository, size, MAX_LAYER_BYTES));
        }
        let max = size;
        let path = repository.blob_path(&digest);
        let answer = self
            .request(
                repository,
                Call {
                    step: Step::Continues,
                    operation: Operation::GetBlob,
                    method: Method::Get,
                    max_body: max,
                    layer: Some(digest),
                },
                &path,
            )
            .await?;
        let Answer { host, response, .. } = answer;
        // Checked again now: another request may have read a manifest naming it as a
        // configuration while this one was in flight.
        self.refuse_config(repository, digest)?;
        check_content(&response.headers, max, &host)?;
        let mut body = response.body;
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        while let Some(chunk) = body.next_chunk().await.map_err(transport_outcome)? {
            total = total.saturating_add(chunk.len() as u64);
            if total > max {
                return Err(too_large(&host, max));
            }
            hasher.update(&chunk);
            // Before every write: no byte reaches the sink once the digest is known as a
            // configuration's.
            self.refuse_config(repository, digest)?;
            sink.write(chunk).await.map_err(|()| Outcome::Unavailable {
                host: host.clone(),
                why: "the layer's bytes could not be written locally".to_owned(),
            })?;
        }
        if Sha256Digest::new(hasher.finalize().into()) != digest {
            return Err(mismatch(&host, "layer", digest));
        }
        // And once more before the caller keeps what the sink holds.
        self.refuse_config(repository, digest)?;
        Ok(total)
    }

    // ---- one request: opt-in, rate limits, authentication -----------------------------------

    /// Sends one request to `repository`'s registry, with authentication and redirects, and
    /// returns the final 2xx answer with its body unread; any other answer is its outcome.
    async fn request(
        &self,
        repository: &Repository,
        call: Call,
        path: &str,
    ) -> Result<Answer<T::Body>, Outcome> {
        let step = call.step;
        let registry = repository.registry();
        if !self.is_allowed(registry) {
            return Err(Outcome::NotAllowed {
                registry: registry.as_str().to_owned(),
            });
        }
        self.check_limit(registry, step)?;
        let url = Url::on(registry.api_host(), path.to_owned());
        let kept = self.kept_token(repository);
        // The token host a credential was kept from, when the token was issued.
        let mut withheld = kept.as_ref().and_then(|t| t.withheld.clone());
        let mut token = kept.map(|t| t.value);
        let mut exchanged = false;
        loop {
            let answer = self
                .follow(repository, call, &url, token.as_deref())
                .await
                .map_err(|o| self.limited(registry, step, o))?;
            let Answer {
                host,
                left,
                response,
            } = answer;
            let status = response.status;
            let outcome = match status {
                200..=299 => {
                    return Ok(Answer {
                        host,
                        left,
                        response,
                    });
                }
                401 | 403 if left => Outcome::Unavailable {
                    host,
                    why: format!("the redirect target answered {status}"),
                },
                401 if exchanged => {
                    self.lock().tokens.remove(repository);
                    Outcome::NeedsLogin {
                        code: error_body_code(response).await,
                        host,
                        why: "it refused the token its token service issued",
                        withheld: withheld.clone(),
                    }
                }
                401 => {
                    let offered = challenge::offered(response.headers.all("www-authenticate"));
                    drop(response);
                    let (issued, kept_from) = self
                        .exchange(repository, step, offered, &host)
                        .await
                        .map_err(|o| self.limited(registry, step, o))?;
                    token = Some(issued);
                    withheld = kept_from;
                    exchanged = true;
                    continue;
                }
                403 => Outcome::NeedsLogin {
                    code: error_body_code(response).await,
                    host,
                    why: "it answered 403",
                    withheld: withheld.clone(),
                },
                404 => Outcome::NotFound {
                    code: error_body_code(response).await,
                    host,
                },
                429 => Outcome::RateLimited {
                    retry_after: retry_after(&response.headers),
                    host,
                    sent: true,
                },
                500..=599 => Outcome::Unavailable {
                    host,
                    why: format!("it answered {status}"),
                },
                _ => Outcome::Unexpected {
                    host,
                    status,
                    why: "a status the client does not handle",
                },
            };
            return Err(self.limited(registry, step, outcome));
        }
    }

    /// Sends a request and follows its redirects, returning the first answer that is not one.
    async fn follow(
        &self,
        repository: &Repository,
        call: Call,
        start: &Url,
        token: Option<&str>,
    ) -> Result<Answer<T::Body>, Outcome> {
        let Call {
            step,
            method,
            operation,
            max_body,
            layer,
        } = call;
        let registry = repository.registry();
        let mut url = start.clone();
        let mut hops = 0;
        let mut left = false;
        // Once a hop leaves the registry's host, the token is never sent again in this chain.
        let mut authorized = token.is_some();
        loop {
            // Another request may have been rate limited since this one began: every hop is
            // checked, not only the first.
            self.check_limit(registry, step)?;
            if let Some(layer) = layer {
                self.refuse_config(repository, layer)?;
            }
            let host = url.host().to_owned();
            left |= host != registry.api_host();
            authorized &= !left;
            let mut headers = vec![("user-agent", self.user_agent.clone())];
            if operation != Operation::GetBlob {
                headers.push(("accept", ACCEPTED_MEDIA_TYPES.join(", ")));
            }
            if let Some(token) = token.filter(|_| authorized) {
                headers.push(("authorization", format!("Bearer {token}")));
            }
            let response = self
                .transport
                .send(Request {
                    method,
                    url: url.as_string(),
                    host: host.clone(),
                    headers,
                    purpose: if hops == 0 {
                        Purpose::Registry
                    } else {
                        Purpose::Redirect
                    },
                    registry: registry.clone(),
                    operation,
                    // Room for an error body too; a success's own limit is the client's to
                    // enforce.
                    max_body: max_body.max(MAX_ERROR_BODY_BYTES),
                })
                .await
                .map_err(transport_outcome)?;
            if host == registry.api_host() {
                self.note_remaining(registry, &response.headers);
            }
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(Answer {
                    host,
                    left,
                    response,
                });
            }
            // A redirect's body is never read.
            let status = response.status;
            hops += 1;
            if hops > MAX_REDIRECTS {
                return Err(Outcome::Unexpected {
                    host,
                    status,
                    why: "a fourth redirect",
                });
            }
            let Some(location) = response
                .headers
                .get("location")
                .filter(|l| l.len() <= MAX_LOCATION_BYTES)
            else {
                return Err(Outcome::Unexpected {
                    host,
                    status,
                    why: "a redirect without a usable Location",
                });
            };
            url = url
                .join(location)
                .map_err(|rule| Outcome::RefusedDestination {
                    host: format!("named in a redirect from {host}"),
                    rule,
                })?;
        }
    }

    /// One token exchange for `repository`, after `registry_host` answered 401
    /// offering `offered`. The token is kept for later requests to the repository. Returned
    /// with the token service's host when the registry has a credential that may not go there:
    /// the exchange was then anonymous.
    async fn exchange(
        &self,
        repository: &Repository,
        step: Step,
        offered: Offered,
        registry_host: &str,
    ) -> Result<(String, Option<String>), Outcome> {
        let needs_login = |why| Outcome::NeedsLogin {
            host: registry_host.to_owned(),
            why,
            code: None,
            withheld: None,
        };
        let (realm, service) = match offered {
            Offered::Bearer {
                realm: Some(realm),
                service: Some(service),
            } => (realm, service),
            Offered::Bearer { realm: None, .. } => {
                return Err(needs_login("its Bearer challenge names no realm"));
            }
            Offered::Bearer { service: None, .. } => {
                return Err(needs_login("its Bearer challenge names no service"));
            }
            // Basic authentication would send the credential to the registry itself, on every
            // request: a credential goes only to a token service.
            Offered::Basic => {
                return Err(needs_login(
                    "it asks for Basic authentication, which Karst does not support: a \
                     credential is sent only to a token service",
                ));
            }
            Offered::Nothing => return Err(needs_login("its 401 offers no Bearer challenge")),
        };
        let refused = |rule| Outcome::RefusedDestination {
            host: format!("the token realm {registry_host} names"),
            rule,
        };
        let (realm, fragment) = Url::parse_keeping_fragment(&realm).map_err(refused)?;
        if fragment {
            return Err(refused("a token realm may not carry a fragment"));
        }
        if realm.has_query() {
            return Err(refused("a token realm may not carry a query"));
        }
        if service.len() > MAX_SERVICE_BYTES {
            return Err(Outcome::Unexpected {
                host: registry_host.to_owned(),
                status: 401,
                why: "its challenge names a service longer than 256 bytes",
            });
        }
        // Exactly two parameters, the scope built here, never taken from the challenge.
        let scope = encode(&format!("repository:{}:pull", repository.name()));
        let query = format!("service={}&scope={scope}", encode(&service));
        let url = realm.with_query(query);
        let host = url.host().to_owned();
        self.check_limit(repository.registry(), step)?;
        let login = self.credentials.login(repository.registry(), &host);
        let mut headers = vec![("user-agent", self.user_agent.clone())];
        if let Login::Send(credential) = login {
            headers.push(("authorization", credential.basic()));
        }
        let withheld = matches!(login, Login::Withheld).then(|| host.clone());
        let response = self
            .transport
            .send(Request {
                method: Method::Get,
                url: url.as_string(),
                host: host.clone(),
                headers,
                purpose: Purpose::TokenService,
                registry: repository.registry().clone(),
                operation: Operation::GetToken,
                max_body: MAX_TOKEN_RESPONSE_BYTES,
            })
            .await
            .map_err(transport_outcome)?;
        let status = response.status;
        match status {
            200..=299 => {}
            301 | 302 | 303 | 307 | 308 => {
                return Err(Outcome::RefusedDestination {
                    host,
                    rule: "a token service may not redirect",
                });
            }
            401 | 403 => {
                return Err(Outcome::NeedsLogin {
                    code: error_body_code(response).await,
                    host,
                    why: if matches!(login, Login::Send(_)) {
                        "its token service refused the credential"
                    } else {
                        "its token service refused"
                    },
                    withheld,
                });
            }
            429 => {
                return Err(Outcome::RateLimited {
                    retry_after: retry_after(&response.headers),
                    host,
                    sent: true,
                });
            }
            500..=599 => {
                return Err(Outcome::Unavailable {
                    host,
                    why: format!("it answered {status}"),
                });
            }
            _ => {
                return Err(Outcome::Unexpected {
                    host,
                    status,
                    why: "a status the client does not handle",
                });
            }
        }
        check_content(&response.headers, MAX_TOKEN_RESPONSE_BYTES, &host)?;
        let body = read_body(response.body, MAX_TOKEN_RESPONSE_BYTES, &host).await?;
        let (token, lifetime) = parse_token(&body).ok_or_else(|| Outcome::WrongContent {
            host: host.clone(),
            why: "a token response without a usable token".to_owned(),
            verified: false,
        })?;
        let margin = TOKEN_MARGIN_SECONDS.min(lifetime / 2);
        let until = Instant::now() + Duration::from_secs(lifetime - margin);
        self.lock().tokens.insert(
            repository.clone(),
            Token {
                value: token.clone(),
                until,
                withheld: withheld.clone(),
            },
        );
        Ok((token, withheld))
    }

    // ---- state ------------------------------------------------------------------------------

    /// Refuses a layer whose digest some manifest read names as an image configuration.
    fn refuse_config(&self, repository: &Repository, digest: Sha256Digest) -> Result<(), Outcome> {
        if self.lock().configs.is_config(&digest) {
            return Err(Outcome::WrongContent {
                host: repository.registry().api_host().to_owned(),
                why: format!(
                    "nothing: the layer {} has an image configuration's digest, and a \
                     configuration is never fetched as a layer",
                    digest_text(&digest)
                ),
                verified: true,
            });
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn kept_token(&self, repository: &Repository) -> Option<Token> {
        let mut state = self.lock();
        match state.tokens.get(repository) {
            Some(token) if token.until > Instant::now() => Some(token.clone()),
            Some(_) => {
                state.tokens.remove(repository);
                None
            }
            None => None,
        }
    }

    /// Refuses a request the registry's rate limit stops, without sending it.
    fn check_limit(&self, registry: &Registry, step: Step) -> Result<(), Outcome> {
        let stopped = |retry_after| Outcome::RateLimited {
            host: registry.api_host().to_owned(),
            retry_after,
            sent: false,
        };
        match (self.lock().limits.get(registry), step) {
            (Some(Limit::Stopped(retry_after)), _)
            | (Some(Limit::NoNewImages(retry_after)), Step::Begins) => Err(stopped(*retry_after)),
            (Some(Limit::NoNewImages(_)), Step::Continues) | (None, _) => Ok(()),
        }
    }

    /// Records a rate limit `outcome` reports for a `step` request to `registry`, and returns
    /// the outcome.
    fn limited(&self, registry: &Registry, step: Step, outcome: Outcome) -> Outcome {
        if let Outcome::RateLimited {
            retry_after,
            sent: true,
            ..
        } = &outcome
        {
            let mut state = self.lock();
            let limit = state
                .limits
                .entry(registry.clone())
                .or_insert(Limit::NoNewImages(None));
            *limit = match (*limit, step) {
                (Limit::Stopped(_), _) | (_, Step::Continues) => Limit::Stopped(*retry_after),
                (Limit::NoNewImages(_), Step::Begins) => Limit::NoNewImages(*retry_after),
            };
        }
        outcome
    }

    fn note_remaining(&self, registry: &Registry, headers: &Headers) {
        if let Some(remaining) = headers
            .get("ratelimit-remaining")
            .filter(|r| r.len() <= 64 && r.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        {
            self.lock()
                .remaining
                .insert(registry.clone(), remaining.to_owned());
        }
    }
}

// ---- answers ---------------------------------------------------------------------------------

fn transport_outcome(error: TransportError) -> Outcome {
    match error {
        TransportError::Refused { host, reason } => {
            Outcome::RefusedDestination { host, rule: reason }
        }
        TransportError::Unavailable { host, kind } => Outcome::Unavailable {
            host,
            why: kind.to_owned(),
        },
        TransportError::TooLarge { host } => Outcome::WrongContent {
            host,
            why: "a body larger than the limit".to_owned(),
            verified: false,
        },
    }
}

/// A blob whose manifest declares more than the cap: refused unsent.
fn over_cap(repository: &Repository, size: u64, cap: u64) -> Outcome {
    Outcome::WrongContent {
        host: repository.registry().api_host().to_owned(),
        why: format!("nothing: its manifest declares {size} bytes, over the {cap}-byte cap"),
        verified: true,
    }
}

fn too_large(host: &str, max: u64) -> Outcome {
    Outcome::WrongContent {
        host: host.to_owned(),
        why: format!("a body larger than {max} bytes"),
        verified: false,
    }
}

fn mismatch(host: &str, what: &str, digest: Sha256Digest) -> Outcome {
    Outcome::WrongContent {
        host: host.to_owned(),
        why: format!(
            "a {what} that does not match its digest {}",
            digest_text(&digest)
        ),
        verified: false,
    }
}

fn verify(bytes: &[u8], digest: Sha256Digest, host: &str, what: &str) -> Result<(), Outcome> {
    if Sha256Digest::new(Sha256::digest(bytes).into()) == digest {
        Ok(())
    } else {
        Err(mismatch(host, what, digest))
    }
}

/// Refuses a body that declares a content encoding (a digest is over the bytes as served) or
/// announces more than `max` bytes.
fn check_content(headers: &Headers, max: u64, host: &str) -> Result<(), Outcome> {
    if headers.get("content-encoding").is_some() {
        return Err(Outcome::WrongContent {
            host: host.to_owned(),
            why: "a body with a content encoding".to_owned(),
            verified: false,
        });
    }
    if headers
        .get("content-length")
        .and_then(|l| l.trim().parse::<u64>().ok())
        .is_some_and(|l| l > max)
    {
        return Err(too_large(host, max));
    }
    Ok(())
}

/// A manifest's or configuration's body: no content encoding, at most `max` bytes.
async fn read_content<B: Body>(answer: Answer<B>, max: u64) -> Result<Vec<u8>, Outcome> {
    check_content(&answer.response.headers, max, &answer.host)?;
    read_body(answer.response.body, max, &answer.host).await
}

/// A whole body, refused past `max` bytes.
async fn read_body<B: Body>(mut body: B, max: u64, host: &str) -> Result<Vec<u8>, Outcome> {
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next_chunk().await.map_err(transport_outcome)? {
        if bytes.len() as u64 + chunk.len() as u64 > max {
            return Err(too_large(host, max));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// The error code of an error answer's body, read up to [`MAX_ERROR_BODY_BYTES`].
async fn error_body_code<B: Body>(response: Response<B>) -> Option<String> {
    let body = read_body(response.body, MAX_ERROR_BODY_BYTES, "")
        .await
        .ok()?;
    error_code(&body)
}

/// `Retry-After` in seconds; an HTTP date or anything else gives none.
fn retry_after(headers: &Headers) -> Option<u64> {
    let value = headers.get("retry-after")?.trim();
    (!value.is_empty() && value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

/// A token response's token (`token`, or `access_token` without it) and its lifetime in
/// seconds (default 60, at most an hour). The token must be 1 to 16,384 visible ASCII
/// characters, so it cannot break out of a header.
fn parse_token(body: &[u8]) -> Option<(String, u64)> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let usable = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|t| !t.is_empty())
    };
    let token = usable("token").or_else(|| usable("access_token"))?;
    let visible = !token.is_empty()
        && token.len() <= MAX_TOKEN_CHARS
        && token.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !visible {
        return None;
    }
    let lifetime = match value.get("expires_in") {
        Some(seconds) => seconds
            .as_u64()
            .or_else(|| seconds.as_f64().filter(|s| *s >= 0.0).map(|s| s as u64))
            .unwrap_or(DEFAULT_TOKEN_SECONDS),
        None => DEFAULT_TOKEN_SECONDS,
    };
    Some((token.to_owned(), lifetime.min(MAX_TOKEN_SECONDS)))
}

#[cfg(test)]
mod tests;
