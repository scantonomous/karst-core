//! The client over a scripted transport: no sockets and no TLS. Each test hands
//! the client canned answers and inspects every request it made.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use super::*;
use crate::reference::Reference;

type TestResult = Result<(), String>;

/// Runs a future the scripted transport always answers at once.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

#[derive(Debug, Clone)]
struct Canned {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn answer(status: u16) -> Canned {
    Canned {
        status,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

impl Canned {
    fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn body(mut self, body: &[u8]) -> Self {
        self.body = body.to_vec();
        self
    }
}

type Handler = Box<dyn Fn(&Request) -> Result<Canned, TransportError> + Send + Sync>;

struct Scripted {
    handler: Handler,
    log: Mutex<Vec<Request>>,
    /// Each answer's status, and whether its body was read.
    answered: Mutex<Vec<(u16, Arc<AtomicBool>)>>,
}

struct CannedBody {
    chunks: std::collections::VecDeque<Vec<u8>>,
    read: Arc<AtomicBool>,
    left: u64,
    host: String,
}

impl Body for CannedBody {
    fn next_chunk(
        &mut self,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, TransportError>> + Send {
        self.read.store(true, Ordering::SeqCst);
        let chunk = self.chunks.pop_front();
        let size = chunk.as_ref().map_or(0, |c| c.len() as u64);
        let result = match self.left.checked_sub(size) {
            Some(left) => {
                self.left = left;
                Ok(chunk)
            }
            None => Err(TransportError::TooLarge {
                host: self.host.clone(),
            }),
        };
        async move { result }
    }
}

impl Transport for Scripted {
    type Body = CannedBody;

    fn send(
        &self,
        request: Request,
    ) -> impl Future<Output = Result<Response<CannedBody>, TransportError>> + Send {
        let result = (self.handler)(&request).map(|canned| {
            let read = Arc::new(AtomicBool::new(false));
            self.answered
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((canned.status, Arc::clone(&read)));
            Response {
                status: canned.status,
                headers: Headers(canned.headers),
                // In small chunks, so streaming is exercised.
                body: CannedBody {
                    chunks: canned.body.chunks(7).map(<[u8]>::to_vec).collect(),
                    read,
                    // As a real transport may: refuse a body once past the request's limit.
                    left: request.max_body,
                    host: request.host.clone(),
                },
            }
        });
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request);
        async move { result }
    }
}

impl Client<Scripted> {
    fn requests(&self) -> Vec<Request> {
        self.transport()
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

const ALLOWED: [&str; 5] = [
    "docker.io",
    "ghcr.io",
    "registry.example",
    "quay.io",
    "other.example",
];

fn scripted(
    handler: impl Fn(&Request) -> Result<Canned, TransportError> + Send + Sync + 'static,
) -> Client<Scripted> {
    Client::new(
        Scripted {
            handler: Box::new(handler),
            log: Mutex::new(Vec::new()),
            answered: Mutex::new(Vec::new()),
        },
        "karst/test".to_owned(),
        ALLOWED.iter().filter_map(|r| Registry::named(r).ok()),
    )
}

fn repo(reference: &str) -> Result<Repository, String> {
    Reference::parse(reference)
        .map(|r| r.repository().clone())
        .map_err(|e| e.to_string())
}

#[derive(Default)]
struct VecSink(Vec<u8>);

impl Sink for VecSink {
    fn write(&mut self, chunk: Vec<u8>) -> impl Future<Output = Result<(), ()>> + Send {
        self.0.extend(chunk);
        async { Ok(()) }
    }
}

fn index() -> Vec<u8> {
    br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#
        .to_vec()
}

fn image_manifest(config: &Sha256Digest, layer: &Sha256Digest) -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":2,"config":{{"digest":"{}","size":2}},"layers":[{{"digest":"{}","size":5}}]}}"#,
        digest_text(config),
        digest_text(layer)
    )
    .into_bytes()
}

fn bearer(realm: &str, service: &str) -> String {
    format!(r#"Bearer realm="{realm}",service="{service}""#)
}

fn token(value: &str) -> Canned {
    answer(200).body(format!(r#"{{"token":"{value}","expires_in":300}}"#).as_bytes())
}

/// A registry at `host` that wants the token `tok` from `realm`, then answers `ok`.
fn guarded(
    host: &'static str,
    realm: &'static str,
    ok: Canned,
) -> impl Fn(&Request) -> Result<Canned, TransportError> + Send + Sync {
    move |r: &Request| {
        if r.purpose == Purpose::TokenService {
            return Ok(token("tok"));
        }
        if r.host == host && r.header("authorization") != Some("Bearer tok") {
            return Ok(answer(401).with("www-authenticate", &bearer(realm, host)));
        }
        Ok(ok.clone())
    }
}

// ---- the registries seen -------------------------------------------------------

#[test]
fn docker_hub_names_another_token_host() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let header = digest_text(&digest);
    let client = scripted(move |r| {
        match r.host.as_str() {
        "auth.docker.io" => Ok(token("tok")),
        "registry-1.docker.io" if r.header("authorization") == Some("Bearer tok") => {
            // A HEAD announces the manifest's length, which the transport checks against the
            // request's limit.
            Ok(answer(200)
                .with("docker-content-digest", &header)
                .with("content-length", "1638"))
        }
        "registry-1.docker.io" => Ok(answer(401).with(
            "www-authenticate",
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
        )),
        _ => Ok(answer(500)),
    }
    });
    let alpine = repo("alpine:3.20")?;
    let resolved = block_on(client.resolve_tag(&alpine, "3.20")).map_err(|o| o.to_string())?;
    assert_eq!(resolved.digest, digest);
    assert!(resolved.manifest.is_none());
    assert_eq!(resolved.operation, Operation::HeadManifest);
    let requests = client.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[0].url,
        "https://registry-1.docker.io/v2/library/alpine/manifests/3.20"
    );
    assert_eq!(requests[0].method, Method::Head);
    assert_eq!(requests[0].header("authorization"), None);
    assert_eq!(
        requests[1].url,
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Falpine%3Apull"
    );
    assert_eq!(requests[1].purpose, Purpose::TokenService);
    assert_eq!(requests[1].operation, Operation::GetToken);
    assert_eq!(requests[1].header("authorization"), None);
    assert_eq!(requests[2].header("authorization"), Some("Bearer tok"));
    assert!(
        requests
            .iter()
            .all(|r| r.header("user-agent") == Some("karst/test"))
    );
    // The kept token serves the next request to the repository: no second exchange.
    block_on(client.resolve_tag(&alpine, "3.20")).map_err(|o| o.to_string())?;
    assert_eq!(client.requests().len(), 4);
    Ok(())
}

#[test]
fn a_bare_service_and_a_star_scope_get_the_pull_scope() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let client = scripted(move |r| match r.purpose {
        Purpose::TokenService => Ok(answer(200).body(br#"{"token":"tok"}"#)),
        _ if r.header("authorization") == Some("Bearer tok") => Ok(answer(200).body(&manifest)),
        Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
            "www-authenticate",
            r#"Bearer realm="https://ghcr.io/token",service=ghcr.io,scope="*""#,
        )),
    });
    let app = repo(
        "ghcr.io/org/app@sha256:0000000000000000000000000000000000000000000000000000000000000000",
    )?;
    block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    let requests = client.requests();
    assert_eq!(
        requests[1].url,
        "https://ghcr.io/token?service=ghcr.io&scope=repository%3Aorg%2Fapp%3Apull"
    );
    Ok(())
}

#[test]
fn a_registry_that_needs_no_token_gets_none() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let client = scripted(move |_| Ok(answer(200).body(&manifest)));
    let app = repo("quay.io/org/app")?;
    let fetched =
        block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    assert!(matches!(fetched.manifest, Manifest::Index(_)));
    let requests = client.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("authorization"), None);
    assert_eq!(requests[0].purpose, Purpose::Registry);
    assert_eq!(requests[0].operation, Operation::GetManifest);
    assert!(
        requests[0]
            .header("accept")
            .is_some_and(|a| a.contains("application/vnd.oci.image.index.v1+json"))
    );
    Ok(())
}

#[test]
fn token_responses_in_each_form_work() -> TestResult {
    for body in [
        r#"{"token":"tok"}"#,
        r#"{"access_token":"tok","expires_in":30}"#,
        r#"{"token":"tok","access_token":"other","expires_in":99999}"#,
        r#"{"token":"tok","expires_in":12.5}"#,
    ] {
        let manifest = index();
        let digest = Sha256Digest::of(&manifest);
        let body = body.to_owned();
        let client = scripted(move |r| match r.purpose {
            Purpose::TokenService => Ok(answer(200).body(body.as_bytes())),
            _ if r.header("authorization") == Some("Bearer tok") => Ok(answer(200).body(&manifest)),
            Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
                "www-authenticate",
                &bearer("https://ghcr.io/token", "ghcr.io"),
            )),
        });
        let app = repo("ghcr.io/org/app")?;
        block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    }
    Ok(())
}

#[test]
fn a_manifest_redirected_to_another_registry_loses_the_token() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let location = format!(
        "https://mirror.example/v2/app/manifests/{}",
        digest_text(&digest)
    );
    let client = scripted(guarded(
        "registry.example",
        "https://registry.example/token",
        answer(307)
            .with("location", &location)
            .body(b"redirect body"),
    ));
    // The mirror answers whatever it is asked with the manifest.
    let mirror_manifest = manifest.clone();
    let client = Client::new(
        Scripted {
            handler: Box::new(move |r| {
                if r.host == "mirror.example" {
                    Ok(answer(200).body(&mirror_manifest))
                } else {
                    (client.transport().handler)(r)
                }
            }),
            log: Mutex::new(Vec::new()),
            answered: Mutex::new(Vec::new()),
        },
        "karst/test".to_owned(),
        ALLOWED.iter().filter_map(|r| Registry::named(r).ok()),
    );
    let app = repo("registry.example/app")?;
    block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    let requests = client.requests();
    let hop = requests.last().ok_or("no request")?;
    assert_eq!(hop.host, "mirror.example");
    assert_eq!(hop.purpose, Purpose::Redirect);
    assert_eq!(hop.header("authorization"), None);
    assert_eq!(hop.operation, Operation::GetManifest);
    // The redirect's body was never read.
    let answered = client
        .transport()
        .answered
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    for (status, read) in answered {
        if (300..400).contains(&status) {
            assert!(!read.load(Ordering::SeqCst));
        }
    }
    Ok(())
}

#[test]
fn a_blob_is_served_directly_or_through_a_signed_redirect() -> TestResult {
    let layer = b"layer".to_vec();
    let digest = Sha256Digest::of(&layer);
    for redirected in [false, true] {
        let bytes = layer.clone();
        let client = scripted(move |r| {
            if r.purpose == Purpose::TokenService {
                return Ok(token("tok"));
            }
            if r.host == "cdn.example" {
                return Ok(answer(200).body(&bytes));
            }
            if r.header("authorization") != Some("Bearer tok") {
                return Ok(answer(401).with(
                    "www-authenticate",
                    &bearer("https://ghcr.io/token", "ghcr.io"),
                ));
            }
            if redirected {
                Ok(answer(302).with("location", "https://cdn.example/blob?X-Signature=s3cr3t"))
            } else {
                Ok(answer(200).body(&bytes))
            }
        });
        let app = repo("ghcr.io/org/app")?;
        let mut sink = VecSink::default();
        let written =
            block_on(client.blob(&app, digest, 5, &mut sink)).map_err(|o| o.to_string())?;
        assert_eq!((written, sink.0.as_slice()), (5, layer.as_slice()));
        let requests = client.requests();
        for r in &requests {
            if r.host != "ghcr.io" {
                assert_eq!(r.header("authorization"), None, "{}", r.host);
            }
            assert_eq!(r.header("accept"), None);
        }
        if redirected {
            let hop = requests.last().ok_or("no request")?;
            assert_eq!(hop.url, "https://cdn.example/blob?X-Signature=s3cr3t");
            assert_eq!(hop.purpose, Purpose::Redirect);
            assert_eq!(hop.operation, Operation::GetBlob);
        }
    }
    Ok(())
}

#[test]
fn a_redirect_to_another_port_is_refused_and_never_sent() -> TestResult {
    let client = scripted(|_| Ok(answer(307).with("location", "https://gitlab.example:9000/blob")));
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.blob(&app, Sha256Digest::of(b"x"), 1, &mut VecSink::default()));
    assert!(matches!(
        outcome,
        Err(Outcome::RefusedDestination {
            rule: "the URL is on a port other than 443",
            ..
        })
    ));
    assert_eq!(client.requests().len(), 1);
    Ok(())
}

// ---- answers the specification allows --------------------------------------------------------

#[test]
fn basic_beside_bearer_and_an_odd_service_are_handled() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let client = scripted(move |r| {
        match r.purpose {
        Purpose::TokenService => Ok(token("tok")),
        _ if r.header("authorization") == Some("Bearer tok") => Ok(answer(200).body(&manifest)),
        Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
            "www-authenticate",
            r#"Basic realm="registry", Bearer realm="https://auth.example/token",service="a b&c=d""#,
        )),
    }
    });
    let app = repo("registry.example/app")?;
    block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    assert_eq!(
        client.requests()[1].url,
        "https://auth.example/token?service=a%20b%26c%3Dd&scope=repository%3Aapp%3Apull"
    );
    Ok(())
}

#[test]
fn only_a_basic_challenge_needs_a_login() -> TestResult {
    let client =
        scripted(|_| Ok(answer(401).with("www-authenticate", r#"Basic realm="registry""#)));
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(matches!(
        outcome,
        Err(Outcome::NeedsLogin {
            why: "it asks for Basic authentication, which Karst does not support: a \
                  credential is sent only to a token service",
            ..
        })
    ));
    assert_eq!(client.requests().len(), 1);
    Ok(())
}

#[test]
fn a_head_without_a_digest_falls_back_to_get() -> TestResult {
    let manifest = index();
    let body = manifest.clone();
    let client = scripted(move |r| match r.method {
        Method::Head => Ok(answer(200).with("docker-content-digest", "sha512:abc")),
        Method::Get => Ok(answer(200).body(&body)),
    });
    let app = repo("registry.example/app:v1")?;
    let resolved = block_on(client.resolve_tag(&app, "v1")).map_err(|o| o.to_string())?;
    assert_eq!(resolved.digest, Sha256Digest::of(&manifest));
    assert_eq!(resolved.manifest.map(|m| m.bytes), Some(manifest));
    let requests = client.requests();
    assert_eq!(
        requests.iter().map(|r| r.method).collect::<Vec<_>>(),
        [Method::Head, Method::Get]
    );
    assert_eq!(
        requests[1].url,
        "https://registry.example/v2/app/manifests/v1"
    );
    assert_eq!(requests[1].operation, Operation::GetManifest);
    Ok(())
}

#[test]
fn any_other_answer_to_head_is_the_tags_outcome() -> TestResult {
    for (status, expected) in [
        (404, "NotFound"),
        (405, "UnexpectedAnswer"),
        (418, "UnexpectedAnswer"),
    ] {
        let client = scripted(move |_| {
            Ok(answer(status).body(br#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"no"}]}"#))
        });
        let app = repo("registry.example/app")?;
        let outcome = block_on(client.resolve_tag(&app, "latest"));
        assert_eq!(
            outcome.as_ref().map_err(Outcome::code).err(),
            Some(expected)
        );
        assert_eq!(client.requests().len(), 1, "no GET follows a {status}");
        if status == 404 {
            assert!(
                matches!(outcome, Err(Outcome::NotFound { code: Some(c), .. }) if c == "MANIFEST_UNKNOWN")
            );
        }
    }
    Ok(())
}

#[test]
fn a_403_from_a_redirect_target_is_retried_through_the_registry() -> TestResult {
    let layer = b"layer".to_vec();
    let digest = Sha256Digest::of(&layer);
    let storage_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&storage_calls);
    let client = scripted(move |r| {
        if r.host == "storage.example" {
            return Ok(if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                answer(403)
            } else {
                answer(200).body(&layer)
            });
        }
        Ok(answer(307).with("location", "https://storage.example/l?sig=1"))
    });
    let app = repo("registry.example/app")?;
    let first = block_on(client.blob(&app, digest, 5, &mut VecSink::default()));
    assert!(matches!(&first, Err(o) if o.is_transient()), "{first:?}");
    let mut sink = VecSink::default();
    block_on(client.blob(&app, digest, 5, &mut sink)).map_err(|o| o.to_string())?;
    let to_registry = client
        .requests()
        .iter()
        .filter(|r| r.host == "registry.example")
        .count();
    assert_eq!(
        to_registry, 2,
        "the retry asks the registry for a fresh redirect"
    );
    Ok(())
}

#[test]
fn a_kept_token_that_is_refused_gets_one_fresh_exchange() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let issued = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&issued);
    let client = scripted(move |r| {
        if r.purpose == Purpose::TokenService {
            let n = count.fetch_add(1, Ordering::SeqCst);
            return Ok(token(&format!("tok{n}")));
        }
        // Only the second token is ever accepted; after that, nothing is.
        if r.header("authorization") == Some("Bearer tok1") {
            return Ok(answer(200).body(&manifest));
        }
        Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://registry.example/token", "r"),
        ))
    });
    let app = repo("registry.example/app")?;
    // First call: tok0 is refused, a second 401 after the exchange is final.
    let first = block_on(client.manifest(&app, digest, Step::Begins));
    assert!(
        matches!(first, Err(Outcome::NeedsLogin { .. })),
        "{first:?}"
    );
    // Second call: the kept tok0 is refused, one fresh exchange gets tok1.
    block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    assert_eq!(issued.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn a_registry_not_opted_in_is_never_asked() -> TestResult {
    let client = scripted(|_| Ok(answer(200)));
    let app = repo("unknown.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "latest"));
    assert!(
        matches!(outcome, Err(Outcome::NotAllowed { ref registry }) if registry == "unknown.example")
    );
    assert!(client.requests().is_empty());
    Ok(())
}

#[test]
fn the_ratelimit_remaining_header_is_reported() -> TestResult {
    let client = scripted(|_| {
        Ok(answer(200)
            .with(
                "docker-content-digest",
                &digest_text(&Sha256Digest::of(b"i")),
            )
            .with("ratelimit-remaining", "76;w=21600"))
    });
    let app = repo("alpine")?;
    block_on(client.resolve_tag(&app, "latest")).map_err(|o| o.to_string())?;
    assert_eq!(
        client.rate_limit_remaining(app.registry()).as_deref(),
        Some("76;w=21600")
    );
    Ok(())
}

// ---- image rules -----------------------------------------------------------------------------

#[test]
fn a_configuration_is_never_fetched_as_a_layer() -> TestResult {
    let config = Sha256Digest::of(b"{}");
    let layer = Sha256Digest::of(b"layer");
    let manifest = image_manifest(&config, &layer);
    let digest = Sha256Digest::of(&manifest);
    let client = scripted(move |_| Ok(answer(200).body(&manifest)));
    let app = repo("registry.example/app")?;
    block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    let before = client.requests().len();
    let outcome = block_on(client.blob(&app, config, 2, &mut VecSink::default()));
    assert!(
        matches!(outcome, Err(Outcome::WrongContent { verified: true, .. })),
        "{outcome:?}"
    );
    assert_eq!(client.requests().len(), before, "nothing was sent");
    // A manifest read elsewhere (a cache) counts too.
    let other = Sha256Digest::of(b"other config");
    let client = client_with_nothing();
    client.record_manifest(&parse_manifest(&image_manifest(&other, &layer))?);
    let outcome = block_on(client.blob(&app, other, 2, &mut VecSink::default()));
    assert!(matches!(
        outcome,
        Err(Outcome::WrongContent { verified: true, .. })
    ));
    assert!(client.requests().is_empty());
    Ok(())
}

fn client_with_nothing() -> Client<Scripted> {
    scripted(|_| Ok(answer(500)))
}

#[test]
fn a_verified_manifest_the_parser_refuses_is_final_for_the_digest() -> TestResult {
    let both = br#"{"manifests":[],"layers":[]}"#.to_vec();
    let digest = Sha256Digest::of(&both);
    let client = scripted(move |_| Ok(answer(200).body(&both)));
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.manifest(&app, digest, Step::Begins));
    assert!(
        matches!(outcome, Err(Outcome::WrongContent { verified: true, .. })),
        "{outcome:?}"
    );
    Ok(())
}

// ---- hostile answers -------------------------------------------------------------------------

#[test]
fn a_redirect_loop_stops_at_the_fourth_redirect() -> TestResult {
    let client = scripted(|r| Ok(answer(302).with("location", &r.url)));
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(
            outcome,
            Err(Outcome::Unexpected {
                why: "a fourth redirect",
                ..
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(client.requests().len(), 4);
    Ok(())
}

#[test]
fn redirects_to_unsafe_destinations_are_refused_unsent() -> TestResult {
    for (location, rule) in [
        ("http://cdn.example/x", "the URL is not HTTPS"),
        ("https://192.168.1.10/x", "the URL's host is an IP address"),
        ("https://[fe80::1]/x", "the URL's host is an IP address"),
        (
            "https://user:pw@cdn.example/x",
            "the URL carries user information",
        ),
        (
            "https://cdn.example:8443/x",
            "the URL is on a port other than 443",
        ),
    ] {
        let client = scripted(move |_| Ok(answer(301).with("location", location)));
        let app = repo("registry.example/app")?;
        let outcome =
            block_on(client.blob(&app, Sha256Digest::of(b"x"), 1, &mut VecSink::default()));
        assert!(
            matches!(&outcome, Err(Outcome::RefusedDestination { rule: r, .. }) if *r == rule),
            "{location}: {outcome:?}"
        );
        assert_eq!(client.requests().len(), 1, "{location}");
    }
    Ok(())
}

#[test]
fn unsafe_realms_are_refused_and_never_asked() -> TestResult {
    for (realm, rule) in [
        ("http://auth.example/token", "the URL is not HTTPS"),
        ("https://10.1.2.3/token", "the URL's host is an IP address"),
        (
            "https://u:p@auth.example/token",
            "the URL carries user information",
        ),
        (
            "https://auth.example:9000/token",
            "the URL is on a port other than 443",
        ),
        (
            "https://auth.example/token?scope=push",
            "a token realm may not carry a query",
        ),
        (
            "https://auth.example/token#f",
            "a token realm may not carry a fragment",
        ),
    ] {
        let client =
            scripted(move |_| Ok(answer(401).with("www-authenticate", &bearer(realm, "s"))));
        let app = repo("registry.example/app")?;
        let outcome = block_on(client.resolve_tag(&app, "v1"));
        assert!(
            matches!(&outcome, Err(Outcome::RefusedDestination { rule: r, .. }) if *r == rule),
            "{realm}: {outcome:?}"
        );
        assert!(
            client
                .requests()
                .iter()
                .all(|r| r.purpose != Purpose::TokenService)
        );
    }
    Ok(())
}

#[test]
fn a_token_service_may_not_redirect() -> TestResult {
    let client = scripted(|r| match r.purpose {
        Purpose::TokenService => Ok(answer(302).with("location", "https://elsewhere.example/t")),
        Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.example/token", "s"),
        )),
    });
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(matches!(
        outcome,
        Err(Outcome::RefusedDestination {
            rule: "a token service may not redirect",
            ..
        })
    ));
    assert!(
        client
            .requests()
            .iter()
            .all(|r| r.host != "elsewhere.example")
    );
    Ok(())
}

#[test]
fn tokens_that_could_break_a_header_are_refused() -> TestResult {
    for body in [
        "{\"token\":\"a\\r\\nX-Injected: 1\"}".to_owned(),
        r#"{"token":""}"#.to_owned(),
        r#"{"token":"tok en"}"#.to_owned(),
        format!(r#"{{"token":"{}"}}"#, "t".repeat(MAX_TOKEN_CHARS + 1)),
        "not json".to_owned(),
    ] {
        let client = scripted(move |r| match r.purpose {
            Purpose::TokenService => Ok(answer(200).body(body.as_bytes())),
            Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
                "www-authenticate",
                &bearer("https://auth.example/token", "s"),
            )),
        });
        let app = repo("registry.example/app")?;
        let outcome = block_on(client.resolve_tag(&app, "v1"));
        assert!(
            matches!(outcome, Err(Outcome::WrongContent { .. })),
            "{outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn each_limit_holds_one_byte_past_it() -> TestResult {
    // A manifest one byte too large, announced or not.
    let big = vec![b' '; MAX_MANIFEST_BYTES + 1];
    let digest = Sha256Digest::of(&big);
    for announce in [false, true] {
        let body = big.clone();
        let client = scripted(move |_| {
            let canned = answer(200).body(&body);
            Ok(if announce {
                canned.with("content-length", &body.len().to_string())
            } else {
                canned
            })
        });
        let app = repo("registry.example/app")?;
        let outcome = block_on(client.manifest(&app, digest, Step::Begins));
        assert!(matches!(
            outcome,
            Err(Outcome::WrongContent {
                verified: false,
                ..
            })
        ));
    }
    // A token response one byte too large.
    let padding = " ".repeat(MAX_TOKEN_RESPONSE_BYTES as usize - r#"{"token":"tok"}"#.len() + 1);
    let client = scripted(move |r| match r.purpose {
        Purpose::TokenService => {
            Ok(answer(200).body(format!(r#"{{"token":"tok"}}{padding}"#).as_bytes()))
        }
        Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.example/token", "s"),
        )),
    });
    let app = repo("registry.example/app")?;
    assert!(matches!(
        block_on(client.resolve_tag(&app, "v1")),
        Err(Outcome::WrongContent { .. })
    ));
    // A Location one byte too long.
    let location = format!("https://cdn.example/{}", "a".repeat(MAX_LOCATION_BYTES));
    let client = scripted(move |_| Ok(answer(302).with("location", &location)));
    assert!(matches!(
        block_on(client.resolve_tag(&app, "v1")),
        Err(Outcome::Unexpected {
            why: "a redirect without a usable Location",
            ..
        })
    ));
    // A layer and a configuration past their declared sizes.
    let client = scripted(|_| Ok(answer(200).body(b"123456")));
    assert!(matches!(
        block_on(client.blob(
            &app,
            Sha256Digest::of(b"123456"),
            5,
            &mut VecSink::default()
        )),
        Err(Outcome::WrongContent { .. })
    ));
    assert!(matches!(
        block_on(client.config(&app, Sha256Digest::of(b"123456"), 5)),
        Err(Outcome::WrongContent { .. })
    ));
    Ok(())
}

#[test]
fn a_digest_mismatch_is_refused_for_every_kind() -> TestResult {
    let client = scripted(|_| Ok(answer(200).body(b"not what was asked")));
    let app = repo("registry.example/app")?;
    let asked = Sha256Digest::of(b"what was asked");
    let mismatch = |outcome: &Outcome| matches!(outcome, Outcome::WrongContent { verified: false, why, .. } if why.contains("does not match"));
    assert!(
        block_on(client.manifest(&app, asked, Step::Begins))
            .err()
            .is_some_and(|o| mismatch(&o))
    );
    assert!(
        block_on(client.config(&app, asked, 100))
            .err()
            .is_some_and(|o| mismatch(&o))
    );
    assert!(
        block_on(client.blob(&app, asked, 100, &mut VecSink::default()))
            .err()
            .is_some_and(|o| mismatch(&o))
    );
    Ok(())
}

#[test]
fn a_content_encoding_is_refused() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let client =
        scripted(move |_| Ok(answer(200).with("content-encoding", "gzip").body(&manifest)));
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.manifest(&app, digest, Step::Begins));
    assert!(
        matches!(outcome, Err(Outcome::WrongContent { ref why, .. }) if why.contains("content encoding"))
    );
    Ok(())
}

#[test]
fn a_plain_text_429_is_rate_limited_with_or_without_retry_after() -> TestResult {
    for (header, expected) in [
        (Some("30"), Some(30)),
        (None, None),
        (Some("Wed, 21 Oct 2026 07:28:00 GMT"), None),
    ] {
        let client = scripted(move |_| {
            let canned = answer(429).body(b"Too Many Requests");
            Ok(match header {
                Some(value) => canned.with("retry-after", value),
                None => canned,
            })
        });
        let app = repo("alpine")?;
        let outcome = block_on(client.resolve_tag(&app, "latest"));
        assert_eq!(
            outcome.err(),
            Some(Outcome::RateLimited {
                host: "registry-1.docker.io".to_owned(),
                retry_after: expected,
                sent: true
            })
        );
    }
    Ok(())
}

#[test]
fn a_rate_limit_stops_new_images_then_everything() -> TestResult {
    let limited = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&limited);
    let client = scripted(move |_| {
        Ok(if flag.load(Ordering::SeqCst) {
            answer(429)
        } else {
            answer(404)
        })
    });
    let app = repo("registry.example/app")?;
    let other = repo("registry.example/other")?;
    let digest = Sha256Digest::of(b"x");
    // A 429 on a request that begins an image.
    limited.store(true, Ordering::SeqCst);
    assert!(matches!(
        block_on(client.resolve_tag(&app, "v1")),
        Err(Outcome::RateLimited { sent: true, .. })
    ));
    let sent = client.requests().len();
    // No new image begins there, in any repository.
    assert!(matches!(
        block_on(client.manifest(&other, digest, Step::Begins)),
        Err(Outcome::RateLimited { sent: false, .. })
    ));
    assert!(matches!(
        block_on(client.resolve_tag(&other, "v2")),
        Err(Outcome::RateLimited { sent: false, .. })
    ));
    assert_eq!(client.requests().len(), sent);
    // Images already begun continue.
    limited.store(false, Ordering::SeqCst);
    assert!(matches!(
        block_on(client.manifest(&app, digest, Step::Continues)),
        Err(Outcome::NotFound { .. })
    ));
    assert_eq!(client.requests().len(), sent + 1);
    // Another registry is untouched.
    let elsewhere = repo("quay.io/org/app")?;
    assert!(matches!(
        block_on(client.resolve_tag(&elsewhere, "v1")),
        Err(Outcome::NotFound { .. })
    ));
    // A 429 on a request that continues an image stops everything to that registry.
    limited.store(true, Ordering::SeqCst);
    assert!(matches!(
        block_on(client.config(&app, digest, 10)),
        Err(Outcome::RateLimited { sent: true, .. })
    ));
    let sent = client.requests().len();
    limited.store(false, Ordering::SeqCst);
    assert!(matches!(
        block_on(client.blob(&app, digest, 10, &mut VecSink::default())),
        Err(Outcome::RateLimited { sent: false, .. })
    ));
    assert!(matches!(
        block_on(client.manifest(&app, digest, Step::Continues)),
        Err(Outcome::RateLimited { sent: false, .. })
    ));
    assert_eq!(client.requests().len(), sent);
    Ok(())
}

#[test]
fn a_rate_limited_token_request_counts_for_its_step() -> TestResult {
    let client = scripted(|r| match r.purpose {
        Purpose::TokenService => Ok(answer(429).with("retry-after", "60")),
        Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.example/token", "s"),
        )),
    });
    let app = repo("registry.example/app")?;
    let digest = Sha256Digest::of(b"x");
    assert!(matches!(
        block_on(client.config(&app, digest, 10)),
        Err(Outcome::RateLimited {
            retry_after: Some(60),
            sent: true,
            ..
        })
    ));
    assert!(matches!(
        block_on(client.config(&app, digest, 10)),
        Err(Outcome::RateLimited {
            retry_after: Some(60),
            sent: false,
            ..
        })
    ));
    Ok(())
}

#[test]
fn transport_failures_are_outcomes() -> TestResult {
    let client = scripted(|r| {
        Err(TransportError::Refused {
            host: r.host.clone(),
            reason: "resolves to a private address",
        })
    });
    let app = repo("registry.example/app")?;
    assert!(matches!(
        block_on(client.resolve_tag(&app, "v1")),
        Err(Outcome::RefusedDestination {
            rule: "resolves to a private address",
            ..
        })
    ));
    let client = scripted(|r: &Request| {
        Err(TransportError::Unavailable {
            host: r.host.clone(),
            kind: "timed out",
        })
    });
    assert!(
        block_on(client.resolve_tag(&app, "v1"))
            .err()
            .is_some_and(|o| o.is_transient())
    );
    Ok(())
}

#[test]
fn the_clients_futures_are_send() -> TestResult {
    fn is_send<T: Send>(_: &T) {}
    let client = client_with_nothing();
    let app = repo("registry.example/app")?;
    let mut sink = VecSink::default();
    is_send(&client.resolve_tag(&app, "v1"));
    is_send(&client.manifest(&app, Sha256Digest::of(b"x"), Step::Begins));
    is_send(&client.config(&app, Sha256Digest::of(b"x"), 1));
    is_send(&client.blob(&app, Sha256Digest::of(b"x"), 1, &mut sink));
    Ok(())
}

// ---- found in review --------------------------------------------------------------------------

#[test]
fn a_tag_outside_the_grammar_is_refused_unsent() -> TestResult {
    let client = scripted(|_| Ok(answer(200)));
    let app = repo("registry.example/app")?;
    for tag in [
        "../../other/manifests/x",
        "x?y=1",
        "a b",
        "a\r\nb",
        "",
        "-x",
    ] {
        let outcome = block_on(client.resolve_tag(&app, tag));
        assert!(
            matches!(outcome, Err(Outcome::BadReference { .. })),
            "{tag:?}"
        );
    }
    assert!(client.requests().is_empty());
    Ok(())
}

#[test]
fn a_manifest_from_a_tag_is_parsed_and_its_configuration_recorded() -> TestResult {
    let config = Sha256Digest::of(b"{}");
    let manifest = image_manifest(&config, &Sha256Digest::of(b"layer"));
    let client = scripted(move |r| match r.method {
        Method::Head => Ok(answer(200)),
        Method::Get => Ok(answer(200).body(&manifest)),
    });
    let app = repo("registry.example/app")?;
    let resolved = block_on(client.resolve_tag(&app, "v1")).map_err(|o| o.to_string())?;
    assert!(matches!(
        resolved.manifest.map(|m| m.manifest),
        Some(Manifest::Image { .. })
    ));
    let before = client.requests().len();
    let outcome = block_on(client.blob(&app, config, 2, &mut VecSink::default()));
    assert!(matches!(
        outcome,
        Err(Outcome::WrongContent { verified: true, .. })
    ));
    assert_eq!(client.requests().len(), before);
    // One the parser refuses is not handed on, but its digest is.
    let both = br#"{"manifests":[],"layers":[]}"#.to_vec();
    let digest = Sha256Digest::of(&both);
    let client = scripted(move |r| match r.method {
        Method::Head => Ok(answer(200)),
        Method::Get => Ok(answer(200).body(&both)),
    });
    let resolved = block_on(client.resolve_tag(&app, "v1")).map_err(|o| o.to_string())?;
    assert_eq!(resolved.digest, digest);
    assert!(resolved.manifest.is_none());
    // The digest still came from the GET.
    assert_eq!(resolved.operation, Operation::GetManifest);
    Ok(())
}

#[test]
fn a_refused_fresh_token_is_not_kept() -> TestResult {
    let exchanges = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&exchanges);
    let client = scripted(move |r| {
        if r.purpose == Purpose::TokenService {
            count.fetch_add(1, Ordering::SeqCst);
            return Ok(token("tok"));
        }
        Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://registry.example/token", "r"),
        ))
    });
    let app = repo("registry.example/app")?;
    for _ in 0..2 {
        let outcome = block_on(client.resolve_tag(&app, "v1"));
        assert!(matches!(outcome, Err(Outcome::NeedsLogin { .. })));
    }
    // Each call: a 401 without a token, one exchange, a 401 with it. Never the refused token
    // first.
    assert_eq!(exchanges.load(Ordering::SeqCst), 2);
    let with_token = client
        .requests()
        .iter()
        .filter(|r| r.header("authorization").is_some())
        .count();
    assert_eq!(with_token, 2);
    Ok(())
}

#[test]
fn a_declared_size_over_the_cap_is_refused_unsent() -> TestResult {
    let client = scripted(|_| Ok(answer(200)));
    let app = repo("registry.example/app")?;
    let digest = Sha256Digest::of(b"x");
    assert!(matches!(
        block_on(client.blob(&app, digest, MAX_LAYER_BYTES + 1, &mut VecSink::default())),
        Err(Outcome::WrongContent { verified: true, .. })
    ));
    assert!(matches!(
        block_on(client.config(&app, digest, MAX_CONFIG_BYTES + 1)),
        Err(Outcome::WrongContent { verified: true, .. })
    ));
    assert!(client.requests().is_empty());
    Ok(())
}

#[test]
fn an_empty_or_null_token_falls_back_to_access_token() -> TestResult {
    for body in [
        r#"{"token":"","access_token":"tok"}"#,
        r#"{"token":null,"access_token":"tok"}"#,
    ] {
        let manifest = index();
        let digest = Sha256Digest::of(&manifest);
        let client = scripted(move |r| match r.purpose {
            Purpose::TokenService => Ok(answer(200).body(body.as_bytes())),
            Purpose::Registry | Purpose::Redirect
                if r.header("authorization") == Some("Bearer tok") =>
            {
                Ok(answer(200).body(&manifest))
            }
            Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
                "www-authenticate",
                &bearer("https://ghcr.io/token", "ghcr.io"),
            )),
        });
        let app = repo("ghcr.io/org/app")?;
        block_on(client.manifest(&app, digest, Step::Begins)).map_err(|o| o.to_string())?;
    }
    Ok(())
}

#[test]
fn error_bodies_get_room_beyond_a_small_limit() -> TestResult {
    let error = br#"{"errors":[{"code":"BLOB_UNKNOWN","message":"blob unknown to registry, padded to be longer than the blob"}]}"#.to_vec();
    let length = error.len().to_string();
    let client = scripted(move |_| Ok(answer(404).with("content-length", &length).body(&error)));
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.config(&app, Sha256Digest::of(b"x"), 20));
    assert!(
        matches!(&outcome, Err(Outcome::NotFound { code: Some(c), .. }) if c == "BLOB_UNKNOWN"),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn a_redirect_within_the_registry_may_still_ask_for_a_token() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let client = scripted(move |r| {
        if r.purpose == Purpose::TokenService {
            return Ok(token("tok"));
        }
        if r.url.contains("/old/") {
            return Ok(answer(301).with("location", "/v2/new/manifests/x"));
        }
        if r.header("authorization") == Some("Bearer tok") {
            return Ok(answer(200).body(&manifest));
        }
        Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://registry.example/token", "r"),
        ))
    });
    let old = repo("registry.example/old")?;
    block_on(client.manifest(&old, digest, Step::Begins)).map_err(|o| o.to_string())?;
    Ok(())
}

// ---- further cases -------------------------------------------------------------------------

/// A client whose transport calls `hook` with the client itself before answering, so a test can
/// change its state while a request is in flight, as a concurrent request would.
fn hooked(
    handler: impl Fn(&Request) -> Result<Canned, TransportError> + Send + Sync + 'static,
    hook: impl Fn(&Client<Scripted>, &Request) + Send + Sync + 'static,
) -> Arc<Client<Scripted>> {
    let slot: Arc<Mutex<std::sync::Weak<Client<Scripted>>>> =
        Arc::new(Mutex::new(std::sync::Weak::new()));
    let seen = Arc::clone(&slot);
    let client = Arc::new(scripted(move |r| {
        let weak = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(client) = weak.upgrade() {
            hook(&client, r);
        }
        handler(r)
    }));
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(&client);
    client
}

#[test]
fn a_digest_named_as_a_configuration_mid_flight_is_not_handed_on() -> TestResult {
    let config_bytes = b"{}".to_vec();
    let config = Sha256Digest::of(&config_bytes);
    let manifest = image_manifest(&config, &Sha256Digest::of(b"layer"));
    let parsed = parse_manifest(&manifest)?;
    let parsed = Arc::new(Mutex::new(Some(parsed)));
    let client = hooked(
        move |_| Ok(answer(200).body(&config_bytes)),
        move |client, _| {
            // Another request reads a manifest naming this digest as its configuration.
            if let Some(m) = parsed.lock().unwrap_or_else(PoisonError::into_inner).take() {
                client.record_manifest(&m);
            }
        },
    );
    let app = repo("registry.example/app")?;
    let mut sink = VecSink::default();
    let outcome = block_on(client.blob(&app, config, 2, &mut sink));
    assert!(
        matches!(outcome, Err(Outcome::WrongContent { verified: true, .. })),
        "{outcome:?}"
    );
    assert!(sink.0.is_empty(), "no configuration byte reached the sink");
    Ok(())
}

#[test]
fn a_rate_limit_set_mid_flight_stops_the_next_hop() -> TestResult {
    let app = repo("registry.example/app")?;
    // The redirect case: the hop after the limit is never sent.
    let client = hooked(
        |r| {
            Ok(if r.url.ends_with("/manifests/v1") {
                answer(307).with("location", "/v2/app/manifests/v2")
            } else {
                answer(200).with(
                    "docker-content-digest",
                    &digest_text(&Sha256Digest::of(b"m")),
                )
            })
        },
        |client, r| {
            if r.url.ends_with("/manifests/v1") {
                client
                    .lock()
                    .limits
                    .insert(r.registry.clone(), Limit::Stopped(None));
            }
        },
    );
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(outcome, Err(Outcome::RateLimited { sent: false, .. })),
        "{outcome:?}"
    );
    assert_eq!(client.requests().len(), 1, "the redirect hop was not sent");
    // The token case: a limit set while the 401 is answered stops the exchange.
    let client = hooked(
        |_| {
            Ok(answer(401).with(
                "www-authenticate",
                &bearer("https://auth.example/token", "s"),
            ))
        },
        |client, r| {
            client
                .lock()
                .limits
                .insert(r.registry.clone(), Limit::Stopped(None));
        },
    );
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(outcome, Err(Outcome::RateLimited { sent: false, .. })),
        "{outcome:?}"
    );
    assert!(
        client
            .requests()
            .iter()
            .all(|r| r.purpose != Purpose::TokenService)
    );
    Ok(())
}

#[test]
fn a_429_announcing_a_large_body_is_still_a_rate_limit() -> TestResult {
    let client = scripted(|_| {
        Ok(answer(429)
            .with("content-length", "99999")
            .with("retry-after", "7")
            .body(&vec![b'x'; 20_000]))
    });
    let app = repo("registry.example/app")?;
    let digest = Sha256Digest::of(b"x");
    assert!(matches!(
        block_on(client.config(&app, digest, 10)),
        Err(Outcome::RateLimited {
            retry_after: Some(7),
            sent: true,
            ..
        })
    ));
    assert!(matches!(
        block_on(client.blob(&app, digest, 10, &mut VecSink::default())),
        Err(Outcome::RateLimited { sent: false, .. })
    ));
    assert_eq!(client.requests().len(), 1);
    Ok(())
}

#[test]
fn any_declared_content_encoding_is_refused() -> TestResult {
    let layer = b"layer".to_vec();
    let digest = Sha256Digest::of(&layer);
    for encodings in [vec!["identity"], vec!["identity", "gzip"], vec![""]] {
        let body = layer.clone();
        let client = scripted(move |_| {
            let mut canned = answer(200).body(&body);
            for e in &encodings {
                canned = canned.with("content-encoding", e);
            }
            Ok(canned)
        });
        let app = repo("registry.example/app")?;
        let mut sink = VecSink::default();
        let outcome = block_on(client.blob(&app, digest, 5, &mut sink));
        assert!(
            matches!(outcome, Err(Outcome::WrongContent { .. })),
            "{outcome:?}"
        );
        assert!(sink.0.is_empty());
    }
    Ok(())
}

/// A sink that, on its first write, has another request read a manifest naming the digest
/// being written as a configuration.
struct RacingSink {
    client: Arc<Client<Scripted>>,
    manifest: Option<Manifest>,
    written: Vec<u8>,
}

impl Sink for RacingSink {
    fn write(&mut self, chunk: Vec<u8>) -> impl Future<Output = Result<(), ()>> + Send {
        self.written.extend(chunk);
        if let Some(manifest) = self.manifest.take() {
            self.client.record_manifest(&manifest);
        }
        async { Ok(()) }
    }
}

#[test]
fn no_chunk_reaches_the_sink_once_the_digest_is_a_configuration() -> TestResult {
    // Twenty bytes: three chunks of the scripted body.
    let config_bytes = br#"{"config":{"a":"bc"}}"#.to_vec();
    let config = Sha256Digest::of(&config_bytes);
    let manifest = parse_manifest(&image_manifest(&config, &Sha256Digest::of(b"layer")))?;
    let body = config_bytes.clone();
    let client = Arc::new(scripted(move |_| Ok(answer(200).body(&body))));
    let app = repo("registry.example/app")?;
    let mut sink = RacingSink {
        client: Arc::clone(&client),
        manifest: Some(manifest),
        written: Vec::new(),
    };
    let outcome = block_on(client.blob(&app, config, config_bytes.len() as u64, &mut sink));
    assert!(
        matches!(outcome, Err(Outcome::WrongContent { verified: true, .. })),
        "{outcome:?}"
    );
    assert_eq!(
        sink.written.len(),
        7,
        "only the chunk written before the race"
    );
    Ok(())
}

#[test]
fn no_hop_is_sent_once_the_digest_is_a_configuration() -> TestResult {
    let config = Sha256Digest::of(b"{}");
    let manifest = parse_manifest(&image_manifest(&config, &Sha256Digest::of(b"layer")))?;
    let manifest = Arc::new(Mutex::new(Some(manifest)));
    let client = hooked(
        |r| {
            Ok(if r.purpose == Purpose::Registry {
                answer(307).with("location", "https://cdn.example/blob?sig=1")
            } else {
                answer(200).body(b"{}")
            })
        },
        move |client, _| {
            if let Some(m) = manifest
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                client.record_manifest(&m);
            }
        },
    );
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.blob(&app, config, 2, &mut VecSink::default()));
    assert!(
        matches!(outcome, Err(Outcome::WrongContent { verified: true, .. })),
        "{outcome:?}"
    );
    assert_eq!(client.requests().len(), 1, "the redirect hop was not sent");
    Ok(())
}

#[test]
fn a_token_response_declaring_an_encoding_is_refused() -> TestResult {
    let client = scripted(|r| match r.purpose {
        Purpose::TokenService => Ok(token("tok").with("content-encoding", "identity")),
        Purpose::Registry | Purpose::Redirect => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.example/token", "s"),
        )),
    });
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(outcome, Err(Outcome::WrongContent { .. })),
        "{outcome:?}"
    );
    assert!(
        client
            .requests()
            .iter()
            .all(|r| r.header("authorization").is_none())
    );
    Ok(())
}

#[test]
fn a_401_after_a_chain_that_left_the_registry_is_the_targets() -> TestResult {
    let exchanged = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&exchanged);
    let client = scripted(move |r| {
        if r.purpose == Purpose::TokenService {
            count.fetch_add(1, Ordering::SeqCst);
            return Ok(token("tok"));
        }
        if r.host == "cdn.example" {
            return Ok(answer(302).with("location", "https://registry.example/v2/app/blobs/back"));
        }
        if r.url.ends_with("/back") {
            return Ok(answer(401).with(
                "www-authenticate",
                &bearer("https://registry.example/token", "r"),
            ));
        }
        Ok(answer(307).with("location", "https://cdn.example/x"))
    });
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.blob(&app, Sha256Digest::of(b"x"), 1, &mut VecSink::default()));
    assert!(
        matches!(&outcome, Err(o) if o.is_transient()),
        "{outcome:?}"
    );
    assert_eq!(
        exchanged.load(Ordering::SeqCst),
        0,
        "no token exchange for a redirect target"
    );
    let back = client
        .requests()
        .last()
        .map(|r| r.header("authorization").is_none());
    assert_eq!(back, Some(true));
    Ok(())
}

#[test]
fn a_challenge_without_a_service_gets_no_token_request() -> TestResult {
    let client = scripted(|_| {
        Ok(answer(401).with(
            "www-authenticate",
            r#"Bearer realm="https://auth.example/token""#,
        ))
    });
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(
            outcome,
            Err(Outcome::NeedsLogin {
                why: "its Bearer challenge names no service",
                ..
            })
        ),
        "{outcome:?}"
    );
    assert!(
        client
            .requests()
            .iter()
            .all(|r| r.purpose != Purpose::TokenService)
    );
    Ok(())
}

// ---- properties over generated answers --------------------------------------------------------

/// xorshift64*: enough to generate scripts reproducibly, without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Generated answers: redirects among the registries' hosts and storage hosts, challenges,
/// tokens, rate limits and failures.
fn random_answer(rng: &mut Rng, r: &Request) -> Canned {
    const HOSTS: [&str; 5] = [
        "registry.example",
        "other.example",
        "cdn-a.example",
        "cdn-b.example",
        "unopted.example",
    ];
    if r.purpose == Purpose::TokenService {
        return match rng.below(10) {
            0 => answer(429),
            1 => answer(401),
            2 => answer(307).with("location", "https://cdn-a.example/t"),
            _ => token("tok"),
        };
    }
    match rng.below(20) {
        0..=5 => answer(200)
            .with(
                "docker-content-digest",
                &digest_text(&Sha256Digest::of(b"m")),
            )
            .body(b"m"),
        6..=8 => answer(401).with(
            "www-authenticate",
            &bearer(
                [
                    "https://auth.example/token",
                    "https://registry.example/token",
                ][rng.below(2) as usize],
                "s",
            ),
        ),
        9..=13 => {
            let host = HOSTS[rng.below(HOSTS.len() as u64) as usize];
            answer([301, 302, 303, 307, 308][rng.below(5) as usize])
                .with("location", &format!("https://{host}/p{}", rng.below(100)))
        }
        14 => answer(403),
        15 => answer(404),
        16 | 17 => answer(429),
        18 => answer(503),
        _ => answer(401).with("www-authenticate", r#"Basic realm="r""#),
    }
}

#[test]
fn properties_hold_over_generated_answers() -> TestResult {
    let registries = [
        repo("registry.example/app")?,
        repo("other.example/team/app")?,
        repo("unopted.example/app")?,
    ];
    let allowed = [
        repo("registry.example/x")?.registry().clone(),
        repo("other.example/x")?.registry().clone(),
    ];
    for seed in 1..=400u64 {
        let rng = Arc::new(Mutex::new(
            Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
        ));
        let script = Arc::clone(&rng);
        let client = scripted(move |r| {
            Ok(random_answer(
                &mut script.lock().unwrap_or_else(PoisonError::into_inner),
                r,
            ))
        });
        // What the client must have learned about each registry's rate limit.
        let mut stopped: HashMap<Registry, bool> = HashMap::new();
        let mut no_new: HashMap<Registry, bool> = HashMap::new();
        for _ in 0..12 {
            let (pick, op) = {
                let mut rng = rng.lock().unwrap_or_else(PoisonError::into_inner);
                (rng.below(3) as usize, rng.below(4))
            };
            let repository = &registries[pick];
            let registry = repository.registry();
            let step = if op <= 1 {
                Step::Begins
            } else {
                Step::Continues
            };
            let before = client.requests().len();
            let digest = Sha256Digest::of(b"m");
            let outcome = match op {
                0 => block_on(client.resolve_tag(repository, "v1")).map(|_| ()),
                1 => block_on(client.manifest(repository, digest, Step::Begins)).map(|_| ()),
                2 => block_on(client.config(repository, digest, 10)).map(|_| ()),
                _ => block_on(client.blob(repository, digest, 10, &mut VecSink::default()))
                    .map(|_| ()),
            };
            let sent = &client.requests()[before..];
            // No request to a registry that is not allowed.
            for r in sent {
                assert!(allowed.contains(&r.registry), "seed {seed}");
            }
            if !allowed.contains(registry) {
                assert!(sent.is_empty(), "seed {seed}");
            }
            // The bearer token goes only to the registry's own host, never to a token service
            // or a redirect target; without credentials nothing else carries Authorization.
            for r in sent {
                if r.header("authorization").is_some() {
                    assert_eq!(r.host, r.registry.api_host(), "seed {seed}");
                    assert_ne!(r.purpose, Purpose::TokenService, "seed {seed}");
                    assert_eq!(r.header("authorization"), Some("Bearer tok"), "seed {seed}");
                }
            }
            // After a 429, nothing that begins an image is sent there; after a 429 on a
            // request that continued one, nothing at all.
            let is_stopped = stopped.get(registry).copied().unwrap_or(false);
            let is_no_new = no_new.get(registry).copied().unwrap_or(false);
            if is_stopped || (is_no_new && step == Step::Begins) {
                assert!(sent.is_empty(), "seed {seed}: sent after a rate limit");
                assert!(
                    matches!(outcome, Err(Outcome::RateLimited { sent: false, .. })),
                    "seed {seed}"
                );
            }
            if let Err(Outcome::RateLimited { sent: true, .. }) = outcome {
                match step {
                    Step::Begins => no_new.insert(registry.clone(), true),
                    Step::Continues => stopped.insert(registry.clone(), true),
                };
            }
            // At most three redirects per request: never more than 4 hops plus a token
            // exchange and a retry per call.
            assert!(sent.len() <= 9, "seed {seed}: {} requests", sent.len());
        }
    }
    Ok(())
}

// ---- credentials -----------------------------------------------------------------

fn credentials(json: &str) -> Result<Credentials, String> {
    let allowed = ALLOWED
        .iter()
        .filter_map(|r| Registry::named(r).ok())
        .collect();
    Credentials::parse(json.as_bytes(), &allowed).map_err(|e| e.0)
}

/// "u:s3cret"
const BASIC: &str = "Basic dTpzM2NyZXQ=";

#[test]
fn a_credential_reaches_only_the_token_service_never_the_registry_or_a_redirect() -> TestResult {
    let layer = b"hello".to_vec();
    let digest = Sha256Digest::of(&layer);
    let body = layer.clone();
    let client = scripted(move |r| match r.host.as_str() {
        "auth.docker.io" if r.header("authorization") == Some(BASIC) => Ok(token("tok")),
        "auth.docker.io" => Ok(answer(401)),
        "registry-1.docker.io" if r.header("authorization") == Some("Bearer tok") => {
            Ok(answer(307).with("location", "https://production.cloudflare.docker.com/blob"))
        }
        "registry-1.docker.io" => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.docker.io/token", "registry.docker.io"),
        )),
        "production.cloudflare.docker.com" => Ok(answer(200).body(&body)),
        _ => Ok(answer(500)),
    })
    .with_credentials(credentials(
        r#"{"docker.io": {"username": "u", "secret": "s3cret"}}"#,
    )?);
    let app = repo("me/app:1")?;
    let mut sink = VecSink::default();
    block_on(client.blob(&app, digest, 5, &mut sink)).map_err(|o| o.to_string())?;
    assert_eq!(sink.0, layer);
    let requests = client.requests();
    let hosts: Vec<&str> = requests.iter().map(|r| r.host.as_str()).collect();
    assert_eq!(
        hosts,
        [
            "registry-1.docker.io",
            "auth.docker.io",
            "registry-1.docker.io",
            "production.cloudflare.docker.com"
        ]
    );
    for request in &requests {
        let basic = request
            .header("authorization")
            .is_some_and(|a| a.starts_with("Basic"));
        assert_eq!(
            basic,
            request.purpose == Purpose::TokenService,
            "{request:?}"
        );
    }
    // Nothing shows the secret: not a request's Debug, which names its headers only.
    assert!(requests.iter().all(|r| !format!("{r:?}").contains("dTpz")));
    Ok(())
}

#[test]
fn a_token_service_on_another_host_gets_an_anonymous_exchange_and_the_outcome_says_why()
-> TestResult {
    let client = scripted(|r| match r.host.as_str() {
        "auth.elsewhere.example" => Ok(answer(401)),
        _ => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.elsewhere.example/token", "registry.example"),
        )),
    })
    .with_credentials(credentials(
        r#"{"registry.example": {"username": "u", "secret": "s3cret",
                                 "token_host": "auth.registry.example"}}"#,
    )?);
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    let Err(outcome @ Outcome::NeedsLogin { .. }) = outcome else {
        return Err(format!("{outcome:?}"));
    };
    assert_eq!(
        outcome.to_string(),
        "auth.elsewhere.example needs a login: its token service refused; its credential was \
         not sent to the token service auth.elsewhere.example, which is neither the \
         registry's host nor its token_host in the credentials file"
    );
    assert!(
        client
            .requests()
            .iter()
            .all(|r| r.header("authorization").is_none())
    );
    Ok(())
}

#[test]
fn an_anonymous_token_the_registry_refuses_says_the_credential_was_withheld() -> TestResult {
    let client = scripted(|r| match r.host.as_str() {
        "auth.elsewhere.example" => Ok(token("anon")),
        _ => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.elsewhere.example/token", "registry.example"),
        )),
    })
    .with_credentials(credentials(
        r#"{"registry.example": {"username": "u", "secret": "s3cret"}}"#,
    )?);
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(
            &outcome,
            Err(Outcome::NeedsLogin {
                why: "it refused the token its token service issued",
                withheld: Some(host),
                ..
            }) if host == "auth.elsewhere.example"
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn the_files_token_host_gets_the_credential_and_a_refusal_says_so() -> TestResult {
    let client = scripted(|r| match r.host.as_str() {
        "auth.registry.example" => {
            assert_eq!(r.header("authorization"), Some(BASIC));
            Ok(answer(401))
        }
        _ => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.registry.example/token", "registry.example"),
        )),
    })
    .with_credentials(credentials(
        r#"{"registry.example": {"username": "u", "secret": "s3cret",
                                 "token_host": "auth.registry.example"}}"#,
    )?);
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(
            outcome,
            Err(Outcome::NeedsLogin {
                why: "its token service refused the credential",
                withheld: None,
                ..
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(client.requests().len(), 2);
    Ok(())
}

#[test]
fn a_basic_challenge_gets_no_credential() -> TestResult {
    let client =
        scripted(|_| Ok(answer(401).with("www-authenticate", r#"Basic realm="registry""#)))
            .with_credentials(credentials(
                r#"{"registry.example": {"username": "u", "secret": "s3cret"}}"#,
            )?);
    let app = repo("registry.example/app")?;
    let outcome = block_on(client.resolve_tag(&app, "v1"));
    assert!(
        matches!(outcome, Err(Outcome::NeedsLogin { .. })),
        "{outcome:?}"
    );
    let requests = client.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("authorization"), None);
    Ok(())
}

#[test]
fn a_kept_anonymous_token_refused_later_still_says_the_credential_was_withheld() -> TestResult {
    let manifest = index();
    let digest = Sha256Digest::of(&manifest);
    let header = digest_text(&digest);
    let client = scripted(move |r| match (r.host.as_str(), r.method) {
        ("auth.elsewhere.example", _) => Ok(token("anon")),
        (_, _) if r.header("authorization") != Some("Bearer anon") => Ok(answer(401).with(
            "www-authenticate",
            &bearer("https://auth.elsewhere.example/token", "registry.example"),
        )),
        (_, Method::Head) => Ok(answer(200)
            .with("docker-content-digest", &header)
            .with("content-length", "100")),
        (_, Method::Get) => Ok(answer(403)),
    })
    .with_credentials(credentials(
        r#"{"registry.example": {"username": "u", "secret": "s3cret"}}"#,
    )?);
    let app = repo("registry.example/app")?;
    let resolved = block_on(client.resolve_tag(&app, "v1")).map_err(|o| o.to_string())?;
    // The kept token serves the manifest request, which the registry refuses.
    let outcome = block_on(client.manifest(&app, resolved.digest, Step::Begins));
    assert!(
        matches!(
            &outcome,
            Err(Outcome::NeedsLogin {
                why: "it answered 403",
                withheld: Some(host),
                ..
            }) if host == "auth.elsewhere.example"
        ),
        "{outcome:?}"
    );
    let exchanges = client
        .requests()
        .iter()
        .filter(|r| r.purpose == Purpose::TokenService)
        .count();
    assert_eq!(exchanges, 1, "the kept token was used");
    Ok(())
}
