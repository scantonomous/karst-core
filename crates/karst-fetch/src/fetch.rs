//! The egress-checked HTTP GET: every request is to a destination on the
//! command's [`Allowlist`], or one a [`Grant`] admits, over the one hardened connector.
//! Redirects are never followed, and no error carries a URL's path or query.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use aws_smithy_async::rt::sleep::{SharedAsyncSleep, TokioSleep};
use aws_smithy_http_client::Connector;
use aws_smithy_http_client::proxy::ProxyConfig;
use aws_smithy_http_client::tls::{self, rustls_provider::CryptoMode};
use aws_smithy_runtime_api::client::dns::{ResolveDns, SharedDnsResolver};
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorSettings, SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::HttpRequest;
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_types::byte_stream::ByteStream;
use tokio::sync::mpsc;

use crate::egress::{Allowlist, Destination, Grant, grant_destination, normalize};

/// What a download produced. The content went to the sink, which verifies it (the blob cache
/// hashes what it writes), so it is hashed once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fetched {
    pub bytes: u64,
}

/// A download that failed. Each variant names the host at most, never the URL's path or query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// Not an absolute http(s) URL.
    BadUrl,
    /// The URL is neither on the allowlist nor fits what its grant allows.
    NotGranted { host: String, reason: &'static str },
    /// A non-2xx, non-3xx answer.
    Status { host: String, status: u16 },
    /// A redirect, which is never followed: the caller decides whether to grant its target.
    Redirect {
        host: String,
        status: u16,
        /// The `Location` header's host; `None` for a relative or missing location.
        location_host: Option<String>,
    },
    /// More than the caller's limit arrived, or was announced.
    TooLarge { host: String, max_bytes: u64 },
    /// The request could not be sent or the connection failed.
    Transport { host: String, kind: &'static str },
    /// The response body broke off.
    Body { host: String },
    /// The sink stopped taking the content.
    Write { host: String },
}

impl FetchError {
    /// A short code for the call log.
    pub fn code(&self) -> String {
        match self {
            Self::BadUrl => "BadUrl".to_owned(),
            Self::NotGranted { .. } => "NotGranted".to_owned(),
            Self::Status { status, .. } => format!("HTTP{status}"),
            Self::Redirect { .. } => "Redirect".to_owned(),
            Self::TooLarge { .. } => "TooLarge".to_owned(),
            Self::Transport { kind, .. } => match *kind {
                TIMED_OUT => "Timeout".to_owned(),
                CONNECTION_FAILED => "ConnectionFailed".to_owned(),
                _ => "SendFailed".to_owned(),
            },
            Self::Body { .. } => "BodyBroken".to_owned(),
            Self::Write { .. } => "WriteFailed".to_owned(),
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadUrl => f.write_str("the download URL is not an absolute http(s) URL"),
            Self::NotGranted { host, reason } => {
                write!(f, "refused to download from {host}: {reason}")
            }
            Self::Status { host, status } => write!(f, "{host} answered HTTP {status}"),
            Self::Redirect {
                host,
                status,
                location_host,
            } => write!(
                f,
                "{host} redirected (HTTP {status}) to {}; redirects are not followed",
                location_host.as_deref().unwrap_or("a relative location")
            ),
            Self::TooLarge { host, max_bytes } => {
                write!(
                    f,
                    "the download from {host} is larger than {max_bytes} bytes"
                )
            }
            Self::Transport { host, kind } => write!(f, "downloading from {host}: {kind}"),
            Self::Body { host } => write!(f, "the download from {host} broke off"),
            Self::Write { host } => write!(f, "storing the download from {host} stopped"),
        }
    }
}

impl std::error::Error for FetchError {}

pub const TIMED_OUT: &str = "timed out";
const CONNECTION_FAILED: &str = "connection failed";

/// A failed request as an error: the public-address resolver's refusal is a grant refusal
/// ([`crate::resolver::NOT_PUBLIC`]), anything else a transport failure.
fn connector_error(host: &str, error: &ConnectorError) -> FetchError {
    if crate::resolver::caused_by_not_public(error) {
        FetchError::NotGranted {
            host: host.to_owned(),
            reason: crate::resolver::NOT_PUBLIC,
        }
    } else {
        FetchError::Transport {
            host: host.to_owned(),
            kind: transport_kind(error),
        }
    }
}

fn transport_kind(error: &ConnectorError) -> &'static str {
    if error.is_timeout() {
        TIMED_OUT
    } else if error.is_io() {
        CONNECTION_FAILED
    } else {
        "the request could not be sent"
    }
}

/// The one place download connectors are built: rustls with ring, proxies disabled (the SDK's
/// default client honours `HTTP(S)_PROXY`, a host the allowlist never sees), and connect and
/// read timeouts on tokio's timer. The read timeout covers the wait for a response; the
/// [`Fetcher`] bounds the body with its own idle limit.
pub fn hardened_connector() -> SharedHttpConnector {
    hardened(None::<SharedDnsResolver>)
}

/// As [`hardened_connector`], resolving names with `resolver`.
pub fn hardened_connector_with_resolver<R>(resolver: R) -> SharedHttpConnector
where
    R: ResolveDns + Clone + 'static,
{
    hardened(Some(resolver))
}

fn hardened<R>(resolver: Option<R>) -> SharedHttpConnector
where
    R: ResolveDns + Clone + 'static,
{
    let mut builder = Connector::builder()
        .tls_provider(tls::Provider::Rustls(CryptoMode::Ring))
        .proxy_config(ProxyConfig::disabled());
    builder.set_connector_settings(Some(
        HttpConnectorSettings::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .build(),
    ));
    builder.set_sleep_impl(Some(SharedAsyncSleep::new(TokioSleep::new())));
    SharedHttpConnector::new(match resolver {
        Some(resolver) => builder.build_with_resolver(resolver),
        None => builder.build(),
    })
}

/// How long a listed download may take: a silence of at most `idle` (before the server answers,
/// or between two chunks), and `deadline` for the whole of it, so a server that trickles a byte
/// at a time can't hold it forever either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    pub idle: Duration,
    pub deadline: Duration,
}

/// The least a listed download's deadline allows, however small its cap.
pub const LISTED_DEADLINE_FLOOR: Duration = Duration::from_secs(120);

impl Timing {
    /// `idle`, and a deadline of [`LISTED_DEADLINE_FLOOR`] plus a second per MiB of `max_bytes`:
    /// a download at its cap must average at least 1 MiB/s. (A download well under its cap may
    /// go slower.)
    pub fn for_cap(max_bytes: u64, idle: Duration) -> Self {
        Self {
            idle,
            deadline: LISTED_DEADLINE_FLOOR + Duration::from_secs(max_bytes >> 20),
        }
    }
}

/// A response body, chunk by chunk: the body of a real response, or a test's.
pub(crate) trait Chunks {
    /// The next chunk; `None` at the end; `Err` when the body broke off.
    async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, ()>>;
}

impl Chunks for ByteStream {
    async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, ()>> {
        self.next()
            .await
            .map(|chunk| chunk.map(|bytes| bytes.to_vec()).map_err(|_| ()))
    }
}

/// `work` within `timing`'s deadline, if there is one.
pub(crate) async fn within<T>(
    timing: Option<Timing>,
    host: &str,
    work: impl std::future::Future<Output = Result<T, FetchError>>,
) -> Result<T, FetchError> {
    match timing {
        Some(timing) => tokio::time::timeout(timing.deadline, work)
            .await
            .map_err(|_| FetchError::Transport {
                host: host.to_owned(),
                kind: TIMED_OUT,
            })?,
        None => work.await,
    }
}

/// Sends `body`'s chunks to `sink`, failing past `max_bytes`, or after `idle` with no chunk.
/// Returns the bytes sent.
pub(crate) async fn pump(
    body: &mut impl Chunks,
    idle: Option<Duration>,
    max_bytes: u64,
    host: &str,
    sink: &mpsc::Sender<Vec<u8>>,
) -> Result<u64, FetchError> {
    let mut total: u64 = 0;
    loop {
        let next = match idle {
            Some(idle) => tokio::time::timeout(idle, body.next_chunk())
                .await
                .map_err(|_| FetchError::Transport {
                    host: host.to_owned(),
                    kind: TIMED_OUT,
                })?,
            None => body.next_chunk().await,
        };
        let Some(chunk) = next else {
            return Ok(total);
        };
        let chunk = chunk.map_err(|()| FetchError::Body {
            host: host.to_owned(),
        })?;
        total = total.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if total > max_bytes {
            return Err(FetchError::TooLarge {
                host: host.to_owned(),
                max_bytes,
            });
        }
        if chunk.is_empty() {
            continue;
        }
        sink.send(chunk).await.map_err(|_| FetchError::Write {
            host: host.to_owned(),
        })?;
    }
}

/// An egress-checked HTTP GET for artifact downloads. A request is allowed if the command's
/// allowlist allows it, or if its grant does (see [`Grant`]). Redirects are never
/// followed: each hop is the caller's to grant again.
#[derive(Debug)]
pub struct Fetcher {
    connector: SharedHttpConnector,
    allowlist: Allowlist,
    /// Every host granted so far in this run.
    granted: Mutex<BTreeSet<String>>,
}

impl Fetcher {
    pub fn new(connector: SharedHttpConnector, allowlist: Allowlist) -> Self {
        Self {
            connector,
            allowlist,
            granted: Mutex::new(BTreeSet::new()),
        }
    }

    /// The hosts granted so far, sorted.
    pub fn granted_hosts(&self) -> Vec<String> {
        self.granted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Checks `uri` against the allowlist, then against `grant` if there is one; a granted host
    /// is recorded.
    fn authorize(&self, uri: &http::Uri, grant: Option<&dyn Grant>) -> Result<(), FetchError> {
        let destination = Destination::of(uri).ok_or(FetchError::BadUrl)?;
        let has_userinfo = uri.authority().is_some_and(|a| a.as_str().contains('@'));
        if !has_userinfo && self.allowlist.allows_destination(&destination) {
            return Ok(());
        }
        let Some(grant) = grant else {
            return Err(FetchError::NotGranted {
                host: destination.host,
                reason: if has_userinfo {
                    "the URL carries user information"
                } else {
                    "not on this command's allowlist"
                },
            });
        };
        let granted = grant_destination(grant, uri).map_err(|reason| FetchError::NotGranted {
            host: destination.host.clone(),
            reason,
        })?;
        self.granted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(granted.host);
        Ok(())
    }

    /// GETs `url`, sending its body to `sink` chunk by chunk, and fails once more than
    /// `max_bytes` arrive, or when the server is silent for `idle` (before it answers, or
    /// between two chunks of the body). There is no overall deadline: bound the whole download
    /// yourself if a slow but steady server must not hold it. The receiver does the file I/O,
    /// off the async workers. On failure, what was sent is incomplete: discard it.
    pub async fn get(
        &self,
        url: &str,
        grant: &dyn Grant,
        max_bytes: u64,
        idle: Duration,
        sink: &mpsc::Sender<Vec<u8>>,
    ) -> Result<Fetched, FetchError> {
        self.fetch(url, Some(grant), max_bytes, idle, None, sink)
            .await
            .map(|(fetched, _)| fetched)
    }

    /// GETs `url`, which must be on the allowlist itself (no grant can admit it), as
    /// [`get`](Self::get) does, within `timing`: it gives up when the server is silent for
    /// `timing.idle` (before it answers, or between two chunks of the body), and when the whole
    /// download passes `timing.deadline`. Returns what the server said identifies the object
    /// (`karst db update`'s archives).
    pub async fn get_listed(
        &self,
        url: &str,
        max_bytes: u64,
        timing: Timing,
        sink: &mpsc::Sender<Vec<u8>>,
    ) -> Result<(Fetched, Validators), FetchError> {
        self.fetch(url, None, max_bytes, timing.idle, Some(timing), sink)
            .await
    }

    /// Whether `url` may be requested under `grant` (or the allowlist), as [`Fetcher::send`]
    /// checks it: so a caller can act before anything is sent.
    pub fn admits(&self, url: &str, grant: Option<&dyn Grant>) -> Result<(), FetchError> {
        let uri = url.parse::<http::Uri>().map_err(|_| FetchError::BadUrl)?;
        self.authorize(&uri, grant)
    }

    /// Sends one request and returns its answer, whatever its status, with the headers in
    /// `keep` and the body unread: for the registry client, which decides every request and
    /// every reaction to an answer itself. `url` must be on
    /// the allowlist or fit `grant`. A redirect is returned, never followed. The request may
    /// carry a bearer token and the URL a signed query: neither reaches an error.
    pub async fn send(
        &self,
        outgoing: Outgoing<'_>,
        keep: &[&str],
        idle: Duration,
    ) -> Result<Answer, FetchError> {
        let uri = outgoing
            .url
            .parse::<http::Uri>()
            .map_err(|_| FetchError::BadUrl)?;
        let host = uri.host().map(normalize).ok_or(FetchError::BadUrl)?;
        self.authorize(&uri, outgoing.grant)?;
        let mut request = HttpRequest::empty();
        request
            .set_uri(outgoing.url)
            .map_err(|_| FetchError::BadUrl)?;
        request
            .set_method(outgoing.method)
            .map_err(|_| FetchError::BadUrl)?;
        for (name, value) in outgoing.headers {
            request
                .headers_mut()
                .try_insert(*name, value.clone())
                .map_err(|_| FetchError::BadUrl)?;
        }
        let response = tokio::time::timeout(idle, self.connector.call(request))
            .await
            .map_err(|_| FetchError::Transport {
                host: host.clone(),
                kind: TIMED_OUT,
            })?
            .map_err(|error| connector_error(&host, &error))?;
        let status = response.status().as_u16();
        let mut headers = Vec::new();
        for name in keep {
            for value in response.headers().get_all_bytes(*name) {
                // A value that is not text is not one the client could use.
                if let Ok(value) = std::str::from_utf8(value) {
                    headers.push(((*name).to_owned(), value.to_owned()));
                }
            }
        }
        Ok(Answer {
            status,
            headers,
            body: ByteStream::new(response.into_body()),
        })
    }

    async fn fetch(
        &self,
        url: &str,
        grant: Option<&dyn Grant>,
        max_bytes: u64,
        idle: Duration,
        timing: Option<Timing>,
        sink: &mpsc::Sender<Vec<u8>>,
    ) -> Result<(Fetched, Validators), FetchError> {
        let uri = url.parse::<http::Uri>().map_err(|_| FetchError::BadUrl)?;
        let host = uri.host().map(normalize).ok_or(FetchError::BadUrl)?;
        self.authorize(&uri, grant)?;
        let request = HttpRequest::get(url).map_err(|_| FetchError::BadUrl)?;
        within(timing, &host, async {
            let answered = tokio::time::timeout(idle, self.connector.call(request))
                .await
                .map_err(|_| FetchError::Transport {
                    host: host.clone(),
                    kind: TIMED_OUT,
                })?;
            let response = answered.map_err(|error| connector_error(&host, &error))?;
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                let location_host = response
                    .headers()
                    .get("location")
                    .and_then(|l| l.parse::<http::Uri>().ok())
                    .and_then(|l| l.host().map(normalize));
                return Err(FetchError::Redirect {
                    host: host.clone(),
                    status,
                    location_host,
                });
            }
            if !(200..300).contains(&status) {
                return Err(FetchError::Status {
                    host: host.clone(),
                    status,
                });
            }
            let announced = response
                .headers()
                .get("content-length")
                .and_then(|l| l.trim().parse::<u64>().ok());
            if announced.is_some_and(|length| length > max_bytes) {
                return Err(FetchError::TooLarge {
                    host: host.clone(),
                    max_bytes,
                });
            }
            let validators = Validators::of(response.headers());
            let mut body = ByteStream::new(response.into_body());
            let total = pump(&mut body, Some(idle), max_bytes, &host, sink).await?;
            // A listed download is not checked against a digest it was named by, so a body
            // shorter than announced is caught here.
            if timing.is_some() && announced.is_some_and(|length| length != total) {
                return Err(FetchError::Body { host: host.clone() });
            }
            Ok((Fetched { bytes: total }, validators))
        })
        .await
    }
}

/// One request [`Fetcher::send`] sends. Its URL may carry a signed query and its headers a
/// token or a credential, so its `Debug` shows the header names only.
#[derive(Clone, Copy)]
pub struct Outgoing<'a> {
    /// `GET` or `HEAD`.
    pub method: &'static str,
    pub url: &'a str,
    /// Names lowercase.
    pub headers: &'a [(&'static str, String)],
    /// What admits a host that is not on the allowlist.
    pub grant: Option<&'a dyn Grant>,
}

impl std::fmt::Debug for Outgoing<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| *name).collect();
        f.debug_struct("Outgoing")
            .field("method", &self.method)
            .field("headers", &names)
            .field("grant", &self.grant)
            .finish_non_exhaustive()
    }
}

/// An answer [`Fetcher::send`] received: its status, the headers asked for (names lowercase,
/// in the order received), and its body, not yet read.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: ByteStream,
}

/// What a response said identifies the object it carried, for the record: each header kept
/// only when it is short printable ASCII, since a response is untrusted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    /// Google Cloud Storage's object generation (`x-goog-generation`).
    pub generation: Option<String>,
    pub last_modified: Option<String>,
}

/// The longest header value [`Validators`] keeps.
const MAX_VALIDATOR_BYTES: usize = 128;

impl Validators {
    fn of(headers: &aws_smithy_runtime_api::http::Headers) -> Self {
        let get = |name: &str| {
            headers
                .get(name)
                .map(str::trim)
                .filter(|v| {
                    !v.is_empty()
                        && v.len() <= MAX_VALIDATOR_BYTES
                        && v.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                })
                .map(str::to_owned)
        };
        Self {
            etag: get("etag"),
            generation: get("x-goog-generation"),
            last_modified: get("last-modified"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_smithy_runtime_api::client::http::HttpConnectorFuture;
    use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
    use aws_smithy_runtime_api::http::StatusCode;
    use aws_smithy_types::body::SdkBody;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A body that sends one byte every 10 ms, for ever: never idle, never done.
    struct Trickle;

    impl Chunks for Trickle {
        async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, ()>> {
            tokio::time::sleep(Duration::from_millis(10)).await;
            Some(Ok(vec![0]))
        }
    }

    #[tokio::test]
    async fn a_trickling_download_stops_at_its_deadline() -> TestResult {
        let timing = Timing {
            idle: Duration::from_secs(5),
            deadline: Duration::from_millis(300),
        };
        let (sender, mut receiver) = mpsc::channel(1024);
        let drain = tokio::spawn(async move { while receiver.recv().await.is_some() {} });
        let started = std::time::Instant::now();
        let result = within(
            Some(timing),
            "osv.example",
            pump(
                &mut Trickle,
                Some(timing.idle),
                1 << 20,
                "osv.example",
                &sender,
            ),
        )
        .await;
        drop(sender);
        drain.await?;
        assert!(
            matches!(
                result,
                Err(FetchError::Transport {
                    kind: TIMED_OUT,
                    ..
                })
            ),
            "{result:?}"
        );
        // Stopped by the deadline, long before the idle timeout could have.
        assert!(started.elapsed() < Duration::from_secs(5));
        Ok(())
    }

    #[test]
    fn a_listed_deadline_scales_with_the_cap() {
        let small = Timing::for_cap(1 << 20, Duration::from_secs(60));
        assert_eq!(small.deadline, Duration::from_secs(121));
        let ubuntu = Timing::for_cap(4 << 30, Duration::from_secs(60));
        assert_eq!(ubuntu.deadline, Duration::from_secs(120 + 4096));
        assert_eq!(ubuntu.idle, Duration::from_secs(60));
    }

    /// Answers every request with one canned response, and counts requests.
    #[derive(Debug, Clone)]
    struct Canned {
        status: u16,
        headers: Vec<(&'static str, &'static str)>,
        body: &'static [u8],
        count: Arc<AtomicUsize>,
    }

    impl Canned {
        fn new(status: u16, body: &'static [u8]) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body,
                count: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn requests(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    impl HttpConnector for Canned {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            self.count.fetch_add(1, Ordering::SeqCst);
            let status = match StatusCode::try_from(self.status) {
                Ok(status) => status,
                Err(e) => {
                    return HttpConnectorFuture::ready(Err(ConnectorError::other(e.into(), None)));
                }
            };
            let mut response = HttpResponse::new(status, SdkBody::from(self.body));
            for (name, value) in &self.headers {
                response.headers_mut().insert(*name, *value);
            }
            HttpConnectorFuture::ready(Ok(response))
        }
    }

    const URL: &str = "https://awslambda-us-west-2-tasks.s3.us-west-2.amazonaws.com/snapshots/1/orders?versionId=v&X-Amz-Security-Token=SECRET-TOKEN&X-Amz-Credential=SECRET-CRED&X-Amz-Signature=SECRET-SIG";
    const HOST: &str = "awslambda-us-west-2-tasks.s3.us-west-2.amazonaws.com";

    fn fetcher(canned: &Canned) -> Fetcher {
        Fetcher::new(SharedHttpConnector::new(canned.clone()), Allowlist::none())
    }

    /// A grant that admits exactly one host: what a real grant's shape check comes to for the
    /// fetcher.
    #[derive(Debug)]
    struct Only(&'static str);

    impl Grant for Only {
        fn check_host(&self, host: &str) -> Result<(), &'static str> {
            if host == self.0 {
                Ok(())
            } else {
                Err("not the granted host")
            }
        }
    }

    /// Fetches into a channel large enough for every chunk, then returns what arrived.
    async fn get(
        fetcher: &Fetcher,
        url: &str,
        grant: &dyn Grant,
        max_bytes: u64,
    ) -> (Result<Fetched, FetchError>, Vec<u8>) {
        let (sender, mut receiver) = mpsc::channel(64);
        let result = fetcher
            .get(url, grant, max_bytes, Duration::from_secs(10), &sender)
            .await;
        drop(sender);
        let mut content = Vec::new();
        while let Some(chunk) = receiver.recv().await {
            content.extend(chunk);
        }
        (result, content)
    }

    /// No error text may carry the URL's path or query.
    fn assert_clean(error: &FetchError) {
        let text = format!("{error} {error:?} {}", error.code());
        for secret in ["SECRET", "X-Amz", "snapshots", "orders", "versionId"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }

    #[tokio::test]
    async fn a_granted_download_is_streamed() -> TestResult {
        let canned = Canned::new(200, b"zip bytes");
        let fetcher = fetcher(&canned);
        let (fetched, content) = get(&fetcher, URL, &Only(HOST), 1024).await;
        assert_eq!(fetched?.bytes, 9);
        assert_eq!(content, b"zip bytes");
        assert_eq!(fetcher.granted_hosts(), [HOST]);
        Ok(())
    }

    #[tokio::test]
    async fn an_ungranted_host_is_never_contacted() -> TestResult {
        let canned = Canned::new(200, b"zip bytes");
        let fetcher = fetcher(&canned);
        for (url, grant) in [
            (URL, Only("other-bucket.s3.us-west-2.amazonaws.com")),
            ("https://evil.example/x?X-Amz-Signature=SECRET", Only(HOST)),
            (
                "http://awslambda-us-west-2-tasks.s3.us-west-2.amazonaws.com/x?X-Amz-Signature=SECRET",
                Only(HOST),
            ),
        ] {
            match get(&fetcher, url, &grant, 1024).await {
                (Err(error @ FetchError::NotGranted { .. }), content) => {
                    assert_clean(&error);
                    assert!(content.is_empty());
                }
                other => return Err(format!("{url}: expected a refusal, got {other:?}").into()),
            }
        }
        assert_eq!(canned.requests(), 0);
        assert!(fetcher.granted_hosts().is_empty());
        let (unparsable, _) = get(&fetcher, "not a url SECRET", &Only(HOST), 1024).await;
        assert_eq!(unparsable, Err(FetchError::BadUrl));
        Ok(())
    }

    #[tokio::test]
    async fn an_allowlisted_host_needs_no_grant() -> TestResult {
        let canned = Canned::new(200, b"x");
        let fetcher = Fetcher::new(
            SharedHttpConnector::new(canned.clone()),
            Allowlist::none().with_hosts(["s3.us-west-2.amazonaws.com"]),
        );
        let (fetched, _) = get(
            &fetcher,
            "https://s3.us-west-2.amazonaws.com/bucket/key",
            &Only("other.example"),
            1024,
        )
        .await;
        fetched?;
        assert_eq!(canned.requests(), 1);
        assert!(fetcher.granted_hosts().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn errors_name_the_status_and_host_only() -> TestResult {
        let canned = Canned::new(403, b"<Error><Code>AccessDenied</Code></Error>");
        let (error, content) = get(&fetcher(&canned), URL, &Only(HOST), 1024).await;
        match &error {
            Err(e @ FetchError::Status { host, status: 403 }) => {
                assert_eq!(host, HOST);
                assert_eq!(e.code(), "HTTP403");
                assert_clean(e);
            }
            other => return Err(format!("expected HTTP 403, got {other:?}").into()),
        }
        assert!(content.is_empty(), "an error body is never written");
        Ok(())
    }

    #[tokio::test]
    async fn redirects_are_not_followed() -> TestResult {
        let mut canned = Canned::new(307, b"");
        canned.headers.push((
            "location",
            "https://other-bucket.s3.us-west-2.amazonaws.com/next?X-Amz-Signature=SECRET",
        ));
        let (error, _) = get(&fetcher(&canned), URL, &Only(HOST), 1024).await;
        match &error {
            Err(
                e @ FetchError::Redirect {
                    status: 307,
                    location_host: Some(location),
                    ..
                },
            ) => {
                assert_eq!(location, "other-bucket.s3.us-west-2.amazonaws.com");
                assert_clean(e);
            }
            other => return Err(format!("expected a redirect, got {other:?}").into()),
        }
        assert_eq!(canned.requests(), 1, "the location was not requested");
        Ok(())
    }

    #[tokio::test]
    async fn the_size_limit_is_enforced() -> TestResult {
        // Streamed past the limit.
        let canned = Canned::new(200, b"0123456789");
        let (error, _) = get(&fetcher(&canned), URL, &Only(HOST), 9).await;
        assert!(
            matches!(&error, Err(FetchError::TooLarge { max_bytes: 9, .. })),
            "{error:?}"
        );
        // Announced past the limit: refused before the body is read.
        let mut canned = Canned::new(200, b"0123456789");
        canned.headers.push(("content-length", "10"));
        let (error, content) = get(&fetcher(&canned), URL, &Only(HOST), 9).await;
        assert!(
            matches!(&error, Err(FetchError::TooLarge { .. })),
            "{error:?}"
        );
        assert!(content.is_empty());
        // Exactly the limit is fine.
        let canned = Canned::new(200, b"0123456789");
        let (fetched, _) = get(&fetcher(&canned), URL, &Only(HOST), 10).await;
        fetched?;
        Ok(())
    }

    #[tokio::test]
    async fn transport_failures_name_the_host_only() -> TestResult {
        #[derive(Debug)]
        struct Down;
        impl HttpConnector for Down {
            fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
                HttpConnectorFuture::ready(Err(ConnectorError::io(
                    format!("connect to {URL} failed").into(),
                )))
            }
        }
        let fetcher = Fetcher::new(SharedHttpConnector::new(Down), Allowlist::none());
        match get(&fetcher, URL, &Only(HOST), 10).await {
            (
                Err(
                    e @ FetchError::Transport {
                        kind: CONNECTION_FAILED,
                        ..
                    },
                ),
                _,
            ) => assert_clean(&e),
            other => return Err(format!("expected a transport error, got {other:?}").into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn not_public_maps_to_not_granted() -> TestResult {
        // The registry connector's resolver refuses `localhost`, which resolves to loopback:
        // the connection never starts, and the refusal is a grant refusal, not a transport
        // failure.
        let connector = hardened_connector_with_resolver(crate::resolver::PublicResolver::new([]));
        let fetcher = Fetcher::new(connector, Allowlist::none().with_hosts(["localhost"]));
        let outgoing = Outgoing {
            method: "GET",
            url: "https://localhost/v2/",
            headers: &[],
            grant: None,
        };
        match fetcher.send(outgoing, &[], Duration::from_secs(10)).await {
            Err(FetchError::NotGranted { host, reason }) => {
                assert_eq!(
                    (host.as_str(), reason),
                    ("localhost", crate::resolver::NOT_PUBLIC)
                );
            }
            other => return Err(format!("expected NotGranted, got {other:?}").into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_server_times_a_get_out_after_its_idle_limit() -> TestResult {
        // A connector that never answers: `get` gives up after `idle`, as `get_listed` does.
        #[derive(Debug)]
        struct Silent;
        impl HttpConnector for Silent {
            fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
                HttpConnectorFuture::new(std::future::pending())
            }
        }
        let fetcher = Fetcher::new(SharedHttpConnector::new(Silent), Allowlist::none());
        let (sender, _receiver) = mpsc::channel(4);
        let got = tokio::time::timeout(
            Duration::from_secs(5),
            fetcher.get(URL, &Only(HOST), 10, Duration::from_millis(100), &sender),
        )
        .await
        .map_err(|_| "get waited past its idle limit")?;
        match got {
            Err(
                e @ FetchError::Transport {
                    kind: TIMED_OUT, ..
                },
            ) => assert_clean(&e),
            other => return Err(format!("expected a timeout, got {other:?}").into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_download_refused_as_not_public_is_not_granted() -> TestResult {
        // As `send`: a download the resolver refuses is a grant refusal, through `get` and
        // `get_listed` alike, never a transport failure.
        let connector = hardened_connector_with_resolver(crate::resolver::PublicResolver::new([]));
        let fetcher = Fetcher::new(connector, Allowlist::none().with_hosts(["localhost"]));
        let url = "https://localhost/blob";
        let (tx, _rx) = mpsc::channel(4);
        let timing = Timing::for_cap(10, Duration::from_secs(10));
        let got = fetcher
            .get(url, &Only("localhost"), 10, Duration::from_secs(10), &tx)
            .await
            .err();
        let listed = fetcher.get_listed(url, 10, timing, &tx).await.err();
        for result in [got, listed] {
            match result {
                Some(FetchError::NotGranted { host, reason }) => assert_eq!(
                    (host.as_str(), reason),
                    ("localhost", crate::resolver::NOT_PUBLIC)
                ),
                other => return Err(format!("expected NotGranted, got {other:?}").into()),
            }
        }
        Ok(())
    }
}
