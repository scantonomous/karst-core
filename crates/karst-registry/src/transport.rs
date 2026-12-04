//! The one thing the crate needs from its user: something that sends one request and returns
//! the answer. The crate decides every request and every reaction to an answer,
//! including whether to follow a redirect. The transport decides whether the destination is
//! allowed, enforces deadlines and the size limit on the wire, does the I/O, and
//! never follows a redirect itself.

use std::future::Future;

use crate::reference::Registry;

/// The headers the crate reads from a response. A transport may pass others; they are ignored.
pub const READ_HEADERS: [&str; 7] = [
    "location",
    "www-authenticate",
    "docker-content-digest",
    "content-encoding",
    "content-length",
    "retry-after",
    "ratelimit-remaining",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
        }
    }
}

/// Why a request's host is being contacted, which the transport needs to apply
/// the egress rules and to print and record a host the first time it is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The registry's own API host, which the operator named.
    Registry,
    /// A token service the registry's challenge named.
    TokenService,
    /// A host a redirect from the registry, or from an earlier redirect target, named.
    Redirect,
}

/// What a request is for, as a call record names it (`registry:<name>`). A
/// redirect hop keeps its request's operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    HeadManifest,
    GetManifest,
    GetBlob,
    GetToken,
}

impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HeadManifest => "HeadManifest",
            Self::GetManifest => "GetManifest",
            Self::GetBlob => "GetBlob",
            Self::GetToken => "GetToken",
        }
    }
}

/// One request to send. The URL may carry a signed query, and the headers a bearer token or a
/// credential: none may be stored, logged or put in an error. Its `Debug` shows the host and
/// the header names only.
#[derive(Clone)]
pub struct Request {
    pub method: Method,
    /// An `https` URL on port 443, with a named host and no user information.
    pub url: String,
    /// The URL's host, lowercase.
    pub host: String,
    /// Header names are lowercase.
    pub headers: Vec<(&'static str, String)>,
    pub purpose: Purpose,
    /// The opted-in registry this request is on behalf of.
    pub registry: Registry,
    pub operation: Operation,
    /// The most body bytes the client will read: room for the largest answer it accepts, an
    /// error body included. The transport always returns an answer's status and headers,
    /// whatever length it announces; it may refuse only while the body is read, once more
    /// than this has arrived ([`Body::next_chunk`] returning [`TransportError::TooLarge`]).
    /// The client enforces each answer's own, often smaller, limit itself.
    pub max_body: u64,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| *name).collect();
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("host", &self.host)
            .field("headers", &names)
            .field("purpose", &self.purpose)
            .field("registry", &self.registry)
            .field("operation", &self.operation)
            .field("max_body", &self.max_body)
            .finish_non_exhaustive()
    }
}

impl Request {
    /// The value of `name` this request carries.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A response's headers, names lowercase, in the order received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(pub Vec<(String, String)>);

impl Headers {
    /// The first value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of `name`.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// An answer: its status and headers, and its body, not yet read.
#[derive(Debug)]
pub struct Response<B> {
    pub status: u16,
    pub headers: Headers,
    pub body: B,
}

/// A response body, chunk by chunk.
pub trait Body: Send {
    /// The next chunk; `None` at the end.
    fn next_chunk(
        &mut self,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, TransportError>> + Send;
}

/// What sends a request.
pub trait Transport: Send + Sync {
    type Body: Body;

    fn send(
        &self,
        request: Request,
    ) -> impl Future<Output = Result<Response<Self::Body>, TransportError>> + Send;
}

/// A request that got no answer. Each names the host at most.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The transport would not send it: the destination broke one of the egress rules.
    Refused { host: String, reason: &'static str },
    /// It could not be sent, or the connection failed, timed out, or broke off.
    Unavailable { host: String, kind: &'static str },
    /// More than the request's `max_body` arrived.
    TooLarge { host: String },
}

/// Where a blob's bytes go as they arrive. The crate hashes them on the way and says at the
/// end whether they match the digest; on any failure the sink's content is incomplete or wrong
/// and must be discarded.
pub trait Sink: Send {
    fn write(&mut self, chunk: Vec<u8>) -> impl Future<Output = Result<(), ()>> + Send;
}
