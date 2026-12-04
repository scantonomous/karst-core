//! karst-fetch: Karst's hardened HTTP fetcher.
//!
//! A [`Fetcher`] sends a request only to a destination on its [`egress::Allowlist`], or to one
//! a [`egress::Grant`] admits: the response that named the URL vouches for it, and the grant
//! checks the host has the shape that source allows. Every connection goes through one
//! hardened connector ([`hardened_connector`]): rustls with ring, no proxy, and timeouts.
//! Redirects are never followed, and no error carries a URL's path or query.
//!
//! [`resolver`] is the registry connector's DNS resolver, which refuses names that resolve to
//! an address that is not public.
#![deny(clippy::wildcard_enum_match_arm)]

pub mod egress;
mod fetch;
pub mod resolver;

pub use fetch::{
    Answer, FetchError, Fetched, Fetcher, LISTED_DEADLINE_FLOOR, Outgoing, TIMED_OUT, Timing,
    Validators, hardened_connector, hardened_connector_with_resolver,
};
