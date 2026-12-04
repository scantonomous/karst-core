//! Karst's registry client.
//!
//! - [`reference`]: image references, split the way Docker splits them.
//! - [`digest`]: image digests as registries write them.
//! - [`image`]: the image rules: manifest parsing, the platform choice, the size limits, and
//!   the rule that an image configuration is never fetched as a layer.
//! - [`config`]: an image configuration reduced to the fields Karst keeps.
//! - [`client`]: the registry protocol: tags, manifests, configurations and layers
//!   from a registry the operator opted into, every one verified against its digest.
//! - [`transport`]: what the client needs from its user to send a request.
//! - [`outcome`]: how a request that did not succeed ended.
//! - [`credentials`]: the operator's logins, sent only to a token service.
//!
//! The crate sends nothing itself: it has no HTTP client, TLS, DNS or async runtime. Its user
//! supplies the [`transport::Transport`], which checks every destination again and does the
//! I/O. A caller may also apply the image rules to bytes it fetched another way.

// A new variant of an enum the image rules match on must be handled, never
// swallowed by a wildcard arm.
#![deny(clippy::wildcard_enum_match_arm)]

mod challenge;
pub mod client;
pub mod config;
pub mod credentials;
pub mod digest;
pub mod image;
pub mod outcome;
pub mod reference;
pub mod transport;
mod url;

pub use challenge::{MAX_CHALLENGE_BYTES, MAX_SERVICE_BYTES};
