//! karst-base: the neutral vocabulary Karst shares with other projects: timestamps, package
//! ecosystems and package-name keys, artifact contents and their rules, SHA-256 digests, text
//! encodings, and the framing of Karst's binary files and (on unix) its private-file helpers.
//! No network code (`scripts/check_deps.py`'s offline allowlist keeps it so), and no AWS SDK
//! service crate (`scripts/check_core.py`).
#![deny(clippy::wildcard_enum_match_arm)]

pub mod artifact;
mod digest;
pub mod encoding;
pub mod error;
pub mod format;
#[cfg(unix)]
pub mod fs;
pub mod package;
pub mod schema;
mod time;

pub use digest::Sha256Digest;
pub use time::{Timestamp, TimestampError};
