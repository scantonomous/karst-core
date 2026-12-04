//! The error a file's reading or writing gives: what karst-base's file helpers and binary-format
//! readers return. Karst's stores turn it into their own error, with the same text except for
//! `InvalidInput`, which each store words as its own refusal. Like those errors, its message
//! includes the cause, so it does not also return it as `source()`.

use std::fmt;
use std::path::PathBuf;

#[derive(Debug)]
pub enum FileError {
    Io {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    /// The file's contents are not what Karst writes.
    Corrupt { path: PathBuf, detail: String },
    /// The caller passed something the file cannot hold.
    InvalidInput(String),
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                action,
                path,
                source,
            } => write!(f, "cannot {action} {}: {source}", path.display()),
            Self::Json { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Corrupt { path, detail } => write!(f, "{}: {detail}", path.display()),
            Self::InvalidInput(detail) => write!(f, "invalid input: {detail}"),
        }
    }
}

impl std::error::Error for FileError {}
