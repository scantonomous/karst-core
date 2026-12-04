//! The vulnerability database's error. Each case reads exactly as the store error it
//! becomes in Karst, so `karst db` prints what it always has.

use std::fmt;
use std::path::PathBuf;

use karst_base::error::FileError;

#[derive(Debug)]
pub enum VulnDbError {
    Io {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    /// The database's contents are not what Karst writes.
    Corrupt { path: PathBuf, detail: String },
    /// The caller passed something the database cannot record.
    InvalidInput(String),
    /// Another `karst db update` holds the vulnerability database's lock.
    UpdateBusy,
    /// A vulnerability table would pass a limit on its size or on the memory building it
    /// takes (`TableLimits`): the archive is too large, or hostile. The update fails; the
    /// previous database is kept.
    VulnTableTooLarge(String),
}

impl fmt::Display for VulnDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                action,
                path,
                source,
            } => write!(f, "cannot {action} {}: {source}", path.display()),
            Self::Json { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Corrupt { path, detail } => write!(f, "{}: {detail}", path.display()),
            Self::InvalidInput(detail) => write!(f, "cannot store this collection: {detail}"),
            Self::UpdateBusy => f.write_str("another `karst db update` is running"),
            Self::VulnTableTooLarge(detail) => {
                write!(f, "a vulnerability table is too large to build: {detail}")
            }
        }
    }
}

impl std::error::Error for VulnDbError {}

impl From<FileError> for VulnDbError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::Io {
                action,
                path,
                source,
            } => Self::Io {
                action,
                path,
                source,
            },
            FileError::Json { path, source } => Self::Json { path, source },
            FileError::Corrupt { path, detail } => Self::Corrupt { path, detail },
            FileError::InvalidInput(detail) => Self::InvalidInput(detail),
        }
    }
}
