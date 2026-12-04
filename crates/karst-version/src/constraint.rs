//! Version constraints for `karst query package --versions`.
//!
//! Grammar: a comma-separated list of clauses, all of which must hold.
//!
//! ```text
//! constraint := clause ( "," clause )*
//! clause     := space* op? space* VERSION space*
//! op         := "==" | "=" | "!=" | "<=" | "<" | ">=" | ">"
//! ```
//!
//! A clause without an operator means `=`. Equality is the scheme's (`1.0` = `1` under PEP
//! 440), not string equality; under rpm a clause is decided as rpm decides a dependency
//! (`rpmverOverlap`), so `= 1.2.3` matches `1.2.3-4.el9`. After the operator, the version may not start with any of
//! `<>=!~^[](),` or contain whitespace, so a mistyped operator (`=>`, `<<`, `~>`) or another
//! tool's range syntax (`[1.0,2.0)`) is an error rather than a version some scheme happens
//! to accept. A version containing `,` cannot be written; no scheme Karst implements produces
//! one in practice.

use std::cmp::Ordering;
use std::fmt;

use crate::{ParseError, Scheme, Version};

/// The longest constraint accepted, in bytes.
pub const MAX_CONSTRAINT_BYTES: usize = 4096;
/// The most clauses a constraint may hold.
pub const MAX_CLAUSES: usize = 32;

/// A comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    /// Whether `order` (the candidate compared with the clause's version) satisfies the
    /// operator.
    pub fn holds(self, order: Ordering) -> bool {
        match self {
            Self::Eq => order == Ordering::Equal,
            Self::Ne => order != Ordering::Equal,
            Self::Lt => order == Ordering::Less,
            Self::Le => order != Ordering::Greater,
            Self::Gt => order == Ordering::Greater,
            Self::Ge => order != Ordering::Less,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }
}

/// Operators by spelling, longest first so `<=` is not read as `<`.
const OPS: [(&str, Op); 7] = [
    ("==", Op::Eq),
    ("!=", Op::Ne),
    ("<=", Op::Le),
    (">=", Op::Ge),
    ("=", Op::Eq),
    ("<", Op::Lt),
    (">", Op::Gt),
];

/// A parsed constraint: clauses that must all hold, in one scheme.
#[derive(Debug, Clone)]
pub struct Constraint {
    scheme: Scheme,
    clauses: Vec<(Op, Version)>,
}

impl Constraint {
    /// Parses `text` with the versions read by `scheme`.
    pub fn parse(scheme: Scheme, text: &str) -> Result<Self, ConstraintError> {
        if text.len() > MAX_CONSTRAINT_BYTES {
            return Err(ConstraintError::TooLong);
        }
        let mut clauses = Vec::new();
        for (index, clause) in text.split(',').enumerate() {
            if index >= MAX_CLAUSES {
                return Err(ConstraintError::TooManyClauses);
            }
            let clause = clause.trim_ascii();
            let (op, rest) = OPS
                .iter()
                .find_map(|(spelling, op)| clause.strip_prefix(spelling).map(|rest| (*op, rest)))
                .unwrap_or((Op::Eq, clause));
            let version = rest.trim_ascii();
            if version.is_empty() {
                return Err(ConstraintError::MissingVersion { clause: index });
            }
            if version.starts_with(|c| "<>=!~^[](),".contains(c))
                || version.contains(|c: char| c.is_whitespace())
            {
                return Err(ConstraintError::Malformed { clause: index });
            }
            let version = scheme
                .parse(version)
                .map_err(|error| ConstraintError::Version {
                    clause: index,
                    error,
                })?;
            clauses.push((op, version));
        }
        Ok(Self { scheme, clauses })
    }

    /// The clauses, in order.
    pub fn clauses(&self) -> &[(Op, Version)] {
        &self.clauses
    }

    /// Whether `version` satisfies every clause. `None` when `version` came from another
    /// scheme: it cannot be compared.
    pub fn matches(&self, version: &Version) -> Option<bool> {
        for (op, bound) in &self.clauses {
            if !self.scheme.satisfies(version, *op, bound)? {
                return Some(false);
            }
        }
        Some(true)
    }

    /// Parses `version` with the constraint's scheme and checks it.
    pub fn matches_str(&self, version: &str) -> Result<bool, ParseError> {
        let version = self.scheme.parse(version)?;
        // Parsed by the constraint's own scheme, so `matches` has an answer.
        Ok(self.matches(&version).unwrap_or(false))
    }
}

/// A constraint that cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstraintError {
    /// Over [`MAX_CONSTRAINT_BYTES`].
    TooLong,
    /// Over [`MAX_CLAUSES`] clauses.
    TooManyClauses,
    /// A clause (numbered from 0) without a version, such as an empty clause or a lone `<`.
    MissingVersion { clause: usize },
    /// A clause whose operator is not one of the seven, or whose version starts like range
    /// syntax or holds whitespace.
    Malformed { clause: usize },
    /// A clause whose version the scheme rejects.
    Version { clause: usize, error: ParseError },
}

impl fmt::Display for ConstraintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(
                f,
                "version constraint longer than {MAX_CONSTRAINT_BYTES} bytes"
            ),
            Self::TooManyClauses => {
                write!(f, "version constraint has more than {MAX_CLAUSES} clauses")
            }
            Self::MissingVersion { clause } => {
                write!(
                    f,
                    "clause {} of the version constraint has no version",
                    clause + 1
                )
            }
            Self::Malformed { clause } => write!(
                f,
                "clause {} of the version constraint is not an operator (= == != < <= > >=) \
                 followed by one version",
                clause + 1
            ),
            Self::Version { clause, error } => {
                write!(
                    f,
                    "clause {} of the version constraint: {error}",
                    clause + 1
                )
            }
        }
    }
}

impl std::error::Error for ConstraintError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Version { error, .. } => Some(error),
            Self::TooLong
            | Self::TooManyClauses
            | Self::MissingVersion { .. }
            | Self::Malformed { .. } => None,
        }
    }
}
