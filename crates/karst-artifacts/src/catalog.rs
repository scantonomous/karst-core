//! Package cataloging: reading Syft's
//! `syft-json` output defensively ([`syftjson`]) and mapping it onto an artifact's file map
//! ([`map_catalog`], [`apply`]); running Karst's Syft build contained ([`runner`]); Karst's own
//! reader for the SQLite RPM databases that build can't read ([`rpmdb`]); its check of the
//! files pip `--target` puts beside the packages, which Syft can't tie to them
//! ([`pip_target`]); and the detectors for what Syft can't report, which read the tree itself
//! ([`detect`]).
//!
//! For one artifact: [`Cataloger::catalog`], [`SyftOutput::parse`],
//! [`detect::read_rpm_databases`], [`pip_target::claim`], [`map_catalog`], [`detect::detect`],
//! then [`apply`]. A
//! [`Failure`] gives the catalog instead ([`Failure::cataloged`]). [`service`] puts those
//! steps together for a collection: [`SyftCataloger`], or [`Catalog`]'s one reason nothing is
//! cataloged.

pub mod detect;
pub mod evidence;
pub mod ids;
mod map;
pub mod pip_target;
pub mod rpmdb;
pub mod runner;
pub mod service;
pub mod syftjson;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_captured;

pub use map::{
    CatalogGap, Cataloged, DECLARED_UNKNOWN_EFFECT, MAX_OWNER_TEXT_BYTES, OWNER_STRING_BYTES,
    PARTIAL_MAP_REASON, ReportedDistro, apply, map_catalog,
};
pub use runner::{
    CatalogMode, CatalogOutcome, Cataloger, Failure, FreeSpaceProbe, MIN_FREE_TO_CATALOG,
    RunLimits, SyftBinary, SyftOutput,
};
pub use service::{Catalog, CatalogResult, PackageCataloger, SyftCataloger, choose_catalog};
pub use syftjson::{SyftDoc, SyftJsonError, parse};
