//! karst-dbupdate's integration tests, in one binary: OSV's archives and Amazon Linux's
//! advisories served by a fake connector, and the repository signature check.

mod amazon;
mod common;
mod osv;
mod pgp_sign;
mod signature;
