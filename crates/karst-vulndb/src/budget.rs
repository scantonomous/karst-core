//! One retained-memory budget for a whole `db update`.
//!
//! Everything an update keeps in memory that grows with its input charges one
//! [`MemoryBudget`]: every table writer's index (interned keys, index entries, record slots) and
//! the archive builder's per-ID state (`karst_osv::ArchiveBuilder`). A per-writer budget would
//! multiply by the number of targets, so there is none.
//!
//! **Release.** Each holder charges through its own [`Charge`], which gives its bytes back when
//! it is dropped: a table writer once its table is written (or abandoned), the builder once the
//! archive is built. Archives are built one after another, so the budget bounds the largest
//! archive's state, not the sum over archives: an archive whose tables are on disk holds
//! nothing, and counting it still would only make the limit depend on how many archives the
//! snapshot needs, the multiplication this budget exists to remove.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::VulnDbError;

/// The update's budget by default: 512 MiB. Real updates use a few tens of MB (Ubuntu: about
/// 20 MB of per-ID state plus a few MB of keys per release); this bounds a hostile archive well
/// inside an 8 GB laptop.
pub const DEFAULT_UPDATE_BUDGET: usize = 512 << 20;

/// A retained-memory budget, shared by cloning: every clone charges the same total.
#[derive(Debug, Clone)]
pub struct MemoryBudget {
    used: Arc<AtomicUsize>,
    /// The most `used` has been, for tests and reports.
    peak: Arc<AtomicUsize>,
    limit: usize,
}

impl MemoryBudget {
    pub fn new(limit: usize) -> Self {
        Self {
            used: Arc::new(AtomicUsize::new(0)),
            peak: Arc::new(AtomicUsize::new(0)),
            limit,
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The most ever charged at once.
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    /// What is charged now, by every holder together.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::SeqCst)
    }

    fn take(&self, bytes: usize, what: &str) -> Result<(), VulnDbError> {
        self.used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                used.checked_add(bytes).filter(|&total| total <= self.limit)
            })
            .map(|before| {
                self.peak.fetch_max(before + bytes, Ordering::SeqCst);
            })
            .map_err(|_| {
                VulnDbError::VulnTableTooLarge(format!(
                    "{what}: the update would hold more than {} bytes in memory",
                    self.limit
                ))
            })
    }

    fn give_back(&self, bytes: usize) {
        let _ = self
            .used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                Some(used.saturating_sub(bytes))
            });
    }
}

impl Default for MemoryBudget {
    fn default() -> Self {
        Self::new(DEFAULT_UPDATE_BUDGET)
    }
}

/// One holder's share of a [`MemoryBudget`], given back when dropped.
#[derive(Debug)]
pub struct Charge {
    budget: MemoryBudget,
    bytes: usize,
}

impl Charge {
    pub fn new(budget: MemoryBudget) -> Self {
        Self { budget, bytes: 0 }
    }

    /// Charges `bytes` more, or fails without charging when the shared total would pass the
    /// limit. `what` names the holder in the error.
    pub fn add(&mut self, bytes: usize, what: &str) -> Result<(), VulnDbError> {
        self.budget.take(bytes, what)?;
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }

    /// Gives back `bytes` (at most what this holder charged).
    pub fn release(&mut self, bytes: usize) {
        let bytes = bytes.min(self.bytes);
        self.budget.give_back(bytes);
        self.bytes -= bytes;
    }

    /// What this holder has charged.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn budget(&self) -> &MemoryBudget {
        &self.budget
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.give_back(self.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holders_share_one_total_and_give_it_back_when_dropped() {
        let budget = MemoryBudget::new(100);
        let mut a = Charge::new(budget.clone());
        let mut b = Charge::new(budget.clone());
        assert!(a.add(60, "a").is_ok());
        // Fits alone, not together.
        assert!(matches!(
            b.add(60, "b"),
            Err(VulnDbError::VulnTableTooLarge(_))
        ));
        assert_eq!((budget.used(), b.bytes()), (60, 0));
        drop(a);
        assert_eq!(budget.used(), 0);
        assert!(b.add(60, "b").is_ok());
        b.release(1_000);
        assert_eq!((budget.used(), b.bytes()), (0, 0));
    }
}
