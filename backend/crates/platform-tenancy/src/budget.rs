//! Per-grant query budgets: the rate-of-disclosure control.
//!
//! Threshold suppression bounds what a single query reveals but not
//! overlapping-query differencing (two aggregates whose cohorts differ by
//! one row isolate that row). Every research query therefore consumes budget
//! from its grant, and an exhausted grant refuses until the steward tops it
//! up. The same ledger is the billing meter.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use serde::Serialize;

use crate::TenancyError;

/// One grant's budget standing. `spent` is monotonic and `limit` only rises,
/// so budget is never silently reset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BudgetState {
    pub grant_id: String,
    /// Total units allocated over the grant's lifetime.
    pub limit: u64,
    /// Units consumed so far.
    pub spent: u64,
}

impl BudgetState {
    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.spent)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BudgetError {
    /// No ledger entry for the grant; callers treat this like exhaustion.
    #[error("no budget ledger entry for grant")]
    UnknownGrant,
    /// Remaining budget is below the requested cost. Carries the standing so
    /// callers can audit without a second read.
    #[error("query budget exhausted")]
    Exhausted(BudgetState),
    /// The ledger's store failed, could not be reached, or holds an entry
    /// the backend cannot read. Never exhaustion: a charge that fails this
    /// way may have been applied, and a top-up too.
    #[error("budget ledger unavailable")]
    Unavailable,
}

/// Checked for every backend by `conformance::budget_ledger_conformance`.
#[async_trait]
pub trait BudgetLedger: Send + Sync {
    /// Open a grant's entry with an initial allocation. Insert-if-absent, so
    /// re-granting (which reuses the grant id) never resets spend; only
    /// [`top_up`] and [`top_up_once`] raise the allocation. An existing
    /// entry is returned as it stands, and of concurrent opens the first
    /// sets the limit.
    ///
    /// [`top_up`]: BudgetLedger::top_up
    /// [`top_up_once`]: BudgetLedger::top_up_once
    async fn open(&self, grant_id: &str, limit: u64) -> Result<BudgetState, TenancyError>;

    /// Atomically consume `cost` units. Refuses without partial spend when
    /// the entry is missing or remaining < cost. Concurrent charges never
    /// spend past the limit and none is lost.
    async fn charge(&self, grant_id: &str, cost: u64) -> Result<BudgetState, BudgetError>;

    /// Raise the lifetime allocation (steward top-up). Saturating: cannot
    /// overflow, cannot lower. Concurrent top-ups are each applied once.
    async fn top_up(&self, grant_id: &str, additional: u64) -> Result<BudgetState, BudgetError>;

    /// [`top_up`] at most once per `key` (an access request id): a repeat
    /// with the same key returns the standing unchanged, so a retried
    /// approval cannot add its budget twice. With no entry yet, it creates
    /// one whose limit is `additional`, so a failed call leaves no
    /// placeholder entry behind. The key check, the insert or top-up and
    /// recording the key must be one atomic step, and a durable backend must
    /// persist the applied keys with the allocation.
    ///
    /// [`top_up`]: BudgetLedger::top_up
    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<BudgetState, BudgetError>;

    /// Current standing, if an entry exists.
    async fn state(&self, grant_id: &str) -> Result<Option<BudgetState>, TenancyError>;
}

/// In-memory ledger; not durable across restarts. A durable backend must
/// make `charge` an atomic conditional update.
#[derive(Default)]
pub struct InMemoryBudgetLedger {
    by_grant: Mutex<HashMap<String, Entry>>,
}

struct Entry {
    state: BudgetState,
    /// Keys whose [`BudgetLedger::top_up_once`] has been applied.
    applied: HashSet<String>,
}

impl Entry {
    fn new(grant_id: &str, limit: u64) -> Self {
        Self {
            state: BudgetState {
                grant_id: grant_id.to_owned(),
                limit,
                spent: 0,
            },
            applied: HashSet::new(),
        }
    }
}

impl InMemoryBudgetLedger {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.by_grant.lock().expect("budget lock")
    }
}

#[async_trait]
impl BudgetLedger for InMemoryBudgetLedger {
    async fn open(&self, grant_id: &str, limit: u64) -> Result<BudgetState, TenancyError> {
        let mut ledger = self.lock();
        let entry = ledger
            .entry(grant_id.to_owned())
            .or_insert_with(|| Entry::new(grant_id, limit));
        Ok(entry.state.clone())
    }

    async fn charge(&self, grant_id: &str, cost: u64) -> Result<BudgetState, BudgetError> {
        let mut ledger = self.lock();
        let entry = &mut ledger
            .get_mut(grant_id)
            .ok_or(BudgetError::UnknownGrant)?
            .state;
        if entry.remaining() < cost {
            return Err(BudgetError::Exhausted(entry.clone()));
        }
        entry.spent += cost;
        Ok(entry.clone())
    }

    async fn top_up(&self, grant_id: &str, additional: u64) -> Result<BudgetState, BudgetError> {
        let mut ledger = self.lock();
        let entry = &mut ledger
            .get_mut(grant_id)
            .ok_or(BudgetError::UnknownGrant)?
            .state;
        entry.limit = entry.limit.saturating_add(additional);
        Ok(entry.clone())
    }

    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<BudgetState, BudgetError> {
        let mut ledger = self.lock();
        let entry = ledger
            .entry(grant_id.to_owned())
            .or_insert_with(|| Entry::new(grant_id, 0));
        if entry.applied.insert(key.to_owned()) {
            entry.state.limit = entry.state.limit.saturating_add(additional);
        }
        Ok(entry.state.clone())
    }

    async fn state(&self, grant_id: &str) -> Result<Option<BudgetState>, TenancyError> {
        Ok(self.lock().get(grant_id).map(|entry| entry.state.clone()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_memory_ledger_passes_the_conformance_checks() {
        crate::conformance::budget_ledger_conformance(Arc::new(InMemoryBudgetLedger::default()))
            .await;
    }
}
