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
use platform_core::{ConnectorSlug, RecordId, TenantId};
use serde::Serialize;
use sha2::{Digest, Sha256};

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

/// What [`BudgetLedger::open`] did, as its own write found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The entry after the call.
    pub state: BudgetState,
    /// Whether this call inserted the entry; `false` for one that existed,
    /// which is returned unchanged.
    pub inserted: bool,
}

/// What a top-up did, as its own write found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToppedUp {
    /// The standing after the top-up.
    pub state: BudgetState,
    /// The limit just before this call's write; `None` when the call
    /// created the entry.
    pub prior_limit: Option<u64>,
}

impl ToppedUp {
    /// The units this call added to the limit: none for a key already
    /// applied or a limit already at `u64::MAX`.
    pub fn added(&self) -> u64 {
        self.state
            .limit
            .saturating_sub(self.prior_limit.unwrap_or(0))
    }
}

/// The ledger id of `tenant`'s own-data query budget for `connector`
/// (ADR 0018): the same pair always names the same entry, and the id is a
/// [`RecordId`], so the durable ledger can store it.
pub fn own_data_budget_id(tenant: TenantId, connector: &ConnectorSlug) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"quackxide own-data budget v1\0");
    hasher.update(tenant.to_string().as_bytes());
    // A slug never contains NUL, so the pair is read back unambiguously.
    hasher.update(b"\0");
    hasher.update(connector.as_str().as_bytes());
    let digest = hasher.finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    RecordId::derived(id).to_string()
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
    /// sets the limit. Says whether this call inserted the entry, so a
    /// caller acts on what the write found, never on an earlier read: of
    /// concurrent opens exactly one inserts.
    ///
    /// [`top_up`]: BudgetLedger::top_up
    /// [`top_up_once`]: BudgetLedger::top_up_once
    async fn open(&self, grant_id: &str, limit: u64) -> Result<Opened, TenancyError>;

    /// Atomically consume `cost` units. Refuses without partial spend when
    /// the entry is missing or remaining < cost. Concurrent charges never
    /// spend past the limit and none is lost.
    async fn charge(&self, grant_id: &str, cost: u64) -> Result<BudgetState, BudgetError>;

    /// Raise the lifetime allocation (steward top-up). Saturating: cannot
    /// overflow, cannot lower. Concurrent top-ups are each applied once.
    /// Returns the limit just before this call's write too, so the raise it
    /// reports ([`ToppedUp::added`]) is exactly its own, whatever else
    /// changes the entry at the same time.
    async fn top_up(&self, grant_id: &str, additional: u64) -> Result<ToppedUp, BudgetError>;

    /// [`top_up`] at most once per `key` (an access request id): a repeat
    /// with the same key returns the standing unchanged, so a retried
    /// approval cannot add its budget twice. With no entry yet, it creates
    /// one whose limit is `additional` (and reports no prior limit), so a
    /// failed call leaves no placeholder entry behind and "has an entry"
    /// means "funded". The key check, the insert or top-up and recording the
    /// key must be one atomic step, and a durable backend must persist the
    /// applied keys with the allocation.
    ///
    /// [`top_up`]: BudgetLedger::top_up
    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<ToppedUp, BudgetError>;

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
    async fn open(&self, grant_id: &str, limit: u64) -> Result<Opened, TenancyError> {
        let mut ledger = self.lock();
        let inserted = !ledger.contains_key(grant_id);
        let entry = ledger
            .entry(grant_id.to_owned())
            .or_insert_with(|| Entry::new(grant_id, limit));
        Ok(Opened {
            state: entry.state.clone(),
            inserted,
        })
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

    async fn top_up(&self, grant_id: &str, additional: u64) -> Result<ToppedUp, BudgetError> {
        let mut ledger = self.lock();
        let entry = &mut ledger
            .get_mut(grant_id)
            .ok_or(BudgetError::UnknownGrant)?
            .state;
        let prior_limit = entry.limit;
        entry.limit = entry.limit.saturating_add(additional);
        Ok(ToppedUp {
            state: entry.clone(),
            prior_limit: Some(prior_limit),
        })
    }

    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<ToppedUp, BudgetError> {
        let mut ledger = self.lock();
        let Some(entry) = ledger.get_mut(grant_id) else {
            let mut entry = Entry::new(grant_id, additional);
            entry.applied.insert(key.to_owned());
            let state = entry.state.clone();
            ledger.insert(grant_id.to_owned(), entry);
            return Ok(ToppedUp {
                state,
                prior_limit: None,
            });
        };
        let prior_limit = entry.state.limit;
        if entry.applied.insert(key.to_owned()) {
            entry.state.limit = entry.state.limit.saturating_add(additional);
        }
        Ok(ToppedUp {
            state: entry.state.clone(),
            prior_limit: Some(prior_limit),
        })
    }

    async fn state(&self, grant_id: &str) -> Result<Option<BudgetState>, TenancyError> {
        Ok(self.lock().get(grant_id).map(|entry| entry.state.clone()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn own_data_budget_ids_are_record_ids_one_per_tenant_and_dataset() {
        let tenant: TenantId = "6f2c8a2e-1111-4222-8333-444455556666"
            .parse()
            .expect("tenant");
        let other: TenantId = "0d9e7c66-2222-4333-8444-555566667777"
            .parse()
            .expect("tenant");
        let health = ConnectorSlug::new("health").expect("slug");
        let labs = ConnectorSlug::new("labs").expect("slug");
        let id = own_data_budget_id(tenant, &health);
        assert!(id.parse::<RecordId>().is_ok(), "{id}");
        assert_eq!(id, own_data_budget_id(tenant, &health));
        assert_ne!(id, own_data_budget_id(tenant, &labs));
        assert_ne!(id, own_data_budget_id(other, &health));
        // Pinned: a changed derivation would orphan every stored budget.
        assert_eq!(id, PINNED_OWN_DATA_BUDGET_ID);
    }

    const PINNED_OWN_DATA_BUDGET_ID: &str = "86a7aa6c-532a-86b8-9841-0214a159e7b6";

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_memory_ledger_passes_the_conformance_checks() {
        crate::conformance::budget_ledger_conformance(Arc::new(InMemoryBudgetLedger::default()))
            .await;
    }
}
