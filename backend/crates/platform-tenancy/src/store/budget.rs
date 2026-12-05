//! [`BudgetLedger`] in the registry store.
//!
//! ```text
//! control/registry/budgets/{grant}.json           limit, spent, applied top-up keys
//! control/registry/own-data-budgets/{id}.json      the same, for own-data queries (ADR 0018)
//! ```
//!
//! One record per grant, and every change to it is one update-if-unchanged
//! write: a charge refuses or spends against the entry it read, so
//! concurrent charges from any number of instances never pass the limit
//! and none is lost, and a keyed top-up checks and records its key in the
//! entry it writes. An entry is created by a create-only write, `open`'s
//! or a keyed top-up's, which records its key in that same write, so a
//! keyed top-up that fails leaves no entry and "has an entry" means
//! "funded".

use std::collections::BTreeSet;

use async_trait::async_trait;
use platform_core::RecordId;
use platform_storage::{TenantPaths, VaultPath};
use serde::{Deserialize, Serialize};

use super::{Change, RegistryStore, Schema, Unavailable, unreadable, unstorable};
use crate::{BudgetError, BudgetLedger, BudgetState, Opened, TenancyError, ToppedUp};

/// [`BudgetLedger`] over the registry store: durable, and the same for every
/// instance over one bucket.
pub struct VaultBudgetLedger {
    store: RegistryStore,
    /// Where an entry is stored: grants' budgets or own-data budgets.
    path: fn(RecordId) -> VaultPath,
}

/// A grant's stored budget entry.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBudget {
    schema: Schema,
    grant_id: RecordId,
    limit: u64,
    spent: u64,
    /// The keys whose keyed top-up has been applied.
    applied: BTreeSet<String>,
}

impl StoredBudget {
    fn new(grant: RecordId, limit: u64) -> Self {
        Self {
            schema: Schema,
            grant_id: grant,
            limit,
            spent: 0,
            applied: BTreeSet::new(),
        }
    }

    fn state(&self) -> BudgetState {
        BudgetState {
            grant_id: self.grant_id.to_string(),
            limit: self.limit,
            spent: self.spent,
        }
    }

    /// The entry, if it is the one stored at `path` for `grant` and spends
    /// no more than its limit.
    fn checked(self, grant: RecordId, path: &VaultPath) -> Result<Self, Unavailable> {
        if self.grant_id != grant {
            return Err(unreadable(path, &"the entry names another grant"));
        }
        if self.spent > self.limit {
            return Err(unreadable(path, &"the entry spends more than its limit"));
        }
        Ok(self)
    }
}

impl VaultBudgetLedger {
    pub(super) fn new(store: RegistryStore) -> Self {
        Self {
            store,
            path: TenantPaths::registry_budget,
        }
    }

    pub(super) fn own_data(store: RegistryStore) -> Self {
        Self {
            store,
            path: TenantPaths::registry_own_data_budget,
        }
    }

    /// `grant_id` and its entry's path, if it is a record id: no entry is
    /// stored under anything else, so a charge naming one finds none.
    fn entry_path(&self, grant_id: &str) -> Option<(RecordId, VaultPath)> {
        let grant: RecordId = grant_id.parse().ok()?;
        Some((grant, (self.path)(grant)))
    }
}

#[async_trait]
impl BudgetLedger for VaultBudgetLedger {
    async fn open(&self, grant_id: &str, limit: u64) -> Result<Opened, TenancyError> {
        let Some((grant, path)) = self.entry_path(grant_id) else {
            return Err(unstorable("a budget entry for a grant id that is not a record id").into());
        };
        let entry = StoredBudget::new(grant, limit);
        if self.store.create(&path, &entry).await? {
            return Ok(Opened {
                state: entry.state(),
                inserted: true,
            });
        }
        // An entry exists, and is returned as it stands.
        match self.store.read::<StoredBudget>(&path).await? {
            Some((stored, _)) => Ok(Opened {
                state: stored.checked(grant, &path)?.state(),
                inserted: false,
            }),
            None => Err(unreadable(&path, &"an entry vanished").into()),
        }
    }

    async fn charge(&self, grant_id: &str, cost: u64) -> Result<BudgetState, BudgetError> {
        let Some((grant, path)) = self.entry_path(grant_id) else {
            return Err(BudgetError::UnknownGrant);
        };
        let charged = self
            .store
            .update(&path, |stored: StoredBudget| {
                let mut entry = stored.checked(grant, &path)?;
                if entry.state().remaining() < cost {
                    return Ok(Change::Keep(Err(entry.state())));
                }
                entry.spent += cost;
                let state = entry.state();
                Ok(Change::Write(entry, Ok(state)))
            })
            .await?;
        match charged {
            None => Err(BudgetError::UnknownGrant),
            Some(Ok(state)) => Ok(state),
            Some(Err(standing)) => Err(BudgetError::Exhausted(standing)),
        }
    }

    async fn top_up(&self, grant_id: &str, additional: u64) -> Result<ToppedUp, BudgetError> {
        let Some((grant, path)) = self.entry_path(grant_id) else {
            return Err(BudgetError::UnknownGrant);
        };
        let topped = self
            .store
            .update(&path, |stored: StoredBudget| {
                let mut entry = stored.checked(grant, &path)?;
                let prior_limit = entry.limit;
                entry.limit = entry.limit.saturating_add(additional);
                let topped = ToppedUp {
                    state: entry.state(),
                    prior_limit: Some(prior_limit),
                };
                Ok(if entry.limit == prior_limit {
                    Change::Keep(topped)
                } else {
                    Change::Write(entry, topped)
                })
            })
            .await?;
        topped.ok_or(BudgetError::UnknownGrant)
    }

    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<ToppedUp, BudgetError> {
        let Some((grant, path)) = self.entry_path(grant_id) else {
            return Err(unstorable("a budget entry for a grant id that is not a record id").into());
        };
        let topped = self
            .store
            .upsert(
                &path,
                || {
                    // A new entry starts at this top-up, with its key.
                    let mut entry = StoredBudget::new(grant, additional);
                    entry.applied.insert(key.to_owned());
                    let state = entry.state();
                    (
                        entry,
                        ToppedUp {
                            state,
                            prior_limit: None,
                        },
                    )
                },
                |stored: StoredBudget| {
                    let mut entry = stored.checked(grant, &path)?;
                    let prior_limit = Some(entry.limit);
                    if !entry.applied.insert(key.to_owned()) {
                        // Applied before: a retry adds nothing.
                        return Ok(Change::Keep(ToppedUp {
                            state: entry.state(),
                            prior_limit,
                        }));
                    }
                    entry.limit = entry.limit.saturating_add(additional);
                    let state = entry.state();
                    Ok(Change::Write(entry, ToppedUp { state, prior_limit }))
                },
            )
            .await?;
        Ok(topped)
    }

    async fn state(&self, grant_id: &str) -> Result<Option<BudgetState>, TenancyError> {
        let Some((grant, path)) = self.entry_path(grant_id) else {
            return Ok(None);
        };
        match self.store.read::<StoredBudget>(&path).await? {
            Some((stored, _)) => Ok(Some(stored.checked(grant, &path)?.state())),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use std::str::FromStr;

    use bytes::Bytes;
    use platform_storage::{ObjectStoreVault, VaultStore};

    use super::*;
    use crate::store::testing::FailingVault;

    async fn ledger_over(vault: Arc<dyn VaultStore>) -> VaultBudgetLedger {
        RegistryStore::open(vault)
            .await
            .expect("open the store")
            .budgets()
    }

    fn memory() -> Arc<dyn VaultStore> {
        Arc::new(ObjectStoreVault::new_in_memory())
    }

    fn fresh() -> String {
        RecordId::generate().to_string()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vault_budget_ledger_passes_the_conformance_checks() {
        let ledger = ledger_over(memory()).await;
        crate::conformance::budget_ledger_conformance(Arc::new(ledger)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn own_data_ledger_passes_the_conformance_checks() {
        let store = RegistryStore::open(memory()).await.expect("open the store");
        crate::conformance::budget_ledger_conformance(Arc::new(store.own_data_budgets())).await;
    }

    #[tokio::test]
    async fn own_data_budgets_are_stored_apart_from_grants_budgets() {
        let bucket = memory();
        let store = RegistryStore::open(bucket.clone())
            .await
            .expect("open the store");
        let (grants, own_data) = (store.budgets(), store.own_data_budgets());
        let id = fresh();
        own_data.open(&id, 5).await.expect("open");
        own_data.charge(&id, 2).await.expect("charge");
        assert_eq!(grants.state(&id).await.expect("state"), None);
        grants.open(&id, 9).await.expect("open");
        assert_eq!(
            own_data
                .state(&id)
                .await
                .expect("state")
                .map(|s| (s.limit, s.spent)),
            Some((5, 2))
        );
        let record = RecordId::from_str(&id).expect("id");
        let stored = bucket
            .get(&TenantPaths::registry_own_data_budget(record))
            .await
            .expect("the own-data entry");
        assert!(
            std::str::from_utf8(&stored)
                .expect("utf-8")
                .contains(r#""spent":2"#)
        );
    }

    /// Two ledgers over one bucket, as two instances are, taking turns call
    /// by call: the 256 racing charges of the suite land on both.
    struct TakingTurns {
        instances: [VaultBudgetLedger; 2],
        next: AtomicUsize,
    }

    impl TakingTurns {
        fn instance(&self) -> &VaultBudgetLedger {
            &self.instances[self.next.fetch_add(1, Ordering::Relaxed) % 2]
        }
    }

    #[async_trait]
    impl BudgetLedger for TakingTurns {
        async fn open(&self, grant_id: &str, limit: u64) -> Result<Opened, TenancyError> {
            self.instance().open(grant_id, limit).await
        }
        async fn charge(&self, grant_id: &str, cost: u64) -> Result<BudgetState, BudgetError> {
            self.instance().charge(grant_id, cost).await
        }
        async fn top_up(&self, grant_id: &str, additional: u64) -> Result<ToppedUp, BudgetError> {
            self.instance().top_up(grant_id, additional).await
        }
        async fn top_up_once(
            &self,
            grant_id: &str,
            key: &str,
            additional: u64,
        ) -> Result<ToppedUp, BudgetError> {
            self.instance().top_up_once(grant_id, key, additional).await
        }
        async fn state(&self, grant_id: &str) -> Result<Option<BudgetState>, TenancyError> {
            self.instance().state(grant_id).await
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_instances_over_one_bucket_pass_the_conformance_checks() {
        let bucket = memory();
        let ledger = TakingTurns {
            instances: [ledger_over(bucket.clone()).await, ledger_over(bucket).await],
            next: AtomicUsize::new(0),
        };
        crate::conformance::budget_ledger_conformance(Arc::new(ledger)).await;
    }

    #[tokio::test]
    async fn a_restart_reads_back_every_entry() {
        let bucket = memory();
        let (grant, keyed) = (fresh(), fresh());
        let written = {
            let ledger = ledger_over(bucket.clone()).await;
            ledger.open(&grant, 10).await.expect("open");
            ledger.charge(&grant, 3).await.expect("charge");
            ledger.top_up(&grant, u64::MAX).await.expect("top up");
            ledger
                .top_up_once(&keyed, "request-1", 4)
                .await
                .expect("keyed top-up");
            ledger.state(&grant).await.expect("state").expect("entry")
        };
        assert_eq!((written.limit, written.spent), (u64::MAX, 3));

        let reopened = ledger_over(bucket).await;
        assert_eq!(
            reopened.state(&grant).await.expect("state"),
            Some(written),
            "a saturated limit and the spend read back exactly"
        );
        assert!(
            !reopened.open(&grant, 1).await.expect("open").inserted,
            "a re-grant after the restart never resets spend"
        );
        let again = reopened
            .top_up_once(&keyed, "request-1", 4)
            .await
            .expect("keyed top-up");
        assert_eq!(
            (again.state.limit, again.added()),
            (4, 0),
            "an applied key stays applied"
        );
    }

    #[tokio::test]
    async fn entries_are_versioned_json_with_exact_integers() {
        let bucket = memory();
        let ledger = ledger_over(bucket.clone()).await;
        let grant = fresh();
        ledger
            .top_up_once(&grant, "request-1", u64::MAX)
            .await
            .expect("keyed top-up");
        ledger.charge(&grant, 2).await.expect("charge");
        let path = TenantPaths::registry_budget(grant.parse().expect("id"));
        let stored = bucket.get(&path).await.expect("the entry");
        assert_eq!(
            std::str::from_utf8(&stored).expect("utf-8"),
            format!(
                r#"{{"schema":1,"grant_id":"{grant}","limit":18446744073709551615,"spent":2,"applied":["request-1"]}}"#
            )
        );
    }

    #[tokio::test]
    async fn an_unreadable_or_inconsistent_entry_fails_closed() {
        let bucket = memory();
        let ledger = ledger_over(bucket.clone()).await;
        let grant = fresh();
        ledger.open(&grant, 10).await.expect("open");
        let path = TenantPaths::registry_budget(grant.parse().expect("id"));
        let entry = |limit: &str, spent: &str, extra: &str| {
            format!(
                r#"{{"schema":1,"grant_id":"{grant}","limit":{limit},"spent":{spent},"applied":[]{extra}}}"#
            )
        };
        let other = fresh();
        let cases = [
            "not json".to_owned(),
            entry("5", "6", ""),
            entry("-1", "0", ""),
            entry("10.0", "0", ""),
            entry("1e3", "0", ""),
            entry("18446744073709551616", "0", ""),
            entry("10", "0", r#","bonus":1"#),
            entry("10", "0", "").replace(r#""schema":1"#, r#""schema":2"#),
            entry("10", "0", "").replace(&grant, &other),
            entry("10", "0", "").replace(r#""applied":[]"#, r#""applied":[1]"#),
        ];
        for (i, bad) in cases.into_iter().enumerate() {
            bucket
                .put(&path, Bytes::from(bad.clone()))
                .await
                .expect("corrupt");
            let open = ledger.open(&grant, 1).await;
            assert!(
                matches!(open, Err(TenancyError::Unavailable)),
                "case {i}: {bad}: {open:?}"
            );
            for result in [
                ledger.charge(&grant, 1).await.map(|_| ()),
                ledger.top_up(&grant, 1).await.map(|_| ()),
                ledger.top_up_once(&grant, "k", 1).await.map(|_| ()),
            ] {
                assert!(
                    matches!(result, Err(BudgetError::Unavailable)),
                    "case {i}: {bad}: {result:?}"
                );
            }
            let state = ledger.state(&grant).await;
            assert!(
                matches!(state, Err(TenancyError::Unavailable)),
                "case {i}: {bad}: {state:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_id_that_is_not_a_record_id_has_no_entry() {
        let ledger = ledger_over(memory()).await;
        let grant = fresh();
        ledger.open(&grant, 10).await.expect("open");
        for id in [
            grant.to_uppercase(),
            "not-a-grant".to_owned(),
            "../budgets/x".to_owned(),
            String::new(),
        ] {
            assert!(matches!(
                ledger.charge(&id, 1).await,
                Err(BudgetError::UnknownGrant)
            ));
            assert!(matches!(
                ledger.top_up(&id, 1).await,
                Err(BudgetError::UnknownGrant)
            ));
            assert_eq!(ledger.state(&id).await.expect("state"), None);
            // Creating an entry under it is refused, not stored elsewhere.
            assert!(matches!(
                ledger.open(&id, 1).await,
                Err(TenancyError::Unavailable)
            ));
            assert!(matches!(
                ledger.top_up_once(&id, "k", 1).await,
                Err(BudgetError::Unavailable)
            ));
        }
        assert_eq!(
            ledger
                .state(&grant)
                .await
                .expect("state")
                .expect("entry")
                .spent,
            0,
            "the canonical entry is untouched"
        );
    }

    #[tokio::test]
    async fn a_failed_keyed_top_up_leaves_no_entry_and_its_retry_funds_once() {
        // The schema record is written, then the store refuses writes.
        let vault = Arc::new(FailingVault::after_writes(1, false));
        let ledger = ledger_over(vault.clone()).await;
        let grant = fresh();
        assert!(matches!(
            ledger.top_up_once(&grant, "request-1", 5).await,
            Err(BudgetError::Unavailable)
        ));
        assert_eq!(
            ledger.state(&grant).await.expect("state"),
            None,
            "no placeholder entry: no entry means not funded"
        );
        vault.recover();
        let funded = ledger
            .top_up_once(&grant, "request-1", 5)
            .await
            .expect("retry");
        assert_eq!((funded.state.limit, funded.prior_limit), (5, None));
        let again = ledger
            .top_up_once(&grant, "request-1", 5)
            .await
            .expect("again");
        assert_eq!((again.state.limit, again.added()), (5, 0));
    }

    #[tokio::test]
    async fn a_store_outage_is_unavailable_never_exhaustion() {
        let bucket = memory();
        let ledger = ledger_over(bucket).await;
        let grant = fresh();
        ledger.open(&grant, 1).await.expect("open");
        let down = RegistryStore {
            vault: Arc::new(FailingVault::down()),
        }
        .budgets();
        assert!(matches!(
            down.charge(&grant, 1).await,
            Err(BudgetError::Unavailable)
        ));
        assert!(matches!(
            down.top_up(&grant, 1).await,
            Err(BudgetError::Unavailable)
        ));
        assert!(matches!(
            down.top_up_once(&grant, "k", 1).await,
            Err(BudgetError::Unavailable)
        ));
        assert!(matches!(
            down.open(&grant, 1).await,
            Err(TenancyError::Unavailable)
        ));
        assert!(matches!(
            down.state(&grant).await,
            Err(TenancyError::Unavailable)
        ));
    }
}
