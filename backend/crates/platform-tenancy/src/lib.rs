//! Control-plane registries: tenants, dataset grants, query budgets, and the
//! research catalog.
//!
//! This is operational metadata, distinct from the ciphertext vault's data.
//! Each registry is a trait with an in-memory implementation, and `store`
//! holds the durable backends, versioned records in the vault bucket (ADR
//! 0016): [`VaultTenantRegistry`], [`VaultGrantRegistry`],
//! [`VaultBudgetLedger`] and [`VaultCatalogRegistry`].
//!
//! Every call either answers from the store or fails with its error type's
//! `Unavailable` variant: the store failed, could not be reached, or holds
//! a record the backend cannot read. Absence, refusal and exhaustion are
//! answers and never `Unavailable`, and an outage is never reported as one
//! of them. A call that fails this way may still have been applied, so
//! callers report a backend failure and rely on the call's own idempotence,
//! or their retry rule, to converge. Idempotent calls settle a lost
//! uniqueness race themselves (a concurrent create of the same key returns
//! what the winner stored), so no call fails with a conflict.
//!
//! `conformance` (test-only, feature `test-support`) holds the checks
//! every backend's tests run.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use platform_core::TenantId;
use serde::Serialize;

pub mod budget;
pub mod catalog;
#[cfg(feature = "test-support")]
pub mod conformance;
pub mod grants;
pub mod store;
pub use budget::{
    BudgetError, BudgetLedger, BudgetState, InMemoryBudgetLedger, Opened, ToppedUp,
    own_data_budget_id,
};
pub use catalog::{
    AccessRequest, CatalogError, CatalogRegistry, DataDictionary, DatasetListing, DictionaryColumn,
    InMemoryCatalogRegistry, ListingDetails, RequestStatus, Resolution,
};
pub use grants::{DatasetGrant, GrantOutcome, GrantRegistry, InMemoryGrantRegistry, Reactivation};
pub use store::{
    OpenError, RegistryStore, VaultBudgetLedger, VaultCatalogRegistry, VaultGrantRegistry,
    VaultTenantRegistry,
};

#[derive(Debug, thiserror::Error)]
pub enum TenancyError {
    /// No such tenant ([`TenantRegistry::set_connector`]).
    #[error("tenant not found")]
    NotFound,
    /// The registry's store failed, could not be reached, or holds a record
    /// the backend cannot read. The call may have been applied.
    #[error("registry backend unavailable")]
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantStatus {
    Active,
    /// Paused; a newer resume reactivates it.
    Suspended,
    /// Final: no billing event changes it.
    Canceled,
}

/// Result of [`TenantRegistry::set_status`]. Every variant carries the
/// record as it stands, so callers can audit without a second read.
#[derive(Debug, Clone)]
pub enum StatusOutcome {
    /// The change was applied.
    Applied(TenantRecord),
    /// Not applied: the event is not newer than the last applied change.
    Stale(TenantRecord),
    /// Not applied: the tenant is canceled.
    Canceled(TenantRecord),
}

/// One tenant's control-plane record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TenantRecord {
    pub tenant_id: TenantId,
    pub status: TenantStatus,
    /// `occurred_at` of the billing event that last set `status`; older
    /// events arriving later are not applied, except a cancel.
    pub status_changed_at: Option<DateTime<Utc>>,
    /// Merchant-of-Record subscription id (Paddle) — the idempotency key.
    pub subscription_id: String,
    pub customer_id: String,
    pub plan: String,
    /// Connector slug → enabled. Toggled from the admin console.
    pub connectors: HashMap<String, bool>,
    pub created_at_iso: String,
    pub updated_at_iso: String,
}

pub(crate) fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// [`TenantRegistry::set_status`]'s rule, shared by every backend: what a
/// status event does to `record`, with the changed record when it applies.
pub(crate) fn apply_status(
    mut record: TenantRecord,
    status: TenantStatus,
    occurred_at: DateTime<Utc>,
) -> StatusOutcome {
    if record.status == TenantStatus::Canceled {
        return StatusOutcome::Canceled(record);
    }
    let stale = status != TenantStatus::Canceled
        && record.status_changed_at.is_some_and(|last| {
            occurred_at < last || (occurred_at == last && status == TenantStatus::Active)
        });
    if stale {
        return StatusOutcome::Stale(record);
    }
    record.status = status;
    record.status_changed_at = Some(occurred_at);
    record.updated_at_iso = now_iso();
    StatusOutcome::Applied(record)
}

/// Random opaque id for registry records, in canonical form.
pub(crate) fn new_id() -> String {
    platform_core::RecordId::generate().to_string()
}

/// Checked for every backend by `conformance::tenant_registry_conformance`.
#[async_trait]
pub trait TenantRegistry: Send + Sync {
    /// Provision a tenant for a subscription: a new tenant is Active, with
    /// the registry's default connectors, each disabled. Idempotent on
    /// `subscription_id`: a repeated call (webhook retry), concurrent ones
    /// included, returns the existing record unchanged, never reactivating
    /// it, and does not mint a new tenant.
    async fn provision(
        &self,
        subscription_id: &str,
        customer_id: &str,
        plan: &str,
    ) -> Result<TenantRecord, TenancyError>;

    async fn get(&self, tenant: TenantId) -> Result<Option<TenantRecord>, TenancyError>;
    async fn get_by_subscription(
        &self,
        subscription_id: &str,
    ) -> Result<Option<TenantRecord>, TenancyError>;
    async fn list(&self) -> Result<Vec<TenantRecord>, TenancyError>;

    /// Set status by subscription id (cancel, pause and resume events).
    /// Nothing changes a `Canceled` tenant. `Canceled` applies whatever its
    /// `occurred_at`; otherwise only an event that occurred after the last
    /// applied change applies, and on a tie only `Suspended`. `None` for an
    /// unknown subscription.
    async fn set_status(
        &self,
        subscription_id: &str,
        status: TenantStatus,
        occurred_at: DateTime<Utc>,
    ) -> Result<Option<StatusOutcome>, TenancyError>;

    /// Toggle a connector for a tenant (admin console).
    /// [`TenancyError::NotFound`] for an unknown tenant.
    async fn set_connector(
        &self,
        tenant: TenantId,
        connector: &str,
        enabled: bool,
    ) -> Result<TenantRecord, TenancyError>;
}

#[derive(Default)]
struct Inner {
    by_tenant: HashMap<TenantId, TenantRecord>,
    by_subscription: HashMap<String, TenantId>,
}

/// In-memory registry; not durable across restarts.
#[derive(Default)]
pub struct InMemoryTenantRegistry {
    inner: Mutex<Inner>,
    /// Connector slugs seeded (disabled) at provisioning time.
    default_connectors: Vec<String>,
}

impl InMemoryTenantRegistry {
    pub fn new(default_connectors: Vec<String>) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            default_connectors,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("tenant registry lock")
    }
}

#[async_trait]
impl TenantRegistry for InMemoryTenantRegistry {
    async fn provision(
        &self,
        subscription_id: &str,
        customer_id: &str,
        plan: &str,
    ) -> Result<TenantRecord, TenancyError> {
        let mut inner = self.lock();
        if let Some(tenant) = inner.by_subscription.get(subscription_id).copied() {
            return Ok(inner.by_tenant[&tenant].clone());
        }

        let tenant_id = TenantId::generate();
        let now = now_iso();
        let connectors = self
            .default_connectors
            .iter()
            .map(|slug| (slug.clone(), false))
            .collect();
        let record = TenantRecord {
            tenant_id,
            status: TenantStatus::Active,
            status_changed_at: None,
            subscription_id: subscription_id.to_owned(),
            customer_id: customer_id.to_owned(),
            plan: plan.to_owned(),
            connectors,
            created_at_iso: now.clone(),
            updated_at_iso: now,
        };
        inner
            .by_subscription
            .insert(subscription_id.to_owned(), tenant_id);
        inner.by_tenant.insert(tenant_id, record.clone());
        Ok(record)
    }

    async fn get(&self, tenant: TenantId) -> Result<Option<TenantRecord>, TenancyError> {
        Ok(self.lock().by_tenant.get(&tenant).cloned())
    }

    async fn get_by_subscription(
        &self,
        subscription_id: &str,
    ) -> Result<Option<TenantRecord>, TenancyError> {
        let inner = self.lock();
        Ok(inner
            .by_subscription
            .get(subscription_id)
            .and_then(|t| inner.by_tenant.get(t))
            .cloned())
    }

    async fn list(&self) -> Result<Vec<TenantRecord>, TenancyError> {
        let mut records: Vec<_> = self.lock().by_tenant.values().cloned().collect();
        records.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(records)
    }

    async fn set_status(
        &self,
        subscription_id: &str,
        status: TenantStatus,
        occurred_at: DateTime<Utc>,
    ) -> Result<Option<StatusOutcome>, TenancyError> {
        let mut inner = self.lock();
        let Some(tenant) = inner.by_subscription.get(subscription_id).copied() else {
            return Ok(None);
        };
        let record = inner.by_tenant.get_mut(&tenant).expect("indexed record");
        let outcome = apply_status(record.clone(), status, occurred_at);
        if let StatusOutcome::Applied(applied) = &outcome {
            *record = applied.clone();
        }
        Ok(Some(outcome))
    }

    async fn set_connector(
        &self,
        tenant: TenantId,
        connector: &str,
        enabled: bool,
    ) -> Result<TenantRecord, TenancyError> {
        let mut inner = self.lock();
        let record = inner
            .by_tenant
            .get_mut(&tenant)
            .ok_or(TenancyError::NotFound)?;
        record.connectors.insert(connector.to_owned(), enabled);
        record.updated_at_iso = now_iso();
        Ok(record.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_memory_tenant_registry_passes_the_conformance_checks() {
        let seeded = ["quickbooks", "odoo"];
        let registry = InMemoryTenantRegistry::new(seeded.map(str::to_owned).to_vec());
        crate::conformance::tenant_registry_conformance(Arc::new(registry), &seeded).await;
    }
}
