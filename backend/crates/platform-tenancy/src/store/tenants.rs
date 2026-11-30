//! [`TenantRegistry`] in the registry store.
//!
//! ```text
//! control/registry/tenants/{tenant}.json                   the tenant's record
//! control/registry/subscriptions/{subscription hash}.json  its tenant id
//! ```
//!
//! A provision writes the subscription's key, then the tenant's record,
//! each create-only. Racing provisions of one subscription all go on with
//! the tenant id in the key that was written first, and the first record
//! written for that tenant wins. A key whose record is missing is a
//! provision that stopped, or one still running: lookups treat the
//! subscription as unknown until a provision (the webhook's retry)
//! finishes it. Status and connector changes are update-if-unchanged
//! writes of the record, so a status event's check and its change are one
//! step.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use platform_core::TenantId;
use platform_storage::{TenantPaths, VaultPath};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Change, RegistryStore, Schema, Unavailable, unreadable};
use crate::{
    StatusOutcome, TenancyError, TenantRecord, TenantRegistry, TenantStatus, apply_status, now_iso,
};

/// [`TenantRegistry`] over the registry store: durable, and the same for
/// every instance over one bucket.
pub struct VaultTenantRegistry {
    store: RegistryStore,
    /// Connector slugs seeded (disabled) at provisioning time.
    default_connectors: Vec<String>,
}

/// A tenant's stored record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTenant {
    schema: Schema,
    tenant_id: TenantId,
    status: StoredStatus,
    status_changed_at: Option<DateTime<Utc>>,
    subscription_id: String,
    customer_id: String,
    plan: String,
    connectors: BTreeMap<String, bool>,
    created_at: String,
    updated_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredStatus {
    Active,
    Suspended,
    Canceled,
}

/// A subscription's key: the tenant it maps to.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscriptionKey {
    schema: Schema,
    tenant_id: TenantId,
}

impl From<TenantStatus> for StoredStatus {
    fn from(status: TenantStatus) -> Self {
        match status {
            TenantStatus::Active => Self::Active,
            TenantStatus::Suspended => Self::Suspended,
            TenantStatus::Canceled => Self::Canceled,
        }
    }
}

impl From<StoredStatus> for TenantStatus {
    fn from(status: StoredStatus) -> Self {
        match status {
            StoredStatus::Active => Self::Active,
            StoredStatus::Suspended => Self::Suspended,
            StoredStatus::Canceled => Self::Canceled,
        }
    }
}

impl StoredTenant {
    fn of(record: &TenantRecord) -> Self {
        Self {
            schema: Schema,
            tenant_id: record.tenant_id,
            status: record.status.into(),
            status_changed_at: record.status_changed_at,
            subscription_id: record.subscription_id.clone(),
            customer_id: record.customer_id.clone(),
            plan: record.plan.clone(),
            connectors: record
                .connectors
                .iter()
                .map(|(slug, enabled)| (slug.clone(), *enabled))
                .collect(),
            created_at: record.created_at_iso.clone(),
            updated_at: record.updated_at_iso.clone(),
        }
    }

    /// The record, if it is the one stored at `path` for `tenant` and its
    /// times are RFC 3339.
    fn into_record(self, tenant: TenantId, path: &VaultPath) -> Result<TenantRecord, Unavailable> {
        if self.tenant_id != tenant {
            return Err(unreadable(path, &"the record names another tenant"));
        }
        if [&self.created_at, &self.updated_at]
            .iter()
            .any(|time| DateTime::parse_from_rfc3339(time).is_err())
        {
            return Err(unreadable(path, &"a time is not RFC 3339"));
        }
        Ok(TenantRecord {
            tenant_id: self.tenant_id,
            status: self.status.into(),
            status_changed_at: self.status_changed_at,
            subscription_id: self.subscription_id,
            customer_id: self.customer_id,
            plan: self.plan,
            connectors: self.connectors.into_iter().collect(),
            created_at_iso: self.created_at,
            updated_at_iso: self.updated_at,
        })
    }
}

/// `record`, if it belongs to `subscription_id`: a key that names another
/// subscription's tenant contradicts itself.
fn of_subscription(
    record: TenantRecord,
    subscription_id: &str,
) -> Result<TenantRecord, Unavailable> {
    if record.subscription_id == subscription_id {
        Ok(record)
    } else {
        Err(unreadable(
            &TenantPaths::registry_tenant(record.tenant_id),
            &"a subscription key names another subscription's tenant",
        ))
    }
}

impl VaultTenantRegistry {
    pub(super) fn new(store: RegistryStore, default_connectors: Vec<String>) -> Self {
        Self {
            store,
            default_connectors,
        }
    }

    fn key_path(subscription_id: &str) -> VaultPath {
        TenantPaths::registry_subscription(&Sha256::digest(subscription_id.as_bytes()).into())
    }

    /// The tenant `subscription_id` maps to, if its key exists.
    async fn tenant_of(&self, subscription_id: &str) -> Result<Option<TenantId>, Unavailable> {
        let key = self
            .store
            .read::<SubscriptionKey>(&Self::key_path(subscription_id))
            .await?;
        Ok(key.map(|(key, _)| key.tenant_id))
    }

    /// `tenant`'s record, if it exists.
    async fn record(&self, tenant: TenantId) -> Result<Option<TenantRecord>, Unavailable> {
        let path = TenantPaths::registry_tenant(tenant);
        match self.store.read::<StoredTenant>(&path).await? {
            Some((stored, _)) => stored.into_record(tenant, &path).map(Some),
            None => Ok(None),
        }
    }

    /// A new tenant's record, as this call would provision it.
    fn new_record(
        &self,
        tenant_id: TenantId,
        subscription_id: &str,
        customer_id: &str,
        plan: &str,
    ) -> TenantRecord {
        let now = now_iso();
        TenantRecord {
            tenant_id,
            status: TenantStatus::Active,
            status_changed_at: None,
            subscription_id: subscription_id.to_owned(),
            customer_id: customer_id.to_owned(),
            plan: plan.to_owned(),
            connectors: self
                .default_connectors
                .iter()
                .map(|slug| (slug.clone(), false))
                .collect(),
            created_at_iso: now.clone(),
            updated_at_iso: now,
        }
    }
}

#[async_trait]
impl TenantRegistry for VaultTenantRegistry {
    async fn provision(
        &self,
        subscription_id: &str,
        customer_id: &str,
        plan: &str,
    ) -> Result<TenantRecord, TenancyError> {
        let key = SubscriptionKey {
            schema: Schema,
            tenant_id: TenantId::generate(),
        };
        let (key, made_key) = self
            .store
            .claim(&Self::key_path(subscription_id), key)
            .await?;
        let tenant = key.tenant_id;
        // A key another call made usually has its record: return it as it
        // stands.
        if !made_key && let Some(record) = self.record(tenant).await? {
            return Ok(of_subscription(record, subscription_id)?);
        }
        // A new tenant, or one whose provision stopped after its key.
        let record = self.new_record(tenant, subscription_id, customer_id, plan);
        let path = TenantPaths::registry_tenant(tenant);
        if self.store.create(&path, &StoredTenant::of(&record)).await? {
            return Ok(record);
        }
        // Another call wrote the record first, and the first record wins.
        match self.record(tenant).await? {
            Some(record) => Ok(of_subscription(record, subscription_id)?),
            None => Err(unreadable(&path, &"a record vanished").into()),
        }
    }

    async fn get(&self, tenant: TenantId) -> Result<Option<TenantRecord>, TenancyError> {
        Ok(self.record(tenant).await?)
    }

    async fn get_by_subscription(
        &self,
        subscription_id: &str,
    ) -> Result<Option<TenantRecord>, TenancyError> {
        let Some(tenant) = self.tenant_of(subscription_id).await? else {
            return Ok(None);
        };
        match self.record(tenant).await? {
            Some(record) => Ok(Some(of_subscription(record, subscription_id)?)),
            // A provision that has not finished.
            None => Ok(None),
        }
    }

    async fn list(&self) -> Result<Vec<TenantRecord>, TenancyError> {
        let paths = self.store.list(&TenantPaths::registry_tenants()).await?;
        let mut tenants = Vec::with_capacity(paths.len());
        for path in &paths {
            match TenantPaths::registry_tenant_of(path) {
                Some(tenant) => tenants.push(tenant),
                None => return Err(unreadable(path, &"not a tenant record's path").into()),
            }
        }
        let stored = self.store.read_each::<StoredTenant>(paths.clone()).await?;
        let mut records = Vec::with_capacity(stored.len());
        for ((tenant, path), stored) in tenants.into_iter().zip(&paths).zip(stored) {
            // Records are never deleted, so one is missing only if an
            // operator removed it since the listing.
            if let Some(stored) = stored {
                records.push(stored.into_record(tenant, path)?);
            }
        }
        records.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(records)
    }

    async fn set_status(
        &self,
        subscription_id: &str,
        status: TenantStatus,
        occurred_at: DateTime<Utc>,
    ) -> Result<Option<StatusOutcome>, TenancyError> {
        let Some(tenant) = self.tenant_of(subscription_id).await? else {
            return Ok(None);
        };
        let path = TenantPaths::registry_tenant(tenant);
        let outcome = self
            .store
            .update(&path, |stored: StoredTenant| {
                let record = of_subscription(stored.into_record(tenant, &path)?, subscription_id)?;
                Ok(match apply_status(record, status, occurred_at) {
                    StatusOutcome::Applied(record) => {
                        Change::Write(StoredTenant::of(&record), StatusOutcome::Applied(record))
                    }
                    unchanged => Change::Keep(unchanged),
                })
            })
            .await?;
        Ok(outcome)
    }

    async fn set_connector(
        &self,
        tenant: TenantId,
        connector: &str,
        enabled: bool,
    ) -> Result<TenantRecord, TenancyError> {
        let path = TenantPaths::registry_tenant(tenant);
        self.store
            .update(&path, |stored: StoredTenant| {
                let mut record = stored.into_record(tenant, &path)?;
                record.connectors.insert(connector.to_owned(), enabled);
                record.updated_at_iso = now_iso();
                Ok(Change::Write(StoredTenant::of(&record), record))
            })
            .await?
            .ok_or(TenancyError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use chrono::TimeZone;
    use platform_storage::{ObjectStoreVault, VaultStore};

    use super::*;
    use crate::store::testing::FailingVault;

    const SEEDED: [&str; 2] = ["quickbooks", "odoo"];

    fn seeded() -> Vec<String> {
        SEEDED.map(str::to_owned).to_vec()
    }

    async fn registry_over(vault: Arc<dyn VaultStore>) -> VaultTenantRegistry {
        RegistryStore::open(vault)
            .await
            .expect("open the store")
            .tenants(seeded())
    }

    fn memory() -> Arc<dyn VaultStore> {
        Arc::new(ObjectStoreVault::new_in_memory())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vault_tenant_registry_passes_the_conformance_checks() {
        let registry = registry_over(memory()).await;
        crate::conformance::tenant_registry_conformance(Arc::new(registry), &SEEDED).await;
    }

    /// Two registries over one bucket, as two instances are, taking turns
    /// call by call, so every check reads through one what the other wrote,
    /// and racing calls land on both.
    struct TakingTurns {
        instances: [VaultTenantRegistry; 2],
        next: AtomicUsize,
    }

    impl TakingTurns {
        fn instance(&self) -> &VaultTenantRegistry {
            &self.instances[self.next.fetch_add(1, Ordering::Relaxed) % 2]
        }
    }

    #[async_trait]
    impl TenantRegistry for TakingTurns {
        async fn provision(
            &self,
            subscription_id: &str,
            customer_id: &str,
            plan: &str,
        ) -> Result<TenantRecord, TenancyError> {
            self.instance()
                .provision(subscription_id, customer_id, plan)
                .await
        }
        async fn get(&self, tenant: TenantId) -> Result<Option<TenantRecord>, TenancyError> {
            self.instance().get(tenant).await
        }
        async fn get_by_subscription(
            &self,
            subscription_id: &str,
        ) -> Result<Option<TenantRecord>, TenancyError> {
            self.instance().get_by_subscription(subscription_id).await
        }
        async fn list(&self) -> Result<Vec<TenantRecord>, TenancyError> {
            self.instance().list().await
        }
        async fn set_status(
            &self,
            subscription_id: &str,
            status: TenantStatus,
            occurred_at: DateTime<Utc>,
        ) -> Result<Option<StatusOutcome>, TenancyError> {
            self.instance()
                .set_status(subscription_id, status, occurred_at)
                .await
        }
        async fn set_connector(
            &self,
            tenant: TenantId,
            connector: &str,
            enabled: bool,
        ) -> Result<TenantRecord, TenancyError> {
            self.instance()
                .set_connector(tenant, connector, enabled)
                .await
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_instances_over_one_bucket_pass_the_conformance_checks() {
        let bucket = memory();
        let registry = TakingTurns {
            instances: [
                registry_over(bucket.clone()).await,
                registry_over(bucket).await,
            ],
            next: AtomicUsize::new(0),
        };
        crate::conformance::tenant_registry_conformance(Arc::new(registry), &SEEDED).await;
    }

    #[tokio::test]
    async fn a_restart_reads_back_every_tenant() {
        let bucket = memory();
        let at = Utc.with_ymd_and_hms(2026, 8, 3, 4, 5, 6).unwrap()
            + chrono::Duration::nanoseconds(123_456_789);
        let (written, listed) = {
            let registry = registry_over(bucket.clone()).await;
            let first = registry
                .provision("sub_restart_1", "cus_1", "pro")
                .await
                .expect("provision");
            registry
                .provision("sub_restart_2", "cus_2", "team")
                .await
                .expect("provision");
            registry
                .set_status("sub_restart_1", TenantStatus::Suspended, at)
                .await
                .expect("suspend");
            let written = registry
                .set_connector(first.tenant_id, "odoo", true)
                .await
                .expect("toggle");
            (written, registry.list().await.expect("list"))
            // The registry and its store are dropped here: closed.
        };
        assert_eq!(listed.len(), 2);

        let reopened = registry_over(bucket).await;
        assert_eq!(
            reopened.get(written.tenant_id).await.expect("get"),
            Some(written.clone()),
            "the record reads back exactly"
        );
        assert_eq!(written.status, TenantStatus::Suspended);
        assert_eq!(written.status_changed_at, Some(at), "to the nanosecond");
        assert_eq!(written.connectors.get("odoo"), Some(&true));
        assert_eq!(
            reopened
                .get_by_subscription("sub_restart_1")
                .await
                .expect("get"),
            Some(written.clone())
        );
        assert_eq!(reopened.list().await.expect("list"), listed);
        // A webhook retry after the restart still finds the tenant.
        let again = reopened
            .provision("sub_restart_1", "cus_1", "pro")
            .await
            .expect("provision");
        assert_eq!(again, written, "provision stays idempotent across restarts");
    }

    #[tokio::test]
    async fn records_are_versioned_json_under_control_registry() {
        let bucket = memory();
        let registry = registry_over(bucket.clone()).await;
        let record = registry
            .provision("sub_layout", "cus_1", "pro")
            .await
            .expect("provision");

        let key: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&VaultTenantRegistry::key_path("sub_layout"))
                .await
                .expect("the subscription key"),
        )
        .expect("JSON");
        assert_eq!(
            key,
            serde_json::json!({ "schema": 1, "tenant_id": record.tenant_id })
        );
        let key_path = VaultTenantRegistry::key_path("sub_layout");
        assert!(
            key_path
                .as_str()
                .starts_with("control/registry/subscriptions/"),
            "{key_path}"
        );
        assert!(
            !key_path.as_str().contains("sub_layout"),
            "the subscription id is hashed, never a path segment"
        );

        let stored: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_tenant(record.tenant_id))
                .await
                .expect("the tenant record"),
        )
        .expect("JSON");
        assert_eq!(stored["schema"], 1);
        assert_eq!(stored["tenant_id"], record.tenant_id.to_string());
        assert_eq!(stored["status"], "active");
        assert_eq!(stored["subscription_id"], "sub_layout");
        assert_eq!(
            stored["connectors"],
            serde_json::json!({ "odoo": false, "quickbooks": false })
        );
    }

    fn unavailable<T>(result: Result<T, TenancyError>) -> bool {
        matches!(result, Err(TenancyError::Unavailable))
    }

    /// Writes `bytes` over `tenant`'s record.
    async fn corrupt(bucket: &dyn VaultStore, tenant: TenantId, bytes: String) {
        bucket
            .put(&TenantPaths::registry_tenant(tenant), Bytes::from(bytes))
            .await
            .expect("corrupt");
    }

    #[tokio::test]
    async fn an_unreadable_or_inconsistent_record_fails_closed() {
        let bucket = memory();
        let registry = registry_over(bucket.clone()).await;
        let healthy = registry
            .provision("sub_healthy", "cus_1", "pro")
            .await
            .expect("provision");
        let good: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_tenant(healthy.tenant_id))
                .await
                .expect("record"),
        )
        .expect("JSON");
        let with = |field: &str, value: serde_json::Value| {
            let mut record = good.clone();
            record[field] = value;
            record.to_string()
        };
        let other = TenantId::generate().to_string();
        let cases = [
            "not json".to_owned(),
            with("schema", 2.into()),
            with("unexpected", true.into()),
            with("tenant_id", other.into()),
            with("status", "paused".into()),
            with("status_changed_at", "yesterday".into()),
            with("created_at", "not a time".into()),
            with("connectors", serde_json::json!({ "odoo": "yes" })),
            with("subscription_id", "sub_someone_else".into()),
        ];
        for (i, bad) in cases.into_iter().enumerate() {
            corrupt(&*bucket, healthy.tenant_id, bad.clone()).await;
            // Every case fails where the subscription is checked; all but
            // the last fail the id-only calls as well.
            let by_id = i < 8;
            assert!(
                unavailable(registry.get_by_subscription("sub_healthy").await),
                "case {i}: {bad}"
            );
            assert!(
                unavailable(
                    registry
                        .set_status("sub_healthy", TenantStatus::Suspended, Utc::now())
                        .await
                ),
                "case {i}: {bad}"
            );
            assert!(
                unavailable(registry.provision("sub_healthy", "cus_1", "pro").await),
                "case {i}: {bad}"
            );
            if by_id {
                assert!(
                    unavailable(registry.get(healthy.tenant_id).await),
                    "case {i}: {bad}"
                );
                assert!(unavailable(registry.list().await), "case {i}: {bad}");
                assert!(
                    unavailable(
                        registry
                            .set_connector(healthy.tenant_id, "odoo", true)
                            .await
                    ),
                    "case {i}: {bad}"
                );
            }
        }

        // One unreadable record among healthy ones fails the whole listing,
        // rather than leaving a tenant out.
        let bucket = memory();
        let registry = registry_over(bucket.clone()).await;
        registry
            .provision("sub_listed", "cus_1", "pro")
            .await
            .expect("provision");
        bucket
            .put(
                &TenantPaths::registry_tenant(TenantId::generate()),
                Bytes::from_static(b"{}"),
            )
            .await
            .expect("seed");
        assert!(matches!(
            registry.list().await,
            Err(TenancyError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn a_key_naming_another_subscriptions_tenant_fails_closed() {
        let bucket = memory();
        let registry = registry_over(bucket.clone()).await;
        let theirs = registry
            .provision("sub_theirs", "cus_1", "pro")
            .await
            .expect("provision");
        // A key pointed at a tenant of another subscription.
        bucket
            .put(
                &VaultTenantRegistry::key_path("sub_mine"),
                Bytes::from(
                    serde_json::json!({ "schema": 1, "tenant_id": theirs.tenant_id }).to_string(),
                ),
            )
            .await
            .expect("seed");
        for result in [
            registry.get_by_subscription("sub_mine").await,
            registry
                .provision("sub_mine", "cus_2", "pro")
                .await
                .map(Some),
        ] {
            assert!(
                matches!(result, Err(TenancyError::Unavailable)),
                "{result:?}"
            );
        }
        assert!(matches!(
            registry
                .set_status("sub_mine", TenantStatus::Canceled, Utc::now())
                .await,
            Err(TenancyError::Unavailable)
        ));
        assert_eq!(
            registry.get(theirs.tenant_id).await.expect("get"),
            Some(theirs),
            "their tenant is untouched"
        );
    }

    #[tokio::test]
    async fn a_provision_that_stopped_after_its_key_finishes_on_retry() {
        // The schema record and the subscription key are written, then the
        // store goes down before the tenant record.
        let vault = Arc::new(FailingVault::after_writes(2, false));
        let registry = registry_over(vault.clone()).await;
        let failed = registry.provision("sub_partial", "cus_1", "pro").await;
        assert!(
            matches!(failed, Err(TenancyError::Unavailable)),
            "{failed:?}"
        );
        let key: serde_json::Value = serde_json::from_slice(
            &vault
                .get(&VaultTenantRegistry::key_path("sub_partial"))
                .await
                .expect("the key was written"),
        )
        .expect("JSON");
        assert_eq!(
            registry
                .get_by_subscription("sub_partial")
                .await
                .expect("get"),
            None,
            "a provision that stopped provisions nothing yet"
        );
        assert!(
            registry
                .set_status("sub_partial", TenantStatus::Suspended, Utc::now())
                .await
                .expect("set status")
                .is_none(),
            "nor matches a status event"
        );
        assert!(registry.list().await.expect("list").is_empty());

        vault.recover();
        let record = registry
            .provision("sub_partial", "cus_1", "pro")
            .await
            .expect("the retry finishes it");
        assert_eq!(
            record.tenant_id.to_string(),
            key["tenant_id"],
            "under the tenant id the key holds"
        );
        assert_eq!(
            registry
                .get_by_subscription("sub_partial")
                .await
                .expect("get"),
            Some(record.clone())
        );
        assert_eq!(registry.list().await.expect("list"), vec![record]);
    }

    #[tokio::test]
    async fn a_store_outage_is_unavailable_never_absent() {
        let vault = Arc::new(FailingVault::after_writes(usize::MAX, false));
        let registry = registry_over(vault.clone()).await;
        let record = registry
            .provision("sub_outage", "cus_1", "pro")
            .await
            .expect("provision");

        let down = RegistryStore {
            vault: Arc::new(FailingVault::down()),
        }
        .tenants(seeded());
        assert!(unavailable(
            down.provision("sub_outage", "cus_1", "pro").await
        ));
        assert!(unavailable(down.get(record.tenant_id).await));
        assert!(unavailable(down.get_by_subscription("sub_outage").await));
        assert!(unavailable(down.list().await));
        assert!(unavailable(
            down.set_status("sub_outage", TenantStatus::Suspended, Utc::now())
                .await
        ));
        assert!(unavailable(
            down.set_connector(record.tenant_id, "odoo", true).await
        ));
    }
}
