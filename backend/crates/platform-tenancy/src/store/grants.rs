//! [`GrantRegistry`] in the registry store.
//!
//! ```text
//! control/registry/grants/{grant}.json                               the grant
//! control/registry/grant-keys/{steward}/{researcher}/{dataset}.json  its grant id
//! control/registry/grants-of/{tenant}/{grant}                        the tenant is a party (empty)
//! ```
//!
//! A grant is made by writing its key, then a marker for each party, then
//! its record, each create-only, so racing creates of one steward,
//! researcher and dataset all go on with the id in the key written first,
//! and the first record written wins. A key whose record is missing is a
//! creation that stopped, or one still running: lookups treat the grant as
//! absent, and the next create finishes it. Once the record exists, only
//! update-if-unchanged writes change it: a revoke raises its revocation
//! generation, and [`reactivate_if`](GrantRegistry::reactivate_if) checks
//! the generation in the same write, so it never undoes a revoke it did
//! not see. `create_unless_revoked` never writes an existing record, so a
//! revoke it races is never undone either.

use async_trait::async_trait;
use platform_core::{ConnectorSlug, RecordId, TenantId};
use platform_storage::{TenantPaths, VaultPath};
use serde::{Deserialize, Serialize};

use super::{
    Change, RegistryStore, Schema, Unavailable, times_are_rfc3339, unreadable, unstorable,
};
use crate::{DatasetGrant, GrantOutcome, GrantRegistry, Reactivation, TenancyError, now_iso};

/// [`GrantRegistry`] over the registry store: durable, and the same for
/// every instance over one bucket.
pub struct VaultGrantRegistry {
    store: RegistryStore,
}

/// A grant's stored record.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGrant {
    schema: Schema,
    grant_id: RecordId,
    steward: TenantId,
    researcher: TenantId,
    dataset: ConnectorSlug,
    revoked: bool,
    revocation_generation: u64,
    revoked_at: Option<String>,
    created_at: String,
    updated_at: String,
}

/// A grant's uniqueness key: the grant it maps to.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantKey {
    schema: Schema,
    grant_id: RecordId,
}

/// One grant's steward, researcher and dataset.
#[derive(Clone, Copy)]
struct Parties<'a> {
    steward: TenantId,
    researcher: TenantId,
    dataset: &'a ConnectorSlug,
}

impl StoredGrant {
    /// The record, if it is the one stored for `grant`, holds together, and
    /// (when given) belongs to `parties`: a key naming another grant's
    /// record contradicts itself.
    fn checked(
        self,
        grant: RecordId,
        parties: Option<Parties<'_>>,
        path: &VaultPath,
    ) -> Result<Self, Unavailable> {
        if self.grant_id != grant {
            return Err(unreadable(path, &"the record names another grant"));
        }
        if self.revoked && self.revocation_generation == 0 {
            return Err(unreadable(path, &"a revoked grant was never revoked"));
        }
        if (self.revocation_generation == 0) != self.revoked_at.is_none() {
            return Err(unreadable(
                path,
                &"the revoke time and the revocation generation disagree",
            ));
        }
        let times = [&self.created_at, &self.updated_at]
            .into_iter()
            .chain(self.revoked_at.as_ref());
        if !times_are_rfc3339(times) {
            return Err(unreadable(path, &"a time is not RFC 3339"));
        }
        if let Some(parties) = parties
            && (self.steward, self.researcher, &self.dataset)
                != (parties.steward, parties.researcher, parties.dataset)
        {
            return Err(unreadable(
                path,
                &"a grant key names the grant of other parties",
            ));
        }
        Ok(self)
    }

    fn grant(&self) -> DatasetGrant {
        DatasetGrant {
            grant_id: self.grant_id.to_string(),
            steward_tenant: self.steward,
            researcher_tenant: self.researcher,
            connector: self.dataset.to_string(),
            revoked: self.revoked,
            revocation_generation: self.revocation_generation,
            revoked_at_iso: self.revoked_at.clone(),
            created_at_iso: self.created_at.clone(),
            updated_at_iso: self.updated_at.clone(),
        }
    }
}

impl VaultGrantRegistry {
    pub(super) fn new(store: RegistryStore) -> Self {
        Self { store }
    }

    /// The grant `grant`, checked; `None` if its record does not exist.
    async fn record(
        &self,
        grant: RecordId,
        parties: Option<Parties<'_>>,
    ) -> Result<Option<StoredGrant>, Unavailable> {
        let path = TenantPaths::registry_grant(grant);
        match self.store.read::<StoredGrant>(&path).await? {
            Some((stored, _)) => stored.checked(grant, parties, &path).map(Some),
            None => Ok(None),
        }
    }

    /// The grant of `parties`, found through its key; `None` without a key,
    /// or before its record is written.
    async fn by_key(&self, parties: Parties<'_>) -> Result<Option<StoredGrant>, Unavailable> {
        let key_path =
            TenantPaths::registry_grant_key(parties.steward, parties.researcher, parties.dataset);
        let Some((key, _)) = self.store.read::<GrantKey>(&key_path).await? else {
            return Ok(None);
        };
        self.record(key.grant_id, Some(parties)).await
    }

    /// The grant of `parties` as it is stored, made first if there is none:
    /// its key, a marker for each party, then its record, each
    /// create-only. A creation that stopped partway is finished here.
    async fn ensure(&self, parties: Parties<'_>) -> Result<StoredGrant, Unavailable> {
        let key_path =
            TenantPaths::registry_grant_key(parties.steward, parties.researcher, parties.dataset);
        let key = GrantKey {
            schema: Schema,
            grant_id: RecordId::generate(),
        };
        let (key, made_key) = self.store.claim(&key_path, key).await?;
        let grant = key.grant_id;
        // A key another call made usually has its record.
        if !made_key && let Some(existing) = self.record(grant, Some(parties)).await? {
            return Ok(existing);
        }
        // A new grant, or one whose creation stopped after its key.
        for tenant in [parties.steward, parties.researcher] {
            self.store
                .mark(&TenantPaths::registry_grant_marker(tenant, grant))
                .await?;
        }
        let now = now_iso();
        let stored = StoredGrant {
            schema: Schema,
            grant_id: grant,
            steward: parties.steward,
            researcher: parties.researcher,
            dataset: parties.dataset.clone(),
            revoked: false,
            revocation_generation: 0,
            revoked_at: None,
            created_at: now.clone(),
            updated_at: now,
        };
        let path = TenantPaths::registry_grant(grant);
        if self.store.create(&path, &stored).await? {
            return Ok(stored);
        }
        // Another call wrote the record first, and the first record wins.
        match self.record(grant, Some(parties)).await? {
            Some(existing) => Ok(existing),
            None => Err(unreadable(&path, &"a record vanished")),
        }
    }
}

/// `connector` as a dataset slug; no grant exists for anything else.
fn dataset(connector: &str) -> Option<ConnectorSlug> {
    ConnectorSlug::new(connector).ok()
}

#[async_trait]
impl GrantRegistry for VaultGrantRegistry {
    async fn create(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<DatasetGrant, TenancyError> {
        let Some(dataset) = dataset(connector) else {
            return Err(unstorable("a grant on something that is not a dataset slug").into());
        };
        let parties = Parties {
            steward,
            researcher,
            dataset: &dataset,
        };
        let existing = self.ensure(parties).await?;
        if !existing.revoked {
            return Ok(existing.grant());
        }
        let grant = existing.grant_id;
        let path = TenantPaths::registry_grant(grant);
        let reactivated = self
            .store
            .update(&path, |stored: StoredGrant| {
                let mut record = stored.checked(grant, Some(parties), &path)?;
                if !record.revoked {
                    return Ok(Change::Keep(record.grant()));
                }
                record.revoked = false;
                record.updated_at = now_iso();
                let answer = record.grant();
                Ok(Change::Write(record, answer))
            })
            .await?;
        match reactivated {
            Some(grant) => Ok(grant),
            None => Err(unreadable(&path, &"a record vanished").into()),
        }
    }

    async fn create_unless_revoked(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<GrantOutcome, TenancyError> {
        let Some(dataset) = dataset(connector) else {
            return Err(unstorable("a grant on something that is not a dataset slug").into());
        };
        let stored = self
            .ensure(Parties {
                steward,
                researcher,
                dataset: &dataset,
            })
            .await?;
        let grant = stored.grant();
        Ok(if grant.revoked {
            GrantOutcome::Revoked(grant)
        } else {
            GrantOutcome::Active(grant)
        })
    }

    async fn reactivate_if(
        &self,
        steward: TenantId,
        grant_id: &str,
        expected: u64,
    ) -> Result<Option<Reactivation>, TenancyError> {
        let Ok(grant) = grant_id.parse::<RecordId>() else {
            return Ok(None);
        };
        let path = TenantPaths::registry_grant(grant);
        let outcome = self
            .store
            .update(&path, |stored: StoredGrant| {
                let mut record = stored.checked(grant, None, &path)?;
                // Another steward's grant looks like no grant at all.
                if record.steward != steward {
                    return Ok(Change::Keep(None));
                }
                if record.revocation_generation != expected {
                    return Ok(Change::Keep(Some(Reactivation::Changed(record.grant()))));
                }
                if !record.revoked {
                    return Ok(Change::Keep(Some(Reactivation::Active(record.grant()))));
                }
                record.revoked = false;
                record.updated_at = now_iso();
                let answer = Reactivation::Reactivated(record.grant());
                Ok(Change::Write(record, Some(answer)))
            })
            .await?;
        Ok(outcome.flatten())
    }

    async fn find(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        let Some(dataset) = dataset(connector) else {
            return Ok(None);
        };
        let stored = self
            .by_key(Parties {
                steward,
                researcher,
                dataset: &dataset,
            })
            .await?;
        Ok(stored.map(|stored| stored.grant()))
    }

    async fn get(&self, grant_id: &str) -> Result<Option<DatasetGrant>, TenancyError> {
        let Ok(grant) = grant_id.parse::<RecordId>() else {
            return Ok(None);
        };
        Ok(self.record(grant, None).await?.map(|stored| stored.grant()))
    }

    async fn find_active(
        &self,
        researcher: TenantId,
        steward: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        let found = self.find(steward, researcher, connector).await?;
        Ok(found.filter(|grant| !grant.revoked))
    }

    async fn revoke(
        &self,
        steward: TenantId,
        grant_id: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        let Ok(grant) = grant_id.parse::<RecordId>() else {
            return Ok(None);
        };
        let path = TenantPaths::registry_grant(grant);
        let revoked = self
            .store
            .update(&path, |stored: StoredGrant| {
                let mut record = stored.checked(grant, None, &path)?;
                // Unknown and someone else's grant are indistinguishable.
                if record.steward != steward {
                    return Ok(Change::Keep(None));
                }
                let Some(generation) = record.revocation_generation.checked_add(1) else {
                    return Err(unreadable(&path, &"the revocation generation is exhausted"));
                };
                let now = now_iso();
                record.revoked = true;
                record.revocation_generation = generation;
                record.revoked_at = Some(now.clone());
                record.updated_at = now;
                let answer = record.grant();
                Ok(Change::Write(record, Some(answer)))
            })
            .await?;
        Ok(revoked.flatten())
    }

    /// Each of the steward's grants on the dataset, found through the
    /// steward's markers, is revoked by its own update-if-unchanged write,
    /// as [`revoke`](GrantRegistry::revoke) revokes it, so a racing
    /// re-activation or revoke is never lost. A grant made after the
    /// markers are listed is not revoked.
    async fn revoke_all(
        &self,
        steward: TenantId,
        connector: &str,
    ) -> Result<Vec<DatasetGrant>, TenancyError> {
        let mut revoked = Vec::new();
        for grant in self.list_for(steward).await? {
            if grant.steward_tenant != steward || grant.connector != connector {
                continue;
            }
            match self.revoke(steward, &grant.grant_id).await? {
                Some(grant) => revoked.push(grant),
                // Listed as the steward's, whose steward never changes, and
                // records are never deleted: a store that says otherwise is
                // not trusted.
                None => {
                    tracing::error!(
                        grant = %grant.grant_id,
                        "a grant listed as the steward's could not be revoked"
                    );
                    return Err(TenancyError::Unavailable);
                }
            }
        }
        Ok(revoked)
    }

    async fn list_for(&self, tenant: TenantId) -> Result<Vec<DatasetGrant>, TenancyError> {
        let markers = self
            .store
            .list(&TenantPaths::registry_grant_markers(tenant))
            .await?;
        let mut grants = Vec::with_capacity(markers.len());
        for marker in &markers {
            match TenantPaths::registry_grant_marker_of(tenant, marker) {
                Some(grant) => grants.push(grant),
                None => return Err(unreadable(marker, &"not a grant marker's path").into()),
            }
        }
        let paths = grants
            .iter()
            .map(|grant| TenantPaths::registry_grant(*grant))
            .collect();
        let stored = self.store.read_each::<StoredGrant>(paths).await?;
        let mut out = Vec::with_capacity(stored.len());
        for ((grant, marker), stored) in grants.into_iter().zip(&markers).zip(stored) {
            // A marker is written before its record: a creation that stopped,
            // or one still running, has no grant to list yet.
            let Some(stored) = stored else { continue };
            let record = stored.checked(grant, None, &TenantPaths::registry_grant(grant))?;
            if record.steward != tenant && record.researcher != tenant {
                return Err(unreadable(marker, &"a marker names a grant of other parties").into());
            }
            out.push(record.grant());
        }
        out.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use platform_storage::{ObjectStoreVault, VaultStore};

    use super::*;
    use crate::store::testing::FailingVault;

    async fn registry_over(vault: Arc<dyn VaultStore>) -> VaultGrantRegistry {
        RegistryStore::open(vault)
            .await
            .expect("open the store")
            .grants()
    }

    fn memory() -> Arc<dyn VaultStore> {
        Arc::new(ObjectStoreVault::new_in_memory())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vault_grant_registry_passes_the_conformance_checks() {
        let registry = registry_over(memory()).await;
        crate::conformance::grant_registry_conformance(Arc::new(registry)).await;
    }

    /// Two registries over one bucket, as two instances are, taking turns
    /// call by call.
    struct TakingTurns {
        instances: [VaultGrantRegistry; 2],
        next: AtomicUsize,
    }

    impl TakingTurns {
        fn instance(&self) -> &VaultGrantRegistry {
            &self.instances[self.next.fetch_add(1, Ordering::Relaxed) % 2]
        }
    }

    #[async_trait]
    impl GrantRegistry for TakingTurns {
        async fn create(
            &self,
            steward: TenantId,
            researcher: TenantId,
            connector: &str,
        ) -> Result<DatasetGrant, TenancyError> {
            self.instance().create(steward, researcher, connector).await
        }
        async fn create_unless_revoked(
            &self,
            steward: TenantId,
            researcher: TenantId,
            connector: &str,
        ) -> Result<GrantOutcome, TenancyError> {
            self.instance()
                .create_unless_revoked(steward, researcher, connector)
                .await
        }
        async fn reactivate_if(
            &self,
            steward: TenantId,
            grant_id: &str,
            expected: u64,
        ) -> Result<Option<Reactivation>, TenancyError> {
            self.instance()
                .reactivate_if(steward, grant_id, expected)
                .await
        }
        async fn find(
            &self,
            steward: TenantId,
            researcher: TenantId,
            connector: &str,
        ) -> Result<Option<DatasetGrant>, TenancyError> {
            self.instance().find(steward, researcher, connector).await
        }
        async fn get(&self, grant_id: &str) -> Result<Option<DatasetGrant>, TenancyError> {
            self.instance().get(grant_id).await
        }
        async fn find_active(
            &self,
            researcher: TenantId,
            steward: TenantId,
            connector: &str,
        ) -> Result<Option<DatasetGrant>, TenancyError> {
            self.instance()
                .find_active(researcher, steward, connector)
                .await
        }
        async fn revoke(
            &self,
            steward: TenantId,
            grant_id: &str,
        ) -> Result<Option<DatasetGrant>, TenancyError> {
            self.instance().revoke(steward, grant_id).await
        }
        async fn revoke_all(
            &self,
            steward: TenantId,
            connector: &str,
        ) -> Result<Vec<DatasetGrant>, TenancyError> {
            self.instance().revoke_all(steward, connector).await
        }
        async fn list_for(&self, tenant: TenantId) -> Result<Vec<DatasetGrant>, TenancyError> {
            self.instance().list_for(tenant).await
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
        crate::conformance::grant_registry_conformance(Arc::new(registry)).await;
    }

    #[tokio::test]
    async fn a_restart_reads_back_every_grant() {
        let bucket = memory();
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let (revoked, listed) = {
            let registry = registry_over(bucket.clone()).await;
            let grant = registry
                .create(steward, researcher, "health")
                .await
                .expect("create");
            registry
                .create(steward, researcher, "odoo")
                .await
                .expect("create another");
            registry
                .revoke(steward, &grant.grant_id)
                .await
                .expect("revoke")
                .expect("the steward's grant");
            let revoked = registry
                .revoke(steward, &grant.grant_id)
                .await
                .expect("revoke again")
                .expect("the steward's grant");
            (revoked, registry.list_for(steward).await.expect("list"))
        };
        assert_eq!(listed.len(), 2);

        let reopened = registry_over(bucket).await;
        assert_eq!(
            reopened.get(&revoked.grant_id).await.expect("get"),
            Some(revoked.clone()),
            "the revoke and its generation survive the restart"
        );
        assert_eq!(revoked.revocation_generation, 2);
        assert_eq!(
            reopened
                .find_active(researcher, steward, "health")
                .await
                .expect("find"),
            None,
            "a revoked grant stays revoked"
        );
        assert_eq!(reopened.list_for(steward).await.expect("list"), listed);
        assert_eq!(reopened.list_for(researcher).await.expect("list"), listed);
        assert!(matches!(
            reopened
                .create_unless_revoked(steward, researcher, "health")
                .await
                .expect("check"),
            GrantOutcome::Revoked(_)
        ));
        assert!(matches!(
            reopened
                .reactivate_if(steward, &revoked.grant_id, 1)
                .await
                .expect("reactivate"),
            Some(Reactivation::Changed(_))
        ));
    }

    #[tokio::test]
    async fn records_are_versioned_json_under_control_registry() {
        let bucket = memory();
        let registry = registry_over(bucket.clone()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let grant = registry
            .create(steward, researcher, "health")
            .await
            .expect("create");
        let id: RecordId = grant.grant_id.parse().expect("a record id");
        let slug = ConnectorSlug::new("health").expect("slug");

        let key: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_grant_key(steward, researcher, &slug))
                .await
                .expect("the key"),
        )
        .expect("JSON");
        assert_eq!(key, serde_json::json!({ "schema": 1, "grant_id": id }));
        for tenant in [steward, researcher] {
            let marker = bucket
                .get(&TenantPaths::registry_grant_marker(tenant, id))
                .await
                .expect("a marker per party");
            assert!(marker.is_empty(), "a marker holds nothing");
        }
        let stored: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_grant(id))
                .await
                .expect("the record"),
        )
        .expect("JSON");
        assert_eq!(stored["schema"], 1);
        assert_eq!(stored["steward"], steward.to_string());
        assert_eq!(stored["researcher"], researcher.to_string());
        assert_eq!(stored["dataset"], "health");
        assert_eq!(stored["revoked"], false);
        assert_eq!(stored["revocation_generation"], 0);
    }

    #[tokio::test]
    async fn an_unreadable_or_inconsistent_record_fails_closed() {
        let bucket = memory();
        let registry = registry_over(bucket.clone()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let grant = registry
            .create(steward, researcher, "health")
            .await
            .expect("create");
        let id: RecordId = grant.grant_id.parse().expect("id");
        let path = TenantPaths::registry_grant(id);
        let good: serde_json::Value =
            serde_json::from_slice(&bucket.get(&path).await.expect("record")).expect("JSON");
        let with = |changes: &[(&str, serde_json::Value)]| {
            let mut record = good.clone();
            for (field, value) in changes {
                record[*field] = value.clone();
            }
            record.to_string()
        };
        let cases = [
            "[]".to_owned(),
            with(&[("schema", 2.into())]),
            with(&[("extra", 1.into())]),
            with(&[("grant_id", RecordId::generate().to_string().into())]),
            with(&[("revoked", true.into())]),
            with(&[("revocation_generation", 1.into())]),
            with(&[("revoked_at", "2026-11-30T00:00:00Z".into())]),
            with(&[("revocation_generation", (-1).into())]),
            with(&[("dataset", "Not A Slug".into())]),
            with(&[("created_at", "noon".into())]),
            with(&[("steward", TenantId::generate().to_string().into())]),
            with(&[("researcher", TenantId::generate().to_string().into())]),
            with(&[("dataset", "odoo".into())]),
        ];
        for (i, bad) in cases.into_iter().enumerate() {
            bucket
                .put(&path, Bytes::from(bad.clone()))
                .await
                .expect("corrupt");
            // The last three are well formed but no longer the key's parties:
            // every lookup through the key fails, while one by id reads them.
            let through_key = [
                registry
                    .find_active(researcher, steward, "health")
                    .await
                    .map(|_| ()),
                registry
                    .find(steward, researcher, "health")
                    .await
                    .map(|_| ()),
                registry
                    .create_unless_revoked(steward, researcher, "health")
                    .await
                    .map(|_| ()),
                registry
                    .create(steward, researcher, "health")
                    .await
                    .map(|_| ()),
            ];
            for result in through_key {
                assert!(
                    matches!(result, Err(TenancyError::Unavailable)),
                    "case {i}: {bad}: {result:?}"
                );
            }
            if i < 10 {
                for result in [
                    registry.get(&grant.grant_id).await.map(|_| ()),
                    registry.revoke(steward, &grant.grant_id).await.map(|_| ()),
                    registry
                        .reactivate_if(steward, &grant.grant_id, 0)
                        .await
                        .map(|_| ()),
                    registry.list_for(researcher).await.map(|_| ()),
                    registry.revoke_all(steward, "health").await.map(|_| ()),
                ] {
                    assert!(
                        matches!(result, Err(TenancyError::Unavailable)),
                        "case {i}: {bad}: {result:?}"
                    );
                }
            }
        }
        // A marker naming a grant the tenant is no party to.
        bucket
            .put(&path, Bytes::from(good.to_string()))
            .await
            .expect("restore");
        let stranger = TenantId::generate();
        bucket
            .put(
                &TenantPaths::registry_grant_marker(stranger, id),
                Bytes::new(),
            )
            .await
            .expect("plant a marker");
        assert!(matches!(
            registry.list_for(stranger).await,
            Err(TenancyError::Unavailable)
        ));
        assert_eq!(registry.list_for(steward).await.expect("list").len(), 1);
    }

    #[tokio::test]
    async fn a_creation_that_stopped_is_finished_by_the_next_create() {
        // The schema record and the key are written, then writes fail: no
        // marker, no record.
        let vault = Arc::new(FailingVault::after_writes(2, false));
        let registry = registry_over(vault.clone()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        assert!(matches!(
            registry
                .create_unless_revoked(steward, researcher, "health")
                .await,
            Err(TenancyError::Unavailable)
        ));
        assert_eq!(
            registry
                .find_active(researcher, steward, "health")
                .await
                .expect("find"),
            None,
            "a grant whose creation stopped grants nothing"
        );
        assert!(registry.list_for(steward).await.expect("list").is_empty());

        vault.recover();
        let GrantOutcome::Active(grant) = registry
            .create_unless_revoked(steward, researcher, "health")
            .await
            .expect("the retry finishes it")
        else {
            panic!("a new grant is active");
        };
        let slug = ConnectorSlug::new("health").expect("slug");
        let key: serde_json::Value = serde_json::from_slice(
            &vault
                .get(&TenantPaths::registry_grant_key(steward, researcher, &slug))
                .await
                .expect("key"),
        )
        .expect("JSON");
        assert_eq!(key["grant_id"], grant.grant_id, "under the key's id");
        assert_eq!(
            registry.list_for(steward).await.expect("list"),
            vec![grant.clone()]
        );
        assert_eq!(
            registry.list_for(researcher).await.expect("list"),
            vec![grant]
        );
    }

    #[tokio::test]
    async fn ids_and_datasets_no_record_is_stored_under_find_nothing() {
        let registry = registry_over(memory()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let grant = registry
            .create(steward, researcher, "health")
            .await
            .expect("create");
        for id in [
            grant.grant_id.to_uppercase(),
            "../grants/x".to_owned(),
            String::new(),
        ] {
            assert_eq!(registry.get(&id).await.expect("get"), None);
            assert_eq!(registry.revoke(steward, &id).await.expect("revoke"), None);
            assert_eq!(
                registry
                    .reactivate_if(steward, &id, 0)
                    .await
                    .expect("reactivate"),
                None
            );
        }
        for dataset in ["Health", "../health", ""] {
            assert_eq!(
                registry
                    .find_active(researcher, steward, dataset)
                    .await
                    .expect("find"),
                None
            );
            assert!(matches!(
                registry
                    .create_unless_revoked(steward, researcher, dataset)
                    .await,
                Err(TenancyError::Unavailable)
            ));
        }
        assert_eq!(
            registry
                .find_active(researcher, steward, "health")
                .await
                .expect("find"),
            Some(grant),
            "the grant is untouched"
        );
    }

    #[tokio::test]
    async fn a_store_outage_is_unavailable_never_absent() {
        let bucket = memory();
        let registry = registry_over(bucket).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let grant = registry
            .create(steward, researcher, "health")
            .await
            .expect("create");
        let down = RegistryStore {
            vault: Arc::new(FailingVault::down()),
        }
        .grants();
        let id = &grant.grant_id;
        for result in [
            down.create(steward, researcher, "health").await.map(|_| ()),
            down.create_unless_revoked(steward, researcher, "health")
                .await
                .map(|_| ()),
            down.reactivate_if(steward, id, 0).await.map(|_| ()),
            down.find(steward, researcher, "health").await.map(|_| ()),
            down.get(id).await.map(|_| ()),
            down.find_active(researcher, steward, "health")
                .await
                .map(|_| ()),
            down.revoke(steward, id).await.map(|_| ()),
            down.revoke_all(steward, "health").await.map(|_| ()),
            down.list_for(steward).await.map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(TenancyError::Unavailable)),
                "{result:?}"
            );
        }
    }
}
