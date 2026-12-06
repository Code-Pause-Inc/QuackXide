//! Dataset grants: research-access authorization.
//!
//! The **steward** owns (and seals) a dataset; a **researcher** is another
//! tenant allowed to run aggregate queries over it, never to read rows. A
//! [`DatasetGrant`] is the steward's revocable authorization of one
//! researcher for one dataset (steward × dataset slug, a connector's or an
//! upload's). Research queries without an active grant are refused.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use platform_core::TenantId;
use serde::Serialize;

use crate::{TenancyError, new_id, now_iso};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DatasetGrant {
    pub grant_id: String,
    /// Data owner: the tenant whose key seals the dataset.
    pub steward_tenant: TenantId,
    /// The tenant allowed to run disclosure-controlled aggregate queries.
    pub researcher_tenant: TenantId,
    /// Dataset selector: the dataset's slug under the steward's prefix, a
    /// connector's or an upload's (`upload_…`, ADR 0012).
    pub connector: String,
    pub revoked: bool,
    /// How many times the grant has been revoked. Every revoke raises it, a
    /// revoke of a revoked grant included, and nothing lowers it, so it
    /// orders revokes without comparing clocks. An approval records it when
    /// the steward decides: a first approval re-activates only a grant still
    /// at that generation ([`GrantRegistry::reactivate_if`]), and a retry is
    /// refused once the grant has moved past it. Kept out of API responses.
    #[serde(skip_serializing)]
    pub revocation_generation: u64,
    /// When the grant was last revoked; kept on re-activation.
    pub revoked_at_iso: Option<String>,
    pub created_at_iso: String,
    pub updated_at_iso: String,
}

/// Result of [`GrantRegistry::create_unless_revoked`]. Both variants carry
/// the grant, so callers can audit its id without a second read.
#[derive(Debug, Clone)]
pub enum GrantOutcome {
    /// A new grant, or the existing active one.
    Active(DatasetGrant),
    /// The existing grant, which the steward revoked. It stays revoked.
    Revoked(DatasetGrant),
}

/// Result of [`GrantRegistry::reactivate_if`]. Every variant carries the
/// grant as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reactivation {
    /// This call re-activated the grant: it was revoked, at the expected
    /// generation.
    Reactivated(DatasetGrant),
    /// Not changed: active at the expected generation, because another call
    /// re-activated it first.
    Active(DatasetGrant),
    /// Not changed: at another generation, so revoked again since the
    /// caller read it.
    Changed(DatasetGrant),
}

/// Checked for every backend by `conformance::grant_registry_conformance`.
#[async_trait]
pub trait GrantRegistry: Send + Sync {
    /// Create (or re-activate) a grant. Idempotent per
    /// (steward, researcher, connector): repeating returns the existing
    /// grant, un-revoking it if needed and keeping its revocation
    /// generation, and concurrent creates make one grant. The grant paths
    /// re-activate with [`reactivate_if`] instead, which cannot undo a revoke
    /// it has not seen.
    ///
    /// [`reactivate_if`]: GrantRegistry::reactivate_if
    async fn create(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<DatasetGrant, TenancyError>;

    /// Create a grant unless this (steward, researcher, connector) already
    /// has a revoked one. Returns [`GrantOutcome::Active`] with a new grant
    /// or the existing active one, and [`GrantOutcome::Revoked`] with the
    /// existing revoked one. Never clears `revoked`, and never adds a second
    /// grant beside a revoked one.
    ///
    /// The check and the insert are one atomic step, so a concurrent revoke
    /// is never undone: it lands either before the check (the result is
    /// `Revoked`) or after the insert (the grant ends up revoked). A durable
    /// backend needs a conditional insert or a transaction.
    async fn create_unless_revoked(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<GrantOutcome, TenancyError>;

    /// Re-activate grant `grant_id` of `steward` only if its revocation
    /// generation is still `expected`, the one the caller read when it
    /// decided: a revoke that lands in between, on any instance, raises the
    /// generation, so it is never undone ([`Reactivation::Changed`]). The
    /// check and the change are one atomic step. An unknown id and a grant
    /// of another steward both give `None`.
    async fn reactivate_if(
        &self,
        steward: TenantId,
        grant_id: &str,
        expected: u64,
    ) -> Result<Option<Reactivation>, TenancyError>;

    /// The grant of exactly this steward, researcher and dataset, revoked or
    /// not.
    async fn find(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError>;

    /// The grant `grant_id`, revoked or not, whoever its parties are. The
    /// caller checks that the tenant asking is one, and answers anyone else
    /// as it answers an unknown id.
    async fn get(&self, grant_id: &str) -> Result<Option<DatasetGrant>, TenancyError>;

    /// Active grant lookup used on every research query: the grant of
    /// exactly this steward, researcher and dataset, if it is not revoked.
    async fn find_active(
        &self,
        researcher: TenantId,
        steward: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError>;

    /// Revoke by id; only the grant's steward may revoke. An unknown id and
    /// a grant of another steward both give `None`, so the answer is no
    /// existence oracle. Raises the revocation generation by one and sets
    /// `revoked_at_iso`, which re-activation keeps. Revoking a revoked grant
    /// raises the generation again: a backend must not skip it, or an
    /// approval recorded between the two revokes passes the retry check.
    async fn revoke(
        &self,
        steward: TenantId,
        grant_id: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError>;

    /// Revoke every grant of `steward` on the dataset `connector`, whoever
    /// its researcher, as [`revoke`] revokes one: each one's revocation
    /// generation rises by one, a revoked grant's included, so no approval
    /// decided before this call re-activates any of them. Returns them as
    /// they now stand, oldest first; none if the steward granted nothing on
    /// the dataset. Another steward's grants and the steward's grants on
    /// other datasets are untouched. A grant whose creation is still
    /// running may be missed; the caller covers it (a deleted dataset's
    /// marker refuses every research query on it).
    ///
    /// [`revoke`]: GrantRegistry::revoke
    async fn revoke_all(
        &self,
        steward: TenantId,
        connector: &str,
    ) -> Result<Vec<DatasetGrant>, TenancyError>;

    /// Every grant where the tenant is steward or researcher, revoked ones
    /// included (console view; the API's steward checks read it too).
    async fn list_for(&self, tenant: TenantId) -> Result<Vec<DatasetGrant>, TenancyError>;
}

/// In-memory registry; not durable across restarts.
#[derive(Default)]
pub struct InMemoryGrantRegistry {
    by_id: Mutex<HashMap<String, DatasetGrant>>,
}

impl InMemoryGrantRegistry {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, DatasetGrant>> {
        self.by_id.lock().expect("grant lock")
    }
}

impl DatasetGrant {
    /// A new, active grant with a fresh id.
    fn new(steward: TenantId, researcher: TenantId, connector: &str) -> Self {
        let now = now_iso();
        Self {
            grant_id: new_id(),
            steward_tenant: steward,
            researcher_tenant: researcher,
            connector: connector.to_owned(),
            revoked: false,
            revocation_generation: 0,
            revoked_at_iso: None,
            created_at_iso: now.clone(),
            updated_at_iso: now,
        }
    }

    fn covers(&self, steward: TenantId, researcher: TenantId, connector: &str) -> bool {
        self.steward_tenant == steward
            && self.researcher_tenant == researcher
            && self.connector == connector
    }

    /// Revoke, raising the revocation generation and recording the time.
    fn revoke(&mut self) {
        let now = now_iso();
        self.revoked = true;
        self.revocation_generation += 1;
        self.revoked_at_iso = Some(now.clone());
        self.updated_at_iso = now;
    }
}

#[async_trait]
impl GrantRegistry for InMemoryGrantRegistry {
    async fn create(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<DatasetGrant, TenancyError> {
        let mut grants = self.lock();
        if let Some(existing) = grants
            .values_mut()
            .find(|g| g.covers(steward, researcher, connector))
        {
            if existing.revoked {
                existing.revoked = false;
                existing.updated_at_iso = now_iso();
            }
            return Ok(existing.clone());
        }
        let grant = DatasetGrant::new(steward, researcher, connector);
        grants.insert(grant.grant_id.clone(), grant.clone());
        Ok(grant)
    }

    async fn create_unless_revoked(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<GrantOutcome, TenancyError> {
        // One lock covers the check and the insert, so no revoke can land
        // between them. Revoked grants match too: a fresh grant beside a
        // revoked one would undo the revoke just as clearing it would.
        let mut grants = self.lock();
        if let Some(existing) = grants
            .values()
            .find(|g| g.covers(steward, researcher, connector))
        {
            let existing = existing.clone();
            return Ok(if existing.revoked {
                GrantOutcome::Revoked(existing)
            } else {
                GrantOutcome::Active(existing)
            });
        }
        let grant = DatasetGrant::new(steward, researcher, connector);
        grants.insert(grant.grant_id.clone(), grant.clone());
        Ok(GrantOutcome::Active(grant))
    }

    async fn reactivate_if(
        &self,
        steward: TenantId,
        grant_id: &str,
        expected: u64,
    ) -> Result<Option<Reactivation>, TenancyError> {
        // One lock covers the check and the change.
        match self.lock().get_mut(grant_id) {
            Some(grant) if grant.steward_tenant == steward => {
                Ok(Some(if grant.revocation_generation != expected {
                    Reactivation::Changed(grant.clone())
                } else if !grant.revoked {
                    Reactivation::Active(grant.clone())
                } else {
                    grant.revoked = false;
                    grant.updated_at_iso = now_iso();
                    Reactivation::Reactivated(grant.clone())
                }))
            }
            _ => Ok(None),
        }
    }

    async fn find(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        Ok(self
            .lock()
            .values()
            .find(|g| g.covers(steward, researcher, connector))
            .cloned())
    }

    async fn get(&self, grant_id: &str) -> Result<Option<DatasetGrant>, TenancyError> {
        Ok(self.lock().get(grant_id).cloned())
    }

    async fn find_active(
        &self,
        researcher: TenantId,
        steward: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        Ok(self
            .lock()
            .values()
            .find(|g| !g.revoked && g.covers(steward, researcher, connector))
            .cloned())
    }

    async fn revoke(
        &self,
        steward: TenantId,
        grant_id: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        match self.lock().get_mut(grant_id) {
            Some(grant) if grant.steward_tenant == steward => {
                grant.revoke();
                Ok(Some(grant.clone()))
            }
            // Unknown and someone else's grant are indistinguishable: no
            // cross-tenant existence oracle.
            _ => Ok(None),
        }
    }

    async fn revoke_all(
        &self,
        steward: TenantId,
        connector: &str,
    ) -> Result<Vec<DatasetGrant>, TenancyError> {
        // One lock covers every revoke, so none of them can be undone in
        // between.
        let mut revoked: Vec<_> = self
            .lock()
            .values_mut()
            .filter(|g| g.steward_tenant == steward && g.connector == connector)
            .map(|grant| {
                grant.revoke();
                grant.clone()
            })
            .collect();
        revoked.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(revoked)
    }

    async fn list_for(&self, tenant: TenantId) -> Result<Vec<DatasetGrant>, TenancyError> {
        let mut out: Vec<_> = self
            .lock()
            .values()
            .filter(|g| g.steward_tenant == tenant || g.researcher_tenant == tenant)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_memory_grant_registry_passes_the_conformance_checks() {
        crate::conformance::grant_registry_conformance(Arc::new(InMemoryGrantRegistry::default()))
            .await;
    }
}
