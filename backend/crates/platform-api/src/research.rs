//! Research access: the dataset catalog, access requests, grants and
//! per-grant query budgets ([`ResearchService`]), and their HTTP handlers.
//!
//! None of it needs key material, so these routes are served without key
//! release: the binary always builds the service (`crate::wiring`), and only
//! `POST /api/v1/research/query` also needs the confidential query service.
//! That query checks and charges grants through the same
//! `Arc<ResearchService>`, so the grant a route here creates is the one the
//! query checks and charges.
//!
//! A steward publishes a listing for a dataset it holds (a connector's or an
//! upload's, with a committed snapshot), opting it into discoverability. The
//! service reads the vault only for that check and for the dataset's
//! deletion marker, which a publish and every grant path read: it lists
//! manifests, reads the marker and opens nothing. Researchers browse the
//! catalog and file
//! access requests. A direct grant, an approval and a revoke of one grant
//! take that grant's lock (see `ResearchService::minting`), and every step
//! acts on what its own write reports, so several instances keep the same
//! guarantees. An approval adds its budget to an active grant, a direct
//! grant of an active grant that has a budget is refused, re-activating a
//! revoked grant is audited when it happens and never undoes a revoke it
//! did not see, and a retried approval never re-activates a revoked grant.
//! Deleting a dataset withdraws all access to it, its listing, pending
//! requests and grants, under every grant's lock
//! (`ResearchService::withdraw_dataset`), and none comes back: a publish
//! and every grant path refuse a dataset whose deletion is recorded, and
//! read the marker again after their write, which they undo if it is there.
//! Prices are integer cents in the configured currency.
//!
//! A listing's data dictionary tells researchers how to query the dataset:
//! its SQL table name, derived here from the slug, and the columns the
//! steward describes, bounded like the listing's other text. The server
//! cannot read a dataset's columns, so the steward declares them;
//! `GET /api/v1/connectors` gives the columns each connector's mapper
//! writes, for the publish form to start from.

use std::collections::HashSet;
use std::sync::Arc;

use axum::Extension;
use axum::extract::State;
use platform_config::ResearchConfig;
use platform_core::{ColumnType, ConnectorSlug, MAX_DECLARED_COLUMNS, TenantId, is_column_name};
use platform_storage::VaultStore;
use platform_telemetry::{AuditKind, security_audit_event};
use platform_tenancy::{
    AccessRequest, BudgetError, BudgetLedger, BudgetState, CatalogError, CatalogRegistry,
    DataDictionary, DatasetGrant, DictionaryColumn, GrantOutcome, GrantRegistry, ListingDetails,
    Reactivation, RequestStatus, Resolution, ToppedUp,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::extract::{Json, Path};
use crate::{ApiError, AppState, AuthedTenant, research_service};

/// Stores backing the research-access layer.
pub struct ResearchStores {
    pub grants: Arc<dyn GrantRegistry>,
    pub budgets: Arc<dyn BudgetLedger>,
    pub catalog: Arc<dyn CatalogRegistry>,
}

impl ResearchStores {
    pub fn in_memory() -> Self {
        Self {
            grants: Arc::new(platform_tenancy::InMemoryGrantRegistry::default()),
            budgets: Arc::new(platform_tenancy::InMemoryBudgetLedger::default()),
            catalog: Arc::new(platform_tenancy::InMemoryCatalogRegistry::default()),
        }
    }

    /// The durable stores, in the registry store (ADR 0016).
    pub fn in_registry_store(store: &platform_tenancy::RegistryStore) -> Self {
        Self {
            grants: Arc::new(store.grants()),
            budgets: Arc::new(store.budgets()),
            catalog: Arc::new(store.catalog()),
        }
    }
}

/// Research access: catalog, access requests, grants and per-grant budgets,
/// with the minimum cohort size research queries use. Built once and shared
/// as one `Arc` by `AppState::research` and the query service.
pub struct ResearchService {
    grants: Arc<dyn GrantRegistry>,
    /// Per-grant query budgets — bounds adaptive (differencing) querying and
    /// meters billable access.
    budgets: Arc<dyn BudgetLedger>,
    /// Dataset catalog and access requests.
    catalog: Arc<dyn CatalogRegistry>,
    /// The vault `AppState::vault` serves, read only to check that a steward
    /// holds a dataset before publishing it.
    vault: Arc<dyn VaultStore>,
    /// Minimum cohort size `k` for disclosure control
    /// (`RESEARCH_MIN_COHORT_SIZE`). Zero refuses every research query.
    min_cohort: u64,
    /// The p% rule's `p` (`RESEARCH_DOMINANCE_PERCENT`, ADR 0015). Zero
    /// refuses every research query.
    dominance_percent: u64,
    /// Budget units allocated to a grant when the steward doesn't specify
    /// (`RESEARCH_DEFAULT_QUERY_BUDGET`).
    default_budget: u64,
    /// Locks for the paths that change a grant or its budget, striped by
    /// the grant's steward, researcher and dataset ([`MINTING_STRIPES`]). A
    /// direct grant, an approval and a revoke of one grant take turns, so a
    /// revoke lands before or after a grant in flight, never between its
    /// re-activation and its reply, while other grants go on and one slow
    /// store call stalls only its own stripe. A lock holds in one process
    /// only; across instances the writes keep the guarantees themselves:
    /// `open` and the keyed top-up report what they found, a re-activation
    /// is conditional on the revocation generation its caller read, and no
    /// step writes on the strength of an earlier read. A top-up takes no
    /// lock, since the raise it reports is its own write's, and a denial
    /// none either.
    minting: Box<[tokio::sync::Mutex<()>]>,
}

/// How many locks [`ResearchService::minting`] stripes the grants over.
const MINTING_STRIPES: usize = 64;

/// Times a direct grant reads and re-activates a revoked grant that a
/// revoke keeps landing on before it gives up with 409.
const REACTIVATION_ATTEMPTS: usize = 3;

/// What [`ResearchService::withdraw_dataset`] changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Withdrawal {
    /// Listings unpublished (at most one).
    pub(crate) listings: usize,
    /// Pending access requests denied.
    pub(crate) requests: usize,
    /// Grants revoked, those revoked before included.
    pub(crate) grants: usize,
}

/// Bounds on user-authored free text; oversize input is refused, not
/// truncated.
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_DESCRIPTION_CHARS: usize = 2000;
pub const MAX_NOTE_CHARS: usize = 1000;
/// Most columns a data dictionary may describe: as many as a declared
/// schema may list, so an upload's whole schema fits.
pub const MAX_DICTIONARY_COLUMNS: usize = MAX_DECLARED_COLUMNS;
pub const MAX_COLUMN_DESCRIPTION_CHARS: usize = 500;

// ── Wire types ───────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct PublishListingRequest {
    /// The dataset's slug: a connector's, or an upload's (`upload_…`).
    pub connector: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// One-time access (license) fee for an approved grant, in cents.
    pub license_fee_cents: u64,
    /// Compute rate per query-budget unit, in cents.
    pub compute_rate_cents: u64,
    /// Query units included on approval. Omitted ⇒ the platform default
    /// (`RESEARCH_DEFAULT_QUERY_BUDGET`).
    #[serde(default)]
    pub grant_budget: Option<u64>,
    /// The columns the steward describes. Omitted or `null` ⇒ none; a
    /// re-publish replaces them like the other details.
    #[serde(default)]
    pub data_dictionary: Option<DataDictionaryRequest>,
}

/// A data dictionary as the steward sends it: the columns only. The API
/// derives the table name from the slug.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataDictionaryRequest {
    #[serde(default)]
    pub columns: Vec<DictionaryColumnRequest>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DictionaryColumnRequest {
    pub name: String,
    #[serde(rename = "type")]
    pub column_type: ColumnType,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct RequestAccessBody {
    /// Researcher-stated purpose (e.g. an IRB/protocol reference).
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct ApproveRequestBody {
    /// Steward override of the listing's included query budget. Recorded
    /// with the approval; a retry may repeat it but not change it.
    #[serde(default)]
    pub query_budget: Option<u64>,
}

// ── Service methods ──────────────────────────────────────────────────────────

impl ResearchService {
    /// `vault` must be the one the app serves (`AppState::vault`), so a
    /// dataset uploaded or synced there is one the steward can publish. The
    /// p% rule takes its default `p` until
    /// [`with_dominance_percent`](Self::with_dominance_percent) sets it.
    pub fn new(
        stores: ResearchStores,
        vault: Arc<dyn VaultStore>,
        min_cohort: u64,
        default_budget: u64,
    ) -> Self {
        Self {
            grants: stores.grants,
            budgets: stores.budgets,
            catalog: stores.catalog,
            vault,
            min_cohort,
            dominance_percent: platform_config::DEFAULT_DOMINANCE_PERCENT,
            default_budget,
            minting: (0..MINTING_STRIPES)
                .map(|_| tokio::sync::Mutex::new(()))
                .collect(),
        }
    }

    /// Every grant's lock, taken in stripe order, so every grant path in
    /// flight on this instance finishes first and none starts until they
    /// are released. Every other caller holds one stripe at a time, so this
    /// never deadlocks with them, nor with another caller of this.
    async fn lock_all_grants(&self) -> Vec<tokio::sync::MutexGuard<'_, ()>> {
        let mut guards = Vec::with_capacity(self.minting.len());
        for stripe in &*self.minting {
            guards.push(stripe.lock().await);
        }
        guards
    }

    /// The lock of the grant of `steward`, `researcher` and `connector`.
    async fn lock_grant(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> tokio::sync::MutexGuard<'_, ()> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (steward, researcher, connector).hash(&mut hasher);
        let stripe = (hasher.finish() % self.minting.len() as u64) as usize;
        self.minting[stripe].lock().await
    }

    /// Set the p% rule's `p` (`RESEARCH_DOMINANCE_PERCENT`).
    pub fn with_dominance_percent(mut self, dominance_percent: u64) -> Self {
        self.dominance_percent = dominance_percent;
        self
    }

    /// From `RESEARCH_MIN_COHORT_SIZE`, `RESEARCH_DOMINANCE_PERCENT` and
    /// `RESEARCH_DEFAULT_QUERY_BUDGET`. `RESEARCH_PRICING_CURRENCY` stays on
    /// `PlatformConfig`, where `catalog_index` reads it.
    pub fn from_config(
        stores: ResearchStores,
        vault: Arc<dyn VaultStore>,
        config: &ResearchConfig,
    ) -> Self {
        Self::new(
            stores,
            vault,
            config.min_cohort_size,
            config.default_query_budget,
        )
        .with_dominance_percent(config.dominance_percent)
    }

    /// The configured `k`. The query service applies it to research queries
    /// and to own-data queries in zero-knowledge mode.
    pub fn min_cohort(&self) -> u64 {
        self.min_cohort
    }

    /// The configured `p`, which the query service applies where it
    /// applies `k`.
    pub fn dominance_percent(&self) -> u64 {
        self.dominance_percent
    }

    // ── Grants and budgets ──

    /// Steward grants a researcher aggregate access to one of its connectors.
    /// An active grant that already has a budget is refused (409, audited):
    /// a grant would keep its old budget, so the steward tops it up instead.
    /// A grant with no budget entry (new, or one whose funding failed) opens
    /// `query_budget`, or the configured default. A revoked grant is
    /// re-activated first, audited as `reactivated` at once, and keeps its
    /// budget: `query_budget` is added on top, and none is added when it is
    /// omitted. If funding fails after the re-activation, the grant is active
    /// with its old budget; a retry is then refused like any direct grant of
    /// an active grant if the grant already had a budget, and funds it
    /// otherwise. Nothing is added twice or dropped: whether the grant had a
    /// budget is what `open`'s own insert-if-absent write found, never an
    /// earlier read. Approvals mint their grant in
    /// [`resolve_access_request`](Self::resolve_access_request).
    ///
    /// A dataset whose deletion is recorded is refused with the 404 of
    /// publishing it, audited as `denied`, before anything changes; a
    /// deletion recorded while the grant is minted revokes it again
    /// ([`revoke_if_deleted`](Self::revoke_if_deleted)) and is refused the
    /// same way.
    pub async fn grant(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &ConnectorSlug,
        query_budget: Option<u64>,
    ) -> Result<Value, ApiError> {
        let _minting = self
            .lock_grant(steward, researcher, connector.as_str())
            .await;
        if self.deletion_recorded(steward, connector).await? {
            return Err(refuse_deleted_grant(steward, researcher, connector));
        }
        // Re-activate first: a failure after this changes no budget, so a
        // retry adds its own amount.
        let (grant, reactivated) = self
            .grant_or_reactivate(steward, researcher, connector)
            .await?;
        if self.revoke_if_deleted(&grant).await? {
            return Err(refuse_deleted_grant(steward, researcher, connector));
        }
        let id = &grant.grant_id;
        let opened = self
            .budgets
            .open(id, query_budget.unwrap_or(self.default_budget))
            .await
            .map_err(|_| ApiError::Backend)?;
        let budget = if opened.inserted {
            // A new grant, or one whose funding failed: funded now.
            opened.state
        } else if !reactivated {
            security_audit_event(
                AuditKind::TenantProvisioned,
                Some(steward),
                "denied",
                &format!(
                    "grant refused researcher={researcher} connector={connector} grant={id} reason=already_granted"
                ),
            );
            return Err(ApiError::ConflictWith(
                "grant already exists; raise its budget with POST /api/v1/grants/{grant_id}/budget",
            ));
        } else {
            // A re-activated grant keeps its budget and gets only what the
            // steward names on top.
            let topped = self
                .budgets
                .top_up(id, query_budget.unwrap_or(0))
                .await
                .map_err(|_| ApiError::Backend)?;
            audit_raise(&grant, &topped);
            topped.state
        };
        granted_json(&grant, &budget)
    }

    /// The grant of `steward`, `researcher` and `connector`: the active one,
    /// a new one, or the revoked one re-activated and audited at once (it is
    /// usable from here, whether or not its funding then succeeds); and
    /// whether this call re-activated it. The re-activation is conditional
    /// on the revocation generation just read, so a revoke landing in
    /// between, on any instance, is not undone: the grant is read again and
    /// the steward's re-grant lands after that revoke. Of two re-grants at
    /// once, one re-activates and the other finds the grant active.
    async fn grant_or_reactivate(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &ConnectorSlug,
    ) -> Result<(DatasetGrant, bool), ApiError> {
        for _ in 0..REACTIVATION_ATTEMPTS {
            let revoked = match self
                .grants
                .create_unless_revoked(steward, researcher, connector.as_str())
                .await
                .map_err(|_| ApiError::Backend)?
            {
                GrantOutcome::Active(grant) => return Ok((grant, false)),
                GrantOutcome::Revoked(revoked) => revoked,
            };
            match self
                .grants
                .reactivate_if(steward, &revoked.grant_id, revoked.revocation_generation)
                .await
                .map_err(|_| ApiError::Backend)?
            {
                Some(Reactivation::Reactivated(grant)) => {
                    audit_reactivated(&grant);
                    return Ok((grant, true));
                }
                // Another call re-activated it first.
                Some(Reactivation::Active(grant)) => return Ok((grant, false)),
                // Revoked again since the read: read it again.
                Some(Reactivation::Changed(_)) => continue,
                // The registry gave this steward's grant, whose steward never
                // changes: a store that says otherwise is not trusted.
                None => return Err(ApiError::Backend),
            }
        }
        Err(ApiError::ConflictWith(
            "the grant was revoked while it was being granted; try again",
        ))
    }

    /// Add an approval's budget to its grant, once per access request
    /// (`key`), creating the entry if there is none: a follow-up request
    /// tops the grant up, and a retry adds nothing. A failed write leaves no
    /// entry, so "has an entry" means "was funded". Audits the grant, and a
    /// raise of an existing budget as `research.budget` with exactly what
    /// this write added, and returns the grant with its budget as JSON.
    async fn fund_approval(
        &self,
        grant: &DatasetGrant,
        query_budget: Option<u64>,
        key: &str,
    ) -> Result<Value, ApiError> {
        let units = query_budget.unwrap_or(self.default_budget);
        let topped = self
            .budgets
            .top_up_once(&grant.grant_id, key, units)
            .await
            .map_err(|_| ApiError::Backend)?;
        // A new entry is the grant's opening budget, not a raise.
        if topped.prior_limit.is_some() {
            audit_raise(grant, &topped);
        }
        granted_json(grant, &topped.state)
    }

    /// Steward-only budget top-up. Non-stewards — including the grant's own
    /// researcher — get the same "not found" as an unknown id: allocation
    /// control mirrors the revoke discipline (no existence oracle). Either
    /// refusal is audited as `denied`. It takes no lock: the raise it audits
    /// is its own write's, and a grant path running at the same time audits
    /// only its own.
    pub async fn top_up_budget(
        &self,
        steward: TenantId,
        grant_id: &str,
        additional: u64,
    ) -> Result<Value, ApiError> {
        let owns = self
            .grants
            .get(grant_id)
            .await
            .map_err(|_| ApiError::Backend)?
            .is_some_and(|g| g.steward_tenant == steward);
        if !owns {
            security_audit_event(
                AuditKind::ResearchBudget,
                Some(steward),
                "denied",
                &grant_refusal("top_up", grant_id),
            );
            return Err(ApiError::NotFound);
        }
        let topped = self
            .budgets
            .top_up(grant_id, additional)
            .await
            .map_err(|_| ApiError::Backend)?;
        audit_top_up(steward, grant_id, topped.added(), &topped.state);
        budget_json(&topped.state)
    }

    /// Budget standing — visible only to the grant's parties (steward or
    /// researcher); anyone else gets the same "not found" as an unknown id,
    /// and either refusal is audited as `denied`.
    pub async fn budget_state(&self, caller: TenantId, grant_id: &str) -> Result<Value, ApiError> {
        let is_party = self
            .grants
            .get(grant_id)
            .await
            .map_err(|_| ApiError::Backend)?
            .is_some_and(|g| g.steward_tenant == caller || g.researcher_tenant == caller);
        if !is_party {
            security_audit_event(
                AuditKind::ResearchBudget,
                Some(caller),
                "denied",
                &grant_refusal("read", grant_id),
            );
            return Err(ApiError::NotFound);
        }
        let budget = self
            .budgets
            .state(grant_id)
            .await
            .map_err(|_| ApiError::Backend)?
            .ok_or(ApiError::NotFound)?;
        budget_json(&budget)
    }

    /// Revoke one of the steward's grants; revoking a revoked grant succeeds
    /// again. Anyone else — including the grant's own researcher — gets the
    /// same "not found" as an unknown id, and either refusal is audited as
    /// `denied`.
    pub async fn revoke_grant(&self, steward: TenantId, grant_id: &str) -> Result<Value, ApiError> {
        // A grant or approval of this grant in flight finishes first, so
        // none of them reports a grant that a revoke already took away. The
        // lock is the grant's own; another steward's grant takes none.
        let target = self
            .grants
            .get(grant_id)
            .await
            .map_err(|_| ApiError::Backend)?
            .filter(|g| g.steward_tenant == steward);
        let _minting = match &target {
            Some(g) => Some(
                self.lock_grant(g.steward_tenant, g.researcher_tenant, &g.connector)
                    .await,
            ),
            None => None,
        };
        let revoked = self
            .grants
            .revoke(steward, grant_id)
            .await
            .map_err(|_| ApiError::Backend)?;
        let Some(revoked) = revoked else {
            security_audit_event(
                AuditKind::TenantProvisioned,
                Some(steward),
                "denied",
                &grant_refusal("revoke", grant_id),
            );
            return Err(ApiError::NotFound);
        };
        security_audit_event(
            AuditKind::TenantProvisioned,
            Some(steward),
            "ok",
            &format!("revoked grant={grant_id}"),
        );
        serde_json::to_value(&revoked).map_err(|_| ApiError::Backend)
    }

    pub async fn list_grants(&self, tenant: TenantId) -> Result<Value, ApiError> {
        let grants = self
            .grants
            .list_for(tenant)
            .await
            .map_err(|_| ApiError::Backend)?;
        Ok(json!({ "grants": grants }))
    }

    // ── Dataset deletion ──

    /// Withdraw all access to `steward`'s dataset `connector`, which is
    /// being deleted (`crate::datasets::delete_dataset`): unpublish its
    /// listing, deny every access request still pending on it, then revoke
    /// every grant on it ([`GrantRegistry::revoke_all`]), which raises each
    /// grant's revocation generation, so no approval decided earlier
    /// re-activates one. Budget entries are kept, so spend stays monotonic.
    ///
    /// Every grant's lock is held throughout, so a grant, approval or revoke
    /// in flight on this instance lands before all of it. The deletion is
    /// recorded before this runs, and a publish or grant path, on any
    /// instance, refuses a recorded deletion and reads the marker again
    /// after its write: one that wrote after this read the listings or
    /// revoked the grants finds the marker then and undoes its write
    /// ([`publish_listing`](Self::publish_listing),
    /// [`revoke_if_deleted`](Self::revoke_if_deleted)). Each step is
    /// idempotent, so a deletion that stopped partway runs them again.
    /// Audited: the listing and each request as `research.catalog`, and each
    /// revoked grant as `tenant.provisioned`, as every revoke is.
    pub(crate) async fn withdraw_dataset(
        &self,
        steward: TenantId,
        connector: &ConnectorSlug,
    ) -> Result<Withdrawal, ApiError> {
        let _every_grant = self.lock_all_grants().await;
        let mut withdrawal = Withdrawal::default();

        let listings = self
            .catalog
            .list_published()
            .await
            .map_err(|_| ApiError::Backend)?;
        for listing in listings
            .iter()
            .filter(|l| l.steward_tenant == steward && l.connector == connector.as_str())
        {
            let unpublished = self
                .catalog
                .unpublish(steward, &listing.listing_id)
                .await
                .map_err(|_| ApiError::Backend)?;
            if unpublished.is_some() {
                security_audit_event(
                    AuditKind::ResearchCatalog,
                    Some(steward),
                    "ok",
                    &format!(
                        "unpublished listing={} connector={connector} reason=dataset_deleted",
                        listing.listing_id
                    ),
                );
                withdrawal.listings += 1;
            }
        }

        let requests = self
            .catalog
            .list_requests_for(steward)
            .await
            .map_err(|_| ApiError::Backend)?;
        for request in requests.iter().filter(|r| {
            r.steward_tenant == steward
                && r.connector == connector.as_str()
                && r.status == RequestStatus::Pending
        }) {
            let denied = self
                .catalog
                .resolve(steward, &request.request_id, Resolution::Deny)
                .await
                .map_err(|_| ApiError::Backend)?;
            if denied.is_some() {
                security_audit_event(
                    AuditKind::ResearchCatalog,
                    Some(steward),
                    "ok",
                    &format!(
                        "denied request={} researcher={} reason=dataset_deleted",
                        request.request_id, request.researcher_tenant
                    ),
                );
                withdrawal.requests += 1;
            }
        }

        let revoked = self
            .grants
            .revoke_all(steward, connector.as_str())
            .await
            .map_err(|_| ApiError::Backend)?;
        for grant in &revoked {
            audit_deletion_revoke(grant);
        }
        withdrawal.grants = revoked.len();
        Ok(withdrawal)
    }

    /// Whether `steward`'s deletion of `dataset` is recorded
    /// (`platform_connectors::snapshot::deletion_recorded`). A storage
    /// failure is an error, never `false`.
    async fn deletion_recorded(
        &self,
        steward: TenantId,
        dataset: &ConnectorSlug,
    ) -> Result<bool, ApiError> {
        Ok(
            platform_connectors::snapshot::deletion_recorded(&*self.vault, steward, dataset)
                .await?,
        )
    }

    /// Read the deletion marker of `grant`'s dataset again, now that a grant
    /// path has minted or re-activated `grant`. The path checked it first,
    /// under the grant's lock, which keeps a deletion on this instance out;
    /// one on another instance can record its deletion and revoke the
    /// dataset's grants after that check and before this grant was active.
    /// Its marker is written before those revokes, so a read that finds no
    /// marker comes before them, and they revoke this grant. A read that
    /// finds one revokes the grant here, audited as the withdrawal's revokes
    /// are, and `true` tells the path to refuse. A failed read is the path's
    /// failure, like a failed funding, and the grant is left as minted.
    async fn revoke_if_deleted(&self, grant: &DatasetGrant) -> Result<bool, ApiError> {
        let steward = grant.steward_tenant;
        let connector = ConnectorSlug::new(&grant.connector).map_err(|_| ApiError::Backend)?;
        if !self.deletion_recorded(steward, &connector).await? {
            return Ok(false);
        }
        let revoked = self
            .grants
            .revoke(steward, &grant.grant_id)
            .await
            .map_err(|_| ApiError::Backend)?
            // This steward's grant, whose steward never changes.
            .ok_or(ApiError::Backend)?;
        audit_deletion_revoke(&revoked);
        Ok(true)
    }

    // ── For `ConnectorQueryService::research_query` ──

    /// The researcher's active grant on `steward`'s `connector`, if any.
    /// The research query checks this before touching any data and audits
    /// the refusal itself.
    pub(crate) async fn find_active_grant(
        &self,
        researcher: TenantId,
        steward: TenantId,
        connector: &ConnectorSlug,
    ) -> Result<Option<DatasetGrant>, ApiError> {
        self.grants
            .find_active(researcher, steward, connector.as_str())
            .await
            .map_err(|_| ApiError::Backend)
    }

    /// Charge `cost` units to `grant_id`'s budget. The research query
    /// charges after the attestation gate and audits a refusal itself.
    pub(crate) async fn charge(
        &self,
        grant_id: &str,
        cost: u64,
    ) -> Result<BudgetState, BudgetError> {
        self.budgets.charge(grant_id, cost).await
    }

    // ── Catalog and access requests ──

    /// Whether `owner` holds `dataset`: it has a committed snapshot
    /// (`platform_connectors::snapshot::holds`, the one definition).
    async fn holds(&self, owner: TenantId, dataset: &ConnectorSlug) -> Result<bool, ApiError> {
        Ok(platform_connectors::snapshot::holds(&*self.vault, owner, dataset).await?)
    }

    /// Publish or re-publish a catalog listing for one of the steward's
    /// datasets (upsert; the listing id is stable). A dataset the steward
    /// does not hold (no committed snapshot, or a recorded deletion) is
    /// refused with 404 and a `denied` event, so a listing never points at
    /// nothing. The listing's data dictionary names the dataset's SQL table,
    /// quoted where SQL needs it, beside the columns the request describes.
    ///
    /// A publish takes no lock, so a deletion, on any instance, can record
    /// its marker and withdraw the dataset's listings after the check and
    /// before this listing is written. The marker is read again after the
    /// write: since it is written before the withdrawal reads the listings,
    /// a read that finds none comes before that, which then unpublishes
    /// this listing. A read that finds one, or fails, takes the listing back
    /// here (fail closed), audited as `unpublished`, and the publish is
    /// refused: 404 for the deletion, the storage error for the failure.
    pub async fn publish_listing(
        &self,
        steward: TenantId,
        connector: &ConnectorSlug,
        req: &PublishListingRequest,
    ) -> Result<Value, ApiError> {
        if !self.holds(steward, connector).await? {
            security_audit_event(
                AuditKind::ResearchCatalog,
                Some(steward),
                "denied",
                &format!("publish refused connector={connector} reason=not_held"),
            );
            return Err(ApiError::NotFound);
        }
        let columns = req
            .data_dictionary
            .iter()
            .flat_map(|dictionary| &dictionary.columns)
            .map(|column| DictionaryColumn {
                name: column.name.clone(),
                column_type: column.column_type,
                description: column.description.trim().to_owned(),
            })
            .collect();
        let details = ListingDetails {
            title: req.title.trim().to_owned(),
            description: req.description.trim().to_owned(),
            license_fee_cents: req.license_fee_cents,
            compute_rate_cents: req.compute_rate_cents,
            grant_budget: req.grant_budget.unwrap_or(self.default_budget),
            data_dictionary: DataDictionary {
                table: quackxide_engine::sql_table_name(connector.as_str()),
                columns,
            },
        };
        let listing = self
            .catalog
            .publish(steward, connector.as_str(), details)
            .await
            .map_err(|_| ApiError::Backend)?;
        security_audit_event(
            AuditKind::ResearchCatalog,
            Some(steward),
            "ok",
            &format!(
                "published listing={} connector={connector}",
                listing.listing_id
            ),
        );
        let recheck = self.deletion_recorded(steward, connector).await;
        if let Ok(false) = recheck {
            return serde_json::to_value(&listing).map_err(|_| ApiError::Backend);
        }
        let reason = if recheck.is_ok() {
            "dataset_deleted"
        } else {
            "storage"
        };
        self.catalog
            .unpublish(steward, &listing.listing_id)
            .await
            .map_err(|_| ApiError::Backend)?;
        security_audit_event(
            AuditKind::ResearchCatalog,
            Some(steward),
            "ok",
            &format!(
                "unpublished listing={} connector={connector} reason={reason}",
                listing.listing_id
            ),
        );
        recheck?;
        Err(ApiError::NotFound)
    }

    /// Withdraw a listing. Steward-only; everyone else sees "not found".
    pub async fn unpublish_listing(
        &self,
        steward: TenantId,
        listing_id: &str,
    ) -> Result<Value, ApiError> {
        let listing = self
            .catalog
            .unpublish(steward, listing_id)
            .await
            .map_err(|_| ApiError::Backend)?
            .ok_or(ApiError::NotFound)?;
        security_audit_event(
            AuditKind::ResearchCatalog,
            Some(steward),
            "ok",
            &format!("unpublished listing={listing_id}"),
        );
        serde_json::to_value(&listing).map_err(|_| ApiError::Backend)
    }

    /// Every published listing — the researcher-browsable catalog.
    pub async fn list_catalog(&self) -> Result<Value, ApiError> {
        let listings = self
            .catalog
            .list_published()
            .await
            .map_err(|_| ApiError::Backend)?;
        serde_json::to_value(&listings).map_err(|_| ApiError::Backend)
    }

    /// File an access request against a published listing.
    pub async fn request_access(
        &self,
        researcher: TenantId,
        listing_id: &str,
        note: &str,
    ) -> Result<Value, ApiError> {
        let request = self
            .catalog
            .request_access(listing_id, researcher, note)
            .await
            .map_err(|err| match err {
                CatalogError::NotFound => ApiError::NotFound,
                CatalogError::SelfRequest => {
                    ApiError::BadRequest("cannot request access to your own dataset")
                }
                // An outage is never "not found".
                CatalogError::Unavailable => ApiError::Backend,
            })?;
        security_audit_event(
            AuditKind::ResearchCatalog,
            Some(researcher),
            "ok",
            &format!(
                "requested request={} listing={listing_id} steward={}",
                request.request_id, request.steward_tenant
            ),
        );
        serde_json::to_value(&request).map_err(|_| ApiError::Backend)
    }

    /// Requests where the caller is researcher or steward.
    pub async fn list_access_requests(&self, tenant: TenantId) -> Result<Value, ApiError> {
        let requests = self
            .catalog
            .list_requests_for(tenant)
            .await
            .map_err(|_| ApiError::Backend)?;
        Ok(json!({ "requests": requests }))
    }

    /// Resolve an access request. Only its steward may; other tenants and
    /// unknown ids get the same "not found" (no existence oracle).
    ///
    /// Approval marks the request Approved first, recording in the same step
    /// its query budget (the steward's override, else the listing's included
    /// budget) and the revocation generation of the researcher's grant as
    /// the decision saw it, then mints the grant and adds that budget to it
    /// once, keyed by the request (see `fund_approval`). If a later step
    /// fails, the request stays Approved and the steward retries. A new
    /// grant then has no budget, so it is unusable (fail closed); a revoked
    /// grant that was re-activated (audited at once, as a direct grant's)
    /// stays active with its old budget until the retry adds the approved
    /// one. The retry: approving an already-Approved request re-runs every
    /// step after `resolve` (slug, grant and budget), all idempotent, so the
    /// retry converges. A retry finishes the recorded decision: it adds the
    /// approved budget if the failed attempt did not, and a retry that names
    /// a different `query_budget` is refused (400) and audited as `denied`.
    ///
    /// No approval undoes a revoke it did not see. A first approval
    /// re-activates a revoked grant only at the recorded generation
    /// ([`GrantRegistry::reactivate_if`]), so a revoke that lands after the
    /// decision, on any instance, stands and the approval is refused. A retry
    /// never re-activates: it mints with
    /// [`GrantRegistry::create_unless_revoked`], which checks for a revoked
    /// grant and creates in one atomic step, and a retry that finds the grant
    /// revoked is refused, even when the revoke came before the approval
    /// (fail closed). A retry is also refused once the grant's generation is
    /// past the recorded one, a revoke and re-grant since the approval: that
    /// re-grant is a newer decision with its own budget. Only an explicit
    /// re-grant or a new request restores access. Each refusal is audited as
    /// `denied` and answered with the same "not found"; a retry is audited
    /// with `retry=true`.
    ///
    /// An approval, first or retry, of a request on a dataset whose deletion
    /// is recorded is refused the same way before anything changes, and a
    /// deletion recorded while it mints the grant revokes that grant again
    /// ([`revoke_if_deleted`](Self::revoke_if_deleted)) and refuses it.
    ///
    /// Denial acts only on a Pending request and only records the outcome.
    /// Denied is terminal and an Approved request cannot be denied (the
    /// refusal is audited), so no grant is ever minted for a Pending or
    /// Denied request.
    pub async fn resolve_access_request(
        &self,
        steward: TenantId,
        request_id: &str,
        approve: bool,
        budget_override: Option<u64>,
    ) -> Result<Value, ApiError> {
        if !approve {
            return self.deny_access_request(steward, request_id).await;
        }
        // The request names the grant, whose lock is held from the decision
        // until it is audited, so a revoke on this instance lands before the
        // decision or after the approval, and is never logged in between.
        let Some(found) = self.steward_request(steward, request_id).await? else {
            return Err(ApiError::NotFound);
        };
        let researcher = found.researcher_tenant;
        let connector = ConnectorSlug::new(&found.connector).map_err(|_| ApiError::Backend)?;
        let _minting = self
            .lock_grant(steward, researcher, connector.as_str())
            .await;
        if self.deletion_recorded(steward, &connector).await? {
            security_audit_event(
                AuditKind::ResearchCatalog,
                Some(steward),
                "denied",
                &format!(
                    "approve refused request={request_id} researcher={researcher} reason=dataset_deleted"
                ),
            );
            return Err(ApiError::NotFound);
        }
        // The generation the decision sees: the grant's, or 0 with no grant.
        let generation = self
            .grants
            .find(steward, researcher, connector.as_str())
            .await
            .map_err(|_| ApiError::Backend)?
            .map_or(0, |grant| grant.revocation_generation);
        let resolution = Resolution::Approve {
            budget_override,
            revocation_generation: generation,
        };
        let (request, retry) = match self
            .catalog
            .resolve(steward, request_id, resolution)
            .await
            .map_err(|_| ApiError::Backend)?
        {
            // A Pending request, now resolved: a first decision.
            Some(request) => (request, false),
            // An earlier approval recorded Approved, then failed: a retry.
            // Denied stays terminal.
            None => match self.steward_request(steward, request_id).await? {
                Some(request) if request.status == RequestStatus::Approved => (request, true),
                Some(pending) if pending.status == RequestStatus::Pending => {
                    // Still Pending after an approval: its listing was
                    // unpublished. The caller gets the same "not found".
                    security_audit_event(
                        AuditKind::ResearchCatalog,
                        Some(steward),
                        "denied",
                        &format!(
                            "approve refused request={request_id} researcher={} reason=unpublished",
                            pending.researcher_tenant
                        ),
                    );
                    return Err(ApiError::NotFound);
                }
                _ => return Err(ApiError::NotFound),
            },
        };

        // A retry finishes the recorded decision, budget included: it may
        // repeat the approved budget or leave it out, but not change it.
        if retry && budget_override.is_some() && budget_override != request.approved_budget {
            security_audit_event(
                AuditKind::ResearchCatalog,
                Some(steward),
                "denied",
                &format!("approve refused request={request_id} retry=true reason=budget"),
            );
            return Err(ApiError::BadRequest(
                "a retry cannot change the approved budget",
            ));
        }
        // The approval recorded its budget: the steward's override, else the
        // listing's included budget.
        let query_budget = request.approved_budget;
        let grant = if retry {
            self.grant_on_retry(steward, &request, &connector, query_budget)
                .await?
        } else {
            self.grant_on_first_approval(steward, &request, &connector, query_budget, generation)
                .await?
        };
        let retry_note = if retry { " retry=true" } else { "" };
        security_audit_event(
            AuditKind::ResearchCatalog,
            Some(steward),
            "ok",
            &format!(
                "approved request={request_id} researcher={}{retry_note}",
                request.researcher_tenant
            ),
        );
        Ok(json!({ "request": request, "grant": grant }))
    }

    /// Deny a Pending request. A denial changes no grant and takes no lock.
    async fn deny_access_request(
        &self,
        steward: TenantId,
        request_id: &str,
    ) -> Result<Value, ApiError> {
        let Some(request) = self
            .catalog
            .resolve(steward, request_id, Resolution::Deny)
            .await
            .map_err(|_| ApiError::Backend)?
        else {
            // Denying an Approved request is refused. Audit the refusal;
            // the caller still gets the same "not found" as an unknown id.
            if let Some(approved) = self.approved_request(steward, request_id).await? {
                security_audit_event(
                    AuditKind::ResearchCatalog,
                    Some(steward),
                    "denied",
                    &format!(
                        "deny refused request={request_id} researcher={} status=approved",
                        approved.researcher_tenant
                    ),
                );
            }
            return Err(ApiError::NotFound);
        };
        security_audit_event(
            AuditKind::ResearchCatalog,
            Some(steward),
            "ok",
            &format!(
                "denied request={request_id} researcher={}",
                request.researcher_tenant
            ),
        );
        Ok(json!({ "request": request }))
    }

    /// The caller's own request `request_id` as steward, in any status.
    async fn steward_request(
        &self,
        steward: TenantId,
        request_id: &str,
    ) -> Result<Option<AccessRequest>, ApiError> {
        Ok(self
            .catalog
            .get_request(request_id)
            .await
            .map_err(|_| ApiError::Backend)?
            .filter(|r| r.steward_tenant == steward))
    }

    /// The caller's own request `request_id`, if it is Approved.
    async fn approved_request(
        &self,
        steward: TenantId,
        request_id: &str,
    ) -> Result<Option<AccessRequest>, ApiError> {
        Ok(self
            .steward_request(steward, request_id)
            .await?
            .filter(|r| r.status == RequestStatus::Approved))
    }

    /// Mint the grant for a first approval and fund it. An active or new
    /// grant is funded. A revoked one is a grant the steward revoked before
    /// deciding, so the new decision re-activates it, audited at once, but
    /// only at `generation`, the one the approval recorded: if a revoke
    /// landed since, on any instance, it stands, and the approval is refused
    /// (audited, and the same "not found" as an unknown request).
    async fn grant_on_first_approval(
        &self,
        steward: TenantId,
        request: &AccessRequest,
        connector: &ConnectorSlug,
        query_budget: Option<u64>,
        generation: u64,
    ) -> Result<Value, ApiError> {
        let grant = match self
            .grants
            .create_unless_revoked(steward, request.researcher_tenant, connector.as_str())
            .await
            .map_err(|_| ApiError::Backend)?
        {
            GrantOutcome::Active(grant) => grant,
            GrantOutcome::Revoked(revoked) => match self
                .grants
                .reactivate_if(steward, &revoked.grant_id, generation)
                .await
                .map_err(|_| ApiError::Backend)?
            {
                Some(Reactivation::Reactivated(grant)) => {
                    audit_reactivated(&grant);
                    grant
                }
                Some(Reactivation::Active(grant)) => grant,
                Some(Reactivation::Changed(grant)) => {
                    return Err(refuse_approval(
                        steward,
                        request,
                        &grant,
                        "",
                        "revoked_since",
                    ));
                }
                // This steward's grant, whose steward never changes.
                None => return Err(ApiError::Backend),
            },
        };
        if self.revoke_if_deleted(&grant).await? {
            return Err(refuse_approval(
                steward,
                request,
                &grant,
                "",
                "dataset_deleted",
            ));
        }
        self.fund_approval(&grant, query_budget, &request.request_id)
            .await
    }

    /// Mint the grant for an approval retry. The revoked check and the grant
    /// are one registry step ([`GrantRegistry::create_unless_revoked`]), so a
    /// retry never undoes a revoke, even one that lands while it runs. A
    /// revoked grant stays revoked, and a grant whose revocation generation
    /// is not the one the approval recorded was revoked since and re-granted
    /// by a newer decision, which this retry must not add to. Either refusal
    /// is audited and the caller gets the same "not found" as an unknown
    /// request.
    async fn grant_on_retry(
        &self,
        steward: TenantId,
        request: &AccessRequest,
        connector: &ConnectorSlug,
        query_budget: Option<u64>,
    ) -> Result<Value, ApiError> {
        let outcome = self
            .grants
            .create_unless_revoked(steward, request.researcher_tenant, connector.as_str())
            .await
            .map_err(|_| ApiError::Backend)?;
        let (grant, reason) = match outcome {
            GrantOutcome::Revoked(revoked) => (revoked, "revoked"),
            // An approval always records its generation; one without is not
            // trusted (fail closed).
            GrantOutcome::Active(grant)
                if Some(grant.revocation_generation) != request.approved_generation =>
            {
                (grant, "revoked_since")
            }
            GrantOutcome::Active(grant) => {
                if !self.revoke_if_deleted(&grant).await? {
                    return self
                        .fund_approval(&grant, query_budget, &request.request_id)
                        .await;
                }
                (grant, "dataset_deleted")
            }
        };
        Err(refuse_approval(
            steward,
            request,
            &grant,
            " retry=true",
            reason,
        ))
    }
}

/// Audit a refused approval of `request`, whose `grant` stays as it is, and
/// return the "not found" its caller gets.
fn refuse_approval(
    steward: TenantId,
    request: &AccessRequest,
    grant: &DatasetGrant,
    retry_note: &str,
    reason: &str,
) -> ApiError {
    security_audit_event(
        AuditKind::ResearchCatalog,
        Some(steward),
        "denied",
        &format!(
            "approve refused request={} grant={}{retry_note} reason={reason}",
            request.request_id, grant.grant_id
        ),
    );
    ApiError::NotFound
}

/// Audit a direct grant refused because its dataset's deletion is recorded,
/// and return the 404 its caller gets, as for publishing that dataset.
fn refuse_deleted_grant(
    steward: TenantId,
    researcher: TenantId,
    connector: &ConnectorSlug,
) -> ApiError {
    security_audit_event(
        AuditKind::TenantProvisioned,
        Some(steward),
        "denied",
        &format!(
            "grant refused researcher={researcher} connector={connector} reason=dataset_deleted"
        ),
    );
    ApiError::NotFound
}

/// Audit a grant revoked because its dataset was deleted.
fn audit_deletion_revoke(grant: &DatasetGrant) {
    security_audit_event(
        AuditKind::TenantProvisioned,
        Some(grant.steward_tenant),
        "ok",
        &format!(
            "revoked grant={} connector={} reason=dataset_deleted",
            grant.grant_id, grant.connector
        ),
    );
}

/// Audit a revoked grant re-activated by a grant path: usable from now,
/// whether or not its funding then succeeds.
fn audit_reactivated(grant: &DatasetGrant) {
    security_audit_event(
        AuditKind::TenantProvisioned,
        Some(grant.steward_tenant),
        "ok",
        &format!(
            "reactivated researcher={} connector={} grant={}",
            grant.researcher_tenant, grant.connector, grant.grant_id
        ),
    );
}

/// Audit a top-up of `added` units; `budget` is the standing after it.
fn audit_top_up(steward: TenantId, grant_id: &str, added: u64, budget: &BudgetState) {
    security_audit_event(
        AuditKind::ResearchBudget,
        Some(steward),
        "ok",
        &format!(
            "top_up grant={grant_id} added={added} limit={}",
            budget.limit
        ),
    );
}

/// Audit a grant path's top-up of an existing budget, if it raised the
/// limit: a retry or a zero top-up audits nothing. What it added comes from
/// its own write, so a concurrent top-up is never counted as its own.
fn audit_raise(grant: &DatasetGrant, topped: &ToppedUp) {
    let added = topped.added();
    if added > 0 {
        audit_top_up(grant.steward_tenant, &grant.grant_id, added, &topped.state);
    }
}

/// Audit a grant and return it with its budget as JSON.
fn granted_json(grant: &DatasetGrant, budget: &BudgetState) -> Result<Value, ApiError> {
    let researcher = grant.researcher_tenant;
    let connector = &grant.connector;
    security_audit_event(
        AuditKind::TenantProvisioned,
        Some(grant.steward_tenant),
        "ok",
        &format!(
            "granted researcher={researcher} connector={connector} budget_limit={}",
            budget.limit
        ),
    );
    let mut value = serde_json::to_value(grant).map_err(|_| ApiError::Backend)?;
    value["budget"] = budget_json(budget)?;
    Ok(value)
}

/// Serialize a budget with its derived `remaining`.
fn budget_json(budget: &BudgetState) -> Result<Value, ApiError> {
    let mut value = serde_json::to_value(budget).map_err(|_| ApiError::Backend)?;
    value["remaining"] = json!(budget.remaining());
    Ok(value)
}

/// The audit detail of a refused revoke, top-up or budget read. The grant
/// is unknown or the caller may not act on it; the caller gets the same 404
/// for both, and the registry does not tell them apart.
fn grant_refusal(action: &str, grant_id: &str) -> String {
    format!(
        "{action} refused grant={} reason=unknown_or_foreign",
        audited_grant_id(grant_id)
    )
}

/// A caller-supplied grant id as an audit record shows it: the id itself if
/// it has the form registry ids take (`platform_tenancy` mints them as
/// canonical UUIDs), otherwise `malformed`, so arbitrary path text never
/// reaches the audit stream.
fn audited_grant_id(grant_id: &str) -> &str {
    let canonical = grant_id
        .parse::<TenantId>()
        .is_ok_and(|id| id.to_string() == grant_id);
    if canonical { grant_id } else { "malformed" }
}

// ── Handlers ─────────────────────────────────────────────────────────────────

fn require_text(value: &str, max: usize, what: &'static str) -> Result<(), ApiError> {
    if value.trim().is_empty() || value.chars().count() > max {
        return Err(ApiError::BadRequest(what));
    }
    Ok(())
}

/// Refuse a data dictionary that is oversized or malformed: more than
/// [`MAX_DICTIONARY_COLUMNS`] columns, a name a declared schema could not
/// hold (empty, over 128 bytes, or with a control character), a name
/// twice, or a description over [`MAX_COLUMN_DESCRIPTION_CHARS`]. Refused,
/// never truncated. Column names are kept exactly as sent, since they must
/// match the dataset's.
fn check_dictionary(dictionary: &DataDictionaryRequest) -> Result<(), ApiError> {
    let columns = &dictionary.columns;
    if columns.len() > MAX_DICTIONARY_COLUMNS {
        return Err(ApiError::BadRequest(
            "data dictionary has too many columns (max 512)",
        ));
    }
    let mut seen = HashSet::with_capacity(columns.len());
    for column in columns {
        if !is_column_name(&column.name) {
            return Err(ApiError::BadRequest(
                "column name is required (max 128 bytes, no control characters)",
            ));
        }
        if !seen.insert(column.name.as_str()) {
            return Err(ApiError::BadRequest("data dictionary lists a column twice"));
        }
        if column.description.chars().count() > MAX_COLUMN_DESCRIPTION_CHARS {
            return Err(ApiError::BadRequest(
                "column description too long (max 500 chars)",
            ));
        }
    }
    Ok(())
}

/// `GET /api/v1/catalog` — published listings + the platform pricing currency.
pub(crate) async fn catalog_index(
    State(state): State<AppState>,
    Extension(AuthedTenant(_tenant)): Extension<AuthedTenant>,
) -> Result<Json<Value>, ApiError> {
    let research = research_service(&state)?;
    let listings = research.list_catalog().await?;
    Ok(Json(json!({
        "listings": listings,
        "currency": state.config.research.pricing_currency,
    })))
}

/// `POST /api/v1/catalog` — steward publishes a listing.
pub(crate) async fn publish_listing(
    State(state): State<AppState>,
    Extension(AuthedTenant(steward)): Extension<AuthedTenant>,
    Json(req): Json<PublishListingRequest>,
) -> Result<Json<Value>, ApiError> {
    let research = research_service(&state)?;
    let connector = ConnectorSlug::new(&req.connector)
        .map_err(|_| ApiError::BadRequest("invalid connector slug"))?;
    require_text(
        &req.title,
        MAX_TITLE_CHARS,
        "title is required (max 120 chars)",
    )?;
    if req.description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(ApiError::BadRequest(
            "description too long (max 2000 chars)",
        ));
    }
    if let Some(dictionary) = &req.data_dictionary {
        check_dictionary(dictionary)?;
    }
    Ok(Json(
        research.publish_listing(steward, &connector, &req).await?,
    ))
}

/// `GET /api/v1/connectors` — the built-in connectors, each with the
/// columns its mapper writes, typed as a data dictionary names them: what
/// the publish form pre-fills a connector dataset's dictionary from. Static
/// metadata: it reads no tenant data and needs no research service.
pub(crate) async fn connector_columns(
    Extension(AuthedTenant(_tenant)): Extension<AuthedTenant>,
) -> Json<Value> {
    let connectors: Vec<Value> = platform_connectors::catalog()
        .into_iter()
        .map(|connector| {
            let columns: Vec<Value> = connector
                .columns
                .iter()
                .map(|column| json!({ "name": column.name, "type": column.ty.family() }))
                .collect();
            json!({
                "slug": connector.slug,
                "display_name": connector.display_name,
                "kind": connector.kind,
                "columns": columns,
            })
        })
        .collect();
    Json(json!({ "connectors": connectors }))
}

/// `DELETE /api/v1/catalog/{listing_id}` — steward withdraws a listing.
pub(crate) async fn unpublish_listing(
    State(state): State<AppState>,
    Extension(AuthedTenant(steward)): Extension<AuthedTenant>,
    Path(listing_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let research = research_service(&state)?;
    Ok(Json(
        research.unpublish_listing(steward, &listing_id).await?,
    ))
}

/// `POST /api/v1/catalog/{listing_id}/request` — researcher requests access.
pub(crate) async fn request_dataset_access(
    State(state): State<AppState>,
    Extension(AuthedTenant(researcher)): Extension<AuthedTenant>,
    Path(listing_id): Path<String>,
    Json(body): Json<RequestAccessBody>,
) -> Result<Json<Value>, ApiError> {
    let research = research_service(&state)?;
    if body.note.chars().count() > MAX_NOTE_CHARS {
        return Err(ApiError::BadRequest("note too long (max 1000 chars)"));
    }
    Ok(Json(
        research
            .request_access(researcher, &listing_id, body.note.trim())
            .await?,
    ))
}

/// `GET /api/v1/research/requests` — requests the caller is party to.
pub(crate) async fn list_access_requests(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
) -> Result<Json<Value>, ApiError> {
    let research = research_service(&state)?;
    Ok(Json(research.list_access_requests(tenant).await?))
}

/// `POST /api/v1/research/requests/{id}/approve` — steward approves.
pub(crate) async fn approve_access_request(
    State(state): State<AppState>,
    Extension(AuthedTenant(steward)): Extension<AuthedTenant>,
    Path(request_id): Path<String>,
    body: Option<Json<ApproveRequestBody>>,
) -> Result<Json<Value>, ApiError> {
    let research = research_service(&state)?;
    let override_budget = body.and_then(|Json(b)| b.query_budget);
    Ok(Json(
        research
            .resolve_access_request(steward, &request_id, true, override_budget)
            .await?,
    ))
}

/// `POST /api/v1/research/requests/{id}/deny` — steward denies.
pub(crate) async fn deny_access_request(
    State(state): State<AppState>,
    Extension(AuthedTenant(steward)): Extension<AuthedTenant>,
    Path(request_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let research = research_service(&state)?;
    Ok(Json(
        research
            .resolve_access_request(steward, &request_id, false, None)
            .await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_details_show_only_canonical_grant_ids() {
        let id = "8d0e2f6a-3b1c-4d5e-9f70-a1b2c3d4e5f6";
        assert_eq!(
            grant_refusal("revoke", id),
            format!("revoke refused grant={id} reason=unknown_or_foreign")
        );
        // Other spellings of a UUID name no grant, since grant ids are
        // compared as strings, and anything else is not an id at all.
        let braced = format!("{{{id}}}");
        let simple = id.replace('-', "");
        let upper = id.to_uppercase();
        for raw in [
            braced.as_str(),
            simple.as_str(),
            upper.as_str(),
            "",
            "flu-cohort.csv",
            "SELECT * FROM health",
        ] {
            assert_eq!(
                grant_refusal("read", raw),
                "read refused grant=malformed reason=unknown_or_foreign",
                "{raw:?}"
            );
        }
    }
}
