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
//! service reads the vault only for that check, which lists the dataset's
//! manifests and opens nothing. Researchers browse the catalog and file
//! access requests. A direct grant, an approval, a top-up and a revoke take
//! one lock (see `ResearchService::minting`). An approval adds its budget to
//! an active grant, a direct grant of an active grant that has a budget is
//! refused, re-activating a revoked grant is audited when it happens, and a
//! retried approval never re-activates a revoked grant. Prices are integer
//! cents in the configured currency.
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
    RequestStatus,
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
    /// One lock for the paths that change a grant or its budget, in two
    /// stores. A direct grant and an approval read the grant and the budget
    /// and then write both, so they must not interleave with each other. A
    /// top-up takes it so a grant path's audited raise (the change in the
    /// limit) never counts a concurrent top-up as its own, and a revoke so it
    /// lands before or after a grant in flight, never between its re-activation
    /// and its reply. A top-up takes it after its ownership check (a grant's
    /// steward never changes), and a denial not at all. One
    /// lock for every tenant, held across store calls, holds in one process
    /// only: several instances need conditional writes in the durable stores,
    /// and striping once the stores do I/O (P62).
    minting: tokio::sync::Mutex<()>,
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
            minting: tokio::sync::Mutex::new(()),
        }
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
    /// otherwise. Nothing is added twice or dropped. Approvals mint their
    /// grant in [`resolve_access_request`](Self::resolve_access_request).
    pub async fn grant(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &ConnectorSlug,
        query_budget: Option<u64>,
    ) -> Result<Value, ApiError> {
        let _minting = self.minting.lock().await;
        // Re-activate first: a failure after this changes no budget, so a
        // retry adds its own amount.
        let (grant, reactivated) = match self
            .grants
            .create_unless_revoked(steward, researcher, connector.as_str())
            .await
            .map_err(|_| ApiError::Backend)?
        {
            GrantOutcome::Active(grant) => (grant, false),
            GrantOutcome::Revoked(_) => {
                (self.reactivate(steward, researcher, connector).await?, true)
            }
        };
        // No entry is a new grant, or one whose funding failed; an entry
        // means it was funded before.
        let id = &grant.grant_id;
        let before = self
            .budgets
            .state(id)
            .await
            .map_err(|_| ApiError::Backend)?;
        let budget = match before {
            None => self
                .budgets
                .open(id, query_budget.unwrap_or(self.default_budget))
                .await
                .map_err(|_| ApiError::Backend)?,
            Some(_) if !reactivated => {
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
            }
            // A re-activated grant keeps its budget and gets only what the
            // steward names on top.
            Some(before) => {
                let budget = self
                    .budgets
                    .top_up(id, query_budget.unwrap_or(0))
                    .await
                    .map_err(|_| ApiError::Backend)?;
                audit_raise(&grant, &before, &budget);
                budget
            }
        };
        granted_json(&grant, &budget)
    }

    /// Re-activate `researcher`'s revoked grant on `steward`'s `connector`,
    /// audited at once: the grant is usable from here, whether or not its
    /// funding then succeeds.
    async fn reactivate(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &ConnectorSlug,
    ) -> Result<DatasetGrant, ApiError> {
        let grant = self
            .grants
            .create(steward, researcher, connector.as_str())
            .await
            .map_err(|_| ApiError::Backend)?;
        security_audit_event(
            AuditKind::TenantProvisioned,
            Some(steward),
            "ok",
            &format!(
                "reactivated researcher={researcher} connector={connector} grant={}",
                grant.grant_id
            ),
        );
        Ok(grant)
    }

    /// Add an approval's budget to its grant, once per access request
    /// (`key`), creating the entry if there is none: a follow-up request
    /// tops the grant up, and a retry adds nothing. A failed write leaves no
    /// entry, so "has an entry" means "was funded". Audits the grant, and a
    /// raise of an existing budget as `research.budget`, and returns the
    /// grant with its budget as JSON.
    async fn fund_approval(
        &self,
        grant: &DatasetGrant,
        query_budget: Option<u64>,
        key: &str,
    ) -> Result<Value, ApiError> {
        let id = &grant.grant_id;
        let units = query_budget.unwrap_or(self.default_budget);
        let before = self
            .budgets
            .state(id)
            .await
            .map_err(|_| ApiError::Backend)?;
        let budget = self
            .budgets
            .top_up_once(id, key, units)
            .await
            .map_err(|_| ApiError::Backend)?;
        if let Some(before) = before {
            audit_raise(grant, &before, &budget);
        }
        granted_json(grant, &budget)
    }

    /// Steward-only budget top-up. Non-stewards — including the grant's own
    /// researcher — get the same "not found" as an unknown id: allocation
    /// control mirrors the revoke discipline (no existence oracle). Either
    /// refusal is audited as `denied`.
    pub async fn top_up_budget(
        &self,
        steward: TenantId,
        grant_id: &str,
        additional: u64,
    ) -> Result<Value, ApiError> {
        let owns = self
            .grants
            .list_for(steward)
            .await
            .map_err(|_| ApiError::Backend)?
            .into_iter()
            .any(|g| g.grant_id == grant_id && g.steward_tenant == steward);
        if !owns {
            security_audit_event(
                AuditKind::ResearchBudget,
                Some(steward),
                "denied",
                &grant_refusal("top_up", grant_id),
            );
            return Err(ApiError::NotFound);
        }
        // Serialised with the grant paths, which audit the change in the
        // limit, so a concurrent top-up is never counted as theirs. Taken
        // after the ownership check: a grant's steward never changes.
        let _minting = self.minting.lock().await;
        let budget = self
            .budgets
            .top_up(grant_id, additional)
            .await
            .map_err(|_| ApiError::Backend)?;
        audit_top_up(steward, grant_id, additional, &budget);
        budget_json(&budget)
    }

    /// Budget standing — visible only to the grant's parties (steward or
    /// researcher); anyone else gets the same "not found" as an unknown id,
    /// and either refusal is audited as `denied`.
    pub async fn budget_state(&self, caller: TenantId, grant_id: &str) -> Result<Value, ApiError> {
        let is_party = self
            .grants
            .list_for(caller)
            .await
            .map_err(|_| ApiError::Backend)?
            .into_iter()
            .any(|g| g.grant_id == grant_id);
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
        // A grant, approval or top-up in flight finishes first, so none of
        // them reports a grant that a revoke already took away.
        let _minting = self.minting.lock().await;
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
    /// does not hold (no committed snapshot) is refused with 404 and a
    /// `denied` event, so a listing never points at nothing. The listing's
    /// data dictionary names the dataset's SQL table, quoted where SQL needs
    /// it, beside the columns the request describes.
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
        serde_json::to_value(&listing).map_err(|_| ApiError::Backend)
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
    /// Approval marks the request Approved first, recording its query budget
    /// (the steward's override, else the listing's included budget) in the
    /// same step, then mints the grant and adds that budget to it once,
    /// keyed by the request (see `fund_approval`). If a later step fails, the
    /// request stays Approved and the steward retries. A new grant then has
    /// no budget, so it is unusable (fail closed); a revoked grant that was
    /// re-activated (audited at once, as a direct grant's) stays active with
    /// its old budget until the retry adds the approved one. The retry:
    /// approving an already-Approved request re-runs every step after
    /// `resolve` (slug, grant and budget), all idempotent, so the retry
    /// converges. A retry finishes the recorded decision: it adds the
    /// approved budget if the failed attempt did not, and a retry that names
    /// a different `query_budget` is refused (400) and audited as `denied`. A retry never undoes a
    /// revoke: in place of `create`, it mints with
    /// [`GrantRegistry::create_unless_revoked`], which checks for a revoked
    /// grant and creates in one atomic step, so a revoke that lands while
    /// the retry runs holds too. A retry that finds this researcher's grant
    /// for the connector revoked is refused with the same "not found", even
    /// when the revoke came before the approval (fail closed). A retry is
    /// also refused once the grant was revoked after the approval and then
    /// re-granted: that re-grant is a newer decision with its own budget.
    /// Only an explicit re-grant or a new request restores access. A retry is
    /// audited with `retry=true`, and a refused retry as `denied`.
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
        // Held from the decision until it is audited, so a revoke cannot land
        // between recording the approval and re-activating the grant, nor be
        // logged before it. A denial changes no grant and takes no lock.
        let _minting = if approve {
            Some(self.minting.lock().await)
        } else {
            None
        };
        let (request, retry) = match self
            .catalog
            .resolve(steward, request_id, approve, budget_override)
            .await
            .map_err(|_| ApiError::Backend)?
        {
            // A Pending request, now resolved: a first decision.
            Some(request) => (request, false),
            // An earlier approval recorded Approved, then failed: a retry.
            // Re-run the steps below for the request's own steward only.
            // Denied stays terminal.
            None if approve => {
                let Some(request) = self.approved_request(steward, request_id).await? else {
                    // Still Pending after an approval: its listing was
                    // unpublished. The caller gets the same "not found".
                    if let Some(pending) = self
                        .own_request(steward, request_id, RequestStatus::Pending)
                        .await?
                    {
                        security_audit_event(
                            AuditKind::ResearchCatalog,
                            Some(steward),
                            "denied",
                            &format!(
                                "approve refused request={request_id} researcher={} reason=unpublished",
                                pending.researcher_tenant
                            ),
                        );
                    }
                    return Err(ApiError::NotFound);
                };
                (request, true)
            }
            // Denying an Approved request is refused. Audit the refusal;
            // the caller still gets the same "not found" as an unknown id.
            None => {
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
            }
        };
        if !approve {
            security_audit_event(
                AuditKind::ResearchCatalog,
                Some(steward),
                "ok",
                &format!(
                    "denied request={request_id} researcher={}",
                    request.researcher_tenant
                ),
            );
            return Ok(json!({ "request": request }));
        }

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
        let connector = ConnectorSlug::new(&request.connector).map_err(|_| ApiError::Backend)?;
        // The approval recorded its budget: the steward's override, else the
        // listing's included budget.
        let query_budget = request.approved_budget;
        // A first approval is a new decision, so it may re-activate a revoked
        // grant. A retry may not.
        let grant = if retry {
            self.grant_on_retry(steward, &request, &connector, query_budget)
                .await?
        } else {
            let researcher = request.researcher_tenant;
            let grant = match self
                .grants
                .create_unless_revoked(steward, researcher, connector.as_str())
                .await
                .map_err(|_| ApiError::Backend)?
            {
                GrantOutcome::Active(grant) => grant,
                GrantOutcome::Revoked(_) => {
                    self.reactivate(steward, researcher, &connector).await?
                }
            };
            self.fund_approval(&grant, query_budget, &request.request_id)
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

    /// The caller's own request `request_id`, if it is Approved.
    /// `list_requests_for` also returns requests where the caller is the
    /// researcher, so the steward is checked as well.
    async fn approved_request(
        &self,
        steward: TenantId,
        request_id: &str,
    ) -> Result<Option<AccessRequest>, ApiError> {
        self.own_request(steward, request_id, RequestStatus::Approved)
            .await
    }

    /// The caller's own request `request_id` as steward, if it has `status`.
    async fn own_request(
        &self,
        steward: TenantId,
        request_id: &str,
        status: RequestStatus,
    ) -> Result<Option<AccessRequest>, ApiError> {
        Ok(self
            .catalog
            .list_requests_for(steward)
            .await
            .map_err(|_| ApiError::Backend)?
            .into_iter()
            .find(|r| {
                r.request_id == request_id && r.steward_tenant == steward && r.status == status
            }))
    }

    /// Mint the grant for an approval retry. The revoked check and the grant
    /// are one registry step ([`GrantRegistry::create_unless_revoked`]), so a
    /// retry never undoes a revoke, even one that lands while it runs. A
    /// revoked grant stays revoked, and a grant revoked since the approval
    /// was re-granted by a newer decision, which this retry must not add to.
    /// Either refusal is audited and the caller gets the same "not found" as
    /// an unknown request.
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
            GrantOutcome::Active(grant) if revoked_since(&grant, request) => {
                (grant, "revoked_since")
            }
            GrantOutcome::Active(grant) => {
                return self
                    .fund_approval(&grant, query_budget, &request.request_id)
                    .await;
            }
        };
        let request_id = &request.request_id;
        security_audit_event(
            AuditKind::ResearchCatalog,
            Some(steward),
            "denied",
            &format!(
                "approve refused request={request_id} grant={} retry=true reason={reason}",
                grant.grant_id
            ),
        );
        Err(ApiError::NotFound)
    }
}

/// Whether `grant` was revoked at or after `request` was approved. A
/// re-grant since then is a new decision, so the stale approval's retry
/// must not add to it. Unparseable timestamps count as revoked (fail closed).
fn revoked_since(grant: &DatasetGrant, request: &AccessRequest) -> bool {
    let Some(revoked_at) = &grant.revoked_at_iso else {
        return false;
    };
    let parse = |iso: &str| chrono::DateTime::parse_from_rfc3339(iso).ok();
    match (parse(revoked_at), parse(&request.updated_at_iso)) {
        (Some(revoked), Some(approved)) => revoked >= approved,
        _ => true,
    }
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

/// Audit a grant path's change from `before` to `after` as a top-up, if it
/// raised the limit: a retry or a zero top-up audits nothing.
fn audit_raise(grant: &DatasetGrant, before: &BudgetState, after: &BudgetState) {
    if after.limit != before.limit {
        let added = after.limit.saturating_sub(before.limit);
        audit_top_up(grant.steward_tenant, &grant.grant_id, added, after);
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
