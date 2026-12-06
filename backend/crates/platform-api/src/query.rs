//! Confidential query service behind `POST /api/v1/query`,
//! `POST /api/v1/research/query` and `GET /api/v1/attestation`.
//!
//! Inside the attested enclave, a query passes the attestation gate, decrypts
//! each sealed object of the dataset's current snapshot with the tenant key
//! released into the enclave (`EnclaveKeyProvider`), runs the SQL in a
//! [`QueryScope`], and zeroizes the decrypted blobs. A dataset is a
//! connector's or a steward upload's (ADR 0012); requests name it by its
//! slug in their `connector` field. Tenant identity comes only from the
//! verified JWT; requests name a dataset, never a tenant.
//!
//! Trust boundary: production releases tenant keys only into a
//! hardware-attested enclave whose RAM the operator cannot read. The dev
//! providers here hold keys in ordinary process memory and are for local use
//! only.
//!
//! Every query runs within its [`QueryLimits`](platform_core::QueryLimits):
//! a bounded wait for a plaintext slot, input sized before any key is
//! released, and one time limit over everything that holds plaintext. Each
//! refusal is an [`ApiError::QueryLimit`] with an `engine.query` "denied"
//! event of reason class `resource` naming the limit. A research query is
//! charged before any of them, so each costs a unit, as a plan-gate refusal
//! or a key-release failure does.
//!
//! Once a query passes the attestation gate (a research query also its
//! charge), every way it stops is one `engine.query` record that never
//! names the SQL: "denied" with a reason class (`plan`, `count_column`,
//! `threshold_configuration`, `execution` or `resource`) for a refusal, and
//! "failed" for a failure (5xx).
//!
//! A gated query's memory and time refusals depend on rows that suppression
//! withholds, so the caller gets them as a disclosure-control refusal
//! ([`ApiError::GatedQueryLimit`]); only the audit event names the limit.
//!
//! A research query reads no dataset whose deletion its steward recorded
//! (`snapshot::record_deletion`): until its charge it is refused exactly as
//! a query without a grant, and once charged it fails closed (502) when it
//! resolves the snapshot it would read, so it never answers with an empty
//! or stale result.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use platform_connectors::snapshot::{
    SnapshotManifest, deletion_recorded, manifest_info, newest_manifest, object_info,
};
use platform_connectors::upload::MAX_MANIFEST_BYTES;
use platform_core::{
    ConnectorSlug, DatasetKind, DeclaredSchema, QueryLimit, SnapshotVersion, TenantId,
};
use platform_crypto::{CryptoError, EnvelopeSuite, SecretBytes, TenantKeypair, TenantPublicKey};
use platform_enclave::{AttestationProvider, fresh_nonce, gate_execution};
use platform_storage::{SnapshotRecord, StorageError, TenantPaths, VaultPath, VaultStore};
use platform_telemetry::{AuditKind, security_audit_event};
use platform_tenancy::{BudgetError, BudgetLedger, BudgetState, own_data_budget_id};
use prometheus_client::metrics::histogram::Histogram;
use quackxide_engine::{
    DisclosurePolicy, DisclosureRefusal, EngineSettings, MinCountThreshold, PercentRule,
    QueryError, QueryRefusal, QueryScope,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Semaphore, SemaphorePermit};
use zeroize::Zeroizing;

use crate::ApiError;
use crate::key_release::{AttestationBundle, EnclaveIdentity, attestation_bundle};
use crate::research::ResearchService;
use crate::research_replay::{Begin, ReplayStore, StoredOutcome};
use crate::sealed::{OpenedQuery, ResultBinding, SealedQueryResponse, VerifiedRecipient};

/// Per-query handle holding a tenant's released key in enclave RAM for the
/// duration of a single query.
#[async_trait]
pub trait QueryKeySession: Send + Sync {
    async fn open_envelope(&self, info: &[u8], envelope: &[u8]) -> Result<SecretBytes, ApiError>;
}

struct DelegatingKeySession<'a, P: EnclaveKeyProvider + ?Sized> {
    provider: &'a P,
    tenant: TenantId,
}

#[async_trait]
impl<P: EnclaveKeyProvider + ?Sized> QueryKeySession for DelegatingKeySession<'_, P> {
    async fn open_envelope(&self, info: &[u8], envelope: &[u8]) -> Result<SecretBytes, ApiError> {
        self.provider
            .open_envelope(self.tenant, info, envelope)
            .await
    }
}

/// Opens a tenant's sealed envelopes inside the enclave. In production this is
/// Cloud KMS behind attestation (ADR 0004, P50); the simulated TEE uses the
/// dev-only `key_release::AttestedKeyProvider`.
#[async_trait]
pub trait EnclaveKeyProvider: Send + Sync {
    /// The suite of any key this provider would release for `tenant`, which
    /// a snapshot's record must name, or `None` if it can release none for
    /// `tenant`. Read before any key is released, so a snapshot the key can
    /// never open is refused first. It releases nothing to answer: a
    /// provider whose keys are held elsewhere answers with the one suite it
    /// releases, and a tenant with no key there fails at release instead.
    fn key_suite(&self, tenant: TenantId) -> Option<EnvelopeSuite>;

    async fn open_envelope(
        &self,
        tenant: TenantId,
        info: &[u8],
        envelope: &[u8],
    ) -> Result<SecretBytes, ApiError>;

    /// Acquire a per-query key session for `tenant`. `key_release::AttestedKeyProvider`
    /// overrides this so key release happens once per query rather than once
    /// per envelope.
    async fn begin_query_session<'a>(
        &'a self,
        tenant: TenantId,
    ) -> Result<Box<dyn QueryKeySession + 'a>, ApiError> {
        Ok(Box::new(DelegatingKeySession {
            provider: self,
            tenant,
        }))
    }
}

/// Open `envelope` with `tenant`'s `keypair`. A frame of another suite than
/// the key's is audited as `crypto.suite_refused` before the generic error.
pub(crate) fn open_tenant_envelope(
    keypair: &TenantKeypair,
    tenant: TenantId,
    info: &[u8],
    envelope: &[u8],
) -> Result<SecretBytes, ApiError> {
    keypair.open_envelope(info, envelope).map_err(|e| {
        if matches!(e, CryptoError::SuiteMismatch) {
            security_audit_event(
                AuditKind::SuiteRefused,
                Some(tenant),
                "denied",
                "refused an envelope whose suite does not match the tenant key",
            );
        }
        ApiError::Backend
    })
}

/// DEV ONLY: holds one tenant keypair in process memory, which defeats the
/// zero-trust boundary. For local development and tests.
pub struct DevKeyProvider {
    tenant: TenantId,
    keypair: TenantKeypair,
}

impl DevKeyProvider {
    pub fn new(tenant: TenantId, keypair: TenantKeypair) -> Self {
        tracing::warn!(
            "DevKeyProvider active — tenant key lives in process memory (dev only, not zero-trust)"
        );
        Self { tenant, keypair }
    }
}

#[async_trait]
impl EnclaveKeyProvider for DevKeyProvider {
    fn key_suite(&self, tenant: TenantId) -> Option<EnvelopeSuite> {
        (tenant == self.tenant).then(|| self.keypair.suite())
    }

    async fn open_envelope(
        &self,
        tenant: TenantId,
        info: &[u8],
        envelope: &[u8],
    ) -> Result<SecretBytes, ApiError> {
        if tenant != self.tenant {
            return Err(ApiError::Backend);
        }
        open_tenant_envelope(&self.keypair, tenant, info, envelope)
    }
}

/// DEV ONLY: holds several tenants' keypairs so research queries, which
/// decrypt a steward's data on a researcher's behalf, can be exercised.
#[derive(Default)]
pub struct MultiTenantDevKeyProvider {
    keys: HashMap<TenantId, TenantKeypair>,
}

impl MultiTenantDevKeyProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, tenant: TenantId, keypair: TenantKeypair) {
        self.keys.insert(tenant, keypair);
    }
}

#[async_trait]
impl EnclaveKeyProvider for MultiTenantDevKeyProvider {
    fn key_suite(&self, tenant: TenantId) -> Option<EnvelopeSuite> {
        self.keys.get(&tenant).map(TenantKeypair::suite)
    }

    async fn open_envelope(
        &self,
        tenant: TenantId,
        info: &[u8],
        envelope: &[u8],
    ) -> Result<SecretBytes, ApiError> {
        let keypair = self.keys.get(&tenant).ok_or(ApiError::Backend)?;
        open_tenant_envelope(keypair, tenant, info, envelope)
    }
}

/// Vault, key release, attestation, and engine settings for the query
/// endpoints, plus the research service through which research queries
/// check grants and charge budgets.
pub struct ConnectorQueryService {
    vault: Arc<dyn VaultStore>,
    keys: Arc<dyn EnclaveKeyProvider>,
    attestation: Arc<dyn AttestationProvider>,
    identity: Arc<EnclaveIdentity>,
    /// Sealed research queries' nonces and responses under `identity`'s key
    /// set (ADR 0010); replaced with the key set.
    replay: ReplayStore,
    settings: EngineSettings,
    require_attestation: bool,
    /// The `Arc` `AppState::research` also holds. None ⇒ research queries
    /// refuse with 503.
    research: Option<Arc<ResearchService>>,
    /// Minimum cohort size `k` for disclosure control, shared by
    /// zero-knowledge and research queries. A `k` below
    /// [`platform_config::MIN_COHORT_FLOOR`] refuses every such query.
    min_cohort: u64,
    /// The p% rule's `p`, shared the same way (ADR 0015). Zero refuses
    /// every such query.
    dominance_percent: u64,
    /// Bounds how many queries hold decrypted plaintext at once
    /// (`EngineSettings::max_concurrent_queries`).
    plaintext_slots: Semaphore,
    /// Time spent waiting for a plaintext slot, exported as a metric.
    plaintext_wait: Histogram,
    /// Own-data query budgets, one per tenant and dataset (ADR 0018),
    /// charged only in ZK mode. None ⇒ ZK own-data queries refuse with 503.
    own_data_budgets: Option<Arc<dyn BudgetLedger>>,
    /// The limit a new own-data budget starts with (`OWN_DATA_QUERY_BUDGET`).
    own_data_limit: u64,
    /// Replaces the disclosure threshold in this crate's unit tests, which
    /// make the engine panic mid-query. Not compiled into any other build.
    #[cfg(test)]
    disclosure_for_tests: Option<Arc<dyn DisclosurePolicy>>,
}

/// Budget units one research query consumes.
const RESEARCH_QUERY_COST: u64 = 1;

/// Budget units one own-data query consumes in ZK mode (ADR 0018).
const OWN_DATA_QUERY_COST: u64 = 1;

/// A research query over `steward`'s `connector`: sealed to the enclave
/// (ADR 0010), or, in `dev` builds only, sent as plaintext.
pub struct ResearchRequest {
    steward: TenantId,
    connector: ConnectorSlug,
    sql: Zeroizing<String>,
    sealed: Option<SealedMeta>,
}

/// What a sealed request adds: the grant it names, what the replay store
/// records, and the checked key its result is sealed to.
struct SealedMeta {
    grant_id: String,
    request_nonce: [u8; 32],
    envelope_digest: [u8; 32],
    recipient: VerifiedRecipient,
}

impl SealedMeta {
    /// The request fields the sealed result is bound to (ADR 0010).
    fn binding<'a>(&'a self, sql: &'a str) -> ResultBinding<'a> {
        ResultBinding {
            grant_id: &self.grant_id,
            request_nonce: &self.request_nonce,
            sql,
            schema_version: None,
        }
    }
}

impl ResearchRequest {
    /// A sealed query, opened inside the enclave, whose recipient key
    /// [`ConnectorQueryService::verify_recipient`] checked.
    pub(crate) fn sealed(opened: OpenedQuery, recipient: VerifiedRecipient) -> Self {
        Self {
            steward: opened.steward,
            connector: opened.connector,
            sql: opened.sql,
            sealed: Some(SealedMeta {
                grant_id: opened.grant_id,
                request_nonce: opened.request_nonce,
                envelope_digest: opened.envelope_digest,
                recipient,
            }),
        }
    }

    /// A plaintext query: the `dev` route and in-process callers.
    #[cfg(feature = "dev")]
    pub fn plain(steward: TenantId, connector: ConnectorSlug, sql: &str) -> Self {
        Self {
            steward,
            connector,
            sql: Zeroizing::new(sql.to_owned()),
            sealed: None,
        }
    }
}

impl ConnectorQueryService {
    pub fn new(
        vault: Arc<dyn VaultStore>,
        keys: Arc<dyn EnclaveKeyProvider>,
        attestation: Arc<dyn AttestationProvider>,
        settings: EngineSettings,
        require_attestation: bool,
    ) -> Self {
        if settings.max_concurrent_queries == 0 {
            tracing::warn!("max_concurrent_queries is 0 — confidential queries will be refused");
        }
        let plaintext_slots =
            Semaphore::new(settings.max_concurrent_queries.min(Semaphore::MAX_PERMITS));
        Self {
            plaintext_slots,
            plaintext_wait: crate::metrics::latency_histogram(),
            vault,
            keys,
            attestation,
            identity: Arc::new(EnclaveIdentity::generate()),
            replay: ReplayStore::new(),
            settings,
            require_attestation,
            research: None,
            // In memory only in `dev` builds. A release build must be given
            // the durable ledger, or budgets would reset on every restart.
            #[cfg(feature = "dev")]
            own_data_budgets: Some(Arc::new(platform_tenancy::InMemoryBudgetLedger::default())),
            #[cfg(not(feature = "dev"))]
            own_data_budgets: None,
            own_data_limit: platform_config::DEFAULT_OWN_DATA_QUERY_BUDGET,
            min_cohort: platform_config::DEFAULT_MIN_COHORT_SIZE,
            dominance_percent: platform_config::DEFAULT_DOMINANCE_PERCENT,
            #[cfg(test)]
            disclosure_for_tests: None,
        }
    }

    /// Keep own-data query budgets in `ledger`, each starting at `limit`
    /// (ADR 0018). Without this, a `dev` build keeps them in memory at the
    /// default limit, and a release build refuses ZK own-data queries.
    pub fn with_own_data_budget(mut self, ledger: Arc<dyn BudgetLedger>, limit: u64) -> Self {
        self.own_data_budgets = Some(ledger);
        self.own_data_limit = limit;
        self
    }

    /// The own-data ledger, or 503 with a "failed" audit record when none
    /// was given, never an unbudgeted query.
    fn own_data_ledger(
        &self,
        tenant: TenantId,
        connector: &ConnectorSlug,
        action: &str,
    ) -> Result<&dyn BudgetLedger, ApiError> {
        self.own_data_budgets.as_deref().ok_or_else(|| {
            security_audit_event(
                AuditKind::OwnDataBudget,
                Some(tenant),
                "failed",
                &format!("{action} failed connector={connector} reason=ledger_unconfigured"),
            );
            ApiError::QueryUnavailable
        })
    }

    /// Raise `tenant`'s own-data budget for `connector` by `additional`, as
    /// the operator does (ADR 0018). A budget not yet opened is opened at
    /// the configured limit first.
    pub async fn top_up_own_data_budget(
        &self,
        tenant: TenantId,
        connector: &ConnectorSlug,
        additional: u64,
    ) -> Result<BudgetState, ApiError> {
        let ledger = self.own_data_ledger(tenant, connector, "top_up")?;
        let id = own_data_budget_id(tenant, connector);
        let outage = || {
            security_audit_event(
                AuditKind::OwnDataBudget,
                Some(tenant),
                "failed",
                &format!("top_up failed connector={connector} reason=ledger_unavailable"),
            );
            ApiError::Backend
        };
        ledger
            .open(&id, self.own_data_limit)
            .await
            .map_err(|_| outage())?;
        let topped = ledger.top_up(&id, additional).await.map_err(|_| outage())?;
        security_audit_event(
            AuditKind::OwnDataBudget,
            Some(tenant),
            "ok",
            &format!(
                "top_up connector={connector} added={} limit={}",
                topped.added(),
                topped.state.limit
            ),
        );
        Ok(topped.state)
    }

    /// Charge one own-data query to `tenant`'s budget for `connector`,
    /// opening the budget at the configured limit on its first query.
    /// Exhaustion is 429; a ledger that does not answer fails closed, never
    /// as exhaustion, since the unit may have been spent.
    async fn charge_own_data(
        &self,
        tenant: TenantId,
        connector: &ConnectorSlug,
    ) -> Result<BudgetState, ApiError> {
        let ledger = self.own_data_ledger(tenant, connector, "charge")?;
        let id = own_data_budget_id(tenant, connector);
        let mut charged = ledger.charge(&id, OWN_DATA_QUERY_COST).await;
        if matches!(charged, Err(BudgetError::UnknownGrant)) {
            charged = match ledger.open(&id, self.own_data_limit).await {
                Ok(_) => ledger.charge(&id, OWN_DATA_QUERY_COST).await,
                Err(_) => Err(BudgetError::Unavailable),
            };
        }
        let (outcome, detail, refusal) = match charged {
            Ok(state) => return Ok(state),
            Err(BudgetError::Exhausted(state)) => (
                "denied",
                format!(
                    "exhausted connector={connector} limit={} spent={}",
                    state.limit, state.spent
                ),
                ApiError::OwnDataBudgetExhausted,
            ),
            // Just opened, so an entry that is still missing is the store's
            // fault, as is one that did not answer.
            Err(BudgetError::UnknownGrant | BudgetError::Unavailable) => (
                "failed",
                format!("charge failed connector={connector} reason=ledger_unavailable"),
                ApiError::Backend,
            ),
        };
        security_audit_event(AuditKind::OwnDataBudget, Some(tenant), outcome, &detail);
        Err(refusal)
    }

    /// Attach a shared [`EnclaveIdentity`] (used when pairing with
    /// the dev-only `key_release::AttestedKeyProvider` so `GET /api/v1/attestation`
    /// and key release report the identical ephemeral public keys).
    pub fn with_enclave_identity(mut self, identity: Arc<EnclaveIdentity>) -> Self {
        self.identity = identity;
        self.replay = ReplayStore::new();
        self
    }

    /// The enclave's key set, which opens sealed research queries.
    pub(crate) fn identity(&self) -> &EnclaveIdentity {
        &self.identity
    }

    /// Produce an [`AttestationBundle`] whose token binds `nonce` and this
    /// enclave's key set (binding v2, ADR 0010) (`GET /api/v1/attestation`).
    pub async fn attestation_bundle(&self, nonce: [u8; 32]) -> Result<AttestationBundle, ApiError> {
        let report_data = self.identity.binding().report_data(&nonce);
        let evidence = self
            .attestation
            .produce_browser_evidence(&report_data)
            .await
            .map_err(|_| ApiError::AttestationUnavailable)?;

        if self.require_attestation && evidence.platform != platform_enclave::TeePlatform::SevSnp {
            return Err(ApiError::AttestationUnavailable);
        }
        self.attestation
            .verify_browser_evidence(&evidence, &report_data)
            .map_err(|_| ApiError::AttestationUnavailable)?;

        Ok(attestation_bundle(&self.identity, evidence.token))
    }

    /// Check a sealed research query's `recipient_key`, as
    /// [`crate::sealed::open_sealed`] parsed it, against the key enrolled for
    /// `researcher` (ADR 0010 "Recipient key"), before any grant check or
    /// budget charge: [`crate::sealed::verify_recipient`]. No enrolled key or
    /// another key is a 403, and an enrollment record that fails verification
    /// a 500. Every refusal is audited.
    pub async fn verify_recipient(
        &self,
        researcher: TenantId,
        recipient: &TenantPublicKey,
    ) -> Result<VerifiedRecipient, ApiError> {
        crate::sealed::verify_recipient(&*self.vault, researcher, recipient).await
    }

    /// Enable research queries, which check grants and charge budgets
    /// through `research`. Also sets this service's `k` and `p` to
    /// `research`'s ([`with_min_cohort`](Self::with_min_cohort),
    /// [`with_dominance_percent`](Self::with_dominance_percent)). Pass the
    /// `Arc` that `AppState::research` holds, so the grant a research route
    /// creates is the one a research query checks and charges.
    pub fn with_research(mut self, research: Arc<ResearchService>) -> Self {
        self.min_cohort = research.min_cohort();
        self.dominance_percent = research.dominance_percent();
        self.research = Some(research);
        self
    }

    /// Set the minimum cohort size `k` (`RESEARCH_MIN_COHORT_SIZE`). Below
    /// [`platform_config::MIN_COHORT_FLOOR`], every zero-knowledge and
    /// research query is refused, as startup refuses such a configuration.
    pub fn with_min_cohort(mut self, min_cohort: u64) -> Self {
        self.min_cohort = min_cohort;
        self
    }

    /// Set the p% rule's `p` (`RESEARCH_DOMINANCE_PERCENT`).
    pub fn with_dominance_percent(mut self, dominance_percent: u64) -> Self {
        self.dominance_percent = dominance_percent;
        self
    }

    /// Disclosure control for a gated query: `k` and `p`, composed for the
    /// engine, which masks dominated sums inside the plan and then applies
    /// the threshold to the result.
    fn disclosure(&self) -> Disclosure {
        Disclosure {
            threshold: self.threshold(),
            rule: PercentRule {
                p: self.dominance_percent,
            },
        }
    }

    /// The cohort threshold. A `k` below the compiled floor, however it got
    /// here, becomes 0, which the engine refuses for every result.
    fn threshold(&self) -> Arc<dyn DisclosurePolicy> {
        #[cfg(test)]
        if let Some(policy) = &self.disclosure_for_tests {
            return policy.clone();
        }
        let k = if self.min_cohort < platform_config::MIN_COHORT_FLOOR {
            0
        } else {
            i64::try_from(self.min_cohort).unwrap_or(i64::MAX)
        };
        Arc::new(MinCountThreshold { k })
    }

    /// Attestation gate + audit, shared by own-data and research queries.
    /// Returns the platform that passed, for the response's `tee_platform`.
    async fn gate(
        &self,
        tenant: TenantId,
        label: &str,
    ) -> Result<platform_enclave::TeePlatform, ApiError> {
        let nonce = fresh_nonce();
        match gate_execution(self.attestation.as_ref(), self.require_attestation, &nonce).await {
            Ok(platform_enclave::TeePlatform::SevSnp) => {
                security_audit_event(
                    AuditKind::TeeAttestation,
                    Some(tenant),
                    "ok",
                    &format!("SEV-SNP evidence produced for {label}"),
                );
                Ok(platform_enclave::TeePlatform::SevSnp)
            }
            Ok(platform_enclave::TeePlatform::Simulated) => {
                security_audit_event(
                    AuditKind::TeeAttestation,
                    Some(tenant),
                    "simulated",
                    &format!("simulated evidence verified for {label} (dev only)"),
                );
                Ok(platform_enclave::TeePlatform::Simulated)
            }
            Ok(platform) => {
                security_audit_event(
                    AuditKind::TeeAttestation,
                    Some(tenant),
                    "dev_insecure",
                    &format!("{label} proceeding unattested (attestation not required; dev only)"),
                );
                Ok(platform)
            }
            Err(err) => {
                security_audit_event(
                    AuditKind::TeeAttestation,
                    Some(tenant),
                    "denied",
                    &format!("{label} refused: attestation unavailable"),
                );
                tracing::warn!(error = %err, "{label} refused by attestation gate");
                Err(ApiError::AttestationUnavailable)
            }
        }
    }

    /// Whether the attestation gate would let a query through now. Unlike
    /// `gate`, it emits no audit event, since readiness probes run every few
    /// seconds.
    pub async fn attestation_ready(&self) -> bool {
        gate_execution(
            self.attestation.as_ref(),
            self.require_attestation,
            &fresh_nonce(),
        )
        .await
        .is_ok()
    }

    /// Wait for a plaintext slot, at most `QueryLimits::slot_wait`. Hold the
    /// permit until the decrypted blobs are dropped. A limit of zero
    /// refuses rather than waiting forever, and no slot within the wait is
    /// [`QueryLimit::SlotWait`] (503), not the missing wiring that
    /// `QueryUnavailable` reports.
    async fn plaintext_slot(&self) -> Result<SemaphorePermit<'_>, ApiError> {
        if self.settings.max_concurrent_queries == 0 {
            return Err(ApiError::QueryUnavailable);
        }
        // Records the wait however it ends, including a cancelled query.
        let _wait = crate::metrics::Timer::start(self.plaintext_wait.clone());
        let acquire = self.plaintext_slots.acquire();
        match tokio::time::timeout(self.settings.limits.slot_wait, acquire).await {
            Ok(permit) => permit.map_err(|_| ApiError::QueryUnavailable),
            Err(_) => Err(ApiError::QueryLimit(QueryLimit::SlotWait)),
        }
    }

    /// The plaintext-slot wait histogram, for registering with the metrics.
    pub(crate) fn plaintext_wait_metric(&self) -> Histogram {
        self.plaintext_wait.clone()
    }

    /// A stored part of the current snapshot. Its manifest or record listed
    /// it, so a missing one is a broken or pruned snapshot (502), never a
    /// 404 about the caller's request.
    async fn snapshot_part(&self, owner: TenantId, path: &VaultPath) -> Result<Bytes, ApiError> {
        match self.vault.get(path).await {
            Ok(bytes) => Ok(bytes),
            Err(StorageError::NotFound) => {
                security_audit_event(
                    AuditKind::DataAccess,
                    Some(owner),
                    "failed",
                    "snapshot object listed by its manifest is missing",
                );
                Err(ApiError::Backend)
            }
            Err(other) => Err(other.into()),
        }
    }

    /// `owner`'s current snapshot of `dataset`, from the newest manifest's
    /// path and the snapshot's plaintext record, opening nothing. The record
    /// must name the suite of `owner`'s key, or the snapshot could never
    /// open. An upload's declared schema and row cap come back for the
    /// engine to check. `None` if no snapshot is committed.
    async fn current_snapshot(
        &self,
        owner: TenantId,
        dataset: &ConnectorSlug,
    ) -> Result<Option<CurrentSnapshot>, ApiError> {
        let Some((version, manifest)) = newest_manifest(&*self.vault, owner, dataset).await? else {
            return Ok(None);
        };

        let record = match self
            .vault
            .get(&TenantPaths::connector_record(owner, dataset, &version))
            .await
        {
            Ok(bytes) => SnapshotRecord::parse(&bytes, &version).ok(),
            Err(StorageError::NotFound) => None,
            Err(other) => return Err(other.into()),
        };
        let suite = record
            .as_ref()
            .and_then(|record| EnvelopeSuite::from_id(&record.suite).ok());
        // Every committed snapshot has a record; an upload's must carry
        // what its steward declared.
        let declared = match (dataset.kind(), record) {
            (DatasetKind::Connector, Some(_)) => Some(None),
            (
                DatasetKind::Upload,
                Some(SnapshotRecord {
                    schema: Some(schema),
                    row_cap: Some(row_cap),
                    ..
                }),
            ) => Some(Some((schema, row_cap))),
            _ => None,
        };
        let (Some(suite), Some(declared)) = (suite, declared) else {
            security_audit_event(
                AuditKind::DataAccess,
                Some(owner),
                "failed",
                "snapshot record is missing, malformed, incomplete or of an unknown suite",
            );
            return Err(ApiError::Backend);
        };
        let Some(key_suite) = self.keys.key_suite(owner) else {
            security_audit_event(
                AuditKind::DataAccess,
                Some(owner),
                "failed",
                "no tenant key can be released to open the snapshot",
            );
            return Err(ApiError::Backend);
        };
        if key_suite != suite {
            security_audit_event(
                AuditKind::SuiteRefused,
                Some(owner),
                "denied",
                "refused a snapshot whose record names another suite than the tenant key",
            );
            return Err(ApiError::Backend);
        }
        Ok(Some(CurrentSnapshot {
            version,
            manifest,
            suite,
            declared,
        }))
    }

    /// Decrypt `owner`'s current snapshot of `dataset` to plaintext Parquet:
    /// the objects listed by the newest manifest, and nothing else, so
    /// repeated or interrupted writes never add rows. The snapshot is
    /// resolved here ([`Self::current_snapshot`]), under the caller's slot,
    /// so a re-upload that commits while the query waits is read rather
    /// than the version it pruned. Every envelope opens under the `info` of
    /// the record's suite and the dataset's kind (ADR 0012), so one of
    /// another suite fails to open. The blobs zeroize on drop, so an error
    /// partway through wipes the objects already opened.
    ///
    /// Before any key is released, the objects stored at the snapshot's
    /// version must fit `QueryLimits::max_input_objects` and
    /// `max_input_bytes` (ciphertext bytes) and the sealed manifest must
    /// fit the upload route's manifest bound. Both input limits are checked
    /// again on what the manifest lists, cumulatively, before each object
    /// is opened.
    ///
    /// A researcher's query then refuses a dataset whose deletion is
    /// recorded (502). The marker is read after the snapshot is resolved:
    /// a deletion records it before it deletes any manifest, so a snapshot
    /// a deletion has already removed is never taken for one that was never
    /// committed, which would answer with an empty result. A deletion
    /// recorded after this check deletes the objects this then reads, which
    /// fails closed (502), or lands after they are read.
    async fn decrypt_dataset(
        &self,
        owner: TenantId,
        dataset: &ConnectorSlug,
        reader: Reader,
    ) -> Result<DecryptedDataset, ApiError> {
        let current = self.current_snapshot(owner, dataset).await?;
        if reader == Reader::Researcher && deletion_recorded(&*self.vault, owner, dataset).await? {
            security_audit_event(
                AuditKind::DataAccess,
                Some(owner),
                "denied",
                &format!("research query refused dataset={dataset} reason=dataset_deleted"),
            );
            return Err(ApiError::Backend);
        }
        let Some(CurrentSnapshot {
            version,
            manifest: path,
            suite,
            declared,
        }) = current
        else {
            return Ok(DecryptedDataset::default());
        };

        // Sized from storage alone. Objects at this version that the
        // manifest does not list (left by an attempt that stopped) count
        // too, so this can only overstate the input.
        let limits = &self.settings.limits;
        let stored = self
            .vault
            .usage(&TenantPaths::connector_snapshot_prefix(
                owner, dataset, &version,
            ))
            .await?;
        if stored.object_count > limits.max_input_objects {
            return Err(ApiError::QueryLimit(QueryLimit::InputObjects));
        }
        if stored.total_bytes > limits.max_input_bytes {
            return Err(ApiError::QueryLimit(QueryLimit::InputBytes));
        }
        let envelope = self.snapshot_part(owner, &path).await?;
        if envelope.len() > MAX_MANIFEST_BYTES {
            security_audit_event(
                AuditKind::DataAccess,
                Some(owner),
                "failed",
                "snapshot manifest is larger than any writer seals one",
            );
            return Err(ApiError::Backend);
        }

        let key_session = self.keys.begin_query_session(owner).await?;
        let info = manifest_info(suite, &owner, dataset, &version);
        let plaintext = key_session.open_envelope(&info, &envelope).await?;
        let manifest = serde_json::from_slice::<SnapshotManifest>(plaintext.expose())
            .ok()
            .filter(|m| m.version == version)
            .filter(|m| m.objects.iter().collect::<HashSet<_>>().len() == m.objects.len());
        let Some(manifest) = manifest else {
            security_audit_event(
                AuditKind::DataAccess,
                Some(owner),
                "failed",
                "snapshot manifest is malformed, mismatched or lists an object twice",
            );
            return Err(ApiError::Backend);
        };
        if u64::try_from(manifest.objects.len()).unwrap_or(u64::MAX) > limits.max_input_objects {
            return Err(ApiError::QueryLimit(QueryLimit::InputObjects));
        }

        let mut blobs = Vec::with_capacity(manifest.objects.len());
        let mut input_bytes = 0u64;
        for object in &manifest.objects {
            let path = TenantPaths::connector_snapshot_object(owner, dataset, &version, *object);
            let envelope = self.snapshot_part(owner, &path).await?;
            input_bytes =
                input_bytes.saturating_add(u64::try_from(envelope.len()).unwrap_or(u64::MAX));
            if input_bytes > limits.max_input_bytes {
                return Err(ApiError::QueryLimit(QueryLimit::InputBytes));
            }
            let info = object_info(suite, &owner, dataset, object);
            let plaintext = key_session.open_envelope(&info, &envelope).await?;
            blobs.push(plaintext);
        }
        Ok(DecryptedDataset { blobs, declared })
    }

    /// Take a plaintext slot, then decrypt `owner`'s current snapshot of
    /// `dataset` and run `sql` over it within `QueryLimits::timeout`. On
    /// expiry the work is dropped: the blobs are zeroized and the slot is
    /// released, as they are on every other way out, including the caller
    /// dropping this future or a panic unwinding through it. Decoding is
    /// synchronous, so the decode limits bound the one stretch the timer
    /// cannot interrupt.
    async fn decrypt_and_run(
        &self,
        owner: TenantId,
        dataset: &ConnectorSlug,
        reader: Reader,
        settings: EngineSettings,
        disclosure: Option<Disclosure>,
        sql: &str,
    ) -> Result<Ran, Stopped> {
        let _slot = self
            .plaintext_slot()
            .await
            .map_err(Stopped::before_engine)?;
        let timeout = settings.limits.timeout;
        let work = async {
            let decrypted = self
                .decrypt_dataset(owner, dataset, reader)
                .await
                .map_err(Stopped::before_engine)?;
            let objects = decrypted.blobs.len();
            if objects == 0 {
                return Ok(Ran {
                    objects,
                    rows: Value::Array(Vec::new()),
                    suppressed: 0,
                });
            }
            let (rows, suppressed) = run_scoped(settings, disclosure, dataset, decrypted, sql)
                .await
                .map_err(|err| Stopped::in_engine(err, objects))?;
            Ok(Ran {
                objects,
                rows,
                suppressed,
            })
        };
        match tokio::time::timeout(timeout, work).await {
            Ok(ran) => ran,
            Err(_elapsed) => Err(Stopped::before_engine(ApiError::QueryLimit(
                QueryLimit::Time,
            ))),
        }
    }

    pub async fn query(
        &self,
        tenant: TenantId,
        connector: &ConnectorSlug,
        sql: &str,
    ) -> Result<Value, ApiError> {
        let tee_platform = platform_label(self.gate(tenant, "query").await?);
        let zk_mode = self.settings.zk.is_enabled();
        // Charged after the gate and before key release and decryption, as
        // a research query is: every refusal or failure from here on costs
        // the unit, and none is refunded (ADR 0018).
        let budget = match zk_mode {
            true => Some(self.charge_own_data(tenant, connector).await?),
            false => None,
        };
        let disclosure = zk_mode.then(|| self.disclosure());
        let ran = self
            .decrypt_and_run(
                tenant,
                connector,
                Reader::Owner,
                self.settings.clone(),
                disclosure,
                sql,
            )
            .await
            .map_err(|stopped| {
                let err = stopped.audit(
                    tenant,
                    &format!("connector={connector}"),
                    &format!("zk={zk_mode}"),
                );
                if zk_mode { gated_refusal(err) } else { err }
            })?;
        let Ran {
            objects: object_count,
            rows,
            suppressed,
        } = ran;

        if object_count == 0 {
            security_audit_event(
                AuditKind::QueryExecuted,
                Some(tenant),
                "ok",
                &format!("connector={connector} objects=0 (no data)"),
            );
            return Ok(with_budget(
                json!({
                    "rows": [], "row_count": 0, "suppressed_rows": 0, "object_count": 0,
                    "zk_mode": zk_mode, "tee_platform": tee_platform,
                }),
                budget.as_ref(),
            ));
        }
        let row_count = rows.as_array().map(Vec::len).unwrap_or(0);
        security_audit_event(
            AuditKind::QueryExecuted,
            Some(tenant),
            "ok",
            &format!(
                "connector={connector} objects={object_count} rows={row_count} \
                 suppressed={suppressed} zk={zk_mode}"
            ),
        );
        Ok(with_budget(
            json!({
                "rows": rows, "row_count": row_count, "suppressed_rows": suppressed,
                "object_count": object_count, "zk_mode": zk_mode, "tee_platform": tee_platform,
            }),
            budget.as_ref(),
        ))
    }

    fn research(&self) -> Result<&ResearchService, ApiError> {
        self.research
            .as_deref()
            .ok_or(ApiError::ResearchUnavailable)
    }

    /// Refuse `researcher`'s query on `steward`'s `connector` exactly as a
    /// query without a grant is refused (403, an `auth.decision` denial) if
    /// the steward deleted the dataset. Free: it runs before the charge.
    async fn refuse_deleted(
        &self,
        researcher: TenantId,
        steward: TenantId,
        connector: &ConnectorSlug,
    ) -> Result<(), ApiError> {
        if !deletion_recorded(&*self.vault, steward, connector).await? {
            return Ok(());
        }
        security_audit_event(
            AuditKind::AuthDecision,
            Some(researcher),
            "denied",
            &format!(
                "grant refused steward={steward} connector={connector} reason=dataset_deleted"
            ),
        );
        Err(ApiError::GrantRefused)
    }

    /// Run a disclosure-controlled aggregate query by `researcher` over
    /// `request`'s dataset and return the JSON response body. Requires an
    /// active grant, for a sealed request the one it names; aggregate-only
    /// and min-cohort suppression are applied unconditionally. A sealed
    /// request passes the replay store just before the charge (ADR 0010):
    /// the same envelope again gets the stored response, uncharged.
    pub async fn research_query(
        &self,
        researcher: TenantId,
        request: ResearchRequest,
    ) -> Result<SecretBytes, ApiError> {
        let ResearchRequest {
            steward,
            connector,
            sql,
            sealed,
        } = request;
        let connector = &connector;
        let research = self.research()?;
        // Grant check first — no data is touched without authorization.
        let grant = research
            .find_active_grant(researcher, steward, connector)
            .await?
            .filter(|grant| {
                sealed
                    .as_ref()
                    .is_none_or(|meta| meta.grant_id == grant.grant_id)
            });
        let Some(grant) = grant else {
            security_audit_event(
                AuditKind::AuthDecision,
                Some(researcher),
                "denied",
                &format!("no active grant for steward={steward} connector={connector}"),
            );
            return Err(ApiError::GrantRefused);
        };
        // A grant on a dataset its steward deleted grants nothing: the same
        // refusal, byte for byte, as no grant at all. Read only for a
        // granted researcher, so an ungranted probe touches no storage.
        self.refuse_deleted(researcher, steward, connector).await?;

        let tee_platform = platform_label(self.gate(researcher, "research query").await?);

        // The snapshot's record is checked before the charge, so a snapshot
        // the steward's key can never open costs no budget. Only a check:
        // the query reads the snapshot that is current once it holds a slot.
        self.current_snapshot(steward, connector).await?;
        // Checked again once the snapshot is resolved, so a deletion that
        // landed since the grant check is refused before the charge too.
        self.refuse_deleted(researcher, steward, connector).await?;

        // The result's `info` is computed again when sealing; checked here so
        // that after the charge only a sealing fault can fail.
        if let Some(meta) = &sealed {
            crate::sealed::result_info(
                meta.recipient.key().suite(),
                meta.recipient.researcher(),
                &meta.binding(&sql),
            )
            .map_err(|_| ApiError::Backend)?;
        }

        let guard = match &sealed {
            None => None,
            Some(meta) => {
                match self
                    .replay
                    .begin(meta.request_nonce, meta.envelope_digest, Instant::now())
                {
                    Begin::New(guard) => Some(guard),
                    // Uncharged, so not `engine.query`, which meters charges.
                    Begin::Stored(stored) => {
                        let (reply, kind) = match stored {
                            StoredOutcome::Ok(body) => (Ok(body), "ok"),
                            StoredOutcome::Err(err) => {
                                let kind = err.kind();
                                (Err(err), kind)
                            }
                        };
                        security_audit_event(
                            AuditKind::ResearchReplay,
                            Some(researcher),
                            "replayed",
                            &format!(
                                "research replay steward={steward} connector={connector} \
                                 stored={kind}"
                            ),
                        );
                        return reply;
                    }
                    // Another envelope under the nonce is a denial; the same
                    // envelope too early or too late is a retry.
                    Begin::Refused(ApiError::NonceUsed) => {
                        security_audit_event(
                            AuditKind::AuthDecision,
                            Some(researcher),
                            "denied",
                            &format!(
                                "sealed research query refused reason=nonce_used \
                                 steward={steward} connector={connector}"
                            ),
                        );
                        return Err(ApiError::NonceUsed);
                    }
                    Begin::Refused(retry) => {
                        security_audit_event(
                            AuditKind::ResearchReplay,
                            Some(researcher),
                            "retry",
                            &format!(
                                "sealed research query retry reason={} steward={steward} \
                                 connector={connector}",
                                retry.kind()
                            ),
                        );
                        return Err(retry);
                    }
                }
            }
        };
        let outcome = async {
            // Budget charge, after the grant, attestation and snapshot-record
            // checks, which cost nothing, and before the slot, key release and
            // decryption. Every refusal or failure from here on costs the
            // unit, a plan-gate refusal and an outage alike, so probing the
            // aggregate-only boundary costs budget. Charges are not refunded.
            let budget = match research.charge(&grant.grant_id, RESEARCH_QUERY_COST).await {
                Ok(state) => state,
                Err(err) => {
                    let (outcome, detail, refusal) = match &err {
                        BudgetError::Exhausted(state) => (
                            "denied",
                            format!(
                                "exhausted steward={steward} connector={connector} limit={} \
                                 spent={}",
                                state.limit, state.spent
                            ),
                            ApiError::BudgetExhausted,
                        ),
                        BudgetError::UnknownGrant => (
                            "denied",
                            format!("no ledger entry steward={steward} connector={connector}"),
                            ApiError::BudgetExhausted,
                        ),
                        // The ledger did not answer, so the unit may have
                        // been spent: a backend failure, never exhaustion.
                        BudgetError::Unavailable => (
                            "failed",
                            format!(
                                "charge failed steward={steward} connector={connector} \
                                 reason=ledger_unavailable"
                            ),
                            ApiError::Backend,
                        ),
                    };
                    security_audit_event(
                        AuditKind::ResearchBudget,
                        Some(researcher),
                        outcome,
                        &detail,
                    );
                    return Err(refusal);
                }
            };

            // The steward's key is released into the enclave to decrypt their
            // data. A dataset that does not match its declaration, and every
            // resource-limit refusal from the slot wait on, are refused after
            // this charge (ADR 0012). Research mode always enforces
            // aggregate-only and disclosure control.
            let research_settings = EngineSettings {
                zk: platform_core::ZkMode::Enabled,
                ..self.settings.clone()
            };
            let ran = self
                .decrypt_and_run(
                    steward,
                    connector,
                    Reader::Researcher,
                    research_settings,
                    Some(self.disclosure()),
                    &sql,
                )
                .await
                // Still charged, so the failed or refused attempt appears in the
                // meter. Research mode is always gated.
                .map_err(|stopped| {
                    gated_refusal(stopped.audit(
                        researcher,
                        &format!("research steward={steward} connector={connector}"),
                        &format!("budget_remaining={}", budget.remaining()),
                    ))
                })?;
            let Ran {
                objects: object_count,
                rows,
                suppressed,
            } = ran;

            if object_count == 0 {
                security_audit_event(
                    AuditKind::QueryExecuted,
                    Some(researcher),
                    "ok",
                    &format!(
                        "research steward={steward} connector={connector} objects=0 \
                         budget_remaining={}",
                        budget.remaining()
                    ),
                );
                return Ok(json!({
                    "rows": [], "row_count": 0, "suppressed_rows": 0,
                    "object_count": 0, "min_cohort": self.min_cohort, "mode": "research",
                    "budget_remaining": budget.remaining(), "tee_platform": tee_platform,
                }));
            }
            let row_count = rows.as_array().map(Vec::len).unwrap_or(0);

            // Billing meters research access from this audit record.
            security_audit_event(
                AuditKind::QueryExecuted,
                Some(researcher),
                "ok",
                &format!(
                    "research steward={steward} connector={connector} objects={object_count} \
                     rows={row_count} suppressed={suppressed} k={} budget_spent={} \
                     budget_remaining={}",
                    self.min_cohort,
                    RESEARCH_QUERY_COST,
                    budget.remaining()
                ),
            );

            Ok(json!({
                "rows": rows,
                "row_count": row_count,
                "suppressed_rows": suppressed,
                "object_count": object_count,
                "min_cohort": self.min_cohort,
                "mode": "research",
                "budget_remaining": budget.remaining(),
                "tee_platform": tee_platform,
            }))
        }
        .await
        .and_then(|body| {
            crate::sealed::to_json_zeroizing(&body)
                .map(|mut json| SecretBytes::new(std::mem::take(&mut *json)))
                .map_err(|_| ApiError::Backend)
        })
        // A sealed request's result leaves sealed to its recipient and
        // signed, and the replay store keeps those bytes, never the rows.
        .and_then(|body| match &sealed {
            None => Ok(body),
            Some(meta) => self.seal_result(meta, &sql, &body),
        });
        if let Some(guard) = guard {
            // A refused charge spent nothing: the nonce is dropped, so an
            // exhausted grant cannot grow the store (ADR 0010). A charge the
            // ledger could not make may have spent the unit, so its 502 is
            // stored like any failure after the charge.
            if matches!(outcome, Err(ApiError::BudgetExhausted)) {
                guard.forget();
                return outcome;
            }
            let stored = match &outcome {
                Ok(body) => StoredOutcome::Ok(SecretBytes::new(body.expose().to_vec())),
                Err(err) => StoredOutcome::Err(err.clone()),
            };
            guard.finish(stored, Instant::now());
        }
        outcome
    }

    /// `body` sealed to `meta`'s recipient and signed (ADR 0010 "Sealed and
    /// signed result"): the serialized [`SealedQueryResponse`].
    fn seal_result(
        &self,
        meta: &SealedMeta,
        sql: &str,
        body: &SecretBytes,
    ) -> Result<SecretBytes, ApiError> {
        let response = crate::sealed::seal_and_sign(
            &self.identity,
            &meta.recipient,
            &meta.binding(sql),
            body.expose(),
        )?;
        serde_json::to_vec::<SealedQueryResponse>(&response)
            .map(SecretBytes::new)
            .map_err(|_| ApiError::Backend)
    }

    /// [`research_query`](Self::research_query) in a task of its own, so a
    /// client that disconnects never cancels a charged query: it finishes and
    /// stores its response for the client's retry (ADR 0010).
    pub async fn run_detached(
        self: &Arc<Self>,
        researcher: TenantId,
        request: ResearchRequest,
    ) -> Result<SecretBytes, ApiError> {
        let service = Arc::clone(self);
        tokio::spawn(async move { service.research_query(researcher, request).await })
            .await
            .unwrap_or_else(|_| Err(ApiError::QueryUnavailable))
    }
}

/// The platform name in attestation bundles and query responses; the portal
/// shows a simulated-TEE notice on "simulated".
fn platform_label(platform: platform_enclave::TeePlatform) -> &'static str {
    match platform {
        platform_enclave::TeePlatform::SevSnp => "amd-sev-snp",
        platform_enclave::TeePlatform::Simulated => "simulated",
        platform_enclave::TeePlatform::Development => "development",
    }
}

/// Decrypted dataset objects. Each element zeroizes on drop, so no exit
/// path (error, early return, or cancellation) leaves plaintext behind.
type DecryptedObjects = Vec<SecretBytes>;

/// Whose query reads a dataset, which decides whether its deletion stops
/// the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// The tenant's own query (`POST /api/v1/query`), which reads what is
    /// committed: a deleted dataset holds nothing once its manifests are
    /// gone.
    Owner,
    /// A researcher's query under a grant, which reads nothing of a dataset
    /// whose deletion is recorded.
    Researcher,
}

/// A committed snapshot whose record [`ConnectorQueryService::current_snapshot`]
/// has checked, not yet opened.
struct CurrentSnapshot {
    version: SnapshotVersion,
    /// The path of its sealed manifest.
    manifest: VaultPath,
    /// The suite its record names, which is the tenant key's.
    suite: EnvelopeSuite,
    declared: Option<(DeclaredSchema, u64)>,
}

/// A dataset's decrypted current snapshot and, for an upload, the schema
/// and row cap its steward declared for it.
#[derive(Default)]
struct DecryptedDataset {
    blobs: DecryptedObjects,
    declared: Option<(DeclaredSchema, u64)>,
}

/// Disclosure control for one gated query
/// ([`ConnectorQueryService::disclosure`]).
struct Disclosure {
    /// Applied to the result: rows whose cohort is below `k` are withheld.
    threshold: Arc<dyn DisclosurePolicy>,
    /// Applied inside the plan: dominated sums and means are masked.
    rule: PercentRule,
}

/// A query that ran: the objects it decrypted (none for a dataset with no
/// snapshot), its rows, and how many rows disclosure control withheld.
struct Ran {
    objects: usize,
    rows: Value,
    suppressed: usize,
}

/// Why a query stopped once it passed the attestation gate.
struct Stopped {
    err: ApiError,
    /// The objects decrypted when the engine failed or refused the query;
    /// `None` when it stopped before the engine ran.
    objects: Option<usize>,
    /// What the engine refused, if it refused the query rather than failed.
    refusal: Option<Refusal>,
}

impl Stopped {
    fn before_engine(err: ApiError) -> Self {
        Self {
            err,
            objects: None,
            refusal: None,
        }
    }

    /// The engine refused or failed the query after `objects` were decrypted.
    fn in_engine(err: QueryError, objects: usize) -> Self {
        Self {
            refusal: Refusal::of(&err),
            err: map_query_error(err),
            objects: Some(objects),
        }
    }

    /// Records the stop as `engine.query` and returns the error. A refusal
    /// is "denied" with its reason class, and a resource-limit refusal,
    /// wherever it came from, also names the limit. Anything else is a
    /// failure (5xx), "failed", with the object count once the engine ran.
    /// Neither names the SQL. `subject` names the dataset and `context` ends
    /// the record. A research query's every stop is charged, so each one
    /// reaches the meter.
    fn audit(self, actor: TenantId, subject: &str, context: &str) -> ApiError {
        let (outcome, detail) = match (&self.err, self.refusal, self.objects) {
            (ApiError::QueryLimit(limit), _, _) => (
                "denied",
                format!(
                    "{subject} reason={} limit={limit} {context}",
                    Refusal::Resource.as_str()
                ),
            ),
            (_, Some(refusal), _) => (
                "denied",
                format!("{subject} reason={} {context}", refusal.as_str()),
            ),
            (_, None, Some(objects)) => {
                ("failed", format!("{subject} objects={objects} {context}"))
            }
            (_, None, None) => ("failed", format!("{subject} {context}")),
        };
        security_audit_event(AuditKind::QueryExecuted, Some(actor), outcome, &detail);
        self.err
    }
}

/// The reason class an `engine.query` denial names: what refused the query,
/// never its SQL. Coarser than the reason the caller is told: the operator
/// reads the audit stream, and a sealed query's SQL is the researcher's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The plan gate: a plan that is not aggregate-only, an expression that
    /// can fail at runtime, or a statement that is not a read-only query.
    Plan,
    /// No genuine `COUNT(*) AS n` in the plan or its result.
    CountColumn,
    /// The cohort threshold or the dominance rule is not configured, which
    /// refuses every gated query.
    ThresholdConfiguration,
    /// The SQL could not be planned or executed (400).
    Execution,
    /// A resource limit (`QueryLimits`).
    Resource,
}

impl Refusal {
    /// The class of an engine error, or `None` for a failure (5xx): a stored
    /// object that does not decode or match its declaration.
    fn of(err: &QueryError) -> Option<Self> {
        match err {
            QueryError::ZkPolicy(_) | QueryError::StatementNotAllowed => Some(Self::Plan),
            QueryError::Disclosure(
                DisclosureRefusal::MissingCount | DisclosureRefusal::CountNotGenuine,
            ) => Some(Self::CountColumn),
            QueryError::Disclosure(
                DisclosureRefusal::ThresholdNotConfigured
                | DisclosureRefusal::DominanceNotConfigured,
            ) => Some(Self::ThresholdConfiguration),
            QueryError::Planning | QueryError::Execution(_) => Some(Self::Execution),
            QueryError::LimitExceeded(_) => Some(Self::Resource),
            QueryError::Parquet(_) | QueryError::Serialize | QueryError::DeclarationMismatch(_) => {
                None
            }
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::CountColumn => "count_column",
            Self::ThresholdConfiguration => "threshold_configuration",
            Self::Execution => "execution",
            Self::Resource => "resource",
        }
    }
}

/// Run `sql` over a decrypted dataset in a fresh scope, registered as the
/// table `dataset` and checked against its declaration, if any. The scope
/// reads only the objects' footers when they are registered, and the query
/// decodes only the columns it reads, once the plan gates pass. Consumes
/// the blobs: the scope keeps a zeroizing copy of each, so they are
/// zeroized as soon as it is registered, or when this returns on any other
/// path. Returns the rows and the number suppressed by disclosure control.
async fn run_scoped(
    settings: EngineSettings,
    disclosure: Option<Disclosure>,
    dataset: &ConnectorSlug,
    decrypted: DecryptedDataset,
    sql: &str,
) -> Result<(Value, usize), QueryError> {
    let mut scope = QueryScope::new(settings);
    if let Some(Disclosure { threshold, rule }) = disclosure {
        scope.set_disclosure(threshold, rule);
    }
    let blob_refs: Vec<&[u8]> = decrypted.blobs.iter().map(SecretBytes::expose).collect();
    match &decrypted.declared {
        Some((schema, row_cap)) => {
            scope.register_parquet_declared(dataset.as_str(), &blob_refs, schema, *row_cap)
        }
        None => scope.register_parquet_many(dataset.as_str(), &blob_refs),
    }?;
    drop(decrypted);
    let rows = scope.sql_json(sql).await?;
    Ok((rows, scope.last_suppressed_rows()))
}

/// What the caller of a gated query (zero-knowledge or research) sees for
/// `err`, once the audit event has named it. Whether a query runs out of
/// its memory pool or its time depends on every row it reads, including
/// cohorts that suppression withholds, so those two refusals are answered
/// as a disclosure-control refusal, the one with reason
/// `disclosure_control` that a misconfigured threshold or dominance rule
/// gets ([`ApiError::GatedQueryLimit`]). The
/// other limits keep their responses: the slot wait reads no data, the
/// input and decode limits depend only on the dataset and the columns the
/// SQL reads, and the result limits only on the rows released.
/// An own-data response, with `budget_remaining` when the query was charged.
fn with_budget(mut body: Value, budget: Option<&BudgetState>) -> Value {
    if let Some(budget) = budget {
        body["budget_remaining"] = budget.remaining().into();
    }
    body
}

fn gated_refusal(err: ApiError) -> ApiError {
    match err {
        ApiError::QueryLimit(limit @ (QueryLimit::Memory | QueryLimit::Time)) => {
            ApiError::GatedQueryLimit(limit)
        }
        other => other,
    }
}

fn map_query_error(err: QueryError) -> ApiError {
    match err {
        QueryError::ZkPolicy(reason) => ApiError::QueryRejected(QueryRefusal::Plan(reason)),
        QueryError::Disclosure(reason) => ApiError::QueryRejected(QueryRefusal::Disclosure(reason)),
        QueryError::StatementNotAllowed => ApiError::QueryRejected(QueryRefusal::Statement),
        // SQL that does not plan is the caller's, and so, almost always, is
        // a failure while it runs.
        QueryError::Planning => ApiError::QueryInvalid,
        QueryError::Execution(_) => ApiError::QueryFailed,
        // A stored object that fails to decode, at registration or in a
        // scan, or whose columns differ from the others'.
        QueryError::Parquet(_) | QueryError::Serialize => ApiError::Backend,
        // The stored data, not the caller's query, is at fault.
        QueryError::DeclarationMismatch(_) => ApiError::DatasetMismatch,
        // A resource limit, never the caller's SQL error.
        QueryError::LimitExceeded(limit) => ApiError::QueryLimit(limit),
    }
}

#[derive(Debug, Deserialize)]
pub struct QueryRequest {
    /// The dataset's slug: a connector's, or an upload's (`upload_…`).
    pub connector: String,
    pub sql: String,
}

#[derive(Debug, Deserialize)]
pub struct GrantRequest {
    /// Tenant id (UUID) to grant research access to.
    pub researcher_tenant: String,
    /// The dataset's slug: a connector's, or an upload's (`upload_…`).
    pub connector: String,
    /// Query-budget allocation for this grant. Omitted ⇒ the platform
    /// default (`RESEARCH_DEFAULT_QUERY_BUDGET`).
    #[serde(default)]
    pub query_budget: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct TopUpRequest {
    /// Budget units to add to the grant's lifetime allocation.
    pub additional: u64,
}

/// The `dev` route's plaintext research query. Unknown fields are refused,
/// so a sealed body carrying these fields too is neither shape and never
/// runs unsealed.
#[cfg(feature = "dev")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchQueryRequest {
    /// Steward tenant id (UUID) whose data is being queried.
    pub steward_tenant: String,
    /// The dataset's slug: a connector's, or an upload's (`upload_…`).
    pub connector: String,
    pub sql: String,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use arrow::array::{Int64Array, RecordBatch, StringArray};
    use arrow::datatypes::{DataType, Field, Schema};
    use base64::Engine as _;
    use futures::FutureExt;
    use parquet::arrow::ArrowWriter;
    use platform_connectors::snapshot::SnapshotWriter;
    use platform_core::{ObjectId, QueryLimits, ZkMode};
    use platform_crypto::hpke_seal_to_tenant;
    use platform_enclave::DevAttestation;
    use platform_storage::ObjectStoreVault;
    use quackxide_engine::disclosure::DisclosureOutcome;

    use super::*;

    #[test]
    fn decrypted_objects_zeroize_on_drop() {
        // Plaintext copies must never be plain `Vec<u8>`: dropping them on
        // an error path would leave the data in freed memory.
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<DecryptedObjects>();
        // Each opened envelope, the manifest's included, until it is kept.
        assert_zeroize_on_drop::<SecretBytes>();
        // The private key a query's key session or a dev key provider
        // holds.
        assert_zeroize_on_drop::<TenantKeypair>();
    }

    /// The input-object limit is reached before the manifest bound: a
    /// manifest listing the most objects configuration allows still fits,
    /// so a manifest over the bound never comes from a writer.
    #[test]
    fn a_manifest_at_the_object_limit_fits_the_manifest_bound() {
        let tenant = TenantId::generate();
        let dataset = ConnectorSlug::new("upload_widest").expect("slug");
        let version = SnapshotVersion::generate();
        let objects = (0..platform_config::MAX_QUERY_MAX_INPUT_OBJECTS)
            .map(|_| ObjectId::generate())
            .collect();
        let manifest = SnapshotManifest {
            version: version.clone(),
            objects,
        };
        // Under either suite: HPK2's encapsulated key is the larger.
        for suite in [EnvelopeSuite::Hpk1, EnvelopeSuite::Hpk2] {
            let sealed = hpke_seal_to_tenant(
                &TenantKeypair::generate(suite).public_key(),
                &manifest_info(suite, &tenant, &dataset, &version),
                &serde_json::to_vec(&manifest).expect("json"),
            )
            .expect("seal");
            assert!(
                sealed.len() <= MAX_MANIFEST_BYTES,
                "{suite:?}: {} bytes",
                sealed.len()
            );
        }
    }

    /// A disclosure policy that panics, standing in for a panic anywhere in
    /// the engine once the dataset is decrypted and registered.
    struct Panics;

    impl DisclosurePolicy for Panics {
        fn apply(&self, _: Vec<RecordBatch>) -> Result<DisclosureOutcome, QueryError> {
            panic!("disclosure policy panicked");
        }
    }

    /// A one-slot ZK query service over a committed `cohorts` snapshot.
    async fn one_slot_service() -> (ConnectorQueryService, TenantId, ConnectorSlug) {
        let tenant = TenantId::generate();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let dataset = ConnectorSlug::new("cohorts").expect("slug");
        let schema = Arc::new(Schema::new(vec![
            Field::new("condition", DataType::Utf8, false),
            Field::new("age", DataType::Int64, false),
        ]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(StringArray::from_iter_values(["flu", "flu", "flu"])),
                Arc::new(Int64Array::from(vec![30, 40, 50])),
            ],
        )
        .expect("batch");
        let mut parquet = Vec::new();
        let mut writer = ArrowWriter::try_new(&mut parquet, schema, None).expect("writer");
        writer.write(&batch).expect("write");
        writer.close().expect("close");

        let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
        let public_key = keypair.public_key();
        let mut snapshot = SnapshotWriter::begin(&*vault, tenant, &public_key, dataset.clone());
        snapshot.put("cohorts", &parquet).await.expect("put");
        snapshot.commit().await.expect("commit");

        let service = ConnectorQueryService::new(
            vault,
            Arc::new(DevKeyProvider::new(tenant, keypair)),
            Arc::new(DevAttestation::allow_insecure_dev()),
            EngineSettings {
                zk: ZkMode::Enabled,
                max_concurrent_queries: 1,
                limits: QueryLimits::default(),
            },
            false,
        )
        .with_min_cohort(2);
        (service, tenant, dataset)
    }

    const COHORT_SQL: &str = "SELECT condition, COUNT(*) AS n FROM cohorts GROUP BY condition";

    /// A service given no own-data ledger, as a release build is until its
    /// wiring passes the durable one, refuses ZK own-data queries and
    /// top-ups (503) instead of keeping budgets that reset on restart.
    #[tokio::test]
    async fn without_an_own_data_ledger_zk_queries_and_top_ups_are_refused() {
        let (mut service, tenant, dataset) = one_slot_service().await;
        service.own_data_budgets = None;
        assert!(matches!(
            service.query(tenant, &dataset, COHORT_SQL).await,
            Err(ApiError::QueryUnavailable)
        ));
        assert!(matches!(
            service.top_up_own_data_budget(tenant, &dataset, 1).await,
            Err(ApiError::QueryUnavailable)
        ));
    }

    /// A panic in the engine unwinds through the query: the plaintext slot
    /// is released and the decrypted blobs are dropped (and zeroized, by
    /// type) on the way out, so the next query runs.
    #[tokio::test]
    async fn a_panic_in_the_engine_releases_the_slot() {
        let (mut service, tenant, dataset) = one_slot_service().await;
        service.disclosure_for_tests = Some(Arc::new(Panics));
        let unwound = std::panic::AssertUnwindSafe(service.query(tenant, &dataset, COHORT_SQL))
            .catch_unwind()
            .await;
        assert!(unwound.is_err(), "the policy must have panicked");

        service.disclosure_for_tests = None;
        let rows = tokio::time::timeout(
            Duration::from_secs(5),
            service.query(tenant, &dataset, COHORT_SQL),
        )
        .await
        .expect("the only slot was released")
        .map_err(|_| "query failed")
        .expect("next query");
        assert_eq!(
            rows["rows"],
            serde_json::json!([{ "condition": "flu", "n": 3 }])
        );
    }

    /// A disclosure policy that reports each query reaching it, waits to be
    /// released, then applies the real threshold: a query held mid-run.
    struct Holds {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        k: i64,
    }

    impl DisclosurePolicy for Holds {
        fn apply(&self, batches: Vec<RecordBatch>) -> Result<DisclosureOutcome, QueryError> {
            // The test stops listening once the first query has arrived.
            let _ = self.entered.send(());
            self.release.lock().unwrap().recv().expect("released");
            MinCountThreshold { k: self.k }.apply(batches)
        }
    }

    /// A client that disconnects after its sealed query was charged does not
    /// cancel the query: it finishes and stores its response, and the retry
    /// of the same request gets that response, charged once (ADR 0010).
    /// The client drops while the query waits for the only plaintext slot,
    /// which a first query holds. A retry while it waits is refused as a
    /// retry, not an authorization denial.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_disconnected_client_still_gets_its_result_on_retry() {
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let connector = ConnectorSlug::new("cohorts").expect("slug");
        let schema = Arc::new(Schema::new(vec![Field::new(
            "condition",
            DataType::Utf8,
            false,
        )]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![Arc::new(StringArray::from_iter_values([
                "flu", "flu", "flu",
            ]))],
        )
        .expect("batch");
        let mut parquet = Vec::new();
        let mut writer = ArrowWriter::try_new(&mut parquet, schema, None).expect("writer");
        writer.write(&batch).expect("write");
        writer.close().expect("close");

        let mut stack = crate::dev::DevResearchStack::new();
        stack
            .commit_snapshot(
                steward,
                TenantKeypair::generate(EnvelopeSuite::Hpk2),
                &connector,
                "cohorts",
                &parquet,
            )
            .await
            .expect("commit");
        let research = Arc::new(ResearchService::new(
            crate::research::ResearchStores::in_memory(),
            stack.vault(),
            2,
            100,
        ));
        let grant = research
            .grant(steward, researcher, &connector, Some(100))
            .await
            .ok()
            .expect("grant");
        let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
        // The researcher's enrolled key, which the sealed request names.
        let keypair =
            platform_crypto::TenantKeypair::generate(platform_crypto::EnvelopeSuite::Hpk2);
        let key = keypair.public_key();
        let record = crate::EnrollmentRecord {
            hpke_public_key_b64: crate::B64.encode(key.to_raw()),
            key_id: key.fingerprint(),
            suite: key.suite().name().to_owned(),
            created_at_unix: 1,
        };
        stack
            .vault()
            .put(
                &platform_storage::TenantPaths::tenant_enrollment(researcher),
                bytes::Bytes::from(serde_json::to_vec(&record).expect("json")),
            )
            .await
            .expect("put");
        let mut service = stack.query_service(
            EngineSettings {
                zk: ZkMode::Disabled,
                max_concurrent_queries: 1,
                limits: QueryLimits::default(),
            },
            research.clone(),
        );
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        service.disclosure_for_tests = Some(Arc::new(Holds {
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
            k: 2,
        }));
        let service = Arc::new(service);
        let recipient = service
            .verify_recipient(researcher, &key)
            .await
            .ok()
            .expect("enrolled");
        let spent = || async {
            research
                .budget_state(steward, &grant_id)
                .await
                .ok()
                .expect("budget")["spent"]
                .as_u64()
                .expect("spent")
        };
        let sealed = || ResearchRequest {
            steward,
            connector: connector.clone(),
            sql: Zeroizing::new(COHORT_SQL.to_owned()),
            sealed: Some(SealedMeta {
                grant_id: grant_id.clone(),
                request_nonce: [4; 32],
                envelope_digest: [5; 32],
                recipient: recipient.clone(),
            }),
        };

        // A first query takes the only plaintext slot and holds it.
        let holder = tokio::spawn({
            let service = service.clone();
            let request = ResearchRequest::plain(steward, connector.clone(), COHORT_SQL);
            async move { service.research_query(researcher, request).await }
        });
        tokio::task::spawn_blocking(move || entered_rx.recv())
            .await
            .expect("join")
            .expect("the first query holds the slot");

        // The sealed query is charged, then waits for the slot; its client
        // goes away.
        let client = tokio::spawn({
            let (service, request) = (service.clone(), sealed());
            async move { service.run_detached(researcher, request).await }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while spent().await < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the sealed query was charged");
        client.abort();
        assert!(client.await.is_err_and(|e| e.is_cancelled()));

        // Called on this thread, so the thread-local capture sees its events.
        let capture = platform_telemetry::capture::AuditCapture::install();
        assert!(matches!(
            service.research_query(researcher, sealed()).await,
            Err(ApiError::QueryRunning)
        ));
        let events = capture.events();
        drop(capture);
        assert!(
            events.iter().any(|e| e.audit_kind == "research.replay"
                && e.outcome == "retry"
                && e.detail
                    == format!(
                        "sealed research query retry reason=query_running steward={steward} \
                         connector={connector}"
                    )),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| e.audit_kind == "auth.decision" || e.audit_kind == "engine.query"),
            "{events:?}"
        );

        release_tx.send(()).expect("first query waiting");
        release_tx.send(()).expect("policy alive");
        holder.await.expect("join").ok().expect("first query");

        let body = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match service.run_detached(researcher, sealed()).await {
                    Err(ApiError::QueryRunning) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    other => break other,
                }
            }
        })
        .await
        .expect("the sealed query finished")
        .ok()
        .expect("the stored result");
        // The stored result is sealed to the enrolled key.
        let response: SealedQueryResponse = serde_json::from_slice(body.expose()).expect("json");
        let binding = ResultBinding {
            grant_id: &grant_id,
            request_nonce: &[4; 32],
            sql: COHORT_SQL,
            schema_version: None,
        };
        let info = crate::sealed::result_info(key.suite(), researcher, &binding).expect("info");
        let frame = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&response.sealed_result)
            .expect("frame");
        let opened = keypair.open_envelope(&info, &frame).expect("opens");
        let body: serde_json::Value = serde_json::from_slice(opened.expose()).expect("json");
        assert_eq!(
            body["rows"],
            serde_json::json!([{ "condition": "flu", "n": 3 }])
        );
        assert_eq!(spent().await, 2, "charged once each");
    }

    /// The floor the query service holds `k` to is the one key release and
    /// enclave-check hold a deployment's bound `k` to.
    #[test]
    fn the_cohort_floor_is_the_compiled_attestation_policys() {
        assert_eq!(
            platform_config::MIN_COHORT_FLOOR,
            crate::key_release::compiled_config_policy().min_cohort_floor
        );
    }
}
