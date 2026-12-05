//! Confidential query endpoint over the full pipeline-to-engine stack: a
//! connector sync seals fixture data to a tenant key and the endpoint
//! queries it. Covers tenant isolation, the 503 fail-closed path, the
//! ZK-mode policy gate, and the per-query resource limits: each refusal's
//! status, that the plaintext slot comes back after every way a query ends,
//! and what a refused research query costs.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use bytes::Bytes;
use platform_api::query::{
    ConnectorQueryService, DevKeyProvider, EnclaveKeyProvider, ResearchRequest,
};
use platform_api::research::{ResearchService, ResearchStores};
use platform_api::{ApiError, AppState, build_app};
use platform_connectors::snapshot::{SnapshotManifest, SnapshotWriter, manifest_info};
use platform_connectors::upload::MAX_MANIFEST_BYTES;
use platform_core::{ConnectorSlug, TenantId, ZkMode};
use platform_crypto::{EnvelopeSuite, SecretBytes, TenantKeypair, hpke_seal_to_tenant};
use platform_enclave::{AttestationProvider, DevAttestation};
use platform_storage::{
    ObjectStoreVault, SnapshotRecord, StorageError, StorageUsage, TenantPaths, VaultEntry,
    VaultPath, VaultStore,
};
use quackxide_engine::{EngineSettings, QueryLimits};

use platform_tenancy::{BudgetLedger, InMemoryBudgetLedger, own_data_budget_id};

use common::{
    RegistryOutage, admin_token, app_state, bearer, dev_attestation, post, post_query, send,
    synced_vault,
};

const SECRET: &str = "query-itest-secret";

/// The cohort threshold these services query with. The fixture's cohorts
/// are built for k = 2, the floor of `dev` builds, which test builds are; a
/// release build's floor would refuse every gated query.
const MIN_COHORT: u64 = 2;
const _: () = assert!(MIN_COHORT >= platform_config::MIN_COHORT_FLOOR);

fn token_for(tenant: TenantId) -> String {
    common::token_for(SECRET, tenant)
}

/// Build an app whose vault already holds a QuickBooks sync sealed to
/// `tenant`, queryable via a dev key provider holding the matching keypair.
async fn app_with_sealed_quickbooks(tenant: TenantId, zk: ZkMode) -> Router {
    app_with_attestation(tenant, zk, dev_attestation(), false).await
}

/// As [`app_with_sealed_quickbooks`], with the query gate's attestation.
async fn app_with_attestation(
    tenant: TenantId,
    zk: ZkMode,
    attestation: Arc<dyn AttestationProvider>,
    require_attestation: bool,
) -> Router {
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let service = ConnectorQueryService::new(
        vault.clone(),
        Arc::new(DevKeyProvider::new(tenant, keypair)),
        attestation,
        EngineSettings {
            zk,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        require_attestation,
    )
    .with_min_cohort(MIN_COHORT);

    build_app(AppState {
        query: Some(Arc::new(service)),
        ..app_state(SECRET, vault)
    })
}

#[tokio::test]
async fn confidential_query_returns_aggregate_over_sealed_connector_data() {
    let tenant = TenantId::generate();
    let app = app_with_sealed_quickbooks(tenant, ZkMode::Disabled).await;
    let token = token_for(tenant);

    let (status, body) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"quickbooks","sql":"SELECT currency, SUM(total) AS revenue FROM quickbooks GROUP BY currency ORDER BY currency"}"#,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["object_count"], 1);
    assert_eq!(body["zk_mode"], false);
    let rows = body["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["currency"], "EUR");
    assert_eq!(rows[0]["revenue"], 99.99);
    assert_eq!(rows[1]["currency"], "USD");
    assert_eq!(rows[1]["revenue"], 1730.25);
}

/// The own-data result: exactly these six fields, unsealed, documented
/// apart from the research result (`docs/ARCHITECTURE.md`, "Own-data
/// results").
#[tokio::test]
async fn an_own_data_result_has_exactly_its_documented_fields() {
    let tenant = TenantId::generate();
    let app = app_with_sealed_quickbooks(tenant, ZkMode::Enabled).await;
    let (status, body) = post_query(
        &app,
        Some(&token_for(tenant)),
        r#"{"connector":"quickbooks","sql":"SELECT currency, COUNT(*) AS n FROM quickbooks GROUP BY currency"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    // The single EUR invoice is below k = 2.
    assert_eq!(
        body,
        serde_json::json!({
            "rows": [{ "currency": "USD", "n": 2 }],
            "row_count": 1,
            "suppressed_rows": 1,
            "object_count": 1,
            "zk_mode": true,
            "tee_platform": "development",
            "budget_remaining": 999,
        })
    );
}

fn simulated_token_provider() -> Arc<platform_enclave::simulated_token::SimulatedTokenProvider> {
    use platform_enclave::simulated_token::{
        SIMULATED_IMAGE_DIGEST, SimulatedClaims, SimulatedTokenProvider, TokenSigner,
    };
    let signer = TokenSigner::generate("urn:query:sim", SimulatedClaims::default());
    Arc::new(SimulatedTokenProvider::in_process(
        Arc::new(signer),
        platform_enclave::token::ReleasePolicy {
            allowed_image_digests: vec![SIMULATED_IMAGE_DIGEST.into()],
        },
    ))
}

#[tokio::test]
async fn query_response_names_the_tee_platform() {
    let tenant = TenantId::generate();
    let token = token_for(tenant);
    let sql = r#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#;

    let simulated =
        app_with_attestation(tenant, ZkMode::Disabled, simulated_token_provider(), false).await;
    let (status, body) = post_query(&simulated, Some(&token), sql).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["tee_platform"], "simulated");

    let dev = app_with_sealed_quickbooks(tenant, ZkMode::Disabled).await;
    let (status, body) = post_query(&dev, Some(&token), sql).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["tee_platform"], "development");
}

#[tokio::test]
async fn query_is_refused_when_attestation_is_required_and_fails() {
    // No evidence at all, then development evidence where SEV-SNP is required.
    let providers: [Arc<dyn AttestationProvider>; 2] = [
        Arc::new(DevAttestation::strict()),
        Arc::new(DevAttestation::allow_insecure_dev()),
    ];
    for provider in providers {
        let tenant = TenantId::generate();
        let app = app_with_attestation(tenant, ZkMode::Disabled, provider, true).await;
        let (status, body) = post_query(
            &app,
            Some(&token_for(tenant)),
            r#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body: {body}");
        assert_eq!(body["error"], "enclave attestation unavailable");
        assert_eq!(body["code"], "attestation_unavailable");
    }
}

#[tokio::test]
async fn query_refuses_every_tampered_simulated_token() {
    use platform_enclave::simulated_token::{
        SIMULATED_IMAGE_DIGEST, SimulatedClaims, Tamper, TamperedTokenProvider, TokenSigner,
    };
    use platform_enclave::token::ReleasePolicy;

    let signer = Arc::new(TokenSigner::generate(
        "urn:query:sim",
        SimulatedClaims::default(),
    ));
    for tamper in Tamper::ALL {
        let provider = TamperedTokenProvider::new(
            signer.clone(),
            ReleasePolicy {
                allowed_image_digests: vec![SIMULATED_IMAGE_DIGEST.into()],
            },
            tamper,
        );
        let tenant = TenantId::generate();
        let app = app_with_attestation(tenant, ZkMode::Disabled, Arc::new(provider), false).await;
        let (status, body) = post_query(
            &app,
            Some(&token_for(tenant)),
            r#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{tamper:?}: {body}"
        );
        assert_eq!(
            body["error"], "enclave attestation unavailable",
            "{tamper:?}"
        );
        assert_eq!(body["code"], "attestation_unavailable");
    }
}

#[tokio::test]
async fn query_requires_authentication() {
    let tenant = TenantId::generate();
    let app = app_with_sealed_quickbooks(tenant, ZkMode::Disabled).await;
    let (status, _) =
        post_query(&app, None, r#"{"connector":"quickbooks","sql":"SELECT 1"}"#).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn query_is_tenant_isolated() {
    let owner = TenantId::generate();
    let app = app_with_sealed_quickbooks(owner, ZkMode::Disabled).await;

    // A different tenant with a valid token sees no data (their connector
    // prefix is empty), and the key provider is never even asked to decrypt.
    let intruder = token_for(TenantId::generate());
    let (status, body) = post_query(
        &app,
        Some(&intruder),
        r#"{"connector":"quickbooks","sql":"SELECT SUM(total) AS revenue FROM quickbooks"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["object_count"], 0);
    assert_eq!(body["row_count"], 0);
    assert!(body["rows"].as_array().expect("rows").is_empty());
}

#[tokio::test]
async fn zk_mode_blocks_row_egress_at_the_endpoint() {
    let tenant = TenantId::generate();
    let app = app_with_sealed_quickbooks(tenant, ZkMode::Enabled).await;
    let token = token_for(tenant);

    // Aggregate is allowed under ZK mode.
    let (status, body) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["rows"][0]["n"], 3);
    assert_eq!(body["zk_mode"], true);

    // Cohorts below k = 2 (the single EUR invoice) are withheld. The USD
    // revenue sums two invoices, so the p% rule releases it as null, which
    // the JSON leaves out: either invoice's holder would learn the other's
    // from it (ADR 0015).
    let (status, body) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"quickbooks","sql":"SELECT currency, COUNT(*) AS n, SUM(total) AS revenue FROM quickbooks GROUP BY currency"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        body["rows"],
        serde_json::json!([{ "currency": "USD", "n": 2 }])
    );
    assert_eq!(body["suppressed_rows"], 1);

    // Grouping by a unique key yields only sub-k cohorts: nothing egresses.
    let (status, body) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"quickbooks","sql":"SELECT id, COUNT(*) AS n, SUM(total) AS t FROM quickbooks GROUP BY id"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["row_count"], 0);
    assert_eq!(body["suppressed_rows"], 3);

    // Aggregates without a genuine cohort size, and MIN or MAX, which
    // return one row's value whatever the cohort size (ADR 0015), are
    // rejected with 422.
    for sql in [
        "SELECT id, SUM(total) AS t FROM quickbooks GROUP BY id",
        "SELECT id, 9999 AS n FROM quickbooks GROUP BY id",
        "SELECT COUNT(*) AS n, MAX(total) AS t FROM quickbooks",
    ] {
        let body = serde_json::json!({ "connector": "quickbooks", "sql": sql }).to_string();
        let (status, _) = post_query(&app, Some(&token), &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{sql}");
    }

    // Row-level egress is rejected with 422.
    let (status, _) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"quickbooks","sql":"SELECT id, total FROM quickbooks"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// With ZK mode off nothing gates the plan, so the statement check alone
/// keeps decrypted rows off the host's disk.
#[tokio::test]
async fn copy_to_disk_is_refused_without_the_zk_gate() {
    let tenant = TenantId::generate();
    let app = app_with_sealed_quickbooks(tenant, ZkMode::Disabled).await;
    let token = token_for(tenant);
    let dir = std::env::temp_dir().join(format!("qx-copy-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let target = dir.join("out.csv");

    for sql in [
        format!(
            "COPY (SELECT * FROM quickbooks) TO '{}' STORED AS CSV",
            target.display()
        ),
        "CREATE TABLE copied AS SELECT * FROM quickbooks".to_owned(),
        "INSERT INTO quickbooks SELECT * FROM quickbooks".to_owned(),
    ] {
        let body = serde_json::json!({ "connector": "quickbooks", "sql": sql }).to_string();
        let (status, _) = post_query(&app, Some(&token), &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{sql}");
    }
    let written = target.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!written, "COPY wrote decrypted rows to disk");
}

#[tokio::test]
async fn query_unavailable_when_not_configured_returns_503() {
    let app = build_app(app_state(
        SECRET,
        Arc::new(ObjectStoreVault::new_in_memory()),
    ));
    let token = token_for(TenantId::generate());
    let (status, _) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"quickbooks","sql":"SELECT 1"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn invalid_connector_slug_is_rejected() {
    let tenant = TenantId::generate();
    let app = app_with_sealed_quickbooks(tenant, ZkMode::Disabled).await;
    let token = token_for(tenant);
    let (status, _) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"../etc","sql":"SELECT 1"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Wraps the dev provider: tracks how many envelopes are being opened at
/// once (each open is held briefly so overlapping queries would show), and
/// can fail one chosen call or hold it open for longer.
struct ObservedKeys {
    inner: DevKeyProvider,
    calls: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    fail_on_call: Option<usize>,
    slow_call: Option<(usize, Duration)>,
}

/// Counts one open in flight until it finishes or is dropped.
struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl EnclaveKeyProvider for ObservedKeys {
    fn key_suite(&self, tenant: TenantId) -> Option<EnvelopeSuite> {
        self.inner.key_suite(tenant)
    }

    async fn open_envelope(
        &self,
        tenant: TenantId,
        info: &[u8],
        envelope: &[u8],
    ) -> Result<SecretBytes, ApiError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_on_call == Some(call) {
            return Err(ApiError::Backend);
        }
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let _in_flight = InFlight(&self.in_flight);
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        let hold = match self.slow_call {
            Some((slow, hold)) if slow == call => hold,
            _ => Duration::from_millis(50),
        };
        tokio::time::sleep(hold).await;
        self.inner.open_envelope(tenant, info, envelope).await
    }
}

/// How [`observed`] builds its query service.
struct Observe {
    zk: ZkMode,
    max_concurrent_queries: usize,
    limits: QueryLimits,
    fail_on_call: Option<usize>,
    slow_call: Option<(usize, Duration)>,
}

impl Default for Observe {
    fn default() -> Self {
        Self {
            zk: ZkMode::Disabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
            fail_on_call: None,
            slow_call: None,
        }
    }
}

/// A query service (ZK off unless [`Observe::zk`] says otherwise) over
/// `vault`, which holds data sealed to `keypair` for `tenant`, opening keys
/// through [`ObservedKeys`].
fn observed(
    tenant: TenantId,
    keypair: TenantKeypair,
    vault: Arc<dyn VaultStore>,
    observe: Observe,
    attestation: Arc<dyn AttestationProvider>,
    require_attestation: bool,
) -> (ConnectorQueryService, Arc<ObservedKeys>) {
    let keys = Arc::new(ObservedKeys {
        inner: DevKeyProvider::new(tenant, keypair),
        calls: AtomicUsize::new(0),
        in_flight: AtomicUsize::new(0),
        max_in_flight: AtomicUsize::new(0),
        fail_on_call: observe.fail_on_call,
        slow_call: observe.slow_call,
    });
    let service = ConnectorQueryService::new(
        vault,
        keys.clone(),
        attestation,
        EngineSettings {
            zk: observe.zk,
            max_concurrent_queries: observe.max_concurrent_queries,
            limits: observe.limits,
        },
        require_attestation,
    );
    (service, keys)
}

/// A query service over `syncs` sealed QuickBooks syncs for `tenant`.
async fn observed_service(
    tenant: TenantId,
    syncs: usize,
    max_concurrent_queries: usize,
    fail_on_call: Option<usize>,
) -> (ConnectorQueryService, Arc<ObservedKeys>) {
    observed_service_with_attestation(
        tenant,
        syncs,
        max_concurrent_queries,
        fail_on_call,
        dev_attestation(),
        false,
    )
    .await
}

/// As [`observed_service`], with the query gate's attestation.
async fn observed_service_with_attestation(
    tenant: TenantId,
    syncs: usize,
    max_concurrent_queries: usize,
    fail_on_call: Option<usize>,
    attestation: Arc<dyn AttestationProvider>,
    require_attestation: bool,
) -> (ConnectorQueryService, Arc<ObservedKeys>) {
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, syncs).await;
    let observe = Observe {
        max_concurrent_queries,
        fail_on_call,
        ..Observe::default()
    };
    observed(
        tenant,
        keypair,
        vault,
        observe,
        attestation,
        require_attestation,
    )
}

/// Status of an expected service error.
fn error_status(result: Result<serde_json::Value, ApiError>) -> StatusCode {
    match result {
        Ok(body) => panic!("expected an error, got {body}"),
        Err(err) => err.into_response().status(),
    }
}

const COUNT_SQL: &str = "SELECT COUNT(*) AS n FROM quickbooks";

async fn max_overlap_with_limit(limit: usize) -> usize {
    let tenant = TenantId::generate();
    let (service, keys) = observed_service(tenant, 1, limit, None).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let (a, b) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            service.query(tenant, &connector, COUNT_SQL),
            service.query(tenant, &connector, COUNT_SQL),
        )
    })
    .await
    .expect("queries must not deadlock");
    assert!(a.is_ok() && b.is_ok());
    keys.max_in_flight.load(Ordering::SeqCst)
}

#[tokio::test]
async fn max_concurrent_queries_bounds_plaintext_in_memory() {
    // The probe does observe overlap when the limit allows it...
    assert_eq!(max_overlap_with_limit(2).await, 2);
    // ...and a limit of 1 serializes decryption across queries.
    assert_eq!(max_overlap_with_limit(1).await, 1);
}

#[tokio::test]
async fn zero_query_limit_refuses_instead_of_hanging() {
    let tenant = TenantId::generate();
    let (service, keys) = observed_service(tenant, 1, 0, None).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        service.query(tenant, &connector, COUNT_SQL),
    )
    .await
    .expect("must not wait forever");
    assert_eq!(error_status(result), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(keys.calls.load(Ordering::SeqCst), 0, "nothing decrypted");
}

#[tokio::test]
async fn refused_attestation_opens_no_key() {
    let tenant = TenantId::generate();
    let (service, keys) = observed_service_with_attestation(
        tenant,
        1,
        4,
        None,
        Arc::new(DevAttestation::strict()),
        true,
    )
    .await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let result = service.query(tenant, &connector, COUNT_SQL).await;
    assert_eq!(error_status(result), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(keys.calls.load(Ordering::SeqCst), 0, "nothing decrypted");
}

#[tokio::test]
async fn decryption_failure_midway_fails_closed_and_releases_the_slot() {
    let tenant = TenantId::generate();
    // A query opens the manifest, then the snapshot's object; the second
    // open fails after the manifest is already plaintext.
    let (service, keys) = observed_service(tenant, 2, 1, Some(2)).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");

    let result = service.query(tenant, &connector, COUNT_SQL).await;
    assert_eq!(error_status(result), StatusCode::BAD_GATEWAY);

    // The only slot was released on the error path.
    let rows = tokio::time::timeout(
        Duration::from_secs(5),
        service.query(tenant, &connector, COUNT_SQL),
    )
    .await
    .expect("slot must be released")
    .map_err(|_| "query failed")
    .expect("second query");
    // Two syncs leave one snapshot: one manifest and one object per query.
    assert_eq!(rows["object_count"], 1);
    assert_eq!(keys.calls.load(Ordering::SeqCst), 4);
}

// ── Per-query resource limits ──

fn quickbooks() -> ConnectorSlug {
    ConnectorSlug::new("quickbooks").expect("slug")
}

/// Two groups (EUR and USD) over the QuickBooks fixture.
const BY_CURRENCY: &str =
    "SELECT currency, SUM(total) AS revenue FROM quickbooks GROUP BY currency";

/// `RESEARCH_SQL` as `researcher`'s plaintext research query, with the
/// response body as JSON.
async fn research_json(
    service: &ConnectorQueryService,
    researcher: TenantId,
    steward: TenantId,
    connector: &ConnectorSlug,
) -> Result<serde_json::Value, ApiError> {
    let request = ResearchRequest::plain(steward, connector.clone(), RESEARCH_SQL);
    let body = service.research_query(researcher, request).await?;
    Ok(serde_json::from_slice(body.expose()).expect("json body"))
}

/// Status, `Retry-After` and message of an expected refusal.
async fn refusal(
    result: Result<serde_json::Value, ApiError>,
) -> (StatusCode, Option<String>, String) {
    let response = match result {
        Ok(body) => panic!("expected a refusal, got {body}"),
        Err(err) => err.into_response(),
    };
    let status = response.status();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().expect("ascii").to_owned());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let message = body["error"].as_str().expect("message").to_owned();
    (status, retry_after, message)
}

/// A one-slot service over one QuickBooks sync, whose key opens can be
/// slowed as [`Observe::slow_call`] says.
async fn one_slot_service(
    tenant: TenantId,
    limits: QueryLimits,
    slow_call: Option<(usize, Duration)>,
) -> (ConnectorQueryService, Arc<ObservedKeys>) {
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let observe = Observe {
        max_concurrent_queries: 1,
        limits,
        slow_call,
        ..Observe::default()
    };
    observed(tenant, keypair, vault, observe, dev_attestation(), false)
}

/// Long enough to outlast a one-second wait, and within the default time
/// limit.
const HOLD: Duration = Duration::from_secs(30);

/// A query reads the snapshot that is current once it holds a slot: a sync
/// that commits while the query waits, pruning the snapshot that was
/// current, is read rather than refused as a missing object (502).
#[tokio::test(start_paused = true)]
async fn a_query_reads_the_snapshot_committed_while_it_waited_for_a_slot() {
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let public_key = keypair.public_key();
    let vault = synced_vault(tenant, &keypair, 1).await;
    // The first query holds the only slot while it opens its manifest, for
    // less than the default slot wait.
    let observe = Observe {
        max_concurrent_queries: 1,
        slow_call: Some((1, Duration::from_secs(5))),
        ..Observe::default()
    };
    let (service, _) = observed(
        tenant,
        keypair,
        vault.clone(),
        observe,
        dev_attestation(),
        false,
    );
    let pipeline = platform_connectors::pipeline::EnclavePipeline::new(
        dev_attestation(),
        vault.clone(),
        false,
    );
    let job = platform_connectors::pipeline::SyncJob {
        tenant,
        tenant_public_key: public_key,
        source: Arc::new(
            platform_connectors::source::FixtureSource::quickbooks_demo().expect("fixture"),
        ),
    };
    let connector = quickbooks();
    let (first, second, ()) = tokio::join!(
        service.query(tenant, &connector, COUNT_SQL),
        async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            service.query(tenant, &connector, COUNT_SQL).await
        },
        async {
            // While the second query waits, a new sync commits and prunes
            // the snapshot that was current when it arrived.
            tokio::time::sleep(Duration::from_millis(20)).await;
            pipeline.run_sync(&job).await.expect("sync");
        }
    );
    // The first had opened the pruned snapshot's manifest, so its objects
    // were gone: the race ran.
    let (status, _, _) = refusal(first).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let second = second.map_err(|_| "second query failed").expect("second");
    assert_eq!(second["rows"], serde_json::json!([{ "n": 3 }]), "{second}");
}

/// The paused clock runs each wait to its end only once nothing else can
/// run, so these tests are deterministic and take no real time.
#[tokio::test(start_paused = true)]
async fn a_query_that_waits_too_long_for_a_slot_is_refused_as_busy() {
    let tenant = TenantId::generate();
    let limits = QueryLimits {
        slot_wait: Duration::from_secs(1),
        ..QueryLimits::default()
    };
    // The first query holds the only slot while it opens its manifest.
    let (service, keys) = one_slot_service(tenant, limits, Some((1, HOLD))).await;
    let connector = quickbooks();
    let (first, second) = tokio::join!(service.query(tenant, &connector, COUNT_SQL), async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        service.query(tenant, &connector, COUNT_SQL).await
    });

    let (status, retry_after, message) = refusal(second).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        retry_after,
        Some(platform_api::QUERY_BUSY_RETRY_AFTER_SECS.to_string())
    );
    assert_eq!(message, "confidential query capacity is busy; retry later");
    // Unlike the refusal for a query service that is not wired.
    let (_, unwired_retry, unwired) = refusal(Err(ApiError::QueryUnavailable)).await;
    assert_ne!(message, unwired);
    assert_eq!(unwired_retry, None);

    // The refused query opened nothing; the first ran to completion.
    first.map_err(|_| "first query failed").expect("first");
    assert_eq!(keys.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_query_over_its_time_limit_is_dropped_and_releases_the_slot() {
    let tenant = TenantId::generate();
    let limits = QueryLimits {
        timeout: Duration::from_secs(1),
        ..QueryLimits::default()
    };
    // Its object opens for longer than the limit, with the manifest
    // already plaintext.
    let (service, keys) = one_slot_service(tenant, limits, Some((2, HOLD))).await;
    let connector = quickbooks();

    let (status, retry_after, message) =
        refusal(service.query(tenant, &connector, COUNT_SQL).await).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(retry_after, None);
    assert_eq!(message, "query exceeded its time limit");

    // The dropped work released the only slot: the next query runs.
    let rows = service
        .query(tenant, &connector, COUNT_SQL)
        .await
        .map_err(|_| "query failed")
        .expect("next query");
    assert_eq!(rows["rows"][0]["n"], 3);
    assert_eq!(keys.calls.load(Ordering::SeqCst), 4);
}

/// The time limit also stops a plan that is running, not only a slow key
/// open: the dataset is decrypted and decoded well within the limit, and
/// the plan, every invoice against a trillion numbers, would run for hours.
/// Real time, since a busy plan never lets a paused clock advance.
#[tokio::test]
async fn a_running_plan_over_its_time_limit_is_stopped_and_releases_the_slot() {
    let tenant = TenantId::generate();
    let limits = QueryLimits {
        timeout: Duration::from_secs(1),
        ..QueryLimits::default()
    };
    let (service, keys) = one_slot_service(tenant, limits, None).await;
    let connector = quickbooks();
    let endless = "SELECT COUNT(*) AS n FROM quickbooks CROSS JOIN range(1000000000000) r \
                   WHERE total + r.value > -1";

    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        service.query(tenant, &connector, endless),
    )
    .await
    .expect("the time limit stops the plan");
    let stopped = started.elapsed();
    let (status, retry_after, message) = refusal(result).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(retry_after, None);
    assert_eq!(message, "query exceeded its time limit");
    assert!(
        stopped < Duration::from_secs(10),
        "stopped after {stopped:?}"
    );
    // The manifest and the object were both opened: the limit passed while
    // the plan ran.
    assert_eq!(keys.calls.load(Ordering::SeqCst), 2);

    let rows = service
        .query(tenant, &connector, COUNT_SQL)
        .await
        .map_err(|_| "query failed")
        .expect("the slot was released");
    assert_eq!(rows["rows"][0]["n"], 3);
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_query_releases_the_slot() {
    let tenant = TenantId::generate();
    let (service, keys) = one_slot_service(tenant, QueryLimits::default(), Some((2, HOLD))).await;
    let connector = quickbooks();

    // The caller goes away, as a disconnecting client does, while the
    // object opens.
    let gone = tokio::time::timeout(
        Duration::from_secs(1),
        service.query(tenant, &connector, COUNT_SQL),
    )
    .await;
    assert!(gone.is_err(), "still decrypting when dropped");
    assert_eq!(keys.in_flight.load(Ordering::SeqCst), 0);

    let rows = service
        .query(tenant, &connector, COUNT_SQL)
        .await
        .map_err(|_| "query failed")
        .expect("the slot was released");
    assert_eq!(rows["rows"][0]["n"], 3);
    assert_eq!(keys.calls.load(Ordering::SeqCst), 4);
}

/// Each size limit, set just below what `BY_CURRENCY` over the fixture
/// needs, is a 422 with its own message: never the 400 a broken query gets.
/// A second attempt finds the only slot free, and the input limits refuse
/// before any key is released.
#[tokio::test(start_paused = true)]
async fn each_size_limit_is_refused_with_422_and_releases_the_slot() {
    let defaults = QueryLimits::default();
    let cases = [
        (
            QueryLimits {
                max_input_bytes: 1,
                ..defaults
            },
            "dataset exceeds the query input size limit",
            true,
        ),
        (
            QueryLimits {
                max_input_objects: 0,
                ..defaults
            },
            "dataset exceeds the query input object limit",
            true,
        ),
        (
            QueryLimits {
                max_decoded_rows: 2,
                ..defaults
            },
            "dataset exceeds the query decoded row limit",
            false,
        ),
        (
            QueryLimits {
                max_decoded_bytes: 1,
                ..defaults
            },
            "dataset exceeds the query decoded size limit",
            false,
        ),
        (
            QueryLimits {
                memory_bytes: 1,
                ..defaults
            },
            "query exceeds its memory limit",
            false,
        ),
        (
            QueryLimits {
                max_result_rows: 1,
                ..defaults
            },
            "result exceeds the row limit",
            false,
        ),
        (
            QueryLimits {
                max_result_bytes: 1,
                ..defaults
            },
            "result exceeds the size limit",
            false,
        ),
    ];
    for (limits, expected, before_key_release) in cases {
        let tenant = TenantId::generate();
        let (service, keys) = one_slot_service(tenant, limits, None).await;
        for attempt in 1..=2 {
            let (status, retry_after, message) =
                refusal(service.query(tenant, &quickbooks(), BY_CURRENCY).await).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{expected}");
            assert_eq!(message, expected, "attempt {attempt}");
            assert_eq!(retry_after, None, "{expected}");
        }
        let opened = keys.calls.load(Ordering::SeqCst);
        assert_eq!(opened, if before_key_release { 0 } else { 4 }, "{expected}");
    }

    // Under the default limits the same query answers.
    let tenant = TenantId::generate();
    let (service, _) = one_slot_service(tenant, defaults, None).await;
    let rows = service
        .query(tenant, &quickbooks(), BY_CURRENCY)
        .await
        .map_err(|_| "query failed")
        .expect("default limits");
    assert_eq!(rows["row_count"], 2);
}

/// A vault that reports nothing stored, as if a snapshot's objects grew
/// after the query sized its input.
struct UnderReportedUsage(Arc<dyn VaultStore>);

#[async_trait]
impl VaultStore for UnderReportedUsage {
    async fn put(&self, path: &VaultPath, ciphertext: Bytes) -> Result<(), StorageError> {
        self.0.put(path, ciphertext).await
    }
    async fn put_if_absent(&self, path: &VaultPath, ciphertext: Bytes) -> Result<(), StorageError> {
        self.0.put_if_absent(path, ciphertext).await
    }
    async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
        self.0.get(path).await
    }
    async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
        self.0.delete(path).await
    }
    async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
        self.0.list(prefix).await
    }
    async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
        self.0.list_entries(prefix).await
    }
    async fn usage(&self, _prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
        Ok(StorageUsage::default())
    }
}

/// The input limits hold on what the manifest lists, even when the sizing
/// before key release saw less: the object is never opened.
#[tokio::test(start_paused = true)]
async fn the_input_limits_are_checked_again_while_decrypting() {
    for (limits, expected) in [
        (
            QueryLimits {
                max_input_bytes: 1,
                ..QueryLimits::default()
            },
            "dataset exceeds the query input size limit",
        ),
        (
            QueryLimits {
                max_input_objects: 0,
                ..QueryLimits::default()
            },
            "dataset exceeds the query input object limit",
        ),
    ] {
        let tenant = TenantId::generate();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let vault = Arc::new(UnderReportedUsage(synced_vault(tenant, &keypair, 1).await));
        let observe = Observe {
            limits,
            ..Observe::default()
        };
        let (service, keys) = observed(tenant, keypair, vault, observe, dev_attestation(), false);
        let (status, _, message) =
            refusal(service.query(tenant, &quickbooks(), COUNT_SQL).await).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(message, expected);
        // The manifest only.
        assert_eq!(keys.calls.load(Ordering::SeqCst), 1, "{expected}");
    }
}

#[tokio::test]
async fn a_manifest_larger_than_any_writer_seals_fails_closed_before_key_release() {
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let manifest = vault
        .list(&TenantPaths::connector_manifests_prefix(
            tenant,
            &quickbooks(),
        ))
        .await
        .expect("list")
        .remove(0);
    vault
        .put(&manifest, Bytes::from(vec![0u8; MAX_MANIFEST_BYTES + 1]))
        .await
        .expect("put");

    let (service, keys) = observed(
        tenant,
        keypair,
        vault,
        Observe::default(),
        dev_attestation(),
        false,
    );
    let result = service.query(tenant, &quickbooks(), COUNT_SQL).await;
    assert_eq!(error_status(result), StatusCode::BAD_GATEWAY);
    assert_eq!(keys.calls.load(Ordering::SeqCst), 0);
}

/// Grants `researcher` ten units on `steward`'s QuickBooks data and returns
/// the research service and the grant id.
async fn research_grant(
    vault: &Arc<dyn VaultStore>,
    steward: TenantId,
    researcher: TenantId,
) -> (Arc<ResearchService>, String) {
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault.clone(),
        2,
        100,
    ));
    let grant = research
        .grant(steward, researcher, &quickbooks(), Some(10))
        .await
        .map_err(|_| "grant failed")
        .expect("grant");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    (research, grant_id)
}

async fn spent(research: &ResearchService, researcher: TenantId, grant_id: &str) -> u64 {
    research
        .budget_state(researcher, grant_id)
        .await
        .map_err(|_| "budget read failed")
        .expect("budget")["spent"]
        .as_u64()
        .expect("spent")
}

const RESEARCH_SQL: &str = "SELECT currency, COUNT(*) AS n FROM quickbooks GROUP BY currency";

/// A research query is charged before it waits for a slot, so a query
/// refused for want of a slot costs a unit.
#[tokio::test(start_paused = true)]
async fn a_research_query_refused_for_a_slot_is_charged() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(steward, &keypair, 1).await;
    let (research, grant_id) = research_grant(&vault, steward, researcher).await;
    let observe = Observe {
        max_concurrent_queries: 1,
        limits: QueryLimits {
            slot_wait: Duration::from_secs(1),
            ..QueryLimits::default()
        },
        slow_call: Some((1, HOLD)),
        ..Observe::default()
    };
    let (service, _) = observed(steward, keypair, vault, observe, dev_attestation(), false);
    let service = service.with_research(research.clone());

    let connector = quickbooks();
    let (first, second) = tokio::join!(
        research_json(&service, researcher, steward, &connector),
        async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            research_json(&service, researcher, steward, &connector).await
        }
    );
    let (status, _, message) = refusal(second).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(message, "confidential query capacity is busy; retry later");
    let first = first.map_err(|_| "first query failed").expect("first");
    assert_eq!(
        first["rows"],
        serde_json::json!([{ "currency": "USD", "n": 2 }])
    );
    assert_eq!(spent(&research, researcher, &grant_id).await, 2);
}

/// Size-limit refusals of research queries cost a unit too, whether the
/// limit refuses before key release or after the engine ran.
#[tokio::test(start_paused = true)]
async fn research_queries_refused_by_a_size_limit_are_charged() {
    for (limits, expected) in [
        (
            QueryLimits {
                max_input_bytes: 1,
                ..QueryLimits::default()
            },
            "dataset exceeds the query input size limit",
        ),
        (
            QueryLimits {
                max_result_rows: 0,
                ..QueryLimits::default()
            },
            "result exceeds the row limit",
        ),
    ] {
        let steward = TenantId::generate();
        let researcher = TenantId::generate();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let vault = synced_vault(steward, &keypair, 1).await;
        let (research, grant_id) = research_grant(&vault, steward, researcher).await;
        let observe = Observe {
            limits,
            ..Observe::default()
        };
        let (service, _) = observed(steward, keypair, vault, observe, dev_attestation(), false);
        let service = service.with_research(research.clone());

        let result = research_json(&service, researcher, steward, &quickbooks()).await;
        let (status, _, message) = refusal(result).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{expected}");
        assert_eq!(message, expected);
        assert_eq!(
            spent(&research, researcher, &grant_id).await,
            1,
            "{expected}"
        );
    }
}

/// Failures after the charge cost the unit too: a key that cannot be
/// released (here the first envelope fails to open, as when key release
/// fails) and a service with no plaintext slots. Only the grant,
/// attestation, snapshot-record and budget checks before the charge are
/// free.
#[tokio::test]
async fn research_queries_that_fail_after_the_charge_are_charged() {
    for (observe, expected) in [
        (
            Observe {
                fail_on_call: Some(1),
                ..Observe::default()
            },
            StatusCode::BAD_GATEWAY,
        ),
        (
            Observe {
                max_concurrent_queries: 0,
                ..Observe::default()
            },
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let steward = TenantId::generate();
        let researcher = TenantId::generate();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let vault = synced_vault(steward, &keypair, 1).await;
        let (research, grant_id) = research_grant(&vault, steward, researcher).await;
        let (service, _) = observed(steward, keypair, vault, observe, dev_attestation(), false);
        let service = service.with_research(research.clone());

        let result = research_json(&service, researcher, steward, &quickbooks()).await;
        let (status, _, message) = refusal(result).await;
        assert_eq!(status, expected, "{message}");
        assert_eq!(
            spent(&research, researcher, &grant_id).await,
            1,
            "{message}"
        );
    }
}

// ── Gated queries: memory and time refusals look like disclosure refusals ──

/// A whole response, status, headers and body, so two refusals can be
/// compared byte for byte.
type RawResponse = (StatusCode, axum::http::HeaderMap, String);

/// `body` posted to `uri` as `caller`, answered as a [`RawResponse`].
async fn raw_post(
    app: &Router,
    uri: &str,
    caller: TenantId,
    body: &serde_json::Value,
) -> RawResponse {
    let (status, headers, bytes) = common::send_with_headers(
        app,
        "POST",
        uri,
        &[bearer(&token_for(caller)), common::json_header()],
        body.to_string().into_bytes(),
    )
    .await;
    (
        status,
        headers,
        String::from_utf8(bytes).expect("utf-8 body"),
    )
}

/// What a memory refusal, a time refusal and a disclosure refusal of the
/// same gated caller look like, and the audit events they left.
struct GatedRefusals {
    memory: RawResponse,
    time: RawResponse,
    disclosure: RawResponse,
    audit: Vec<platform_telemetry::capture::CapturedAudit>,
}

/// One case of [`gated_cases`]: its limits, which key open is slowed and
/// for how long ([`Observe::slow_call`]), its SQL, and the cohort size, if
/// the service's is replaced.
type GatedCase = (
    QueryLimits,
    Option<(usize, Duration)>,
    &'static str,
    Option<u64>,
);

/// The memory, time and disclosure cases of [`GatedRefusals`], in that
/// order, as limits, a slowed key open, SQL and a cohort size: the memory
/// pool too small for any aggregation, or a time limit that passes while
/// the snapshot's object opens. The disclosure case runs under the
/// defaults with a cohort size below the floor, which disclosure control
/// refuses with the reason (`disclosure_control`) that a query's SQL
/// cannot explain.
fn gated_cases() -> [GatedCase; 3] {
    let defaults = QueryLimits::default();
    [
        (
            QueryLimits {
                memory_bytes: 1,
                ..defaults
            },
            None,
            RESEARCH_SQL,
            None,
        ),
        (
            QueryLimits {
                timeout: Duration::from_secs(1),
                ..defaults
            },
            Some((2, HOLD)),
            RESEARCH_SQL,
            None,
        ),
        (defaults, None, RESEARCH_SQL, Some(0)),
    ]
}

/// Research queries through `POST /api/v1/research/query`, each by its
/// own researcher on its own steward's QuickBooks data, so no response
/// differs by an id. Each case is charged one unit.
async fn research_refusals() -> GatedRefusals {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let mut responses = Vec::new();
    for (limits, slow_call, sql, min_cohort) in gated_cases() {
        let steward = TenantId::generate();
        let researcher = TenantId::generate();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let vault = synced_vault(steward, &keypair, 1).await;
        let (research, grant_id) = research_grant(&vault, steward, researcher).await;
        let observe = Observe {
            limits,
            slow_call,
            ..Observe::default()
        };
        let (service, _) = observed(
            steward,
            keypair,
            vault.clone(),
            observe,
            dev_attestation(),
            false,
        );
        // After `with_research`, which sets the research service's `k`.
        let service = service.with_research(research.clone());
        let service = match min_cohort {
            Some(k) => service.with_min_cohort(k),
            None => service,
        };
        let app = build_app(AppState {
            research: Some(research.clone()),
            query: Some(Arc::new(service)),
            ..app_state(SECRET, vault)
        });
        let body = serde_json::json!({
            "steward_tenant": steward.to_string(),
            "connector": "quickbooks",
            "sql": sql,
        });
        responses.push(raw_post(&app, "/api/v1/research/query", researcher, &body).await);
        assert_eq!(spent(&research, researcher, &grant_id).await, 1, "{sql}");
    }
    let [memory, time, disclosure] = responses.try_into().expect("three cases");
    GatedRefusals {
        memory,
        time,
        disclosure,
        audit: capture.events(),
    }
}

/// Own-data queries through `POST /api/v1/query`, each by its own tenant,
/// with ZK mode as `zk` says.
async fn own_data_refusals(zk: ZkMode) -> GatedRefusals {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let mut responses = Vec::new();
    for (limits, slow_call, sql, min_cohort) in gated_cases() {
        let tenant = TenantId::generate();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let vault = synced_vault(tenant, &keypair, 1).await;
        let observe = Observe {
            zk,
            limits,
            slow_call,
            ..Observe::default()
        };
        let (service, _) = observed(
            tenant,
            keypair,
            vault.clone(),
            observe,
            dev_attestation(),
            false,
        );
        let service = match min_cohort {
            Some(k) => service.with_min_cohort(k),
            None => service,
        };
        let app = build_app(AppState {
            query: Some(Arc::new(service)),
            ..app_state(SECRET, vault)
        });
        let body = serde_json::json!({ "connector": "quickbooks", "sql": sql });
        responses.push(raw_post(&app, "/api/v1/query", tenant, &body).await);
    }
    let [memory, time, disclosure] = responses.try_into().expect("three cases");
    GatedRefusals {
        memory,
        time,
        disclosure,
        audit: capture.events(),
    }
}

/// The `engine.query` "denied" events that name a limit.
fn limit_denials(audit: &[platform_telemetry::capture::CapturedAudit]) -> Vec<&str> {
    audit
        .iter()
        .filter(|event| {
            event.audit_kind == "engine.query"
                && event.outcome == "denied"
                && event.detail.contains("reason=resource")
        })
        .map(|event| event.detail.as_str())
        .collect()
}

/// Whether a gated query runs out of memory or time depends on the rows it
/// reads, suppressed cohorts included. A researcher gets exactly the
/// response of a disclosure-control refusal for both, status, headers and
/// body; only the audit record names the limit. Each refusal costs a unit.
#[tokio::test(start_paused = true)]
async fn a_researcher_cannot_tell_a_memory_or_time_refusal_from_a_disclosure_refusal() {
    let refusals = research_refusals().await;
    let (status, _, body) = &refusals.disclosure;
    assert_eq!(*status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).expect("json"),
        serde_json::json!({
            "error": "query rejected by disclosure control (see cohort-size rules)",
            "code": "query_rejected",
            "reason": "disclosure_control",
        })
    );
    assert_eq!(refusals.memory, refusals.disclosure, "memory");
    assert_eq!(refusals.time, refusals.disclosure, "time");

    let denials = limit_denials(&refusals.audit);
    assert_eq!(denials.len(), 2, "{denials:?}");
    assert!(
        denials[0]
            .ends_with("connector=quickbooks reason=resource limit=memory budget_remaining=9"),
        "{denials:?}"
    );
    assert!(
        denials[1].ends_with("connector=quickbooks reason=resource limit=time budget_remaining=9"),
        "{denials:?}"
    );
}

/// The same holds for an own-data query in ZK mode. Without ZK mode each
/// limit keeps its own status and message (the tests above), since the
/// caller may read the rows anyway.
#[tokio::test(start_paused = true)]
async fn a_zk_query_cannot_tell_a_memory_or_time_refusal_from_a_disclosure_refusal() {
    let refusals = own_data_refusals(ZkMode::Enabled).await;
    assert_eq!(refusals.disclosure.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refusals.memory, refusals.disclosure, "memory");
    assert_eq!(refusals.time, refusals.disclosure, "time");
    assert_eq!(
        limit_denials(&refusals.audit),
        [
            "connector=quickbooks reason=resource limit=memory zk=true",
            "connector=quickbooks reason=resource limit=time zk=true"
        ]
    );

    let ungated = own_data_refusals(ZkMode::Disabled).await;
    let message = |response: &RawResponse| {
        serde_json::from_str::<serde_json::Value>(&response.2).expect("json")["error"].clone()
    };
    assert_eq!(ungated.memory.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(message(&ungated.memory), "query exceeds its memory limit");
    assert_eq!(ungated.time.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(message(&ungated.time), "query exceeded its time limit");
}

// ── Snapshots: repeated or interrupted syncs never change what a query reads ──

fn service_over(
    tenant: TenantId,
    keypair: TenantKeypair,
    vault: Arc<dyn VaultStore>,
    zk: ZkMode,
) -> ConnectorQueryService {
    ConnectorQueryService::new(
        vault,
        Arc::new(DevKeyProvider::new(tenant, keypair)),
        Arc::new(DevAttestation::allow_insecure_dev()),
        EngineSettings {
            zk,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    )
    .with_min_cohort(MIN_COHORT)
}

const COHORT_SQL: &str =
    "SELECT currency, COUNT(*) AS n, SUM(total) AS revenue FROM quickbooks GROUP BY currency";

#[tokio::test]
async fn repeated_syncs_never_inflate_counts() {
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    for syncs in [1, 4] {
        let tenant = TenantId::generate();
        let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
        let vault = synced_vault(tenant, &keypair, syncs).await;
        let service = service_over(tenant, keypair, vault, ZkMode::Enabled);

        let rows = service
            .query(tenant, &connector, COUNT_SQL)
            .await
            .map_err(|_| "query failed")
            .expect("count");
        assert_eq!(rows["rows"][0]["n"], 3, "after {syncs} syncs");
        assert_eq!(rows["object_count"], 1, "after {syncs} syncs");

        // The single EUR invoice stays below k = 2 however many syncs ran.
        // The two USD invoices' revenue stays masked by the p% rule (ADR
        // 0015); a third, duplicated invoice would release it.
        let rows = service
            .query(tenant, &connector, COHORT_SQL)
            .await
            .map_err(|_| "query failed")
            .expect("cohorts");
        assert_eq!(
            rows["rows"],
            serde_json::json!([{ "currency": "USD", "n": 2 }]),
            "after {syncs} syncs"
        );
        assert_eq!(rows["suppressed_rows"], 1, "after {syncs} syncs");
    }
}

#[tokio::test]
async fn superseded_snapshots_are_pruned() {
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 3).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let manifests = vault
        .list(&TenantPaths::connector_manifests_prefix(tenant, &connector))
        .await
        .expect("list");
    let objects = vault
        .list(&TenantPaths::connector_snapshots_prefix(tenant, &connector))
        .await
        .expect("list");
    let records = vault
        .list(&TenantPaths::connector_records_prefix(tenant, &connector))
        .await
        .expect("list");
    assert_eq!((manifests.len(), objects.len(), records.len()), (1, 1, 1));
}

#[tokio::test]
async fn a_snapshot_without_its_record_fails_closed() {
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let record = vault
        .list(&TenantPaths::connector_records_prefix(tenant, &connector))
        .await
        .expect("list")
        .remove(0);
    vault.delete(&record).await.expect("delete");

    let service = service_over(tenant, keypair, vault, ZkMode::Disabled);
    let result = service.query(tenant, &connector, COUNT_SQL).await;
    assert_eq!(error_status(result), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn a_record_naming_a_suite_this_build_cannot_read_fails_closed() {
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let service = service_over(tenant, keypair, vault.clone(), ZkMode::Disabled);
    service
        .query(tenant, &connector, COUNT_SQL)
        .await
        .map_err(|_| "query failed")
        .expect("the synced snapshot opens");

    // The same record, naming a suite no build has.
    let path = vault
        .list(&TenantPaths::connector_records_prefix(tenant, &connector))
        .await
        .expect("list")
        .remove(0);
    let version =
        TenantPaths::connector_record_version(tenant, &connector, &path).expect("record path");
    let stored = vault.get(&path).await.expect("record");
    let mut record = SnapshotRecord::parse(&stored, &version).expect("record parses");
    record.suite = "HPK9".to_owned();
    vault.put(&path, record.to_bytes()).await.expect("put");

    let result = service.query(tenant, &connector, COUNT_SQL).await;
    assert_eq!(error_status(result), StatusCode::BAD_GATEWAY);
}

/// The record names the suite, and the key must be of it: a record naming
/// another suite than the key's is refused before any envelope opens, even
/// when the envelopes themselves match the key.
#[tokio::test]
async fn a_record_naming_another_suite_than_the_key_opens_nothing() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::Hpk2);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let keys = Arc::new(ObservedKeys {
        inner: DevKeyProvider::new(tenant, keypair),
        calls: AtomicUsize::new(0),
        in_flight: AtomicUsize::new(0),
        max_in_flight: AtomicUsize::new(0),
        fail_on_call: None,
        slow_call: None,
    });
    let service = ConnectorQueryService::new(
        vault.clone(),
        keys.clone(),
        dev_attestation(),
        EngineSettings {
            zk: ZkMode::Disabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    );
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let path = vault
        .list(&TenantPaths::connector_records_prefix(tenant, &connector))
        .await
        .expect("list")
        .remove(0);
    let version =
        TenantPaths::connector_record_version(tenant, &connector, &path).expect("record path");
    let mut record =
        SnapshotRecord::parse(&vault.get(&path).await.expect("record"), &version).expect("parse");
    assert_eq!(record.suite, EnvelopeSuite::Hpk2.id());
    record.suite = EnvelopeSuite::Hpk1.id().to_owned();
    vault.put(&path, record.to_bytes()).await.expect("put");

    let result = service.query(tenant, &connector, COUNT_SQL).await;
    assert_eq!(error_status(result), StatusCode::BAD_GATEWAY);
    assert_eq!(keys.calls.load(Ordering::SeqCst), 0, "no envelope opened");
    assert!(
        capture.contains("crypto.suite_refused", "denied"),
        "{:?}",
        capture.events()
    );
}

#[tokio::test]
async fn an_uncommitted_sync_changes_nothing_queries_see() {
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");

    // A second sync that dies after writing its object, before its manifest.
    let public_key = keypair.public_key();
    let mut interrupted = SnapshotWriter::begin(&*vault, tenant, &public_key, connector.clone());
    let fixture = vault
        .list(&TenantPaths::connector_snapshots_prefix(tenant, &connector))
        .await
        .expect("list");
    assert_eq!(fixture.len(), 1);
    interrupted
        .put("invoices", b"not reached by any query")
        .await
        .expect("put");
    drop(interrupted);

    let service = service_over(tenant, keypair, vault, ZkMode::Disabled);
    let rows = service
        .query(tenant, &connector, COUNT_SQL)
        .await
        .map_err(|_| "query failed")
        .expect("count");
    assert_eq!(rows["rows"][0]["n"], 3);
    assert_eq!(rows["object_count"], 1);
}

#[tokio::test]
async fn a_manifest_listing_an_object_twice_fails_closed() {
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let manifest_path = vault
        .list(&TenantPaths::connector_manifests_prefix(tenant, &connector))
        .await
        .expect("list")
        .remove(0);
    let version = TenantPaths::connector_manifest_version(tenant, &connector, &manifest_path)
        .expect("version");
    let object = vault
        .list(&TenantPaths::connector_snapshots_prefix(tenant, &connector))
        .await
        .expect("list")
        .into_iter()
        .find_map(|path| TenantPaths::connector_snapshot_object_parts(tenant, &connector, &path))
        .expect("object")
        .1;

    // Re-seal the manifest so it lists the one object twice.
    let doubled = SnapshotManifest {
        version: version.clone(),
        objects: vec![object, object],
    };
    let envelope = hpke_seal_to_tenant(
        &keypair.public_key(),
        &manifest_info(keypair.suite(), &tenant, &connector, &version),
        &serde_json::to_vec(&doubled).expect("json"),
    )
    .expect("seal");
    vault
        .put(&manifest_path, envelope.into())
        .await
        .expect("put");

    let service = service_over(tenant, keypair, vault, ZkMode::Disabled);
    let result = service.query(tenant, &connector, COUNT_SQL).await;
    assert_eq!(error_status(result), StatusCode::BAD_GATEWAY);
}

// ── Decoding: the stored data's faults are 502, never the caller's 400 ──

/// A vault holding one committed snapshot of `tenant`'s `dataset`, with
/// `objects` (plaintext Parquet) sealed to `keypair` as its objects.
async fn snapshot_of(
    tenant: TenantId,
    keypair: &TenantKeypair,
    dataset: &ConnectorSlug,
    objects: &[Vec<u8>],
) -> Arc<dyn VaultStore> {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let public_key = keypair.public_key();
    let mut snapshot = SnapshotWriter::begin(&*vault, tenant, &public_key, dataset.clone());
    for (part, object) in objects.iter().enumerate() {
        snapshot
            .put(&format!("part-{part}"), object)
            .await
            .expect("put");
    }
    snapshot.commit().await.expect("commit");
    vault
}

/// [`common::cohorts_parquet`] with the data pages of its `age` column
/// overwritten, from the first one's header on. Its footer and its
/// `condition` column are intact.
fn cohorts_with_a_corrupt_age_page() -> Vec<u8> {
    let parquet = common::cohorts_parquet();
    let footer = parquet::file::metadata::ParquetMetaDataReader::new()
        .parse_and_finish(&Bytes::from(parquet.clone()))
        .expect("footer");
    let mut corrupt = parquet;
    for group in footer.row_groups() {
        for column in group.columns() {
            if column.column_path().string() == "age" {
                let (start, len) = column.byte_range();
                let first = usize::try_from(column.data_page_offset()).expect("offset");
                let end = usize::try_from(start + len).expect("end");
                corrupt[first..end].fill(0xA5);
            }
        }
    }
    corrupt
}

/// A stored object with a valid footer and a corrupt data page is the
/// storage's fault: 502, in either mode, never the 400 of SQL that cannot
/// run. A query that reads only intact columns answers, and one the gate
/// refuses is refused before anything is decoded.
#[tokio::test]
async fn a_stored_object_with_a_corrupt_data_page_is_502() {
    let dataset = ConnectorSlug::new("cohorts").expect("slug");
    for zk in [ZkMode::Disabled, ZkMode::Enabled] {
        let tenant = TenantId::generate();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let vault = snapshot_of(
            tenant,
            &keypair,
            &dataset,
            &[cohorts_with_a_corrupt_age_page()],
        )
        .await;
        let service = service_over(tenant, keypair, vault, zk);

        let reads_age = "SELECT condition, COUNT(*) AS n, SUM(age) AS total_age FROM cohorts GROUP BY condition";
        let (status, _, message) = refusal(service.query(tenant, &dataset, reads_age).await).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{zk:?}");
        assert_eq!(message, "storage backend error", "{zk:?}");

        let rows = service
            .query(
                tenant,
                &dataset,
                "SELECT condition, COUNT(*) AS n FROM cohorts GROUP BY condition ORDER BY condition",
            )
            .await
            .map_err(|_| "query failed")
            .expect("condition is intact");
        assert_eq!(
            rows["rows"][0],
            serde_json::json!({ "condition": "flu", "n": 6 })
        );
    }

    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = snapshot_of(
        tenant,
        &keypair,
        &dataset,
        &[cohorts_with_a_corrupt_age_page()],
    )
    .await;
    let service = service_over(tenant, keypair, vault, ZkMode::Enabled);
    let (status, _, message) = refusal(
        service
            .query(tenant, &dataset, "SELECT condition, age FROM cohorts")
            .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        message,
        "the query must aggregate: row-level results are not permitted"
    );
}

/// Objects of one snapshot whose columns differ are the storage's fault:
/// 502, never the 400 of SQL that cannot run.
#[tokio::test]
async fn a_snapshot_whose_objects_have_unlike_columns_is_502() {
    use arrow::array::{Float64Array, StringArray};
    use arrow::datatypes::{DataType, Field, Schema};
    use arrow::record_batch::RecordBatch;

    // `age` as a float: the same names, another type.
    let schema = Arc::new(Schema::new(vec![
        Field::new("condition", DataType::Utf8, false),
        Field::new("age", DataType::Float64, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(StringArray::from_iter_values(["flu"])),
            Arc::new(Float64Array::from(vec![30.5])),
        ],
    )
    .expect("batch");
    let mut float_ages = Vec::new();
    let mut writer =
        parquet::arrow::ArrowWriter::try_new(&mut float_ages, schema, None).expect("writer");
    writer.write(&batch).expect("write");
    writer.close().expect("close");

    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let dataset = ConnectorSlug::new("cohorts").expect("slug");
    let objects = [common::cohorts_parquet(), float_ages];
    let vault = snapshot_of(tenant, &keypair, &dataset, &objects).await;
    let service = service_over(tenant, keypair, vault, ZkMode::Disabled);

    let (status, _, message) = refusal(
        service
            .query(tenant, &dataset, "SELECT COUNT(*) AS n FROM cohorts")
            .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(message, "storage backend error");
}

#[tokio::test]
async fn grant_routes_without_research_config_report_research_unavailable() {
    let tenant = TenantId::generate();
    let app = app_with_sealed_quickbooks(tenant, ZkMode::Disabled).await;
    let (status, bytes) = send(
        &app,
        "GET",
        "/api/v1/grants",
        &[bearer(&token_for(tenant))],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(body["error"], "research access not configured");
    assert_eq!(body["code"], "research_unavailable");
}

// ── Own-data query budget (ADR 0018) ──

const OWN_COUNT: &str =
    r#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#;

/// As [`app_with_sealed_quickbooks`], with own-data budgets in `ledger`
/// starting at `limit`. A `strict` gate requires attestation and gets none.
async fn app_with_own_data_budget(
    tenant: TenantId,
    zk: ZkMode,
    ledger: Arc<dyn BudgetLedger>,
    limit: u64,
    strict: bool,
) -> Router {
    let attestation: Arc<dyn AttestationProvider> = match strict {
        true => Arc::new(DevAttestation::strict()),
        false => dev_attestation(),
    };
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let service = ConnectorQueryService::new(
        vault.clone(),
        Arc::new(DevKeyProvider::new(tenant, keypair)),
        attestation,
        EngineSettings {
            zk,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        strict,
    )
    .with_min_cohort(MIN_COHORT)
    .with_own_data_budget(ledger, limit);
    build_app(AppState {
        query: Some(Arc::new(service)),
        ..app_state(SECRET, vault)
    })
}

async fn standing(ledger: &dyn BudgetLedger, tenant: TenantId, slug: &str) -> Option<(u64, u64)> {
    let id = own_data_budget_id(tenant, &ConnectorSlug::new(slug).expect("slug"));
    ledger
        .state(&id)
        .await
        .expect("state")
        .map(|s| (s.limit, s.spent))
}

#[tokio::test]
async fn own_data_queries_spend_their_budget_and_are_then_refused() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 2, false).await;
    let token = token_for(tenant);
    for remaining in [1, 0] {
        let (status, body) = post_query(&app, Some(&token), OWN_COUNT).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["budget_remaining"], remaining);
    }
    let (status, body) = post_query(&app, Some(&token), OWN_COUNT).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "body: {body}");
    assert_eq!(body["code"], "own_data_budget_exhausted");
    assert_eq!(
        standing(ledger.as_ref(), tenant, "quickbooks").await,
        Some((2, 2)),
        "a refusal spends nothing"
    );
}

#[tokio::test]
async fn a_refused_own_data_query_still_costs_its_unit() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 5, false).await;
    let token = token_for(tenant);
    let (status, _) = post_query(
        &app,
        Some(&token),
        r#"{"connector":"quickbooks","sql":"SELECT id, total FROM quickbooks"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = post_query(&app, Some(&token), OWN_COUNT).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["budget_remaining"], 3);
}

#[tokio::test]
async fn own_data_budgets_are_per_tenant_and_dataset() {
    let tenant = TenantId::generate();
    let other = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 1, false).await;
    let (status, _) = post_query(&app, Some(&token_for(tenant)), OWN_COUNT).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_query(&app, Some(&token_for(tenant)), OWN_COUNT).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Another dataset of the same tenant, and the same dataset name of
    // another tenant, each have a budget of their own. Neither holds data.
    let stripe = r#"{"connector":"stripe","sql":"SELECT COUNT(*) AS n FROM stripe"}"#;
    let (status, body) = post_query(&app, Some(&token_for(tenant)), stripe).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        (
            body["object_count"].clone(),
            body["budget_remaining"].clone()
        ),
        (0.into(), 0.into())
    );
    let (status, body) = post_query(&app, Some(&token_for(other)), OWN_COUNT).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["budget_remaining"], 0);
    assert_eq!(
        standing(ledger.as_ref(), tenant, "stripe").await,
        Some((1, 1))
    );
    assert_eq!(
        standing(ledger.as_ref(), other, "quickbooks").await,
        Some((1, 1))
    );
}

#[tokio::test]
async fn own_data_queries_without_zk_mode_are_not_charged() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Disabled, ledger.clone(), 1, false).await;
    for _ in 0..3 {
        let (status, body) = post_query(&app, Some(&token_for(tenant)), OWN_COUNT).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert!(body.get("budget_remaining").is_none(), "body: {body}");
    }
    assert_eq!(standing(ledger.as_ref(), tenant, "quickbooks").await, None);
}

#[tokio::test]
async fn a_query_the_attestation_gate_refuses_costs_nothing() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 1, true).await;
    let (status, _) = post_query(&app, Some(&token_for(tenant)), OWN_COUNT).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(standing(ledger.as_ref(), tenant, "quickbooks").await, None);
}

#[tokio::test]
async fn an_own_data_budget_outage_fails_closed() {
    let tenant = TenantId::generate();
    let app =
        app_with_own_data_budget(tenant, ZkMode::Enabled, Arc::new(RegistryOutage), 1, false).await;
    let (status, body) = post_query(&app, Some(&token_for(tenant)), OWN_COUNT).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "body: {body}");
    assert_eq!(body["code"], "backend");
}

fn top_up_path(tenant: TenantId, slug: &str) -> String {
    format!("/admin/tenants/{tenant}/connectors/{slug}/query-budget")
}

#[tokio::test]
async fn the_operator_tops_up_an_exhausted_own_data_budget() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 1, false).await;
    let token = token_for(tenant);
    let (status, _) = post_query(&app, Some(&token), OWN_COUNT).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_query(&app, Some(&token), OWN_COUNT).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let (status, body) = post(
        &app,
        &top_up_path(tenant, "quickbooks"),
        &admin_token(SECRET),
        r#"{"additional":2}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        body,
        serde_json::json!({
            "tenant_id": tenant.to_string(), "connector": "quickbooks",
            "limit": 3, "spent": 1, "remaining": 2,
        })
    );
    let (status, body) = post_query(&app, Some(&token), OWN_COUNT).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["budget_remaining"], 1);
}

#[tokio::test]
async fn a_tenant_cannot_top_up_its_own_budget() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 1, false).await;
    let (status, _) = post_query(&app, Some(&token_for(tenant)), OWN_COUNT).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &app,
        &top_up_path(tenant, "quickbooks"),
        &token_for(tenant),
        r#"{"additional":100}"#,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        standing(ledger.as_ref(), tenant, "quickbooks").await,
        Some((1, 1))
    );
}

#[tokio::test]
async fn a_top_up_before_the_first_query_raises_the_default() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 1, false).await;
    let (status, body) = post(
        &app,
        &top_up_path(tenant, "quickbooks"),
        &admin_token(SECRET),
        r#"{"additional":5}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        standing(ledger.as_ref(), tenant, "quickbooks").await,
        Some((6, 0))
    );
}

#[tokio::test]
async fn an_own_data_top_up_refuses_bad_input() {
    let tenant = TenantId::generate();
    let ledger = Arc::new(InMemoryBudgetLedger::default());
    let app = app_with_own_data_budget(tenant, ZkMode::Enabled, ledger.clone(), 1, false).await;
    let admin = admin_token(SECRET);
    for (path, body) in [
        (top_up_path(tenant, "quickbooks"), r#"{"additional":0}"#),
        (top_up_path(tenant, "quickbooks"), r#"{"additional":-1}"#),
        (top_up_path(tenant, "QuickBooks"), r#"{"additional":1}"#),
        (
            "/admin/tenants/not-a-tenant/connectors/quickbooks/query-budget".to_owned(),
            r#"{"additional":1}"#,
        ),
    ] {
        let (status, body) = post(&app, &path, &admin, body).await;
        assert!(status.is_client_error(), "{path} {body}: {status}");
    }
    assert_eq!(standing(ledger.as_ref(), tenant, "quickbooks").await, None);
}
