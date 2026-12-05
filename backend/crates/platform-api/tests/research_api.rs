//! Research-access integration tests: a steward grants a researcher
//! aggregate access to a sealed dataset, seeded directly or uploaded
//! through the steward upload route; the researcher runs
//! disclosure-controlled queries (small cohorts suppressed); ungranted and
//! revoked access, and access to another steward's or connector's dataset,
//! is refused with the same 403 whether or not the dataset exists; unknown
//! and foreign grant ids get the same 404; re-granting never resets spend;
//! row-level egress is blocked; an approval that fails part-way converges
//! when the steward retries it; and a retry never re-activates a grant the
//! steward has revoked, even when the revoke lands while the retry runs.
//! Deleting a dataset withdraws every access to it before deleting it;
//! from then on, partway or done, a research query gets the refusal of an
//! unknown dataset, one already charged fails closed, a sync brings nothing
//! back, and a repeat finishes it.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use bytes::Bytes;
use platform_api::dev::DevResearchStack;
use platform_api::query::{ConnectorQueryService, DevKeyProvider};
use platform_api::research::{ResearchService, ResearchStores};
use platform_api::{AppState, build_app};
use platform_connectors::pipeline::{EnclavePipeline, PipelineError, SyncJob};
use platform_connectors::source::FixtureSource;
use platform_core::{ConnectorSlug, TenantId, ZkMode};

use platform_config::PlatformConfig;
use platform_crypto::{EnvelopeSuite, TenantKeypair};
use platform_enclave::{AttestationProvider, DevAttestation};
use platform_storage::{
    ObjectStoreVault, StorageError, StorageUsage, TenantPaths, VaultEntry, VaultPath, VaultStore,
};
use platform_tenancy::{
    BudgetError, BudgetLedger, BudgetState, DatasetGrant, GrantOutcome, GrantRegistry,
    InMemoryBudgetLedger, InMemoryGrantRegistry, Opened, Reactivation, RegistryStore, TenancyError,
    ToppedUp,
};
use quackxide_engine::{EngineSettings, QueryLimits};

use common::{
    BUDGET_ENTRIES, GRANT_RECORDS, RegistryFaults, RegistryOutage, RevokeAfterDecision,
    assert_event, call, dev_attestation, grant_body, post,
};

const SECRET: &str = "research-itest-secret";

fn token_for(tenant: TenantId) -> String {
    common::token_for(SECRET, tenant)
}

/// Build an app where `steward` has a sealed `health` connector dataset,
/// queryable in research mode (cohort threshold k=5).
async fn research_app(steward: TenantId, steward_keypair: TenantKeypair) -> Router {
    research_app_with_attestation(steward, steward_keypair, dev_attestation(), false).await
}

/// As [`research_app`], with the query gate's attestation. The wiring is
/// `platform_api::dev`, the same as the `devstack` server's.
async fn research_app_with_attestation(
    steward: TenantId,
    steward_keypair: TenantKeypair,
    attestation: Arc<dyn AttestationProvider>,
    require_attestation: bool,
) -> Router {
    common::research_app(
        SECRET,
        steward,
        steward_keypair,
        attestation,
        require_attestation,
    )
    .await
}

const AGG_SQL: &str =
    "SELECT condition, COUNT(*) AS n FROM health GROUP BY condition ORDER BY condition";

#[tokio::test]
async fn granted_researcher_gets_disclosure_controlled_aggregates() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;

    // Steward grants the researcher access to the health connector.
    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");

    // Researcher queries: "flu" cohort (6) survives, "rare_disease" (1) is
    // suppressed below the k=5 threshold.
    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(body["mode"], "research");
    assert_eq!(body["tee_platform"], "development");
    assert_eq!(body["suppressed_rows"], 1);
    let rows = body["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["condition"], "flu");
    assert_eq!(rows[0]["n"], 6);
    // One unit of the default allocation (100) consumed.
    assert_eq!(body["budget_remaining"], 99);
}

/// The research result contract: a successful research query answers with
/// exactly these eight fields, the payload a sealed request's result seals
/// whole (`docs/ARCHITECTURE.md`, "Research results").
#[tokio::test]
async fn a_research_result_has_exactly_the_contract_fields() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    grant_health(&app, steward, researcher).await;

    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(
        body,
        serde_json::json!({
            "rows": [{ "condition": "flu", "n": 6 }],
            "row_count": 1,
            "suppressed_rows": 1,
            "object_count": 1,
            "min_cohort": 5,
            "mode": "research",
            "budget_remaining": 99,
            "tee_platform": "development",
        })
    );
}

/// A granted dataset that holds no data objects (nothing committed yet)
/// answers 200 with no rows and every count zero, and the query still costs
/// its unit.
#[tokio::test]
async fn a_dataset_with_no_data_objects_gives_an_empty_result_and_is_charged() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    // The steward holds `health` only.
    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"quickbooks"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");

    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(
            r#"{{"steward_tenant":"{steward}","connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(
        body,
        serde_json::json!({
            "rows": [],
            "row_count": 0,
            "suppressed_rows": 0,
            "object_count": 0,
            "min_cohort": 5,
            "mode": "research",
            "budget_remaining": 99,
            "tee_platform": "development",
        })
    );
    assert_eq!(budget_of(&app, steward, grant_id).await["spent"], 1);
}

/// The steward uploads a cohort sealed in `suite` under `config`, and a
/// granted researcher queries it.
async fn researcher_queries_an_uploaded_dataset(suite: EnvelopeSuite, config: PlatformConfig) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let keypair = TenantKeypair::generate(suite);
    let key = keypair.public_key();
    let app = common::upload_research_app_with_config(
        SECRET,
        config,
        vec![(steward, keypair)],
        Arc::new(platform_storage::ObjectStoreVault::new_in_memory()),
    );

    // The steward seals the cohort and uploads it; nothing else seeds the
    // dataset.
    let upload = common::cohorts_upload(steward, &key, "upload_cohorts", None);
    let (status, body) = common::put_upload(
        &app,
        Some(&token_for(steward)),
        "upload_cohorts",
        upload.body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "upload: {body}");

    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"upload_cohorts"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");

    let sql = "SELECT condition, COUNT(*) AS n FROM upload_cohorts GROUP BY condition";
    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"upload_cohorts","sql":"{sql}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(body["mode"], "research");
    assert_eq!(body["suppressed_rows"], 1);
    let rows = body["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["condition"], "flu");
    assert_eq!(rows[0]["n"], 6);
    assert_eq!(body["budget_remaining"], 99);
}

#[tokio::test]
async fn granted_researcher_queries_a_dataset_uploaded_through_the_route() {
    researcher_queries_an_uploaded_dataset(EnvelopeSuite::CURRENT, common::default_config()).await;
}

/// The browser seals `HPK1` until P36, which only development accepts.
#[tokio::test]
async fn granted_researcher_queries_an_hpk1_dataset_uploaded_in_development() {
    researcher_queries_an_uploaded_dataset(EnvelopeSuite::Hpk1, common::development_config()).await;
}

/// Key release is `HPK2`-only: an `HPK1` key registered for it would make
/// every query fail after charging its budget, so building the service fails.
#[test]
#[should_panic(expected = "key release is HPK2-only")]
fn the_release_path_refuses_a_stack_holding_an_hpk1_key() {
    let mut stack = DevResearchStack::new();
    stack.register_key(
        TenantId::generate(),
        TenantKeypair::generate(EnvelopeSuite::Hpk1),
    );
    let vault = stack.vault();
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault,
        5,
        100,
    ));
    let settings = EngineSettings {
        zk: ZkMode::Disabled,
        max_concurrent_queries: 4,
        limits: QueryLimits::default(),
    };
    stack.query_service(settings, research);
}

#[tokio::test]
async fn budget_exhausts_and_steward_top_up_restores_access() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;

    // Explicit two-query allocation.
    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health","query_budget":2}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    assert_eq!(grant["budget"]["limit"], 2);
    assert_eq!(grant["budget"]["remaining"], 2);
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();

    let research_body =
        format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#);
    let rtoken = token_for(researcher);

    let (status, body) = post(&app, "/api/v1/research/query", &rtoken, &research_body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["budget_remaining"], 1);
    let (status, body) = post(&app, "/api/v1/research/query", &rtoken, &research_body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["budget_remaining"], 0);

    // Third query: allocation spent → refused, nothing decrypted.
    let (status, _) = post(&app, "/api/v1/research/query", &rtoken, &research_body).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Steward tops up; access resumes with the raised allocation.
    let (status, topped) = post(
        &app,
        &format!("/api/v1/grants/{grant_id}/budget"),
        &token_for(steward),
        r#"{"additional":3}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "top up: {topped}");
    assert_eq!(topped["limit"], 5);
    assert_eq!(topped["remaining"], 3);

    let (status, body) = post(&app, "/api/v1/research/query", &rtoken, &research_body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["budget_remaining"], 2);
}

#[tokio::test]
async fn refused_attestation_charges_no_budget() {
    // No evidence at all, then development evidence where SEV-SNP is required.
    let providers: [Arc<dyn AttestationProvider>; 2] = [
        Arc::new(DevAttestation::strict()),
        Arc::new(DevAttestation::allow_insecure_dev()),
    ];
    for provider in providers {
        let steward = TenantId::generate();
        let researcher = TenantId::generate();
        let app = research_app_with_attestation(
            steward,
            TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
            provider,
            true,
        )
        .await;

        // The grant check runs before the gate, so the refusal needs a grant.
        let (status, grant) = post(
            &app,
            "/api/v1/grants",
            &token_for(steward),
            &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "grant: {grant}");
        let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();

        let research_body =
            format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#);
        let (status, body) = post(
            &app,
            "/api/v1/research/query",
            &token_for(researcher),
            &research_body,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body: {body}");
        assert_eq!(body["error"], "enclave attestation unavailable");
        assert_eq!(body["code"], "attestation_unavailable");

        let (status, budget) = call(
            &app,
            "GET",
            &format!("/api/v1/grants/{grant_id}/budget"),
            &token_for(researcher),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(budget["spent"], 0, "budget: {budget}");
    }
}

/// A snapshot sealed before the steward's key moved to `HPK2` (record and
/// envelopes `HPK1`) can never open: the query is refused before its budget
/// is charged.
#[tokio::test]
async fn a_snapshot_the_key_cannot_open_charges_no_budget() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let vault: Arc<dyn platform_storage::VaultStore> =
        Arc::new(platform_storage::ObjectStoreVault::new_in_memory());
    let connector = ConnectorSlug::new("health").expect("slug");
    DevResearchStack::with_vault(vault.clone())
        .commit_snapshot(
            steward,
            TenantKeypair::generate(EnvelopeSuite::Hpk1),
            &connector,
            "cohorts",
            &common::cohorts_parquet(),
        )
        .await
        .expect("commit");
    let app = common::upload_research_app(
        SECRET,
        vec![(steward, TenantKeypair::generate(EnvelopeSuite::Hpk2))],
        vault,
    );

    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();

    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "body: {body}");

    let (status, budget) = call(
        &app,
        "GET",
        &format!("/api/v1/grants/{grant_id}/budget"),
        &token_for(researcher),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(budget["spent"], 0, "budget: {budget}");
}

#[tokio::test]
async fn rejected_queries_still_consume_budget() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;

    let (_, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health","query_budget":1}}"#),
    )
    .await;
    assert_eq!(grant["budget"]["limit"], 1);
    let rtoken = token_for(researcher);

    // A raw-row probe is rejected by the plan gate (422) — but it spends the
    // only unit: probing the aggregate-only boundary is never free.
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &rtoken,
        &format!(
            r#"{{"steward_tenant":"{steward}","connector":"health","sql":"SELECT condition, age FROM health"}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // The compliant query now finds the budget spent.
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &rtoken,
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn budget_is_visible_to_parties_only_and_steward_controls_top_up() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let outsider = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;

    let (_, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    let budget_uri = format!("/api/v1/grants/{grant_id}/budget");

    // Both parties can read the standing.
    let (status, body) = call(&app, "GET", &budget_uri, &token_for(steward), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["remaining"], 100);
    let (status, _) = call(&app, "GET", &budget_uri, &token_for(researcher), None).await;
    assert_eq!(status, StatusCode::OK);

    // A third tenant learns nothing — not even that the grant exists.
    let (status, _) = call(&app, "GET", &budget_uri, &token_for(outsider), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Allocation is steward-only: the researcher cannot raise their own
    // budget, and gets the same answer as an unknown id.
    let (status, _) = post(
        &app,
        &budget_uri,
        &token_for(researcher),
        r#"{"additional":9}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post(
        &app,
        &budget_uri,
        &token_for(outsider),
        r#"{"additional":9}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Zero top-up is meaningless and refused before any lookup.
    let (status, _) = post(
        &app,
        &budget_uri,
        &token_for(steward),
        r#"{"additional":0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ungranted_research_query_is_forbidden() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;

    // No grant created.
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn revoked_grant_blocks_further_queries() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;

    let (_, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    let grant_id = grant["grant_id"].as_str().expect("grant id");

    // Works while granted.
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Steward revokes.
    let (status, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/grants/{grant_id}"),
        &token_for(steward),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Now forbidden.
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn researcher_cannot_egress_raw_rows_or_skip_count() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;
    post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    let rtoken = token_for(researcher);

    // Each refusal is 422 `query_rejected` with the reason its SQL gives.
    let rejected = |reason: &str, message: &str| serde_json::json!({ "error": message, "code": "query_rejected", "reason": reason });

    // Raw-row egress → 422 (ZK aggregate-only gate).
    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &rtoken,
        &format!(
            r#"{{"steward_tenant":"{steward}","connector":"health","sql":"SELECT condition, age FROM health"}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body,
        rejected(
            "no_aggregate",
            "the query must aggregate: row-level results are not permitted"
        )
    );

    // Statements other than a read-only query → 422, and nothing is written.
    let target = std::env::temp_dir().join(format!("qx-copy-research-{}.csv", std::process::id()));
    let sql = format!(
        "COPY (SELECT * FROM health) TO '{}' STORED AS CSV",
        target.display()
    );
    let body = serde_json::json!({ "steward_tenant": steward.to_string(), "connector": "health", "sql": sql });
    let (status, body) = post(&app, "/api/v1/research/query", &rtoken, &body.to_string()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body,
        rejected(
            "statement_not_allowed",
            "only read-only queries are permitted"
        )
    );
    assert!(!target.exists(), "COPY wrote decrypted rows to disk");

    // Aggregate without the cohort-size column → 422 (disclosure control).
    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &rtoken,
        &format!(
            r#"{{"steward_tenant":"{steward}","connector":"health","sql":"SELECT condition, AVG(age) AS a FROM health GROUP BY condition"}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body,
        rejected(
            "missing_count",
            "queries must include COUNT(*) AS n (the cohort size)"
        )
    );

    // MAX returns one row's value, however large the cohort → 422 (ADR 0015).
    let (status, body) = post(
        &app,
        "/api/v1/research/query",
        &rtoken,
        &format!(
            r#"{{"steward_tenant":"{steward}","connector":"health","sql":"SELECT COUNT(*) AS n, MAX(age) AS oldest FROM health"}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body,
        rejected(
            "aggregate_not_permitted",
            "only COUNT, SUM and AVG are permitted"
        )
    );
}

const SYNTHETIC: &str = "upload_cohort";

/// An app where `steward` has uploaded [`SYNTHETIC`], the synthetic cohort
/// built around k = 5 (`platform_api::dev::seal_cohort_upload`): its
/// `transplant` group of 10 rows, which the cohort threshold releases, has
/// one person holding over 95% of the group's `cost_cents`. Own-data
/// queries run in zero-knowledge mode, and the p% rule's `p` is
/// `dominance_percent`.
async fn synthetic_cohort_app(steward: TenantId, dominance_percent: u64) -> Router {
    synthetic_cohort_app_with(steward, 5, dominance_percent).await
}

/// As [`synthetic_cohort_app`], with the cohort threshold `min_cohort`.
async fn synthetic_cohort_app_with(
    steward: TenantId,
    min_cohort: u64,
    dominance_percent: u64,
) -> Router {
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let key = keypair.public_key();
    let vault: Arc<dyn platform_storage::VaultStore> =
        Arc::new(platform_storage::ObjectStoreVault::new_in_memory());
    let mut stack = DevResearchStack::with_vault(vault.clone());
    stack.register_key(steward, keypair);
    let research = Arc::new(
        ResearchService::new(ResearchStores::in_memory(), vault.clone(), min_cohort, 100)
            .with_dominance_percent(dominance_percent),
    );
    let service = stack.query_service_with_attestation(
        EngineSettings {
            zk: ZkMode::Enabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        research.clone(),
        dev_attestation(),
        false,
    );
    let app = build_app(AppState {
        config: Arc::new(common::default_config()),
        research: Some(research),
        query: Some(Arc::new(service)),
        ..common::app_state(SECRET, vault)
    });

    let dataset = ConnectorSlug::new(SYNTHETIC).expect("slug");
    let sealed = platform_api::dev::seal_cohort_upload(steward, &key, &dataset, 5).expect("seal");
    let (status, body) =
        common::put_upload(&app, Some(&token_for(steward)), SYNTHETIC, sealed.body).await;
    assert_eq!(status, StatusCode::OK, "upload: {body}");
    app
}

/// `sql` over [`SYNTHETIC`] as `researcher` through the research endpoint,
/// then as `steward` through the own-data one.
async fn research_and_own_data(
    app: &Router,
    steward: TenantId,
    researcher: TenantId,
    sql: &str,
) -> [(&'static str, StatusCode, serde_json::Value); 2] {
    let (status, grant) = post(
        app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"{SYNTHETIC}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let research = serde_json::json!({
        "steward_tenant": steward.to_string(), "connector": SYNTHETIC, "sql": sql,
    });
    let (research_status, research_body) = post(
        app,
        "/api/v1/research/query",
        &token_for(researcher),
        &research.to_string(),
    )
    .await;
    let own = serde_json::json!({ "connector": SYNTHETIC, "sql": sql });
    let (own_status, own_body) =
        common::post_query(app, Some(&token_for(steward)), &own.to_string()).await;
    [
        ("research", research_status, research_body),
        ("own data", own_status, own_body),
    ]
}

/// The p% rule reaches both gated endpoints: the `transplant` group's sum
/// and mean are released as null beside its `n`, every other released
/// group's are not, and no row carries a column the query did not name.
#[tokio::test]
async fn dominated_sums_are_masked_in_research_and_own_data_responses() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = synthetic_cohort_app(steward, 10).await;
    let sql = format!(
        "SELECT condition, COUNT(*) AS n, SUM(cost_cents) AS cost, AVG(cost_cents) AS mean \
         FROM {SYNTHETIC} GROUP BY condition"
    );
    for (endpoint, status, body) in research_and_own_data(&app, steward, researcher, &sql).await {
        assert_eq!(status, StatusCode::OK, "{endpoint}: {body}");
        // k = 5 withholds the k - 1 and single-row groups.
        assert_eq!(body["suppressed_rows"], 2, "{endpoint}: {body}");
        let rows = body["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 7, "{endpoint}: {body}");
        for row in rows {
            let cells = row.as_object().expect("row");
            assert!(
                cells
                    .keys()
                    .all(|key| ["condition", "n", "cost", "mean"].contains(&key.as_str())),
                "{endpoint}: {row}"
            );
            let dominated = row["condition"] == "transplant";
            assert_eq!(cells.contains_key("cost"), !dominated, "{endpoint}: {row}");
            assert_eq!(cells.contains_key("mean"), !dominated, "{endpoint}: {row}");
            if dominated {
                assert_eq!(row["n"], 10, "{endpoint}: {row}");
            }
        }
    }
}

/// `RESEARCH_DOMINANCE_PERCENT=0` refuses every gated query, even one with
/// no sum, as a cohort size below the floor does.
#[tokio::test]
async fn a_zero_dominance_percent_refuses_every_gated_query() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = synthetic_cohort_app(steward, 0).await;
    let sql = format!("SELECT condition, COUNT(*) AS n FROM {SYNTHETIC} GROUP BY condition");
    for (endpoint, status, body) in research_and_own_data(&app, steward, researcher, &sql).await {
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{endpoint}: {body}"
        );
    }
}

/// A cohort size below the compiled floor refuses every gated query, even
/// one whose every cohort is large, wherever the query service got it:
/// configuration cannot lower `k` (startup refuses it too).
#[tokio::test]
async fn a_cohort_size_below_the_floor_refuses_every_gated_query() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let below = platform_config::MIN_COHORT_FLOOR - 1;
    let app = synthetic_cohort_app_with(steward, below, 10).await;
    let sql = format!("SELECT condition, COUNT(*) AS n FROM {SYNTHETIC} GROUP BY condition");
    for (endpoint, status, body) in research_and_own_data(&app, steward, researcher, &sql).await {
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{endpoint}: {body}"
        );
    }
}

/// A query whose expression fails only on the rare cohort's row gets the
/// same refusal whether or not that row matches (ADR 0011).
#[tokio::test]
async fn error_probe_gets_the_same_refusal_whatever_the_data() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;
    post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    let rtoken = token_for(researcher);

    for threshold in [60, 70] {
        let sql = format!(
            "SELECT condition, COUNT(*) AS n FROM health WHERE age / (CASE WHEN condition = 'rare_disease' AND age > {threshold} THEN 0 ELSE 1 END) > 0 GROUP BY condition"
        );
        let body = serde_json::json!({ "steward_tenant": steward.to_string(), "connector": "health", "sql": sql });
        let (status, body) = post(&app, "/api/v1/research/query", &rtoken, &body.to_string()).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "threshold {threshold}"
        );
        assert_eq!(
            body["reason"], "expression_may_fail",
            "threshold {threshold}"
        );
    }
}

#[tokio::test]
async fn cannot_grant_to_self() {
    let steward = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;
    let (status, _) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{steward}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn re_granting_an_active_grant_is_refused_and_keeps_its_budget() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);

    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");

    // A second grant would silently keep the old budget: it is refused, and
    // the steward tops the grant up instead.
    let (status, body) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 50)).await;
    assert_eq!(status, StatusCode::CONFLICT, "re-grant: {body}");
    assert_eq!(body["error"], ALREADY_GRANTED);
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], 28, "{budget}");
    assert_event(
        &capture,
        "tenant.provisioned",
        "denied",
        &format!(
            "grant refused researcher={researcher} connector=health grant={grant_id} reason=already_granted"
        ),
    );
}

#[tokio::test]
async fn re_granting_a_revoked_grant_adds_its_budget_once_per_revoke() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    let (_, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    let budget_uri = format!("/api/v1/grants/{grant_id}/budget");

    for (added, limit) in [(50, 78), (10, 88)] {
        revoke(&app, steward, grant_id).await;
        // Re-granting re-activates the same grant and adds the new budget.
        let body = grant_body(researcher, added);
        let (status, regrant) = post(&app, "/api/v1/grants", &stoken, &body).await;
        assert_eq!(status, StatusCode::OK, "re-grant: {regrant}");
        assert_eq!(regrant["grant_id"], grant_id);
        assert_eq!(regrant["revoked"], false);
        assert_eq!(regrant["budget"]["limit"], limit, "{regrant}");
        // A retry finds the grant active: refused, and it adds nothing.
        let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (_, budget) = call(&app, "GET", &budget_uri, &stoken, None).await;
        assert_eq!(budget["limit"], limit, "{budget}");
    }
}

#[tokio::test]
async fn direct_grant_retried_after_a_budget_failure_opens_its_budget() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_open: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let body = grant_body(researcher, 28);
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    // The grant exists without a budget, so the retry funds it.
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::OK, "retry: {grant}");
    assert_eq!(grant["budget"]["limit"], 28, "{grant}");
}

/// Whether a grant has a budget is what the budget write itself reports, so
/// a failed `open` or keyed top-up is a 502 on every grant path, never taken
/// as "no budget": a direct grant of a funded grant would then reopen it
/// with its old limit and drop the new amount with a 200, and a re-grant
/// would do the same to a re-activated grant.
#[tokio::test]
async fn a_failed_budget_open_fails_a_direct_grant_of_a_funded_grant() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let ledger = Arc::new(TestLedger::default());
    let stores = ResearchStores {
        budgets: ledger.clone(),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");

    ledger.fail_open.store(true, Ordering::SeqCst);
    let body = grant_body(researcher, 50);
    let (status, answer) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(budget_of(&app, steward, grant_id).await["limit"], 28);
}

#[tokio::test]
async fn a_failed_budget_open_fails_a_re_grant_after_re_activating() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let ledger = Arc::new(TestLedger::default());
    let stores = ResearchStores {
        budgets: ledger.clone(),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let grant_id = grant_and_revoke(&app, steward, researcher, 28).await;

    ledger.fail_open.store(true, Ordering::SeqCst);
    let body = grant_body(researcher, 50);
    let (status, answer) = post(&app, "/api/v1/grants", &token_for(steward), &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    // Re-activated (and audited) with its old budget, as when the top-up
    // itself fails.
    assert_eq!(budget_of(&app, steward, &grant_id).await["limit"], 28);
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_failed_keyed_top_up_fails_an_approval_and_its_retry_converges() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let ledger = Arc::new(TestLedger::default());
    let (app, grant_id, request_id) =
        app_with_a_grant_and_a_request(steward, researcher, ledger.clone()).await;
    let stoken = token_for(steward);
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    ledger.fail_top_up_once.store(true, Ordering::SeqCst);
    let (status, answer) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    let (status, retry) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "retry: {retry}");
    assert_eq!(retry["grant"]["budget"]["limit"], 53, "{retry}");
    assert_eq!(
        budget_events(&capture),
        vec![format!("top_up grant={grant_id} added=25 limit=53")]
    );
}

/// What a refused direct grant tells the steward.
const ALREADY_GRANTED: &str =
    "grant already exists; raise its budget with POST /api/v1/grants/{grant_id}/budget";

/// Grant 28, revoke, then re-grant 50, whose first attempt fails before it
/// re-activates the grant: nothing was added, so the retry adds 50 once.
/// `revoke_between` revokes the still revoked grant again between the
/// attempts, as a stale tab would.
async fn re_grant_converges_after_a_failure(revoke_between: bool) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let registry = Arc::new(TestRegistry::default());
    let stores = ResearchStores {
        grants: registry.clone(),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let grant_id = &grant_and_revoke(&app, steward, researcher, 28).await;

    registry.fail_reactivation.store(true, Ordering::SeqCst);
    let body = grant_body(researcher, 50);
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    // The failed attempt left the grant revoked and its budget as it was.
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], 28, "{budget}");
    if revoke_between {
        revoke(&app, steward, grant_id).await;
    }
    let (status, regrant) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::OK, "retry: {regrant}");
    assert_eq!(regrant["revoked"], false);
    assert_eq!(regrant["budget"]["limit"], 78, "{regrant}");
}

#[tokio::test]
async fn re_grant_retried_after_a_failed_reactivation_adds_its_budget_once() {
    re_grant_converges_after_a_failure(false).await;
}

#[tokio::test]
async fn a_revoke_between_a_failed_re_grant_and_its_retry_adds_nothing_more() {
    re_grant_converges_after_a_failure(true).await;
}

#[tokio::test]
async fn re_grant_whose_funding_fails_leaves_the_grant_active_and_its_retry_is_refused() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let grant_id = &grant_and_revoke(&app, steward, researcher, 28).await;

    // The grant is re-activated first, so the failed top-up leaves it active
    // with its old budget, and the re-activation is audited.
    let body = grant_body(researcher, 50);
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_event(
        &capture,
        "tenant.provisioned",
        "ok",
        &format!("reactivated researcher={researcher} connector=health grant={grant_id}"),
    );
    let (status, answer) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {answer}");
    assert_eq!(answer["budget_remaining"], 27);

    // The retry is refused, not applied a second time, and the steward
    // raises the budget as the refusal says.
    let (status, refused) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::CONFLICT, "retry: {refused}");
    assert_eq!(refused["error"], ALREADY_GRANTED);
    let budget_uri = format!("/api/v1/grants/{grant_id}/budget");
    let (status, topped) = post(&app, &budget_uri, &stoken, r#"{"additional":50}"#).await;
    assert_eq!(status, StatusCode::OK, "top-up: {topped}");
    assert_eq!(topped["limit"], 78, "{topped}");
}

#[tokio::test]
async fn a_re_grant_after_a_failed_one_adds_its_own_amount() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        grants: Arc::new(TestRegistry {
            fail_reactivation: armed(),
            ..TestRegistry::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    grant_and_revoke(&app, steward, researcher, 28).await;

    let (status, _) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 50)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    // A different amount on the retry is its own amount, not the failed 50.
    let (status, regrant) =
        post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 10)).await;
    assert_eq!(status, StatusCode::OK, "retry: {regrant}");
    assert_eq!(regrant["budget"]["limit"], 38, "{regrant}");
}

/// An approval re-activates a revoked grant before funding it, so a failed
/// funding leaves access restored: the re-activation is audited.
#[tokio::test]
async fn an_approval_that_re_activates_a_grant_audits_it_even_if_funding_fails() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up_once: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let grant_id = grant_and_revoke(&app, steward, researcher, 28).await;

    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (status, answer) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {answer}");
    assert_event(
        &capture,
        "tenant.provisioned",
        "ok",
        &format!("reactivated researcher={researcher} connector=health grant={grant_id}"),
    );
}

/// A re-grant that names no budget restores the grant with the budget it
/// had: it adds nothing the steward did not name.
#[tokio::test]
async fn a_re_grant_without_a_budget_restores_the_old_one() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 25)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK);
    revoke(&app, steward, &grant_id).await;

    let body = format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#);
    let (status, regrant) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::OK, "re-grant: {regrant}");
    assert_eq!(regrant["budget"]["limit"], 25, "{regrant}");
    assert_eq!(regrant["budget"]["remaining"], 24, "{regrant}");
    assert_eq!(budget_events(&capture), Vec::<String>::new());
}

/// A revoked grant that was never funded (its approval failed) opens its
/// budget when re-granted, as a new grant does.
#[tokio::test]
async fn re_granting_a_revoked_grant_with_no_budget_opens_one() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up_once: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    let grant_id = grants["grants"][0]["grant_id"].as_str().expect("grant id");
    revoke(&app, steward, grant_id).await;

    let (status, regrant) =
        post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 50)).await;
    assert_eq!(status, StatusCode::OK, "re-grant: {regrant}");
    assert_eq!(regrant["budget"]["limit"], 50, "{regrant}");
    assert_eq!(budget_events(&capture), Vec::<String>::new());
}

#[tokio::test]
async fn a_failed_re_grant_leaves_the_budget_for_a_later_approval_to_add_to() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        grants: Arc::new(TestRegistry {
            fail_reactivation: armed(),
            ..TestRegistry::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let grant_id = &grant_and_revoke(&app, steward, researcher, 28).await;

    let (status, _) = post(
        &app,
        "/api/v1/grants",
        &stoken,
        &grant_body(researcher, 500),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], 28, "{budget}");
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    assert_eq!(grants["grants"][0]["revoked"], true, "{grants}");

    // A later approval re-activates the grant and adds only its own 5.
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, resolved) = post(&app, &approve, &stoken, r#"{"query_budget":5}"#).await;
    assert_eq!(status, StatusCode::OK, "approve: {resolved}");
    assert_eq!(resolved["grant"]["budget"]["limit"], 33, "{resolved}");
}

#[tokio::test]
async fn a_second_revoke_still_refuses_a_stale_approval_retry() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    // The approval's re-activation fails; the direct grant before it and
    // the re-grant after it succeed.
    let stores = ResearchStores {
        grants: Arc::new(TestRegistry {
            fail_reactivation: armed(),
            ..TestRegistry::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let grant_id = &grant_and_revoke(&app, steward, researcher, 28).await;

    // Approval A is recorded after that revoke, then fails to re-activate.
    let a = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{a}/approve");
    let (status, _) = post(&app, &approve, &stoken, r#"{"query_budget":7}"#).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // A later revoke and a re-grant: A's retry predates the revoke.
    revoke(&app, steward, grant_id).await;
    let (status, regrant) =
        post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 10)).await;
    assert_eq!(status, StatusCode::OK, "re-grant: {regrant}");
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], 38, "{budget}");
    assert_event(
        &capture,
        "research.catalog",
        "denied",
        &format!("approve refused request={a} grant={grant_id} retry=true reason=revoked_since"),
    );
}

#[tokio::test]
async fn of_two_simultaneous_re_grants_of_a_revoked_grant_only_one_is_made() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    // Once armed, the next request to find the grant revoked yields before
    // re-activating it, so without the lock the other request would find it
    // revoked too, and both would add their budget.
    let registry = Arc::new(TestRegistry::default());
    let stores = ResearchStores {
        grants: registry.clone(),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let grant_id = &grant_and_revoke(&app, steward, researcher, 28).await;

    registry.yield_after_check.store(true, Ordering::SeqCst);
    let (body_a, body_b) = (grant_body(researcher, 50), grant_body(researcher, 10));
    let (first, second) = tokio::join!(
        post(&app, "/api/v1/grants", &stoken, &body_a),
        post(&app, "/api/v1/grants", &stoken, &body_b),
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{first:?} {second:?}"
    );
    // The budget is the old one plus the amount of the request that got 200.
    let (made, added) = if first.0 == StatusCode::OK {
        (&first.1, 50)
    } else {
        (&second.1, 10)
    };
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], 28 + added, "{budget} {made}");
    assert_eq!(budget["limit"], made["budget"]["limit"], "{budget} {made}");
}

#[tokio::test]
async fn a_revoke_racing_a_grant_lands_after_it() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let ledger = Arc::new(TestLedger {
        fail_top_up_once: armed(),
        ..TestLedger::default()
    });
    let stores = ResearchStores {
        budgets: ledger.clone(),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    // A failed approval leaves an active grant with no budget entry.
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    let grant_id = grants["grants"][0]["grant_id"].as_str().expect("grant id");
    let revoke = format!("/api/v1/grants/{grant_id}");

    // The direct grant funds the grant and yields before answering. A
    // revoke that ran now would answer 200 before the grant's own 200 for a
    // grant it is about to report as active, so it waits for the grant's
    // lock.
    ledger.yield_after_write.store(true, Ordering::SeqCst);
    let finished = AtomicUsize::new(0);
    let (grant_done, revoke_done) = tokio::join!(
        async {
            let answer = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
            (answer, finished.fetch_add(1, Ordering::SeqCst))
        },
        async {
            let answer = call(&app, "DELETE", &revoke, &stoken, None).await;
            (answer, finished.fetch_add(1, Ordering::SeqCst))
        },
    );
    assert_eq!(
        grant_done.0.0,
        StatusCode::OK,
        "grant: {:?}",
        grant_done.0.1
    );
    assert_eq!(revoke_done.0.0, StatusCode::OK);
    assert!(grant_done.1 < revoke_done.1, "the revoke ran mid-grant");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// The `research.budget` `ok` details captured so far.
fn budget_events(capture: &platform_telemetry::capture::AuditCapture) -> Vec<String> {
    capture
        .events()
        .iter()
        .filter(|e| e.audit_kind == "research.budget" && e.outcome == "ok")
        .map(|e| e.detail.clone())
        .collect()
}

/// An app over `ledger` with `researcher` holding a 28-unit grant, and a
/// pending request of `researcher`. Arm the ledger's switches after this
/// setup.
async fn app_with_a_grant_and_a_request(
    steward: TenantId,
    researcher: TenantId,
    ledger: Arc<TestLedger>,
) -> (Router, String, String) {
    let stores = ResearchStores {
        budgets: ledger,
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    let request_id = pending_request(&app, steward, researcher).await;
    (app, grant_id, request_id)
}

#[tokio::test]
async fn a_revoke_queued_before_an_approval_lands_before_its_decision() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let ledger = Arc::new(TestLedger {
        fail_top_up_once: armed(),
        ..TestLedger::default()
    });
    let (app, grant_id, request_id) =
        app_with_a_grant_and_a_request(steward, researcher, ledger.clone()).await;
    let stoken = token_for(steward);
    let revoke = format!("/api/v1/grants/{grant_id}");
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    // A direct grant holds the grant's lock (it yields after its budget
    // write), a revoke queues behind it, and then the approval arrives. The
    // approval's decision must come after the revoke, so it re-activates the
    // grant and its retry is not "revoked since".
    ledger.yield_after_write.store(true, Ordering::SeqCst);
    let direct = grant_body(researcher, 5);
    let (_, revoked, approved) = tokio::join!(
        post(&app, "/api/v1/grants", &stoken, &direct),
        call(&app, "DELETE", &revoke, &stoken, None),
        post(&app, &approve, &stoken, "{}"),
    );
    assert_eq!(revoked.0, StatusCode::OK);
    assert_eq!(
        approved.0,
        StatusCode::BAD_GATEWAY,
        "approve: {}",
        approved.1
    );
    let (status, retry) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "retry: {retry}");
    assert_eq!(retry["grant"]["revoked"], false);
    assert_eq!(retry["grant"]["budget"]["limit"], 53, "{retry}");
}

#[tokio::test]
async fn a_top_up_racing_a_follow_up_approval_is_not_counted_as_its_own() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let ledger = Arc::new(TestLedger::default());
    let (app, grant_id, request_id) =
        app_with_a_grant_and_a_request(steward, researcher, ledger.clone()).await;
    let stoken = token_for(steward);
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let budget_uri = format!("/api/v1/grants/{grant_id}/budget");

    // The approval yields after its keyed top-up writes; the steward's
    // top-up, which takes no lock, lands meanwhile.
    ledger.yield_after_write.store(true, Ordering::SeqCst);
    let (approved, topped) = tokio::join!(
        post(&app, &approve, &stoken, r#"{"query_budget":3}"#),
        post(&app, &budget_uri, &stoken, r#"{"additional":100}"#),
    );
    assert_eq!(approved.0, StatusCode::OK, "approve: {}", approved.1);
    assert_eq!(topped.0, StatusCode::OK, "top-up: {}", topped.1);
    // A retry alongside another top-up adds nothing and audits nothing. The
    // yield is armed again, so the top-up lands while the retry waits.
    ledger.yield_after_write.store(true, Ordering::SeqCst);
    let (retry, topped) = tokio::join!(
        post(&app, &approve, &stoken, "{}"),
        post(&app, &budget_uri, &stoken, r#"{"additional":7}"#),
    );
    assert_eq!(retry.0, StatusCode::OK, "retry: {}", retry.1);
    assert_eq!(topped.0, StatusCode::OK);
    let mut events = budget_events(&capture);
    events.sort();
    let mut expected = vec![
        format!("top_up grant={grant_id} added=100 limit=131"),
        format!("top_up grant={grant_id} added=3 limit=31"),
        format!("top_up grant={grant_id} added=7 limit=138"),
    ];
    expected.sort();
    assert_eq!(events, expected);
}

#[tokio::test]
async fn a_zero_budget_re_grant_audits_no_top_up() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    grant_and_revoke(&app, steward, researcher, 28).await;

    let (status, regrant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 0)).await;
    assert_eq!(status, StatusCode::OK, "re-grant: {regrant}");
    assert_eq!(regrant["budget"]["limit"], 28, "{regrant}");
    assert_eq!(budget_events(&capture), Vec::<String>::new());
}

#[tokio::test]
async fn a_failed_approval_leaves_no_budget_for_a_direct_grant_to_trip_over() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up_once: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // The grant exists with no budget entry, so a direct grant funds it.
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    assert_eq!(grant["budget"]["limit"], 28, "{grant}");

    // The approval's retry then adds its own 25 once.
    for _ in 0..2 {
        let (status, resolved) = post(&app, &approve, &stoken, "{}").await;
        assert_eq!(status, StatusCode::OK, "retry: {resolved}");
        assert_eq!(resolved["grant"]["budget"]["limit"], 53, "{resolved}");
    }
}

#[tokio::test]
async fn a_zero_budget_grant_is_still_a_grant_a_direct_grant_cannot_replace() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 0)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    assert_eq!(grant["budget"]["limit"], 0, "{grant}");

    let (status, refused) =
        post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 50)).await;
    assert_eq!(status, StatusCode::CONFLICT, "re-grant: {refused}");
    assert_eq!(refused["error"], ALREADY_GRANTED);
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], 0, "{budget}");
}

#[tokio::test]
async fn a_grant_and_an_approval_at_once_drop_no_budget() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    // The direct grant yields after its budget write, so the approval
    // arrives mid-grant and waits for the grant's lock.
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            yield_after_write: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let listing_id = publish(&app, steward).await;
    let request_id = request_listing(&app, &listing_id, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let grant = grant_body(researcher, 28);
    let ((grant_status, granted), (approve_status, approved)) = tokio::join!(
        post(&app, "/api/v1/grants", &stoken, &grant),
        post(&app, &approve, &stoken, r#"{"query_budget":50}"#),
    );
    assert_eq!(approve_status, StatusCode::OK, "approve: {approved}");
    let grant_id = approved["grant"]["grant_id"].as_str().expect("grant id");
    let budget = budget_of(&app, steward, grant_id).await;
    // A direct grant that got 200 has its 28 in the budget; one that came
    // second is refused, never silently dropped.
    let expected = match grant_status {
        StatusCode::OK => 78,
        StatusCode::CONFLICT => 50,
        other => panic!("grant: {other} {granted}"),
    };
    assert_eq!(budget["limit"], expected, "{budget} {granted}");
}

#[tokio::test]
async fn of_two_simultaneous_grants_only_one_is_made() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    // The first budget write yields, so the other request arrives
    // mid-grant.
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            yield_after_write: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let (body_a, body_b) = (grant_body(researcher, 28), grant_body(researcher, 50));
    let (first, second) = tokio::join!(
        post(&app, "/api/v1/grants", &stoken, &body_a),
        post(&app, "/api/v1/grants", &stoken, &body_b),
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{first:?} {second:?}"
    );
    // The budget is the one the 200 reported.
    let made = if first.0 == StatusCode::OK {
        &first.1
    } else {
        &second.1
    };
    let grant_id = made["grant_id"].as_str().expect("grant id");
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], made["budget"]["limit"], "{budget} {made}");
}

// ── The durable stores: partial failures, and two instances at once ──

/// The steward's app over the research stores in the registry store in
/// `bucket`, as the binary builds them.
async fn durable_app(steward: TenantId, bucket: Arc<dyn VaultStore>) -> Router {
    durable_app_with(steward, common::durable_stores(bucket).await).await
}

/// The steward's app over `stores`.
async fn durable_app_with(steward: TenantId, stores: ResearchStores) -> Router {
    research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await
}

/// The id of `steward`'s grant to `researcher`, as the steward's grant
/// list shows it.
async fn grant_of(app: &Router, steward: TenantId, researcher: TenantId) -> String {
    let (status, listed) = call(app, "GET", "/api/v1/grants", &token_for(steward), None).await;
    assert_eq!(status, StatusCode::OK, "grants: {listed}");
    let researcher = researcher.to_string();
    listed["grants"]
        .as_array()
        .expect("grants")
        .iter()
        .find(|g| g["researcher_tenant"] == researcher.as_str())
        .and_then(|g| g["grant_id"].as_str())
        .unwrap_or_else(|| panic!("no grant to {researcher}: {listed}"))
        .to_owned()
}

/// A direct grant on the durable stores whose budget write fails: the grant
/// exists with no budget, so a query is refused as exhausted, and the retry
/// funds it once.
#[tokio::test]
async fn on_the_durable_stores_a_direct_grant_converges_after_its_budget_write_fails() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let faults = Arc::new(RegistryFaults::default());
    let app = durable_app(steward, faults.clone()).await;
    let stoken = token_for(steward);
    let body = grant_body(researcher, 28);

    faults.fail_writes(BUDGET_ENTRIES, 1);
    let (status, answer) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "a grant with no budget serves no query"
    );

    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::OK, "retry: {grant}");
    assert_eq!(grant["budget"]["limit"], 28, "{grant}");
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::CONFLICT, "a third attempt adds nothing");
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    assert_eq!(budget_of(&app, steward, grant_id).await["limit"], 28);
}

/// A re-grant of a revoked grant on the durable stores re-activates it
/// first, audited. If funding then fails, the grant is active with its old
/// budget and the retry is refused when it had a budget; one that never had
/// a budget is funded by the retry.
#[tokio::test]
async fn on_the_durable_stores_a_re_grant_converges_after_a_partial_failure() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let faults = Arc::new(RegistryFaults::default());
    let app = durable_app(steward, faults.clone()).await;
    let stoken = token_for(steward);

    // A funded grant, revoked.
    let funded = TenantId::generate();
    let grant_id = grant_and_revoke(&app, steward, funded, 28).await;
    faults.fail_writes(BUDGET_ENTRIES, 1);
    let body = grant_body(funded, 50);
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_event(
        &capture,
        "tenant.provisioned",
        "ok",
        &format!("reactivated researcher={funded} connector=health grant={grant_id}"),
    );
    let (status, answer) = research_query(&app, funded, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {answer}");
    assert_eq!(answer["budget_remaining"], 27);
    let (status, refused) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::CONFLICT, "retry: {refused}");
    assert_eq!(refused["error"], ALREADY_GRANTED);
    assert_eq!(budget_of(&app, steward, &grant_id).await["limit"], 28);

    // A grant that never had a budget (its approval's budget write failed),
    // revoked.
    let unfunded = TenantId::generate();
    let request_id = pending_request(&app, steward, unfunded).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    faults.fail_writes(BUDGET_ENTRIES, 1);
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let unfunded_grant = grant_of(&app, steward, unfunded).await;
    revoke(&app, steward, &unfunded_grant).await;
    faults.fail_writes(BUDGET_ENTRIES, 1);
    let body = grant_body(unfunded, 50);
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (status, regrant) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::OK, "retry: {regrant}");
    assert_eq!(regrant["grant_id"], unfunded_grant.as_str());
    assert_eq!(regrant["budget"]["limit"], 50, "{regrant}");
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &body).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

/// An approval on the durable stores whose grant record write fails leaves
/// the request Approved with no grant: a deny is refused, and the retry
/// mints and funds the grant. One whose budget write fails leaves an active
/// grant with no budget, which the retry funds once (the P27 guarantees).
#[tokio::test]
async fn on_the_durable_stores_an_approval_converges_after_a_partial_failure() {
    let steward = TenantId::generate();
    let faults = Arc::new(RegistryFaults::default());
    let app = durable_app(steward, faults.clone()).await;
    let stoken = token_for(steward);

    let first = TenantId::generate();
    let request_id = pending_request(&app, steward, first).await;
    let uri = |action: &str| format!("/api/v1/research/requests/{request_id}/{action}");
    faults.fail_writes(GRANT_RECORDS, 1);
    let (status, _) = post(&app, &uri("approve"), &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (status, _) = post(&app, &uri("deny"), &stoken, "{}").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an Approved request is not denied"
    );
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    assert_eq!(
        grants["grants"],
        serde_json::json!([]),
        "no grant until its record is written"
    );
    let (status, _) = research_query(&app, first, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, resolved) = post(&app, &uri("approve"), &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "retry: {resolved}");
    assert_eq!(resolved["grant"]["budget"]["limit"], 25, "{resolved}");
    let (status, _) = research_query(&app, first, steward).await;
    assert_eq!(status, StatusCode::OK);

    let second = TenantId::generate();
    let request_id = pending_request(&app, steward, second).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    faults.fail_writes(BUDGET_ENTRIES, 1);
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (status, _) = research_query(&app, second, steward).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    for _ in 0..2 {
        let (status, resolved) = post(&app, &approve, &stoken, "{}").await;
        assert_eq!(status, StatusCode::OK, "retry: {resolved}");
        assert_eq!(
            resolved["grant"]["budget"]["limit"], 25,
            "funded once: {resolved}"
        );
    }
}

/// Two instances over one registry store, each with its own stores and
/// locks: the steward's apps behind one load balancer.
async fn two_instances(steward: TenantId) -> (Router, Router) {
    let bucket: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    (
        durable_app(steward, bucket.clone()).await,
        durable_app(steward, bucket).await,
    )
}

/// `post` on a task of its own, so two requests run on two threads.
fn spawn_post(
    app: &Router,
    uri: String,
    token: String,
    body: String,
) -> tokio::task::JoinHandle<(StatusCode, serde_json::Value)> {
    let app = app.clone();
    tokio::spawn(async move { post(&app, &uri, &token, &body).await })
}

/// Many researchers at once, each getting a direct grant on one instance
/// and an approval on the other at the same time: no budget is dropped or
/// added twice. The approval always adds its 25; a direct grant that got
/// 200 has its 28 in the budget too, and one that came second is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_granting_at_once_drop_no_budget() {
    let steward = TenantId::generate();
    let (a, b) = two_instances(steward).await;
    let stoken = token_for(steward);
    let mut rounds = Vec::new();
    for _ in 0..16 {
        let researcher = TenantId::generate();
        let request_id = pending_request(&a, steward, researcher).await;
        let grant = spawn_post(
            &a,
            "/api/v1/grants".to_owned(),
            stoken.clone(),
            grant_body(researcher, 28),
        );
        let approve = spawn_post(
            &b,
            format!("/api/v1/research/requests/{request_id}/approve"),
            stoken.clone(),
            "{}".to_owned(),
        );
        rounds.push((grant, approve));
    }
    for (grant, approve) in rounds {
        let (grant_status, granted) = grant.await.expect("grant task");
        let (approve_status, approved) = approve.await.expect("approve task");
        assert_eq!(approve_status, StatusCode::OK, "approve: {approved}");
        let grant_id = approved["grant"]["grant_id"].as_str().expect("grant id");
        let expected = match grant_status {
            StatusCode::OK => 53,
            StatusCode::CONFLICT => 25,
            other => panic!("grant: {other} {granted}"),
        };
        let budget = budget_of(&a, steward, grant_id).await;
        assert_eq!(budget["limit"], expected, "{budget} {granted} {approved}");
    }
}

/// The same, on revoked grants: a re-grant on one instance and an approval
/// on the other re-activate the grant once between them, and every amount
/// that got 200 is in the budget once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_re_granting_and_approving_at_once_drop_no_budget() {
    let steward = TenantId::generate();
    let (a, b) = two_instances(steward).await;
    let stoken = token_for(steward);
    let mut rounds = Vec::new();
    for _ in 0..16 {
        let researcher = TenantId::generate();
        let grant_id = grant_and_revoke(&a, steward, researcher, 28).await;
        let request_id = pending_request(&a, steward, researcher).await;
        let regrant = spawn_post(
            &a,
            "/api/v1/grants".to_owned(),
            stoken.clone(),
            grant_body(researcher, 50),
        );
        let approve = spawn_post(
            &b,
            format!("/api/v1/research/requests/{request_id}/approve"),
            stoken.clone(),
            "{}".to_owned(),
        );
        rounds.push((grant_id, regrant, approve));
    }
    for (grant_id, regrant, approve) in rounds {
        let (regrant_status, regranted) = regrant.await.expect("re-grant task");
        let (approve_status, approved) = approve.await.expect("approve task");
        assert_eq!(approve_status, StatusCode::OK, "approve: {approved}");
        let expected = match regrant_status {
            StatusCode::OK => 28 + 50 + 25,
            StatusCode::CONFLICT => 28 + 25,
            other => panic!("re-grant: {other} {regranted}"),
        };
        let budget = budget_of(&a, steward, &grant_id).await;
        assert_eq!(budget["limit"], expected, "{budget} {regranted} {approved}");
        let (_, listed) = call(&a, "GET", "/api/v1/grants", &stoken, None).await;
        let grant = listed["grants"]
            .as_array()
            .expect("grants")
            .iter()
            .find(|g| g["grant_id"] == grant_id.as_str())
            .cloned()
            .expect("the grant");
        assert_eq!(grant["revoked"], false, "{grant}");
    }
}

/// A revoke on another instance that lands after an approval's decision and
/// before its re-activation stands: the approval re-activates only at the
/// revocation generation it recorded, so it is refused (audited, the same
/// 404) and the grant stays revoked, and its retry is refused too.
#[tokio::test]
async fn a_revoke_on_another_instance_between_an_approval_and_its_reactivation_stands() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let bucket: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let this_instance = RegistryStore::open(bucket.clone())
        .await
        .expect("open the registry store");
    let other_instance = RegistryStore::open(bucket)
        .await
        .expect("open the registry store");
    let hook = Arc::new(RevokeAfterDecision {
        inner: Arc::new(this_instance.catalog()),
        revoker: Arc::new(other_instance.grants()),
        armed: AtomicBool::new(false),
    });
    let stores = ResearchStores {
        catalog: hook.clone(),
        ..ResearchStores::in_registry_store(&this_instance)
    };
    let app = durable_app_with(steward, stores).await;
    let stoken = token_for(steward);
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    hook.armed.store(true, Ordering::SeqCst);
    let (status, body) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "approve: {body}");
    assert_event(
        &capture,
        "research.catalog",
        "denied",
        &format!("approve refused request={request_id} grant={grant_id} reason=revoked_since"),
    );
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the revoke stands");
    assert_eq!(budget_of(&app, steward, &grant_id).await["limit"], 28);
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the retry is refused too");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ── What a grant covers, and refusals that reveal nothing ──

/// A whole response — status, headers and body — so two refusals can be
/// compared byte for byte.
type RawResponse = (StatusCode, HeaderMap, String);

/// An authenticated JSON request, answered as a [`RawResponse`].
async fn raw_call(app: &Router, method: &str, uri: &str, token: &str, body: &str) -> RawResponse {
    let (status, headers, bytes) = common::send_with_headers(
        app,
        method,
        uri,
        &[common::bearer(token), common::json_header()],
        body.as_bytes().to_vec(),
    )
    .await;
    (
        status,
        headers,
        String::from_utf8(bytes).expect("utf-8 body"),
    )
}

/// `researcher`'s count query over `steward`'s dataset `connector`, both as
/// sent, answered as a [`RawResponse`].
async fn raw_research_query(
    app: &Router,
    researcher: TenantId,
    steward: &str,
    connector: &str,
) -> RawResponse {
    let body = serde_json::json!({
        "steward_tenant": steward,
        "connector": connector,
        "sql": format!("SELECT COUNT(*) AS n FROM {connector}"),
    });
    raw_call(
        app,
        "POST",
        "/api/v1/research/query",
        &token_for(researcher),
        &body.to_string(),
    )
    .await
}

/// Grants `researcher` the `health` dataset with `units`, then revokes the
/// grant; returns its id.
async fn grant_and_revoke(
    app: &Router,
    steward: TenantId,
    researcher: TenantId,
    units: u64,
) -> String {
    let body = grant_body(researcher, units);
    let (status, grant) = post(app, "/api/v1/grants", &token_for(steward), &body).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    revoke(app, steward, &grant_id).await;
    grant_id
}

/// Revokes `grant_id` as `steward`.
async fn revoke(app: &Router, steward: TenantId, grant_id: &str) {
    let uri = format!("/api/v1/grants/{grant_id}");
    let (status, body) = call(app, "DELETE", &uri, &token_for(steward), None).await;
    assert_eq!(status, StatusCode::OK, "revoke: {body}");
}

/// The budget of `grant_id`, as its steward reads it.
async fn budget_of(app: &Router, steward: TenantId, grant_id: &str) -> serde_json::Value {
    let uri = format!("/api/v1/grants/{grant_id}/budget");
    let (status, budget) = call(app, "GET", &uri, &token_for(steward), None).await;
    assert_eq!(status, StatusCode::OK, "budget: {budget}");
    budget
}

/// Grants `researcher` the steward's `health` dataset; returns the grant id.
async fn grant_health(app: &Router, steward: TenantId, researcher: TenantId) -> String {
    let (status, grant) = post(
        app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    grant["grant_id"].as_str().expect("grant id").to_owned()
}

/// A grant covers one dataset of one steward: any other is refused exactly
/// as if the researcher held no grant. The grant check runs before the
/// budget charge and any data access, so neither refused dataset needs
/// data, and neither refusal costs budget.
#[tokio::test]
async fn queries_outside_the_granted_dataset_are_forbidden() {
    let steward = TenantId::generate();
    let other_steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let grant_id = grant_health(&app, steward, researcher).await;
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    let ungranted =
        raw_research_query(&app, TenantId::generate(), &steward.to_string(), "health").await;
    assert_eq!(ungranted.0, StatusCode::FORBIDDEN, "{}", ungranted.2);

    // Another steward's dataset under the same slug, and another of this
    // steward's datasets.
    for (owner, connector) in [(other_steward, "health"), (steward, "billing")] {
        let refused = raw_research_query(&app, researcher, &owner.to_string(), connector).await;
        assert_eq!(refused, ungranted, "{owner}/{connector}");
    }

    let (status, budget) = call(
        &app,
        "GET",
        &format!("/api/v1/grants/{grant_id}/budget"),
        &token_for(researcher),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(budget["spent"], 1, "budget: {budget}");
}

/// The 403 is the same, byte for byte, for an existing ungranted dataset,
/// a revoked grant, and a steward or dataset that does not exist, so it
/// reveals nothing about what exists. Malformed ids are refused with 400
/// before the grant check: that depends only on the request.
#[tokio::test]
async fn nonexistent_or_revoked_dataset_gets_the_same_refusal_as_an_ungranted_one() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let revoked_researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let revoked_id = grant_health(&app, steward, revoked_researcher).await;
    let (status, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/grants/{revoked_id}"),
        &token_for(steward),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let steward = steward.to_string();
    let nobody = TenantId::generate().to_string();

    let ungranted = raw_research_query(&app, researcher, &steward, "health").await;
    assert_eq!(ungranted.0, StatusCode::FORBIDDEN, "{}", ungranted.2);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&ungranted.2).expect("json"),
        serde_json::json!({ "error": "no active grant for this dataset", "code": "grant_refused" })
    );
    for (who, owner, connector) in [
        (revoked_researcher, steward.as_str(), "health"),
        (researcher, nobody.as_str(), "health"),
        (researcher, steward.as_str(), "billing"),
        (researcher, steward.as_str(), "upload_cohorts"),
        (researcher, nobody.as_str(), "billing"),
    ] {
        let refused = raw_research_query(&app, who, owner, connector).await;
        assert_eq!(refused, ungranted, "{owner}/{connector}");
    }

    for (owner, connector, error) in [
        ("not-a-tenant", "health", "invalid steward tenant id"),
        (steward.as_str(), "Health!", "invalid connector slug"),
    ] {
        let (status, _, body) = raw_research_query(&app, researcher, owner, connector).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{owner}/{connector}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).expect("json"),
            serde_json::json!({ "error": error, "code": "malformed_request" })
        );
    }
}

/// `DELETE /api/v1/grants/{id}` and both budget routes answer a grant id
/// that does not exist and one the caller may not act on with the same
/// 404, byte for byte, and the refusals change nothing.
#[tokio::test]
async fn unknown_and_foreign_grant_ids_get_the_same_404() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let outsider = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let grant_id = grant_health(&app, steward, researcher).await;
    let unknown_id = TenantId::generate().to_string();

    // Per route: the callers refused the existing grant. Its researcher may
    // read its budget, but not revoke it or top it up.
    let routes: [(&str, &str, &str, &[TenantId]); 3] = [
        ("DELETE", "", "", &[researcher, outsider]),
        ("GET", "/budget", "", &[outsider]),
        (
            "POST",
            "/budget",
            r#"{"additional":5}"#,
            &[researcher, outsider],
        ),
    ];
    for (method, suffix, body, refused) in routes {
        let unknown_uri = format!("/api/v1/grants/{unknown_id}{suffix}");
        let unknown = raw_call(&app, method, &unknown_uri, &token_for(steward), body).await;
        assert_eq!(unknown.0, StatusCode::NOT_FOUND, "{method} {unknown_uri}");
        let outsider_unknown =
            raw_call(&app, method, &unknown_uri, &token_for(outsider), body).await;
        assert_eq!(outsider_unknown, unknown, "{method} {unknown_uri}");

        let foreign_uri = format!("/api/v1/grants/{grant_id}{suffix}");
        for who in refused {
            let foreign = raw_call(&app, method, &foreign_uri, &token_for(*who), body).await;
            assert_eq!(foreign, unknown, "{method} {foreign_uri} as {who}");
        }
    }

    // The grant is still active, with its allocation untouched.
    let (status, budget) = call(
        &app,
        "GET",
        &format!("/api/v1/grants/{grant_id}/budget"),
        &token_for(steward),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(budget["limit"], 100, "budget: {budget}");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK);
}

/// A steward's revoked grant is still its own: revoking it again succeeds,
/// and its budget can still be read and topped up. None of that restores
/// access.
#[tokio::test]
async fn revoked_grant_still_answers_its_steward() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    let grant_id = grant_health(&app, steward, researcher).await;

    let revoke = format!("/api/v1/grants/{grant_id}");
    for _ in 0..2 {
        let (status, revoked) = call(&app, "DELETE", &revoke, &stoken, None).await;
        assert_eq!(status, StatusCode::OK, "revoke: {revoked}");
        assert_eq!(revoked["grant_id"], grant_id.as_str());
        assert_eq!(revoked["revoked"], true);
    }

    let budget_uri = format!("/api/v1/grants/{grant_id}/budget");
    let (status, budget) = call(&app, "GET", &budget_uri, &stoken, None).await;
    assert_eq!(status, StatusCode::OK, "budget: {budget}");
    assert_eq!(budget["limit"], 100);
    let (status, topped) = post(&app, &budget_uri, &stoken, r#"{"additional":5}"#).await;
    assert_eq!(status, StatusCode::OK, "top up: {topped}");
    assert_eq!(topped["limit"], 105);
    let (status, _) = call(&app, "GET", &budget_uri, &token_for(researcher), None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// Revoking and re-granting reuses the grant id, and with it the budget
/// already spent: the re-grant's `query_budget` is added to the old limit,
/// and nothing resets the spend.
#[tokio::test]
async fn cannot_reset_budget_spend_by_regranting() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    let grant = |budget: u64| grant_body(researcher, budget);

    let (status, granted) = post(&app, "/api/v1/grants", &stoken, &grant(2)).await;
    assert_eq!(status, StatusCode::OK, "grant: {granted}");
    let grant_id = granted["grant_id"].as_str().expect("grant id");
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(body["budget_remaining"], 1);

    revoke(&app, steward, grant_id).await;
    let (status, regranted) = post(&app, "/api/v1/grants", &stoken, &grant(100)).await;
    assert_eq!(status, StatusCode::OK, "re-grant: {regranted}");
    assert_eq!(regranted["grant_id"], grant_id);
    assert_eq!(regranted["revoked"], false);
    // The re-grant adds its 100 to the old limit; the spent unit stays spent.
    assert_eq!(regranted["budget"]["limit"], 102, "re-grant: {regranted}");
    assert_eq!(regranted["budget"]["spent"], 1, "re-grant: {regranted}");

    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(body["budget_remaining"], 100);
}

// ── Registry outages ──

/// The grant and budget routes, as `(method, uri, body)`, for `grant_id`.
fn grant_routes(grant_id: &str) -> [(&'static str, String, Option<&'static str>); 4] {
    [
        ("GET", "/api/v1/grants".to_owned(), None),
        ("DELETE", format!("/api/v1/grants/{grant_id}"), None),
        ("GET", format!("/api/v1/grants/{grant_id}/budget"), None),
        (
            "POST",
            format!("/api/v1/grants/{grant_id}/budget"),
            Some(r#"{"additional":5}"#),
        ),
    ]
}

/// A grant registry whose store is down: a grant, every grant and budget
/// route, and the research query's grant check answer 502, never the 404 of
/// an unknown grant or the 403 of a query without one, and no refusal is
/// audited as if the grant were missing.
#[tokio::test]
async fn a_grant_registry_outage_is_502_never_403_or_404() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        grants: Arc::new(RegistryOutage),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);

    let (status, body) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 5)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "grant: {body}");
    for (method, uri, body) in grant_routes(&TenantId::generate().to_string()) {
        let (status, answer) = call(&app, method, &uri, &stoken, body).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{method} {uri}: {answer}");
    }
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "query: {body}");
    let denials: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.outcome == "denied")
        .collect();
    assert!(
        denials.is_empty(),
        "an outage was audited as a refusal: {denials:?}"
    );
}

/// A budget ledger whose store is down: a grant, reading and topping up its
/// budget answer 502, never 404, and a research query whose charge the
/// ledger cannot make answers 502, never the 429 of an exhausted grant
/// (its audit record is checked in `audit_coverage.rs`).
#[tokio::test]
async fn a_budget_ledger_outage_is_502_never_404_or_429() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(RegistryOutage),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);

    // The grant is made, and reading its budget fails.
    let (status, body) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 5)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "grant: {body}");
    let (status, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    assert_eq!(status, StatusCode::OK, "{grants}");
    let grant_id = grants["grants"][0]["grant_id"].as_str().expect("grant id");
    for (method, uri, body) in grant_routes(grant_id).into_iter().skip(2) {
        let (status, answer) = call(&app, method, &uri, &stoken, body).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{method} {uri}: {answer}");
    }
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "query: {body}");
}

// ── Approval after a partial failure ──

/// The in-memory budget ledger with one-shot faults. Each switch, while
/// armed (true), acts on the next call of its method and disarms itself:
/// `fail_*` fails that call before it changes anything, as an outage of the
/// ledger's store (`Unavailable`), and `yield_after_write` yields once the
/// next `open`, `top_up` or `top_up_once` has written, before its caller
/// goes on, so a concurrent request runs while that caller holds its answer
/// and any lock it took. A test arms a switch when it builds the ledger, or
/// after its setup.
#[derive(Default)]
struct TestLedger {
    inner: InMemoryBudgetLedger,
    fail_open: AtomicBool,
    fail_top_up: AtomicBool,
    fail_top_up_once: AtomicBool,
    yield_after_write: AtomicBool,
}

impl TestLedger {
    /// Yields if `yield_after_write` was armed, and disarms it.
    async fn after_write(&self) {
        if fires(&self.yield_after_write) {
            tokio::task::yield_now().await;
        }
    }
}

/// Whether `switch` was armed; disarms it.
fn fires(switch: &AtomicBool) -> bool {
    switch.swap(false, Ordering::SeqCst)
}

/// An armed [`TestLedger`] switch.
fn armed() -> AtomicBool {
    AtomicBool::new(true)
}

#[async_trait]
impl BudgetLedger for TestLedger {
    async fn open(&self, grant_id: &str, limit: u64) -> Result<Opened, TenancyError> {
        if fires(&self.fail_open) {
            return Err(TenancyError::Unavailable);
        }
        let opened = self.inner.open(grant_id, limit).await;
        self.after_write().await;
        opened
    }

    async fn charge(&self, grant_id: &str, cost: u64) -> Result<BudgetState, BudgetError> {
        self.inner.charge(grant_id, cost).await
    }

    async fn top_up(&self, grant_id: &str, additional: u64) -> Result<ToppedUp, BudgetError> {
        if fires(&self.fail_top_up) {
            return Err(BudgetError::Unavailable);
        }
        let topped = self.inner.top_up(grant_id, additional).await;
        self.after_write().await;
        topped
    }

    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<ToppedUp, BudgetError> {
        if fires(&self.fail_top_up_once) {
            return Err(BudgetError::Unavailable);
        }
        let topped = self.inner.top_up_once(grant_id, key, additional).await;
        self.after_write().await;
        topped
    }

    async fn state(&self, grant_id: &str) -> Result<Option<BudgetState>, TenancyError> {
        self.inner.state(grant_id).await
    }
}

/// The in-memory grant registry with one-shot switches, as on
/// [`TestLedger`]: `fail_reactivation` fails the next re-activation
/// (`reactivate_if`, or `create`), `fail_create_unless_revoked` the next
/// call of that method and `fail_revoke_all` the next `revoke_all`, each
/// before it changes anything, as an outage of the registry's store
/// (`TenancyError::Unavailable`, which the API answers with 502), and
/// `yield_after_check` yields after `create_unless_revoked` answers, so a
/// concurrent request runs before this one acts on that answer.
#[derive(Default)]
struct TestRegistry {
    inner: InMemoryGrantRegistry,
    fail_reactivation: AtomicBool,
    fail_create_unless_revoked: AtomicBool,
    fail_revoke_all: AtomicBool,
    yield_after_check: AtomicBool,
}

#[async_trait]
impl GrantRegistry for TestRegistry {
    async fn create(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<DatasetGrant, TenancyError> {
        if fires(&self.fail_reactivation) {
            return Err(TenancyError::Unavailable);
        }
        self.inner.create(steward, researcher, connector).await
    }

    async fn create_unless_revoked(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<GrantOutcome, TenancyError> {
        if fires(&self.fail_create_unless_revoked) {
            return Err(TenancyError::Unavailable);
        }
        let outcome = self
            .inner
            .create_unless_revoked(steward, researcher, connector)
            .await;
        if fires(&self.yield_after_check) {
            tokio::task::yield_now().await;
        }
        outcome
    }

    async fn reactivate_if(
        &self,
        steward: TenantId,
        grant_id: &str,
        expected: u64,
    ) -> Result<Option<Reactivation>, TenancyError> {
        if fires(&self.fail_reactivation) {
            return Err(TenancyError::Unavailable);
        }
        self.inner.reactivate_if(steward, grant_id, expected).await
    }

    async fn find(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.find(steward, researcher, connector).await
    }

    async fn get(&self, grant_id: &str) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.get(grant_id).await
    }

    async fn find_active(
        &self,
        researcher: TenantId,
        steward: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.find_active(researcher, steward, connector).await
    }

    async fn revoke(
        &self,
        steward: TenantId,
        grant_id: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.revoke(steward, grant_id).await
    }

    async fn revoke_all(
        &self,
        steward: TenantId,
        connector: &str,
    ) -> Result<Vec<DatasetGrant>, TenancyError> {
        if fires(&self.fail_revoke_all) {
            return Err(TenancyError::Unavailable);
        }
        self.inner.revoke_all(steward, connector).await
    }

    async fn list_for(&self, tenant: TenantId) -> Result<Vec<DatasetGrant>, TenancyError> {
        self.inner.list_for(tenant).await
    }
}

/// The in-memory grant registry, except that `create_unless_revoked`, which
/// an approval retry and a direct grant call, first revokes the grant it is
/// about to check: a revoke that lands after the retry starts and before its grant
/// step, made deterministic instead of racing two tasks.
#[derive(Default)]
struct RevokeDuringRetry {
    inner: InMemoryGrantRegistry,
}

#[async_trait]
impl GrantRegistry for RevokeDuringRetry {
    async fn create(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<DatasetGrant, TenancyError> {
        self.inner.create(steward, researcher, connector).await
    }

    async fn create_unless_revoked(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<GrantOutcome, TenancyError> {
        // The steward's revoke lands here: the retry has started, and its
        // grant step has not run yet.
        let active = self
            .inner
            .find_active(researcher, steward, connector)
            .await?;
        if let Some(grant) = active {
            self.inner.revoke(steward, &grant.grant_id).await?;
        }
        self.inner
            .create_unless_revoked(steward, researcher, connector)
            .await
    }

    async fn reactivate_if(
        &self,
        steward: TenantId,
        grant_id: &str,
        expected: u64,
    ) -> Result<Option<Reactivation>, TenancyError> {
        self.inner.reactivate_if(steward, grant_id, expected).await
    }

    async fn find(
        &self,
        steward: TenantId,
        researcher: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.find(steward, researcher, connector).await
    }

    async fn get(&self, grant_id: &str) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.get(grant_id).await
    }

    async fn find_active(
        &self,
        researcher: TenantId,
        steward: TenantId,
        connector: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.find_active(researcher, steward, connector).await
    }

    async fn revoke(
        &self,
        steward: TenantId,
        grant_id: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        self.inner.revoke(steward, grant_id).await
    }

    async fn revoke_all(
        &self,
        steward: TenantId,
        connector: &str,
    ) -> Result<Vec<DatasetGrant>, TenancyError> {
        self.inner.revoke_all(steward, connector).await
    }

    async fn list_for(&self, tenant: TenantId) -> Result<Vec<DatasetGrant>, TenancyError> {
        self.inner.list_for(tenant).await
    }
}

/// As [`research_app`], with `stores` in place of the in-memory research
/// stores, so a test can make one registry call fail or revoke a grant
/// partway through a retry.
async fn research_app_with_stores(
    steward: TenantId,
    steward_keypair: TenantKeypair,
    stores: ResearchStores,
) -> Router {
    common::research_app_with_stores(SECRET, steward, steward_keypair, stores).await
}

const PUBLISH_BODY: &str = r#"{
    "connector": "health",
    "title": "De-identified respiratory cohort extracts",
    "license_fee_cents": 120000,
    "compute_rate_cents": 40,
    "grant_budget": 25
}"#;

/// Publishes the steward's `health` listing (25 query units on approval)
/// and files a request for it as `researcher`. Returns the request id.
async fn pending_request(app: &Router, steward: TenantId, researcher: TenantId) -> String {
    let listing_id = publish(app, steward).await;
    request_listing(app, &listing_id, researcher).await
}

/// Publishes the steward's `health` listing; returns its id.
async fn publish(app: &Router, steward: TenantId) -> String {
    let (status, listing) = post(app, "/api/v1/catalog", &token_for(steward), PUBLISH_BODY).await;
    assert_eq!(status, StatusCode::OK, "publish: {listing}");
    listing["listing_id"].as_str().expect("id").to_owned()
}

/// Files `researcher`'s request for `listing_id`; returns the request id.
async fn request_listing(app: &Router, listing_id: &str, researcher: TenantId) -> String {
    let (status, request) = post(
        app,
        &format!("/api/v1/catalog/{listing_id}/request"),
        &token_for(researcher),
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "request: {request}");
    request["request_id"].as_str().expect("id").to_owned()
}

/// The researcher's aggregate query over the steward's `health` dataset.
async fn research_query(
    app: &Router,
    researcher: TenantId,
    steward: TenantId,
) -> (StatusCode, serde_json::Value) {
    post(
        app,
        "/api/v1/research/query",
        &token_for(researcher),
        &format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{AGG_SQL}"}}"#),
    )
    .await
}

#[tokio::test]
async fn approval_retried_after_a_budget_failure_converges() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up_once: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    // `create` succeeds and `top_up_once` fails: the request is Approved and
    // the grant exists, but with no budget entry it serves no queries.
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (_, inbox) = call(&app, "GET", "/api/v1/research/requests", &stoken, None).await;
    assert_eq!(inbox["requests"][0]["status"], "approved");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // The steward's retry re-runs the grant and budget steps and converges.
    let (status, resolved) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "retry: {resolved}");
    assert_eq!(resolved["request"]["status"], "approved");
    assert_eq!(resolved["grant"]["revoked"], false);
    assert_eq!(resolved["grant"]["budget"]["limit"], 25);
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(body["budget_remaining"], 24);
}

#[tokio::test]
async fn deny_after_a_failed_approval_is_refused() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        grants: Arc::new(TestRegistry {
            fail_create_unless_revoked: armed(),
            ..TestRegistry::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let uri = |action: &str| format!("/api/v1/research/requests/{request_id}/{action}");

    // Minting the grant fails: the request is Approved and no grant exists.
    let (status, _) = post(&app, &uri("approve"), &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // An Approved request cannot be denied. No grant is active, so the
    // researcher stays locked out.
    let (status, _) = post(&app, &uri("deny"), &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    assert!(
        grants["grants"].as_array().expect("grants").is_empty(),
        "grants: {grants}"
    );
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The steward's retry mints the grant.
    let (status, resolved) = post(&app, &uri("approve"), &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "retry: {resolved}");
    assert_eq!(resolved["grant"]["revoked"], false);
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn approval_retry_by_a_non_steward_is_404() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let outsider = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::OK);

    // Approved now: only the request's steward can retry. The researcher,
    // any other tenant and an unknown id all get the same 404.
    for who in [researcher, outsider] {
        let (status, _) = post(&app, &approve, &token_for(who), "{}").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let unknown_id = TenantId::generate();
    let unknown = format!("/api/v1/research/requests/{unknown_id}/approve");
    let (status, _) = post(&app, &unknown, &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The steward's own retry is idempotent.
    let (status, _) = post(&app, &approve, &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn approval_retry_after_a_revoke_is_refused() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    // The steward approves and the researcher has access. Then the steward
    // revokes the grant the approval minted.
    let (status, resolved) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "approve: {resolved}");
    let grant_id = resolved["grant"]["grant_id"].as_str().expect("grant id");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK);
    revoke(&app, steward, grant_id).await;

    // The old approval arrives again (a retry, a double-click or a stale
    // tab). It is refused, and access stays revoked.
    let (status, body) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "stale approve: {body}");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    assert_eq!(
        grants["grants"][0]["grant_id"], grant_id,
        "grants: {grants}"
    );
    assert_eq!(grants["grants"][0]["revoked"], true, "grants: {grants}");

    // An explicit re-grant still restores access by re-activating the same
    // grant.
    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &stoken,
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "re-grant: {grant}");
    assert_eq!(grant["grant_id"], grant_id);
    assert_eq!(grant["revoked"], false);
    // It names no budget, so the grant keeps the approval's 25.
    assert_eq!(grant["budget"]["limit"], 25, "{grant}");
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
}

#[tokio::test]
async fn half_finished_approval_retry_after_a_revoke_is_refused() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up_once: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    // `create` succeeds and `top_up_once` fails: the request is Approved and
    // the grant exists without a budget. The steward revokes it instead of
    // retrying.
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    let grant_id = grants["grants"][0]["grant_id"].as_str().expect("grant id");
    revoke(&app, steward, grant_id).await;

    // A late retry must not re-activate the revoked grant.
    let (status, body) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "late retry: {body}");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn approval_retry_racing_a_revoke_is_refused() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        grants: Arc::new(RevokeDuringRetry::default()),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    // The first approval mints the grant; no grant existed, so the wrapper
    // revoked nothing, and the researcher has access.
    let (status, resolved) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "approve: {resolved}");
    let grant_id = resolved["grant"]["grant_id"].as_str().expect("grant id");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK);

    // A retry starts, and the steward's revoke lands before its grant step.
    // The retry is refused, and the revoke stands.
    let (status, body) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "racing retry: {body}");
    let (_, listed) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    let grants = listed["grants"].as_array().expect("grants");
    assert_eq!(grants.len(), 1, "grants: {listed}");
    assert_eq!(grants[0]["grant_id"], grant_id, "grants: {listed}");
    assert_eq!(grants[0]["revoked"], true, "grants: {listed}");
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn approval_retry_with_a_different_budget_is_refused() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    // The steward approves with 10 query units instead of the listing's 25.
    let (status, resolved) = post(&app, &approve, &stoken, r#"{"query_budget":10}"#).await;
    assert_eq!(status, StatusCode::OK, "approve: {resolved}");
    assert_eq!(resolved["request"]["approved_budget"], 10);
    assert_eq!(resolved["grant"]["budget"]["limit"], 10);
    let grant_id = resolved["grant"]["grant_id"].as_str().expect("grant id");

    // A retry cannot change the approved budget, and the budget is unchanged.
    let (status, body) = post(&app, &approve, &stoken, r#"{"query_budget":50}"#).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "retry: {body}");
    let budget = budget_of(&app, steward, grant_id).await;
    assert_eq!(budget["limit"], 10, "budget: {budget}");

    // A retry that repeats the approved budget, or leaves it out, converges.
    for retry_body in [r#"{"query_budget":10}"#, "{}"] {
        let (status, resolved) = post(&app, &approve, &stoken, retry_body).await;
        assert_eq!(status, StatusCode::OK, "retry {retry_body}: {resolved}");
        assert_eq!(resolved["grant"]["budget"]["limit"], 10);
    }
}

#[tokio::test]
async fn approval_retry_after_a_budget_failure_keeps_the_approved_budget() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up_once: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");

    // The approval asks for 10 query units and fails before its budget is added.
    let (status, _) = post(&app, &approve, &stoken, r#"{"query_budget":10}"#).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // A retry with no body opens the approved 10, not the listing's 25.
    let (status, resolved) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "retry: {resolved}");
    assert_eq!(resolved["grant"]["budget"]["limit"], 10);
}

#[tokio::test]
async fn approving_a_denied_request_is_404() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
    )
    .await;
    let request_id = pending_request(&app, steward, researcher).await;
    let uri = |action: &str| format!("/api/v1/research/requests/{request_id}/{action}");

    let (status, _) = post(&app, &uri("deny"), &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::OK);

    // Denied is terminal: the approval finds nothing to act on and mints
    // nothing.
    let (status, _) = post(&app, &uri("approve"), &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn follow_up_approval_adds_its_budget_to_the_grant() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    let listing_id = publish(&app, steward).await;

    // The first request is approved with 2 query units, and both are spent.
    let first = request_listing(&app, &listing_id, researcher).await;
    let approve = |id: &str| format!("/api/v1/research/requests/{id}/approve");
    let (status, _) = post(&app, &approve(&first), &stoken, r#"{"query_budget":2}"#).await;
    assert_eq!(status, StatusCode::OK);
    for _ in 0..2 {
        assert_eq!(
            research_query(&app, researcher, steward).await.0,
            StatusCode::OK
        );
    }
    assert_eq!(
        research_query(&app, researcher, steward).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // A follow-up request approved with 3 units adds them to what is spent.
    let follow_up = request_listing(&app, &listing_id, researcher).await;
    assert_ne!(follow_up, first);
    let (status, resolved) =
        post(&app, &approve(&follow_up), &stoken, r#"{"query_budget":3}"#).await;
    assert_eq!(status, StatusCode::OK, "follow-up: {resolved}");
    assert_eq!(resolved["grant"]["budget"]["limit"], 5);
    assert_eq!(resolved["grant"]["budget"]["spent"], 2);
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert_eq!(body["budget_remaining"], 2);

    // Retrying the follow-up approval adds nothing more.
    let (status, again) = post(&app, &approve(&follow_up), &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "retry: {again}");
    assert_eq!(again["grant"]["budget"]["limit"], 5);
}

#[tokio::test]
async fn approving_a_request_for_an_unpublished_listing_is_404() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    let stoken = token_for(steward);
    let listing_id = publish(&app, steward).await;
    let request_id = request_listing(&app, &listing_id, researcher).await;

    let (status, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/catalog/{listing_id}"),
        &stoken,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Approval is refused and mints nothing; the steward can still deny.
    let uri = |action: &str| format!("/api/v1/research/requests/{request_id}/{action}");
    let (status, _) = post(&app, &uri("approve"), &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        capture
            .events()
            .iter()
            .any(|e| e.audit_kind == "research.catalog"
                && e.outcome == "denied"
                && e.detail == format!(
                    "approve refused request={request_id} researcher={researcher} reason=unpublished"
                )),
        "{:?}",
        capture.events()
    );
    assert_eq!(
        research_query(&app, researcher, steward).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _) = post(&app, &uri("deny"), &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn stale_approval_retry_after_a_revoke_and_regrant_adds_nothing() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(TestLedger {
            fail_top_up_once: armed(),
            ..TestLedger::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let listing_id = publish(&app, steward).await;
    let approve = |id: &str| format!("/api/v1/research/requests/{id}/approve");

    // Approval A (7 units) mints the grant and fails before funding it.
    let a = request_listing(&app, &listing_id, researcher).await;
    let (status, _) = post(&app, &approve(&a), &stoken, r#"{"query_budget":7}"#).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // The steward revokes instead of retrying, then approves request B.
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &stoken, None).await;
    let grant_id = grants["grants"][0]["grant_id"]
        .as_str()
        .expect("grant id")
        .to_owned();
    let (status, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/grants/{grant_id}"),
        &stoken,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let b = request_listing(&app, &listing_id, researcher).await;
    let (status, resolved) = post(&app, &approve(&b), &stoken, r#"{"query_budget":2}"#).await;
    assert_eq!(status, StatusCode::OK, "approve B: {resolved}");
    assert_eq!(resolved["grant"]["budget"]["limit"], 2);

    // A stale retry of A predates the revoke: refused, and adds nothing.
    let (status, _) = post(&app, &approve(&a), &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let budget = budget_of(&app, steward, &grant_id).await;
    assert_eq!(budget["limit"], 2, "{budget}");
    assert_event(
        &capture,
        "research.catalog",
        "denied",
        &format!("approve refused request={a} grant={grant_id} retry=true reason=revoked_since"),
    );
}

// ── Dataset deletion (P42) ──

/// `DELETE /api/v1/datasets/{dataset}` as `tenant`.
async fn delete_dataset(
    app: &Router,
    tenant: TenantId,
    dataset: &str,
) -> (StatusCode, serde_json::Value) {
    let uri = format!("/api/v1/datasets/{dataset}");
    call(app, "DELETE", &uri, &token_for(tenant), None).await
}

/// What a deletion that withdrew and deleted these reports.
fn deleted(
    listings: usize,
    requests: usize,
    grants: usize,
    manifests: usize,
    objects: usize,
) -> serde_json::Value {
    serde_json::json!({
        "dataset": "health",
        "listings_withdrawn": listings,
        "requests_denied": requests,
        "grants_revoked": grants,
        "manifests_deleted": manifests,
        "objects_deleted": objects,
    })
}

/// The steward's dataset listing: the datasets it holds, by id, and its
/// unfinished deletions.
async fn stored_datasets(app: &Router, steward: TenantId) -> (Vec<String>, serde_json::Value) {
    let (status, listing) = call(app, "GET", "/api/v1/datasets", &token_for(steward), None).await;
    assert_eq!(status, StatusCode::OK, "listing: {listing}");
    let held = listing["datasets"]
        .as_array()
        .expect("datasets")
        .iter()
        .map(|d| d["dataset"].as_str().expect("id").to_owned())
        .collect();
    (held, listing["unfinished_deletions"].clone())
}

/// `researcher`'s query on `steward`'s `health` gets exactly the refusal of
/// a query on a dataset that never existed.
async fn assert_refused_as_unknown(app: &Router, researcher: TenantId, steward: TenantId) {
    let steward = steward.to_string();
    let refused = raw_research_query(app, researcher, &steward, "health").await;
    let unknown = raw_research_query(app, researcher, &steward, "billing").await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.2);
    assert_eq!(refused, unknown);
}

/// Every object stored under the steward's `health` dataset.
async fn stored_under_health(vault: &dyn VaultStore, steward: TenantId) -> Vec<String> {
    let slug = ConnectorSlug::new("health").expect("slug");
    vault
        .list(&TenantPaths::connector_prefix(steward, &slug))
        .await
        .expect("list")
        .iter()
        .map(|path| path.to_string())
        .collect()
}

/// Deleting a dataset withdraws its listing, denies the requests pending on
/// it and revokes every grant on it, a revoked one again, before deleting
/// its snapshot; its budget entries are kept, and a re-grant is refused, as
/// a publish is; and a repeat, which finds nothing left to delete, answers
/// 200 again.
#[tokio::test]
async fn deleting_a_dataset_withdraws_every_access_and_deletes_its_snapshot() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let (granted, pending, revoked) = (
        TenantId::generate(),
        TenantId::generate(),
        TenantId::generate(),
    );
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        vault.clone(),
        ResearchStores::in_memory(),
        dev_attestation(),
    )
    .await;
    let listing_id = publish(&app, steward).await;
    let request_id = request_listing(&app, &listing_id, pending).await;
    let grant_id = grant_health(&app, steward, granted).await;
    grant_and_revoke(&app, steward, revoked, 10).await;
    let (status, body) = research_query(&app, granted, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    assert!(!stored_under_health(&*vault, steward).await.is_empty());

    let (status, body) = delete_dataset(&app, steward, "health").await;
    assert_eq!(status, StatusCode::OK, "delete: {body}");
    assert_eq!(body, deleted(1, 1, 2, 1, 2));
    assert!(stored_under_health(&*vault, steward).await.is_empty());

    // The listing is withdrawn, and the pending request denied: approving
    // it now is refused.
    let (_, catalog) = call(&app, "GET", "/api/v1/catalog", &token_for(pending), None).await;
    assert_eq!(catalog["listings"], serde_json::json!([]), "{catalog}");
    let (_, requests) = call(
        &app,
        "GET",
        "/api/v1/research/requests",
        &token_for(pending),
        None,
    )
    .await;
    assert_eq!(requests["requests"][0]["request_id"], request_id.as_str());
    assert_eq!(requests["requests"][0]["status"], "denied", "{requests}");
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Every grant on it is revoked, and the steward no longer holds it.
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &token_for(steward), None).await;
    let grants = grants["grants"].as_array().expect("grants");
    assert_eq!(grants.len(), 2);
    assert!(grants.iter().all(|g| g["revoked"] == true), "{grants:?}");
    assert_eq!(
        stored_datasets(&app, steward).await,
        (Vec::new(), serde_json::json!([]))
    );
    let (status, _) = post(&app, "/api/v1/catalog", &token_for(steward), PUBLISH_BODY).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a deleted dataset is not held"
    );

    // The spent unit stays spent, and a re-grant is refused and changes
    // nothing.
    assert_eq!(budget_of(&app, steward, &grant_id).await["spent"], 1);
    assert_refused_as_unknown(&app, granted, steward).await;
    let (status, refused) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &grant_body(granted, 5),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "re-grant: {refused}");
    assert_event(
        &capture,
        "tenant.provisioned",
        "denied",
        &format!("grant refused researcher={granted} connector=health reason=dataset_deleted"),
    );
    let budget = budget_of(&app, steward, &grant_id).await;
    assert_eq!(budget["limit"], 100, "{budget}");
    assert_eq!(budget["spent"], 1, "{budget}");
    let (_, grants) = call(&app, "GET", "/api/v1/grants", &token_for(steward), None).await;
    assert!(
        grants["grants"]
            .as_array()
            .expect("grants")
            .iter()
            .all(|g| g["revoked"] == true),
        "{grants}"
    );
    assert_refused_as_unknown(&app, granted, steward).await;

    // A repeat revokes both grants again and finds nothing to delete.
    let (status, body) = delete_dataset(&app, steward, "health").await;
    assert_eq!(status, StatusCode::OK, "repeat: {body}");
    assert_eq!(body, deleted(0, 0, 2, 0, 0));
    assert_refused_as_unknown(&app, granted, steward).await;
}

/// `DELETE` names a dataset of the caller's own tenant: another tenant's
/// dataset of that name is one the caller does not hold, so the 404 is
/// byte for byte the one for a dataset no one holds, and nothing of the
/// steward's changes.
#[tokio::test]
async fn deleting_another_tenants_dataset_gets_the_same_404_as_an_unknown_one() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let outsider = TenantId::generate();
    let app = research_app(steward, TenantKeypair::generate(EnvelopeSuite::CURRENT)).await;
    grant_health(&app, steward, researcher).await;

    let foreign = raw_call(
        &app,
        "DELETE",
        "/api/v1/datasets/health",
        &token_for(outsider),
        "",
    )
    .await;
    let unknown = raw_call(
        &app,
        "DELETE",
        "/api/v1/datasets/billing",
        &token_for(steward),
        "",
    )
    .await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND, "{}", foreign.2);
    assert_eq!(foreign, unknown);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&foreign.2).expect("json"),
        serde_json::json!({ "error": "not found", "code": "not_found" })
    );

    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the steward's dataset is untouched: {body}"
    );
    assert_eq!(stored_datasets(&app, steward).await.0, ["health"]);
}

/// The development attestation, except that the first query to attest
/// once armed has the steward delete its `health` dataset first: a
/// deletion that lands while a research query is past its grant check and
/// before its charge.
struct DeleteWhileAttesting {
    inner: DevAttestation,
    deletion: std::sync::OnceLock<(Router, TenantId)>,
    armed: AtomicBool,
}

#[async_trait]
impl AttestationProvider for DeleteWhileAttesting {
    async fn produce_evidence(
        &self,
        nonce: &[u8],
    ) -> Result<platform_enclave::AttestationEvidence, platform_enclave::EnclaveError> {
        if fires(&self.armed)
            && let Some((app, steward)) = self.deletion.get()
        {
            let (status, body) = delete_dataset(app, *steward, "health").await;
            assert_eq!(status, StatusCode::OK, "delete: {body}");
        }
        self.inner.produce_evidence(nonce).await
    }

    fn verify_evidence(
        &self,
        evidence: &platform_enclave::AttestationEvidence,
        nonce: &[u8],
    ) -> Result<(), platform_enclave::EnclaveError> {
        self.inner.verify_evidence(evidence, nonce)
    }
}

/// A research query in flight when its dataset is deleted, before its
/// charge, gets the refusal of an unknown dataset and is not charged:
/// never the empty result of a dataset with nothing committed.
#[tokio::test]
async fn a_research_query_in_flight_before_its_charge_is_refused_as_an_unknown_dataset() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let hook = Arc::new(DeleteWhileAttesting {
        inner: DevAttestation::allow_insecure_dev(),
        deletion: std::sync::OnceLock::new(),
        armed: AtomicBool::new(false),
    });
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        Arc::new(ObjectStoreVault::new_in_memory()),
        ResearchStores::in_memory(),
        hook.clone(),
    )
    .await;
    hook.deletion
        .set((app.clone(), steward))
        .unwrap_or_else(|_| panic!("set once"));
    let grant_id = grant_health(&app, steward, researcher).await;

    hook.armed.store(true, Ordering::SeqCst);
    let in_flight = raw_research_query(&app, researcher, &steward.to_string(), "health").await;
    assert!(
        !hook.armed.load(Ordering::SeqCst),
        "the deletion ran mid-query"
    );
    let unknown = raw_research_query(&app, researcher, &steward.to_string(), "billing").await;
    assert_eq!(in_flight.0, StatusCode::FORBIDDEN, "{}", in_flight.2);
    assert_eq!(in_flight, unknown);
    assert_eq!(budget_of(&app, steward, &grant_id).await["spent"], 0);
}

/// The in-memory ledger, except that the first charge once armed is
/// followed at once by the steward deleting its `health` dataset: a
/// deletion that lands after a research query's charge and before it reads
/// the dataset.
struct DeleteAfterCharge {
    inner: InMemoryBudgetLedger,
    deletion: std::sync::OnceLock<(Router, TenantId)>,
    armed: AtomicBool,
}

#[async_trait]
impl BudgetLedger for DeleteAfterCharge {
    async fn open(&self, grant_id: &str, limit: u64) -> Result<Opened, TenancyError> {
        self.inner.open(grant_id, limit).await
    }
    async fn charge(&self, grant_id: &str, cost: u64) -> Result<BudgetState, BudgetError> {
        let charged = self.inner.charge(grant_id, cost).await;
        if fires(&self.armed)
            && let Some((app, steward)) = self.deletion.get()
        {
            let (status, body) = delete_dataset(app, *steward, "health").await;
            assert_eq!(status, StatusCode::OK, "delete: {body}");
        }
        charged
    }
    async fn top_up(&self, grant_id: &str, additional: u64) -> Result<ToppedUp, BudgetError> {
        self.inner.top_up(grant_id, additional).await
    }
    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<ToppedUp, BudgetError> {
        self.inner.top_up_once(grant_id, key, additional).await
    }
    async fn state(&self, grant_id: &str) -> Result<Option<BudgetState>, TenancyError> {
        self.inner.state(grant_id).await
    }
}

/// A research query already charged when its dataset is deleted fails
/// closed (502) once it resolves the snapshot it would read: never the
/// empty result of a dataset with nothing committed, and never rows. The
/// charge stands, as for any failure after it.
#[tokio::test]
async fn a_charged_research_query_in_flight_fails_closed_when_its_dataset_is_deleted() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let ledger = Arc::new(DeleteAfterCharge {
        inner: InMemoryBudgetLedger::default(),
        deletion: std::sync::OnceLock::new(),
        armed: AtomicBool::new(false),
    });
    let stores = ResearchStores {
        budgets: ledger.clone(),
        ..ResearchStores::in_memory()
    };
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        Arc::new(ObjectStoreVault::new_in_memory()),
        stores,
        dev_attestation(),
    )
    .await;
    ledger
        .deletion
        .set((app.clone(), steward))
        .unwrap_or_else(|_| panic!("set once"));
    let grant_id = grant_health(&app, steward, researcher).await;

    ledger.armed.store(true, Ordering::SeqCst);
    let (status, body) = research_query(&app, researcher, steward).await;
    assert!(
        !ledger.armed.load(Ordering::SeqCst),
        "the deletion ran mid-query"
    );
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(
        body,
        serde_json::json!({ "error": "storage backend error", "code": "backend" })
    );
    assert_eq!(budget_of(&app, steward, &grant_id).await["spent"], 1);
    // Afterwards, the refusal of an unknown dataset.
    assert_refused_as_unknown(&app, researcher, steward).await;
}

/// An in-memory vault whose deletes fail, as an outage, once `allowed` of
/// them have succeeded.
struct DeletesFailAfter {
    inner: ObjectStoreVault,
    allowed: std::sync::Mutex<usize>,
}

impl DeletesFailAfter {
    fn allow(&self, deletes: usize) {
        *self.allowed.lock().expect("allowed") = deletes;
    }

    /// Spends one allowed delete, or fails as an outage when none is left.
    fn spend(&self) -> Result<(), StorageError> {
        let mut allowed = self.allowed.lock().expect("allowed");
        *allowed = allowed.checked_sub(1).ok_or_else(common::outage)?;
        Ok(())
    }
}

#[async_trait]
impl VaultStore for DeletesFailAfter {
    async fn put(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put(path, bytes).await
    }
    async fn put_if_absent(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put_if_absent(path, bytes).await
    }
    async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
        self.inner.get(path).await
    }
    async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
        self.spend()?;
        self.inner.delete(path).await
    }
    async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
        self.inner.list(prefix).await
    }
    async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
        self.inner.list_entries(prefix).await
    }
    async fn usage(&self, prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
        self.inner.usage(prefix).await
    }
}

/// A deletion that a storage failure stops partway stays recorded: the
/// dataset is never readable, whatever is left of it, and a grant after
/// the failure is refused; the steward's listing shows it as unfinished;
/// and the same request finishes it.
#[tokio::test]
async fn a_deletion_stopped_by_a_storage_failure_is_never_readable_and_a_repeat_finishes_it() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let vault = Arc::new(DeletesFailAfter {
        inner: ObjectStoreVault::new_in_memory(),
        allowed: std::sync::Mutex::new(usize::MAX),
    });
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        vault.clone(),
        ResearchStores::in_memory(),
        dev_attestation(),
    )
    .await;
    grant_health(&app, steward, researcher).await;
    let (status, body) = research_query(&app, researcher, steward).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");

    // The first delete fails, then the one after the manifest's.
    for (allowed, left) in [(0, 3), (1, 2)] {
        vault.allow(allowed);
        let (status, body) = delete_dataset(&app, steward, "health").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["code"], "storage_unavailable");
        assert_eq!(stored_under_health(&*vault, steward).await.len(), left);
        assert_eq!(
            stored_datasets(&app, steward).await,
            (Vec::new(), serde_json::json!(["health"])),
            "listed as unfinished after {allowed} deletes"
        );
        // Not readable, and not granted again.
        assert_refused_as_unknown(&app, researcher, steward).await;
        let (status, _) = post(
            &app,
            "/api/v1/grants",
            &token_for(steward),
            &grant_body(researcher, 1),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_refused_as_unknown(&app, researcher, steward).await;
    }

    vault.allow(usize::MAX);
    let (status, body) = delete_dataset(&app, steward, "health").await;
    assert_eq!(status, StatusCode::OK, "repeat: {body}");
    assert_eq!(body, deleted(0, 0, 1, 0, 2));
    assert!(stored_under_health(&*vault, steward).await.is_empty());
    assert_eq!(
        stored_datasets(&app, steward).await,
        (Vec::new(), serde_json::json!([]))
    );
    assert_refused_as_unknown(&app, researcher, steward).await;
}

/// A deletion that a registry failure stops before every grant is revoked
/// leaves a grant active, which still reads nothing, and the same request
/// finishes it.
#[tokio::test]
async fn a_deletion_stopped_before_its_revokes_is_never_readable_and_a_repeat_finishes_it() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let grants = Arc::new(TestRegistry {
        fail_revoke_all: armed(),
        ..TestRegistry::default()
    });
    let stores = ResearchStores {
        grants: grants.clone(),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    publish(&app, steward).await;
    grant_health(&app, steward, researcher).await;

    let (status, body) = delete_dataset(&app, steward, "health").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["code"], "backend");
    let (_, listed) = call(&app, "GET", "/api/v1/grants", &token_for(steward), None).await;
    assert_eq!(listed["grants"][0]["revoked"], false, "the revoke failed");
    assert_refused_as_unknown(&app, researcher, steward).await;

    let (status, body) = delete_dataset(&app, steward, "health").await;
    assert_eq!(status, StatusCode::OK, "repeat: {body}");
    // The listing went before the revokes failed; the repeat revokes and
    // deletes.
    assert_eq!(body, deleted(0, 0, 1, 1, 2));
    assert_refused_as_unknown(&app, researcher, steward).await;
}

/// An approval whose first attempt failed before it minted a grant, retried
/// after the dataset was deleted, is refused and mints none: the deletion
/// found no grant to revoke.
#[tokio::test]
async fn an_approval_retry_after_its_dataset_is_deleted_mints_no_grant() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        grants: Arc::new(TestRegistry {
            fail_create_unless_revoked: armed(),
            ..TestRegistry::default()
        }),
        ..ResearchStores::in_memory()
    };
    let app = research_app_with_stores(
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let request_id = pending_request(&app, steward, researcher).await;
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "no grant was minted");

    let (status, body) = delete_dataset(&app, steward, "health").await;
    assert_eq!(status, StatusCode::OK, "delete: {body}");
    assert_eq!(body, deleted(1, 0, 0, 1, 2));
    let (status, _) = post(&app, &approve, &token_for(steward), "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_event(
        &capture,
        "research.catalog",
        "denied",
        &format!(
            "approve refused request={request_id} researcher={researcher} reason=dataset_deleted"
        ),
    );
    let (_, listed) = call(&app, "GET", "/api/v1/grants", &token_for(steward), None).await;
    assert_eq!(listed["grants"], serde_json::json!([]), "{listed}");
}

/// An in-memory vault, except that the next `get` once armed is followed at
/// once by the steward recording the deletion of its `health` dataset: a
/// deletion, on another instance, that lands right after a publish or a
/// grant path read the marker, and whose withdrawal ran before that path
/// wrote, so it unpublished and revoked nothing of it.
struct DeleteAfterNextGet {
    inner: ObjectStoreVault,
    steward: TenantId,
    armed: AtomicBool,
}

#[async_trait]
impl VaultStore for DeleteAfterNextGet {
    async fn put(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put(path, bytes).await
    }
    async fn put_if_absent(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put_if_absent(path, bytes).await
    }
    async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
        let got = self.inner.get(path).await;
        if fires(&self.armed) {
            let slug = ConnectorSlug::new("health").expect("slug");
            platform_connectors::snapshot::record_deletion(&self.inner, self.steward, &slug)
                .await
                .expect("recorded");
        }
        got
    }
    async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
        self.inner.delete(path).await
    }
    async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
        self.inner.list(prefix).await
    }
    async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
        self.inner.list_entries(prefix).await
    }
    async fn usage(&self, prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
        self.inner.usage(prefix).await
    }
}

/// The research app over a [`DeleteAfterNextGet`] vault holding the
/// steward's `health` dataset, with `grants` as its grant registry.
async fn app_deleting_after_next_get(
    steward: TenantId,
    grants: Arc<TestRegistry>,
) -> (Router, Arc<DeleteAfterNextGet>) {
    let vault = Arc::new(DeleteAfterNextGet {
        inner: ObjectStoreVault::new_in_memory(),
        steward,
        armed: AtomicBool::new(false),
    });
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        vault.clone(),
        ResearchStores {
            grants,
            ..ResearchStores::in_memory()
        },
        dev_attestation(),
    )
    .await;
    (app, vault)
}

/// Runs `path` with the [`DeleteAfterNextGet`] hook armed, and checks that
/// the deletion landed during it.
async fn overtaken_by_a_deletion<T>(
    vault: &DeleteAfterNextGet,
    path: impl std::future::Future<Output = T>,
) -> T {
    vault.armed.store(true, Ordering::SeqCst);
    let answer = path.await;
    assert!(
        !vault.armed.load(Ordering::SeqCst),
        "the deletion landed mid-path"
    );
    answer
}

/// The steward's only grant, which must be revoked, and its id.
async fn only_grant_revoked(app: &Router, steward: TenantId) -> String {
    let (_, listed) = call(app, "GET", "/api/v1/grants", &token_for(steward), None).await;
    let grants = listed["grants"].as_array().expect("grants");
    assert_eq!(grants.len(), 1, "{listed}");
    assert_eq!(grants[0]["revoked"], true, "{listed}");
    grants[0]["grant_id"].as_str().expect("id").to_owned()
}

/// A publish that a deletion on another instance overtakes, after the
/// publish read the marker and before it wrote its listing, takes the
/// listing back once it reads the marker again.
#[tokio::test]
async fn a_publish_overtaken_by_a_deletion_takes_its_listing_back() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let (app, vault) = app_deleting_after_next_get(steward, Arc::default()).await;

    let (status, body) = overtaken_by_a_deletion(
        &vault,
        post(&app, "/api/v1/catalog", &token_for(steward), PUBLISH_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (_, catalog) = call(&app, "GET", "/api/v1/catalog", &token_for(steward), None).await;
    assert_eq!(catalog["listings"], serde_json::json!([]), "{catalog}");
    let listing_id = published_listing_id(&capture);
    assert_event(
        &capture,
        "research.catalog",
        "ok",
        &format!("unpublished listing={listing_id} connector=health reason=dataset_deleted"),
    );
}

/// The id of the `health` listing a publish audited as written.
fn published_listing_id(capture: &platform_telemetry::capture::AuditCapture) -> String {
    capture
        .events()
        .iter()
        .find_map(|e| {
            e.detail
                .strip_prefix("published listing=")?
                .strip_suffix(" connector=health")
                .map(str::to_owned)
        })
        .expect("the listing was written")
}

/// An in-memory vault whose gets fail, as an outage, once `allowed` of
/// them have succeeded.
struct GetsFailAfter {
    inner: ObjectStoreVault,
    allowed: std::sync::Mutex<usize>,
}

impl GetsFailAfter {
    fn allow(&self, gets: usize) {
        *self.allowed.lock().expect("allowed") = gets;
    }
}

#[async_trait]
impl VaultStore for GetsFailAfter {
    async fn put(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put(path, bytes).await
    }
    async fn put_if_absent(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put_if_absent(path, bytes).await
    }
    async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
        {
            let mut allowed = self.allowed.lock().expect("allowed");
            *allowed = allowed.checked_sub(1).ok_or_else(common::outage)?;
        }
        self.inner.get(path).await
    }
    async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
        self.inner.delete(path).await
    }
    async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
        self.inner.list(prefix).await
    }
    async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
        self.inner.list_entries(prefix).await
    }
    async fn usage(&self, prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
        self.inner.usage(prefix).await
    }
}

/// A publish whose second read of the deletion marker fails cannot rule a
/// deletion out, so it takes its listing back (fail closed) and answers the
/// storage error; once the store is back, the publish goes through.
#[tokio::test]
async fn a_publish_that_cannot_read_the_marker_again_takes_its_listing_back() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let vault = Arc::new(GetsFailAfter {
        inner: ObjectStoreVault::new_in_memory(),
        allowed: std::sync::Mutex::new(usize::MAX),
    });
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        vault.clone(),
        ResearchStores::in_memory(),
        dev_attestation(),
    )
    .await;

    // The first read, before the write, succeeds; the second fails.
    vault.allow(1);
    let (status, body) = post(&app, "/api/v1/catalog", &token_for(steward), PUBLISH_BODY).await;
    vault.allow(usize::MAX);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "storage_unavailable");
    let (_, catalog) = call(&app, "GET", "/api/v1/catalog", &token_for(steward), None).await;
    assert_eq!(catalog["listings"], serde_json::json!([]), "{catalog}");
    let listing_id = published_listing_id(&capture);
    assert_event(
        &capture,
        "research.catalog",
        "ok",
        &format!("unpublished listing={listing_id} connector=health reason=storage"),
    );
    publish(&app, steward).await;
}

/// A direct grant that a deletion on another instance overtakes, after the
/// grant read the marker and before it minted, revokes its grant once it
/// reads the marker again, and is refused.
#[tokio::test]
async fn a_grant_overtaken_by_a_deletion_revokes_its_grant() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let (app, vault) = app_deleting_after_next_get(steward, Arc::default()).await;

    let (status, body) = overtaken_by_a_deletion(
        &vault,
        post(
            &app,
            "/api/v1/grants",
            &token_for(steward),
            &grant_body(researcher, 5),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let grant_id = only_grant_revoked(&app, steward).await;
    assert_event(
        &capture,
        "tenant.provisioned",
        "ok",
        &format!("revoked grant={grant_id} connector=health reason=dataset_deleted"),
    );
    assert_event(
        &capture,
        "tenant.provisioned",
        "denied",
        &format!("grant refused researcher={researcher} connector=health reason=dataset_deleted"),
    );
    assert_refused_as_unknown(&app, researcher, steward).await;
}

/// An approval, first or retry, that a deletion on another instance
/// overtakes after it read the marker revokes the grant it minted once it
/// reads the marker again, and is refused. The retry's first attempt failed
/// before it minted.
#[tokio::test]
async fn an_approval_overtaken_by_a_deletion_revokes_its_grant() {
    let capture = platform_telemetry::capture::AuditCapture::install();
    for retry in [false, true] {
        let steward = TenantId::generate();
        let researcher = TenantId::generate();
        let grants = Arc::new(TestRegistry {
            fail_create_unless_revoked: AtomicBool::new(retry),
            ..TestRegistry::default()
        });
        let (app, vault) = app_deleting_after_next_get(steward, grants).await;
        let request_id = pending_request(&app, steward, researcher).await;
        let approve = format!("/api/v1/research/requests/{request_id}/approve");
        if retry {
            let (status, _) = post(&app, &approve, &token_for(steward), "{}").await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "no grant was minted");
        }

        let (status, body) =
            overtaken_by_a_deletion(&vault, post(&app, &approve, &token_for(steward), "{}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "retry={retry}: {body}");
        let grant_id = only_grant_revoked(&app, steward).await;
        assert_event(
            &capture,
            "tenant.provisioned",
            "ok",
            &format!("revoked grant={grant_id} connector=health reason=dataset_deleted"),
        );
        let retry_note = if retry { " retry=true" } else { "" };
        assert_event(
            &capture,
            "research.catalog",
            "denied",
            &format!(
                "approve refused request={request_id} grant={grant_id}{retry_note} reason=dataset_deleted"
            ),
        );
    }
}

/// After a connector dataset is deleted, its sync is refused, so it never
/// restores data a query could read: the steward's own query finds nothing,
/// a re-grant is refused, and the researcher gets the refusal of an
/// unknown dataset.
#[tokio::test]
async fn a_sync_after_deletion_does_not_restore_queryable_data() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let job = SyncJob {
        tenant: steward,
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };
    let vault = common::synced_vault(steward, &keypair, 1).await;
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault.clone(),
        5,
        100,
    ));
    let service = ConnectorQueryService::new(
        vault.clone(),
        Arc::new(DevKeyProvider::new(steward, keypair)),
        dev_attestation(),
        EngineSettings {
            zk: ZkMode::Disabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    )
    .with_research(research.clone());
    let app = build_app(AppState {
        research: Some(research),
        query: Some(Arc::new(service)),
        ..common::app_state(SECRET, vault.clone())
    });
    let grant = format!(r#"{{"researcher_tenant":"{researcher}","connector":"quickbooks"}}"#);
    let count = |who: TenantId| {
        let app = app.clone();
        let body = format!(
            r#"{{"steward_tenant":"{steward}","connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}}"#
        );
        async move {
            raw_call(
                &app,
                "POST",
                "/api/v1/research/query",
                &token_for(who),
                &body,
            )
            .await
        }
    };
    let (status, _) = post(&app, "/api/v1/grants", &token_for(steward), &grant).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = count(researcher).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let uri = "/api/v1/datasets/quickbooks";
    let (status, body) = call(&app, "DELETE", uri, &token_for(steward), None).await;
    assert_eq!(status, StatusCode::OK, "delete: {body}");
    let pipeline = EnclavePipeline::new(dev_attestation(), vault.clone(), false);
    assert!(matches!(
        pipeline.run_sync(&job).await,
        Err(PipelineError::DatasetDeleted)
    ));

    let own = serde_json::json!({
        "connector": "quickbooks",
        "sql": "SELECT COUNT(*) AS n FROM quickbooks",
    });
    let (status, body) =
        common::post_query(&app, Some(&token_for(steward)), &own.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["object_count"], 0, "nothing was restored: {body}");
    let (status, _) = post(&app, "/api/v1/grants", &token_for(steward), &grant).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a re-grant is refused");
    let refused = count(researcher).await;
    let unknown = raw_research_query(&app, researcher, &steward.to_string(), "billing").await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.2);
    assert_eq!(refused, unknown);
}
