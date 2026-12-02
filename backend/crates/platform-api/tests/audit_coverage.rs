//! Audit-coverage contract: every security-relevant flow (key enrollment,
//! TEE attestation, provisioning, data access including misses and denials,
//! the research catalog, research grants and budgets, and queries refused
//! by a resource limit) emits its SECURITY_AUDIT_EVENT record.

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use bytes::Bytes;
use platform_api::admin::{ProvisioningService, default_connector_slugs};
use platform_api::query::{
    ConnectorQueryService, DevKeyProvider, EnclaveKeyProvider, ResearchRequest,
};
use platform_api::research::{ResearchService, ResearchStores};
use platform_api::{ApiError, AppState, build_app};
use platform_connectors::pipeline::{EnclavePipeline, SyncJob};
use platform_connectors::source::FixtureSource;
use platform_core::{ConnectorSlug, ObjectId, TenantId, ZkMode};
use platform_crypto::{EnvelopeSuite, SecretBytes, TenantKeypair};
use platform_enclave::simulated_token::{
    SIMULATED_IMAGE_DIGEST, SimulatedClaims, SimulatedTokenProvider, TokenSigner,
};
use platform_enclave::token::ReleasePolicy;
use platform_enclave::{AttestationProvider, DevAttestation, fresh_nonce};
use platform_storage::{ObjectStoreVault, TenantPaths, VaultStore};
use platform_telemetry::capture::AuditCapture;
use platform_tenancy::{BudgetLedger, InMemoryBudgetLedger, InMemoryTenantRegistry};
use quackxide_engine::{EngineSettings, QueryLimits};

use common::{
    RegistryOutage, app_state, assert_event, bearer, call, dev_attestation, grant_body,
    json_header, post, post_query, send, synced_vault,
};

const SECRET: &str = "audit-itest-secret";
const PADDLE_SECRET: &str = "pdl_ntfset_audit_secret";

fn sim_signer() -> &'static TokenSigner {
    static SIGNER: std::sync::OnceLock<TokenSigner> = std::sync::OnceLock::new();
    SIGNER.get_or_init(|| TokenSigner::generate("urn:audit:sim", SimulatedClaims::default()))
}

fn sim_policy() -> ReleasePolicy {
    ReleasePolicy {
        allowed_image_digests: vec![SIMULATED_IMAGE_DIGEST.into()],
    }
}

/// A simulated token provider whose tokens carry `claims`.
fn sim(claims: SimulatedClaims) -> Arc<SimulatedTokenProvider> {
    Arc::new(SimulatedTokenProvider::in_process(
        Arc::new(sim_signer().with_claims(claims)),
        sim_policy(),
    ))
}

fn token_for(tenant: TenantId) -> String {
    common::token_for(SECRET, tenant)
}

/// Full app: vault + jwt + provisioning + research access + a query
/// service with sealed QuickBooks fixture data for `tenant`, who can also
/// grant research access to it.
async fn full_app(tenant: TenantId, zk: ZkMode) -> Router {
    full_app_with_attestation(tenant, zk, dev_attestation(), false).await
}

/// As [`full_app`], with the query gate's attestation.
async fn full_app_with_attestation(
    tenant: TenantId,
    zk: ZkMode,
    attestation: Arc<dyn AttestationProvider>,
    require_attestation: bool,
) -> Router {
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let config = Arc::new(common::config_with_mor_secret(PADDLE_SECRET));
    // The configured `k` and default budget, as the binary wires them.
    let research = Arc::new(ResearchService::from_config(
        ResearchStores::in_memory(),
        vault.clone(),
        &config.research,
    ));

    let query = ConnectorQueryService::new(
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
    .with_research(research.clone());
    let provisioning = ProvisioningService::new(
        Arc::new(InMemoryTenantRegistry::new(default_connector_slugs())),
        vault.clone(),
    );

    build_app(AppState {
        config,
        research: Some(research),
        query: Some(Arc::new(query)),
        provisioning: Some(Arc::new(provisioning)),
        ..app_state(SECRET, vault)
    })
}

#[tokio::test]
async fn data_access_hits_misses_and_auth_denials_are_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let app = full_app(tenant, ZkMode::Disabled).await;
    let token = token_for(tenant);

    // Unauthenticated request → AuthDecision denied.
    let (status, _) = send(&app, "GET", "/api/v1/drive/objects", &[], Vec::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Read of a nonexistent object → DataAccess miss (probe visibility).
    let (status, _) = send(
        &app,
        "GET",
        "/api/v1/drive/objects/00000000-aaaa-4bbb-8ccc-000000000001/manifest",
        &[bearer(&token)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Successful list → DataAccess ok.
    let (status, _) = send(
        &app,
        "GET",
        "/api/v1/drive/objects",
        &[bearer(&token)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    assert!(
        capture.contains("auth.decision", "denied"),
        "{:?}",
        capture.events()
    );
    assert!(
        capture.contains("data.access", "miss"),
        "{:?}",
        capture.events()
    );
    assert!(
        capture.contains("data.access", "ok"),
        "{:?}",
        capture.events()
    );
}

/// PUT an X25519 (`HPK1`) public key to the enrollment route of `app`.
async fn enroll_x25519(app: &Router, token: &str) -> StatusCode {
    use base64::Engine as _;
    let raw = TenantKeypair::generate(EnvelopeSuite::Hpk1)
        .public_key()
        .to_raw();
    let body = serde_json::json!({
        "hpke_public_key_b64": base64::engine::general_purpose::STANDARD.encode(raw),
    });
    send(
        app,
        "PUT",
        "/api/v1/drive/enrollment",
        &[bearer(token), json_header()],
        body.to_string().into_bytes(),
    )
    .await
    .0
}

#[tokio::test]
async fn x25519_enrollment_is_refused_in_every_mode_and_audited() {
    let capture = AuditCapture::install();
    // The default config is production (APP_ENV unset, ADR 0009).
    let mut development = common::app_state(SECRET, Arc::new(ObjectStoreVault::new_in_memory()));
    development.config = Arc::new(common::development_config());
    let production = common::app_state(SECRET, Arc::new(ObjectStoreVault::new_in_memory()));
    for state in [production, development] {
        let tenant = TenantId::generate();
        let app = build_app(state);
        assert_eq!(
            enroll_x25519(&app, &token_for(tenant)).await,
            StatusCode::BAD_REQUEST
        );
        assert_tenant_event(
            &capture,
            "crypto.suite_refused",
            "denied",
            tenant,
            "refused enrollment key of a suite this deployment does not accept",
        );
        // Monitoring on `crypto.key_enrollment` sees the refusal too.
        assert_tenant_event(
            &capture,
            "crypto.key_enrollment",
            "denied",
            tenant,
            "refused enrollment key of a suite this deployment does not accept",
        );
    }
}

#[tokio::test]
async fn an_enrollment_key_that_is_not_base64_is_refused_and_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let app = build_app(common::app_state(
        SECRET,
        Arc::new(ObjectStoreVault::new_in_memory()),
    ));
    let (status, _) = send(
        &app,
        "PUT",
        "/api/v1/drive/enrollment",
        &[bearer(&token_for(tenant)), json_header()],
        br#"{"hpke_public_key_b64":"not base64!"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_tenant_event(
        &capture,
        "crypto.key_enrollment",
        "denied",
        tenant,
        "rejected enrollment key that is not valid base64",
    );
}

#[tokio::test]
async fn envelope_of_another_suite_is_refused_and_audited() {
    use platform_api::query::EnclaveKeyProvider as _;
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let hpk1 = TenantKeypair::generate(EnvelopeSuite::Hpk1);
    let envelope =
        platform_crypto::hpke_seal_to_tenant(&hpk1.public_key(), b"info", b"rows").expect("seal");
    let provider = DevKeyProvider::new(tenant, TenantKeypair::generate(EnvelopeSuite::Hpk2));
    assert!(
        provider
            .open_envelope(tenant, b"info", &envelope)
            .await
            .is_err()
    );
    assert!(
        capture.contains("crypto.suite_refused", "denied"),
        "{:?}",
        capture.events()
    );
}

#[tokio::test]
async fn key_enrollment_handshake_is_audited_and_validated() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let app = full_app(tenant, ZkMode::Disabled).await;
    let token = token_for(tenant);

    // A real X-Wing public key enrolls, recorded with its suite.
    let keypair = TenantKeypair::generate(EnvelopeSuite::Hpk2);
    let key_b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(keypair.public_key().to_raw())
    };
    let body = format!(r#"{{"hpke_public_key_b64":"{key_b64}"}}"#);
    let (status, _) = send(
        &app,
        "PUT",
        "/api/v1/drive/enrollment",
        &[bearer(&token), json_header()],
        body.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, stored) = send(
        &app,
        "GET",
        "/api/v1/drive/enrollment",
        &[bearer(&token)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: serde_json::Value = serde_json::from_slice(&stored).expect("json");
    assert_eq!(parsed["hpke_public_key_b64"], key_b64);
    assert_eq!(parsed["suite"], "X-Wing+HKDF-SHA256+AES-256-GCM");

    // Malformed keys are rejected — and the rejection is audited.
    let (status, _) = send(
        &app,
        "PUT",
        "/api/v1/drive/enrollment",
        &[bearer(&token), json_header()],
        br#"{"hpke_public_key_b64":"AAAA"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    assert!(
        capture.contains("crypto.key_enrollment", "ok"),
        "{:?}",
        capture.events()
    );
    assert!(
        capture.contains("crypto.key_enrollment", "denied"),
        "{:?}",
        capture.events()
    );

    // Another tenant sees no enrollment (tenant-scoped) — audited as a miss.
    let other = token_for(TenantId::generate());
    let (status, _) = send(
        &app,
        "GET",
        "/api/v1/drive/enrollment",
        &[bearer(&other)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn enrollment_is_create_once_and_rotation_fails_closed() {
    use base64::Engine as _;
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let app = full_app(tenant, ZkMode::Disabled).await;
    let token = token_for(tenant);
    let enroll = |key: &TenantKeypair| {
        let b64 = base64::engine::general_purpose::STANDARD.encode(key.public_key().to_raw());
        format!(r#"{{"hpke_public_key_b64":"{b64}"}}"#).into_bytes()
    };
    let denied_with = |needle: &str| {
        capture.events().iter().any(|e| {
            e.audit_kind == "crypto.key_enrollment"
                && e.outcome == "denied"
                && e.detail.contains(needle)
        })
    };
    let first = TenantKeypair::generate(EnvelopeSuite::Hpk2);
    let second = TenantKeypair::generate(EnvelopeSuite::Hpk2);

    // The first enrollment and an identical retry both succeed.
    for _ in 0..2 {
        let (status, _) = send(
            &app,
            "PUT",
            "/api/v1/drive/enrollment",
            &[bearer(&token), json_header()],
            enroll(&first),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let (_, stored) = send(
        &app,
        "GET",
        "/api/v1/drive/enrollment",
        &[bearer(&token)],
        Vec::new(),
    )
    .await;
    let record =
        platform_api::verify_enrollment_record(&stored, platform_crypto::SuitePolicy::PRODUCTION)
            .expect("record verifies");
    assert_eq!(record.key_id, first.public_key().fingerprint());

    // A different key is refused, audited, and leaves the first in place.
    let (status, _) = send(
        &app,
        "PUT",
        "/api/v1/drive/enrollment",
        &[bearer(&token), json_header()],
        enroll(&second),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, after) = send(
        &app,
        "GET",
        "/api/v1/drive/enrollment",
        &[bearer(&token)],
        Vec::new(),
    )
    .await;
    assert_eq!(after, stored);
    assert!(
        denied_with("refused re-enrollment"),
        "{:?}",
        capture.events()
    );

    // Rotation refuses until the fresh second factor (P30) exists.
    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/drive/enrollment/rotate",
        &[bearer(&token), json_header()],
        enroll(&second),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(denied_with("rotation refused"), "{:?}", capture.events());
}

#[tokio::test]
async fn an_enrollment_record_that_fails_verification_is_a_backend_fault() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let vault = Arc::new(ObjectStoreVault::new_in_memory());
    let mut state = common::app_state(SECRET, vault.clone());
    state.config = Arc::new(common::development_config());
    let app = build_app(state);
    let key = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
    let key_b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(key.to_raw())
    };
    // A record written before create-once enrollment: no key id or time.
    let legacy = serde_json::json!({
        "hpke_public_key_b64": key_b64,
        "suite": EnvelopeSuite::Hpk2.name(),
    });
    vault
        .put(
            &TenantPaths::tenant_enrollment(tenant),
            serde_json::to_vec(&legacy).expect("json").into(),
        )
        .await
        .expect("seed record");

    // Not a 409: no other device holds a key; the stored record is at fault.
    let body = format!(r#"{{"hpke_public_key_b64":"{key_b64}"}}"#);
    let (status, _) = send(
        &app,
        "PUT",
        "/api/v1/drive/enrollment",
        &[bearer(&token_for(tenant)), json_header()],
        body.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        capture.events().iter().any(|e| {
            e.audit_kind == "crypto.key_enrollment"
                && e.outcome == "failed"
                && e.detail.contains("fails verification")
        }),
        "{:?}",
        capture.events()
    );
}

/// An `HPK1` key enrolled before development refused the suite is never
/// replaced by enrolling an `HPK2` one: the record fails verification (500)
/// and stays as it was, to be cleared by hand.
#[tokio::test]
async fn an_enrolled_hpk1_key_is_not_replaced_in_development() {
    use base64::Engine as _;
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let vault = Arc::new(ObjectStoreVault::new_in_memory());
    let mut state = common::app_state(SECRET, vault.clone());
    state.config = Arc::new(common::development_config());
    let app = build_app(state);
    let b64 = |key: &platform_crypto::TenantPublicKey| {
        base64::engine::general_purpose::STANDARD.encode(key.to_raw())
    };
    let old = TenantKeypair::generate(EnvelopeSuite::Hpk1).public_key();
    let record = serde_json::to_vec(&serde_json::json!({
        "hpke_public_key_b64": b64(&old),
        "key_id": old.fingerprint(),
        "suite": EnvelopeSuite::Hpk1.name(),
        "created_at_unix": 1,
    }))
    .expect("json");
    let path = TenantPaths::tenant_enrollment(tenant);
    vault
        .put(&path, record.clone().into())
        .await
        .expect("seed record");

    let new = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
    let body = format!(r#"{{"hpke_public_key_b64":"{}"}}"#, b64(&new));
    let (status, _) = send(
        &app,
        "PUT",
        "/api/v1/drive/enrollment",
        &[bearer(&token_for(tenant)), json_header()],
        body.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        capture.events().iter().any(|e| {
            e.audit_kind == "crypto.key_enrollment"
                && e.outcome == "failed"
                && e.detail.contains("fails verification")
        }),
        "{:?}",
        capture.events()
    );
    let stored = vault.get(&path).await.expect("record");
    assert_eq!(stored.as_ref(), record.as_slice());
}

#[tokio::test]
async fn query_path_audits_attestation_and_execution_including_refusal() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let app = full_app(tenant, ZkMode::Disabled).await;
    let token = token_for(tenant);

    // Successful aggregate query.
    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/query",
        &[bearer(&token), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Broken SQL → refused, still audited, with its reason class and no SQL.
    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/query",
        &[bearer(&token), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT nope FROM nothing"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    assert!(
        capture.contains("tee.attestation", "dev_insecure"),
        "{:?}",
        capture.events()
    );
    assert!(
        capture.contains("engine.query", "ok"),
        "{:?}",
        capture.events()
    );
    assert_tenant_event(
        &capture,
        "engine.query",
        "denied",
        tenant,
        "connector=quickbooks reason=execution zk=false",
    );
}

#[tokio::test]
async fn attestation_refusal_is_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let app = full_app_with_attestation(
        tenant,
        ZkMode::Disabled,
        Arc::new(DevAttestation::strict()),
        true,
    )
    .await;

    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/query",
        &[bearer(&token_for(tenant)), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let events = capture.events();
    assert!(
        events.iter().any(|e| e.audit_kind == "tee.attestation"
            && e.outcome == "denied"
            && e.tenant_id == tenant.to_string()),
        "{events:?}"
    );
    assert_eq!(capture.count("engine.query"), 0, "{events:?}");
}

#[tokio::test]
async fn simulated_tokens_audit_simulated_outcome_and_refuse_invalid_or_required_hardware() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();

    // 1. A valid simulated token on the query path (require_attestation = false)
    // verifies and emits outcome = "simulated".
    let app = full_app_with_attestation(
        tenant,
        ZkMode::Disabled,
        sim(SimulatedClaims::default()),
        false,
    )
    .await;

    let (status, _) = send(
        &app,
        "POST",
        "/api/v1/query",
        &[bearer(&token_for(tenant)), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        capture.contains("tee.attestation", "simulated"),
        "{:?}",
        capture.events()
    );

    // 2. A token reporting a debug image is rejected by the verifier even in dev mode.
    let debug_sim = sim(SimulatedClaims {
        dbgstat: "enabled".into(),
        ..SimulatedClaims::default()
    });
    let bad_app = full_app_with_attestation(tenant, ZkMode::Disabled, debug_sim, false).await;
    let (status, _) = send(
        &bad_app,
        "POST",
        "/api/v1/query",
        &[bearer(&token_for(tenant)), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // 3. A valid simulated token is rejected when hardware attestation is required (production mode).
    let prod_app = full_app_with_attestation(
        tenant,
        ZkMode::Disabled,
        sim(SimulatedClaims::default()),
        true,
    )
    .await;
    let (status, _) = send(
        &prod_app,
        "POST",
        "/api/v1/query",
        &[bearer(&token_for(tenant)), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn provisioning_webhook_is_audited() {
    let capture = AuditCapture::install();
    let app = full_app(TenantId::generate(), ZkMode::Disabled).await;

    let body =
        br#"{"event_type":"subscription.created","occurred_at":"2026-07-30T12:00:00Z","data":{"id":"sub_a","customer_id":"cus_a","items":[{"price":{"id":"pri_x"}}]}}"#
            .to_vec();
    let (status, _) = send(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[
            (
                "Paddle-Signature",
                common::paddle_signature(PADDLE_SECRET, &body),
            ),
            json_header(),
        ],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        capture.contains("tenant.provisioned", "ok"),
        "{:?}",
        capture.events()
    );

    // Every status event is audited with what it did, even when nothing
    // changed: a skipped event is denied (stale or canceled), an unknown
    // subscription is a miss.
    for (subscription, event_type, occurred_at) in [
        ("sub_a", "subscription.paused", "2026-08-02T00:00:00Z"),
        ("sub_a", "subscription.paused", "2026-08-01T00:00:00Z"),
        ("sub_a", "subscription.resumed", "2026-08-01T00:00:00Z"),
        ("sub_a", "subscription.resumed", "2026-08-03T00:00:00Z"),
        ("sub_a", "subscription.canceled", "2026-07-31T00:00:00Z"),
        ("sub_a", "subscription.resumed", "2026-08-04T00:00:00Z"),
        ("sub_zzz", "subscription.resumed", "2026-08-04T00:00:00Z"),
    ] {
        let body = format!(
            r#"{{"event_type":"{event_type}","occurred_at":"{occurred_at}","data":{{"id":"{subscription}"}}}}"#
        )
        .into_bytes();
        let signature = common::paddle_signature(PADDLE_SECRET, &body);
        let (status, _) = send(
            &app,
            "POST",
            "/admin/webhooks/mor",
            &[("Paddle-Signature", signature), json_header()],
            body,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let status_changes: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| {
            e.audit_kind == "tenant.provisioned"
                && e.detail != "provisioned subscription=sub_a plan=pri_x"
        })
        .map(|e| (e.outcome, e.detail))
        .collect();
    let expected = [
        (
            "ok",
            "suspend subscription=sub_a occurred_at=2026-08-02 00:00:00 UTC",
        ),
        (
            "denied",
            "suspend subscription=sub_a occurred_at=2026-08-01 00:00:00 UTC reason=stale",
        ),
        (
            "denied",
            "resume subscription=sub_a occurred_at=2026-08-01 00:00:00 UTC reason=stale",
        ),
        (
            "ok",
            "resume subscription=sub_a occurred_at=2026-08-03 00:00:00 UTC",
        ),
        (
            "ok",
            "cancel subscription=sub_a occurred_at=2026-07-31 00:00:00 UTC",
        ),
        (
            "denied",
            "resume subscription=sub_a occurred_at=2026-08-04 00:00:00 UTC reason=canceled",
        ),
        (
            "miss",
            "resume subscription=sub_zzz occurred_at=2026-08-04 00:00:00 UTC",
        ),
    ]
    .map(|(o, d)| (o.to_owned(), d.to_owned()));
    assert_eq!(status_changes, expected);

    // Bad signature → AuthDecision denied in the audit stream.
    let (status, _) = send(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", "ts=1;h1=00".to_owned())],
        br#"{}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        capture.contains("auth.decision", "denied"),
        "{:?}",
        capture.events()
    );
}

#[tokio::test]
async fn key_release_handshake_audits_ok_and_denied_outcomes() {
    use platform_api::key_release::{
        AttestedKeyProvider, EnclaveIdentity, InProcessKeyReleaseClient, KeyReleaseRelyingParty,
        StaticKeySource,
    };

    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let snp = sim(SimulatedClaims::default());

    let pipeline = EnclavePipeline::new(snp.clone(), vault.clone(), false);
    pipeline
        .run_sync(&SyncJob {
            tenant,
            tenant_public_key: keypair.public_key(),
            source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
        })
        .await
        .expect("seal");

    let rp = Arc::new(KeyReleaseRelyingParty::new(
        Arc::new(StaticKeySource(sim_signer().jwks())),
        sim_signer().issuer(),
        sim_policy(),
    ));
    rp.insert_tenant_key(tenant, &keypair).expect("HPK2 key");
    let ok_provider = Arc::new(AttestedKeyProvider::new(
        Arc::new(EnclaveIdentity::generate()),
        snp.clone(),
        Arc::new(InProcessKeyReleaseClient(rp.clone())),
    ));
    let ok_query = ConnectorQueryService::new(
        vault.clone(),
        ok_provider,
        snp.clone(),
        EngineSettings {
            zk: ZkMode::Disabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    );
    let ok_app = build_app(AppState {
        query: Some(Arc::new(ok_query)),
        ..app_state(SECRET, vault.clone())
    });

    let (status, _) = send(
        &ok_app,
        "POST",
        "/api/v1/query",
        &[bearer(&token_for(tenant)), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        capture.contains("crypto.key_release", "ok"),
        "{:?}",
        capture.events()
    );

    // An unapproved image digest triggers a key-release denial that is audited.
    let bad_snp = sim(SimulatedClaims {
        image_digest: format!("sha256:{}", "f".repeat(64)),
        ..SimulatedClaims::default()
    });
    let denied_provider = Arc::new(AttestedKeyProvider::new(
        Arc::new(EnclaveIdentity::generate()),
        bad_snp,
        Arc::new(InProcessKeyReleaseClient(rp)),
    ));
    let denied_query = ConnectorQueryService::new(
        vault.clone(),
        denied_provider,
        snp,
        EngineSettings {
            zk: ZkMode::Disabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    );
    let denied_app = build_app(AppState {
        query: Some(Arc::new(denied_query)),
        ..app_state(SECRET, vault)
    });

    let (status, _) = send(
        &denied_app,
        "POST",
        "/api/v1/query",
        &[bearer(&token_for(tenant)), json_header()],
        br#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        capture.contains("crypto.key_release", "denied"),
        "{:?}",
        capture.events()
    );
}

/// Key release refuses a deployment whose token reports another
/// configuration than the request binds, or one that loosens a control
/// (ADR 0005), and each refusal is a `crypto.key_release` denial naming why.
#[tokio::test]
async fn key_release_refusals_of_the_configuration_are_audited() {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use platform_api::key_release::{
        EnclaveIdentity, KeyReleaseRelyingParty, KeyReleaseRequest, KeyWire, StaticKeySource,
    };
    use platform_enclave::config::config_digest;
    use platform_enclave::token::{SIMULATED_AUDIENCE, nonces_from_bytes};

    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let rp = KeyReleaseRelyingParty::new(
        Arc::new(StaticKeySource(sim_signer().jwks())),
        sim_signer().issuer(),
        sim_policy(),
    );
    rp.insert_tenant_key(
        tenant,
        &TenantKeypair::generate(platform_crypto::EnvelopeSuite::Hpk2),
    )
    .expect("HPK2 key");
    let env = |k: &str| BTreeMap::from([("RESEARCH_MIN_COHORT_SIZE".to_owned(), k.to_owned())]);
    // (the configuration the key set binds, the one the token reports)
    let cases = [
        (
            env("5"),
            BTreeMap::new(),
            "deployment config digest mismatch",
        ),
        (
            env("1"),
            env("1"),
            "deployment configuration refused: RESEARCH_MIN_COHORT_SIZE loosens a control",
        ),
    ];
    for (bound, reported, detail) in cases {
        let identity =
            EnclaveIdentity::with_metadata(None, config_digest(|n| bound.get(n).cloned()));
        let challenge = rp.issue_challenge();
        let nonce: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&challenge.nonce_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let nonces = nonces_from_bytes(&identity.binding().report_data(&nonce)).unwrap();
        let token = sim_signer().with_env(reported).sign(
            SIMULATED_AUDIENCE,
            &nonces,
            Duration::from_secs(600),
        );
        let request = KeyReleaseRequest {
            tenant_id: tenant.to_string(),
            nonce_b64: challenge.nonce_b64,
            token,
            request_key: KeyWire::from_public_key(&identity.request_public_key()),
            signing_keys: identity.signing_keys().clone(),
            kms_public_key: None,
            tls_spki_sha256: None,
            config_digest_b64: URL_SAFE_NO_PAD.encode(identity.binding().config_digest),
        };
        assert!(rp.release_key(&request).await.is_err(), "{detail}");
        assert_tenant_event(&capture, "crypto.key_release", "denied", tenant, detail);
    }
}

#[tokio::test]
async fn drive_listing_past_the_cap_is_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let vault = Arc::new(ObjectStoreVault::new_in_memory());
    let manifest = serde_json::json!({
        "wrapped_key": { "iv_b64": "AAAAAAAAAAAAAAAA", "data_b64": "d3JhcHBlZA==" },
        "manifest": { "iv_b64": "AAAAAAAAAAAAAAAA", "data_b64": "bWFuaWZlc3Q=" },
        "chunk_count": 1,
        "encrypted_size_bytes": 1,
        "created_at_iso": "2026-01-01T00:00:00Z",
    })
    .to_string();
    for _ in 0..=platform_api::MAX_LISTED_OBJECTS {
        vault
            .put(
                &platform_storage::TenantPaths::drive_manifest(
                    tenant,
                    platform_core::ObjectId::generate(),
                ),
                manifest.clone().into(),
            )
            .await
            .expect("put");
    }
    let app = build_app(app_state(SECRET, vault));
    let (status, _) = send(
        &app,
        "GET",
        "/api/v1/drive/objects",
        &[bearer(&token_for(tenant))],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        capture.contains("data.access", "denied"),
        "{:?}",
        capture.events()
    );
}

#[tokio::test]
async fn orphan_sweep_deletions_are_audited() {
    let capture = AuditCapture::install();
    let vault = ObjectStoreVault::new_in_memory();
    let tenant = TenantId::generate();
    vault
        .put(
            &platform_storage::TenantPaths::drive_chunk(
                tenant,
                platform_core::ObjectId::generate(),
                0,
            ),
            bytes::Bytes::from_static(b"ciphertext"),
        )
        .await
        .expect("put");

    // As if the chunk were older than any upload may take.
    let later =
        chrono::Utc::now() + platform_api::sweep::ORPHAN_MIN_AGE + chrono::TimeDelta::minutes(1);
    let report = platform_api::sweep::sweep_orphaned_chunks(&vault, later)
        .await
        .expect("sweep");
    assert_eq!(report.chunks, 1);
    assert!(
        capture
            .events()
            .iter()
            .any(|e| e.audit_kind == "data.access"
                && e.outcome == "ok"
                && e.detail.starts_with("orphan_sweep")),
        "{:?}",
        capture.events()
    );
}

fn sweep_events(capture: &AuditCapture) -> Vec<(String, String)> {
    capture
        .events()
        .iter()
        .filter(|e| e.audit_kind == "data.access" && e.detail.starts_with("orphan_sweep"))
        .map(|e| (e.outcome.clone(), e.detail.clone()))
        .collect()
}

fn after_the_orphan_age() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() + platform_api::sweep::ORPHAN_MIN_AGE + chrono::TimeDelta::minutes(1)
}

#[tokio::test]
async fn a_sweep_that_deletes_nothing_audits_nothing() {
    let capture = AuditCapture::install();
    let vault = ObjectStoreVault::new_in_memory();
    let (tenant, object) = (TenantId::generate(), platform_core::ObjectId::generate());
    // A complete object, and an upload still in progress.
    for path in [
        platform_storage::TenantPaths::drive_chunk(tenant, object, 0),
        platform_storage::TenantPaths::drive_manifest(tenant, object),
    ] {
        vault
            .put(&path, bytes::Bytes::from_static(b"ciphertext"))
            .await
            .expect("put");
    }
    platform_api::sweep::sweep_orphaned_chunks(&vault, after_the_orphan_age())
        .await
        .expect("sweep");
    vault
        .put(
            &platform_storage::TenantPaths::drive_chunk(
                tenant,
                platform_core::ObjectId::generate(),
                0,
            ),
            bytes::Bytes::from_static(b"ciphertext"),
        )
        .await
        .expect("put");
    let report = platform_api::sweep::sweep_orphaned_chunks(&vault, chrono::Utc::now())
        .await
        .expect("sweep");
    assert_eq!(report.recent, 1);

    assert_eq!(sweep_events(&capture), Vec::new());
}

#[tokio::test]
async fn a_failed_orphan_sweep_delete_is_audited() {
    let capture = AuditCapture::install();
    let vault = common::FlakyVault::new(
        common::Faults {
            delete: true,
            ..Default::default()
        },
        common::outage,
    );
    let (tenant, object) = (TenantId::generate(), platform_core::ObjectId::generate());
    vault
        .seed(
            &platform_storage::TenantPaths::drive_chunk(tenant, object, 0),
            bytes::Bytes::from_static(b"ciphertext"),
        )
        .await;

    platform_api::sweep::sweep_orphaned_chunks(&vault, after_the_orphan_age())
        .await
        .expect_err("the delete fails");
    assert_eq!(
        sweep_events(&capture),
        vec![(
            "failed".to_owned(),
            format!("orphan_sweep object={object} chunks=0")
        )]
    );
}

#[tokio::test]
async fn a_manifest_refused_during_a_sweep_is_audited_as_denied() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let object = platform_core::ObjectId::generate();
    let vault = Arc::new(ObjectStoreVault::new_in_memory());
    for path in [
        platform_storage::TenantPaths::drive_chunk(tenant, object, 0),
        platform_storage::TenantPaths::drive_sweep_marker(tenant, object),
    ] {
        vault
            .put(&path, bytes::Bytes::from_static(b"ciphertext"))
            .await
            .expect("put");
    }
    let app = build_app(app_state(SECRET, vault));
    let manifest = serde_json::json!({
        "wrapped_key": { "iv_b64": "AAAAAAAAAAAAAAAA", "data_b64": "d3JhcHBlZC1rZXk=" },
        "manifest": { "iv_b64": "AAAAAAAAAAAAAAAA", "data_b64": "bWFuaWZlc3Q=" },
        "chunk_count": 1,
        "encrypted_size_bytes": 28,
        "created_at_iso": "2026-07-30T12:00:00.000Z"
    });
    let (status, _) = send(
        &app,
        "PUT",
        &format!("/api/v1/drive/objects/{object}/manifest"),
        &[bearer(&token_for(tenant)), json_header()],
        manifest.to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let detail = format!("put_manifest object={object} chunk_count=1 reason=sweeping");
    assert!(
        capture
            .events()
            .iter()
            .any(|e| e.audit_kind == "data.access" && e.outcome == "denied" && e.detail == detail),
        "{:?}",
        capture.events()
    );
}

#[tokio::test]
async fn a_manifest_missing_chunks_is_audited_as_denied() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let app = full_app(tenant, ZkMode::Disabled).await;
    let manifest = serde_json::json!({
        "wrapped_key": { "iv_b64": "AAAAAAAAAAAAAAAA", "data_b64": "d3JhcHBlZC1rZXk=" },
        "manifest": { "iv_b64": "AAAAAAAAAAAAAAAA", "data_b64": "bWFuaWZlc3Q=" },
        "chunk_count": 1,
        "encrypted_size_bytes": 28,
        "created_at_iso": "2026-07-30T12:00:00.000Z"
    });
    let (status, _) = send(
        &app,
        "PUT",
        "/api/v1/drive/objects/00000000-aaaa-4bbb-8ccc-000000000001/manifest",
        &[bearer(&token_for(tenant)), json_header()],
        manifest.to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        capture
            .events()
            .iter()
            .any(|e| e.audit_kind == "data.access"
                && e.outcome == "denied"
                && e.detail.contains("missing_chunk=0")),
        "{:?}",
        capture.events()
    );
}

/// Asserts a `research.catalog` event with this outcome and exactly this
/// detail was captured. `contains()` compares only kind and outcome.
/// A first approval that a revoke overtook after its decision, as one on
/// another instance can, is refused, audited with the revoke's reason, and
/// leaves the grant revoked.
#[tokio::test]
async fn an_approval_overtaken_by_a_revoke_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let grants = Arc::new(platform_tenancy::InMemoryGrantRegistry::default());
    let hook = Arc::new(common::RevokeAfterDecision {
        inner: Arc::new(platform_tenancy::InMemoryCatalogRegistry::default()),
        revoker: grants.clone(),
        armed: std::sync::atomic::AtomicBool::new(false),
    });
    let stores = ResearchStores {
        grants,
        catalog: hook.clone(),
        ..ResearchStores::in_memory()
    };
    let app = common::research_app_with_stores(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    let stoken = token_for(steward);
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 28)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    let (status, listing) = post(
        &app,
        "/api/v1/catalog",
        &stoken,
        r#"{"connector":"health","title":"Cohorts","license_fee_cents":0,"compute_rate_cents":0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "publish: {listing}");
    let listing_id = listing["listing_id"].as_str().expect("listing id");
    let (status, request) = post(
        &app,
        &format!("/api/v1/catalog/{listing_id}/request"),
        &token_for(researcher),
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "request: {request}");
    let request_id = request["request_id"].as_str().expect("request id");

    hook.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_catalog_event(
        &capture,
        "denied",
        &format!("approve refused request={request_id} grant={grant_id} reason=revoked_since"),
    );
    assert!(
        !capture
            .events()
            .iter()
            .any(|e| e.audit_kind == "research.catalog"
                && e.outcome == "ok"
                && e.detail
                    .starts_with(&format!("approved request={request_id}"))),
        "the overtaken approval is not audited as made: {:?}",
        capture.events()
    );
}

fn assert_catalog_event(capture: &AuditCapture, outcome: &str, detail: &str) {
    let events = capture.events();
    assert!(
        events.iter().any(|e| {
            e.audit_kind == "research.catalog" && e.outcome == outcome && e.detail == detail
        }),
        "no research.catalog {outcome} event {detail:?} in {events:?}"
    );
}

#[tokio::test]
async fn research_catalog_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = common::research_app(
        SECRET,
        steward,
        TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
        dev_attestation(),
        false,
    )
    .await;
    let stoken = token_for(steward);
    let rtoken = token_for(researcher);

    // Publish a listing, then request access to it.
    let (status, listing) = post(
        &app,
        "/api/v1/catalog",
        &stoken,
        r#"{"connector":"health","title":"Cohorts","license_fee_cents":0,"compute_rate_cents":0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "publish: {listing}");
    let listing_id = listing["listing_id"].as_str().expect("listing id");
    let request_uri = format!("/api/v1/catalog/{listing_id}/request");
    let (status, request) = post(&app, &request_uri, &rtoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "request: {request}");
    let request_id = request["request_id"].as_str().expect("request id");
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let deny = format!("/api/v1/research/requests/{request_id}/deny");

    // A first approval, then a retry of it.
    let (status, resolved) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "approve: {resolved}");
    let grant_id = resolved["grant"]["grant_id"].as_str().expect("grant id");
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK);

    // Denying the Approved request is refused.
    let (status, _) = post(&app, &deny, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A direct grant of the now-active grant is refused.
    let regrant = format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#);
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &regrant).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A retry that names a different budget is refused.
    let (status, _) = post(&app, &approve, &stoken, r#"{"query_budget":7}"#).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // After a revoke, a retried approval is refused.
    let revoke = format!("/api/v1/grants/{grant_id}");
    let (status, _) = call(&app, "DELETE", &revoke, &stoken, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Re-granting the revoked grant tops its budget up, and so does a
    // follow-up approval; each is audited as a budget top-up.
    let (status, regranted) =
        post(&app, "/api/v1/grants", &stoken, &grant_body(researcher, 4)).await;
    assert_eq!(status, StatusCode::OK, "re-grant: {regranted}");
    let regrant_limit = regranted["budget"]["limit"].as_u64().expect("limit");
    let (status, follow_up) = post(&app, &request_uri, &rtoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "request: {follow_up}");
    let follow_up_id = follow_up["request_id"].as_str().expect("request id");
    let follow_up_approve = format!("/api/v1/research/requests/{follow_up_id}/approve");
    let (status, approved) = post(&app, &follow_up_approve, &stoken, r#"{"query_budget":3}"#).await;
    assert_eq!(status, StatusCode::OK, "follow-up: {approved}");
    assert_eq!(approved["grant"]["budget"]["limit"], regrant_limit + 3);
    // Retrying the follow-up adds nothing, so it audits nothing.
    let (status, _) = post(&app, &follow_up_approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK);

    // A fresh request, denied normally.
    let (status, fresh) = post(&app, &request_uri, &rtoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "request: {fresh}");
    let fresh_id = fresh["request_id"].as_str().expect("request id");
    let fresh_deny = format!("/api/v1/research/requests/{fresh_id}/deny");
    let (status, _) = post(&app, &fresh_deny, &stoken, "{}").await;
    assert_eq!(status, StatusCode::OK);

    // Approving a request whose listing was unpublished is refused.
    let (status, last) = post(&app, &request_uri, &rtoken, "{}").await;
    assert_eq!(status, StatusCode::OK, "request: {last}");
    let last_id = last["request_id"].as_str().expect("request id");
    let unpublish = format!("/api/v1/catalog/{listing_id}");
    let (status, _) = call(&app, "DELETE", &unpublish, &stoken, None).await;
    assert_eq!(status, StatusCode::OK);
    let last_approve = format!("/api/v1/research/requests/{last_id}/approve");
    let (status, _) = post(&app, &last_approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    assert_catalog_event(
        &capture,
        "ok",
        &format!("published listing={listing_id} connector=health"),
    );
    assert_catalog_event(
        &capture,
        "ok",
        &format!("requested request={request_id} listing={listing_id} steward={steward}"),
    );
    assert_catalog_event(
        &capture,
        "ok",
        &format!("approved request={request_id} researcher={researcher}"),
    );
    assert_catalog_event(
        &capture,
        "ok",
        &format!("approved request={request_id} researcher={researcher} retry=true"),
    );
    assert_catalog_event(
        &capture,
        "denied",
        &format!("deny refused request={request_id} researcher={researcher} status=approved"),
    );

    assert_catalog_event(
        &capture,
        "denied",
        &format!("approve refused request={request_id} retry=true reason=budget"),
    );

    assert_catalog_event(
        &capture,
        "denied",
        &format!("approve refused request={request_id} grant={grant_id} retry=true reason=revoked"),
    );
    assert_catalog_event(
        &capture,
        "ok",
        &format!("denied request={fresh_id} researcher={researcher}"),
    );
    assert_catalog_event(
        &capture,
        "denied",
        &format!("approve refused request={last_id} researcher={researcher} reason=unpublished"),
    );
    assert_event(
        &capture,
        "tenant.provisioned",
        "denied",
        &format!(
            "grant refused researcher={researcher} connector=health grant={grant_id} reason=already_granted"
        ),
    );
    assert_event(
        &capture,
        "tenant.provisioned",
        "ok",
        &format!("reactivated researcher={researcher} connector=health grant={grant_id}"),
    );
    assert_event(
        &capture,
        "research.budget",
        "ok",
        &format!("top_up grant={grant_id} added=4 limit={regrant_limit}"),
    );
    assert_event(
        &capture,
        "research.budget",
        "ok",
        &format!(
            "top_up grant={grant_id} added=3 limit={}",
            regrant_limit + 3
        ),
    );
    assert_eq!(
        count_outcome(&capture, "research.budget", "ok"),
        2,
        "a retried follow-up adds nothing and audits nothing"
    );
}

/// As [`assert_event`], for an event about `tenant`.
fn assert_tenant_event(
    capture: &AuditCapture,
    kind: &str,
    outcome: &str,
    tenant: TenantId,
    detail: &str,
) {
    let events = capture.events();
    let tenant = tenant.to_string();
    assert!(
        events.iter().any(|e| e.audit_kind == kind
            && e.outcome == outcome
            && e.tenant_id == tenant
            && e.detail == detail),
        "no {kind} {outcome} event for {tenant} {detail:?} in {events:?}"
    );
}

/// The number of `kind` events, whatever their outcome.
fn count_kind(capture: &AuditCapture, kind: &str) -> usize {
    capture
        .events()
        .iter()
        .filter(|e| e.audit_kind == kind)
        .count()
}

/// The number of `kind` events with this outcome.
fn count_outcome(capture: &AuditCapture, kind: &str, outcome: &str) -> usize {
    capture
        .events()
        .iter()
        .filter(|e| e.audit_kind == kind && e.outcome == outcome)
        .count()
}

/// Each refusal of a sealed research query is an `auth.decision` denial
/// (ARCHITECTURE "Security telemetry", rule 2): opening the frame reads the
/// enclave's key, so even a 400 there is more than input validation. A
/// stored response sent again is a `research.replay` "replayed" and adds
/// no `engine.query` event, which would meter a second charge.
#[tokio::test]
async fn sealed_research_query_refusals_are_audited() {
    let capture = AuditCapture::install();
    let (steward, researcher) = (TenantId::generate(), TenantId::generate());
    let app = common::sealed_research_app(SECRET, steward).await;
    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    let sealer = common::Sealer::new(&app, SECRET, researcher, steward).await;
    let sql = "SELECT condition, COUNT(*) AS n FROM health GROUP BY condition";
    let rtoken = token_for(researcher);
    let with = |field: &str, value: serde_json::Value| {
        let mut body: serde_json::Value =
            serde_json::from_str(&sealer.body(grant_id, &fresh_nonce(), sql)).unwrap();
        body[field] = value;
        body.to_string()
    };

    let cases = [
        (with("version", serde_json::json!(2)), "unsupported_version"),
        (with("key_id", serde_json::json!("stale")), "unknown_key_id"),
        (with("envelope", serde_json::json!("AAAA")), "does_not_open"),
    ];
    for (body, reason) in cases {
        let (status, _) = post(&app, "/api/v1/research/query", &rtoken, &body).await;
        assert!(status.is_client_error(), "{reason}: {status}");
        assert_tenant_event(
            &capture,
            "auth.decision",
            "denied",
            researcher,
            &format!("sealed research query refused reason={reason}"),
        );
    }

    let used = fresh_nonce();
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &rtoken,
        &sealer.body(grant_id, &used, sql),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &rtoken,
        &sealer.body(grant_id, &used, sql),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_tenant_event(
        &capture,
        "auth.decision",
        "denied",
        researcher,
        &format!(
            "sealed research query refused reason=nonce_used steward={steward} connector=health"
        ),
    );

    let body = sealer.body(grant_id, &fresh_nonce(), sql);
    let (status, _) = post(&app, "/api/v1/research/query", &rtoken, &body).await;
    assert_eq!(status, StatusCode::OK);
    let metered = count_kind(&capture, "engine.query");
    let (status, _) = post(&app, "/api/v1/research/query", &rtoken, &body).await;
    assert_eq!(status, StatusCode::OK, "the stored response");
    assert_tenant_event(
        &capture,
        "research.replay",
        "replayed",
        researcher,
        &format!("research replay steward={steward} connector=health stored=ok"),
    );
    assert_eq!(count_kind(&capture, "engine.query"), metered);
}

#[tokio::test]
async fn research_grants_and_budgets_are_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = full_app(steward, ZkMode::Disabled).await;
    let stoken = token_for(steward);
    let rtoken = token_for(researcher);
    let query = format!(
        r#"{{"steward_tenant":"{steward}","connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}}"#
    );

    // No grant yet: refused before the attestation gate runs. (Building the
    // app ran a connector sync, which passed a gate of its own.)
    let gates = capture.count("tee.attestation");
    let (status, _) = post(&app, "/api/v1/research/query", &rtoken, &query).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        capture.count("tee.attestation"),
        gates,
        "{:?}",
        capture.events()
    );

    // A one-query grant: the query spends it, and the next is refused.
    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &stoken,
        &format!(
            r#"{{"researcher_tenant":"{researcher}","connector":"quickbooks","query_budget":1}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    let (status, body) = post(&app, "/api/v1/research/query", &rtoken, &query).await;
    assert_eq!(status, StatusCode::OK, "query: {body}");
    let (status, _) = post(&app, "/api/v1/research/query", &rtoken, &query).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // The steward tops the grant up, then revokes it.
    let budget = format!("/api/v1/grants/{grant_id}/budget");
    let (status, _) = post(&app, &budget, &stoken, r#"{"additional":2}"#).await;
    assert_eq!(status, StatusCode::OK);
    let revoke = format!("/api/v1/grants/{grant_id}");
    let (status, _) = call(&app, "DELETE", &revoke, &stoken, None).await;
    assert_eq!(status, StatusCode::OK);

    // Grant and revoke share kind and outcome; the detail tells them apart.
    assert_tenant_event(
        &capture,
        "auth.decision",
        "denied",
        researcher,
        &format!("no active grant for steward={steward} connector=quickbooks"),
    );
    assert_tenant_event(
        &capture,
        "tenant.provisioned",
        "ok",
        steward,
        &format!("granted researcher={researcher} connector=quickbooks budget_limit=1"),
    );
    assert_tenant_event(
        &capture,
        "research.budget",
        "denied",
        researcher,
        &format!("exhausted steward={steward} connector=quickbooks limit=1 spent=1"),
    );
    assert_tenant_event(
        &capture,
        "research.budget",
        "ok",
        steward,
        &format!("top_up grant={grant_id} added=2 limit=3"),
    );
    assert_tenant_event(
        &capture,
        "tenant.provisioned",
        "ok",
        steward,
        &format!("revoked grant={grant_id}"),
    );
}

/// A research query whose charge the ledger cannot make, because its store
/// is down: one `research.budget` "failed" record that names the outage,
/// nothing that reads as exhaustion or a missing entry, and no
/// `engine.query` record, since the query never got past its charge.
#[tokio::test]
async fn a_charge_the_ledger_cannot_make_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let stores = ResearchStores {
        budgets: Arc::new(RegistryOutage),
        ..ResearchStores::in_memory()
    };
    let app = common::research_app_with_stores(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        stores,
    )
    .await;
    // The grant is made; its budget never is.
    let (status, _) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &grant_body(researcher, 5),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    let sql = "SELECT condition, COUNT(*) AS n FROM health GROUP BY condition";
    let body = format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{sql}"}}"#);
    let (status, answer) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    assert_tenant_event(
        &capture,
        "research.budget",
        "failed",
        researcher,
        &format!("charge failed steward={steward} connector=health reason=ledger_unavailable"),
    );
    let budget_events: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.audit_kind == "research.budget")
        .collect();
    assert_eq!(budget_events.len(), 1, "{budget_events:?}");
    assert!(
        !budget_events[0].detail.contains("exhausted")
            && !budget_events[0].detail.contains("no ledger entry"),
        "an outage reads as exhaustion: {budget_events:?}"
    );
    assert_eq!(count_kind(&capture, "engine.query"), 0);
}

#[tokio::test]
async fn refused_grant_id_requests_are_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let outsider = TenantId::generate();
    let app = full_app(steward, ZkMode::Disabled).await;
    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"quickbooks"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    let unknown_id = TenantId::generate().to_string();
    // A path segment that is not an id; it must not reach the stream.
    let not_an_id = "flu-cohort.csv";

    // Each probe: the caller, the grant id it sends, the id the record
    // shows, and whether a budget read is refused too (the grant's
    // researcher may read its budget). Revoke and top-up always are.
    let probes = [
        (outsider, unknown_id.as_str(), unknown_id.as_str(), true),
        (outsider, grant_id.as_str(), grant_id.as_str(), true),
        (outsider, not_an_id, "malformed", true),
        (researcher, grant_id.as_str(), grant_id.as_str(), false),
    ];
    for (who, sent, shown, reads) in probes {
        let token = token_for(who);
        let refused =
            |action: &str| format!("{action} refused grant={shown} reason=unknown_or_foreign");
        let (status, _) = call(
            &app,
            "DELETE",
            &format!("/api/v1/grants/{sent}"),
            &token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let budget = format!("/api/v1/grants/{sent}/budget");
        let (status, _) = post(&app, &budget, &token, r#"{"additional":5}"#).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_tenant_event(
            &capture,
            "tenant.provisioned",
            "denied",
            who,
            &refused("revoke"),
        );
        assert_tenant_event(
            &capture,
            "research.budget",
            "denied",
            who,
            &refused("top_up"),
        );
        if reads {
            let (status, _) = call(&app, "GET", &budget, &token, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_tenant_event(&capture, "research.budget", "denied", who, &refused("read"));
        }
    }

    // One event per refusal, and none of them revoked or topped up anything.
    assert_eq!(count_outcome(&capture, "tenant.provisioned", "denied"), 4);
    assert_eq!(count_outcome(&capture, "research.budget", "denied"), 7);
    assert_eq!(count_outcome(&capture, "research.budget", "ok"), 0);
    let events = capture.events();
    assert!(
        events.iter().all(|e| !e.detail.starts_with("revoked ")),
        "{events:?}"
    );
    assert!(
        events.iter().all(|e| !e.detail.contains("flu-cohort")),
        "{events:?}"
    );

    // Input refused with 400 before any lookup reads only the request and
    // is not audited: a malformed steward id or slug, a grant to oneself,
    // and a zero top-up.
    let stoken = token_for(steward);
    let malformed = [
        (
            "/api/v1/research/query".to_owned(),
            token_for(researcher),
            r#"{"steward_tenant":"not-a-tenant","connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#.to_owned(),
        ),
        (
            "/api/v1/grants".to_owned(),
            stoken.clone(),
            format!(r#"{{"researcher_tenant":"{researcher}","connector":"Quick Books"}}"#),
        ),
        (
            "/api/v1/grants".to_owned(),
            stoken.clone(),
            format!(r#"{{"researcher_tenant":"{steward}","connector":"quickbooks"}}"#),
        ),
        (
            format!("/api/v1/grants/{grant_id}/budget"),
            stoken,
            r#"{"additional":0}"#.to_owned(),
        ),
    ];
    for (uri, token, body) in malformed {
        let (status, _) = post(&app, &uri, &token, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {body}");
    }
    assert_eq!(capture.events(), events);
}

#[tokio::test]
async fn dataset_upload_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let key = keypair.public_key();
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let app = common::upload_research_app(SECRET, vec![(steward, keypair)], vault.clone());
    let token = token_for(steward);

    // Two uploads: the second commits and prunes the first, and an object
    // that an earlier attempt at its version left.
    let first = common::cohorts_upload(steward, &key, "upload_cohorts", None);
    let (status, _) =
        common::put_upload(&app, Some(&token), "upload_cohorts", first.body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let second = common::cohorts_upload(steward, &key, "upload_cohorts", Some(&first.version));
    let dataset = ConnectorSlug::new("upload_cohorts").expect("slug");
    vault
        .put(
            &TenantPaths::connector_snapshot_object(
                steward,
                &dataset,
                &second.version,
                ObjectId::generate(),
            ),
            Bytes::from_static(b"sealed"),
        )
        .await
        .expect("put");
    let (status, _) =
        common::put_upload(&app, Some(&token), "upload_cohorts", second.body.clone()).await;
    assert_eq!(status, StatusCode::OK);

    // Refusals: a body that is not an upload, a dataset outside the upload
    // namespace, and a stale version.
    let (status, _) = common::put_upload(
        &app,
        Some(&token),
        "upload_cohorts",
        b"not an upload".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) =
        common::put_upload(&app, Some(&token), "research_extract", first.body.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) =
        common::put_upload(&app, Some(&token), "upload_cohorts", first.body.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Publishing a dataset the steward does not hold.
    let (status, _) = post(
        &app,
        "/api/v1/catalog",
        &token,
        r#"{"connector":"upload_other","title":"Cohorts","license_fee_cents":0,"compute_rate_cents":0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for upload in [&first, &second] {
        assert_event(
            &capture,
            "data.access",
            "ok",
            &format!(
                "upload object dataset=upload_cohorts snapshot={} object={} ciphertext_bytes={}",
                upload.version,
                upload.object,
                object_bytes(&upload.body)
            ),
        );
        assert_event(
            &capture,
            "data.access",
            "committed",
            &format!(
                "dataset=upload_cohorts snapshot={} objects=1",
                upload.version
            ),
        );
    }
    assert_event(
        &capture,
        "data.access",
        "pruned",
        &format!(
            "dataset=upload_cohorts superseded_snapshot={} objects=1",
            first.version
        ),
    );
    assert_event(
        &capture,
        "data.access",
        "pruned",
        &format!(
            "dataset=upload_cohorts snapshot={} uncommitted_objects=1",
            second.version
        ),
    );
    for reason in ["bad_magic", "stale_version"] {
        assert_event(
            &capture,
            "data.access",
            "denied",
            &format!("upload refused dataset=upload_cohorts reason={reason}"),
        );
    }
    assert_event(
        &capture,
        "data.access",
        "denied",
        "upload refused dataset=research_extract reason=not_upload_dataset",
    );
    assert_event(
        &capture,
        "research.catalog",
        "denied",
        "publish refused connector=upload_other reason=not_held",
    );
    // Nothing from the body, such as a declared column name, reaches the
    // stream.
    assert!(
        capture
            .events()
            .iter()
            .all(|e| !e.detail.contains("condition")),
        "{:?}",
        capture.events()
    );
}

/// The object envelope's length in an upload body.
fn object_bytes(body: &[u8]) -> usize {
    let header = u32::from_be_bytes(body[4..8].try_into().expect("4 bytes")) as usize;
    let at = 8 + header;
    let manifest = u32::from_be_bytes(body[at..at + 4].try_into().expect("4 bytes")) as usize;
    body.len() - (at + 4 + manifest)
}

#[tokio::test]
async fn dataset_listing_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let app = build_app(app_state(SECRET, vault.clone()));
    let token = token_for(steward);
    let cap = platform_api::MAX_LISTED_OBJECTS;
    let version = common::next_version(None);

    // Listings of no dataset, one, and one more than the cap.
    let mut statuses = Vec::new();
    for held in [0, 1, cap + 1] {
        for i in 0..held {
            let dataset = ConnectorSlug::new(&format!("upload_{i}")).expect("slug");
            vault
                .put(
                    &TenantPaths::connector_manifest(steward, &dataset, &version),
                    Bytes::from_static(b"sealed"),
                )
                .await
                .expect("put");
        }
        let (status, _) = send(
            &app,
            "GET",
            "/api/v1/datasets",
            &[bearer(&token)],
            Vec::new(),
        )
        .await;
        statuses.push(status);
    }
    assert_eq!(
        statuses,
        [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::UNPROCESSABLE_ENTITY
        ]
    );
    for count in [0, 1] {
        assert_tenant_event(
            &capture,
            "data.access",
            "ok",
            steward,
            &format!("list_datasets count={count}"),
        );
    }
    assert_tenant_event(
        &capture,
        "data.access",
        "denied",
        steward,
        &format!(
            "list_datasets datasets={} objects=0 exceeds cap={cap}",
            cap + 1
        ),
    );
}

#[tokio::test]
async fn connector_snapshot_commit_and_prune_are_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    // Two syncs: the second commits and prunes the first.
    let _vault = synced_vault(tenant, &keypair, 2).await;
    let events = capture.events();
    for outcome in ["committed", "pruned"] {
        assert!(
            events.iter().any(|e| e.audit_kind == "connector.sync"
                && e.outcome == outcome
                && e.detail.starts_with("connector=quickbooks ")),
            "no connector.sync {outcome} in {events:?}"
        );
    }
}

#[tokio::test]
async fn production_mode_refusal_is_audited_without_values() {
    let capture = AuditCapture::install();
    let config = platform_config::PlatformConfig::from_source(|key| {
        (key == "JWT_HS256_SECRET").then(|| "audit-refusal-secret".to_owned())
    })
    .expect("config loads");
    assert!(platform_api::wiring::build_state(config).await.is_err());
    let events = capture.events();
    assert!(capture.contains("service.start", "denied"), "{events:?}");
    assert!(!capture.contains("service.start", "ok"), "{events:?}");
    assert!(
        !format!("{events:?}").contains("audit-refusal-secret"),
        "{events:?}"
    );
}

/// Startup refuses a registry store it cannot keep (ADR 0016), each
/// refusal audited as `service.start` "denied": one newer than the binary,
/// naming both versions, and one that is unreachable, naming no backend
/// detail.
#[tokio::test]
async fn registry_store_refusals_are_audited() {
    let capture = AuditCapture::install();
    let newer: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    newer
        .put(
            &TenantPaths::registry_schema(),
            Bytes::from_static(br#"{"schema":3}"#),
        )
        .await
        .expect("seed");
    assert!(
        platform_api::wiring::open_registry_store(newer)
            .await
            .is_err()
    );

    let down = Arc::new(common::FlakyVault::new(
        common::Faults {
            get: true,
            put: true,
            ..common::Faults::default()
        },
        common::misconfigured,
    ));
    assert!(
        platform_api::wiring::open_registry_store(down)
            .await
            .is_err()
    );

    let events = capture.events();
    let denied: Vec<&str> = events
        .iter()
        .filter(|e| e.audit_kind == "service.start" && e.outcome == "denied")
        .map(|e| e.detail.as_str())
        .collect();
    assert_eq!(denied.len(), 2, "{events:?}");
    assert!(
        denied[0].contains("version 3") && denied[0].contains("version 1"),
        "{denied:?}"
    );
    assert_eq!(denied[1], "registry store unreachable", "{denied:?}");
    assert!(!capture.contains("service.start", "ok"), "{events:?}");
    assert!(
        !format!("{events:?}").contains("simulated permission denied"),
        "{events:?}"
    );
}

#[tokio::test]
async fn an_unreadable_enrollment_record_is_audited_on_upload() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let key = keypair.public_key();
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let app = common::upload_research_app(SECRET, vec![(steward, keypair)], vault.clone());
    vault
        .put(
            &TenantPaths::tenant_enrollment(steward),
            Bytes::from_static(b"not an enrollment record"),
        )
        .await
        .expect("put");
    let sealed = common::cohorts_upload(steward, &key, "upload_cohorts", None);
    let (status, _) = common::put_upload(
        &app,
        Some(&token_for(steward)),
        "upload_cohorts",
        sealed.body,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_tenant_event(
        &capture,
        "data.access",
        "failed",
        steward,
        "upload failed dataset=upload_cohorts reason=enrollment_unreadable",
    );
}

#[tokio::test]
async fn an_upload_in_another_suite_than_the_snapshot_is_audited() {
    let capture = AuditCapture::install();
    let vault = Arc::new(ObjectStoreVault::new_in_memory());
    let app = build_app(common::app_state(SECRET, vault.clone()));
    let steward = TenantId::generate();
    let token = token_for(steward);
    let hpk2 = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
    let first = common::cohorts_upload(steward, &hpk2, "upload_cohorts", None);
    let (status, _) = common::put_upload(&app, Some(&token), "upload_cohorts", first.body).await;
    assert_eq!(status, StatusCode::OK);
    // A dataset uploaded in HPK1 before development refused the suite.
    common::relabel_snapshot_as_hpk1(&*vault, steward, "upload_cohorts").await;
    let second = common::cohorts_upload(steward, &hpk2, "upload_cohorts", Some(&first.version));
    let (status, _) = common::put_upload(&app, Some(&token), "upload_cohorts", second.body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    assert_tenant_event(
        &capture,
        "crypto.suite_refused",
        "denied",
        steward,
        "refused an upload sealed in a suite other than the dataset's current snapshot",
    );
    assert_tenant_event(
        &capture,
        "data.access",
        "denied",
        steward,
        "upload refused dataset=upload_cohorts reason=snapshot_suite_mismatch",
    );
}

/// Holds each key open for `hold` before the dev provider opens it.
struct SlowKeys {
    inner: DevKeyProvider,
    hold: Duration,
}

#[async_trait]
impl EnclaveKeyProvider for SlowKeys {
    fn key_suite(&self, tenant: TenantId) -> Option<EnvelopeSuite> {
        self.inner.key_suite(tenant)
    }

    async fn open_envelope(
        &self,
        tenant: TenantId,
        info: &[u8],
        envelope: &[u8],
    ) -> Result<SecretBytes, ApiError> {
        tokio::time::sleep(self.hold).await;
        self.inner.open_envelope(tenant, info, envelope).await
    }
}

/// A query service (ZK off) over one QuickBooks sync for `tenant`, with
/// `limits` and `max_concurrent_queries` slots, holding each key open for
/// `hold`.
async fn limited_query_service(
    tenant: TenantId,
    max_concurrent_queries: usize,
    limits: QueryLimits,
    hold: Duration,
) -> ConnectorQueryService {
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let keys = SlowKeys {
        inner: DevKeyProvider::new(tenant, keypair),
        hold,
    };
    ConnectorQueryService::new(
        vault,
        Arc::new(keys),
        dev_attestation(),
        EngineSettings {
            zk: ZkMode::Disabled,
            max_concurrent_queries,
            limits,
        },
        false,
    )
}

/// Every resource-limit refusal, wherever in the query it happens, is one
/// `engine.query` denial naming the limit, with the caller's tenant and no
/// SQL text. The paused clock runs the waits without real time.
#[tokio::test(start_paused = true)]
async fn resource_limit_refusals_are_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let sql = "SELECT currency, SUM(total) AS revenue FROM quickbooks GROUP BY currency";
    // Each open is held this long: two outlast a one-second limit and fit
    // the default time limit.
    let hold = Duration::from_secs(20);
    let defaults = QueryLimits::default();

    // A result limit in the engine, then an input limit before key release.
    for limits in [
        QueryLimits {
            max_result_rows: 1,
            ..defaults
        },
        QueryLimits {
            max_input_bytes: 1,
            ..defaults
        },
    ] {
        let service = limited_query_service(tenant, 4, limits, Duration::ZERO).await;
        assert!(service.query(tenant, &connector, sql).await.is_err());
    }
    // The time limit, while a key opens.
    let limits = QueryLimits {
        timeout: Duration::from_secs(1),
        ..defaults
    };
    let timed = limited_query_service(tenant, 1, limits, hold).await;
    assert!(timed.query(tenant, &connector, sql).await.is_err());
    // The wait for the only slot, which another query holds.
    let limits = QueryLimits {
        slot_wait: Duration::from_secs(1),
        ..defaults
    };
    let busy = limited_query_service(tenant, 1, limits, hold).await;
    let (first, second) = tokio::join!(busy.query(tenant, &connector, sql), async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        busy.query(tenant, &connector, sql).await
    });
    assert!(first.is_ok() && second.is_err());

    // A research query refused after its charge.
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        Arc::new(ObjectStoreVault::new_in_memory()),
        2,
        100,
    ));
    assert!(
        research
            .grant(steward, researcher, &connector, Some(10))
            .await
            .is_ok()
    );
    let limits = QueryLimits {
        max_result_rows: 0,
        ..defaults
    };
    let service = limited_query_service(steward, 4, limits, Duration::ZERO)
        .await
        .with_research(research);
    let research_sql = "SELECT currency, COUNT(*) AS n FROM quickbooks GROUP BY currency";
    assert!(
        service
            .research_query(
                researcher,
                ResearchRequest::plain(steward, connector.clone(), research_sql)
            )
            .await
            .is_err()
    );

    let events = capture.events();
    let denied: Vec<_> = events
        .iter()
        .filter(|e| e.audit_kind == "engine.query" && e.outcome == "denied")
        .collect();
    let details: Vec<&str> = denied.iter().map(|e| e.detail.as_str()).collect();
    assert_eq!(
        details,
        [
            "connector=quickbooks reason=resource limit=result_rows zk=false".to_owned(),
            "connector=quickbooks reason=resource limit=input_bytes zk=false".to_owned(),
            "connector=quickbooks reason=resource limit=time zk=false".to_owned(),
            "connector=quickbooks reason=resource limit=slot_wait zk=false".to_owned(),
            format!(
                "research steward={steward} connector=quickbooks reason=resource \
                 limit=result_rows budget_remaining=9"
            ),
        ],
        "{events:?}"
    );
    let tenants: Vec<String> = denied.iter().map(|e| e.tenant_id.clone()).collect();
    let mut expected = vec![tenant.to_string(); 4];
    expected.push(researcher.to_string());
    assert_eq!(tenants, expected);
    for event in &events {
        assert!(
            !event.detail.contains("SELECT") && !event.detail.contains("revenue"),
            "{event:?}"
        );
    }
}

/// Releases no key, as when key release is down: every open fails.
struct NoKeyRelease(DevKeyProvider);

#[async_trait]
impl EnclaveKeyProvider for NoKeyRelease {
    fn key_suite(&self, tenant: TenantId) -> Option<EnvelopeSuite> {
        self.0.key_suite(tenant)
    }

    async fn open_envelope(
        &self,
        _tenant: TenantId,
        _info: &[u8],
        _envelope: &[u8],
    ) -> Result<SecretBytes, ApiError> {
        Err(ApiError::Backend)
    }
}

/// A zero-knowledge query service over one QuickBooks sync for `tenant`,
/// with cohort threshold `min_cohort`; with `release` false it releases no
/// key.
async fn gated_query_service(
    tenant: TenantId,
    min_cohort: u64,
    release: bool,
) -> ConnectorQueryService {
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let dev = DevKeyProvider::new(tenant, keypair);
    let keys: Arc<dyn EnclaveKeyProvider> = if release {
        Arc::new(dev)
    } else {
        Arc::new(NoKeyRelease(dev))
    };
    ConnectorQueryService::new(
        vault,
        keys,
        dev_attestation(),
        EngineSettings {
            zk: ZkMode::Enabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    )
    .with_min_cohort(min_cohort)
}

/// Once past the attestation gate (a research query also past its charge),
/// every other way a query stops is one `engine.query` record too, never
/// naming the SQL: a refusal is "denied" with its reason class, own-data
/// and research alike, and a failure (5xx) is "failed", so a research query
/// charged and then failed still reaches the meter.
#[tokio::test]
async fn query_refusals_are_audited_with_their_reason_class() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let aggregate = "SELECT currency, COUNT(*) AS n FROM quickbooks GROUP BY currency";
    let row_level = "SELECT currency, total FROM quickbooks";

    let gated = gated_query_service(tenant, 2, true).await;
    for sql in [
        row_level,
        "DROP TABLE quickbooks",
        "SELECT currency, SUM(total) AS revenue FROM quickbooks GROUP BY currency",
        "SELECT nope FROM quickbooks",
    ] {
        assert!(gated.query(tenant, &connector, sql).await.is_err(), "{sql}");
    }
    let below_floor =
        gated_query_service(tenant, platform_config::MIN_COHORT_FLOOR - 1, true).await;
    assert!(
        below_floor
            .query(tenant, &connector, aggregate)
            .await
            .is_err()
    );

    // Research: a plan refusal, then a key that is never released; both are
    // charged.
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        Arc::new(ObjectStoreVault::new_in_memory()),
        2,
        100,
    ));
    assert!(
        research
            .grant(steward, researcher, &connector, Some(10))
            .await
            .is_ok()
    );
    let plain = |sql| ResearchRequest::plain(steward, connector.clone(), sql);
    let service = gated_query_service(steward, 2, true)
        .await
        .with_research(research.clone());
    let refused = service.research_query(researcher, plain(row_level)).await;
    assert!(matches!(refused, Err(ApiError::QueryRejected(_))));
    let no_key = gated_query_service(steward, 2, false)
        .await
        .with_research(research);
    let failed = no_key.research_query(researcher, plain(aggregate)).await;
    assert!(matches!(failed, Err(ApiError::Backend)));

    let events = capture.events();
    let records: Vec<String> = events
        .iter()
        .filter(|e| e.audit_kind == "engine.query")
        .map(|e| format!("{} {}: {}", e.tenant_id, e.outcome, e.detail))
        .collect();
    let research = format!("research steward={steward} connector=quickbooks");
    assert_eq!(
        records,
        [
            format!("{tenant} denied: connector=quickbooks reason=plan zk=true"),
            format!("{tenant} denied: connector=quickbooks reason=plan zk=true"),
            format!("{tenant} denied: connector=quickbooks reason=count_column zk=true"),
            format!("{tenant} denied: connector=quickbooks reason=execution zk=true"),
            format!("{tenant} denied: connector=quickbooks reason=threshold_configuration zk=true"),
            format!("{researcher} denied: {research} reason=plan budget_remaining=9"),
            format!("{researcher} failed: {research} budget_remaining=8"),
        ],
        "{events:?}"
    );
    for event in &events {
        for sql in ["SELECT", "DROP TABLE", "nope", "revenue"] {
            assert!(!event.detail.contains(sql), "{event:?}");
        }
    }
}

/// A snapshot no key can be released for is refused before any key release,
/// with a `data.access` failure naming why.
#[tokio::test]
async fn a_snapshot_with_no_releasable_key_is_audited() {
    let capture = AuditCapture::install();
    let owner = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(owner, &keypair, 1).await;
    // The provider holds a key, but another tenant's.
    let keys = DevKeyProvider::new(TenantId::generate(), keypair);
    let service = ConnectorQueryService::new(
        vault,
        Arc::new(keys),
        dev_attestation(),
        EngineSettings {
            zk: ZkMode::Disabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    );
    let connector = ConnectorSlug::new("quickbooks").expect("slug");
    let refused = service
        .query(owner, &connector, "SELECT COUNT(*) AS n FROM quickbooks")
        .await;
    assert!(matches!(refused, Err(ApiError::Backend)));
    assert_tenant_event(
        &capture,
        "data.access",
        "failed",
        owner,
        "no tenant key can be released to open the snapshot",
    );
}

#[tokio::test]
async fn sealed_research_recipient_refusals_are_audited_with_fingerprints_only() {
    use base64::Engine as _;
    use platform_api::sealed::recipient_key_fingerprint;

    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let (app, service, vault) = common::sealed_result_app(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::Hpk2),
    )
    .await;
    let browser = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
    let substitute = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
    let presented = browser.clone();
    let fingerprint = recipient_key_fingerprint(&browser);

    // No enrolled key.
    let before = count_outcome(&capture, "auth.decision", "denied");
    assert!(
        service
            .verify_recipient(researcher, &presented)
            .await
            .is_err()
    );
    assert_audited_once(
        &capture,
        before,
        "denied",
        researcher,
        &format!(
            "sealed research query refused: no enrolled key recipient_fingerprint={fingerprint}"
        ),
    );

    // An enrolled key other than the one presented.
    assert_eq!(
        common::enroll_key(&app, &token_for(researcher), &substitute).await,
        StatusCode::NO_CONTENT
    );
    let before = count_outcome(&capture, "auth.decision", "denied");
    assert!(
        service
            .verify_recipient(researcher, &presented)
            .await
            .is_err()
    );
    assert_audited_once(
        &capture,
        before,
        "denied",
        researcher,
        &format!(
            "sealed research query refused: recipient key is not the enrolled key \
             recipient_fingerprint={fingerprint} enrolled_fingerprint={}",
            recipient_key_fingerprint(&substitute)
        ),
    );

    // An enrollment record that does not parse.
    vault
        .put(
            &TenantPaths::tenant_enrollment(researcher),
            Bytes::from_static(b"not a record"),
        )
        .await
        .expect("put");
    let before = count_outcome(&capture, "auth.decision", "failed");
    assert!(
        service
            .verify_recipient(researcher, &presented)
            .await
            .is_err()
    );
    assert_audited_once(
        &capture,
        before,
        "failed",
        researcher,
        "sealed research query refused: enrollment record unreadable",
    );

    // Fingerprints only: neither key's bytes reach the audit stream.
    let events = format!("{:?}", capture.events());
    for key in [&browser, &substitute] {
        let raw = key.to_raw();
        for encoded in [
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw),
            base64::engine::general_purpose::STANDARD.encode(&raw),
        ] {
            assert!(!events.contains(&encoded[..32]), "{events}");
        }
    }
}

/// Exactly one `auth.decision` event with `outcome` was recorded since the
/// count was `before`, and it is `tenant`'s with this detail.
fn assert_audited_once(
    capture: &AuditCapture,
    before: usize,
    outcome: &str,
    tenant: TenantId,
    detail: &str,
) {
    assert_eq!(
        count_outcome(capture, "auth.decision", outcome) - before,
        1,
        "{detail:?} audited other than once in {:?}",
        capture.events()
    );
    assert_tenant_event(capture, "auth.decision", outcome, tenant, detail);
}

/// An app over `tenant`'s sealed QuickBooks sync, in ZK mode, whose
/// own-data budgets are in `ledger` and start at `limit` (ADR 0018).
async fn own_data_budget_app(
    tenant: TenantId,
    ledger: Arc<dyn BudgetLedger>,
    limit: u64,
) -> Router {
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let query = ConnectorQueryService::new(
        vault.clone(),
        Arc::new(DevKeyProvider::new(tenant, keypair)),
        dev_attestation(),
        EngineSettings {
            zk: ZkMode::Enabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        false,
    )
    .with_min_cohort(2)
    .with_own_data_budget(ledger, limit);
    build_app(AppState {
        query: Some(Arc::new(query)),
        ..app_state(SECRET, vault)
    })
}

const OWN_COUNT: &str =
    r#"{"connector":"quickbooks","sql":"SELECT COUNT(*) AS n FROM quickbooks"}"#;

/// An exhausted own-data budget is one `own_data.budget` "denied" record
/// and no `engine.query`, which counts only queries charged and run; an
/// operator top-up is one "ok" record; a ledger outage is one "failed"
/// record that names the outage.
#[tokio::test]
async fn own_data_budget_refusals_and_outages_are_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let token = token_for(tenant);
    let app = own_data_budget_app(tenant, Arc::new(InMemoryBudgetLedger::default()), 1).await;
    let (status, _) = post_query(&app, Some(&token), OWN_COUNT).await;
    assert_eq!(status, StatusCode::OK);
    let queries = count_kind(&capture, "engine.query");
    let (status, _) = post_query(&app, Some(&token), OWN_COUNT).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_tenant_event(
        &capture,
        "own_data.budget",
        "denied",
        tenant,
        "exhausted connector=quickbooks limit=1 spent=1",
    );
    assert_eq!(count_kind(&capture, "engine.query"), queries);

    // The operator's top-up is audited under the tenant it raises.
    let (status, _) = post(
        &app,
        &format!("/admin/tenants/{tenant}/connectors/quickbooks/query-budget"),
        &common::admin_token(SECRET),
        r#"{"additional":2}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_tenant_event(
        &capture,
        "own_data.budget",
        "ok",
        tenant,
        "top_up connector=quickbooks added=2 limit=3",
    );

    let outage = TenantId::generate();
    let app = own_data_budget_app(outage, Arc::new(RegistryOutage), 1).await;
    let (status, _) = post_query(&app, Some(&token_for(outage)), OWN_COUNT).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_tenant_event(
        &capture,
        "own_data.budget",
        "failed",
        outage,
        "charge failed connector=quickbooks reason=ledger_unavailable",
    );
    assert_eq!(
        count_kind(&capture, "own_data.budget"),
        3,
        "{:?}",
        capture.events()
    );
}

/// Deleting a dataset: the refusal of one the steward does not hold
/// (`data.access` denied), the deletion recorded and its objects deleted
/// (`data.access` ok), the listing withdrawn and a pending request denied
/// (`research.catalog` ok), each grant revoked (`tenant.provisioned` ok, as
/// every revoke is), a research query on the deleted dataset refused as
/// without a grant (`auth.decision` denied), an upload to its name
/// refused (`data.access` denied), and a deletion stopped by storage or by
/// the registry (`data.access` failed).
#[tokio::test]
async fn dataset_deletion_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let (granted, pending) = (TenantId::generate(), TenantId::generate());
    let app = common::research_app(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        dev_attestation(),
        false,
    )
    .await;
    let stoken = token_for(steward);
    let (status, listing) = post(
        &app,
        "/api/v1/catalog",
        &stoken,
        r#"{"connector":"health","title":"Cohorts","license_fee_cents":0,"compute_rate_cents":0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "publish: {listing}");
    let listing_id = listing["listing_id"].as_str().expect("listing id");
    let (status, request) = post(
        &app,
        &format!("/api/v1/catalog/{listing_id}/request"),
        &token_for(pending),
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "request: {request}");
    let request_id = request["request_id"].as_str().expect("request id");
    let (status, grant) = post(&app, "/api/v1/grants", &stoken, &grant_body(granted, 5)).await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");

    let (status, _) = call(&app, "DELETE", "/api/v1/datasets/billing", &stoken, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_tenant_event(
        &capture,
        "data.access",
        "denied",
        steward,
        "delete refused dataset=billing reason=not_held",
    );

    let (status, body) = call(&app, "DELETE", "/api/v1/datasets/health", &stoken, None).await;
    assert_eq!(status, StatusCode::OK, "delete: {body}");
    assert_tenant_event(
        &capture,
        "data.access",
        "ok",
        steward,
        "delete recorded dataset=health",
    );
    assert_tenant_event(
        &capture,
        "research.catalog",
        "ok",
        steward,
        &format!("unpublished listing={listing_id} connector=health reason=dataset_deleted"),
    );
    assert_tenant_event(
        &capture,
        "research.catalog",
        "ok",
        steward,
        &format!("denied request={request_id} researcher={pending} reason=dataset_deleted"),
    );
    assert_tenant_event(
        &capture,
        "tenant.provisioned",
        "ok",
        steward,
        &format!("revoked grant={grant_id} connector=health reason=dataset_deleted"),
    );
    assert_tenant_event(
        &capture,
        "data.access",
        "ok",
        steward,
        "deleted dataset=health manifests=1 objects=2",
    );

    // A deleted dataset takes no grant: a re-grant and an approval are
    // refused and audited.
    let (status, _) = post(&app, "/api/v1/grants", &stoken, &grant_body(granted, 5)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_tenant_event(
        &capture,
        "tenant.provisioned",
        "denied",
        steward,
        &format!("grant refused researcher={granted} connector=health reason=dataset_deleted"),
    );
    let approve = format!("/api/v1/research/requests/{request_id}/approve");
    let (status, _) = post(&app, &approve, &stoken, "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_tenant_event(
        &capture,
        "research.catalog",
        "denied",
        steward,
        &format!(
            "approve refused request={request_id} researcher={pending} reason=dataset_deleted"
        ),
    );

    // An upload to a deleted dataset's name is refused.
    let uploader = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let key = keypair.public_key();
    let uploads = common::upload_research_app(
        SECRET,
        vec![(uploader, keypair)],
        Arc::new(ObjectStoreVault::new_in_memory()),
    );
    let utoken = token_for(uploader);
    let first = common::cohorts_upload(uploader, &key, "upload_cohorts", None);
    let (status, _) =
        common::put_upload(&uploads, Some(&utoken), "upload_cohorts", first.body).await;
    assert_eq!(status, StatusCode::OK);
    let uri = "/api/v1/datasets/upload_cohorts";
    let (status, _) = call(&uploads, "DELETE", uri, &utoken, None).await;
    assert_eq!(status, StatusCode::OK);
    let again = common::cohorts_upload(uploader, &key, "upload_cohorts", Some(&first.version));
    let (status, _) =
        common::put_upload(&uploads, Some(&utoken), "upload_cohorts", again.body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_tenant_event(
        &capture,
        "data.access",
        "denied",
        uploader,
        "upload refused dataset=upload_cohorts reason=dataset_deleted",
    );

    // Stopped by storage, then by the registry: each a failure.
    let stopped = TenantId::generate();
    let flaky = common::research_app_over(
        SECRET,
        stopped,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        common::flaky_vault(common::Faults {
            delete: true,
            ..common::Faults::default()
        }),
        ResearchStores::in_memory(),
        dev_attestation(),
    )
    .await;
    let (status, _) = call(
        &flaky,
        "DELETE",
        "/api/v1/datasets/health",
        &token_for(stopped),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_tenant_event(
        &capture,
        "data.access",
        "failed",
        stopped,
        "delete failed dataset=health reason=storage",
    );
    let unregistered = TenantId::generate();
    let outage = common::research_app_over(
        SECRET,
        unregistered,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        Arc::new(ObjectStoreVault::new_in_memory()),
        common::research_outage(),
        dev_attestation(),
    )
    .await;
    let token = token_for(unregistered);
    let (status, _) = call(&outage, "DELETE", "/api/v1/datasets/health", &token, None).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_tenant_event(
        &capture,
        "data.access",
        "failed",
        unregistered,
        "delete failed dataset=health reason=registry",
    );
}

/// The in-memory ledger, except that the first charge marks the steward's
/// `health` dataset deleted once it has charged: a deletion recorded while
/// a charged research query is about to read the dataset.
struct MarkDeletedAfterCharge {
    inner: platform_tenancy::InMemoryBudgetLedger,
    vault: Arc<dyn VaultStore>,
    steward: TenantId,
    armed: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl platform_tenancy::BudgetLedger for MarkDeletedAfterCharge {
    async fn open(
        &self,
        grant_id: &str,
        limit: u64,
    ) -> Result<platform_tenancy::Opened, platform_tenancy::TenancyError> {
        self.inner.open(grant_id, limit).await
    }
    async fn charge(
        &self,
        grant_id: &str,
        cost: u64,
    ) -> Result<platform_tenancy::BudgetState, platform_tenancy::BudgetError> {
        let charged = self.inner.charge(grant_id, cost).await;
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let health = ConnectorSlug::new("health").expect("slug");
            platform_connectors::snapshot::record_deletion(&*self.vault, self.steward, &health)
                .await
                .expect("record");
        }
        charged
    }
    async fn top_up(
        &self,
        grant_id: &str,
        additional: u64,
    ) -> Result<platform_tenancy::ToppedUp, platform_tenancy::BudgetError> {
        self.inner.top_up(grant_id, additional).await
    }
    async fn top_up_once(
        &self,
        grant_id: &str,
        key: &str,
        additional: u64,
    ) -> Result<platform_tenancy::ToppedUp, platform_tenancy::BudgetError> {
        self.inner.top_up_once(grant_id, key, additional).await
    }
    async fn state(
        &self,
        grant_id: &str,
    ) -> Result<Option<platform_tenancy::BudgetState>, platform_tenancy::TenancyError> {
        self.inner.state(grant_id).await
    }
}

/// A publish that raced a deletion, passing the "holds" check just before
/// the marker was written, finds the marker once its listing is written:
/// it withdraws the listing and the refusal is audited, naming it.
#[tokio::test]
async fn a_publish_racing_a_deletion_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let vault = Arc::new(common::MarkerLandsAfterFirstRead::default());
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        vault.clone(),
        ResearchStores::in_memory(),
        dev_attestation(),
    )
    .await;
    vault.record_deletion_hidden_once(steward, "health").await;

    let (status, _) = post(
        &app,
        "/api/v1/catalog",
        &token_for(steward),
        r#"{"connector":"health","title":"Cohorts","license_fee_cents":0,"compute_rate_cents":0}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(vault.revealed());
    let tenant = steward.to_string();
    let refused = capture
        .events()
        .into_iter()
        .find(|e| {
            e.audit_kind == "research.catalog"
                && e.outcome == "denied"
                && e.tenant_id == tenant
                && e.detail.starts_with("publish refused listing=")
        })
        .expect("the refusal is audited");
    assert!(
        refused
            .detail
            .ends_with(" connector=health reason=dataset_deleted"),
        "{}",
        refused.detail
    );
}

/// A grant the deletion did not revoke, such as one another instance made
/// just as the deletion was recorded, still reads nothing: the query is
/// refused as without a grant, audited, before the attestation gate and
/// the charge.
#[tokio::test]
async fn a_query_through_a_grant_the_deletion_missed_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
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
    let (status, _) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &grant_body(researcher, 5),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let slug = ConnectorSlug::new("health").expect("slug");
    let _deletion = platform_connectors::snapshot::record_deletion(&*vault, steward, &slug)
        .await
        .expect("record deletion");

    let queries_before = count_kind(&capture, "engine.query");
    let sql = "SELECT COUNT(*) AS n FROM health";
    let body = format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{sql}"}}"#);
    let (status, _) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_tenant_event(
        &capture,
        "auth.decision",
        "denied",
        researcher,
        &format!("grant refused steward={steward} connector=health reason=dataset_deleted"),
    );
    assert_eq!(
        count_kind(&capture, "engine.query"),
        queries_before,
        "uncharged"
    );
}

/// A charged research query whose dataset's deletion is recorded before it
/// reads the dataset is refused (`data.access` denied for the steward's
/// data) and fails closed, metered as a failed `engine.query`.
#[tokio::test]
async fn a_charged_research_query_on_a_deleted_dataset_is_audited() {
    let capture = AuditCapture::install();
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let stores = ResearchStores {
        budgets: Arc::new(MarkDeletedAfterCharge {
            inner: platform_tenancy::InMemoryBudgetLedger::default(),
            vault: vault.clone(),
            steward,
            armed: std::sync::atomic::AtomicBool::new(true),
        }),
        ..ResearchStores::in_memory()
    };
    let app = common::research_app_over(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::CURRENT),
        vault,
        stores,
        dev_attestation(),
    )
    .await;
    let (status, _) = post(
        &app,
        "/api/v1/grants",
        &token_for(steward),
        &grant_body(researcher, 5),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let sql = "SELECT COUNT(*) AS n FROM health";
    let body = format!(r#"{{"steward_tenant":"{steward}","connector":"health","sql":"{sql}"}}"#);
    let (status, answer) = post(
        &app,
        "/api/v1/research/query",
        &token_for(researcher),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    assert_tenant_event(
        &capture,
        "data.access",
        "denied",
        steward,
        "research query refused dataset=health reason=dataset_deleted",
    );
    assert_tenant_event(
        &capture,
        "engine.query",
        "failed",
        researcher,
        &format!("research steward={steward} connector=health budget_remaining=4"),
    );
}

/// A sync of a dataset its steward deleted is refused (`connector.sync`
/// denied), before anything is fetched.
#[tokio::test]
async fn a_sync_of_a_deleted_dataset_is_audited() {
    let capture = AuditCapture::install();
    let tenant = TenantId::generate();
    let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
    let vault = synced_vault(tenant, &keypair, 1).await;
    let quickbooks = ConnectorSlug::new("quickbooks").expect("slug");
    platform_connectors::snapshot::record_deletion(&*vault, tenant, &quickbooks)
        .await
        .expect("record");
    let job = SyncJob {
        tenant,
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };
    let pipeline = EnclavePipeline::new(dev_attestation(), vault, false);
    assert!(pipeline.run_sync(&job).await.is_err());
    assert_tenant_event(
        &capture,
        "connector.sync",
        "denied",
        tenant,
        "connector=quickbooks reason=dataset_deleted",
    );
}
