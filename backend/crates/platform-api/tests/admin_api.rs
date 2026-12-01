//! Integration tests for the admin console + Paddle MoR webhook: a valid
//! signed webhook provisions a tenant, admin endpoints require the admin
//! claim, connector toggles work, and every failure mode fails closed.

mod common;

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use platform_api::admin::{ProvisioningService, default_connector_slugs};
use platform_api::{AppState, build_app};
use platform_config::PlatformConfig;
use platform_core::TenantId;
use platform_storage::{ObjectStoreVault, VaultStore};
use platform_tenancy::{RegistryStore, TenantRegistry};

use common::{Faults, RegistryOutage, bearer, config_with_mor_secret, json_header, send_json};

const SECRET: &str = "jwt-secret";
const PADDLE_SECRET: &str = "pdl_ntfset_webhook_secret";

async fn build(with_billing: bool) -> (Router, Arc<dyn TenantRegistry>) {
    build_with_vault(with_billing, Arc::new(ObjectStoreVault::new_in_memory())).await
}

async fn build_with_vault(
    with_billing: bool,
    vault: Arc<dyn VaultStore>,
) -> (Router, Arc<dyn TenantRegistry>) {
    let config = if with_billing {
        config_with_mor_secret(PADDLE_SECRET)
    } else {
        common::default_config()
    };
    build_with_config(config, vault).await
}

/// Billing configured and the connector toggle route switched on.
fn toggles_config() -> PlatformConfig {
    PlatformConfig::from_source(|k| match k {
        "MOR_WEBHOOK_SECRET" => Some(PADDLE_SECRET.to_owned()),
        "FEATURE_ADMIN_CONNECTOR_TOGGLES" => Some("true".to_owned()),
        _ => None,
    })
    .expect("config")
}

async fn build_with_toggles() -> (Router, Arc<dyn TenantRegistry>) {
    build_with_config(
        toggles_config(),
        Arc::new(ObjectStoreVault::new_in_memory()),
    )
    .await
}

/// The app with the binary's tenant registry: durable, in `vault`'s
/// registry store.
async fn build_with_config(
    config: PlatformConfig,
    vault: Arc<dyn VaultStore>,
) -> (Router, Arc<dyn TenantRegistry>) {
    let store = RegistryStore::open(vault.clone())
        .await
        .expect("open the registry store");
    let registry = Arc::new(store.tenants(default_connector_slugs()));
    build_with_registry(config, vault, registry)
}

fn build_with_registry(
    config: PlatformConfig,
    vault: Arc<dyn VaultStore>,
    registry: Arc<dyn TenantRegistry>,
) -> (Router, Arc<dyn TenantRegistry>) {
    let provisioning = Some(Arc::new(ProvisioningService::new(
        registry.clone(),
        vault.clone(),
    )));
    let app = build_app(AppState {
        config: Arc::new(config),
        provisioning,
        ..common::app_state(SECRET, vault)
    });
    (app, registry)
}

/// Build a valid `Paddle-Signature` header for `body` at the current time.
fn paddle_signature(body: &[u8]) -> String {
    common::paddle_signature(PADDLE_SECRET, body)
}

const SUBSCRIPTION_CREATED: &str = r#"{"event_id":"evt_1","event_type":"subscription.created","occurred_at":"2026-07-30T12:00:00Z","data":{"id":"sub_abc","customer_id":"cus_xyz","status":"active","items":[{"price":{"id":"pri_pro"}}]}}"#;

#[tokio::test]
async fn valid_webhook_provisions_a_tenant() {
    let (app, registry) = build(true).await;
    let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();
    let sig = paddle_signature(&body);

    let (status, json) = send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", sig), json_header()],
        body,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "json: {json}");
    assert_eq!(json["action"], "provisioned");

    // The tenant now exists with disabled connectors seeded.
    let record = registry
        .get_by_subscription("sub_abc")
        .await
        .expect("ok")
        .expect("provisioned");
    assert_eq!(record.plan, "pri_pro");
    assert_eq!(record.connectors.get("quickbooks"), Some(&false));
}

/// A webhook body over the limit is refused as too large (413), not as
/// malformed, and provisions nothing.
#[tokio::test]
async fn an_oversized_webhook_is_413_and_provisions_nothing() {
    let (app, registry) = build(true).await;
    let body = vec![b' '; platform_api::admin::MAX_WEBHOOK_BYTES + 1];
    let sig = paddle_signature(&body);
    let (status, json) = send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", sig), json_header()],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "json: {json}");
    assert_eq!(json["error"], "webhook body exceeds the size limit");
    assert!(registry.list().await.expect("list").is_empty());
}

#[tokio::test]
async fn webhook_with_bad_signature_is_401_and_provisions_nothing() {
    let (app, registry) = build(true).await;
    let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();

    let (status, _) = send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", "ts=1700000000;h1=deadbeef".into())],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(registry.list().await.expect("list").is_empty());
}

#[tokio::test]
async fn webhook_without_signature_is_401() {
    let (app, _) = build(true).await;
    let (status, _) = send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[],
        SUBSCRIPTION_CREATED.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn webhook_without_configured_secret_fails_closed_503() {
    let (app, _) = build(false).await;
    let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();
    let sig = paddle_signature(&body); // signature is valid, but no secret configured
    let (status, json) = send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", sig)],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json["error"], "webhook secret not configured");
}

#[tokio::test]
async fn cancellation_webhook_suspends_the_tenant() {
    let (app, registry) = build(true).await;

    let create = SUBSCRIPTION_CREATED.as_bytes().to_vec();
    send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", paddle_signature(&create))],
        create,
    )
    .await;

    let cancel = br#"{"event_type":"subscription.canceled","occurred_at":"2026-08-01T00:00:00Z","data":{"id":"sub_abc"}}"#.to_vec();
    let (status, json) = send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", paddle_signature(&cancel))],
        cancel,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["action"], "canceled");

    let record = registry
        .get_by_subscription("sub_abc")
        .await
        .expect("ok")
        .expect("rec");
    assert_eq!(
        serde_json::to_value(record.status).unwrap(),
        serde_json::json!("canceled")
    );
}

/// Send a signed `subscription.*` event for `sub_abc`.
async fn send_status_event(
    app: &Router,
    event_type: &str,
    occurred_at: &str,
) -> (StatusCode, serde_json::Value) {
    let body = serde_json::json!({
        "event_id": format!("evt_{event_type}_{occurred_at}"),
        "event_type": event_type,
        "occurred_at": occurred_at,
        "data": { "id": "sub_abc", "customer_id": "cus_xyz", "status": "active",
                  "items": [{ "price": { "id": "pri_pro" } }] },
    })
    .to_string()
    .into_bytes();
    send_json(
        app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", paddle_signature(&body)), json_header()],
        body,
    )
    .await
}

async fn status_of(registry: &Arc<dyn TenantRegistry>) -> serde_json::Value {
    let record = registry
        .get_by_subscription("sub_abc")
        .await
        .expect("ok")
        .expect("rec");
    serde_json::to_value(record.status).unwrap()
}

#[tokio::test]
async fn resumed_webhook_reactivates_a_paused_tenant() {
    let (app, registry) = build(true).await;
    assert_eq!(provision_via_webhook(&app).await, StatusCode::OK);

    let (status, _) = send_status_event(&app, "subscription.paused", "2026-08-01T00:00:00Z").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_of(&registry).await, "suspended");

    let (status, json) =
        send_status_event(&app, "subscription.resumed", "2026-08-02T00:00:00Z").await;
    assert_eq!(status, StatusCode::OK, "json: {json}");
    assert_eq!(json["action"], "resumed");
    assert_eq!(status_of(&registry).await, "active");
}

#[tokio::test]
async fn late_webhooks_cannot_undo_a_newer_status_change() {
    let (app, registry) = build(true).await;
    assert_eq!(provision_via_webhook(&app).await, StatusCode::OK);
    send_status_event(&app, "subscription.paused", "2026-08-02T00:00:00Z").await;

    // Paddle does not guarantee delivery order, and retries for days.
    send_status_event(&app, "subscription.resumed", "2026-08-01T00:00:00Z").await;
    assert_eq!(status_of(&registry).await, "suspended");
    send_status_event(&app, "subscription.resumed", "2026-08-02T00:00:00Z").await;
    assert_eq!(
        status_of(&registry).await,
        "suspended",
        "a tie stays suspended"
    );
    send_status_event(&app, "subscription.created", "2026-07-30T12:00:00Z").await;
    send_status_event(&app, "subscription.activated", "2026-08-03T00:00:00Z").await;
    assert_eq!(status_of(&registry).await, "suspended");

    send_status_event(&app, "subscription.resumed", "2026-08-04T00:00:00Z").await;
    assert_eq!(status_of(&registry).await, "active");
    // Cancel is final, so it applies even when it arrives late.
    send_status_event(&app, "subscription.canceled", "2026-08-03T00:00:00Z").await;
    assert_eq!(status_of(&registry).await, "canceled");
}

#[tokio::test]
async fn newer_resume_or_pause_leaves_a_canceled_tenant_canceled() {
    let (app, registry) = build(true).await;
    assert_eq!(provision_via_webhook(&app).await, StatusCode::OK);
    send_status_event(&app, "subscription.canceled", "2026-08-01T00:00:00Z").await;

    for event_type in ["subscription.resumed", "subscription.paused"] {
        let (status, json) = send_status_event(&app, event_type, "2026-08-02T00:00:00Z").await;
        assert_eq!(status, StatusCode::OK, "json: {json}");
        assert_eq!(status_of(&registry).await, "canceled", "{event_type}");
    }
}

#[tokio::test]
async fn webhook_without_a_valid_occurred_at_is_400_and_changes_nothing() {
    let (app, registry) = build(true).await;
    assert_eq!(provision_via_webhook(&app).await, StatusCode::OK);

    for occurred_at in ["", "yesterday", "2026-08-01"] {
        let (status, _) = send_status_event(&app, "subscription.paused", occurred_at).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{occurred_at:?}");
    }
    assert_eq!(status_of(&registry).await, "active");
}

#[tokio::test]
async fn admin_endpoints_require_admin_claim() {
    let (app, _) = build(true).await;
    let regular = common::token_for(SECRET, TenantId::generate());

    // No token → 401.
    let (status, _) = send_json(&app, "GET", "/admin/tenants", &[], Vec::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid non-admin token → 403.
    let (status, _) = send_json(
        &app,
        "GET",
        "/admin/tenants",
        &[bearer(&regular)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_can_list_tenants_and_toggle_connectors() {
    let (app, registry) = build_with_toggles().await;
    let admin_token = common::admin_token(SECRET);

    // Provision one tenant via webhook.
    let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();
    send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", paddle_signature(&body))],
        body,
    )
    .await;
    let tenant = registry
        .get_by_subscription("sub_abc")
        .await
        .expect("ok")
        .expect("rec")
        .tenant_id;

    // List shows the tenant with (zero) storage usage.
    let (status, json) = send_json(
        &app,
        "GET",
        "/admin/tenants",
        &[bearer(&admin_token)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tenants = json["tenants"].as_array().expect("tenants");
    assert_eq!(tenants.len(), 1);
    assert_eq!(tenants[0]["storage_object_count"], 0);
    assert_eq!(tenants[0]["connectors"]["quickbooks"], false);

    // Toggle quickbooks on.
    let (status, json) = send_json(
        &app,
        "POST",
        &format!("/admin/tenants/{tenant}/connectors/quickbooks"),
        &[bearer(&admin_token), json_header()],
        br#"{"enabled":true}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "json: {json}");
    assert_eq!(json["connectors"]["quickbooks"], true);

    // Unknown connector is rejected.
    let (status, _) = send_json(
        &app,
        "POST",
        &format!("/admin/tenants/{tenant}/connectors/not_a_connector"),
        &[bearer(&admin_token), json_header()],
        br#"{"enabled":true}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

fn flaky(faults: Faults) -> Arc<dyn VaultStore> {
    common::flaky_vault(faults)
}

async fn provision_via_webhook(app: &Router) -> StatusCode {
    let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();
    let (status, _) = send_json(
        app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", paddle_signature(&body))],
        body,
    )
    .await;
    status
}

fn admin_auth() -> (&'static str, String) {
    bearer(&common::admin_token(SECRET))
}

#[tokio::test]
async fn failed_usage_lookup_is_an_error_not_zero() {
    let (app, _) = build_with_vault(
        true,
        flaky(Faults {
            usage: true,
            ..Faults::default()
        }),
    )
    .await;
    assert_eq!(provision_via_webhook(&app).await, StatusCode::OK);

    let (status, json) =
        send_json(&app, "GET", "/admin/tenants", &[admin_auth()], Vec::new()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "json: {json}");
    assert!(json.get("tenants").is_none());
}

#[tokio::test]
async fn connector_toggles_are_off_by_default_and_change_nothing() {
    let (app, _) = build(true).await;
    assert_eq!(provision_via_webhook(&app).await, StatusCode::OK);
    let (_, json) = send_json(&app, "GET", "/admin/tenants", &[admin_auth()], Vec::new()).await;
    let tenant = json["tenants"][0]["tenant_id"]
        .as_str()
        .expect("tenant id")
        .to_owned();

    // A known tenant and an unknown one alike: refused before any lookup.
    for target in [tenant.clone(), TenantId::generate().to_string()] {
        let (status, json) = send_json(
            &app,
            "POST",
            &format!("/admin/tenants/{target}/connectors/quickbooks"),
            &[admin_auth(), json_header()],
            br#"{"enabled":true}"#.to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "json: {json}");
        assert_eq!(json["error"], "connector toggles are not enabled");
    }

    let (_, json) = send_json(&app, "GET", "/admin/tenants", &[admin_auth()], Vec::new()).await;
    assert_eq!(json["tenants"][0]["connectors"]["quickbooks"], false);
}

/// A tenant registry whose store is down: provisioning, a status change,
/// the tenant list and a connector toggle all answer 502, never a success
/// and never the 404 of an unknown tenant.
#[tokio::test]
async fn a_tenant_registry_outage_is_502_never_404() {
    let (app, _) = build_with_registry(
        toggles_config(),
        Arc::new(ObjectStoreVault::new_in_memory()),
        Arc::new(RegistryOutage),
    );
    assert_eq!(provision_via_webhook(&app).await, StatusCode::BAD_GATEWAY);
    let (status, json) =
        send_status_event(&app, "subscription.paused", "2026-08-01T00:00:00Z").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "json: {json}");
    let (status, json) =
        send_json(&app, "GET", "/admin/tenants", &[admin_auth()], Vec::new()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "json: {json}");
    assert!(json.get("tenants").is_none());
    let (status, json) = send_json(
        &app,
        "POST",
        &format!(
            "/admin/tenants/{}/connectors/quickbooks",
            TenantId::generate()
        ),
        &[admin_auth(), json_header()],
        br#"{"enabled":true}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "json: {json}");
}

/// Tenants live in the registry store (ADR 0016), so an instance started
/// later over the same bucket, after a restart, finds what an earlier one
/// provisioned, with its status, and a webhook retry provisions nothing new.
#[tokio::test]
async fn provisioned_tenants_survive_a_restart() {
    let bucket: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let tenant_id = {
        let (app, _) = build_with_vault(true, bucket.clone()).await;
        let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();
        let (status, json) = send_json(
            &app,
            "POST",
            "/admin/webhooks/mor",
            &[("Paddle-Signature", paddle_signature(&body))],
            body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "json: {json}");
        let (status, _) =
            send_status_event(&app, "subscription.paused", "2026-08-01T00:00:00Z").await;
        assert_eq!(status, StatusCode::OK);
        json["tenant_id"].clone()
    };

    let (restarted, registry) = build_with_vault(true, bucket).await;
    assert_eq!(status_of(&registry).await, "suspended");
    let (status, json) = send_json(
        &restarted,
        "GET",
        "/admin/tenants",
        &[admin_auth()],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "json: {json}");
    let tenants = json["tenants"].as_array().expect("tenants");
    assert_eq!(tenants.len(), 1, "json: {json}");
    assert_eq!(tenants[0]["tenant_id"], tenant_id);
    assert_eq!(tenants[0]["status"], "suspended");

    // A late event is still stale against the stored change, and the
    // webhook's retry finds the same tenant.
    send_status_event(&restarted, "subscription.resumed", "2026-07-31T00:00:00Z").await;
    assert_eq!(status_of(&registry).await, "suspended");
    let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();
    let (status, json) = send_json(
        &restarted,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", paddle_signature(&body))],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "json: {json}");
    assert_eq!(json["tenant_id"], tenant_id);
}

/// The registry store's bucket refusing writes: provisioning answers 502
/// and records nothing, and reads still answer.
#[tokio::test]
async fn a_registry_store_that_refuses_writes_answers_502() {
    let vault = Arc::new(common::FlakyVault::new(
        Faults {
            put: true,
            ..Faults::default()
        },
        common::outage,
    ));
    // The store was made before the outage began.
    vault
        .seed(
            &platform_storage::TenantPaths::registry_schema(),
            bytes::Bytes::from_static(br#"{"schema":1}"#),
        )
        .await;
    let (app, registry) = build_with_vault(true, vault).await;
    assert_eq!(provision_via_webhook(&app).await, StatusCode::BAD_GATEWAY);
    assert!(
        registry
            .get_by_subscription("sub_abc")
            .await
            .expect("reads answer")
            .is_none()
    );
    let (status, json) =
        send_json(&app, "GET", "/admin/tenants", &[admin_auth()], Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "json: {json}");
    assert_eq!(json["tenants"], serde_json::json!([]));
}

#[tokio::test]
async fn toggling_connector_for_unknown_tenant_is_404() {
    let (app, _) = build_with_toggles().await;
    let (status, _) = send_json(
        &app,
        "POST",
        &format!(
            "/admin/tenants/{}/connectors/quickbooks",
            TenantId::generate()
        ),
        &[admin_auth(), json_header()],
        br#"{"enabled":true}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_routes_without_provisioning_report_provisioning_unavailable() {
    let app = build_app(AppState {
        config: Arc::new(config_with_mor_secret(PADDLE_SECRET)),
        ..common::app_state(SECRET, Arc::new(ObjectStoreVault::new_in_memory()))
    });
    let (status, json) =
        send_json(&app, "GET", "/admin/tenants", &[admin_auth()], Vec::new()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json["error"], "provisioning not configured");

    let body = SUBSCRIPTION_CREATED.as_bytes().to_vec();
    let (status, json) = send_json(
        &app,
        "POST",
        "/admin/webhooks/mor",
        &[("Paddle-Signature", paddle_signature(&body))],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json["error"], "provisioning not configured");
}
