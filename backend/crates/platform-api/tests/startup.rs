//! Production mode at `platform-api` startup (ADR 0009): every
//! development-only path is refused before anything is built, and
//! development mode still boots. The registry store (ADR 0016) is opened
//! before anything is served, and a store this binary cannot read refuses
//! startup.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use platform_api::wiring;
use platform_config::PlatformConfig;
use platform_storage::{ObjectStoreVault, TenantPaths, VaultStore};
use platform_telemetry::capture::AuditCapture;

use common::{Faults, FlakyVault};

fn config(pairs: &[(&str, &str)]) -> PlatformConfig {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    PlatformConfig::from_source(move |key| map.get(key).cloned()).expect("config loads")
}

async fn refused(pairs: &[(&str, &str)]) -> String {
    match wiring::build_state(config(pairs)).await {
        Ok(_) => panic!("{pairs:?} must be refused in production"),
        Err(err) => err.to_string(),
    }
}

#[tokio::test]
async fn production_refuses_each_dev_only_path() {
    for (pairs, needle) in [
        (vec![], "STORAGE_BUCKET"),
        (
            vec![("STORAGE_BUCKET", "b"), ("JWT_HS256_SECRET", "x")],
            "JWT_HS256_SECRET",
        ),
        (
            vec![
                ("STORAGE_BUCKET", "b"),
                ("TEE_ATTESTATION_REQUIRED", "false"),
            ],
            "TEE_ATTESTATION_REQUIRED",
        ),
        (
            vec![
                ("STORAGE_BUCKET", "b"),
                ("SIM_ATTESTATION_URL", "http://127.0.0.1:8070"),
            ],
            "SIM_ATTESTATION_URL",
        ),
        (
            vec![
                ("STORAGE_BUCKET", "b"),
                ("KEY_RELEASE_URL", "http://127.0.0.1:8090"),
            ],
            "KEY_RELEASE_URL",
        ),
    ] {
        let err = refused(&pairs).await;
        assert!(err.contains(needle), "{pairs:?}: {err}");
    }
}

#[tokio::test]
async fn an_unknown_app_env_is_production() {
    let err = refused(&[("APP_ENV", "staging"), ("JWT_HS256_SECRET", "x")]).await;
    assert!(err.contains("JWT_HS256_SECRET"), "{err}");
}

#[tokio::test]
async fn development_mode_boots_with_dev_paths() {
    let capture = AuditCapture::install();
    let state = wiring::build_state(config(&[
        ("APP_ENV", "development"),
        ("JWT_HS256_SECRET", "startup-itest-secret"),
        ("TEE_ATTESTATION_REQUIRED", "false"),
    ]))
    .await
    .expect("development boots");
    assert!(state.jwt.is_some());
    assert!(
        !capture.contains("service.start", "denied"),
        "{:?}",
        capture.events()
    );
}

/// The registries live in the bucket, so production, which refuses to run
/// without one, never runs them in memory.
#[tokio::test]
async fn production_refuses_in_memory_registries() {
    let err = refused(&[]).await;
    assert!(
        err.contains("STORAGE_BUCKET") && err.contains("registries"),
        "{err}"
    );
}

#[tokio::test]
async fn development_keeps_the_research_stores_in_the_vaults_registry_store() {
    let state = wiring::build_state(config(&[("APP_ENV", "development")]))
        .await
        .expect("development boots");
    let research = state.research.as_ref().expect("research access");
    let granted = research
        .grant(
            platform_core::TenantId::generate(),
            platform_core::TenantId::generate(),
            &platform_core::ConnectorSlug::new("health").expect("slug"),
            Some(5),
        )
        .await
        .unwrap_or_else(|_| panic!("the grant is made"));
    let grant: platform_core::RecordId = granted["grant_id"]
        .as_str()
        .expect("grant id")
        .parse()
        .expect("a record id");
    for path in [
        TenantPaths::registry_grant(grant),
        TenantPaths::registry_budget(grant),
    ] {
        assert!(state.vault.get(&path).await.is_ok(), "{path} in the vault");
    }
    // The catalog's index of listings is in the vault too.
    assert!(
        state
            .vault
            .list(&TenantPaths::registry_listings())
            .await
            .expect("list")
            .is_empty(),
        "nothing published yet"
    );
}

#[tokio::test]
async fn development_keeps_tenants_in_the_vaults_registry_store() {
    let state = wiring::build_state(config(&[("APP_ENV", "development")]))
        .await
        .expect("development boots");
    assert!(
        state
            .vault
            .get(&TenantPaths::registry_schema())
            .await
            .is_ok(),
        "startup opened the registry store"
    );
    let provisioning = state.provisioning.as_ref().expect("provisioning");
    let record = provisioning
        .registry()
        .provision("sub_startup", "cus_1", "pro")
        .await
        .expect("provision");
    assert!(
        state
            .vault
            .get(&TenantPaths::registry_tenant(record.tenant_id))
            .await
            .is_ok(),
        "the tenant is a record in the vault"
    );
}

/// A vault whose schema record holds `bytes`.
async fn with_schema(bytes: &'static [u8]) -> Arc<dyn VaultStore> {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    vault
        .put(&TenantPaths::registry_schema(), Bytes::from_static(bytes))
        .await
        .expect("seed");
    vault
}

async fn open_refused(vault: Arc<dyn VaultStore>) -> String {
    match wiring::open_registry_store(vault).await {
        Ok(_) => panic!("the registry store must be refused"),
        Err(err) => err.to_string(),
    }
}

#[tokio::test]
async fn a_registry_store_this_binary_cannot_read_refuses_startup() {
    let newer = open_refused(with_schema(br#"{"schema":7}"#).await).await;
    assert!(
        newer.contains("version 7") && newer.contains("version 1"),
        "{newer}"
    );
    let unreadable = open_refused(with_schema(b"{").await).await;
    assert!(unreadable.contains("unreadable"), "{unreadable}");
    let down = Arc::new(FlakyVault::new(
        Faults {
            get: true,
            put: true,
            ..Faults::default()
        },
        common::misconfigured,
    ));
    let unreachable = open_refused(down).await;
    assert!(unreachable.contains("unreachable"), "{unreachable}");
    assert!(
        !unreachable.contains("simulated permission denied"),
        "the backend's answer stays in the operator's log: {unreachable}"
    );
}
