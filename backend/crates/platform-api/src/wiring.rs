//! Builds the API's [`AppState`] from configuration. `main` serves the
//! result, and integration tests call [`build_state`] to run exactly the
//! binary's wiring.
//!
//! Research access (catalog, access requests, grants, budgets) needs no key
//! material, so it is always built. The confidential query service needs
//! released tenant keys, so a build without the `dev` feature never builds
//! it: `POST /api/v1/query`, `POST /api/v1/research/query` and
//! `GET /api/v1/attestation` answer 503. A `dev` build builds it when
//! `KEY_RELEASE_URL` names the simulated TEE's key-release stand-in, on the
//! same research service the research routes use.
//!
//! The registries live in the vault (ADR 0016): [`open_registry_store`]
//! checks the registry store's schema version before anything is served,
//! and the tenant, grant, budget and catalog registries are built over it.
//! The dev-only local-directory vault has no conditional writes, so with it
//! the registries stay in memory; production requires the bucket, so it
//! never runs them in memory.
//!
//! Before any of that, [`PlatformConfig::enforce_production`] runs the
//! production-mode gate
//! (ADR 0009).

use std::sync::Arc;

use platform_auth::JwtVerifier;
use platform_config::{PlatformConfig, Service};
use platform_storage::{ObjectStoreVault, VaultStore};
use platform_telemetry::{AuditKind, security_audit_event};
use platform_tenancy::{InMemoryTenantRegistry, RegistryStore, TenantRegistry};

use crate::AppState;
use crate::admin::{self, ProvisioningService};
use crate::research::{ResearchService, ResearchStores};

/// Builds the API state from `config`: vault, registry store, token
/// verifier, attestation, research access, the confidential query service
/// and provisioning.
/// Refuses, with an audit event, a configuration this build or production
/// mode must not run; nothing is built before the production-mode gate.
pub async fn build_state(config: PlatformConfig) -> anyhow::Result<AppState> {
    config
        .enforce_production(Service::PlatformApi)
        .map_err(|refusal| anyhow::anyhow!("refusing to start: {refusal}"))?;

    let local_dir = std::env::var("STORAGE_LOCAL_DIR")
        .ok()
        .filter(|dir| !dir.trim().is_empty());
    // The vault, and whether the registries can live in it: only the
    // local-directory vault lacks the conditional writes they need.
    let (vault, registries_in_vault): (Arc<dyn VaultStore>, bool) = match (
        config.storage.bucket.as_deref(),
        local_dir,
    ) {
        (Some(_), Some(_)) => {
            let reason = "set STORAGE_BUCKET or STORAGE_LOCAL_DIR, not both";
            security_audit_event(AuditKind::ServiceStart, None, "denied", reason);
            anyhow::bail!("refusing to start: {reason}");
        }
        #[cfg(feature = "dev")]
        (None, Some(dir)) => {
            tracing::warn!(vault = "local", %dir, "STORAGE_LOCAL_DIR set — local-directory vault (dev only)");
            let vault = ObjectStoreVault::new_local_dir(std::path::Path::new(dir.trim()))?;
            (Arc::new(vault), false)
        }
        // A release build never stores tenant data outside the bucket.
        #[cfg(not(feature = "dev"))]
        (None, Some(_)) => {
            let reason = "STORAGE_LOCAL_DIR is dev-only: the local-directory vault exists only with the dev feature";
            security_audit_event(AuditKind::ServiceStart, None, "denied", reason);
            anyhow::bail!("refusing to start: {reason}");
        }
        (Some(bucket), None) => {
            tracing::info!(vault = "gcs", "storage vault: Google Cloud Storage");
            let vault = ObjectStoreVault::new_gcs(bucket, &config.storage.client)?;
            (Arc::new(vault), true)
        }
        (None, None) => {
            tracing::warn!(
                vault = "memory",
                "STORAGE_BUCKET unset — in-memory vault (dev only; data is lost on restart)"
            );
            (Arc::new(ObjectStoreVault::new_in_memory()), true)
        }
    };
    let registry_store = if registries_in_vault {
        Some(open_registry_store(vault.clone()).await?)
    } else {
        tracing::warn!(
            registries = "memory",
            "the local-directory vault has no conditional writes — in-memory registries \
             (dev only; tenants are lost on restart)"
        );
        None
    };

    let jwt = config.auth.hs256_secret.as_ref().map(|secret| {
        Arc::new(JwtVerifier::hs256(
            secret.expose(),
            &config.auth.issuer,
            &config.auth.audience,
        ))
    });
    if jwt.is_none() {
        tracing::warn!("JWT_HS256_SECRET unset — drive routes will refuse with 503 (fail closed)");
    }

    let attestation = platform_enclave::provider_for(
        config.features.tee_attestation_required,
        config.enclave.attested_env.clone(),
    );
    if !config.features.tee_attestation_required {
        maybe_seed_demo_fixture(&config, &vault, &attestation).await?;
    }

    // One `Arc` for the research routes and the query service, so the grant
    // a route creates is the one `research_query` checks and charges. The
    // stores live in the registry store. The vault is the one the app serves,
    // so publishing sees what uploads and syncs stored.
    let stores = match &registry_store {
        Some(store) => ResearchStores::in_registry_store(store),
        None => ResearchStores::in_memory(),
    };
    let research = Arc::new(ResearchService::from_config(
        stores,
        vault.clone(),
        &config.research,
    ));

    let query = match config.enclave.key_release_url.as_deref() {
        #[cfg(feature = "dev")]
        Some(url) => Some(Arc::new(key_release_query_service(
            &config,
            url,
            &vault,
            attestation,
            &research,
            // Own-data query budgets (ADR 0018), in the registry store
            // beside the grants' budgets.
            match &registry_store {
                Some(store) => Arc::new(store.own_data_budgets()),
                None => Arc::new(platform_tenancy::InMemoryBudgetLedger::default()),
            },
        )?)),
        // The key-release service is the simulated TEE's stand-in for Cloud
        // KMS (ADR 0004); a production build must not release keys through it.
        #[cfg(not(feature = "dev"))]
        Some(_) => {
            let reason = "KEY_RELEASE_URL is dev-only: the key-release stand-in exists only with the dev feature (ADR 0004)";
            security_audit_event(AuditKind::ServiceStart, None, "denied", reason);
            anyhow::bail!("refusing to start: {reason}");
        }
        None => {
            tracing::info!(
                "confidential query disabled: KEY_RELEASE_URL unset; /api/v1/query, \
                 /api/v1/research/query and /api/v1/attestation answer 503 \
                 (research access does not need key release)"
            );
            None
        }
    };

    let registry: Arc<dyn TenantRegistry> = match &registry_store {
        Some(store) => Arc::new(store.tenants(admin::default_connector_slugs())),
        None => Arc::new(InMemoryTenantRegistry::new(admin::default_connector_slugs())),
    };
    let provisioning = Some(Arc::new(ProvisioningService::new(registry, vault.clone())));
    if config.billing.paddle_webhook_secret.is_none() {
        tracing::warn!("MOR_WEBHOOK_SECRET unset — MoR webhook refuses with 503 (fail closed)");
    }

    Ok(AppState {
        config: Arc::new(config),
        vault,
        jwt,
        research: Some(research),
        query,
        provisioning,
    })
}

/// Opens the registry store in `vault` (ADR 0016) before anything is
/// served. A store that is unreachable, has an unreadable schema record or
/// was written by a newer binary refuses startup with a `service.start`
/// "denied" event; a newer one's names both versions.
pub async fn open_registry_store(vault: Arc<dyn VaultStore>) -> anyhow::Result<RegistryStore> {
    RegistryStore::open(vault).await.map_err(|err| {
        let reason = err.to_string();
        // The cause can name the bucket or the backend's answer: the
        // operator's log only, never the audit stream.
        let cause = std::error::Error::source(&err).map(ToString::to_string);
        tracing::error!(error = %reason, ?cause, "registry store refused");
        security_audit_event(AuditKind::ServiceStart, None, "denied", &reason);
        anyhow::anyhow!("refusing to start: {reason}")
    })
}

/// The query service's engine settings from `config`: the ZK default
/// (`FEATURE_ZK_ENABLED`), the plaintext-slot count
/// (`QUERY_MAX_CONCURRENT`) and the per-query limits (`QUERY_*`, with
/// `DATASET_MAX_MIB` as the input cap). Every query service built from
/// configuration takes its settings from here.
pub fn engine_settings(config: &PlatformConfig) -> quackxide_engine::EngineSettings {
    quackxide_engine::EngineSettings {
        zk: config.features.zk,
        max_concurrent_queries: config.enclave.query_max_concurrent,
        limits: config.enclave.query_limits,
    }
}

/// DEV ONLY: the query service on the simulated TEE's key-release stand-in
/// at `url`, running research queries through `research`.
#[cfg(feature = "dev")]
fn key_release_query_service(
    config: &PlatformConfig,
    url: &str,
    vault: &Arc<dyn VaultStore>,
    attestation: Arc<dyn platform_enclave::AttestationProvider>,
    research: &Arc<ResearchService>,
    own_data_budgets: Arc<dyn platform_tenancy::BudgetLedger>,
) -> anyhow::Result<crate::query::ConnectorQueryService> {
    use crate::key_release::{AttestedKeyProvider, EnclaveIdentity, HttpKeyReleaseClient};
    use crate::query::ConnectorQueryService;

    tracing::info!(
        key_release_url = %url,
        require_attestation = config.features.tee_attestation_required,
        "enclave key-release path configured"
    );
    // The configuration the provider reports in each token (`provider_for`).
    let env = &config.enclave.attested_env;
    let config_digest = platform_enclave::config::config_digest(|name| env.get(name).cloned());
    let identity = Arc::new(EnclaveIdentity::with_metadata(None, config_digest));
    let keys = Arc::new(AttestedKeyProvider::new(
        identity.clone(),
        attestation.clone(),
        Arc::new(HttpKeyReleaseClient::new(url)),
    ));
    let service = ConnectorQueryService::new(
        vault.clone(),
        keys,
        attestation,
        engine_settings(config),
        config.features.tee_attestation_required,
    )
    .with_enclave_identity(identity)
    .with_research(research.clone())
    .with_own_data_budget(own_data_budgets, config.enclave.own_data_query_budget);
    Ok(service)
}

/// In simulated-TEE / dev mode (`TEE_ATTESTATION_REQUIRED=false`), optionally
/// seal the synthetic QuickBooks fixture into the vault for `DEMO_TENANT_ID`
/// using `DEMO_TENANT_PUBLIC_KEY_B64`.
/// A demo dataset its steward deleted is not seeded again, and the backend
/// still starts.
async fn maybe_seed_demo_fixture(
    config: &PlatformConfig,
    vault: &Arc<dyn VaultStore>,
    attestation: &Arc<dyn platform_enclave::AttestationProvider>,
) -> anyhow::Result<()> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let demo = &config.connectors.demo_tenant;
    let (Some(raw_tenant), Some(raw_pk_b64)) =
        (demo.tenant_id.as_deref(), demo.public_key_b64.as_deref())
    else {
        return Ok(());
    };

    let tenant: platform_core::TenantId = raw_tenant.parse()?;
    let pk_bytes = B64.decode(raw_pk_b64)?;
    let tenant_public_key = platform_crypto::TenantPublicKey::from_raw(
        &pk_bytes,
        platform_crypto::SuitePolicy::PRODUCTION,
    )?;

    let pipeline = platform_connectors::pipeline::EnclavePipeline::new(
        attestation.clone(),
        vault.clone(),
        false,
    );
    let job = platform_connectors::pipeline::SyncJob {
        tenant,
        tenant_public_key,
        source: Arc::new(platform_connectors::source::FixtureSource::quickbooks_demo()?),
    };
    // A steward may delete the demo dataset; its name is final, so the seed
    // is skipped and the backend still starts.
    let report = match pipeline.run_sync(&job).await {
        Ok(report) => report,
        Err(platform_connectors::pipeline::PipelineError::DatasetDeleted) => {
            tracing::warn!(%tenant, "demo dataset was deleted by its steward; not seeding it");
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    tracing::info!(
        %tenant,
        objects_sealed = report.written.len(),
        connector = %report.connector,
        "sealed simulated-TEE demo fixture into vault"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_config(env: &'static str, suite: platform_crypto::EnvelopeSuite) -> PlatformConfig {
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD.encode(
            platform_crypto::TenantKeypair::generate(suite)
                .public_key()
                .to_raw(),
        );
        PlatformConfig::from_source(move |k| match k {
            "APP_ENV" => Some(env.to_owned()),
            "DEMO_TENANT_ID" => Some("6f2c8a2e-1111-4222-8333-444455556666".to_owned()),
            "DEMO_TENANT_PUBLIC_KEY_B64" => Some(key.clone()),
            _ => None,
        })
        .expect("config loads")
    }

    /// The enclave's key set binds the configuration the platform enforces,
    /// from the config, not from whatever the process environment holds.
    #[tokio::test]
    async fn the_key_set_binds_the_configs_attested_env() {
        let config = PlatformConfig::from_source(|k| match k {
            "APP_ENV" => Some("development".to_owned()),
            "TEE_ATTESTATION_REQUIRED" => Some("false".to_owned()),
            "RESEARCH_MIN_COHORT_SIZE" => Some("5".to_owned()),
            _ => None,
        })
        .expect("config");
        let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
        let research = Arc::new(ResearchService::from_config(
            ResearchStores::in_memory(),
            vault.clone(),
            &config.research,
        ));
        let service = key_release_query_service(
            &config,
            "http://127.0.0.1:1",
            &vault,
            platform_enclave::provider_for(false, config.enclave.attested_env.clone()),
            &research,
            Arc::new(platform_tenancy::InMemoryBudgetLedger::default()),
        )
        .expect("service");
        let env = &config.enclave.attested_env;
        assert_eq!(
            env.get("RESEARCH_MIN_COHORT_SIZE").map(String::as_str),
            Some("5")
        );
        assert_eq!(
            service.identity().binding().config_digest,
            platform_enclave::config::config_digest(|n| env.get(n).cloned())
        );
    }

    /// Deleting the demo dataset does not stop the backend from starting: the
    /// seed is skipped and nothing is written under the dataset.
    #[tokio::test]
    async fn a_deleted_demo_dataset_is_skipped_not_fatal() {
        let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
        let attestation: Arc<dyn platform_enclave::AttestationProvider> =
            Arc::new(platform_enclave::DevAttestation::allow_insecure_dev());
        let config = demo_config("development", platform_crypto::EnvelopeSuite::CURRENT);
        let tenant: platform_core::TenantId =
            "6f2c8a2e-1111-4222-8333-444455556666".parse().unwrap();
        let slug = platform_core::ConnectorSlug::new("quickbooks").expect("slug");
        let _deletion = platform_connectors::snapshot::record_deletion(&*vault, tenant, &slug)
            .await
            .expect("record deletion");

        maybe_seed_demo_fixture(&config, &vault, &attestation)
            .await
            .expect("a deleted demo dataset is skipped");
        assert!(
            vault
                .list(&platform_storage::TenantPaths::connector_prefix(
                    tenant, &slug
                ))
                .await
                .expect("list")
                .is_empty()
        );
    }

    // Production never seeds the fixture (it refuses the simulated TEE this
    // runs under, so no `crypto.suite_refused` event is reachable); the
    // suite policy is the second guard, should a caller reach the loader.
    #[tokio::test]
    async fn no_mode_seeds_a_demo_fixture_for_a_classical_key() {
        for env in ["production", "development"] {
            let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
            let attestation = platform_enclave::provider_for(false, Default::default());
            let config = demo_config(env, platform_crypto::EnvelopeSuite::Hpk1);
            let err = maybe_seed_demo_fixture(&config, &vault, &attestation)
                .await
                .expect_err("HPK1 refused");
            assert!(err.to_string().contains("suite"), "{env}: {err}");
            assert!(
                vault
                    .list(&platform_storage::TenantPaths::tenant_root(
                        "6f2c8a2e-1111-4222-8333-444455556666".parse().unwrap()
                    ))
                    .await
                    .expect("list")
                    .is_empty()
            );
        }
    }
}
