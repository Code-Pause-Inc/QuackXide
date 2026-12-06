//! End-to-end pipeline tests: fixture → Parquet → HPKE envelope → vault,
//! then open and decode as the tenant; plus the fail-closed attestation
//! contract, and a deleted dataset that no sync brings back.

use std::sync::Arc;
use std::time::Duration;

use arrow::array::{Float64Array, StringArray};
use async_trait::async_trait;
use platform_connectors::dataset::Dataset;
use platform_connectors::parquet_out::read_parquet_batches;
use platform_connectors::pipeline::{EnclavePipeline, PipelineError, SyncJob, envelope_info};
use platform_connectors::snapshot::{self, SnapshotManifest, manifest_info};
use platform_connectors::source::{ConnectorSource, FixtureSource, SyncContext};
use platform_connectors::worker::SyncScheduler;
use platform_connectors::{ConnectorDescriptor, ConnectorError};
use platform_core::{ConnectorSlug, TenantId};
use platform_crypto::TenantKeypair;
use platform_enclave::{DevAttestation, SnpAttestation};
use platform_storage::{ObjectStoreVault, TenantPaths, VaultStore};
use tokio::sync::{Notify, watch};

fn dev_pipeline(vault: Arc<dyn VaultStore>) -> EnclavePipeline {
    EnclavePipeline::new(Arc::new(DevAttestation::allow_insecure_dev()), vault, false)
}

#[tokio::test]
async fn full_confidential_sync_round_trip() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let tenant = TenantId::generate();

    let job = SyncJob {
        tenant,
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };

    let report = dev_pipeline(vault.clone())
        .run_sync(&job)
        .await
        .expect("sync");
    assert_eq!(report.connector, "quickbooks");
    assert_eq!(report.written.len(), 1);

    let written = &report.written[0];
    assert!(
        written
            .path
            .starts_with(&format!("tenants/{tenant}/connectors/quickbooks/")),
        "object must live under the tenant's connector prefix, got {}",
        written.path
    );
    assert!(written.path.ends_with(".parquet"));

    let slug = ConnectorSlug::new("quickbooks").expect("slug");
    let paths = vault
        .list(&TenantPaths::tenant_root(tenant))
        .await
        .expect("list");
    assert_eq!(
        paths.len(),
        3,
        "one sealed object, its snapshot record and its manifest"
    );
    let record = vault
        .get(&TenantPaths::connector_record(
            tenant,
            &slug,
            &report.snapshot,
        ))
        .await
        .expect("get record");
    let record = platform_storage::SnapshotRecord::parse(&record, &report.snapshot)
        .expect("snapshot record");
    assert_eq!(record.suite, keypair.suite().id());
    assert_eq!(
        (record.row_cap, record.schema),
        (None, None),
        "a connector snapshot records its suite only"
    );

    // The manifest commits exactly the object this sync wrote.
    let manifest = vault
        .get(&TenantPaths::connector_manifest(
            tenant,
            &slug,
            &report.snapshot,
        ))
        .await
        .expect("get manifest");
    let manifest = keypair
        .open_envelope(
            &manifest_info(keypair.suite(), &tenant, &slug, &report.snapshot),
            &manifest,
        )
        .expect("tenant can open the manifest");
    let manifest: SnapshotManifest =
        serde_json::from_slice(manifest.expose()).expect("manifest json");
    assert_eq!(manifest.version, report.snapshot);
    assert_eq!(manifest.objects, vec![written.object]);

    let envelope = vault
        .get(&TenantPaths::connector_snapshot_object(
            tenant,
            &slug,
            &report.snapshot,
            written.object,
        ))
        .await
        .expect("get ciphertext");

    let info = envelope_info(keypair.suite(), &tenant, &slug, &written.object);
    let parquet = keypair
        .open_envelope(&info, &envelope)
        .expect("tenant can open the envelope");

    let batches =
        read_parquet_batches(bytes::Bytes::copy_from_slice(parquet.expose())).expect("parquet");
    let batch = &batches[0];
    assert_eq!(batch.num_rows(), 3);

    let ids = batch
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .expect("id column");
    assert_eq!(ids.value(0), "1042");

    let totals = batch
        .column(4)
        .as_any()
        .downcast_ref::<Float64Array>()
        .expect("total column");
    assert_eq!(totals.value(0), 1250.0);
    assert_eq!(totals.value(1), 480.25);
}

#[tokio::test]
async fn scheduler_tick_runs_all_jobs_and_isolates_results() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let tenant = TenantId::generate();

    let jobs = vec![
        SyncJob {
            tenant,
            tenant_public_key: keypair.public_key(),
            source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
        },
        SyncJob {
            tenant,
            tenant_public_key: keypair.public_key(),
            source: Arc::new(FixtureSource::odoo_demo().expect("fixture")),
        },
        SyncJob {
            tenant,
            tenant_public_key: keypair.public_key(),
            source: Arc::new(FixtureSource::crm_demo().expect("fixture")),
        },
    ];

    let scheduler = SyncScheduler::new(Arc::new(dev_pipeline(vault.clone())), jobs);
    // A second tick replaces each connector's snapshot instead of adding to it.
    for _ in 0..2 {
        let results = scheduler.tick().await;
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|(_, r)| r.is_ok()));

        let stored = vault
            .list(&TenantPaths::tenant_root(tenant))
            .await
            .expect("list");
        assert_eq!(
            stored.len(),
            9,
            "one sealed object, one record and one manifest per connector"
        );
    }
}

/// A source whose fetch waits for the test, to hold a sync in flight.
struct GatedSource {
    inner: FixtureSource,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl ConnectorSource for GatedSource {
    fn descriptor(&self) -> &ConnectorDescriptor {
        self.inner.descriptor()
    }

    async fn fetch(&self, ctx: &SyncContext) -> Result<Vec<Dataset>, ConnectorError> {
        self.started.notify_one();
        self.release.notified().await;
        self.inner.fetch(ctx).await
    }
}

#[tokio::test]
async fn stopping_the_scheduler_finishes_the_sync_in_flight_and_starts_no_more() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let tenant = TenantId::generate();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let jobs = vec![
        SyncJob {
            tenant,
            tenant_public_key: keypair.public_key(),
            source: Arc::new(GatedSource {
                inner: FixtureSource::quickbooks_demo().expect("fixture"),
                started: started.clone(),
                release: release.clone(),
            }),
        },
        SyncJob {
            tenant,
            tenant_public_key: keypair.public_key(),
            source: Arc::new(FixtureSource::odoo_demo().expect("fixture")),
        },
    ];

    let (stop, stop_rx) = watch::channel(false);
    let scheduler = SyncScheduler::new(Arc::new(dev_pipeline(vault.clone())), jobs);
    let running = tokio::spawn(scheduler.run(Duration::from_secs(3600), stop_rx));

    // Stop while the first sync is fetching, then let it continue.
    started.notified().await;
    stop.send(true).expect("scheduler is running");
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), running)
        .await
        .expect("scheduler stops")
        .expect("scheduler task");

    let quickbooks = ConnectorSlug::new("quickbooks").expect("slug");
    let manifests = vault
        .list(&TenantPaths::connector_manifests_prefix(
            tenant,
            &quickbooks,
        ))
        .await
        .expect("list");
    assert_eq!(manifests.len(), 1, "the sync in flight committed");
    let stored = vault
        .list(&TenantPaths::tenant_root(tenant))
        .await
        .expect("list");
    assert_eq!(
        stored.len(),
        3,
        "only that sync's object, record and manifest; the next job never started"
    );
}

/// A sync of a dataset its steward deleted is refused before anything is
/// fetched or written, so syncing never brings it back.
#[tokio::test]
async fn a_sync_of_a_deleted_dataset_is_refused_and_writes_nothing() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let job = SyncJob {
        tenant: TenantId::generate(),
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };
    let pipeline = dev_pipeline(vault.clone());
    pipeline.run_sync(&job).await.expect("sync");
    let slug = ConnectorSlug::new("quickbooks").expect("slug");
    snapshot::record_deletion(&*vault, job.tenant, &slug)
        .await
        .expect("record")
        .delete_stored(&*vault)
        .await
        .expect("delete");

    let err = pipeline.run_sync(&job).await.expect_err("must refuse");
    assert!(matches!(err, PipelineError::DatasetDeleted), "{err:?}");
    assert!(
        vault
            .list(&TenantPaths::connector_prefix(job.tenant, &slug))
            .await
            .expect("list")
            .is_empty(),
        "nothing is written under the deleted dataset"
    );
    assert!(
        !snapshot::holds(&*vault, job.tenant, &slug)
            .await
            .expect("holds")
    );
}

#[tokio::test]
async fn required_attestation_fails_closed_without_hardware() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let pipeline = EnclavePipeline::new(Arc::new(SnpAttestation::new()), vault.clone(), true);
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);

    let job = SyncJob {
        tenant: TenantId::generate(),
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };

    let err = pipeline.run_sync(&job).await.expect_err("must refuse");
    assert!(matches!(err, PipelineError::AttestationRefused(_)));

    let stored = vault
        .list(&TenantPaths::tenant_root(job.tenant))
        .await
        .expect("list");
    assert!(stored.is_empty(), "nothing may be written on refusal");
}

#[tokio::test]
async fn dev_evidence_cannot_satisfy_required_attestation() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let pipeline =
        EnclavePipeline::new(Arc::new(DevAttestation::allow_insecure_dev()), vault, true);
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);

    let job = SyncJob {
        tenant: TenantId::generate(),
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };

    let err = pipeline.run_sync(&job).await.expect_err("must refuse");
    assert!(matches!(err, PipelineError::AttestationRefused(_)));
}

/// A provider that refuses outright, as a build without the simulator does.
struct RejectingAttestation;

#[async_trait]
impl platform_enclave::AttestationProvider for RejectingAttestation {
    async fn produce_evidence(
        &self,
        _nonce: &[u8],
    ) -> Result<platform_enclave::AttestationEvidence, platform_enclave::EnclaveError> {
        Err(platform_enclave::EnclaveError::Rejected("refused".into()))
    }
}

#[tokio::test]
async fn rejected_provider_refuses_sync_even_when_not_required() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let pipeline = EnclavePipeline::new(Arc::new(RejectingAttestation), vault.clone(), false);
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let job = SyncJob {
        tenant: TenantId::generate(),
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };

    let err = pipeline.run_sync(&job).await.expect_err("must refuse");
    assert!(matches!(err, PipelineError::AttestationRefused(_)));
    let stored = vault
        .list(&TenantPaths::tenant_root(job.tenant))
        .await
        .expect("list");
    assert!(stored.is_empty(), "nothing may be written on refusal");
}

fn token_provider(
    claims: platform_enclave::simulated_token::SimulatedClaims,
) -> Arc<platform_enclave::simulated_token::SimulatedTokenProvider> {
    use platform_enclave::simulated_token::{
        SIMULATED_IMAGE_DIGEST, SimulatedClaims, SimulatedTokenProvider, TokenSigner,
    };
    static SIGNER: std::sync::OnceLock<TokenSigner> = std::sync::OnceLock::new();
    let signer =
        SIGNER.get_or_init(|| TokenSigner::generate("urn:sync:sim", SimulatedClaims::default()));
    Arc::new(SimulatedTokenProvider::in_process(
        Arc::new(signer.with_claims(claims)),
        platform_enclave::token::ReleasePolicy {
            allowed_image_digests: vec![SIMULATED_IMAGE_DIGEST.into()],
        },
    ))
}

async fn sync_with(
    provider: Arc<dyn platform_enclave::AttestationProvider>,
    require_attestation: bool,
) -> Result<(), PipelineError> {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let pipeline = EnclavePipeline::new(provider, vault, require_attestation);
    let job = SyncJob {
        tenant: TenantId::generate(),
        tenant_public_key: TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT)
            .public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };
    pipeline.run_sync(&job).await.map(|_| ())
}

#[tokio::test]
async fn simulated_token_sync_verifies_in_dev() {
    use platform_enclave::simulated_token::SimulatedClaims;
    assert!(
        sync_with(token_provider(SimulatedClaims::default()), false)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn simulated_token_for_a_debug_image_refuses_the_sync() {
    use platform_enclave::simulated_token::SimulatedClaims;
    let debug = token_provider(SimulatedClaims {
        dbgstat: "enabled".into(),
        ..SimulatedClaims::default()
    });
    let err = sync_with(debug, false).await.expect_err("must refuse");
    assert!(matches!(err, PipelineError::AttestationRefused(_)));
}

#[tokio::test]
async fn sync_refuses_every_tampered_simulated_token() {
    use platform_enclave::simulated_token::{
        SIMULATED_IMAGE_DIGEST, SimulatedClaims, Tamper, TamperedTokenProvider, TokenSigner,
    };
    let signer = Arc::new(TokenSigner::generate(
        "urn:sync:sim",
        SimulatedClaims::default(),
    ));
    for tamper in Tamper::ALL {
        let provider = TamperedTokenProvider::new(
            signer.clone(),
            platform_enclave::token::ReleasePolicy {
                allowed_image_digests: vec![SIMULATED_IMAGE_DIGEST.into()],
            },
            tamper,
        );
        let err = sync_with(Arc::new(provider), false)
            .await
            .expect_err("must refuse");
        assert!(
            matches!(err, PipelineError::AttestationRefused(_)),
            "{tamper:?}: {err:?}"
        );
    }
}

#[tokio::test]
async fn simulated_token_cannot_satisfy_required_attestation() {
    use platform_enclave::simulated_token::SimulatedClaims;
    let err = sync_with(token_provider(SimulatedClaims::default()), true)
        .await
        .expect_err("must refuse");
    assert!(matches!(err, PipelineError::AttestationRefused(_)));
}

#[tokio::test]
async fn envelopes_are_bound_to_their_object() {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let keypair = TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT);
    let tenant = TenantId::generate();

    let job = SyncJob {
        tenant,
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::crm_demo().expect("fixture")),
    };
    let report = dev_pipeline(vault.clone())
        .run_sync(&job)
        .await
        .expect("sync");
    let written = &report.written[0];

    let slug = platform_core::ConnectorSlug::new("generic_crm").expect("slug");
    let envelope = vault
        .get(&TenantPaths::connector_snapshot_object(
            tenant,
            &slug,
            &report.snapshot,
            written.object,
        ))
        .await
        .expect("get");
    let wrong_info = envelope_info(
        keypair.suite(),
        &tenant,
        &slug,
        &platform_core::ObjectId::generate(),
    );
    assert!(
        keypair.open_envelope(&wrong_info, &envelope).is_err(),
        "envelope replayed under another object id must not open"
    );

    let right_info = envelope_info(keypair.suite(), &tenant, &slug, &written.object);
    assert!(keypair.open_envelope(&right_info, &envelope).is_ok());
}
