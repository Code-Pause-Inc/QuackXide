//! Helpers shared by the `platform-api` integration tests: token minting,
//! request helpers, app builders, and a fault-injecting vault. Each test
//! binary uses a subset.

#![allow(dead_code)]

use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use parquet::arrow::ArrowWriter;
use platform_api::dev::DevResearchStack;
use platform_api::key_release::{AttestationBundle, KeyWire};
use platform_api::research::{ResearchService, ResearchStores};
use platform_api::sealed::{
    ResultBinding, SEALED_RESPONSE_VERSION, SealedQueryPlaintext, SealedQueryResponse, result_info,
    seal_query,
};
use platform_api::{AppState, build_app};
use platform_auth::{GeneratedKeypair, JwtVerifier, TokenSigner, TokenType};
use platform_config::PlatformConfig;
use platform_connectors::pipeline::{EnclavePipeline, SyncJob};
use platform_connectors::source::FixtureSource;
use platform_core::{
    ColumnType, ConnectorSlug, DeclaredColumn, DeclaredSchema, ObjectId, SnapshotVersion, TenantId,
    ZkMode,
};
use platform_crypto::{EnvelopeSuite, SuitePolicy, TenantKeypair, TenantPublicKey};
use platform_enclave::{AttestationProvider, DevAttestation, fresh_nonce};
use platform_storage::{
    ObjectStoreVault, ObjectVersion, SnapshotRecord, StorageError, StorageUsage, TenantPaths,
    VaultEntry, VaultPath, VaultStore, VersionedObject,
};
use platform_tenancy::{
    AccessRequest, BudgetError, BudgetLedger, BudgetState, CatalogError, CatalogRegistry,
    DatasetGrant, DatasetListing, GrantOutcome, GrantRegistry, ListingDetails, Opened,
    Reactivation, RegistryStore, Resolution, StatusOutcome, TenancyError, TenantRecord,
    TenantRegistry, TenantStatus, ToppedUp,
};
use quackxide_engine::{EngineSettings, QueryLimits};
use sha2::Sha256;
use tower::ServiceExt;
use zeroize::Zeroizing;

pub const ISS: &str = "urn:platform:auth";
pub const AUD: &str = "urn:platform:drive";

// ── Tokens ──

/// An HS256 access token for `tenant`, signed with `secret`.
pub fn token_for(secret: &str, tenant: TenantId) -> String {
    platform_auth::mint_token(secret, ISS, AUD, tenant, "itest", 3600).expect("mint")
}

/// An HS256 access token carrying the admin claim, signed with `secret`.
pub fn admin_token(secret: &str) -> String {
    platform_auth::mint_admin_token(secret, ISS, AUD, TenantId::generate(), "root", 3600)
        .expect("mint")
}

/// The RS256 keypair for this test binary, generated once (RSA generation
/// is slow).
pub fn rs256_keypair() -> &'static GeneratedKeypair {
    static KEYPAIR: OnceLock<GeneratedKeypair> = OnceLock::new();
    KEYPAIR.get_or_init(|| platform_auth::generate_rs256_keypair(2048).expect("keypair"))
}

/// An RS256 token of `token_type` for a fresh tenant, signed with
/// [`rs256_keypair`].
pub fn rs256_token(token_type: TokenType, admin: bool) -> String {
    let keys = rs256_keypair();
    TokenSigner::rs256_from_pem(&keys.private_pem, &keys.kid, ISS, AUD)
        .expect("signer")
        .mint(TenantId::generate(), "user-1", token_type, 900, admin)
        .expect("mint")
}

/// A verifier for tokens from [`rs256_token`].
pub fn rs256_verifier() -> JwtVerifier {
    JwtVerifier::rs256_from_jwks(&rs256_keypair().jwks_json, ISS, AUD).expect("verifier")
}

/// A `Paddle-Signature` header value for `body` at the current time.
pub fn paddle_signature(secret: &str, body: &[u8]) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(ts.to_string().as_bytes());
    mac.update(b":");
    mac.update(body);
    let hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("ts={ts};h1={hex}")
}

// ── Requests ──

pub fn bearer(token: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {token}"))
}

pub fn content_type(value: &str) -> (&'static str, String) {
    ("Content-Type", value.to_owned())
}

pub fn json_header() -> (&'static str, String) {
    content_type("application/json")
}

/// Send one request through the router; returns the status and raw body.
pub async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let (status, _, body) = send_with_headers(app, method, uri, headers, body).await;
    (status, body)
}

/// As [`send`], also returning the response headers.
pub async fn send_with_headers(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let request = builder.body(Body::from(body)).expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, response_headers, bytes.to_vec())
}

/// As [`send`], with the body parsed as JSON (`Null` if it is not).
pub async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    body: Vec<u8>,
) -> (StatusCode, serde_json::Value) {
    let (status, bytes) = send(app, method, uri, headers, body).await;
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// An authenticated JSON request.
pub async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let body = body.map(|b| b.as_bytes().to_vec()).unwrap_or_default();
    send_json(app, method, uri, &[bearer(token), json_header()], body).await
}

pub async fn post(
    app: &Router,
    uri: &str,
    token: &str,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    call(app, "POST", uri, token, Some(body)).await
}

/// `POST /api/v1/query`, with or without a token.
pub async fn post_query(
    app: &Router,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let mut headers = vec![json_header()];
    if let Some(token) = token {
        headers.push(bearer(token));
    }
    send_json(
        app,
        "POST",
        "/api/v1/query",
        &headers,
        body.as_bytes().to_vec(),
    )
    .await
}

// ── App builders ──

pub fn default_config() -> PlatformConfig {
    PlatformConfig::from_source(|_| None).expect("config")
}

/// Config with `APP_ENV=development`.
pub fn development_config() -> PlatformConfig {
    PlatformConfig::from_source(|k| (k == "APP_ENV").then(|| "development".to_owned()))
        .expect("config")
}

/// Config with the merchant-of-record webhook secret set.
pub fn config_with_mor_secret(secret: &str) -> PlatformConfig {
    PlatformConfig::from_source(|k| match k {
        "MOR_WEBHOOK_SECRET" => Some(secret.to_owned()),
        _ => None,
    })
    .expect("config")
}

/// Default config, an HS256 verifier for `secret`, and no research, query
/// or provisioning service. Override fields with struct update syntax.
pub fn app_state(secret: &str, vault: Arc<dyn VaultStore>) -> AppState {
    AppState {
        config: Arc::new(default_config()),
        vault,
        jwt: Some(Arc::new(JwtVerifier::hs256(secret, ISS, AUD))),
        research: None,
        query: None,
        provisioning: None,
    }
}

/// `syncs` full QuickBooks fixture syncs into a fresh vault, sealed to
/// `keypair` by the connector pipeline.
pub async fn synced_vault(
    tenant: TenantId,
    keypair: &TenantKeypair,
    syncs: usize,
) -> Arc<dyn VaultStore> {
    let vault: Arc<dyn VaultStore> = Arc::new(ObjectStoreVault::new_in_memory());
    let pipeline = EnclavePipeline::new(
        Arc::new(DevAttestation::allow_insecure_dev()),
        vault.clone(),
        false,
    );
    let job = SyncJob {
        tenant,
        tenant_public_key: keypair.public_key(),
        source: Arc::new(FixtureSource::quickbooks_demo().expect("fixture")),
    };
    for _ in 0..syncs {
        pipeline.run_sync(&job).await.expect("seal sync");
    }
    vault
}

/// A cohort dataset: 6 "flu" rows, 1 "rare_disease" row.
pub fn cohorts_parquet() -> Vec<u8> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("condition", DataType::Utf8, false),
        Field::new("age", DataType::Int64, false),
    ]));
    let condition =
        StringArray::from_iter_values(["flu", "flu", "flu", "flu", "flu", "flu", "rare_disease"]);
    let age = Int64Array::from(vec![30, 40, 50, 33, 44, 55, 61]);
    let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(condition), Arc::new(age)])
        .expect("batch");
    let mut buf = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut buf, schema, None).expect("writer");
    writer.write(&batch).expect("write");
    writer.close().expect("close");
    buf
}

/// An app where `steward` has a sealed `health` dataset ([`cohorts_parquet`])
/// and the research layer (catalog, grants, budgets; k=5, default budget
/// 100) is enabled, with the query gate's attestation. The wiring is
/// [`platform_api::dev::DevResearchStack`], the same as the `devstack` server's.
pub async fn research_app(
    secret: &str,
    steward: TenantId,
    steward_keypair: TenantKeypair,
    attestation: Arc<dyn AttestationProvider>,
    require_attestation: bool,
) -> Router {
    research_app_for(
        secret,
        steward,
        steward_keypair,
        attestation,
        require_attestation,
        "health",
    )
    .await
}

/// As [`research_app`], with the cohorts sealed as the connector dataset
/// `dataset` instead of `health`.
pub async fn research_app_for(
    secret: &str,
    steward: TenantId,
    steward_keypair: TenantKeypair,
    attestation: Arc<dyn AttestationProvider>,
    require_attestation: bool,
    dataset: &str,
) -> Router {
    let connector = ConnectorSlug::new(dataset).expect("slug");
    let cohorts = cohorts_parquet();
    let mut stack = DevResearchStack::new();
    stack
        .commit_snapshot(steward, steward_keypair, &connector, "cohorts", &cohorts)
        .await
        .expect("commit");
    let vault = stack.vault();
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault.clone(),
        5,
        100,
    ));
    let service = stack.query_service_with_attestation(
        EngineSettings {
            zk: ZkMode::Disabled, // research mode forces ZK on regardless
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        research.clone(),
        attestation,
        require_attestation,
    );

    build_app(AppState {
        research: Some(research),
        query: Some(Arc::new(service)),
        ..app_state(secret, vault)
    })
}

/// An app where `steward` has a sealed `health` dataset, on the simulated
/// TEE, with `stores` in place of the in-memory research stores (k=5,
/// default budget 100), so a test can make registry calls fail.
pub async fn research_app_with_stores(
    secret: &str,
    steward: TenantId,
    steward_keypair: TenantKeypair,
    stores: ResearchStores,
) -> Router {
    let connector = ConnectorSlug::new("health").expect("slug");
    let cohorts = cohorts_parquet();
    let mut stack = DevResearchStack::new();
    stack
        .commit_snapshot(steward, steward_keypair, &connector, "cohorts", &cohorts)
        .await
        .expect("commit");
    let vault = stack.vault();
    let settings = EngineSettings {
        zk: ZkMode::Disabled, // research mode forces ZK on regardless
        max_concurrent_queries: 4,
        limits: QueryLimits::default(),
    };
    let research = Arc::new(ResearchService::new(stores, vault.clone(), 5, 100));
    let service = stack.query_service(settings, research.clone());
    build_app(AppState {
        research: Some(research),
        query: Some(Arc::new(service)),
        ..app_state(secret, vault)
    })
}

/// As [`research_app`], over `vault`, which gets the steward's `health`
/// dataset, with `stores` in place of the in-memory research stores and
/// the query gate's `attestation`, so a test can inspect or fault the
/// vault, hook a registry, or act while a query attests.
pub async fn research_app_over(
    secret: &str,
    steward: TenantId,
    steward_keypair: TenantKeypair,
    vault: Arc<dyn VaultStore>,
    stores: ResearchStores,
    attestation: Arc<dyn AttestationProvider>,
) -> Router {
    let connector = ConnectorSlug::new("health").expect("slug");
    let mut stack = DevResearchStack::with_vault(vault);
    stack
        .commit_snapshot(
            steward,
            steward_keypair,
            &connector,
            "cohorts",
            &cohorts_parquet(),
        )
        .await
        .expect("commit");
    let vault = stack.vault();
    let research = Arc::new(ResearchService::new(stores, vault.clone(), 5, 100));
    let service = stack.query_service_with_attestation(
        EngineSettings {
            zk: ZkMode::Disabled, // research mode forces ZK on regardless
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        research.clone(),
        attestation,
        false,
    );
    build_app(AppState {
        research: Some(research),
        query: Some(Arc::new(service)),
        ..app_state(secret, vault)
    })
}

/// As [`research_app`] on the simulated TEE (so the service issues evidence
/// bundles), with an `HPK2` steward key. Also returns the query service, for
/// calling the sealed-result functions directly, and the vault, for writing
/// records directly.
pub async fn sealed_result_app(
    secret: &str,
    steward: TenantId,
    steward_keypair: TenantKeypair,
) -> (
    Router,
    Arc<platform_api::query::ConnectorQueryService>,
    Arc<dyn VaultStore>,
) {
    let connector = ConnectorSlug::new("health").expect("slug");
    let mut stack = DevResearchStack::new();
    stack
        .commit_snapshot(
            steward,
            steward_keypair,
            &connector,
            "cohorts",
            &cohorts_parquet(),
        )
        .await
        .expect("commit");
    let vault = stack.vault();
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault.clone(),
        5,
        100,
    ));
    let service = Arc::new(stack.query_service(
        EngineSettings {
            zk: ZkMode::Disabled,
            max_concurrent_queries: 4,
            limits: QueryLimits::default(),
        },
        research.clone(),
    ));
    let app = build_app(AppState {
        research: Some(research),
        query: Some(service.clone()),
        ..app_state(secret, vault.clone())
    });
    (app, service, vault)
}

/// The insecure development attestation, for builders that take one.
pub fn dev_attestation() -> Arc<dyn AttestationProvider> {
    Arc::new(DevAttestation::allow_insecure_dev())
}

/// A `POST /api/v1/grants` body granting `researcher` the `health` dataset
/// with `query_budget` units.
pub fn grant_body(researcher: TenantId, query_budget: u64) -> String {
    format!(
        r#"{{"researcher_tenant":"{researcher}","connector":"health","query_budget":{query_budget}}}"#
    )
}

/// Asserts an event of `kind` with this outcome and exactly this detail.
pub fn assert_event(
    capture: &platform_telemetry::capture::AuditCapture,
    kind: &str,
    outcome: &str,
    detail: &str,
) {
    let events = capture.events();
    assert!(
        events
            .iter()
            .any(|e| e.audit_kind == kind && e.outcome == outcome && e.detail == detail),
        "no {kind} {outcome} event {detail:?} in {events:?}"
    );
}

// ── Steward uploads (ADR 0012) ──

/// A declared schema from `(name, type)` pairs.
pub fn declared(columns: &[(&str, ColumnType)]) -> DeclaredSchema {
    DeclaredSchema::new(
        columns
            .iter()
            .map(|(name, column_type)| DeclaredColumn {
                name: (*name).to_owned(),
                column_type: *column_type,
            })
            .collect(),
    )
    .expect("schema")
}

/// The schema of [`cohorts_parquet`], as its steward declares it.
pub fn cohorts_schema() -> DeclaredSchema {
    declared(&[
        ("condition", ColumnType::String),
        ("age", ColumnType::Int64),
    ])
}

/// A snapshot version for a new upload: now, or just after `after` if the
/// clock has not passed it, as the browser picks one.
pub fn next_version(after: Option<&SnapshotVersion>) -> SnapshotVersion {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let nanos = after.map_or(now, |after| now.max(after.unix_nanos() + 1));
    let suffix = ObjectId::generate().to_string().replace('-', "");
    format!("{nanos:020}-{suffix}").parse().expect("version")
}

/// What a steward's browser sends to upload one dataset.
pub use platform_api::dev::SealedUpload;

/// Seals `parquet` and a manifest listing it to `key`, as the browser does
/// for `steward`'s upload of `dataset`, and frames them with a header
/// declaring `schema` and `row_cap`: `platform_api::dev::seal_upload`, which
/// the `seal-upload` tool runs too.
pub fn sealed_upload(
    steward: TenantId,
    key: &TenantPublicKey,
    dataset: &str,
    version: SnapshotVersion,
    parquet: &[u8],
    schema: DeclaredSchema,
    row_cap: u64,
) -> SealedUpload {
    let slug = ConnectorSlug::new(dataset).expect("slug");
    platform_api::dev::seal_upload(steward, key, &slug, version, parquet, schema, row_cap)
        .expect("seal upload")
}

/// [`sealed_upload`] of [`cohorts_parquet`] with its schema and row count.
pub fn cohorts_upload(
    steward: TenantId,
    key: &TenantPublicKey,
    dataset: &str,
    after: Option<&SnapshotVersion>,
) -> SealedUpload {
    sealed_upload(
        steward,
        key,
        dataset,
        next_version(after),
        &cohorts_parquet(),
        cohorts_schema(),
        7,
    )
}

/// `PUT /api/v1/datasets/{dataset}` with `body`, as `token` if given.
pub async fn put_upload(
    app: &Router,
    token: Option<&str>,
    dataset: &str,
    body: Vec<u8>,
) -> (StatusCode, serde_json::Value) {
    let mut headers = vec![content_type("application/octet-stream")];
    if let Some(token) = token {
        headers.push(bearer(token));
    }
    send_json(
        app,
        "PUT",
        &format!("/api/v1/datasets/{dataset}"),
        &headers,
        body,
    )
    .await
}

/// `PUT /api/v1/drive/enrollment` of `key`, as `token`.
pub async fn enroll_key(app: &Router, token: &str, key: &TenantPublicKey) -> StatusCode {
    use base64::Engine as _;
    let body = serde_json::json!({
        "hpke_public_key_b64": base64::engine::general_purpose::STANDARD.encode(key.to_raw()),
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

/// Write a valid enrollment record for `key` straight into `vault`, as an
/// operator with storage access could, past create-once enrollment.
pub async fn write_enrollment(vault: &dyn VaultStore, tenant: TenantId, key: &TenantPublicKey) {
    let record = platform_api::EnrollmentRecord {
        hpke_public_key_b64: base64::engine::general_purpose::STANDARD.encode(key.to_raw()),
        key_id: key.fingerprint(),
        suite: key.suite().name().to_owned(),
        created_at_unix: 1,
    };
    vault
        .put(
            &TenantPaths::tenant_enrollment(tenant),
            Bytes::from(serde_json::to_vec(&record).expect("json")),
        )
        .await
        .expect("put");
}

/// An app over `vault` where each steward's key is held for queries but no
/// data exists until it is uploaded, with the research layer (k=5, default
/// budget 100) on the development attestation.
pub fn upload_research_app(
    secret: &str,
    stewards: Vec<(TenantId, TenantKeypair)>,
    vault: Arc<dyn VaultStore>,
) -> Router {
    let mut stack = DevResearchStack::with_vault(vault.clone());
    for (steward, keypair) in stewards {
        stack.register_key(steward, keypair);
    }
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault.clone(),
        5,
        100,
    ));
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
    build_app(AppState {
        config: Arc::new(default_config()),
        research: Some(research),
        query: Some(Arc::new(service)),
        ..app_state(secret, vault)
    })
}

// ── Fault injection ──

/// Which vault operations a [`FlakyVault`] fails. `put` covers `put`,
/// `put_if_absent` and `put_if_unchanged`, and `get` covers `get` and
/// `get_versioned`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Faults {
    pub put: bool,
    pub get: bool,
    pub delete: bool,
    pub list: bool,
    pub usage: bool,
}

/// A transient backend outage (the API answers 503 with `Retry-After`).
pub fn outage() -> StorageError {
    StorageError::Unavailable("simulated outage".into())
}

/// A permanent backend failure, such as revoked credentials (502).
pub fn misconfigured() -> StorageError {
    StorageError::Fatal("simulated permission denied".into())
}

/// In-memory vault whose chosen operations fail with `error`.
pub struct FlakyVault {
    inner: ObjectStoreVault,
    faults: Faults,
    error: fn() -> StorageError,
}

impl FlakyVault {
    pub fn new(faults: Faults, error: fn() -> StorageError) -> Self {
        Self {
            inner: ObjectStoreVault::new_in_memory(),
            faults,
            error,
        }
    }

    fn check(&self, fails: bool) -> Result<(), StorageError> {
        if fails { Err((self.error)()) } else { Ok(()) }
    }

    /// Store an object whatever the faults, as data written before the
    /// outage began.
    pub async fn seed(&self, path: &VaultPath, ciphertext: Bytes) {
        self.inner.put(path, ciphertext).await.expect("seed");
    }

    /// Whether an object is stored, whatever the faults.
    pub async fn holds(&self, path: &VaultPath) -> bool {
        self.inner.get(path).await.is_ok()
    }
}

/// A [`FlakyVault`] failing `faults` with [`outage`].
pub fn flaky_vault(faults: Faults) -> Arc<dyn VaultStore> {
    Arc::new(FlakyVault::new(faults, outage))
}

#[async_trait]
impl VaultStore for FlakyVault {
    async fn put(&self, path: &VaultPath, ciphertext: Bytes) -> Result<(), StorageError> {
        self.check(self.faults.put)?;
        self.inner.put(path, ciphertext).await
    }
    async fn put_if_absent(&self, path: &VaultPath, ciphertext: Bytes) -> Result<(), StorageError> {
        self.check(self.faults.put)?;
        self.inner.put_if_absent(path, ciphertext).await
    }
    async fn put_if_unchanged(
        &self,
        path: &VaultPath,
        bytes: Bytes,
        version: &ObjectVersion,
    ) -> Result<(), StorageError> {
        self.check(self.faults.put)?;
        self.inner.put_if_unchanged(path, bytes, version).await
    }
    async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
        self.check(self.faults.get)?;
        self.inner.get(path).await
    }
    async fn get_versioned(&self, path: &VaultPath) -> Result<VersionedObject, StorageError> {
        self.check(self.faults.get)?;
        self.inner.get_versioned(path).await
    }
    async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
        self.check(self.faults.delete)?;
        self.inner.delete(path).await
    }
    async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
        self.check(self.faults.list)?;
        self.inner.list(prefix).await
    }
    async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
        self.check(self.faults.list)?;
        self.inner.list_entries(prefix).await
    }
    async fn usage(&self, prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
        self.check(self.faults.usage)?;
        self.inner.usage(prefix).await
    }
}

/// An in-memory vault for the registry store whose writes under one path
/// prefix fail, as an outage, a chosen number of times: a partial failure
/// partway through a grant path, on the durable stores.
pub struct RegistryFaults {
    inner: ObjectStoreVault,
    fault: std::sync::Mutex<Option<(&'static str, usize)>>,
}

impl Default for RegistryFaults {
    fn default() -> Self {
        Self {
            inner: ObjectStoreVault::new_in_memory(),
            fault: std::sync::Mutex::new(None),
        }
    }
}

/// Where the grant registry keeps grant records.
pub const GRANT_RECORDS: &str = "control/registry/grants/";
/// Where the budget ledger keeps entries.
pub const BUDGET_ENTRIES: &str = "control/registry/budgets/";

impl RegistryFaults {
    /// Fail the next `count` writes to paths under `prefix`, such as
    /// [`BUDGET_ENTRIES`].
    pub fn fail_writes(&self, prefix: &'static str, count: usize) {
        *self.fault.lock().expect("fault") = Some((prefix, count));
    }

    fn check(&self, path: &VaultPath) -> Result<(), StorageError> {
        let mut fault = self.fault.lock().expect("fault");
        if let Some((prefix, left)) = fault.as_mut()
            && *left > 0
            && path.as_str().starts_with(*prefix)
        {
            *left -= 1;
            return Err(outage());
        }
        Ok(())
    }
}

#[async_trait]
impl VaultStore for RegistryFaults {
    async fn put(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.check(path)?;
        self.inner.put(path, bytes).await
    }
    async fn put_if_absent(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.check(path)?;
        self.inner.put_if_absent(path, bytes).await
    }
    async fn put_if_unchanged(
        &self,
        path: &VaultPath,
        bytes: Bytes,
        version: &ObjectVersion,
    ) -> Result<(), StorageError> {
        self.check(path)?;
        self.inner.put_if_unchanged(path, bytes, version).await
    }
    async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
        self.inner.get(path).await
    }
    async fn get_versioned(&self, path: &VaultPath) -> Result<VersionedObject, StorageError> {
        self.inner.get_versioned(path).await
    }
    async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
        self.check(path)?;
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

/// The research stores of one instance over the registry store in
/// `bucket`, as the binary builds them.
pub async fn durable_stores(bucket: Arc<dyn VaultStore>) -> ResearchStores {
    let store = RegistryStore::open(bucket)
        .await
        .expect("open the registry store");
    ResearchStores::in_registry_store(&store)
}

/// A catalog whose next approval, once recorded, is followed at once by a
/// revoke of the approved researcher's grant through `revoker`, another
/// instance's grant registry: a revoke that lands between an approval's
/// decision and its re-activation. The rest is `inner`.
pub struct RevokeAfterDecision {
    pub inner: Arc<dyn CatalogRegistry>,
    pub revoker: Arc<dyn GrantRegistry>,
    pub armed: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl CatalogRegistry for RevokeAfterDecision {
    async fn publish(
        &self,
        steward: TenantId,
        connector: &str,
        details: ListingDetails,
    ) -> Result<DatasetListing, TenancyError> {
        self.inner.publish(steward, connector, details).await
    }
    async fn unpublish(
        &self,
        steward: TenantId,
        listing_id: &str,
    ) -> Result<Option<DatasetListing>, TenancyError> {
        self.inner.unpublish(steward, listing_id).await
    }
    async fn list_published(&self) -> Result<Vec<DatasetListing>, TenancyError> {
        self.inner.list_published().await
    }
    async fn get_listing(&self, listing_id: &str) -> Result<Option<DatasetListing>, TenancyError> {
        self.inner.get_listing(listing_id).await
    }
    async fn request_access(
        &self,
        listing_id: &str,
        researcher: TenantId,
        note: &str,
    ) -> Result<AccessRequest, CatalogError> {
        self.inner
            .request_access(listing_id, researcher, note)
            .await
    }
    async fn list_requests_for(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<AccessRequest>, TenancyError> {
        self.inner.list_requests_for(tenant).await
    }
    async fn get_request(&self, request_id: &str) -> Result<Option<AccessRequest>, TenancyError> {
        self.inner.get_request(request_id).await
    }
    async fn resolve(
        &self,
        steward: TenantId,
        request_id: &str,
        resolution: Resolution,
    ) -> Result<Option<AccessRequest>, TenancyError> {
        let resolved = self.inner.resolve(steward, request_id, resolution).await?;
        if let Some(request) = &resolved
            && matches!(resolution, Resolution::Approve { .. })
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
            && let Some(grant) = self
                .revoker
                .find(steward, request.researcher_tenant, &request.connector)
                .await?
        {
            self.revoker.revoke(steward, &grant.grant_id).await?;
        }
        Ok(resolved)
    }
}

/// A registry store that is down: every call of every registry trait fails
/// with its error type's `Unavailable` variant, as a durable backend's
/// calls do when its store cannot be reached (ADR 0016).
pub struct RegistryOutage;

/// [`RegistryOutage`] as each research store.
pub fn research_outage() -> ResearchStores {
    ResearchStores {
        grants: Arc::new(RegistryOutage),
        budgets: Arc::new(RegistryOutage),
        catalog: Arc::new(RegistryOutage),
    }
}

#[async_trait]
impl TenantRegistry for RegistryOutage {
    async fn provision(&self, _: &str, _: &str, _: &str) -> Result<TenantRecord, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn get(&self, _: TenantId) -> Result<Option<TenantRecord>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn get_by_subscription(&self, _: &str) -> Result<Option<TenantRecord>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn list(&self) -> Result<Vec<TenantRecord>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn set_status(
        &self,
        _: &str,
        _: TenantStatus,
        _: chrono::DateTime<chrono::Utc>,
    ) -> Result<Option<StatusOutcome>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn set_connector(
        &self,
        _: TenantId,
        _: &str,
        _: bool,
    ) -> Result<TenantRecord, TenancyError> {
        Err(TenancyError::Unavailable)
    }
}

#[async_trait]
impl GrantRegistry for RegistryOutage {
    async fn create(
        &self,
        _: TenantId,
        _: TenantId,
        _: &str,
    ) -> Result<DatasetGrant, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn create_unless_revoked(
        &self,
        _: TenantId,
        _: TenantId,
        _: &str,
    ) -> Result<GrantOutcome, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn reactivate_if(
        &self,
        _: TenantId,
        _: &str,
        _: u64,
    ) -> Result<Option<Reactivation>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn find(
        &self,
        _: TenantId,
        _: TenantId,
        _: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn get(&self, _: &str) -> Result<Option<DatasetGrant>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn find_active(
        &self,
        _: TenantId,
        _: TenantId,
        _: &str,
    ) -> Result<Option<DatasetGrant>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn revoke(&self, _: TenantId, _: &str) -> Result<Option<DatasetGrant>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn revoke_all(&self, _: TenantId, _: &str) -> Result<Vec<DatasetGrant>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn list_for(&self, _: TenantId) -> Result<Vec<DatasetGrant>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
}

#[async_trait]
impl BudgetLedger for RegistryOutage {
    async fn open(&self, _: &str, _: u64) -> Result<Opened, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn charge(&self, _: &str, _: u64) -> Result<BudgetState, BudgetError> {
        Err(BudgetError::Unavailable)
    }
    async fn top_up(&self, _: &str, _: u64) -> Result<ToppedUp, BudgetError> {
        Err(BudgetError::Unavailable)
    }
    async fn top_up_once(&self, _: &str, _: &str, _: u64) -> Result<ToppedUp, BudgetError> {
        Err(BudgetError::Unavailable)
    }
    async fn state(&self, _: &str) -> Result<Option<BudgetState>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
}

#[async_trait]
impl CatalogRegistry for RegistryOutage {
    async fn publish(
        &self,
        _: TenantId,
        _: &str,
        _: ListingDetails,
    ) -> Result<DatasetListing, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn unpublish(
        &self,
        _: TenantId,
        _: &str,
    ) -> Result<Option<DatasetListing>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn list_published(&self) -> Result<Vec<DatasetListing>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn get_listing(&self, _: &str) -> Result<Option<DatasetListing>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn request_access(
        &self,
        _: &str,
        _: TenantId,
        _: &str,
    ) -> Result<AccessRequest, CatalogError> {
        Err(CatalogError::Unavailable)
    }
    async fn list_requests_for(&self, _: TenantId) -> Result<Vec<AccessRequest>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn get_request(&self, _: &str) -> Result<Option<AccessRequest>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
    async fn resolve(
        &self,
        _: TenantId,
        _: &str,
        _: Resolution,
    ) -> Result<Option<AccessRequest>, TenancyError> {
        Err(TenancyError::Unavailable)
    }
}

// ── Sealed research queries (ADR 0010) ──

/// The steward's sealed `health` dataset (k = 5) behind the simulated
/// enclave, whose evidence bundle carries the request key.
pub async fn sealed_research_stack(
    secret: &str,
    steward: TenantId,
) -> (Router, Arc<platform_enclave::simulated_token::TokenSigner>) {
    let vault = Arc::new(ObjectStoreVault::new_in_memory());
    let (state, signer) = sealed_research_state(secret, steward, vault).await;
    (build_app(state), signer)
}

/// [`sealed_research_stack`]'s state over `vault`, for tests that build the
/// router themselves.
pub async fn sealed_research_state(
    secret: &str,
    steward: TenantId,
    vault: Arc<dyn VaultStore>,
) -> (
    AppState,
    Arc<platform_enclave::simulated_token::TokenSigner>,
) {
    let connector = ConnectorSlug::new("health").expect("slug");
    let mut stack = DevResearchStack::with_vault(vault);
    stack
        .commit_snapshot(
            steward,
            TenantKeypair::generate(EnvelopeSuite::Hpk2),
            &connector,
            "cohorts",
            &cohorts_parquet(),
        )
        .await
        .expect("commit");
    let vault = stack.vault();
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault.clone(),
        5,
        100,
    ));
    let settings = EngineSettings {
        zk: ZkMode::Disabled,
        max_concurrent_queries: 4,
        limits: QueryLimits::default(),
    };
    let signer = Arc::new(platform_enclave::simulated_token::TokenSigner::generate(
        "urn:devstack:sim",
        platform_enclave::simulated_token::SimulatedClaims::default(),
    ));
    let service = stack.query_service_with_signer(settings, research.clone(), signer.clone());
    let state = AppState {
        research: Some(research),
        query: Some(Arc::new(service)),
        ..app_state(secret, vault)
    };
    (state, signer)
}

/// [`sealed_research_stack`]'s app.
pub async fn sealed_research_app(secret: &str, steward: TenantId) -> Router {
    sealed_research_stack(secret, steward).await.0
}

pub async fn attestation_bundle(app: &Router) -> AttestationBundle {
    let (status, body) = call(
        app,
        "GET",
        &format!("/api/v1/attestation?nonce={}", B64URL.encode(fresh_nonce())),
        "",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "bundle: {body}");
    serde_json::from_value(body).expect("bundle")
}

/// A sealed request body, as the researcher's browser builds it, and the
/// browser's checks on the sealed result.
pub struct Sealer {
    pub bundle: AttestationBundle,
    researcher: TenantId,
    steward: TenantId,
    keypair: TenantKeypair,
}

impl Sealer {
    /// Attests, and enrolls a fresh `HPK2` key as `researcher`: the
    /// recipient every request names and every result opens with.
    pub async fn new(app: &Router, secret: &str, researcher: TenantId, steward: TenantId) -> Self {
        let keypair = TenantKeypair::generate(EnvelopeSuite::Hpk2);
        let status = enroll_key(app, &token_for(secret, researcher), &keypair.public_key()).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "enrollment");
        Self {
            bundle: attestation_bundle(app).await,
            researcher,
            steward,
            keypair,
        }
    }

    /// `sql` sealed under `grant_id` with request nonce `nonce`, naming the
    /// enrolled key as the recipient.
    pub fn body(&self, grant_id: &str, nonce: &[u8; 32], sql: &str) -> String {
        let plaintext = SealedQueryPlaintext {
            steward_tenant: self.steward.to_string(),
            connector: "health".to_owned(),
            sql: Zeroizing::new(sql.to_owned()),
            request_nonce: B64URL.encode(nonce),
            recipient_key: KeyWire::from_public_key(&self.keypair.public_key()),
        };
        let request_key = self
            .bundle
            .request_key
            .to_public_key(SuitePolicy::only(EnvelopeSuite::Hpk2))
            .expect("request key");
        let request = seal_query(
            &request_key,
            &self.bundle.key_id,
            self.researcher,
            grant_id,
            &plaintext,
        )
        .expect("seal");
        serde_json::to_string(&request).expect("json")
    }

    /// The enrolled key pair.
    pub fn keypair(&self) -> &TenantKeypair {
        &self.keypair
    }

    /// The result in `response`, opened with the enrolled key, for the
    /// request [`body`](Self::body) built from the same arguments.
    pub fn open(
        &self,
        response: &serde_json::Value,
        grant_id: &str,
        nonce: &[u8; 32],
        sql: &str,
    ) -> Option<serde_json::Value> {
        self.open_with(&self.keypair, response, grant_id, nonce, sql)
    }

    /// The browser's checks with `keypair`: the version, the key set, both
    /// signatures over `info` recomputed from the request, then the open.
    /// `None` when any fails.
    pub fn open_with(
        &self,
        keypair: &TenantKeypair,
        response: &serde_json::Value,
        grant_id: &str,
        nonce: &[u8; 32],
        sql: &str,
    ) -> Option<serde_json::Value> {
        let response: SealedQueryResponse = serde_json::from_value(response.clone()).ok()?;
        if response.version != SEALED_RESPONSE_VERSION || response.key_id != self.bundle.key_id {
            return None;
        }
        let frame = B64URL.decode(&response.sealed_result).ok()?;
        let binding = ResultBinding {
            grant_id,
            request_nonce: nonce,
            sql,
            schema_version: None,
        };
        let info = result_info(keypair.suite(), self.researcher, &binding).ok()?;
        let keys = self.bundle.signing_keys.to_verifying_keys().ok()?;
        keys.verify(&info, &frame, &response.signature.to_signature().ok()?)
            .ok()?;
        let opened = keypair.open_envelope(&info, &frame).ok()?;
        serde_json::from_slice(opened.expose()).ok()
    }
}

/// An in-memory vault that hides a dataset-deletion marker from its first
/// read: the deletion is recorded just after a publish checked that the
/// steward holds the dataset, and before the publish writes its listing.
pub struct MarkerLandsAfterFirstRead {
    inner: ObjectStoreVault,
    hidden: std::sync::atomic::AtomicBool,
}

impl Default for MarkerLandsAfterFirstRead {
    fn default() -> Self {
        Self {
            inner: ObjectStoreVault::new_in_memory(),
            hidden: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl MarkerLandsAfterFirstRead {
    /// Records the deletion of `steward`'s `dataset`, hidden from the next
    /// read of a deletion marker.
    pub async fn record_deletion_hidden_once(&self, steward: TenantId, dataset: &str) {
        let slug = ConnectorSlug::new(dataset).expect("slug");
        let _deletion = platform_connectors::snapshot::record_deletion(&self.inner, steward, &slug)
            .await
            .expect("record deletion");
        self.hidden.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a read has found the marker hidden since it was recorded.
    pub fn revealed(&self) -> bool {
        !self.hidden.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl VaultStore for MarkerLandsAfterFirstRead {
    async fn put(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put(path, bytes).await
    }
    async fn put_if_absent(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
        self.inner.put_if_absent(path, bytes).await
    }
    async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
        if path.as_str().contains("/dataset-deletions/")
            && self.hidden.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StorageError::NotFound);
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

/// Relabel `tenant`'s only snapshot of `dataset` as `HPK1`, as a dataset
/// uploaded before development refused the suite is stored.
pub async fn relabel_snapshot_as_hpk1(vault: &dyn VaultStore, tenant: TenantId, dataset: &str) {
    let slug = ConnectorSlug::new(dataset).expect("slug");
    let path = vault
        .list(&TenantPaths::connector_records_prefix(tenant, &slug))
        .await
        .expect("list")
        .remove(0);
    let version = TenantPaths::connector_record_version(tenant, &slug, &path).expect("record path");
    let mut record =
        SnapshotRecord::parse(&vault.get(&path).await.expect("record"), &version).expect("parse");
    record.suite = EnvelopeSuite::Hpk1.id().to_owned();
    vault.put(&path, record.to_bytes()).await.expect("put");
}
