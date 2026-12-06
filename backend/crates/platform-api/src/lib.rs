//! platform-api: the HTTP edge of the platform.
//!
//! Tenant identity comes only from the verified JWT `tid` claim, never from a
//! path, query, or body, and every storage path is derived from it through
//! `platform_storage::TenantPaths`, so cross-tenant access cannot be
//! expressed. Drive payloads and dataset uploads are opaque ciphertext to
//! this process.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use platform_auth::JwtVerifier;
use platform_config::PlatformConfig;
use platform_core::{ConnectorSlug, ObjectId, QueryLimit, SecretString, TenantId};
use platform_storage::{StorageError, TenantPaths, VaultStore};
use platform_telemetry::{AuditKind, security_audit_event};
use quackxide_engine::QueryRefusal;
use quackxide_engine::disclosure::{DISCLOSURE_CONTROL, DISCLOSURE_CONTROL_MESSAGE};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

pub mod admin;
pub mod checker;
mod datasets;
#[cfg(feature = "dev")]
pub mod dev;
pub mod edge;
pub mod extract;
pub mod key_release;
mod metrics;
pub mod query;
mod readiness;
pub mod research;
mod research_replay;
pub mod sealed;
pub mod sweep;
pub mod wiring;
use admin::ProvisioningService;
use extract::{Body, Json, Path, Query};
use query::{ConnectorQueryService, GrantRequest, QueryRequest, ResearchRequest, TopUpRequest};
use research::ResearchService;

/// 4 MiB plaintext chunk + GCM tag + IV prefix, with headroom.
pub const MAX_CHUNK_BODY_BYTES: usize = 5 * 1024 * 1024;
/// IV prefix (12) + GCM tag (16): the smallest valid sealed chunk.
const MIN_CHUNK_BODY_BYTES: usize = 28;
const MAX_CHUNK_INDEX: u32 = 1 << 20;
const GCM_IV_BYTES: usize = 12;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<PlatformConfig>,
    pub vault: Arc<dyn VaultStore>,
    /// None ⇒ auth not configured ⇒ drive routes refuse (fail closed).
    pub jwt: Option<Arc<JwtVerifier>>,
    /// Research access, which needs no key material. None ⇒ catalog,
    /// access-request, grant and budget routes refuse with 503. A query
    /// service that runs research queries holds the same `Arc`.
    pub research: Option<Arc<ResearchService>>,
    /// None ⇒ the query, research-query and attestation routes refuse with
    /// 503.
    pub query: Option<Arc<ConnectorQueryService>>,
    /// None ⇒ admin and webhook routes refuse with 503.
    pub provisioning: Option<Arc<ProvisioningService>>,
}

/// Tenant proven by JWT verification; inserted by the auth middleware and
/// the only tenant source handlers can reach.
#[derive(Debug, Clone, Copy)]
pub struct AuthedTenant(pub TenantId);

// ── Wire types (all fields are ciphertext or opaque metadata) ────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncPayloadB64 {
    pub iv_b64: String,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestBody {
    pub wrapped_key: EncPayloadB64,
    pub manifest: EncPayloadB64,
    pub chunk_count: u32,
    pub encrypted_size_bytes: u64,
    pub created_at_iso: String,
}

/// Most entries one listing returns: drive objects, or research datasets
/// and, across them, the objects of their current snapshots. With more, the
/// listing is refused rather than cut short: v1 has no pagination, and a
/// partial list would look like missing files.
pub const MAX_LISTED_OBJECTS: usize = 1000;
/// Reads one listing runs at a time: drive manifests, or dataset records.
pub(crate) const LIST_READ_CONCURRENCY: usize = 16;

#[derive(Debug, Serialize)]
struct ListEntry {
    object_id: String,
    #[serde(flatten)]
    body: ManifestBody,
}

// ── Errors ───────────────────────────────────────────────────────────────────

/// Every refusal and failure the API answers with. The body is JSON:
/// `error`, a fixed message that never holds input, data or upstream error
/// text; `code`, a stable machine-readable code ([`code`](Self::code)); and,
/// for a refused query or a size limit, `reason` ([`reason`](Self::reason)).
/// `docs/RESEARCHER_GUIDE.md` lists them.
#[derive(Clone)]
pub enum ApiError {
    Unauthorized,
    Forbidden,
    /// A research query without an active grant for the dataset it names
    /// (403). The same whether the grant never existed or was revoked, and
    /// whether the steward and dataset exist.
    GrantRefused,
    AuthNotConfigured,
    NotFound,
    /// A create-only or conditional write lost to an existing object (409).
    Conflict,
    /// As [`Conflict`](Self::Conflict), for a request that conflicts with
    /// existing state; the message says what to do instead.
    ConflictWith(&'static str),
    /// A malformed request, refused from the request alone (400): a body or
    /// path that does not parse, or an id that is not one. A research query
    /// refused so is not charged.
    BadRequest(&'static str),
    /// A body sent without a JSON content type (415).
    UnsupportedMediaType,
    /// An upload body that stopped arriving for longer than the gap the
    /// upload routes allow (408).
    RequestTimeout,
    /// The query's SQL could not be planned (400): a syntax error, an
    /// unknown table, column or function, or a type mismatch. A research
    /// query is charged before it is planned.
    QueryInvalid,
    /// The query failed while it ran (400), after the charge.
    QueryFailed,
    /// A backend failed in a way retrying does not fix (502).
    Backend,
    /// The server's own state is wrong, for example a stored enrollment
    /// record that fails verification (500). Not a backend fault, and not
    /// something the client can fix by retrying.
    Internal,
    /// Storage failed transiently; the client may retry after
    /// [`STORAGE_RETRY_AFTER_SECS`] (503 with `Retry-After`).
    StorageUnavailable,
    /// The confidential query service is not configured (503).
    QueryUnavailable,
    /// Research access (grants, budgets, catalog) is not configured (503).
    ResearchUnavailable,
    /// Admin provisioning is not configured (503).
    ProvisioningUnavailable,
    /// The admin connector toggles are off (`FEATURE_ADMIN_CONNECTOR_TOGGLES`)
    /// (503).
    ConnectorTogglesDisabled,
    /// No MoR webhook secret is configured, so no event can be verified (503).
    WebhookNotConfigured,
    /// Query refused by the enclave attestation gate.
    AttestationUnavailable,
    /// A sealed research query names a key set the enclave no longer holds:
    /// the client attests again and re-sends (409, ADR 0010).
    Reattest,
    /// The sealed query's request nonce came with another envelope before:
    /// re-seal under a new nonce (409).
    NonceUsed,
    /// The query under this request nonce is still running: send the same
    /// request again later (409).
    QueryRunning,
    /// The stored response for this request nonce has expired: re-seal
    /// under a new nonce (409).
    ResponseExpired,
    /// Query refused by the disclosure gate (422), for a reason the query
    /// itself gives: what it asks, never what the data holds.
    QueryRejected(QueryRefusal),
    /// Research query refused: the grant's query budget is spent. The
    /// steward can restore access with a top-up.
    BudgetExhausted,
    /// Own-data query refused: the tenant's budget for the dataset is spent
    /// (429, ADR 0018). Only the operator can top it up.
    OwnDataBudgetExhausted,
    /// A listing would return more than [`MAX_LISTED_OBJECTS`] drive
    /// objects, datasets, or dataset objects (422).
    ListTooLarge,
    /// A request body over its route's limit (413). A fixed reason, never
    /// input.
    PayloadTooLarge(&'static str),
    /// A dataset upload body that is malformed (422). A fixed reason, never
    /// input.
    MalformedUpload(&'static str),
    /// An upload declares another schema than the dataset's recorded one
    /// (422).
    SchemaMismatch,
    /// An upload's snapshot version is not newer than the dataset's current
    /// one (409).
    StaleSnapshot,
    /// An upload to a dataset its steward deleted (409): a deleted
    /// dataset's name is not used again.
    DatasetDeleted,
    /// The decrypted dataset does not match the schema or row cap its
    /// steward declared, so the query does not run (502).
    DatasetMismatch,
    /// A query exceeded one of its resource limits (`QueryLimits`): no
    /// free plaintext slot within the wait (503 with `Retry-After`), the
    /// time limit (503), or a size limit on its input, decoding, memory or
    /// result (422). Never reported as the caller's SQL error. A gated
    /// query's memory and time refusals are [`ApiError::GatedQueryLimit`]
    /// instead.
    QueryLimit(QueryLimit),
    /// A gated query (zero-knowledge or research) that exceeded its memory
    /// or time limit. Whether either trips depends on rows that suppression
    /// withholds, so the caller gets exactly the response of a
    /// disclosure-control refusal (422). The `engine.query` audit event and
    /// the metrics name the limit.
    GatedQueryLimit(QueryLimit),
}

/// `Retry-After` on a transient storage failure. The storage client has
/// already retried before the error reached the API.
pub const STORAGE_RETRY_AFTER_SECS: u32 = 5;

/// `Retry-After` when no plaintext slot came free within the wait.
pub const QUERY_BUSY_RETRY_AFTER_SECS: u32 = 5;

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::NotFound => ApiError::NotFound,
            StorageError::AlreadyExists | StorageError::PreconditionFailed => ApiError::Conflict,
            StorageError::Unavailable(_) => ApiError::StorageUnavailable,
            StorageError::Fatal(_) => ApiError::Backend,
        }
    }
}

impl ApiError {
    /// Stable metrics label for this kind of refusal; never the message. A
    /// gated query's memory and time refusals keep their limit's kind here,
    /// since the metrics are served only on the operator's loopback
    /// listener. A query that does not plan or fails to run stays
    /// `bad_request`, as its audit record's class is `execution` for both.
    fn kind(&self) -> &'static str {
        match self {
            ApiError::Unauthorized => "unauthorized",
            ApiError::Forbidden => "forbidden",
            ApiError::GrantRefused => "grant_refused",
            ApiError::AuthNotConfigured => "auth_not_configured",
            ApiError::NotFound => "not_found",
            ApiError::Conflict | ApiError::ConflictWith(_) => "conflict",
            ApiError::BadRequest(_) | ApiError::QueryInvalid | ApiError::QueryFailed => {
                "bad_request"
            }
            ApiError::UnsupportedMediaType => "unsupported_media_type",
            ApiError::RequestTimeout => "request_timeout",
            ApiError::Backend => "backend",
            ApiError::Internal => "internal",
            ApiError::StorageUnavailable => "storage_unavailable",
            ApiError::QueryUnavailable => "query_unavailable",
            ApiError::ResearchUnavailable => "research_unavailable",
            ApiError::ProvisioningUnavailable => "provisioning_unavailable",
            ApiError::ConnectorTogglesDisabled => "connector_toggles_disabled",
            ApiError::WebhookNotConfigured => "webhook_not_configured",
            ApiError::AttestationUnavailable => "attestation_unavailable",
            ApiError::Reattest => "reattest",
            ApiError::NonceUsed => "nonce_used",
            ApiError::QueryRunning => "query_running",
            ApiError::ResponseExpired => "response_expired",
            ApiError::QueryRejected(_) => "query_rejected",
            ApiError::BudgetExhausted => "budget_exhausted",
            ApiError::OwnDataBudgetExhausted => "own_data_budget_exhausted",
            ApiError::ListTooLarge => "list_too_large",
            ApiError::PayloadTooLarge(_) => "payload_too_large",
            ApiError::MalformedUpload(_) => "malformed_upload",
            ApiError::SchemaMismatch => "schema_mismatch",
            ApiError::StaleSnapshot => "stale_snapshot",
            ApiError::DatasetDeleted => "dataset_deleted",
            ApiError::DatasetMismatch => "dataset_mismatch",
            ApiError::QueryLimit(QueryLimit::SlotWait) => "query_busy",
            ApiError::QueryLimit(QueryLimit::Time)
            | ApiError::GatedQueryLimit(QueryLimit::Time) => "query_timed_out",
            ApiError::QueryLimit(_) | ApiError::GatedQueryLimit(_) => "query_limit",
        }
    }

    /// The stable code in the response body, by which a client tells
    /// refusals apart, never by the message. A gated query's memory and
    /// time refusals are exactly a disclosure-control refusal (ADR 0013).
    pub fn code(&self) -> &'static str {
        match self {
            ApiError::Unauthorized => "unauthorized",
            ApiError::Forbidden => "forbidden",
            ApiError::GrantRefused => "grant_refused",
            ApiError::AuthNotConfigured => "auth_not_configured",
            ApiError::NotFound => "not_found",
            ApiError::Conflict | ApiError::ConflictWith(_) => "conflict",
            ApiError::BadRequest(_) => "malformed_request",
            ApiError::UnsupportedMediaType => "unsupported_media_type",
            ApiError::RequestTimeout => "request_timeout",
            ApiError::QueryInvalid => "query_invalid",
            ApiError::QueryFailed => "query_failed",
            ApiError::Backend => "backend",
            ApiError::Internal => "internal",
            ApiError::StorageUnavailable => "storage_unavailable",
            ApiError::QueryUnavailable => "query_unavailable",
            ApiError::ResearchUnavailable => "research_unavailable",
            ApiError::ProvisioningUnavailable => "provisioning_unavailable",
            ApiError::ConnectorTogglesDisabled => "connector_toggles_disabled",
            ApiError::WebhookNotConfigured => "webhook_not_configured",
            ApiError::AttestationUnavailable => "attestation_unavailable",
            ApiError::Reattest => "reattest",
            ApiError::NonceUsed => "nonce_used",
            ApiError::QueryRunning => "query_running",
            ApiError::ResponseExpired => "response_expired",
            ApiError::QueryRejected(_) | ApiError::GatedQueryLimit(_) => "query_rejected",
            ApiError::BudgetExhausted => "budget_exhausted",
            ApiError::OwnDataBudgetExhausted => "own_data_budget_exhausted",
            ApiError::ListTooLarge => "list_too_large",
            ApiError::PayloadTooLarge(_) => "payload_too_large",
            ApiError::MalformedUpload(_) => "malformed_upload",
            ApiError::SchemaMismatch => "schema_mismatch",
            ApiError::StaleSnapshot => "stale_snapshot",
            ApiError::DatasetDeleted => "dataset_deleted",
            ApiError::DatasetMismatch => "dataset_mismatch",
            ApiError::QueryLimit(QueryLimit::SlotWait) => "query_busy",
            ApiError::QueryLimit(QueryLimit::Time) => "query_timed_out",
            ApiError::QueryLimit(_) => "query_limit",
        }
    }

    /// What refines [`code`](Self::code): the reason a query was refused
    /// (`query_rejected`), or the size limit it exceeded (`query_limit`).
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            ApiError::QueryRejected(refusal) => Some(refusal.as_str()),
            ApiError::GatedQueryLimit(_) => Some(DISCLOSURE_CONTROL),
            ApiError::QueryLimit(QueryLimit::SlotWait | QueryLimit::Time) => None,
            ApiError::QueryLimit(limit) => Some(limit.as_str()),
            _ => None,
        }
    }
}

/// Status and fixed message of a resource-limit refusal.
fn query_limit_response(limit: QueryLimit) -> (StatusCode, &'static str) {
    use StatusCode as S;
    match limit {
        QueryLimit::SlotWait => (
            S::SERVICE_UNAVAILABLE,
            "confidential query capacity is busy; retry later",
        ),
        QueryLimit::Time => (S::SERVICE_UNAVAILABLE, "query exceeded its time limit"),
        QueryLimit::InputBytes => (
            S::UNPROCESSABLE_ENTITY,
            "dataset exceeds the query input size limit",
        ),
        QueryLimit::InputObjects => (
            S::UNPROCESSABLE_ENTITY,
            "dataset exceeds the query input object limit",
        ),
        QueryLimit::DecodedRows => (
            S::UNPROCESSABLE_ENTITY,
            "dataset exceeds the query decoded row limit",
        ),
        QueryLimit::DecodedBytes => (
            S::UNPROCESSABLE_ENTITY,
            "dataset exceeds the query decoded size limit",
        ),
        QueryLimit::Memory => (S::UNPROCESSABLE_ENTITY, "query exceeds its memory limit"),
        QueryLimit::ResultRows => (S::UNPROCESSABLE_ENTITY, "result exceeds the row limit"),
        QueryLimit::ResultBytes => (S::UNPROCESSABLE_ENTITY, "result exceeds the size limit"),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let kind = self.kind();
        let code = self.code();
        let reason = self.reason();
        let (status, message) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ApiError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            ApiError::GrantRefused => (StatusCode::FORBIDDEN, "no active grant for this dataset"),
            ApiError::AuthNotConfigured => (
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication not configured",
            ),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found"),
            ApiError::Conflict => (StatusCode::CONFLICT, "conflict"),
            ApiError::ConflictWith(msg) => (StatusCode::CONFLICT, msg),
            ApiError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
            ApiError::UnsupportedMediaType => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected a JSON body (Content-Type: application/json)",
            ),
            ApiError::RequestTimeout => {
                (StatusCode::REQUEST_TIMEOUT, "request body stopped arriving")
            }
            ApiError::QueryInvalid => (
                StatusCode::BAD_REQUEST,
                "query could not be planned: check its SQL and the table's column names",
            ),
            ApiError::QueryFailed => (StatusCode::BAD_REQUEST, "query could not be executed"),
            ApiError::Backend => (StatusCode::BAD_GATEWAY, "storage backend error"),
            ApiError::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
            ApiError::StorageUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "storage temporarily unavailable",
            ),
            ApiError::QueryUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "confidential query not available",
            ),
            ApiError::ResearchUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "research access not configured",
            ),
            ApiError::ProvisioningUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "provisioning not configured",
            ),
            ApiError::ConnectorTogglesDisabled => (
                StatusCode::SERVICE_UNAVAILABLE,
                "connector toggles are not enabled",
            ),
            ApiError::WebhookNotConfigured => (
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook secret not configured",
            ),
            ApiError::AttestationUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "enclave attestation unavailable",
            ),
            // The browser matches these messages to attest again, re-seal or
            // wait (#239).
            ApiError::Reattest => (StatusCode::CONFLICT, "reattest"),
            ApiError::NonceUsed => (StatusCode::CONFLICT, "nonce_used"),
            ApiError::QueryRunning => (StatusCode::CONFLICT, "query_running"),
            ApiError::ResponseExpired => (StatusCode::CONFLICT, "response_expired"),
            ApiError::QueryRejected(refusal) => {
                (StatusCode::UNPROCESSABLE_ENTITY, refusal.message())
            }
            ApiError::BudgetExhausted => (
                StatusCode::TOO_MANY_REQUESTS,
                "research query budget exhausted",
            ),
            ApiError::OwnDataBudgetExhausted => (
                StatusCode::TOO_MANY_REQUESTS,
                "own-data query budget exhausted for this dataset",
            ),
            ApiError::ListTooLarge => {
                (StatusCode::UNPROCESSABLE_ENTITY, "too many objects to list")
            }
            ApiError::PayloadTooLarge(msg) => (StatusCode::PAYLOAD_TOO_LARGE, msg),
            ApiError::MalformedUpload(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg),
            ApiError::SchemaMismatch => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "declared schema does not match the dataset's recorded schema",
            ),
            ApiError::StaleSnapshot => (
                StatusCode::CONFLICT,
                "a snapshot at or after this version is already committed",
            ),
            ApiError::DatasetDeleted => (
                StatusCode::CONFLICT,
                "this dataset was deleted; upload under another name",
            ),
            ApiError::DatasetMismatch => (
                StatusCode::BAD_GATEWAY,
                "stored dataset does not match its declared schema or row cap",
            ),
            ApiError::QueryLimit(limit) => query_limit_response(limit),
            ApiError::GatedQueryLimit(_) => {
                (StatusCode::UNPROCESSABLE_ENTITY, DISCLOSURE_CONTROL_MESSAGE)
            }
        };
        let body = match reason {
            Some(reason) => json!({ "error": message, "code": code, "reason": reason }),
            None => json!({ "error": message, "code": code }),
        };
        let mut response = (status, Json(body)).into_response();
        response.extensions_mut().insert(metrics::Refusal(kind));
        let retry_after = match kind {
            "storage_unavailable" => Some(STORAGE_RETRY_AFTER_SECS),
            "query_busy" => Some(QUERY_BUSY_RETRY_AFTER_SECS),
            _ => None,
        };
        if let Some(secs) = retry_after {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                secs.to_string().parse().expect("digits"),
            );
        }
        if matches!(status, StatusCode::UNAUTHORIZED) {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().expect("static"));
        }
        response
    }
}

// ── Auth middleware ──────────────────────────────────────────────────────────

/// Verify the request's bearer token. `Err` carries the response to return.
fn authenticate(
    state: &AppState,
    req: &Request,
) -> Result<platform_auth::VerifiedClaims, ApiError> {
    let verifier = state.jwt.as_ref().ok_or_else(|| {
        security_audit_event(
            AuditKind::AuthDecision,
            None,
            "refused",
            "auth not configured; failing closed",
        );
        ApiError::AuthNotConfigured
    })?;

    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    match token.map(|t| verifier.verify(t)) {
        Some(Ok(claims)) if claims.token_type == platform_auth::TokenType::Access => Ok(claims),
        Some(Ok(_)) => {
            // A pre-MFA or refresh token verified but does not grant access.
            security_audit_event(
                AuditKind::AuthDecision,
                None,
                "denied",
                "token type not accepted on this route",
            );
            Err(ApiError::Unauthorized)
        }
        _ => {
            security_audit_event(
                AuditKind::AuthDecision,
                None,
                "denied",
                "missing or invalid bearer token",
            );
            Err(ApiError::Unauthorized)
        }
    }
}

async fn require_tenant(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    match authenticate(&state, &req) {
        Ok(claims) => {
            req.extensions_mut().insert(AuthedTenant(claims.tenant));
            next.run(req).await
        }
        Err(err) => err.into_response(),
    }
}

/// Like [`require_tenant`], but additionally requires the admin claim.
async fn require_admin(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    match authenticate(&state, &req) {
        Ok(claims) if claims.admin => {
            req.extensions_mut().insert(AuthedTenant(claims.tenant));
            next.run(req).await
        }
        Ok(_) => {
            security_audit_event(
                AuditKind::AuthDecision,
                None,
                "denied",
                "admin route requires admin claim",
            );
            ApiError::Forbidden.into_response()
        }
        Err(err) => err.into_response(),
    }
}

// ── Router ───────────────────────────────────────────────────────────────────

pub fn build_app(state: AppState) -> Router {
    build_apps(state).0
}

/// The API router and the metrics router. Serve the metrics router only on
/// the loopback `METRICS_BIND_ADDR` listener, never on the API's.
pub fn build_apps(state: AppState) -> (Router, Router) {
    let timeouts = edge::EdgeTimeouts::from_limits(&state.config.enclave.query_limits);
    build_apps_with(state, timeouts)
}

/// As [`build_apps`], with the route groups' timeouts given.
pub fn build_apps_with(state: AppState, timeouts: edge::EdgeTimeouts) -> (Router, Router) {
    let metrics = Arc::new(metrics::Metrics::new(
        state
            .query
            .as_ref()
            .map(|query| query.plaintext_wait_metric()),
    ));
    let api = wrap_edge(routes(state, timeouts), metrics.clone());
    let metrics_app = Router::new()
        .route("/metrics", get(metrics::render))
        .with_state(metrics);
    (api, metrics_app)
}

/// The layers around the routes, outermost first: security headers, request
/// metrics, then panic containment, so a caught panic is counted and carries
/// the headers.
pub(crate) fn wrap_edge(inner: Router, metrics: Arc<metrics::Metrics>) -> Router {
    edge::security_headers(
        edge::catch_panics(inner).layer(middleware::from_fn_with_state(metrics, metrics::track)),
    )
}

fn routes(state: AppState, timeouts: edge::EdgeTimeouts) -> Router {
    // The status a server-side timeout answers with: the server took too
    // long, so not 408, which blames the client.
    let total = |limit| TimeoutLayer::with_status_code(StatusCode::SERVICE_UNAVAILABLE, limit);
    // Only upload PUTs have no total timeout, just a gap between body reads;
    // every other route, on the same routers too, gets the default total.
    let body_gap = || middleware::from_fn_with_state(timeouts.body_gap, edge::body_gap);
    let tenant_auth = || middleware::from_fn_with_state(state.clone(), require_tenant);

    let drive = Router::new()
        .route("/objects", get(list_objects).layer(total(timeouts.default)))
        .route(
            "/objects/{object_id}/manifest",
            put(put_manifest)
                .layer(body_gap())
                .merge(get(get_manifest).layer(total(timeouts.default))),
        )
        .route(
            "/objects/{object_id}/chunks/{chunk_index}",
            put(put_chunk)
                .layer(body_gap())
                .merge(get(get_chunk).layer(total(timeouts.default))),
        )
        .route(
            "/objects/{object_id}",
            delete(delete_object).layer(total(timeouts.default)),
        )
        .route(
            "/enrollment",
            put(put_enrollment)
                .layer(body_gap())
                .merge(get(get_enrollment).layer(total(timeouts.default))),
        )
        .route(
            "/enrollment/rotate",
            post(rotate_enrollment).layer(total(timeouts.default)),
        )
        .layer(DefaultBodyLimit::max(MAX_CHUNK_BODY_BYTES))
        .layer(tenant_auth());

    let query = Router::new()
        .route("/", post(run_query))
        .layer(tenant_auth())
        .layer(total(timeouts.query));

    let grants = Router::new()
        .route("/", get(list_grants).post(create_grant))
        .route("/{grant_id}", delete(revoke_grant))
        .route("/{grant_id}/budget", get(get_budget).post(top_up_budget))
        .layer(tenant_auth())
        .layer(total(timeouts.default));

    let research_query = Router::new()
        .route("/query", post(run_research_query))
        .layer(tenant_auth())
        .layer(total(timeouts.query));

    let research = Router::new()
        .route("/requests", get(research::list_access_requests))
        .route(
            "/requests/{request_id}/approve",
            post(research::approve_access_request),
        )
        .route(
            "/requests/{request_id}/deny",
            post(research::deny_access_request),
        )
        .layer(tenant_auth())
        .layer(total(timeouts.default));

    // Steward uploads and the dataset listing need only the vault and the
    // configuration, so they work where research queries are not
    // configured. A deletion also needs the research service.
    let datasets = Router::new()
        .route(
            "/",
            get(datasets::list_datasets).layer(total(timeouts.default)),
        )
        .route(
            "/{dataset}",
            put(datasets::put_dataset)
                .layer(body_gap())
                .merge(delete(datasets::delete_dataset).layer(total(timeouts.default))),
        )
        .layer(DefaultBodyLimit::max(datasets::body_limit(&state.config)))
        .layer(tenant_auth());

    let catalog = Router::new()
        .route(
            "/",
            get(research::catalog_index).post(research::publish_listing),
        )
        .route("/{listing_id}", delete(research::unpublish_listing))
        .route(
            "/{listing_id}/request",
            post(research::request_dataset_access),
        )
        .layer(tenant_auth())
        .layer(total(timeouts.default));

    // Static: the columns each built-in connector's mapper writes, which a
    // listing's data dictionary starts from.
    let connectors = Router::new()
        .route("/", get(research::connector_columns))
        .layer(tenant_auth())
        .layer(total(timeouts.default));

    let admin_tenants = Router::new()
        .route("/", get(admin_list_tenants))
        .route(
            "/{tenant_id}/connectors/{slug}",
            post(admin_toggle_connector),
        )
        .route(
            "/{tenant_id}/connectors/{slug}/query-budget",
            post(admin_top_up_own_data_budget),
        )
        .layer(middleware::from_fn_with_state(state.clone(), require_admin))
        .layer(total(timeouts.default));

    // Authorized by Paddle signature, not by JWT.
    let webhooks = Router::new()
        .route("/mor", post(mor_webhook))
        .layer(DefaultBodyLimit::max(admin::MAX_WEBHOOK_BYTES))
        .layer(total(timeouts.default));

    let top_level = Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/readyz",
            get(readiness::readyz).layer(Extension(Arc::new(readiness::Readiness::default()))),
        )
        .route("/api/v1/meta", get(meta))
        .route("/api/v1/attestation", get(get_attestation))
        .layer(total(timeouts.default));

    Router::new()
        .merge(top_level)
        .nest("/api/v1/drive", drive)
        .nest("/api/v1/query", query)
        .nest("/api/v1/grants", grants)
        .nest("/api/v1/research", research_query)
        .nest("/api/v1/research", research)
        .nest("/api/v1/datasets", datasets)
        .nest("/api/v1/catalog", catalog)
        .nest("/api/v1/connectors", connectors)
        .nest("/admin/tenants", admin_tenants)
        .nest("/admin/webhooks", webhooks)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

// ── Public handlers ──────────────────────────────────────────────────────────

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// Public branding/feature metadata, all from env config; the engine name
/// must never appear here.
async fn meta(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = &state.config;
    Json(json!({
        "name": cfg.brand.public_name,
        "domain": cfg.brand.domain_name,
        "support_email": cfg.brand.support_email,
        "features": { "zk_enabled": cfg.features.zk.is_enabled() },
    }))
}

#[derive(Debug, Deserialize)]
struct AttestationQuery {
    nonce: Option<String>,
}

/// `GET /api/v1/attestation?nonce=<base64url, 32 bytes>` — the evidence
/// bundle (ADR 0010): a token binding the caller's challenge nonce and the
/// enclave's key set. A missing or malformed nonce is refused, so no token is
/// issued on a nonce the caller did not choose.
async fn get_attestation(
    State(state): State<AppState>,
    Query(query): Query<AttestationQuery>,
) -> Result<Json<key_release::AttestationBundle>, ApiError> {
    let nonce: [u8; 32] = query
        .nonce
        .as_deref()
        .and_then(key_release::decode_b64url_32)
        .ok_or(ApiError::BadRequest(
            "attestation nonce must be 32 bytes of base64url",
        ))?;
    let service = query_service(&state)?;
    let bundle = service.attestation_bundle(nonce).await?;
    Ok(Json(bundle))
}

// ── Admin console + MoR webhook handlers ─────────────────────────────────────

/// `POST /admin/webhooks/mor` — Paddle webhook. Reads the raw body (required
/// for HMAC), at most [`admin::MAX_WEBHOOK_BYTES`], and the
/// `Paddle-Signature` header.
async fn mor_webhook(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let provisioning = match provisioning_service(&state) {
        Ok(provisioning) => provisioning,
        Err(err) => return err.into_response(),
    };
    let signature = headers
        .get("Paddle-Signature")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let raw_body = match body {
        Ok(bytes) => bytes,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return ApiError::PayloadTooLarge("webhook body exceeds the size limit")
                .into_response();
        }
        Err(_) => return ApiError::BadRequest("could not read the request body").into_response(),
    };

    let result = admin::handle_mor_webhook(
        provisioning,
        state
            .config
            .billing
            .paddle_webhook_secret
            .as_ref()
            .map(SecretString::expose),
        state.config.billing.signature_tolerance_secs,
        signature.as_deref(),
        &raw_body,
    )
    .await;

    match result {
        Ok(body) => Json(body).into_response(),
        Err(err) => err.into_response(),
    }
}

fn provisioning_service(state: &AppState) -> Result<&ProvisioningService, ApiError> {
    state
        .provisioning
        .as_deref()
        .ok_or(ApiError::ProvisioningUnavailable)
}

async fn admin_list_tenants(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let provisioning = provisioning_service(&state)?;
    Ok(Json(admin::list_tenants(provisioning).await?))
}

async fn admin_toggle_connector(
    State(state): State<AppState>,
    Path((tenant_id, slug)): Path<(String, String)>,
    Json(body): Json<admin::ToggleConnectorRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Not in v1.0 (docs/PROJECT_SCOPE.md): nothing reads the toggles.
    if !state.config.features.admin_connector_toggles {
        return Err(ApiError::ConnectorTogglesDisabled);
    }
    let provisioning = provisioning_service(&state)?;
    let tenant: TenantId = tenant_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid tenant id"))?;
    Ok(Json(
        admin::toggle_connector(provisioning, tenant, &slug, body.enabled).await?,
    ))
}

/// Operator raises a tenant's own-data query budget for one dataset
/// (ADR 0018). Only the operator can: a tenant's own token, which a thief
/// may hold, cannot raise the budget that bounds it.
async fn admin_top_up_own_data_budget(
    State(state): State<AppState>,
    Path((tenant_id, slug)): Path<(String, String)>,
    Json(req): Json<TopUpRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let service = query_service(&state)?;
    let tenant: TenantId = tenant_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid tenant id"))?;
    let connector =
        ConnectorSlug::new(&slug).map_err(|_| ApiError::BadRequest("invalid connector slug"))?;
    if req.additional == 0 {
        return Err(ApiError::BadRequest("top-up amount must be positive"));
    }
    let budget = service
        .top_up_own_data_budget(tenant, &connector, req.additional)
        .await?;
    Ok(Json(serde_json::json!({
        "tenant_id": tenant.to_string(),
        "connector": connector.as_str(),
        "limit": budget.limit,
        "spent": budget.spent,
        "remaining": budget.remaining(),
    })))
}

// ── Confidential query ───────────────────────────────────────────────────────

async fn run_query(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
    Json(req): Json<QueryRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let service = query_service(&state)?;
    let connector = ConnectorSlug::new(&req.connector)
        .map_err(|_| ApiError::BadRequest("invalid connector slug"))?;
    let result = service.query(tenant, &connector, &req.sql).await?;
    Ok(Json(result))
}

// ── Research access: grants + disclosure-controlled queries ──────────────────

pub(crate) fn query_service(state: &AppState) -> Result<&Arc<ConnectorQueryService>, ApiError> {
    state.query.as_ref().ok_or(ApiError::QueryUnavailable)
}

pub(crate) fn research_service(state: &AppState) -> Result<&ResearchService, ApiError> {
    state
        .research
        .as_deref()
        .ok_or(ApiError::ResearchUnavailable)
}

/// Steward grants a researcher aggregate access to one of its connectors.
async fn create_grant(
    State(state): State<AppState>,
    Extension(AuthedTenant(steward)): Extension<AuthedTenant>,
    Json(req): Json<GrantRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let research = research_service(&state)?;
    let researcher: TenantId = req
        .researcher_tenant
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid researcher tenant id"))?;
    if researcher == steward {
        return Err(ApiError::BadRequest("cannot grant to yourself"));
    }
    let connector = ConnectorSlug::new(&req.connector)
        .map_err(|_| ApiError::BadRequest("invalid connector slug"))?;
    Ok(Json(
        research
            .grant(steward, researcher, &connector, req.query_budget)
            .await?,
    ))
}

/// Steward raises a grant's query-budget allocation.
async fn top_up_budget(
    State(state): State<AppState>,
    Extension(AuthedTenant(steward)): Extension<AuthedTenant>,
    Path(grant_id): Path<String>,
    Json(req): Json<TopUpRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let research = research_service(&state)?;
    if req.additional == 0 {
        return Err(ApiError::BadRequest("top-up amount must be positive"));
    }
    Ok(Json(
        research
            .top_up_budget(steward, &grant_id, req.additional)
            .await?,
    ))
}

/// Budget standing for a grant the caller is party to.
async fn get_budget(
    State(state): State<AppState>,
    Extension(AuthedTenant(caller)): Extension<AuthedTenant>,
    Path(grant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let research = research_service(&state)?;
    Ok(Json(research.budget_state(caller, &grant_id).await?))
}

async fn revoke_grant(
    State(state): State<AppState>,
    Extension(AuthedTenant(steward)): Extension<AuthedTenant>,
    Path(grant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let research = research_service(&state)?;
    Ok(Json(research.revoke_grant(steward, &grant_id).await?))
}

async fn list_grants(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let research = research_service(&state)?;
    Ok(Json(research.list_grants(tenant).await?))
}

/// `POST /api/v1/research/query`'s body: sealed to the enclave (ADR 0010),
/// or, only in `dev` builds, the plaintext query. A release build does not
/// compile the plaintext shape, whatever its configuration.
#[derive(Deserialize)]
#[serde(untagged)]
enum ResearchQueryBody {
    Sealed(sealed::SealedQueryRequest),
    #[cfg(feature = "dev")]
    Plain(query::ResearchQueryRequest),
}

async fn run_research_query(
    State(state): State<AppState>,
    Extension(AuthedTenant(researcher)): Extension<AuthedTenant>,
    Json(body): Json<ResearchQueryBody>,
) -> Result<Response, ApiError> {
    let service = query_service(&state)?;
    let response = match body {
        ResearchQueryBody::Sealed(request) => {
            let opened = sealed::open_sealed(service.identity(), researcher, &request)?;
            // Before the grant lookup, the budget charge and the replay store,
            // on every call, retries included (ADR 0010 "Recipient key").
            let recipient = service
                .verify_recipient(researcher, &opened.recipient_key)
                .await?;
            service
                .run_detached(researcher, ResearchRequest::sealed(opened, recipient))
                .await?
        }
        #[cfg(feature = "dev")]
        ResearchQueryBody::Plain(request) => {
            let steward: TenantId = request
                .steward_tenant
                .parse()
                .map_err(|_| ApiError::BadRequest("invalid steward tenant id"))?;
            let connector = ConnectorSlug::new(&request.connector)
                .map_err(|_| ApiError::BadRequest("invalid connector slug"))?;
            service
                .research_query(
                    researcher,
                    ResearchRequest::plain(steward, connector, &request.sql),
                )
                .await?
        }
    };
    Ok((
        [(header::CONTENT_TYPE, "application/json")],
        response.expose().to_vec(),
    )
        .into_response())
}

// ── Drive ────────────────────────────────────────────────────────────────────

fn parse_object_id(raw: &str) -> Result<ObjectId, ApiError> {
    raw.parse()
        .map_err(|_| ApiError::BadRequest("invalid object id"))
}

fn validate_payload(payload: &EncPayloadB64) -> Result<(), ApiError> {
    let iv = B64
        .decode(&payload.iv_b64)
        .map_err(|_| ApiError::BadRequest("invalid base64 in payload"))?;
    if iv.len() != GCM_IV_BYTES {
        return Err(ApiError::BadRequest("invalid IV length"));
    }
    B64.decode(&payload.data_b64)
        .map_err(|_| ApiError::BadRequest("invalid base64 in payload"))?;
    Ok(())
}

/// Why a manifest for `chunk_count` chunks cannot be committed now: the
/// orphan sweep holds the object's marker, or a chunk is not stored.
async fn manifest_blocker(
    vault: &dyn VaultStore,
    tenant: TenantId,
    object_id: ObjectId,
    chunk_count: u32,
) -> Result<Option<String>, StorageError> {
    match vault
        .get(&TenantPaths::drive_sweep_marker(tenant, object_id))
        .await
    {
        Ok(_) => return Ok(Some("reason=sweeping".to_owned())),
        Err(StorageError::NotFound) => {}
        Err(err) => return Err(err),
    }
    let stored: HashSet<platform_storage::VaultPath> = vault
        .list(&TenantPaths::drive_object_prefix(tenant, object_id))
        .await?
        .into_iter()
        .collect();
    Ok((0..chunk_count)
        .find(|&i| !stored.contains(&TenantPaths::drive_chunk(tenant, object_id, i)))
        .map(|missing| format!("missing_chunk={missing}")))
}

async fn put_manifest(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
    Path(object_id): Path<String>,
    Json(body): Json<ManifestBody>,
) -> Result<StatusCode, ApiError> {
    let object_id = parse_object_id(&object_id)?;
    if body.chunk_count > MAX_CHUNK_INDEX {
        return Err(ApiError::BadRequest("chunk count too large"));
    }
    validate_payload(&body.wrapped_key)?;
    validate_payload(&body.manifest)?;

    let vault = state.vault.as_ref();
    let refused = |reason: &str| {
        security_audit_event(
            AuditKind::DataAccess,
            Some(tenant),
            "denied",
            &format!(
                "put_manifest object={object_id} chunk_count={} {reason}",
                body.chunk_count
            ),
        );
        ApiError::Conflict
    };

    // Every chunk the manifest names must be stored, and the orphan sweep
    // must not be deleting them. An upload that paused long enough to be
    // swept would otherwise commit a file that cannot be downloaded.
    if let Some(reason) = manifest_blocker(vault, tenant, object_id, body.chunk_count).await? {
        return Err(refused(&reason));
    }

    let stored = serde_json::to_vec(&body).map_err(|_| ApiError::Backend)?;
    let manifest_path = TenantPaths::drive_manifest(tenant, object_id);
    let created = match vault
        .put_if_absent(&manifest_path, stored.clone().into())
        .await
    {
        Ok(()) => true,
        // Replacing a manifest: the object was already complete, and the
        // sweep never deletes the chunks of an object that has a manifest.
        Err(StorageError::AlreadyExists) => {
            vault.put(&manifest_path, stored.into()).await?;
            false
        }
        Err(err) => return Err(err.into()),
    };
    if created {
        // The sweep claims an object and then looks for its manifest; this
        // handler has written the manifest and now looks for the claim, so
        // one of the two sees the other (`sweep` module docs). The sweep
        // releases its claim only after its last delete, so if the claim is
        // gone, the chunk check shows what it deleted.
        match manifest_blocker(vault, tenant, object_id, body.chunk_count).await {
            Ok(None) => {}
            blocked => {
                // Take the manifest back, so the upload is missing, not
                // broken.
                match vault.delete(&manifest_path).await {
                    Ok(()) | Err(StorageError::NotFound) => {}
                    Err(err) => {
                        security_audit_event(
                            AuditKind::DataAccess,
                            Some(tenant),
                            "failed",
                            &format!("put_manifest object={object_id} rollback"),
                        );
                        return Err(err.into());
                    }
                }
                return Err(match blocked {
                    Ok(reason) => refused(&format!("{} rolled_back", reason.unwrap_or_default())),
                    Err(err) => err.into(),
                });
            }
        }
    }
    security_audit_event(
        AuditKind::DataAccess,
        Some(tenant),
        "ok",
        &format!("put_manifest object={object_id}"),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Fetch a vault object, auditing misses: a 404 on a tenant-scoped read is a
/// security signal (e.g. a cross-tenant object-id probe), so it must appear
/// in the audit stream, not vanish into an HTTP status.
async fn audited_get(
    state: &AppState,
    tenant: TenantId,
    path: &platform_storage::VaultPath,
    what: &str,
) -> Result<Bytes, ApiError> {
    match state.vault.get(path).await {
        Ok(bytes) => Ok(bytes),
        Err(StorageError::NotFound) => {
            security_audit_event(AuditKind::DataAccess, Some(tenant), "miss", what);
            Err(ApiError::NotFound)
        }
        Err(other) => Err(other.into()),
    }
}

async fn get_manifest(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
    Path(object_id): Path<String>,
) -> Result<Response, ApiError> {
    let object_id = parse_object_id(&object_id)?;
    let detail = format!("get_manifest object={object_id}");
    let stored = audited_get(
        &state,
        tenant,
        &TenantPaths::drive_manifest(tenant, object_id),
        &detail,
    )
    .await?;
    security_audit_event(AuditKind::DataAccess, Some(tenant), "ok", &detail);
    Ok(([(header::CONTENT_TYPE, "application/json")], stored).into_response())
}

async fn list_objects(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
) -> Result<Json<Vec<ListEntry>>, ApiError> {
    let paths = state
        .vault
        .list(&TenantPaths::drive_manifest_prefix(tenant))
        .await?;
    if paths.len() > MAX_LISTED_OBJECTS {
        security_audit_event(
            AuditKind::DataAccess,
            Some(tenant),
            "denied",
            &format!(
                "list_objects count={} exceeds cap={MAX_LISTED_OBJECTS}",
                paths.len()
            ),
        );
        return Err(ApiError::ListTooLarge);
    }

    let vault = &state.vault;
    let read = |path: platform_storage::VaultPath| async move {
        let Some(object_id) = path
            .as_str()
            .rsplit('/')
            .next()
            .and_then(|name| name.strip_suffix(".json"))
            .map(str::to_owned)
        else {
            return Ok(None);
        };
        // A manifest deleted between `list` and `get` (a concurrent
        // `delete_object`) is simply no longer listed, not a 404.
        let stored = match vault.get(&path).await {
            Ok(stored) => stored,
            Err(StorageError::NotFound) => return Ok(None),
            Err(other) => return Err(ApiError::from(other)),
        };
        match serde_json::from_slice::<ManifestBody>(&stored) {
            Ok(body) => Ok(Some(ListEntry { object_id, body })),
            Err(_) => {
                tracing::warn!(%path, "skipping unparsable manifest record");
                Ok(None)
            }
        }
    };
    let mut entries: Vec<ListEntry> = futures::stream::iter(paths)
        .map(read)
        .buffer_unordered(LIST_READ_CONCURRENCY)
        .try_filter_map(|entry| async move { Ok(entry) })
        .try_collect()
        .await?;
    // Newest first; reads finish in any order, so ties break on the id.
    entries.sort_by(|a, b| {
        b.body
            .created_at_iso
            .cmp(&a.body.created_at_iso)
            .then_with(|| a.object_id.cmp(&b.object_id))
    });
    security_audit_event(
        AuditKind::DataAccess,
        Some(tenant),
        "ok",
        &format!("list_objects count={}", entries.len()),
    );
    Ok(Json(entries))
}

async fn put_chunk(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
    Path((object_id, chunk_index)): Path<(String, u32)>,
    Body(body): Body,
) -> Result<StatusCode, ApiError> {
    let object_id = parse_object_id(&object_id)?;
    if chunk_index >= MAX_CHUNK_INDEX {
        return Err(ApiError::BadRequest("chunk index too large"));
    }
    if body.len() < MIN_CHUNK_BODY_BYTES {
        return Err(ApiError::BadRequest(
            "chunk body too small to be sealed data",
        ));
    }

    state
        .vault
        .put(
            &TenantPaths::drive_chunk(tenant, object_id, chunk_index),
            body,
        )
        .await?;
    security_audit_event(
        AuditKind::DataAccess,
        Some(tenant),
        "ok",
        &format!("put_chunk object={object_id} index={chunk_index}"),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn get_chunk(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
    Path((object_id, chunk_index)): Path<(String, u32)>,
) -> Result<Response, ApiError> {
    let object_id = parse_object_id(&object_id)?;
    let detail = format!("get_chunk object={object_id} index={chunk_index}");
    let bytes = audited_get(
        &state,
        tenant,
        &TenantPaths::drive_chunk(tenant, object_id, chunk_index),
        &detail,
    )
    .await?;
    security_audit_event(AuditKind::DataAccess, Some(tenant), "ok", &detail);
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn delete_object(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
    Path(object_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let object_id = parse_object_id(&object_id)?;
    let manifest_path = TenantPaths::drive_manifest(tenant, object_id);
    let detail = format!("delete_object object={object_id}");

    // Existence check first: not every backend errors when deleting a
    // missing key, and an absent object must be an honest 404 everywhere.
    audited_get(&state, tenant, &manifest_path, &detail).await?;

    // Chunks first, manifest last: if any delete fails, the manifest is
    // still there, so the client's retry finds the object and finishes the
    // job instead of getting a 404 with chunks stranded. Every stored chunk,
    // not `0..chunk_count`: a manifest overwritten with a smaller count must
    // not strand the trailing chunks.
    let chunks = state
        .vault
        .list(&TenantPaths::drive_object_prefix(tenant, object_id))
        .await?;
    for chunk_path in chunks {
        match state.vault.delete(&chunk_path).await {
            Ok(()) | Err(StorageError::NotFound) => {}
            Err(err) => return Err(err.into()),
        }
    }
    match state.vault.delete(&manifest_path).await {
        // A concurrent delete got there first; the object is gone either way.
        Ok(()) | Err(StorageError::NotFound) => {}
        Err(err) => return Err(err.into()),
    }
    security_audit_event(AuditKind::DataAccess, Some(tenant), "ok", &detail);
    Ok(StatusCode::NO_CONTENT)
}

// ── Key enrollment ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentBody {
    /// Base64 raw tenant HPKE public key: X-Wing (`HPK2`, 1216 bytes), or
    /// X25519 (`HPK1`, 32 bytes) in development only, until P36.
    pub hpke_public_key_b64: String,
}

/// The stored enrollment record. It is created once per tenant; replacing
/// the key is a separate, audited rotation (ADR 0004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRecord {
    /// Base64 raw tenant public key, as enrolled.
    pub hpke_public_key_b64: String,
    /// [`platform_crypto::TenantPublicKey::fingerprint`] of the key.
    pub key_id: String,
    /// [`platform_crypto::EnvelopeSuite::name`] of the key's suite.
    pub suite: String,
    /// Creation time, Unix seconds.
    pub created_at_unix: u64,
}

/// Why a stored enrollment record is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum EnrollmentError {
    Malformed,
    /// The record's suite is not the suite of its key.
    SuiteMismatch,
    /// The key's suite is one this deployment does not accept.
    SuiteRefused,
    InvalidPublicKey,
    KeyIdMismatch,
}

/// Parse and verify a stored enrollment record. Anything that reads the
/// enrollment to seal to it calls this first and refuses a record that
/// fails (fail closed): unknown fields, a missing creation time, a key that
/// does not parse, a suite `policy` refuses or that is not the key's own
/// suite, or a `key_id` that is not the key's fingerprint.
pub fn verify_enrollment_record(
    stored: &[u8],
    policy: platform_crypto::SuitePolicy,
) -> Result<EnrollmentRecord, EnrollmentError> {
    let record: EnrollmentRecord =
        serde_json::from_slice(stored).map_err(|_| EnrollmentError::Malformed)?;
    if record.created_at_unix == 0 {
        return Err(EnrollmentError::Malformed);
    }
    let raw = B64
        .decode(&record.hpke_public_key_b64)
        .map_err(|_| EnrollmentError::InvalidPublicKey)?;
    let key = match platform_crypto::TenantPublicKey::from_raw(&raw, policy) {
        Ok(key) => key,
        Err(platform_crypto::CryptoError::SuiteRefused) => {
            return Err(EnrollmentError::SuiteRefused);
        }
        Err(_) => return Err(EnrollmentError::InvalidPublicKey),
    };
    if record.suite != key.suite().name() {
        return Err(EnrollmentError::SuiteMismatch);
    }
    if record.key_id != key.fingerprint() {
        return Err(EnrollmentError::KeyIdMismatch);
    }
    Ok(record)
}

/// Enroll the tenant's HPKE public key. Enrollment is create-once: the
/// first key wins, re-sending the same key is an idempotent success, and a
/// different key is refused with 409 (only an explicit rotation replaces
/// it). The one exception is the development-only P36 migration from an
/// X25519 key to an X-Wing key. The key's length names its suite, the deployment's suite policy
/// decides whether that suite is accepted, and every attempt is audited.
async fn put_enrollment(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
    Json(body): Json<EnrollmentBody>,
) -> Result<StatusCode, ApiError> {
    let denied = |detail: &str| {
        security_audit_event(AuditKind::KeyEnrollment, Some(tenant), "denied", detail);
    };
    let public_key_b64 = body.hpke_public_key_b64.trim();
    let Ok(raw) = B64.decode(public_key_b64) else {
        security_audit_event(
            AuditKind::KeyEnrollment,
            Some(tenant),
            "denied",
            "rejected enrollment key that is not valid base64",
        );
        return Err(ApiError::BadRequest("invalid base64 public key"));
    };
    let policy = platform_crypto::SuitePolicy::for_env(state.config.env.is_production());
    let key = match platform_crypto::TenantPublicKey::from_raw(&raw, policy) {
        Ok(key) => key,
        Err(platform_crypto::CryptoError::SuiteRefused) => {
            security_audit_event(
                AuditKind::SuiteRefused,
                Some(tenant),
                "denied",
                "refused enrollment key of a suite this deployment does not accept",
            );
            security_audit_event(
                AuditKind::KeyEnrollment,
                Some(tenant),
                "denied",
                "refused enrollment key of a suite this deployment does not accept",
            );
            return Err(ApiError::BadRequest("public key suite not accepted"));
        }
        Err(_) => {
            security_audit_event(
                AuditKind::KeyEnrollment,
                Some(tenant),
                "denied",
                "rejected malformed public key",
            );
            return Err(ApiError::BadRequest("invalid public key"));
        }
    };

    let key_id = key.fingerprint();

    let created_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ApiError::Backend)?
        .as_secs();
    let record = EnrollmentRecord {
        hpke_public_key_b64: public_key_b64.to_owned(),
        key_id: key_id.clone(),
        suite: key.suite().name().to_owned(),
        created_at_unix,
    };
    let stored = serde_json::to_vec(&record).map_err(|_| ApiError::Backend)?;
    let path = TenantPaths::tenant_enrollment(tenant);
    // An upload in flight finishes against the key it read first.
    let _turn = datasets::lock_steward(tenant).await;
    match state.vault.put_if_absent(&path, stored.into()).await {
        Ok(()) => {
            security_audit_event(
                AuditKind::KeyEnrollment,
                Some(tenant),
                "ok",
                &format!("enrolled key_id={key_id}"),
            );
            Ok(StatusCode::NO_CONTENT)
        }
        Err(StorageError::AlreadyExists) => {
            let existing = state.vault.get(&path).await?;
            match verify_enrollment_record(&existing, policy) {
                Ok(current) if current.key_id == key_id => {
                    security_audit_event(
                        AuditKind::KeyEnrollment,
                        Some(tenant),
                        "ok",
                        &format!("already enrolled key_id={key_id}"),
                    );
                    Ok(StatusCode::NO_CONTENT)
                }
                // The P36 migration: a development-only X25519 key moves to
                // X-Wing. Allowed only where X25519 is still accepted, so
                // never in production, which refuses `HPK1` keys outright.
                //
                // Known race, development only: this reads the record and
                // then writes it unconditionally. In one process the
                // tenant's lock orders two devices migrating at once (the
                // second finds the first's key and gets 409); on two
                // instances both succeed and the last write wins.
                // Production cannot reach this branch. A conditional write
                // (`VaultStore::put_if_unchanged`) would close it if the
                // migration outlives P36.
                Ok(current)
                    if current.suite == platform_crypto::EnvelopeSuite::Hpk1.name()
                        && key.suite() == platform_crypto::EnvelopeSuite::Hpk2
                        && policy.check(platform_crypto::EnvelopeSuite::Hpk1).is_ok() =>
                {
                    state.vault.put(&path, stored_again(&record)?).await?;
                    security_audit_event(
                        AuditKind::KeyEnrollment,
                        Some(tenant),
                        "ok",
                        &format!(
                            "migrated key from HPK1 to HPK2 key_id={key_id} previous={}",
                            current.key_id
                        ),
                    );
                    Ok(StatusCode::NO_CONTENT)
                }
                Ok(current) => {
                    denied(&format!(
                        "refused re-enrollment key_id={key_id} enrolled={}",
                        current.key_id
                    ));
                    Err(ApiError::Conflict)
                }
                // A record this server wrote that does not verify (for
                // example one written before create-once enrollment) is an
                // internal fault (500), not another device's key: answering 409
                // would tell the browser the wrong reason, and the tenant
                // could never enroll. See the PR for clearing old records.
                Err(err) => {
                    security_audit_event(
                        AuditKind::KeyEnrollment,
                        Some(tenant),
                        "failed",
                        &format!("stored enrollment fails verification: {err:?}"),
                    );
                    Err(ApiError::Internal)
                }
            }
        }
        Err(err) => Err(err.into()),
    }
}

fn stored_again(record: &EnrollmentRecord) -> Result<Bytes, ApiError> {
    serde_json::to_vec(record)
        .map(Into::into)
        .map_err(|_| ApiError::Backend)
}

/// Replace the enrolled key. Rotation needs a fresh second factor (P30);
/// until that check exists it always refuses (fail closed), audited as its
/// own outcome. Worker initialization never calls it.
async fn rotate_enrollment(
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
) -> Result<StatusCode, ApiError> {
    security_audit_event(
        AuditKind::KeyEnrollment,
        Some(tenant),
        "denied",
        "rotation refused: fresh second factor not available",
    );
    Err(ApiError::Forbidden)
}

/// The key enrolled for `tenant`, or `None` when none is. The record is read
/// through [`verify_enrollment_record`], so a record enrollment would refuse
/// (one written before create-once enrollment, say) is an internal fault
/// (500), never "not enrolled". Enrollment checked the key under the
/// deployment's suite policy when it wrote the record.
pub(crate) async fn enrolled_key(
    vault: &dyn VaultStore,
    tenant: TenantId,
) -> Result<Option<platform_crypto::TenantPublicKey>, ApiError> {
    let stored = match vault.get(&TenantPaths::tenant_enrollment(tenant)).await {
        Ok(stored) => stored,
        Err(StorageError::NotFound) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let dev = platform_crypto::SuitePolicy::DEVELOPMENT;
    let record = verify_enrollment_record(&stored, dev).map_err(|_| ApiError::Internal)?;
    // Verified above, so neither step fails.
    let raw = B64
        .decode(&record.hpke_public_key_b64)
        .map_err(|_| ApiError::Internal)?;
    platform_crypto::TenantPublicKey::from_raw(&raw, dev)
        .map(Some)
        .map_err(|_| ApiError::Internal)
}

async fn get_enrollment(
    State(state): State<AppState>,
    Extension(AuthedTenant(tenant)): Extension<AuthedTenant>,
) -> Result<Response, ApiError> {
    let stored = audited_get(
        &state,
        tenant,
        &TenantPaths::tenant_enrollment(tenant),
        "get_enrollment",
    )
    .await?;
    security_audit_event(AuditKind::DataAccess, Some(tenant), "ok", "get_enrollment");
    Ok(([(header::CONTENT_TYPE, "application/json")], stored).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_json(key_b64: &str, key_id: &str, suite: &str, created: u64) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "hpke_public_key_b64": key_b64,
            "key_id": key_id,
            "suite": suite,
            "created_at_unix": created,
        }))
        .unwrap()
    }

    #[test]
    fn enrollment_record_verification_fails_closed() {
        use platform_crypto::{EnvelopeSuite, SuitePolicy, TenantKeypair};
        let dev = SuitePolicy::DEVELOPMENT;
        let key = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
        let b64 = B64.encode(key.to_raw());
        let id = key.fingerprint();
        let hpk2 = EnvelopeSuite::Hpk2.name();
        let now = 1_763_000_000;
        assert!(verify_enrollment_record(&record_json(&b64, &id, hpk2, now), dev).is_ok());
        assert!(
            verify_enrollment_record(&record_json(&b64, &id, hpk2, now), SuitePolicy::PRODUCTION)
                .is_ok()
        );
        let other = TenantKeypair::generate(EnvelopeSuite::Hpk2)
            .public_key()
            .fingerprint();
        assert_eq!(
            verify_enrollment_record(&record_json(&b64, &other, hpk2, now), dev),
            Err(EnrollmentError::KeyIdMismatch)
        );
        // The stored suite must be the key's own suite.
        for wrong in ["HPK9", EnvelopeSuite::Hpk1.name()] {
            assert_eq!(
                verify_enrollment_record(&record_json(&b64, &id, wrong, now), dev),
                Err(EnrollmentError::SuiteMismatch)
            );
        }
        assert_eq!(
            verify_enrollment_record(&record_json("AAAA", &id, hpk2, now), dev),
            Err(EnrollmentError::InvalidPublicKey)
        );
        assert_eq!(
            verify_enrollment_record(&record_json(&b64, &id, hpk2, 0), dev),
            Err(EnrollmentError::Malformed)
        );
        // A development-only X25519 key is refused under the production policy.
        let x25519 = TenantKeypair::generate(EnvelopeSuite::Hpk1).public_key();
        let x_record = record_json(
            &B64.encode(x25519.to_raw()),
            &x25519.fingerprint(),
            EnvelopeSuite::Hpk1.name(),
            now,
        );
        assert!(verify_enrollment_record(&x_record, dev).is_ok());
        assert_eq!(
            verify_enrollment_record(&x_record, SuitePolicy::PRODUCTION),
            Err(EnrollmentError::SuiteRefused)
        );
        // A record written before create-once enrollment is refused.
        let legacy =
            serde_json::to_vec(&json!({"hpke_public_key_b64": b64, "suite": hpk2})).unwrap();
        assert_eq!(
            verify_enrollment_record(&legacy, dev),
            Err(EnrollmentError::Malformed)
        );
    }

    #[test]
    fn storage_errors_map_to_documented_statuses() {
        for (err, status) in [
            (StorageError::NotFound, StatusCode::NOT_FOUND),
            (StorageError::AlreadyExists, StatusCode::CONFLICT),
            (StorageError::PreconditionFailed, StatusCode::CONFLICT),
            (
                StorageError::Unavailable("down".into()),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                StorageError::Fatal("forbidden".into()),
                StatusCode::BAD_GATEWAY,
            ),
        ] {
            let retryable = err.is_retryable();
            let response = ApiError::from(err).into_response();
            assert_eq!(response.status(), status);
            assert_eq!(
                response.headers().get(header::RETRY_AFTER).is_some(),
                retryable,
                "Retry-After only on a retryable failure"
            );
        }
        assert_eq!(
            ApiError::from(StorageError::Unavailable("down".into()))
                .into_response()
                .headers()[header::RETRY_AFTER],
            STORAGE_RETRY_AFTER_SECS.to_string()
        );
    }
}

/// The error contract `docs/RESEARCHER_GUIDE.md` documents: every code in
/// its table, with the status the API answers with, and every reason.
#[cfg(test)]
mod error_contract {
    use std::collections::BTreeMap;

    use super::*;

    const GUIDE: &str = include_str!("../../../../docs/RESEARCHER_GUIDE.md");

    /// One of every variant, each refusal reason and each limit included.
    fn every_error() -> Vec<ApiError> {
        let mut all = vec![
            ApiError::Unauthorized,
            ApiError::Forbidden,
            ApiError::GrantRefused,
            ApiError::AuthNotConfigured,
            ApiError::NotFound,
            ApiError::Conflict,
            ApiError::ConflictWith("conflict"),
            ApiError::BadRequest("malformed"),
            ApiError::UnsupportedMediaType,
            ApiError::RequestTimeout,
            ApiError::QueryInvalid,
            ApiError::QueryFailed,
            ApiError::Backend,
            ApiError::Internal,
            ApiError::StorageUnavailable,
            ApiError::QueryUnavailable,
            ApiError::ResearchUnavailable,
            ApiError::ProvisioningUnavailable,
            ApiError::ConnectorTogglesDisabled,
            ApiError::WebhookNotConfigured,
            ApiError::AttestationUnavailable,
            ApiError::Reattest,
            ApiError::NonceUsed,
            ApiError::QueryRunning,
            ApiError::ResponseExpired,
            ApiError::BudgetExhausted,
            ApiError::OwnDataBudgetExhausted,
            ApiError::ListTooLarge,
            ApiError::PayloadTooLarge("too large"),
            ApiError::MalformedUpload("malformed"),
            ApiError::SchemaMismatch,
            ApiError::StaleSnapshot,
            ApiError::DatasetDeleted,
            ApiError::DatasetMismatch,
            ApiError::GatedQueryLimit(QueryLimit::Memory),
            ApiError::GatedQueryLimit(QueryLimit::Time),
        ];
        all.extend(QueryRefusal::all().map(ApiError::QueryRejected));
        all.extend(
            [
                QueryLimit::SlotWait,
                QueryLimit::Time,
                QueryLimit::InputBytes,
                QueryLimit::InputObjects,
                QueryLimit::DecodedRows,
                QueryLimit::DecodedBytes,
                QueryLimit::Memory,
                QueryLimit::ResultRows,
                QueryLimit::ResultBytes,
            ]
            .map(ApiError::QueryLimit),
        );
        // Exhaustive: a new variant fails to compile here until it is
        // listed, above and in the guide.
        for err in &all {
            match err {
                ApiError::Unauthorized
                | ApiError::Forbidden
                | ApiError::GrantRefused
                | ApiError::AuthNotConfigured
                | ApiError::NotFound
                | ApiError::Conflict
                | ApiError::ConflictWith(_)
                | ApiError::BadRequest(_)
                | ApiError::UnsupportedMediaType
                | ApiError::RequestTimeout
                | ApiError::QueryInvalid
                | ApiError::QueryFailed
                | ApiError::Backend
                | ApiError::Internal
                | ApiError::StorageUnavailable
                | ApiError::QueryUnavailable
                | ApiError::ResearchUnavailable
                | ApiError::ProvisioningUnavailable
                | ApiError::ConnectorTogglesDisabled
                | ApiError::WebhookNotConfigured
                | ApiError::AttestationUnavailable
                | ApiError::Reattest
                | ApiError::NonceUsed
                | ApiError::QueryRunning
                | ApiError::ResponseExpired
                | ApiError::QueryRejected(_)
                | ApiError::BudgetExhausted
                | ApiError::OwnDataBudgetExhausted
                | ApiError::ListTooLarge
                | ApiError::PayloadTooLarge(_)
                | ApiError::MalformedUpload(_)
                | ApiError::SchemaMismatch
                | ApiError::StaleSnapshot
                | ApiError::DatasetDeleted
                | ApiError::DatasetMismatch
                | ApiError::QueryLimit(_)
                | ApiError::GatedQueryLimit(_) => {}
            }
        }
        all
    }

    /// The guide's status table: each code's documented status.
    fn documented_statuses() -> BTreeMap<&'static str, u16> {
        GUIDE
            .lines()
            .filter_map(|line| {
                let mut cells = line.split('|').map(str::trim).skip(1);
                let status = cells.next()?.parse().ok()?;
                let code = cells.next()?.strip_prefix('`')?.strip_suffix('`')?;
                Some((code, status))
            })
            .collect()
    }

    async fn body(err: ApiError) -> serde_json::Value {
        let bytes = axum::body::to_bytes(err.into_response().into_body(), usize::MAX)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("JSON body")
    }

    #[tokio::test]
    async fn every_code_is_documented_with_its_status() {
        let documented = documented_statuses();
        let mut wrong = Vec::new();
        for err in every_error() {
            let code = err.code();
            let reason = err.reason();
            let status = err.clone().into_response().status().as_u16();
            if documented.get(code) != Some(&status) {
                wrong.push(format!(
                    "{code}: {status}, documented {:?}",
                    documented.get(code)
                ));
            }
            if let Some(reason) = reason
                && !GUIDE.contains(&format!("`{reason}`"))
            {
                wrong.push(format!("{code}: reason {reason} is not in the guide"));
            }
            let body = body(err).await;
            assert_eq!(body["code"], code);
            assert_eq!(body["reason"].as_str(), reason, "{code}");
            assert!(body["error"].is_string(), "{code}");
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// ADR 0013: a gated query's memory and time refusals are exactly the
    /// disclosure-control refusal a query's SQL cannot explain.
    #[tokio::test]
    async fn a_gated_limit_is_answered_as_the_disclosure_control_refusal() {
        let refusal = ApiError::QueryRejected(QueryRefusal::Disclosure(
            quackxide_engine::DisclosureRefusal::ThresholdNotConfigured,
        ));
        let expected = body(refusal.clone()).await;
        assert_eq!(expected["reason"], DISCLOSURE_CONTROL);
        for limit in [QueryLimit::Memory, QueryLimit::Time] {
            let gated = ApiError::GatedQueryLimit(limit).into_response();
            let reference = refusal.clone().into_response();
            assert_eq!(gated.status(), reference.status(), "{limit}");
            assert_eq!(gated.headers(), reference.headers(), "{limit}");
            assert_eq!(
                body(ApiError::GatedQueryLimit(limit)).await,
                expected,
                "{limit}"
            );
        }
    }
}
