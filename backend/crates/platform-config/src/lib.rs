//! Environment-driven platform configuration.
//!
//! Every customer-facing name, domain, and endpoint is configuration; nothing
//! user-visible is hardcoded, and the engine name never appears in
//! customer-facing output.

use std::net::SocketAddr;
use std::time::Duration;

use platform_core::{QueryLimits, SecretString, ZkMode};
use platform_enclave::config::ConfigPolicy;
use zeroize::Zeroizing;

/// Neutral fallback used until an operator sets `APP_PUBLIC_NAME`.
pub const DEFAULT_PUBLIC_NAME: &str = "Confidential Drive";

const DEFAULT_SYNC_INTERVAL_SECS: u64 = 900;
/// A common small-cell suppression threshold for health statistics.
pub const DEFAULT_MIN_COHORT_SIZE: u64 = 11;
/// The smallest `RESEARCH_MIN_COHORT_SIZE` this build accepts, which
/// configuration cannot lower: the release attestation policy's floor, or
/// in `dev` builds the simulator's, whose cohorts are built for k = 2
/// ([`ConfigPolicy`]). Startup refuses a lower value, and the query service
/// refuses every zero-knowledge and research query if handed one.
pub const MIN_COHORT_FLOOR: u64 = min_cohort_floor(cfg!(feature = "dev"));

/// [`MIN_COHORT_FLOOR`] for a `dev` build or a release build.
const fn min_cohort_floor(dev_build: bool) -> u64 {
    if dev_build {
        ConfigPolicy::SIMULATOR.min_cohort_floor
    } else {
        ConfigPolicy::RELEASE.min_cohort_floor
    }
}
/// The p% rule's `p` (ADR 0015): a sum or mean is masked when anyone who
/// knows its second-largest contribution would learn the largest to within
/// 10%.
pub const DEFAULT_DOMINANCE_PERCENT: u64 = 10;
const DEFAULT_QUERY_BUDGET: u64 = 100;
/// `OWN_DATA_QUERY_BUDGET`'s default and ceiling (ADR 0018).
pub const DEFAULT_OWN_DATA_QUERY_BUDGET: u64 = 1_000;
const MAX_OWN_DATA_QUERY_BUDGET: u64 = 1_000_000;
const DEFAULT_SIGNATURE_TOLERANCE_SECS: u64 = 300;
pub const DEFAULT_QUERY_MAX_CONCURRENT: usize = 4;
pub const MAX_QUERY_MAX_CONCURRENT: usize = 64;

/// Storage client defaults: a request that stalls fails after at most
/// [`StorageClientConfig::worst_case`] (55 s with these values).
const DEFAULT_STORAGE_REQUEST_TIMEOUT_SECS: u64 = 30;
const DEFAULT_STORAGE_CONNECT_TIMEOUT_SECS: u64 = 5;
const DEFAULT_STORAGE_MAX_RETRIES: u64 = 3;
const DEFAULT_STORAGE_RETRY_TIMEOUT_SECS: u64 = 20;
/// Longest wait between two retries; never longer than the retry window.
pub const STORAGE_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Default `DATASET_MAX_MIB`. A placeholder until the browser seal and the
/// upload path are benchmarked (ADR 0012).
pub const DEFAULT_DATASET_MAX_MIB: u64 = 64;
/// Largest `DATASET_MAX_MIB` accepted. The API holds a whole upload in
/// memory, and a query holds the decrypted dataset beside its ciphertext.
pub const MAX_DATASET_MAX_MIB: u64 = 512;
const MIB: u64 = 1024 * 1024;

/// Largest `QUERY_MAX_INPUT_OBJECTS` accepted. A sealed manifest listing
/// this many objects stays under the upload route's manifest bound.
pub const MAX_QUERY_MAX_INPUT_OBJECTS: u64 = 256;

/// Default `QUERY_TOTAL_MEMORY_MIB`: room for the default limits on the
/// default number of concurrent queries (4 × 1480 MiB).
pub const DEFAULT_QUERY_TOTAL_MEMORY_MIB: u64 = 8192;
/// Largest `QUERY_TOTAL_MEMORY_MIB` accepted (1 TiB).
pub const MAX_QUERY_TOTAL_MEMORY_MIB: u64 = 1_048_576;

/// Deployment mode, from `APP_ENV` (ADR 0009). Unset or any value other
/// than `development` means production: development paths must be asked
/// for, never reached by omission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Production,
    Development,
}

impl AppEnv {
    /// Parse an `APP_ENV` value. Only `development` (any case, trimmed)
    /// selects development; unset, blank and unknown values are production.
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("development") => Self::Development,
            _ => Self::Production,
        }
    }

    pub fn is_production(self) -> bool {
        self == Self::Production
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Development => "development",
        }
    }
}

/// The long-running services that check production mode at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    PlatformApi,
    ConnectorWorker,
}

impl Service {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlatformApi => "platform-api",
            Self::ConnectorWorker => "connector-worker",
        }
    }
}

/// Production mode refused this configuration. `reasons` name environment
/// keys and paths only, never their values.
#[derive(Debug, thiserror::Error)]
#[error("production mode refuses to start {}: {}", service.as_str(), reasons.join("; "))]
pub struct ProductionRefusal {
    pub service: Service,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PlatformConfig {
    /// `APP_ENV` — production unless explicitly `development`.
    pub env: AppEnv,
    pub brand: BrandConfig,
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub auth: AuthConfig,
    pub connectors: ConnectorConfig,
    pub research: ResearchConfig,
    pub datasets: DatasetConfig,
    pub billing: BillingConfig,
    pub enclave: EnclaveConfig,
    pub features: FeatureFlags,
}

/// Enclave key-release and concurrency settings.
#[derive(Debug, Clone)]
pub struct EnclaveConfig {
    /// `KEY_RELEASE_URL` — endpoint of the relying-party key-release service.
    /// When unset, confidential query and research endpoints fail closed (503).
    pub key_release_url: Option<String>,
    /// `QUERY_MAX_CONCURRENT` — maximum concurrent queries holding decrypted
    /// plaintext in enclave RAM (`1..=64`, default `4`).
    pub query_max_concurrent: usize,
    /// Per-query resource limits, each bounded, defaults from
    /// `QueryLimits::default`: `QUERY_SLOT_WAIT_SECS` (`0..=120`, default
    /// `10`), `QUERY_TIMEOUT_SECS` (`1..=600`, `60`), `QUERY_MEMORY_MIB`
    /// (`1..=16384`, `256`), `QUERY_MAX_INPUT_OBJECTS` (`1..=256`, `64`),
    /// `QUERY_MAX_DECODED_ROWS` (`1..=1000000000`, `10000000`),
    /// `QUERY_MAX_DECODED_MIB` (`1..=65536`, `1024`), `QUERY_MAX_RESULT_ROWS`
    /// (`1..=1000000`, `10000`) and `QUERY_MAX_RESULT_MIB` (`1..=256`, `4`).
    /// The cap on decrypted input is `DATASET_MAX_MIB`, the largest upload
    /// (ADR 0012). Together they must fit `QUERY_TOTAL_MEMORY_MIB`
    /// (`1..=1048576`, `8192`): `QUERY_MAX_CONCURRENT` times
    /// `QueryLimits::worst_case_bytes`, or startup is refused.
    pub query_limits: QueryLimits,
    /// `OWN_DATA_QUERY_BUDGET` (`1..=1000000`, default `1000`) — query units
    /// a tenant's own-data budget for one dataset starts with (ADR 0018).
    /// Charged only in ZK mode; only the operator raises it.
    pub own_data_query_budget: u64,
    /// `SIM_ATTESTATION_URL` — the simulated attestation service. Dev only;
    /// `platform_enclave::provider_for` reads the same key.
    pub sim_attestation_url: Option<String>,
    /// The bound configuration names (`platform_enclave::config`) as this
    /// configuration read them: what attestation reports and binds, so it is
    /// what the platform enforces (ADR 0010 check 5).
    pub attested_env: std::collections::BTreeMap<String, String>,
}

/// Merchant-of-Record (Paddle) webhook settings. The secret is zeroized on
/// drop and redacted in Debug.
#[derive(Debug, Clone)]
pub struct BillingConfig {
    /// `MOR_WEBHOOK_SECRET` — Paddle notification-destination secret. When
    /// unset, the webhook endpoint refuses.
    pub paddle_webhook_secret: Option<SecretString>,
    /// `MOR_SIGNATURE_TOLERANCE_SECS` — replay-guard freshness window.
    pub signature_tolerance_secs: u64,
}

/// Background connector sync settings.
#[derive(Debug, Clone)]
pub struct ConnectorConfig {
    /// `CONNECTOR_SYNC_INTERVAL_SECS` — background sync cadence.
    pub sync_interval_secs: u64,
    /// `DEMO_TENANT_ID` and `DEMO_TENANT_PUBLIC_KEY_B64` — the development
    /// demo tenant that fixture syncs (and the API's demo seed) seal to.
    pub demo_tenant: DemoTenantConfig,
}

/// Raw demo-tenant settings; each binary parses them where it uses them.
#[derive(Debug, Clone, Default)]
pub struct DemoTenantConfig {
    pub tenant_id: Option<String>,
    pub public_key_b64: Option<String>,
}

impl DemoTenantConfig {
    pub fn is_set(&self) -> bool {
        self.tenant_id.is_some() || self.public_key_b64.is_some()
    }
}

/// Research-access disclosure-control settings.
#[derive(Debug, Clone)]
pub struct ResearchConfig {
    /// `RESEARCH_MIN_COHORT_SIZE` — result rows whose cohort (`COUNT(*) AS n`)
    /// is smaller are suppressed before egress. At least
    /// [`MIN_COHORT_FLOOR`]; a lower value refuses startup.
    pub min_cohort_size: u64,
    /// `RESEARCH_DOMINANCE_PERCENT` — the p% rule's `p`, an integer percent
    /// (ADR 0015): a `SUM` or `AVG` that one or two rows dominate is
    /// released as null. Zero refuses every zero-knowledge and research
    /// query.
    pub dominance_percent: u64,
    /// `RESEARCH_DEFAULT_QUERY_BUDGET` — query units for a new grant when the
    /// steward sets none. Budgets bound adaptive (differencing) querying and
    /// are raised by top-up, never reset.
    pub default_query_budget: u64,
    /// `RESEARCH_PRICING_CURRENCY` — ISO 4217 display currency for catalog
    /// prices (stored in integer cents).
    pub pricing_currency: String,
}

/// Steward dataset uploads (ADR 0012).
#[derive(Debug, Clone)]
pub struct DatasetConfig {
    /// `DATASET_MAX_MIB` (1..=512, default 64), in bytes here: the largest
    /// dataset a steward may upload, counted in sealed (ciphertext) bytes.
    /// The upload route refuses anything larger with 413, and a query
    /// decrypts no more than this (`QueryLimits::max_input_bytes`).
    pub max_bytes: u64,
}

/// Customer-facing identity, sourced from env so branding needs no code change.
#[derive(Debug, Clone)]
pub struct BrandConfig {
    /// `APP_PUBLIC_NAME` — product name shown in UIs and emails.
    pub public_name: String,
    /// `APP_DOMAIN_NAME` — public domain used in links and email `From:`.
    pub domain_name: String,
    /// `APP_SUPPORT_EMAIL`.
    pub support_email: String,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// `BIND_ADDR`, e.g. `127.0.0.1:8080`.
    pub bind_addr: SocketAddr,
    /// `METRICS_BIND_ADDR`, default `127.0.0.1:9464`. Loopback only: the
    /// metrics listener is for a scraper on the same host, never public.
    pub metrics_bind_addr: SocketAddr,
}

/// GCS vault settings. With no bucket, a service in development uses an
/// in-memory vault (logged as a warning; data is lost on restart), and in
/// production it refuses to start ([`PlatformConfig::check_production`]).
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// `STORAGE_BUCKET` — bucket holding `tenants/{tenant_id}/…` paths.
    pub bucket: Option<String>,
    /// Timeouts and retries of the GCS client.
    pub client: StorageClientConfig,
}

/// How long the GCS client waits and how often it retries. Every value is
/// bounded, so a stalled backend always fails within [`Self::worst_case`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageClientConfig {
    /// `STORAGE_REQUEST_TIMEOUT_SECS` (1..=300, default 30): one HTTP
    /// request, connection included.
    pub request_timeout: Duration,
    /// `STORAGE_CONNECT_TIMEOUT_SECS` (1..=60 and at most the request
    /// timeout, default 5).
    pub connect_timeout: Duration,
    /// `STORAGE_MAX_RETRIES` (0..=10, default 3): retries of a request that
    /// failed with a server error, 429, a timeout or a connection error.
    pub max_retries: u32,
    /// `STORAGE_RETRY_TIMEOUT_SECS` (0..=240, default 20): no retry starts
    /// after this long from the first attempt. Kept under the five minutes
    /// a request's credentials stay valid.
    pub retry_timeout: Duration,
}

impl StorageClientConfig {
    /// The wait between retries: at most [`STORAGE_MAX_BACKOFF`], and never
    /// longer than the retry window.
    pub fn max_backoff(&self) -> Duration {
        STORAGE_MAX_BACKOFF.min(self.retry_timeout)
    }

    /// The longest a storage call can take before it fails: the last retry
    /// may start just inside the retry window, after one backoff, and run
    /// for a full request timeout.
    pub fn worst_case(&self) -> Duration {
        self.retry_timeout + self.max_backoff() + self.request_timeout
    }
}

impl Default for StorageClientConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(DEFAULT_STORAGE_REQUEST_TIMEOUT_SECS),
            connect_timeout: Duration::from_secs(DEFAULT_STORAGE_CONNECT_TIMEOUT_SECS),
            max_retries: DEFAULT_STORAGE_MAX_RETRIES as u32,
            retry_timeout: Duration::from_secs(DEFAULT_STORAGE_RETRY_TIMEOUT_SECS),
        }
    }
}

/// JWT verification settings. Secrets are zeroized on drop and never
/// appear in Debug output.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// `JWT_HS256_SECRET` — shared secret for dev/self-hosted deployments.
    /// When unset, every authenticated route refuses with 503.
    pub hs256_secret: Option<SecretString>,
    /// `JWT_ISSUER` — internal identifier expected in the `iss` claim.
    pub issuer: String,
    /// `JWT_AUDIENCE` — expected `aud` claim.
    pub audience: String,
}

#[derive(Debug, Clone)]
pub struct FeatureFlags {
    /// `FEATURE_ZK_ENABLED` — platform-default ZK mode. Defaults to enabled:
    /// disabling the gate must be an explicit choice.
    pub zk: ZkMode,
    /// `TEE_ATTESTATION_REQUIRED` — when true, confidential pipelines refuse
    /// to run without valid SEV-SNP attestation. Defaults to true; only local
    /// development sets it false.
    pub tee_attestation_required: bool,
    /// `FEATURE_ADMIN_CONNECTOR_TOGGLES` — the admin connector toggle route.
    /// Defaults to false: the toggles are not in v1.0 (nothing reads them),
    /// so the route answers 503 unless this is set.
    pub admin_connector_toggles: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid value for {key}: {reason}")]
    Invalid { key: &'static str, reason: String },
}

impl PlatformConfig {
    /// Load from the process environment. `APP_ENV` is read from the process
    /// environment first; `.env` is loaded only in development, so a stray
    /// `.env` can neither select development nor change production settings.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(
            |key| std::env::var(key).ok(),
            || {
                let _ = dotenvy::dotenv(); // a missing .env is fine
            },
        )
    }

    /// [`Self::from_env`] with the process environment and the `.env` loader
    /// passed in, so the ordering is testable: `APP_ENV` is decided from
    /// `process` before `load_dotenv` can run, `load_dotenv` runs only in
    /// development, and the configuration is read after it.
    fn load(
        process: impl Fn(&str) -> Option<String>,
        load_dotenv: impl FnOnce(),
    ) -> Result<Self, ConfigError> {
        if AppEnv::parse(process("APP_ENV").as_deref()) == AppEnv::Development {
            load_dotenv();
        }
        Self::from_source(process)
    }

    /// DEV ONLY, for dev-only binaries: loads `.env` and reports development
    /// mode whatever `APP_ENV` says. Compiled only with the `dev` feature, so
    /// a release build cannot reach it.
    #[cfg(feature = "dev")]
    pub fn from_env_dev_tool() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();
        let mut config = Self::from_source(|key| std::env::var(key).ok())?;
        config.env = AppEnv::Development;
        Ok(config)
    }

    /// Startup form of [`Self::check_production`], shared by every service so
    /// the refusal is identical: on refusal it emits one `service.start`
    /// "denied" audit event (reasons name keys, never values) and returns
    /// the refusal.
    pub fn enforce_production(&self, service: Service) -> Result<(), ProductionRefusal> {
        self.check_production(service).inspect_err(|refusal| {
            platform_telemetry::security_audit_event(
                platform_telemetry::AuditKind::ServiceStart,
                None,
                "denied",
                &refusal.to_string(),
            );
        })
    }

    /// The single production-mode gate, run by every service at startup
    /// before it builds anything. Development passes; production refuses
    /// every development-only path and every bound value the release
    /// attestation policy refuses at once, listing each reason. Kept out of
    /// [`Self::from_source`] so tests can build any configuration.
    pub fn check_production(&self, service: Service) -> Result<(), ProductionRefusal> {
        if !self.env.is_production() {
            return Ok(());
        }
        let mut reasons: Vec<String> = Vec::new();
        // The bound configuration first, as attestation reports it: every
        // value the release policy refuses (ADR 0010 check 5), attestation
        // turned off included.
        let env = &self.enclave.attested_env;
        for refused in ConfigPolicy::RELEASE.refusals(|name| env.get(name).cloned()) {
            reasons.push(format!(
                "{refused}: production holds the bound configuration to the release attestation policy"
            ));
        }
        if self.auth.hs256_secret.is_some() {
            reasons.push(
                "JWT_HS256_SECRET is set: shared-secret HS256 tokens are development-only".into(),
            );
        }
        if self.storage.bucket.is_none() {
            reasons.push(
                "STORAGE_BUCKET is unset: the in-memory vault, and the registries it would hold, are development-only"
                    .into(),
            );
        }
        if self.enclave.sim_attestation_url.is_some() {
            reasons.push("SIM_ATTESTATION_URL is set: the simulated attestation provider is development-only".into());
        }
        if self.enclave.key_release_url.is_some() {
            reasons.push(
                "KEY_RELEASE_URL is set: the key-release stand-in trusts only the simulated attestation root".into(),
            );
        }
        if service == Service::ConnectorWorker {
            if self.connectors.demo_tenant.is_set() {
                reasons.push("DEMO_TENANT_* is set: the demo tenant is development-only".into());
            }
            // connector-worker has no production source yet; every job it
            // can schedule is an embedded fixture.
            reasons.push(
                "connector-worker syncs only embedded fixture sources, which are development-only"
                    .into(),
            );
        }
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(ProductionRefusal { service, reasons })
        }
    }

    /// Load from any key→value source. Lets tests avoid mutating process env,
    /// which is `unsafe` in edition 2024 and racy under parallel tests.
    pub fn from_source(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let env = AppEnv::parse(get("APP_ENV").as_deref());
        let brand = BrandConfig {
            public_name: get_or(&get, "APP_PUBLIC_NAME", DEFAULT_PUBLIC_NAME),
            domain_name: get_or(&get, "APP_DOMAIN_NAME", "localhost"),
            support_email: get_or(&get, "APP_SUPPORT_EMAIL", "support@localhost"),
        };

        let bind_addr: SocketAddr = get_or(&get, "BIND_ADDR", "127.0.0.1:8080")
            .parse()
            .map_err(|e| ConfigError::Invalid {
                key: "BIND_ADDR",
                reason: format!("{e}"),
            })?;

        let metrics_bind_addr: SocketAddr = get_or(&get, "METRICS_BIND_ADDR", "127.0.0.1:9464")
            .parse()
            .map_err(|e| ConfigError::Invalid {
                key: "METRICS_BIND_ADDR",
                reason: format!("{e}"),
            })?;
        if !metrics_bind_addr.ip().is_loopback() {
            return Err(ConfigError::Invalid {
                key: "METRICS_BIND_ADDR",
                reason: "must be a loopback address; metrics are never public".into(),
            });
        }

        let request_timeout = parse_bounded(
            &get,
            "STORAGE_REQUEST_TIMEOUT_SECS",
            DEFAULT_STORAGE_REQUEST_TIMEOUT_SECS,
            1..=300,
        )?;
        let connect_timeout = parse_bounded(
            &get,
            "STORAGE_CONNECT_TIMEOUT_SECS",
            DEFAULT_STORAGE_CONNECT_TIMEOUT_SECS,
            1..=60,
        )?;
        if connect_timeout > request_timeout {
            return Err(ConfigError::Invalid {
                key: "STORAGE_CONNECT_TIMEOUT_SECS",
                reason: "must not exceed STORAGE_REQUEST_TIMEOUT_SECS".into(),
            });
        }
        let storage = StorageConfig {
            bucket: get_nonempty(&get, "STORAGE_BUCKET"),
            client: StorageClientConfig {
                request_timeout: Duration::from_secs(request_timeout),
                connect_timeout: Duration::from_secs(connect_timeout),
                max_retries: parse_bounded(
                    &get,
                    "STORAGE_MAX_RETRIES",
                    DEFAULT_STORAGE_MAX_RETRIES,
                    0..=10,
                )? as u32,
                retry_timeout: Duration::from_secs(parse_bounded(
                    &get,
                    "STORAGE_RETRY_TIMEOUT_SECS",
                    DEFAULT_STORAGE_RETRY_TIMEOUT_SECS,
                    0..=240,
                )?),
            },
        };

        let auth = AuthConfig {
            hs256_secret: get_secret(&get, "JWT_HS256_SECRET"),
            issuer: get_or(&get, "JWT_ISSUER", "urn:platform:auth"),
            audience: get_or(&get, "JWT_AUDIENCE", "urn:platform:drive"),
        };

        let connectors = ConnectorConfig {
            sync_interval_secs: parse_u64(
                &get,
                "CONNECTOR_SYNC_INTERVAL_SECS",
                DEFAULT_SYNC_INTERVAL_SECS,
            )?,
            demo_tenant: DemoTenantConfig {
                tenant_id: get_nonempty(&get, "DEMO_TENANT_ID"),
                public_key_b64: get_nonempty(&get, "DEMO_TENANT_PUBLIC_KEY_B64"),
            },
        };

        let min_cohort_size = parse_u64(&get, "RESEARCH_MIN_COHORT_SIZE", DEFAULT_MIN_COHORT_SIZE)?;
        if min_cohort_size < MIN_COHORT_FLOOR {
            return Err(ConfigError::Invalid {
                key: "RESEARCH_MIN_COHORT_SIZE",
                reason: format!(
                    "must be at least {MIN_COHORT_FLOOR}, the floor this build enforces, got {min_cohort_size}"
                ),
            });
        }
        let research = ResearchConfig {
            min_cohort_size,
            dominance_percent: parse_u64(
                &get,
                "RESEARCH_DOMINANCE_PERCENT",
                DEFAULT_DOMINANCE_PERCENT,
            )?,
            default_query_budget: parse_u64(
                &get,
                "RESEARCH_DEFAULT_QUERY_BUDGET",
                DEFAULT_QUERY_BUDGET,
            )?,
            pricing_currency: get_or(&get, "RESEARCH_PRICING_CURRENCY", "USD"),
        };

        let datasets = DatasetConfig {
            max_bytes: parse_bounded(
                &get,
                "DATASET_MAX_MIB",
                DEFAULT_DATASET_MAX_MIB,
                1..=MAX_DATASET_MAX_MIB,
            )? * MIB,
        };

        let billing = BillingConfig {
            paddle_webhook_secret: get_secret(&get, "MOR_WEBHOOK_SECRET"),
            signature_tolerance_secs: parse_u64(
                &get,
                "MOR_SIGNATURE_TOLERANCE_SECS",
                DEFAULT_SIGNATURE_TOLERANCE_SECS,
            )?,
        };

        let raw_max_concurrent = parse_u64(
            &get,
            "QUERY_MAX_CONCURRENT",
            DEFAULT_QUERY_MAX_CONCURRENT as u64,
        )?;
        if raw_max_concurrent == 0 || raw_max_concurrent > MAX_QUERY_MAX_CONCURRENT as u64 {
            return Err(ConfigError::Invalid {
                key: "QUERY_MAX_CONCURRENT",
                reason: format!(
                    "must be in 1..={MAX_QUERY_MAX_CONCURRENT}, got {raw_max_concurrent}"
                ),
            });
        }
        let query_limits = query_limits(&get, &datasets)?;
        check_query_memory(&get, raw_max_concurrent, &query_limits)?;
        let enclave = EnclaveConfig {
            key_release_url: get_nonempty(&get, "KEY_RELEASE_URL"),
            query_max_concurrent: raw_max_concurrent as usize,
            query_limits,
            own_data_query_budget: parse_bounded(
                &get,
                "OWN_DATA_QUERY_BUDGET",
                DEFAULT_OWN_DATA_QUERY_BUDGET,
                1..=MAX_OWN_DATA_QUERY_BUDGET,
            )?,
            sim_attestation_url: get_nonempty(&get, "SIM_ATTESTATION_URL"),
            attested_env: platform_enclave::config::bound_env(&get),
        };

        let features = FeatureFlags {
            zk: ZkMode::from_flag(parse_bool(&get, "FEATURE_ZK_ENABLED", true)?),
            tee_attestation_required: parse_bool(&get, "TEE_ATTESTATION_REQUIRED", true)?,
            admin_connector_toggles: parse_bool(&get, "FEATURE_ADMIN_CONNECTOR_TOGGLES", false)?,
        };

        Ok(Self {
            env,
            brand,
            server: ServerConfig {
                bind_addr,
                metrics_bind_addr,
            },
            storage,
            auth,
            connectors,
            research,
            datasets,
            billing,
            enclave,
            features,
        })
    }
}

/// The per-query limits (`EnclaveConfig::query_limits`). Each key is bounded
/// and defaults to `QueryLimits::default`; the decrypted-input cap is the
/// upload limit, so every dataset an upload stores can be queried.
fn query_limits(
    get: &impl Fn(&str) -> Option<String>,
    datasets: &DatasetConfig,
) -> Result<QueryLimits, ConfigError> {
    let defaults = QueryLimits::default();
    let secs = |key, default: Duration, range| {
        parse_bounded(get, key, default.as_secs(), range).map(Duration::from_secs)
    };
    let mib =
        |key, default: u64, range| parse_bounded(get, key, default / MIB, range).map(|v| v * MIB);
    Ok(QueryLimits {
        slot_wait: secs("QUERY_SLOT_WAIT_SECS", defaults.slot_wait, 0..=120)?,
        timeout: secs("QUERY_TIMEOUT_SECS", defaults.timeout, 1..=600)?,
        memory_bytes: mib("QUERY_MEMORY_MIB", defaults.memory_bytes, 1..=16_384)?,
        max_input_bytes: datasets.max_bytes,
        max_input_objects: parse_bounded(
            get,
            "QUERY_MAX_INPUT_OBJECTS",
            defaults.max_input_objects,
            1..=MAX_QUERY_MAX_INPUT_OBJECTS,
        )?,
        max_decoded_rows: parse_bounded(
            get,
            "QUERY_MAX_DECODED_ROWS",
            defaults.max_decoded_rows,
            1..=1_000_000_000,
        )?,
        max_decoded_bytes: mib(
            "QUERY_MAX_DECODED_MIB",
            defaults.max_decoded_bytes,
            1..=65_536,
        )?,
        max_result_rows: parse_bounded(
            get,
            "QUERY_MAX_RESULT_ROWS",
            defaults.max_result_rows,
            1..=1_000_000,
        )?,
        max_result_bytes: mib("QUERY_MAX_RESULT_MIB", defaults.max_result_bytes, 1..=256)?,
    })
}

/// `QUERY_TOTAL_MEMORY_MIB`: the memory the concurrent queries together may
/// hold. Each limit is bounded on its own, so together they could promise
/// more memory than the machine has; startup refuses limits whose worst
/// case ([`QueryLimits::worst_case_bytes`]), times `QUERY_MAX_CONCURRENT`,
/// is over it.
fn check_query_memory(
    get: &impl Fn(&str) -> Option<String>,
    max_concurrent: u64,
    limits: &QueryLimits,
) -> Result<(), ConfigError> {
    let total_mib = parse_bounded(
        get,
        "QUERY_TOTAL_MEMORY_MIB",
        DEFAULT_QUERY_TOTAL_MEMORY_MIB,
        1..=MAX_QUERY_TOTAL_MEMORY_MIB,
    )?;
    let worst_case = limits.worst_case_bytes().saturating_mul(max_concurrent);
    if worst_case > total_mib * MIB {
        return Err(ConfigError::Invalid {
            key: "QUERY_TOTAL_MEMORY_MIB",
            reason: format!(
                "{max_concurrent} concurrent queries can hold up to {} MiB under the query \
                 limits, more than {total_mib} MiB",
                worst_case.div_ceil(MIB)
            ),
        });
    }
    Ok(())
}

fn get_or(get: &impl Fn(&str) -> Option<String>, key: &str, default: &str) -> String {
    match get(key) {
        Some(v) if !v.trim().is_empty() => v.trim().to_owned(),
        _ => default.to_owned(),
    }
}

fn get_nonempty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// As [`get_nonempty`], for secrets: the raw value is zeroized too, so the
/// only remaining copy is the returned [`SecretString`].
fn get_secret(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<SecretString> {
    let raw = Zeroizing::new(get(key)?);
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| SecretString::new(trimmed.to_owned()))
}

fn parse_u64(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    match get_nonempty(get, key) {
        None => Ok(default),
        Some(raw) => raw.parse().map_err(|e| ConfigError::Invalid {
            key,
            reason: format!("{e}"),
        }),
    }
}

fn parse_bounded(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: u64,
    range: std::ops::RangeInclusive<u64>,
) -> Result<u64, ConfigError> {
    let value = parse_u64(get, key, default)?;
    if !range.contains(&value) {
        return Err(ConfigError::Invalid {
            key,
            reason: format!(
                "must be in {}..={}, got {value}",
                range.start(),
                range.end()
            ),
        });
    }
    Ok(value)
}

fn parse_bool(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: bool,
) -> Result<bool, ConfigError> {
    match get_nonempty(get, key) {
        None => Ok(default),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => Ok(true),
            "0" | "false" | "off" | "no" => Ok(false),
            other => Err(ConfigError::Invalid {
                key,
                reason: format!("expected a boolean, got {other:?}"),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn source(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    /// Everything production mode accepts today, so each test below can
    /// flip exactly one setting.
    const PRODUCTION_OK: &[(&str, &str)] = &[("STORAGE_BUCKET", "vault-bucket")];

    fn with(
        base: &[(&'static str, &'static str)],
        extra: &[(&'static str, &'static str)],
    ) -> Vec<(&'static str, &'static str)> {
        let mut pairs = base.to_vec();
        pairs.extend_from_slice(extra);
        pairs
    }

    fn refusal(pairs: &[(&str, &str)], service: Service) -> Option<ProductionRefusal> {
        PlatformConfig::from_source(source(pairs))
            .expect("loads")
            .check_production(service)
            .err()
    }

    /// `.env` stand-in: records that it ran and what it would have set.
    fn load_with(process: &[(&str, &str)], dotenv: &[(&str, &str)]) -> (PlatformConfig, bool) {
        use std::cell::{Cell, RefCell};
        use std::collections::HashMap;
        let env: RefCell<HashMap<String, String>> = RefCell::new(
            process
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        let loaded = Cell::new(false);
        let config = PlatformConfig::load(
            |key| env.borrow().get(key).cloned(),
            || {
                loaded.set(true);
                let mut env = env.borrow_mut();
                for (k, v) in dotenv {
                    // dotenvy never overrides a set variable.
                    env.entry(k.to_string()).or_insert_with(|| v.to_string());
                }
            },
        )
        .expect("loads");
        (config, loaded.get())
    }

    #[test]
    fn dotenv_is_not_loaded_in_production() {
        let dotenv = [
            ("APP_ENV", "development"),
            ("JWT_HS256_SECRET", "from-dotenv"),
        ];
        for process in [
            &[][..],
            &[("APP_ENV", "production")][..],
            &[("APP_ENV", "staging")][..],
        ] {
            let (config, loaded) = load_with(process, &dotenv);
            assert!(!loaded, "{process:?}: .env must not be loaded");
            assert_eq!(config.env, AppEnv::Production, "{process:?}");
            assert!(config.auth.hs256_secret.is_none(), "{process:?}");
        }
    }

    #[test]
    fn dotenv_is_loaded_in_development_and_read_after() {
        let (config, loaded) = load_with(
            &[("APP_ENV", "development")],
            &[("JWT_HS256_SECRET", "from-dotenv")],
        );
        assert!(loaded);
        assert_eq!(config.env, AppEnv::Development);
        assert_eq!(
            config.auth.hs256_secret.as_ref().map(|s| s.expose()),
            Some("from-dotenv")
        );
    }

    #[test]
    fn app_env_is_production_unless_development_is_explicit() {
        for raw in [
            None,
            Some(""),
            Some("  "),
            Some("production"),
            Some("prod"),
            Some("dev"),
            Some("staging"),
        ] {
            assert_eq!(AppEnv::parse(raw), AppEnv::Production, "{raw:?}");
        }
        for raw in ["development", " Development ", "DEVELOPMENT"] {
            assert_eq!(AppEnv::parse(Some(raw)), AppEnv::Development, "{raw:?}");
        }
        let cfg = PlatformConfig::from_source(source(&[])).expect("defaults");
        assert_eq!(cfg.env, AppEnv::Production);
    }

    #[test]
    fn production_accepts_a_configuration_without_dev_paths() {
        let cfg = PlatformConfig::from_source(source(PRODUCTION_OK)).expect("loads");
        cfg.check_production(Service::PlatformApi)
            .expect("accepted");
    }

    #[test]
    fn production_refuses_each_dev_only_setting() {
        for (extra, needle) in [
            (("JWT_HS256_SECRET", "s3cret-value"), "JWT_HS256_SECRET"),
            (
                ("TEE_ATTESTATION_REQUIRED", "false"),
                "TEE_ATTESTATION_REQUIRED",
            ),
            (
                ("SIM_ATTESTATION_URL", "http://127.0.0.1:8070"),
                "SIM_ATTESTATION_URL",
            ),
            (
                ("KEY_RELEASE_URL", "http://127.0.0.1:8090"),
                "KEY_RELEASE_URL",
            ),
        ] {
            for service in [Service::PlatformApi, Service::ConnectorWorker] {
                let err = refusal(&with(PRODUCTION_OK, &[extra]), service)
                    .unwrap_or_else(|| panic!("{extra:?} must be refused for {service:?}"));
                let message = err.to_string();
                assert!(message.contains(needle), "{message}");
                assert!(
                    !message.contains("s3cret-value"),
                    "values never appear: {message}"
                );
            }
        }
    }

    #[test]
    fn production_refuses_the_in_memory_vault() {
        let err = refusal(&[], Service::PlatformApi).expect("refused");
        assert_eq!(err.reasons.len(), 1, "{err}");
        assert!(err.to_string().contains("STORAGE_BUCKET"), "{err}");
        // The registries live in the bucket, so this is also the refusal of
        // in-memory registries (ADR 0016).
        assert!(err.to_string().contains("registries"), "{err}");
    }

    #[test]
    fn production_refuses_the_demo_tenant_and_fixture_sources_in_connector_worker() {
        let err = refusal(PRODUCTION_OK, Service::ConnectorWorker).expect("fixtures refused");
        assert!(err.to_string().contains("fixture"), "{err}");
        let err = refusal(
            &with(
                PRODUCTION_OK,
                &[("DEMO_TENANT_ID", "t"), ("DEMO_TENANT_PUBLIC_KEY_B64", "k")],
            ),
            Service::ConnectorWorker,
        )
        .expect("demo tenant refused");
        assert!(err.to_string().contains("DEMO_TENANT_"), "{err}");
    }

    #[test]
    fn production_reports_every_reason_at_once() {
        let err = refusal(
            &[
                ("JWT_HS256_SECRET", "x"),
                ("TEE_ATTESTATION_REQUIRED", "false"),
                ("RESEARCH_MIN_COHORT_SIZE", "2"),
            ],
            Service::PlatformApi,
        )
        .expect("refused");
        assert_eq!(err.reasons.len(), 4, "{err}");
    }

    /// Production starts only on a bound configuration the release
    /// attestation policy accepts, so a loosened control never runs where
    /// only the client's check would stop it (ADR 0010 check 5).
    #[test]
    fn production_refuses_what_the_release_policy_refuses() {
        for (extra, name) in [
            (
                ("TEE_ATTESTATION_REQUIRED", "false"),
                "TEE_ATTESTATION_REQUIRED",
            ),
            (("FEATURE_ZK_ENABLED", "false"), "FEATURE_ZK_ENABLED"),
            (
                ("RESEARCH_MIN_COHORT_SIZE", "10"),
                "RESEARCH_MIN_COHORT_SIZE",
            ),
            (
                ("RESEARCH_DOMINANCE_PERCENT", "9"),
                "RESEARCH_DOMINANCE_PERCENT",
            ),
        ] {
            let err = refusal(&with(PRODUCTION_OK, &[extra]), Service::PlatformApi)
                .unwrap_or_else(|| panic!("{extra:?} must be refused"));
            assert_eq!(
                err.reasons,
                [format!(
                    "{name} loosens a control: production holds the bound configuration to the release attestation policy"
                )],
            );
        }
        assert!(refusal(PRODUCTION_OK, Service::PlatformApi).is_none());
        assert!(
            refusal(
                &with(PRODUCTION_OK, &[("RESEARCH_MIN_COHORT_SIZE", "11")]),
                Service::PlatformApi
            )
            .is_none()
        );
    }

    /// Configuration cannot lower `k` below the floor this build compiles
    /// in, in development mode either.
    #[test]
    fn a_cohort_size_below_the_compiled_floor_is_refused() {
        for env in ["development", "production"] {
            for k in [0, MIN_COHORT_FLOOR - 1] {
                let k = k.to_string();
                let err = PlatformConfig::from_source(source(&[
                    ("APP_ENV", env),
                    ("RESEARCH_MIN_COHORT_SIZE", k.as_str()),
                ]))
                .expect_err("below the floor");
                assert!(
                    matches!(
                        err,
                        ConfigError::Invalid {
                            key: "RESEARCH_MIN_COHORT_SIZE",
                            ..
                        }
                    ),
                    "{env} k={k}: {err}"
                );
            }
            let floor = MIN_COHORT_FLOOR.to_string();
            let cfg = PlatformConfig::from_source(source(&[
                ("APP_ENV", env),
                ("RESEARCH_MIN_COHORT_SIZE", floor.as_str()),
            ]))
            .expect("the floor loads");
            assert_eq!(cfg.research.min_cohort_size, MIN_COHORT_FLOOR);
        }
    }

    /// The floor is the attestation policy's for the build: 11 in release
    /// builds, and the simulator's 2 in `dev` builds, which tests are.
    #[test]
    fn the_compiled_floor_is_the_attestation_policys() {
        assert_eq!(
            min_cohort_floor(false),
            ConfigPolicy::RELEASE.min_cohort_floor
        );
        assert_eq!(min_cohort_floor(false), DEFAULT_MIN_COHORT_SIZE);
        assert_eq!(
            min_cohort_floor(true),
            ConfigPolicy::SIMULATOR.min_cohort_floor
        );
        assert_eq!(MIN_COHORT_FLOOR, min_cohort_floor(true));
    }

    #[test]
    fn development_mode_allows_dev_paths() {
        let cfg = PlatformConfig::from_source(source(&[
            ("APP_ENV", "development"),
            ("JWT_HS256_SECRET", "x"),
            ("TEE_ATTESTATION_REQUIRED", "false"),
            ("SIM_ATTESTATION_URL", "http://127.0.0.1:8070"),
            ("DEMO_TENANT_ID", "t"),
            ("RESEARCH_MIN_COHORT_SIZE", "2"),
        ]))
        .expect("loads");
        assert_eq!(cfg.env, AppEnv::Development);
        cfg.check_production(Service::PlatformApi)
            .expect("dev accepted");
        cfg.check_production(Service::ConnectorWorker)
            .expect("dev accepted");
    }

    #[test]
    fn defaults_are_neutral_and_fail_closed() {
        let cfg = PlatformConfig::from_source(source(&[])).expect("defaults load");
        assert_eq!(cfg.brand.public_name, DEFAULT_PUBLIC_NAME);
        assert_eq!(cfg.brand.domain_name, "localhost");
        assert_eq!(cfg.server.bind_addr.port(), 8080);
        assert!(cfg.storage.bucket.is_none());
        assert!(cfg.auth.hs256_secret.is_none());
        assert_eq!(cfg.auth.issuer, "urn:platform:auth");
        assert_eq!(cfg.auth.audience, "urn:platform:drive");
        assert!(cfg.features.zk.is_enabled());
        assert!(cfg.features.tee_attestation_required);
        assert!(!cfg.features.admin_connector_toggles);
        assert_eq!(cfg.connectors.sync_interval_secs, 900);
        assert_eq!(cfg.research.min_cohort_size, 11);
        assert_eq!(cfg.research.dominance_percent, 10);
        assert_eq!(cfg.research.default_query_budget, 100);
        assert_eq!(cfg.research.pricing_currency, "USD");
        assert!(cfg.billing.paddle_webhook_secret.is_none());
        assert_eq!(cfg.billing.signature_tolerance_secs, 300);
        assert_eq!(cfg.storage.client, StorageClientConfig::default());
        assert_eq!(cfg.storage.client.worst_case(), Duration::from_secs(55));
    }

    /// Unset or blank takes the default, which enforces the p% rule; a value
    /// that is not a whole number refuses startup. Zero loads, and the
    /// engine refuses every gated query with it (`quackxide-engine`'s
    /// `tests/bypass.rs`), as with `RESEARCH_MIN_COHORT_SIZE`.
    #[test]
    fn dominance_percent_is_read_and_malformed_values_refuse_startup() {
        let dominance = |value: &'static str| {
            PlatformConfig::from_source(source(&[("RESEARCH_DOMINANCE_PERCENT", value)]))
                .map(|cfg| cfg.research.dominance_percent)
        };
        assert_eq!(dominance("25").expect("loads"), 25);
        assert_eq!(dominance(" 0 ").expect("loads"), 0);
        assert_eq!(
            dominance("").expect("blank is unset"),
            DEFAULT_DOMINANCE_PERCENT
        );
        for value in ["ten", "-1", "1.5", "10%", "18446744073709551616"] {
            assert!(
                matches!(
                    dominance(value),
                    Err(ConfigError::Invalid {
                        key: "RESEARCH_DOMINANCE_PERCENT",
                        ..
                    })
                ),
                "{value} must be refused"
            );
        }
    }

    #[test]
    fn storage_client_settings_are_read_and_bounded() {
        let cfg = PlatformConfig::from_source(source(&[
            ("STORAGE_REQUEST_TIMEOUT_SECS", "10"),
            ("STORAGE_CONNECT_TIMEOUT_SECS", "2"),
            ("STORAGE_MAX_RETRIES", "0"),
            ("STORAGE_RETRY_TIMEOUT_SECS", "3"),
        ]))
        .expect("valid storage settings");
        assert_eq!(
            cfg.storage.client,
            StorageClientConfig {
                request_timeout: Duration::from_secs(10),
                connect_timeout: Duration::from_secs(2),
                max_retries: 0,
                retry_timeout: Duration::from_secs(3),
            }
        );
        // The backoff never outlasts a short retry window.
        assert_eq!(cfg.storage.client.max_backoff(), Duration::from_secs(3));
        assert_eq!(cfg.storage.client.worst_case(), Duration::from_secs(16));

        for (key, value) in [
            ("STORAGE_REQUEST_TIMEOUT_SECS", "0"),
            ("STORAGE_REQUEST_TIMEOUT_SECS", "301"),
            ("STORAGE_CONNECT_TIMEOUT_SECS", "0"),
            ("STORAGE_CONNECT_TIMEOUT_SECS", "61"),
            ("STORAGE_MAX_RETRIES", "11"),
            ("STORAGE_MAX_RETRIES", "-1"),
            ("STORAGE_RETRY_TIMEOUT_SECS", "241"),
            ("STORAGE_RETRY_TIMEOUT_SECS", "soon"),
        ] {
            assert!(
                matches!(
                    PlatformConfig::from_source(source(&[(key, value)])),
                    Err(ConfigError::Invalid { key: k, .. }) if k == key
                ),
                "{key}={value} must be refused"
            );
        }
        assert!(matches!(
            PlatformConfig::from_source(source(&[
                ("STORAGE_REQUEST_TIMEOUT_SECS", "5"),
                ("STORAGE_CONNECT_TIMEOUT_SECS", "6"),
            ])),
            Err(ConfigError::Invalid {
                key: "STORAGE_CONNECT_TIMEOUT_SECS",
                ..
            })
        ));
    }

    #[test]
    fn dataset_size_limit_is_bounded_and_fails_closed() {
        let cfg = PlatformConfig::from_source(source(&[])).expect("defaults");
        assert_eq!(cfg.datasets.max_bytes, 64 * 1024 * 1024);
        // The queries' total is raised so that only this key's range is
        // tested: at 512 MiB, four queries at the default limits need 11296.
        for (raw, mib) in [("1", 1), ("200", 200), ("512", 512)] {
            let cfg = PlatformConfig::from_source(source(&[
                ("DATASET_MAX_MIB", raw),
                ("QUERY_TOTAL_MEMORY_MIB", "16384"),
            ]))
            .expect("in range");
            assert_eq!(cfg.datasets.max_bytes, mib * 1024 * 1024, "{raw}");
        }
        for invalid in ["0", "513", "-1", "64MiB", "1e3"] {
            assert!(
                matches!(
                    PlatformConfig::from_source(source(&[("DATASET_MAX_MIB", invalid)])),
                    Err(ConfigError::Invalid {
                        key: "DATASET_MAX_MIB",
                        ..
                    })
                ),
                "DATASET_MAX_MIB={invalid} must be refused"
            );
        }
    }

    #[test]
    fn query_limits_default_to_the_core_defaults_and_the_upload_limit() {
        let cfg = PlatformConfig::from_source(source(&[])).expect("defaults");
        assert_eq!(cfg.enclave.query_limits, QueryLimits::default());
        assert_eq!(
            cfg.enclave.query_limits.max_input_bytes,
            cfg.datasets.max_bytes
        );

        // The input cap follows the upload limit: no upload is unqueryable.
        let cfg =
            PlatformConfig::from_source(source(&[("DATASET_MAX_MIB", "200")])).expect("in range");
        assert_eq!(cfg.enclave.query_limits.max_input_bytes, 200 * MIB);
    }

    #[test]
    fn query_limits_are_read_and_bounded_and_fail_closed() {
        let cfg = PlatformConfig::from_source(source(&[
            ("QUERY_SLOT_WAIT_SECS", "0"),
            ("QUERY_TIMEOUT_SECS", "600"),
            ("QUERY_MEMORY_MIB", "1"),
            ("QUERY_MAX_INPUT_OBJECTS", "256"),
            ("QUERY_MAX_DECODED_ROWS", "1000"),
            ("QUERY_MAX_DECODED_MIB", "2"),
            ("QUERY_MAX_RESULT_ROWS", "50"),
            ("QUERY_MAX_RESULT_MIB", "3"),
        ]))
        .expect("valid limits");
        assert_eq!(
            cfg.enclave.query_limits,
            QueryLimits {
                slot_wait: Duration::ZERO,
                timeout: Duration::from_secs(600),
                memory_bytes: MIB,
                max_input_bytes: DEFAULT_DATASET_MAX_MIB * MIB,
                max_input_objects: 256,
                max_decoded_rows: 1000,
                max_decoded_bytes: 2 * MIB,
                max_result_rows: 50,
                max_result_bytes: 3 * MIB,
            }
        );

        for (key, value) in [
            ("QUERY_SLOT_WAIT_SECS", "121"),
            ("QUERY_SLOT_WAIT_SECS", "-1"),
            ("QUERY_TIMEOUT_SECS", "0"),
            ("QUERY_TIMEOUT_SECS", "601"),
            ("QUERY_TIMEOUT_SECS", "1m"),
            ("QUERY_MEMORY_MIB", "0"),
            ("QUERY_MEMORY_MIB", "16385"),
            ("QUERY_MAX_INPUT_OBJECTS", "0"),
            ("QUERY_MAX_INPUT_OBJECTS", "257"),
            ("QUERY_MAX_DECODED_ROWS", "0"),
            ("QUERY_MAX_DECODED_ROWS", "1000000001"),
            ("QUERY_MAX_DECODED_MIB", "0"),
            ("QUERY_MAX_DECODED_MIB", "65537"),
            ("QUERY_MAX_RESULT_ROWS", "0"),
            ("QUERY_MAX_RESULT_ROWS", "1000001"),
            ("QUERY_MAX_RESULT_MIB", "0"),
            ("QUERY_MAX_RESULT_MIB", "257"),
            ("QUERY_MAX_RESULT_MIB", "lots"),
        ] {
            assert!(
                matches!(
                    PlatformConfig::from_source(source(&[(key, value)])),
                    Err(ConfigError::Invalid { key: k, .. }) if k == key
                ),
                "{key}={value} must be refused"
            );
        }
    }

    #[test]
    fn query_limits_must_fit_the_total_memory_together() {
        let refused = |vars: &[(&str, &str)]| {
            matches!(
                PlatformConfig::from_source(source(vars)),
                Err(ConfigError::Invalid {
                    key: "QUERY_TOTAL_MEMORY_MIB",
                    ..
                })
            )
        };
        // Every maximum is in range on its own. One query holding them all
        // needs 16384 + 65536 + 3 × 512 + 2 × 256 = 83968 MiB, which fits
        // the largest total; 64 of them do not.
        let maxima = [
            ("QUERY_MEMORY_MIB", "16384"),
            ("QUERY_MAX_DECODED_MIB", "65536"),
            ("DATASET_MAX_MIB", "512"),
            ("QUERY_MAX_RESULT_MIB", "256"),
            ("QUERY_TOTAL_MEMORY_MIB", "1048576"),
        ];
        let one = [maxima.as_slice(), &[("QUERY_MAX_CONCURRENT", "1")]].concat();
        PlatformConfig::from_source(source(&one)).expect("one query fits");
        let all = [maxima.as_slice(), &[("QUERY_MAX_CONCURRENT", "64")]].concat();
        assert!(refused(&all), "64 queries do not fit");

        // The defaults need 4 × 1480 MiB, exactly.
        PlatformConfig::from_source(source(&[("QUERY_TOTAL_MEMORY_MIB", "5920")]))
            .expect("the defaults fit");
        assert!(refused(&[("QUERY_TOTAL_MEMORY_MIB", "5919")]));
        for value in ["0", "1048577", "lots"] {
            assert!(refused(&[("QUERY_TOTAL_MEMORY_MIB", value)]), "{value}");
        }
    }

    #[test]
    fn billing_secret_is_redacted_in_debug() {
        let cfg =
            PlatformConfig::from_source(source(&[("MOR_WEBHOOK_SECRET", "pdl_secret_value")]))
                .expect("loads");
        let debugged = format!("{:?}", cfg.billing);
        assert!(!debugged.contains("pdl_secret_value"));
        assert!(debugged.contains("<redacted>"));
    }

    #[test]
    fn research_budget_parses_and_rejects_garbage() {
        let cfg = PlatformConfig::from_source(source(&[("RESEARCH_DEFAULT_QUERY_BUDGET", "25")]))
            .expect("loads");
        assert_eq!(cfg.research.default_query_budget, 25);
        assert!(
            PlatformConfig::from_source(source(&[("RESEARCH_DEFAULT_QUERY_BUDGET", "lots")]))
                .is_err()
        );
    }

    #[test]
    fn own_data_budget_is_bounded_with_no_value_that_turns_it_off() {
        let budget = |value: &str| {
            PlatformConfig::from_source(source(&[("OWN_DATA_QUERY_BUDGET", value)]))
                .map(|cfg| cfg.enclave.own_data_query_budget)
        };
        let default = PlatformConfig::from_source(source(&[])).expect("loads");
        assert_eq!(default.enclave.own_data_query_budget, 1_000);
        assert_eq!(budget("1").ok(), Some(1));
        assert_eq!(budget("1000000").ok(), Some(1_000_000));
        for refused in ["0", "1000001", "-1", "lots"] {
            assert!(budget(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn connector_interval_parses_and_rejects_garbage() {
        let cfg = PlatformConfig::from_source(source(&[("CONNECTOR_SYNC_INTERVAL_SECS", "60")]))
            .expect("loads");
        assert_eq!(cfg.connectors.sync_interval_secs, 60);
        assert!(
            PlatformConfig::from_source(source(&[("CONNECTOR_SYNC_INTERVAL_SECS", "soon")]))
                .is_err()
        );
    }

    #[test]
    fn auth_secret_never_appears_in_debug_output() {
        let cfg =
            PlatformConfig::from_source(source(&[("JWT_HS256_SECRET", "super-secret-value")]))
                .expect("loads");
        let debugged = format!("{:?}", cfg.auth);
        assert!(!debugged.contains("super-secret-value"));
        assert!(debugged.contains("<redacted>"));
        assert_eq!(
            cfg.auth.hs256_secret.as_ref().map(SecretString::expose),
            Some("super-secret-value")
        );
    }

    #[test]
    fn secrets_are_trimmed_and_blank_means_unset() {
        let cfg = PlatformConfig::from_source(source(&[
            ("JWT_HS256_SECRET", "  padded  "),
            ("MOR_WEBHOOK_SECRET", "   "),
        ]))
        .expect("loads");
        assert_eq!(
            cfg.auth.hs256_secret.as_ref().map(SecretString::expose),
            Some("padded")
        );
        assert!(cfg.billing.paddle_webhook_secret.is_none());
    }

    #[test]
    fn brand_is_fully_configurable() {
        let cfg = PlatformConfig::from_source(source(&[
            ("APP_PUBLIC_NAME", "Acme Vault"),
            ("APP_DOMAIN_NAME", "vault.example"),
            ("APP_SUPPORT_EMAIL", "help@vault.example"),
        ]))
        .expect("loads");
        assert_eq!(cfg.brand.public_name, "Acme Vault");
        assert_eq!(cfg.brand.domain_name, "vault.example");
        assert_eq!(cfg.brand.support_email, "help@vault.example");
    }

    #[test]
    fn zk_toggle_parses_common_boolean_spellings() {
        for (raw, expected) in [("true", true), ("1", true), ("on", true), ("off", false)] {
            let cfg =
                PlatformConfig::from_source(source(&[("FEATURE_ZK_ENABLED", raw)])).expect("loads");
            assert_eq!(cfg.features.zk.is_enabled(), expected, "raw={raw}");
        }
    }

    /// The bound names travel with the configuration exactly as it read them,
    /// so what attestation reports is what the platform enforces.
    #[test]
    fn attested_env_is_what_the_config_read() {
        let cfg = PlatformConfig::from_source(source(&[
            ("RESEARCH_MIN_COHORT_SIZE", " 5 "),
            ("FEATURE_ZK_ENABLED", ""),
            ("APP_ENV", " development "),
            ("PATH", "/bin"),
        ]))
        .expect("loads");
        assert_eq!(
            cfg.enclave.attested_env.into_iter().collect::<Vec<_>>(),
            [
                ("APP_ENV".to_owned(), "development".to_owned()),
                ("RESEARCH_MIN_COHORT_SIZE".to_owned(), "5".to_owned()),
            ]
        );
    }

    /// The bound-configuration policy reads each value as this crate does:
    /// what loads as on passes, what loads as off loosens a control, and
    /// what fails to load is unreadable (ADR 0010, `platform_enclave::config`).
    #[test]
    fn the_attestation_policy_reads_values_as_config_does() {
        use platform_enclave::config::{ConfigPolicy, ConfigRefused};
        for raw in [
            "1", "true", "TRUE", "on", "yes", "0", "false", "off", "no", "maybe", "", "  ",
        ] {
            let pairs = [("FEATURE_ZK_ENABLED", raw)];
            let policy = ConfigPolicy::RELEASE.check(source(&pairs));
            match PlatformConfig::from_source(source(&pairs)) {
                Ok(cfg) if cfg.features.zk.is_enabled() => assert_eq!(policy, Ok(()), "{raw:?}"),
                Ok(_) => assert_eq!(
                    policy,
                    Err(ConfigRefused::Loosens("FEATURE_ZK_ENABLED")),
                    "{raw:?}"
                ),
                Err(_) => assert_eq!(
                    policy,
                    Err(ConfigRefused::Unreadable("FEATURE_ZK_ENABLED")),
                    "{raw:?}"
                ),
            }
        }
        for raw in ["11", "+11", " 11 ", "10", "11.0", "0x0b", ""] {
            let pairs = [("RESEARCH_MIN_COHORT_SIZE", raw)];
            let policy = ConfigPolicy::RELEASE.check(source(&pairs));
            match PlatformConfig::from_source(source(&pairs)) {
                Ok(cfg) if cfg.research.min_cohort_size >= DEFAULT_MIN_COHORT_SIZE => {
                    assert_eq!(policy, Ok(()), "{raw:?}")
                }
                Ok(_) => assert!(matches!(policy, Err(ConfigRefused::Loosens(_))), "{raw:?}"),
                Err(_) => assert!(
                    matches!(policy, Err(ConfigRefused::Unreadable(_))),
                    "{raw:?}"
                ),
            }
        }
        for raw in ["10", "+10", " 25 ", "9", "0", "10.0", "ten", ""] {
            let pairs = [("RESEARCH_DOMINANCE_PERCENT", raw)];
            let policy = ConfigPolicy::RELEASE.check(source(&pairs));
            match PlatformConfig::from_source(source(&pairs)) {
                Ok(cfg) if cfg.research.dominance_percent >= DEFAULT_DOMINANCE_PERCENT => {
                    assert_eq!(policy, Ok(()), "{raw:?}")
                }
                Ok(_) => assert!(matches!(policy, Err(ConfigRefused::Loosens(_))), "{raw:?}"),
                Err(_) => assert!(
                    matches!(policy, Err(ConfigRefused::Unreadable(_))),
                    "{raw:?}"
                ),
            }
        }
        for raw in [
            "development",
            " DEVELOPMENT ",
            "production",
            "staging",
            "",
            "  ",
        ] {
            let pairs = [("APP_ENV", raw)];
            let cfg = PlatformConfig::from_source(source(&pairs)).expect("any APP_ENV loads");
            let expected = if cfg.env.is_production() {
                Ok(())
            } else {
                Err(ConfigRefused::Loosens("APP_ENV"))
            };
            assert_eq!(
                ConfigPolicy::RELEASE.check(source(&pairs)),
                expected,
                "{raw:?}"
            );
        }
        let absent = PlatformConfig::from_source(source(&[])).expect("defaults load");
        assert!(absent.features.zk.is_enabled() && absent.features.tee_attestation_required);
        assert_eq!(ConfigPolicy::RELEASE.check(source(&[])), Ok(()));
        assert_eq!(
            ConfigPolicy::RELEASE.min_cohort_floor,
            DEFAULT_MIN_COHORT_SIZE
        );
        assert_eq!(
            platform_enclave::config::DOMINANCE_PERCENT_FLOOR,
            DEFAULT_DOMINANCE_PERCENT
        );
    }

    #[test]
    fn invalid_boolean_is_a_hard_error() {
        let err = PlatformConfig::from_source(source(&[("FEATURE_ZK_ENABLED", "maybe")]))
            .expect_err("must fail");
        assert!(err.to_string().contains("FEATURE_ZK_ENABLED"));
    }

    #[test]
    fn invalid_bind_addr_is_a_hard_error() {
        let err = PlatformConfig::from_source(source(&[("BIND_ADDR", "not-an-addr")]))
            .expect_err("must fail");
        assert!(err.to_string().contains("BIND_ADDR"));
    }

    #[test]
    fn metrics_listen_on_loopback_by_default() {
        let cfg = PlatformConfig::from_source(source(&[])).expect("loads");
        assert_eq!(cfg.server.metrics_bind_addr.to_string(), "127.0.0.1:9464");
        let cfg = PlatformConfig::from_source(source(&[("METRICS_BIND_ADDR", "[::1]:9000")]))
            .expect("IPv6 loopback loads");
        assert!(cfg.server.metrics_bind_addr.ip().is_loopback());
    }

    #[test]
    fn non_loopback_metrics_address_is_refused() {
        for addr in ["0.0.0.0:9464", "[::]:9464", "10.0.0.5:9464", "not-an-addr"] {
            let err = PlatformConfig::from_source(source(&[("METRICS_BIND_ADDR", addr)]))
                .expect_err(addr);
            assert!(
                err.to_string().contains("METRICS_BIND_ADDR"),
                "{addr}: {err}"
            );
        }
    }

    #[test]
    fn query_max_concurrent_is_bounded_and_fails_closed() {
        let cfg = PlatformConfig::from_source(source(&[])).expect("defaults");
        assert_eq!(
            cfg.enclave.query_max_concurrent,
            DEFAULT_QUERY_MAX_CONCURRENT
        );
        assert!(cfg.enclave.key_release_url.is_none());

        // Sixteen queries at the default limits need 23680 MiB.
        let cfg = PlatformConfig::from_source(source(&[
            ("QUERY_MAX_CONCURRENT", "16"),
            ("QUERY_TOTAL_MEMORY_MIB", "32768"),
            ("KEY_RELEASE_URL", "http://127.0.0.1:8090"),
        ]))
        .expect("valid enclave config");
        assert_eq!(cfg.enclave.query_max_concurrent, 16);
        assert_eq!(
            cfg.enclave.key_release_url.as_deref(),
            Some("http://127.0.0.1:8090")
        );

        for invalid in ["0", "65", "not-a-number"] {
            let err = PlatformConfig::from_source(source(&[("QUERY_MAX_CONCURRENT", invalid)]))
                .expect_err(invalid);
            assert!(err.to_string().contains("QUERY_MAX_CONCURRENT"), "{err}");
        }
    }
}
