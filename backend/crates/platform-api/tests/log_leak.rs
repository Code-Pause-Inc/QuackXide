//! Query content stays out of everything an operator can read. A query whose
//! SQL carries a unique literal, over data holding a unique cell value that
//! the query fails to cast, leaves neither value in any log line, audit
//! record or HTTP response, with operational logging at `trace`. The research
//! endpoint refuses the cast at planning (ADR 0011); the steward's own-data
//! query, with zero-knowledge mode off, runs it and fails on the cell, and
//! each response is exactly its fixed message and code. A sealed research
//! query whose result holds the cell value (ADR 0010) puts neither value on
//! the wire or in a log line; only the researcher's key opens the result.
//!
//! This file is its own test binary because it installs the production
//! subscriber process-wide, the way `platform_telemetry::init_from_env`
//! does, including a `log` bridge if one is ever compiled back in. Do not
//! use `AuditCapture` here: its thread-local subscriber would replace this
//! one, and the writer checked below would see nothing.

mod common;

use std::sync::{Arc, Mutex};

use arrow::array::StringArray;
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use axum::Router;
use axum::http::StatusCode;
use parquet::arrow::ArrowWriter;
use platform_api::dev::DevResearchStack;
use platform_api::research::{ResearchService, ResearchStores};
use platform_api::{AppState, build_app};
use platform_core::{ConnectorSlug, TenantId, ZkMode};
use platform_crypto::TenantKeypair;
use platform_enclave::fresh_nonce;
use quackxide_engine::{EngineSettings, QueryLimits};
use tracing_subscriber::util::SubscriberInitExt;

use common::{Sealer, app_state, bearer, json_header, post, send, token_for};

const SECRET: &str = "log-leak-itest-secret";
const CONNECTOR: &str = "health";
/// Appears only in the researcher's SQL, as a string literal.
const SQL_SENTINEL: &str = "sqlsentinel7f3a9c";
/// Appears only in the steward's data: the cells the query fails to cast,
/// and the one cohort a sealed query releases.
const CELL_SENTINEL: &str = "cellsentinel4be21d";

#[tokio::test]
async fn query_literals_and_cell_values_never_reach_logs_or_responses() {
    let output = SharedBuffer::default();
    let sink = output.clone();
    platform_telemetry::build_subscriber("trace", move || sink.clone())
        .try_init()
        .expect("the only subscriber in this test binary");

    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let app = research_app(steward).await;

    let (status, grant) = post(
        &app,
        "/api/v1/grants",
        &token_for(SECRET, steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"{CONNECTOR}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");

    let sql = format!(
        "SELECT COUNT(*) AS n FROM {CONNECTOR} \
         WHERE label = '{SQL_SENTINEL}' OR CAST(label AS BIGINT) > 0"
    );
    let request = serde_json::json!({
        "steward_tenant": steward.to_string(),
        "connector": CONNECTOR,
        "sql": sql,
    });
    let token = token_for(SECRET, researcher);
    let (status, research_body) = send(
        &app,
        "POST",
        "/api/v1/research/query",
        &[bearer(&token), json_header()],
        request.to_string().into_bytes(),
    )
    .await;
    let research_body = String::from_utf8_lossy(&research_body).into_owned();
    // A cast from text can fail, so the research gate refuses it, with a
    // reason that describes the SQL.
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{research_body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&research_body).expect("JSON body"),
        serde_json::json!({
            "error": "an expression in the query could fail on some rows and is not permitted",
            "code": "query_rejected",
            "reason": "expression_may_fail",
        })
    );

    // A sealed query releasing the sentinel cohort (k = 5 rows).
    let sealer = Sealer::new(&app, SECRET, researcher, steward).await;
    let nonce = fresh_nonce();
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    let sealed_sql = format!(
        "SELECT label, COUNT(*) AS n FROM {CONNECTOR} \
         WHERE label = '{SQL_SENTINEL}' OR label <> '' GROUP BY label"
    );
    let (status, sealed_body) = send(
        &app,
        "POST",
        "/api/v1/research/query",
        &[bearer(&token), json_header()],
        sealer.body(grant_id, &nonce, &sealed_sql).into_bytes(),
    )
    .await;
    let sealed_value: serde_json::Value =
        serde_json::from_slice(&sealed_body).expect("sealed response");
    let sealed_body = String::from_utf8_lossy(&sealed_body).into_owned();
    assert_eq!(status, StatusCode::OK, "{sealed_body}");
    let opened = sealer
        .open(&sealed_value, grant_id, &nonce, &sealed_sql)
        .expect("opens");
    assert_eq!(
        opened["rows"],
        serde_json::json!([{ "label": CELL_SENTINEL, "n": 5 }])
    );

    let request = serde_json::json!({ "connector": CONNECTOR, "sql": sql });
    let (status, own_body) = send(
        &app,
        "POST",
        "/api/v1/query",
        &[bearer(&token_for(SECRET, steward)), json_header()],
        request.to_string().into_bytes(),
    )
    .await;
    let own_body = String::from_utf8_lossy(&own_body).into_owned();
    // The cast fails on the sentinel cell while the query runs: a fixed
    // message and code, and nothing of the engine's error.
    assert_eq!(status, StatusCode::BAD_REQUEST, "{own_body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&own_body).expect("JSON body"),
        serde_json::json!({ "error": "query could not be executed", "code": "query_failed" })
    );

    let logs = output.contents();
    // Both prove the writer saw the run; without them, a dead capture
    // would pass the leak checks below.
    let audited_refusal = logs.lines().any(|line| {
        line.contains(r#""audit_kind":"engine.query""#)
            && line.contains(r#""outcome":"denied""#)
            && line.contains("reason=execution")
    });
    assert!(
        audited_refusal,
        "no engine.query refusal audit record:\n{logs}"
    );
    assert!(
        logs.contains(r#""level":"DEBUG""#),
        "no debug-level logs:\n{logs}"
    );
    for sentinel in [SQL_SENTINEL, CELL_SENTINEL] {
        assert!(
            !logs.contains(sentinel),
            "{sentinel} reached the logs:\n{logs}"
        );
        for body in [&research_body, &sealed_body, &own_body] {
            assert!(
                !body.contains(sentinel),
                "{sentinel} reached the response: {body}"
            );
        }
    }
}

/// The research app with `steward`'s sentinel dataset committed under
/// `CONNECTOR`, wired like `common::research_app` (k = 5, budget 100).
async fn research_app(steward: TenantId) -> Router {
    let signer = Arc::new(platform_enclave::simulated_token::TokenSigner::generate(
        "urn:devstack:sim",
        platform_enclave::simulated_token::SimulatedClaims::default(),
    ));
    let connector = ConnectorSlug::new(CONNECTOR).expect("slug");
    let mut stack = DevResearchStack::new();
    stack
        .commit_snapshot(
            steward,
            TenantKeypair::generate(platform_crypto::EnvelopeSuite::CURRENT),
            &connector,
            "rows",
            &sentinel_parquet(),
        )
        .await
        .expect("commit");
    let vault = stack.vault();
    let settings = EngineSettings {
        zk: ZkMode::Disabled, // research mode forces ZK on regardless
        max_concurrent_queries: 4,
        limits: QueryLimits::default(),
    };
    let research = Arc::new(ResearchService::new(
        ResearchStores::in_memory(),
        vault.clone(),
        5,
        100,
    ));
    let service = stack.query_service_with_signer(settings, research.clone(), signer);
    build_app(AppState {
        research: Some(research),
        query: Some(Arc::new(service)),
        ..app_state(SECRET, vault)
    })
}

/// One `label` column whose last five cells are `CELL_SENTINEL`, so casting
/// the column to an integer fails on them, and grouping by it releases only
/// their cohort (k = 5).
fn sentinel_parquet() -> Vec<u8> {
    let field = Field::new("label", DataType::Utf8, false);
    let schema = Arc::new(Schema::new(vec![field]));
    let labels = StringArray::from_iter_values(
        ["1", "2", "3", "4", "5"]
            .into_iter()
            .chain([CELL_SENTINEL; 5]),
    );
    let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(labels)]).expect("batch");
    let mut buf = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut buf, schema, None).expect("writer");
    writer.write(&batch).expect("write");
    writer.close().expect("close");
    buf
}

/// Everything the subscriber writes, kept for the assertions.
#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn contents(&self) -> String {
        let bytes = self.0.lock().expect("buffer lock").clone();
        String::from_utf8(bytes).expect("log output is UTF-8")
    }
}

impl std::io::Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut buffer = self.0.lock().expect("buffer lock");
        buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
