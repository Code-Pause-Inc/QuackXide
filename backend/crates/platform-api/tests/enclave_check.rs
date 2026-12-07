//! `enclave-check` against a running simulated enclave: `verify` runs ADR
//! 0010's checks on the live evidence bundle, fetching the key set itself,
//! and `seal-query` prints a sealed request the enclave runs. A failed check
//! names itself, and nothing is sealed after one. `open-result` checks a
//! sealed result as the browser does and prints it only when every check
//! passes.
mod common;

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use platform_api::checker;
use platform_api::key_release::sim_attestation_router;
use platform_core::TenantId;
use platform_crypto::{EnvelopeSuite, TenantKeypair};
use platform_enclave::fresh_nonce;
use platform_enclave::simulated_token::TokenSigner;
use tokio::net::TcpListener;

use common::post;

const SECRET: &str = "enclave-check-itest-secret";
const ISSUER: &str = "urn:devstack:sim";

async fn serve(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    base
}

/// The enclave's API and the simulator's key set, each on its own port.
struct Deployment {
    app: Router,
    api: String,
    jwks_url: String,
    steward: TenantId,
}

async fn deployment() -> Deployment {
    let steward = TenantId::generate();
    let (app, signer): (Router, Arc<TokenSigner>) =
        common::sealed_research_stack(SECRET, steward).await;
    let api = serve(app.clone()).await;
    let jwks_url = format!("{}/jwks", serve(sim_attestation_router(signer)).await);
    Deployment {
        app,
        api,
        jwks_url,
        steward,
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

async fn run(list: &[&str]) -> Result<String, String> {
    checker::run(&args(list), &reqwest::Client::new()).await
}

#[tokio::test]
async fn verify_passes_on_the_simulated_stack() {
    let d = deployment().await;
    let out = run(&[
        "verify",
        "--api",
        &d.api,
        "--issuer",
        ISSUER,
        "--jwks-url",
        &d.jwks_url,
    ])
    .await
    .expect("verifies");
    assert!(out.starts_with("ok key_id="), "{out}");
    assert!(
        out.contains("not checked: TLS key binding (needs P67)"),
        "{out}"
    );
}

#[tokio::test]
async fn an_unreachable_key_set_fails() {
    let d = deployment().await;
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = format!("http://{}/jwks", closed.local_addr().unwrap());
    drop(closed);
    let err = run(&[
        "verify",
        "--api",
        &d.api,
        "--issuer",
        ISSUER,
        "--jwks-url",
        &dead,
    ])
    .await
    .expect_err("no key set");
    assert!(err.contains("key set"), "{err}");
}

#[tokio::test]
async fn an_image_not_allowed_fails_check_3() {
    let d = deployment().await;
    let other = format!("sha256:{}", "0".repeat(64));
    let err = run(&[
        "verify",
        "--api",
        &d.api,
        "--issuer",
        ISSUER,
        "--jwks-url",
        &d.jwks_url,
        "--image-digest",
        &other,
    ])
    .await
    .expect_err("refused");
    assert!(err.starts_with("check 3"), "{err}");
}

/// `seal-query`'s output is a body the enclave runs, as the browser's would be.
#[tokio::test]
async fn seal_query_output_runs() {
    let d = deployment().await;
    let researcher = TenantId::generate();
    let (status, grant) = post(
        &d.app,
        "/api/v1/grants",
        &common::token_for(SECRET, d.steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id");
    // The researcher's enrolled key: the enclave seals only to it.
    let key = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
    let token = common::token_for(SECRET, researcher);
    assert_eq!(
        common::enroll_key(&d.app, &token, &key).await,
        StatusCode::NO_CONTENT
    );
    let recipient = B64URL.encode(key.to_raw());
    let nonce = B64URL.encode([5u8; 32]);
    let body = run(&[
        "seal-query",
        "--api",
        &d.api,
        "--issuer",
        ISSUER,
        "--jwks-url",
        &d.jwks_url,
        "--researcher",
        &researcher.to_string(),
        "--grant",
        grant_id,
        "--steward",
        &d.steward.to_string(),
        "--connector",
        "health",
        "--recipient-key",
        &recipient,
        "--nonce",
        &nonce,
        "--sql",
        "SELECT condition, COUNT(*) AS n FROM health GROUP BY condition",
    ])
    .await
    .expect("sealed");
    let (status, result) = post(&d.app, "/api/v1/research/query", &token, &body).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert!(result["sealed_result"].is_string(), "{result}");
}

#[tokio::test]
async fn seal_query_seals_nothing_after_a_failed_check() {
    let d = deployment().await;
    let other = format!("sha256:{}", "0".repeat(64));
    let recipient = B64URL.encode(
        TenantKeypair::generate(EnvelopeSuite::Hpk2)
            .public_key()
            .to_raw(),
    );
    let nonce = B64URL.encode([5u8; 32]);
    let err = run(&[
        "seal-query",
        "--api",
        &d.api,
        "--issuer",
        ISSUER,
        "--jwks-url",
        &d.jwks_url,
        "--image-digest",
        &other,
        "--researcher",
        &TenantId::generate().to_string(),
        "--grant",
        "g",
        "--steward",
        &d.steward.to_string(),
        "--connector",
        "health",
        "--recipient-key",
        &recipient,
        "--nonce",
        &nonce,
        "--sql",
        "SELECT 1",
    ])
    .await
    .expect_err("refused");
    assert!(err.starts_with("check 3"), "{err}");
}

const OPEN_SQL: &str = "SELECT condition, COUNT(*) AS n FROM health GROUP BY condition";

/// A sealed result from the deployment for `researcher`, the private key it
/// opens with, and the flags naming its request.
async fn sealed_result(d: &Deployment) -> (String, String, Vec<String>) {
    let researcher = TenantId::generate();
    let (status, grant) = post(
        &d.app,
        "/api/v1/grants",
        &common::token_for(SECRET, d.steward),
        &format!(r#"{{"researcher_tenant":"{researcher}","connector":"health"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "grant: {grant}");
    let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
    let sealer = common::Sealer::new(&d.app, SECRET, researcher, d.steward).await;
    let nonce = fresh_nonce();
    let (status, response) = post(
        &d.app,
        "/api/v1/research/query",
        &common::token_for(SECRET, researcher),
        &sealer.body(&grant_id, &nonce, OPEN_SQL),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let key = B64URL.encode(sealer.keypair().to_private_key_bytes().expose());
    let flags = args(&[
        "--api",
        &d.api,
        "--issuer",
        ISSUER,
        "--jwks-url",
        &d.jwks_url,
        "--researcher",
        &researcher.to_string(),
        "--grant",
        &grant_id,
        "--nonce",
        &B64URL.encode(nonce),
        "--sql",
        OPEN_SQL,
    ]);
    (response.to_string(), key, flags)
}

async fn open(flags: &[String], response: &str, key: &str) -> Result<String, String> {
    checker::open_result(flags, response, key, &reqwest::Client::new()).await
}

#[tokio::test]
async fn open_result_opens_a_sealed_result() {
    let d = deployment().await;
    let (response, key, flags) = sealed_result(&d).await;
    let opened: serde_json::Value =
        serde_json::from_str(&open(&flags, &response, &key).await.expect("opens")).expect("json");
    assert_eq!(opened["rows"][0]["condition"], "flu");
    assert!(opened["budget_remaining"].is_u64(), "{opened}");
}

/// Each tampering fails at its own step, and no refusal prints any of the
/// result.
#[tokio::test]
async fn open_result_refuses_each_tampering() {
    let d = deployment().await;
    let (response, key, flags) = sealed_result(&d).await;
    let edited = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value: serde_json::Value = serde_json::from_str(&response).expect("json");
        edit(&mut value);
        value.to_string()
    };
    let flipped = edited(&|v| {
        let mut frame = B64URL
            .decode(v["sealed_result"].as_str().expect("frame"))
            .expect("b64");
        *frame.last_mut().expect("byte") ^= 1;
        v["sealed_result"] = serde_json::json!(B64URL.encode(frame));
    });
    let mut other_nonce = flags.clone();
    let at = other_nonce
        .iter()
        .position(|f| f == "--nonce")
        .expect("--nonce flag")
        + 1;
    other_nonce[at] = B64URL.encode(fresh_nonce());
    let other_key = B64URL.encode(
        TenantKeypair::generate(EnvelopeSuite::Hpk2)
            .to_private_key_bytes()
            .expose(),
    );
    let cases: [(&[String], String, &str, &str); 5] = [
        (&flags, flipped, &key, "signature:"),
        (&other_nonce, response.clone(), &key, "signature:"),
        (
            &flags,
            edited(&|v| v["key_id"] = serde_json::json!(B64URL.encode([0u8; 32]))),
            &key,
            "response: key id",
        ),
        (&flags, response.clone(), &other_key, "open:"),
        (
            &flags,
            edited(&|v| v["version"] = serde_json::json!(2)),
            &key,
            "response: version",
        ),
    ];
    for (case_flags, case_response, case_key, step) in cases {
        let err = open(case_flags, &case_response, case_key)
            .await
            .expect_err(step);
        assert!(err.starts_with(step), "{step}: {err}");
        assert!(!err.contains("flu") && !err.contains("rows"), "{err}");
    }
}
