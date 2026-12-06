//! The shared envelope vectors (`fixtures/envelope/hpk2.json`) against the
//! API: the enrollment keys the browser accepts and refuses are the ones the
//! enrollment route accepts and refuses, and the upload route refuses the
//! envelopes whose framing is broken. The keys are `HPK2` (X-Wing); the
//! classical one enrolls only in development, which still accepts `HPK1`.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use platform_api::build_app;
use platform_core::TenantId;
use platform_storage::ObjectStoreVault;
use platform_telemetry::capture::AuditCapture;

use common::{bearer, json_header, send};

const SECRET: &str = "integration-test-secret";

#[tokio::test]
async fn enrollment_vectors_are_accepted_or_refused_as_recorded() {
    let capture = AuditCapture::install();
    let denied = || {
        capture
            .events()
            .iter()
            .filter(|e| e.audit_kind == "crypto.key_enrollment" && e.outcome == "denied")
            .count()
    };
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../fixtures/envelope/hpk2.json"
    );
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json");
    let mut development = common::app_state(SECRET, Arc::new(ObjectStoreVault::new_in_memory()));
    development.config = Arc::new(common::development_config());
    let app = build_app(development);
    let production = build_app(common::app_state(
        SECRET,
        Arc::new(ObjectStoreVault::new_in_memory()),
    ));
    for case in vectors["enrollment"].as_array().expect("enrollment cases") {
        // Enrollment is create-once, so each case enrolls a fresh tenant.
        let token = common::token_for(SECRET, TenantId::generate());
        let body = serde_json::json!({ "hpke_public_key_b64": case["public_b64"] });
        let before = denied();
        let (status, _) = send(
            &app,
            "PUT",
            "/api/v1/drive/enrollment",
            &[bearer(&token), json_header()],
            body.to_string().into_bytes(),
        )
        .await;
        let error = case["error"].as_str();
        let accepted = error.is_none() || error == Some("envelope suite not accepted");
        let expected = if accepted {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(status, expected, "{}", case["name"]);
        // Every refused key is audited, whatever the reason.
        let refused = usize::from(!accepted);
        assert_eq!(denied() - before, refused, "audit: {}", case["name"]);

        let (status, _) = send(
            &production,
            "PUT",
            "/api/v1/drive/enrollment",
            &[bearer(&token), json_header()],
            body.to_string().into_bytes(),
        )
        .await;
        let expected = if error.is_none() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(status, expected, "production: {}", case["name"]);
        assert_eq!(
            denied() - before - refused,
            usize::from(error.is_some()),
            "production audit: {}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn badly_framed_envelope_vectors_are_refused_by_the_upload_route() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../fixtures/envelope/hpk2.json"
    );
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json");
    let app = build_app(common::app_state(
        SECRET,
        Arc::new(ObjectStoreVault::new_in_memory()),
    ));
    let steward = TenantId::generate();
    let token = common::token_for(SECRET, steward);
    let keypair = platform_crypto::TenantKeypair::generate(platform_crypto::EnvelopeSuite::Hpk2);

    // The relabelled frame's suite (`HPK1`) is not the upload's (`HPK2`), and
    // the truncated frame is too short for any suite.
    let framing = vectors["envelopes"]
        .as_array()
        .expect("envelope cases")
        .iter()
        .filter(|case| {
            ["wrong frame magic", "truncated frame"].contains(&case["name"].as_str().unwrap_or(""))
        })
        .collect::<Vec<_>>();
    assert_eq!(framing.len(), 2, "wrong frame magic and truncated frame");
    for case in framing {
        let envelope = B64
            .decode(case["envelope_b64"].as_str().expect("base64"))
            .expect("decode");
        // A well-formed upload whose object is the vector's envelope.
        let sealed = common::cohorts_upload(steward, &keypair.public_key(), "upload_cohorts", None);
        let header = u32::from_be_bytes(sealed.body[4..8].try_into().expect("4 bytes")) as usize;
        let at = 8 + header;
        let manifest =
            u32::from_be_bytes(sealed.body[at..at + 4].try_into().expect("4 bytes")) as usize;
        let mut body = sealed.body[..at + 4 + manifest].to_vec();
        body.extend_from_slice(&envelope);

        let (status, response) =
            common::put_upload(&app, Some(&token), "upload_cohorts", body).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}: {response}",
            case["name"]
        );
        assert_eq!(
            response["error"], "upload object is not a supported envelope frame",
            "{}",
            case["name"]
        );
    }
}
