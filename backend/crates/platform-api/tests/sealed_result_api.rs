//! The recipient check behind sealed research results (ADR 0010 "Recipient
//! key"): a recipient key that is not the enrolled one is refused, and so is
//! an enrollment record that does not verify. The sealed result itself is
//! tested through the route in `sealed_research_query.rs`.

mod common;

use axum::http::StatusCode;
use bytes::Bytes;
use platform_api::ApiError;
use platform_core::TenantId;
use platform_crypto::{EnvelopeSuite, TenantKeypair};
use platform_storage::TenantPaths;

use common::{enroll_key, sealed_result_app};

const SECRET: &str = "sealed-result-itest-secret";

fn token_for(tenant: TenantId) -> String {
    common::token_for(SECRET, tenant)
}

fn status_of(err: ApiError) -> StatusCode {
    use axum::response::IntoResponse as _;
    err.into_response().status()
}

#[tokio::test]
async fn a_recipient_key_substituted_in_the_enrollment_record_is_refused() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let (app, service, vault) = sealed_result_app(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::Hpk2),
    )
    .await;
    let browser = TenantKeypair::generate(EnvelopeSuite::Hpk2);
    let substitute = TenantKeypair::generate(EnvelopeSuite::Hpk2);

    // No enrolled key: nothing to match, so 403.
    let presented = browser.public_key();
    let refused = service.verify_recipient(researcher, &presented).await;
    assert_eq!(
        refused.map_err(status_of).err(),
        Some(StatusCode::FORBIDDEN)
    );

    // The researcher enrolls; then an operator overwrites the record with
    // its own key. The browser still presents its own key in the sealed
    // request, which no longer matches, so the query is refused before any
    // result exists.
    let token = token_for(researcher);
    assert_eq!(
        enroll_key(&app, &token, &browser.public_key()).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        service
            .verify_recipient(researcher, &presented)
            .await
            .is_ok()
    );
    common::write_enrollment(&*vault, researcher, &substitute.public_key()).await;
    let refused = service.verify_recipient(researcher, &presented).await;
    assert_eq!(
        refused.map_err(status_of).err(),
        Some(StatusCode::FORBIDDEN)
    );

    // The check is per researcher: the same key enrolled by another
    // researcher is theirs, and still not this researcher's.
    let other = TenantId::generate();
    assert_eq!(
        enroll_key(&app, &token_for(other), &browser.public_key()).await,
        StatusCode::NO_CONTENT
    );
    assert!(service.verify_recipient(other, &presented).await.is_ok());
    let refused = service.verify_recipient(researcher, &presented).await;
    assert_eq!(
        refused.map_err(status_of).err(),
        Some(StatusCode::FORBIDDEN)
    );
}

#[tokio::test]
async fn an_unreadable_enrollment_record_refuses_the_recipient_with_500() {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let (_app, service, vault) = sealed_result_app(
        SECRET,
        steward,
        TenantKeypair::generate(EnvelopeSuite::Hpk2),
    )
    .await;
    vault
        .put(
            &TenantPaths::tenant_enrollment(researcher),
            Bytes::from_static(b"not an enrollment record"),
        )
        .await
        .expect("put");
    let key = TenantKeypair::generate(EnvelopeSuite::Hpk2).public_key();
    let refused = service.verify_recipient(researcher, &key).await;
    assert_eq!(
        refused.map_err(status_of).err(),
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
}
