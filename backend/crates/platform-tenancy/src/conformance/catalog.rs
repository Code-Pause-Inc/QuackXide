//! [`CatalogRegistry`] checks.

use std::collections::HashSet;
use std::sync::Arc;

use platform_core::{ColumnType, TenantId};

use super::{RACERS, fresh_id, race, require_multi_thread};
use crate::{
    AccessRequest, CatalogError, CatalogRegistry, DataDictionary, DatasetListing, DictionaryColumn,
    ListingDetails, RequestStatus, Resolution,
};

/// The [`CatalogRegistry`] checks.
pub async fn catalog_registry_conformance(catalog: Arc<dyn CatalogRegistry>) {
    require_multi_thread("catalog registry");
    publish_is_an_upsert_per_steward_and_dataset(&*catalog).await;
    a_re_publish_replaces_the_details_and_the_data_dictionary(&*catalog).await;
    concurrent_publishes_of_one_dataset_make_one_listing(&catalog).await;
    only_the_steward_unpublishes_and_others_learn_nothing(&*catalog).await;
    an_unknown_or_unpublished_listing_takes_no_request(&*catalog).await;
    a_steward_cannot_request_its_own_dataset(&*catalog).await;
    a_pending_request_is_returned_unchanged_until_resolved(&*catalog).await;
    concurrent_requests_by_one_researcher_make_one_request(&catalog).await;
    only_the_steward_resolves_and_others_learn_nothing(&*catalog).await;
    a_denial_is_terminal(&*catalog).await;
    an_approval_records_its_budget_and_generation(&*catalog).await;
    get_request_finds_a_request_in_any_status(&*catalog).await;
    a_request_on_a_withdrawn_listing_can_be_denied_not_approved(&*catalog).await;
    requests_are_visible_to_their_two_parties_only(&*catalog).await;
}

/// An approval at revocation generation 0, with the listing's budget
/// unless `budget_override` names one.
fn approve(budget_override: Option<u64>) -> Resolution {
    Resolution::Approve {
        budget_override,
        revocation_generation: 0,
    }
}

/// Approving and denying, for the checks that try both.
fn both_resolutions() -> [Resolution; 2] {
    [approve(None), Resolution::Deny]
}

fn details(title: &str) -> ListingDetails {
    ListingDetails {
        title: title.to_owned(),
        description: "de-identified cohort extracts".to_owned(),
        license_fee_cents: 120_000,
        compute_rate_cents: 40,
        grant_budget: 25,
        data_dictionary: DataDictionary::default(),
    }
}

fn column(name: &str, column_type: ColumnType, description: &str) -> DictionaryColumn {
    DictionaryColumn {
        name: name.to_owned(),
        column_type,
        description: description.to_owned(),
    }
}

/// `steward`'s listing of `health`, published.
async fn published(catalog: &dyn CatalogRegistry, steward: TenantId) -> DatasetListing {
    catalog
        .publish(steward, "health", details("Cohorts"))
        .await
        .expect("publish")
}

/// The published listings of `steward`.
async fn listed(catalog: &dyn CatalogRegistry, steward: TenantId) -> Vec<DatasetListing> {
    catalog
        .list_published()
        .await
        .expect("list")
        .into_iter()
        .filter(|l| l.steward_tenant == steward)
        .collect()
}

async fn requests_of(catalog: &dyn CatalogRegistry, tenant: TenantId) -> Vec<AccessRequest> {
    catalog.list_requests_for(tenant).await.expect("list")
}

async fn request(
    catalog: &dyn CatalogRegistry,
    listing: &DatasetListing,
    researcher: TenantId,
    note: &str,
) -> AccessRequest {
    catalog
        .request_access(&listing.listing_id, researcher, note)
        .await
        .expect("request")
}

async fn publish_is_an_upsert_per_steward_and_dataset(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let first = catalog
        .publish(steward, "health", details("Cohorts v1"))
        .await
        .expect("publish");
    assert!(first.published);
    assert_eq!(
        (first.steward_tenant, first.connector.as_str()),
        (steward, "health")
    );
    let second = catalog
        .publish(steward, "health", details("Cohorts v2"))
        .await
        .expect("re-publish");
    assert_eq!(
        second.listing_id, first.listing_id,
        "the listing id is stable"
    );
    assert_eq!(second.title, "Cohorts v2");
    assert_eq!(listed(catalog, steward).await, vec![second.clone()]);

    // Another dataset of the steward's, and another steward's dataset of the
    // same slug, are listings of their own.
    let other_dataset = catalog
        .publish(steward, "odoo", details("Ledgers"))
        .await
        .expect("publish another dataset");
    let other_steward = TenantId::generate();
    let theirs = catalog
        .publish(other_steward, "health", details("Other cohorts"))
        .await
        .expect("publish another steward's");
    let ids: HashSet<&str> = [&second, &other_dataset, &theirs]
        .into_iter()
        .map(|l| l.listing_id.as_str())
        .collect();
    assert_eq!(ids.len(), 3, "one listing per steward and dataset");
    assert_eq!(
        catalog.get_listing(&second.listing_id).await.expect("get"),
        Some(second)
    );
    assert_eq!(catalog.get_listing(&fresh_id()).await.expect("get"), None);
}

async fn a_re_publish_replaces_the_details_and_the_data_dictionary(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let dictionary = DataDictionary {
        table: "\"crm-2\"".to_owned(),
        columns: vec![
            column("condition", ColumnType::String, "diagnosis group"),
            column("age", ColumnType::Int64, ""),
        ],
    };
    let first = catalog
        .publish(
            steward,
            "crm-2",
            ListingDetails {
                data_dictionary: dictionary.clone(),
                ..details("Cohorts")
            },
        )
        .await
        .expect("publish");
    assert_eq!(first.data_dictionary, dictionary);
    assert_eq!(
        listed(catalog, steward).await[0].data_dictionary,
        dictionary
    );

    catalog
        .unpublish(steward, &first.listing_id)
        .await
        .expect("unpublish")
        .expect("the steward's listing");
    let fewer = DataDictionary {
        columns: vec![column("age", ColumnType::Int64, "years")],
        ..dictionary
    };
    let replaced = ListingDetails {
        title: "Cohorts, revised".to_owned(),
        description: "revised extracts".to_owned(),
        license_fee_cents: 1,
        compute_rate_cents: 2,
        grant_budget: 3,
        data_dictionary: fewer.clone(),
    };
    let second = catalog
        .publish(steward, "crm-2", replaced)
        .await
        .expect("re-publish");
    assert_eq!(second.listing_id, first.listing_id);
    assert!(
        second.published,
        "a re-publish publishes a withdrawn listing"
    );
    assert_eq!(
        (
            second.title.as_str(),
            second.description.as_str(),
            second.license_fee_cents,
            second.compute_rate_cents,
            second.grant_budget
        ),
        ("Cohorts, revised", "revised extracts", 1, 2, 3),
        "every detail is replaced"
    );
    assert_eq!(second.data_dictionary, fewer, "the columns are replaced");
    assert_eq!(
        catalog.get_listing(&first.listing_id).await.expect("get"),
        Some(second)
    );
}

async fn concurrent_publishes_of_one_dataset_make_one_listing(catalog: &Arc<dyn CatalogRegistry>) {
    let steward = TenantId::generate();
    let results = race(RACERS, |i| {
        let catalog = Arc::clone(catalog);
        async move {
            catalog
                .publish(steward, "health", details(&format!("Cohorts {i}")))
                .await
        }
    })
    .await;
    let ids: HashSet<String> = results
        .into_iter()
        .map(|l| l.expect("racing publish").listing_id)
        .collect();
    assert_eq!(ids.len(), 1, "every racing publish returns one listing");
    let listings = listed(&**catalog, steward).await;
    assert_eq!(listings.len(), 1, "one listing is published");
    assert!(
        listings[0].title.starts_with("Cohorts "),
        "the listing holds one racer's details"
    );
}

async fn only_the_steward_unpublishes_and_others_learn_nothing(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;

    // Another tenant, and any id that names no listing: the same `None`.
    for (who, id) in [
        (researcher, listing.listing_id.clone()),
        (steward, fresh_id()),
        (steward, "not-a-listing-id".to_owned()),
    ] {
        assert_eq!(
            catalog.unpublish(who, &id).await.expect("unpublish"),
            None,
            "not yours and unknown look the same"
        );
    }
    assert_eq!(
        listed(catalog, steward).await,
        vec![listing.clone()],
        "the listing is still published and unchanged"
    );

    let withdrawn = catalog
        .unpublish(steward, &listing.listing_id)
        .await
        .expect("unpublish")
        .expect("the steward's listing");
    assert!(!withdrawn.published);
    assert!(listed(catalog, steward).await.is_empty(), "withdrawn");
    assert_eq!(
        catalog.get_listing(&listing.listing_id).await.expect("get"),
        Some(withdrawn),
        "a withdrawn listing can still be looked up"
    );
}

async fn an_unknown_or_unpublished_listing_takes_no_request(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;
    catalog
        .unpublish(steward, &listing.listing_id)
        .await
        .expect("unpublish")
        .expect("the steward's listing");

    for id in [listing.listing_id.clone(), fresh_id()] {
        let refused = catalog.request_access(&id, researcher, "").await;
        assert!(
            matches!(refused, Err(CatalogError::NotFound)),
            "unknown and unpublished are both not found, not {refused:?}"
        );
    }
    assert!(requests_of(catalog, researcher).await.is_empty());
}

async fn a_steward_cannot_request_its_own_dataset(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let listing = published(catalog, steward).await;
    let refused = catalog
        .request_access(&listing.listing_id, steward, "")
        .await;
    assert!(
        matches!(refused, Err(CatalogError::SelfRequest)),
        "a self-request is refused, not {refused:?}"
    );
    assert!(requests_of(catalog, steward).await.is_empty());
}

async fn a_pending_request_is_returned_unchanged_until_resolved(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;

    let pending = request(catalog, &listing, researcher, "IRB study 44-A").await;
    assert_eq!(pending.status, RequestStatus::Pending);
    assert_eq!(
        (
            pending.listing_id.as_str(),
            pending.steward_tenant,
            pending.researcher_tenant,
            pending.connector.as_str(),
            pending.note.as_str(),
            pending.approved_budget
        ),
        (
            listing.listing_id.as_str(),
            steward,
            researcher,
            "health",
            "IRB study 44-A",
            None
        )
    );
    let again = request(catalog, &listing, researcher, "a different note").await;
    assert_eq!(again, pending, "a pending request is returned unchanged");
    assert_eq!(
        requests_of(catalog, researcher).await,
        vec![pending.clone()]
    );

    let approved = catalog
        .resolve(steward, &pending.request_id, approve(None))
        .await
        .expect("approve")
        .expect("the steward's pending request");
    assert_eq!(approved.status, RequestStatus::Approved);
    // Resolved requests are never resolved again, either way; an approval
    // retry finds the Approved request in the steward's list.
    for resolution in both_resolutions() {
        assert_eq!(
            catalog
                .resolve(steward, &pending.request_id, resolution)
                .await
                .expect("resolve again"),
            None
        );
    }
    assert_eq!(requests_of(catalog, steward).await, vec![approved.clone()]);

    // Resolved history does not block a fresh request.
    let fresh = request(catalog, &listing, researcher, "follow-up").await;
    assert_ne!(fresh.request_id, pending.request_id);
    assert_eq!(fresh.status, RequestStatus::Pending);
    assert_eq!(fresh.note, "follow-up");
}

async fn concurrent_requests_by_one_researcher_make_one_request(
    catalog: &Arc<dyn CatalogRegistry>,
) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(&**catalog, steward).await;
    let results = race(RACERS, |i| {
        let catalog = Arc::clone(catalog);
        let listing_id = listing.listing_id.clone();
        async move {
            catalog
                .request_access(&listing_id, researcher, &format!("note {i}"))
                .await
        }
    })
    .await;
    let ids: HashSet<String> = results
        .into_iter()
        .map(|r| r.expect("racing request").request_id)
        .collect();
    assert_eq!(ids.len(), 1, "every racing request returns one request");
    let requests = requests_of(&**catalog, researcher).await;
    assert_eq!(requests.len(), 1, "one request is filed");
    assert_eq!(requests[0].status, RequestStatus::Pending);
}

async fn only_the_steward_resolves_and_others_learn_nothing(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;
    let pending = request(catalog, &listing, researcher, "").await;

    // The researcher, another tenant, and any id that names no request,
    // approving or denying: the same `None`, and the request stays Pending.
    for (who, id) in [
        (researcher, pending.request_id.clone()),
        (TenantId::generate(), pending.request_id.clone()),
        (steward, fresh_id()),
        (steward, "not-a-request-id".to_owned()),
    ] {
        for resolution in both_resolutions() {
            assert_eq!(
                catalog
                    .resolve(who, &id, resolution)
                    .await
                    .expect("resolve"),
                None,
                "not yours and unknown look the same"
            );
        }
    }
    assert_eq!(
        requests_of(catalog, steward).await,
        vec![pending],
        "the request is still pending and unchanged"
    );
}

async fn a_denial_is_terminal(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;
    let pending = request(catalog, &listing, researcher, "").await;

    let denied = catalog
        .resolve(steward, &pending.request_id, Resolution::Deny)
        .await
        .expect("deny")
        .expect("the steward's pending request");
    assert_eq!(denied.status, RequestStatus::Denied);
    assert_eq!(
        (denied.approved_budget, denied.approved_generation),
        (None, None),
        "a denial records no budget and no generation"
    );
    for resolution in both_resolutions() {
        assert_eq!(
            catalog
                .resolve(steward, &pending.request_id, resolution)
                .await
                .expect("resolve again"),
            None,
            "a denied request stays denied"
        );
    }
    assert_eq!(requests_of(catalog, researcher).await, vec![denied]);
}

async fn an_approval_records_its_budget_and_generation(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let listing = published(catalog, steward).await;

    // The steward's override wins over the listing's 25, and the
    // generation the decision saw is recorded with it.
    let first = request(catalog, &listing, TenantId::generate(), "").await;
    assert_eq!(
        first.approved_generation, None,
        "a pending request has none"
    );
    let approved = catalog
        .resolve(
            steward,
            &first.request_id,
            Resolution::Approve {
                budget_override: Some(10),
                revocation_generation: 3,
            },
        )
        .await
        .expect("approve")
        .expect("the steward's pending request");
    assert_eq!(
        (approved.approved_budget, approved.approved_generation),
        (Some(10), Some(3))
    );

    // Without an override, the listing's included budget is recorded.
    let second = request(catalog, &listing, TenantId::generate(), "").await;
    let approved = catalog
        .resolve(steward, &second.request_id, approve(None))
        .await
        .expect("approve")
        .expect("the steward's pending request");
    assert_eq!(
        (approved.approved_budget, approved.approved_generation),
        (Some(25), Some(0))
    );
    assert!(
        requests_of(catalog, steward)
            .await
            .iter()
            .any(|r| r == &approved),
        "the approval is stored with its budget"
    );
}

async fn a_request_on_a_withdrawn_listing_can_be_denied_not_approved(
    catalog: &dyn CatalogRegistry,
) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;
    let pending = request(catalog, &listing, researcher, "").await;
    catalog
        .unpublish(steward, &listing.listing_id)
        .await
        .expect("unpublish")
        .expect("the steward's listing");

    assert_eq!(
        catalog
            .resolve(steward, &pending.request_id, approve(None))
            .await
            .expect("approve"),
        None,
        "a withdrawn listing's request cannot be approved"
    );
    assert_eq!(
        requests_of(catalog, steward).await,
        vec![pending.clone()],
        "it stays pending"
    );
    let denied = catalog
        .resolve(steward, &pending.request_id, Resolution::Deny)
        .await
        .expect("deny")
        .expect("the steward's pending request");
    assert_eq!(denied.status, RequestStatus::Denied);
}

async fn get_request_finds_a_request_in_any_status(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;
    let pending = request(catalog, &listing, researcher, "a note").await;
    assert_eq!(
        catalog.get_request(&pending.request_id).await.expect("get"),
        Some(pending.clone())
    );
    let approved = catalog
        .resolve(steward, &pending.request_id, approve(Some(7)))
        .await
        .expect("approve")
        .expect("the steward's pending request");
    assert_eq!(
        catalog.get_request(&pending.request_id).await.expect("get"),
        Some(approved),
        "an approved request, with its budget and generation"
    );
    for id in [
        fresh_id(),
        "not-a-request-id".to_owned(),
        pending.request_id.to_uppercase(),
    ] {
        assert_eq!(
            catalog.get_request(&id).await.expect("get"),
            None,
            "{id} names no request"
        );
    }
}

async fn requests_are_visible_to_their_two_parties_only(catalog: &dyn CatalogRegistry) {
    let steward = TenantId::generate();
    let researcher = TenantId::generate();
    let listing = published(catalog, steward).await;
    let pending = request(catalog, &listing, researcher, "").await;

    assert_eq!(requests_of(catalog, steward).await, vec![pending.clone()]);
    assert_eq!(requests_of(catalog, researcher).await, vec![pending]);
    assert!(requests_of(catalog, TenantId::generate()).await.is_empty());
}
