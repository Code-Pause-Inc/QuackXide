//! [`TenantRegistry`] checks.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, TimeZone, Utc};
use platform_core::TenantId;

use super::{RACERS, fresh_id, race, require_multi_thread};
use crate::{StatusOutcome, TenancyError, TenantRecord, TenantRegistry, TenantStatus};

/// The [`TenantRegistry`] checks, for a registry that seeds each new tenant
/// with the connectors `seeded`.
pub async fn tenant_registry_conformance(registry: Arc<dyn TenantRegistry>, seeded: &[&str]) {
    require_multi_thread("tenant registry");
    a_new_tenant_is_active_with_its_connectors_disabled(&*registry, seeded).await;
    provision_is_idempotent_and_returns_the_record_unchanged(&*registry).await;
    concurrent_provisions_of_one_subscription_make_one_tenant(&registry).await;
    lookups_find_the_record_and_unknown_ids_find_nothing(&*registry).await;
    set_status_applies_only_events_newer_than_the_last_change(&*registry).await;
    a_cancel_applies_late_and_nothing_changes_it_after(&*registry).await;
    set_status_of_an_unknown_subscription_is_none(&*registry).await;
    set_connector_toggles_one_connector(&*registry, seeded).await;
    set_connector_of_an_unknown_tenant_is_not_found(&*registry).await;
}

fn subscription() -> String {
    format!("sub_{}", fresh_id())
}

fn at(day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 8, day, 0, 0, 0).unwrap()
}

/// What `set_status` did, and the status it left.
fn outcome(result: Option<StatusOutcome>) -> (&'static str, TenantStatus) {
    match result.expect("a known subscription") {
        StatusOutcome::Applied(r) => ("applied", r.status),
        StatusOutcome::Stale(r) => ("stale", r.status),
        StatusOutcome::Canceled(r) => ("canceled", r.status),
    }
}

/// The listed tenants of `subscription`.
async fn listed(registry: &dyn TenantRegistry, subscription: &str) -> Vec<TenantRecord> {
    registry
        .list()
        .await
        .expect("list")
        .into_iter()
        .filter(|r| r.subscription_id == subscription)
        .collect()
}

async fn a_new_tenant_is_active_with_its_connectors_disabled(
    registry: &dyn TenantRegistry,
    seeded: &[&str],
) {
    let sub = subscription();
    let record = registry
        .provision(&sub, "cus_1", "pro")
        .await
        .expect("provision");
    assert_eq!(
        record.status,
        TenantStatus::Active,
        "a new tenant is active"
    );
    assert_eq!(record.status_changed_at, None);
    assert_eq!(
        (
            record.subscription_id.as_str(),
            record.customer_id.as_str(),
            record.plan.as_str()
        ),
        (sub.as_str(), "cus_1", "pro")
    );
    let disabled: HashMap<String, bool> = seeded.iter().map(|s| ((*s).to_owned(), false)).collect();
    assert_eq!(
        record.connectors, disabled,
        "a new tenant has the seeded connectors, each disabled"
    );
}

async fn provision_is_idempotent_and_returns_the_record_unchanged(registry: &dyn TenantRegistry) {
    let sub = subscription();
    let first = registry
        .provision(&sub, "cus_2", "pro")
        .await
        .expect("provision");
    // A webhook retry, even one naming other details, changes nothing.
    let again = registry
        .provision(&sub, "cus_other", "enterprise")
        .await
        .expect("provision again");
    assert_eq!(
        again, first,
        "a repeated provision returns the record unchanged"
    );
    assert_eq!(
        listed(registry, &sub).await,
        vec![first.clone()],
        "one tenant"
    );

    let suspended = registry
        .set_status(&sub, TenantStatus::Suspended, at(1))
        .await
        .expect("suspend");
    assert_eq!(outcome(suspended), ("applied", TenantStatus::Suspended));
    let after = registry
        .provision(&sub, "cus_2", "pro")
        .await
        .expect("provision after suspending");
    assert_eq!(after.tenant_id, first.tenant_id);
    assert_eq!(
        after.status,
        TenantStatus::Suspended,
        "provision never reactivates"
    );
}

async fn concurrent_provisions_of_one_subscription_make_one_tenant(
    registry: &Arc<dyn TenantRegistry>,
) {
    let sub = subscription();
    let results = race(RACERS, |_| {
        let registry = Arc::clone(registry);
        let sub = sub.clone();
        async move { registry.provision(&sub, "cus_3", "pro").await }
    })
    .await;
    let tenants: HashSet<TenantId> = results
        .into_iter()
        .map(|r| r.expect("racing provision").tenant_id)
        .collect();
    assert_eq!(
        tenants.len(),
        1,
        "every racing provision returns one tenant"
    );
    assert_eq!(
        listed(&**registry, &sub).await.len(),
        1,
        "one tenant is listed"
    );
}

async fn lookups_find_the_record_and_unknown_ids_find_nothing(registry: &dyn TenantRegistry) {
    let sub = subscription();
    let record = registry
        .provision(&sub, "cus_4", "pro")
        .await
        .expect("provision");
    assert_eq!(
        registry.get(record.tenant_id).await.expect("get"),
        Some(record.clone())
    );
    assert_eq!(
        registry.get_by_subscription(&sub).await.expect("get"),
        Some(record.clone())
    );
    assert_eq!(listed(registry, &sub).await, vec![record]);
    assert_eq!(registry.get(TenantId::generate()).await.expect("get"), None);
    assert_eq!(
        registry
            .get_by_subscription(&subscription())
            .await
            .expect("get"),
        None
    );
}

async fn set_status_applies_only_events_newer_than_the_last_change(registry: &dyn TenantRegistry) {
    use TenantStatus::{Active, Suspended};
    let sub = subscription();
    let record = registry
        .provision(&sub, "cus_5", "pro")
        .await
        .expect("provision");
    let set = |status, day| registry.set_status(&sub, status, at(day));

    assert_eq!(
        outcome(set(Suspended, 2).await.unwrap()),
        ("applied", Suspended)
    );
    // Older, and a tie, cannot resume; a tie may still suspend. A stale
    // event asking for the current status is still stale.
    assert_eq!(outcome(set(Active, 1).await.unwrap()), ("stale", Suspended));
    assert_eq!(outcome(set(Active, 2).await.unwrap()), ("stale", Suspended));
    assert_eq!(
        outcome(set(Suspended, 1).await.unwrap()),
        ("stale", Suspended)
    );
    assert_eq!(outcome(set(Active, 3).await.unwrap()), ("applied", Active));
    assert_eq!(outcome(set(Suspended, 2).await.unwrap()), ("stale", Active));
    assert_eq!(
        outcome(set(Suspended, 3).await.unwrap()),
        ("applied", Suspended)
    );

    let stored = registry
        .get(record.tenant_id)
        .await
        .expect("get")
        .expect("record");
    assert_eq!(
        (stored.status, stored.status_changed_at),
        (Suspended, Some(at(3))),
        "the last applied change is stored"
    );
}

async fn a_cancel_applies_late_and_nothing_changes_it_after(registry: &dyn TenantRegistry) {
    use TenantStatus::{Active, Canceled, Suspended};
    let sub = subscription();
    registry
        .provision(&sub, "cus_6", "pro")
        .await
        .expect("provision");
    let set = |status, day| registry.set_status(&sub, status, at(day));

    assert_eq!(outcome(set(Active, 3).await.unwrap()), ("applied", Active));
    assert_eq!(
        outcome(set(Canceled, 2).await.unwrap()),
        ("applied", Canceled),
        "a cancel applies whatever its time"
    );
    for status in [Active, Suspended, Canceled] {
        assert_eq!(
            outcome(set(status, 4).await.unwrap()),
            ("canceled", Canceled),
            "nothing changes a canceled tenant"
        );
    }
    let again = registry
        .provision(&sub, "cus_6", "pro")
        .await
        .expect("provision");
    assert_eq!(again.status, Canceled, "provision never reactivates");
}

async fn set_status_of_an_unknown_subscription_is_none(registry: &dyn TenantRegistry) {
    let unknown = registry
        .set_status(&subscription(), TenantStatus::Suspended, at(1))
        .await
        .expect("set status");
    assert!(unknown.is_none(), "an unknown subscription matches nothing");
}

async fn set_connector_toggles_one_connector(registry: &dyn TenantRegistry, seeded: &[&str]) {
    let record = registry
        .provision(&subscription(), "cus_7", "pro")
        .await
        .expect("provision");
    let Some((connector, others)) = seeded.split_first() else {
        panic!("run the tenant registry checks on a registry that seeds a connector");
    };
    let toggled = registry
        .set_connector(record.tenant_id, connector, true)
        .await
        .expect("toggle");
    assert_eq!(toggled.connectors.get(*connector), Some(&true));
    for other in others {
        assert_eq!(
            toggled.connectors.get(*other),
            Some(&false),
            "only {connector} changed"
        );
    }
    assert_eq!(
        registry.get(record.tenant_id).await.expect("get"),
        Some(toggled.clone()),
        "the toggle is stored"
    );
    let back = registry
        .set_connector(record.tenant_id, connector, false)
        .await
        .expect("toggle back");
    assert_eq!(back.connectors.get(*connector), Some(&false));
}

async fn set_connector_of_an_unknown_tenant_is_not_found(registry: &dyn TenantRegistry) {
    let refused = registry
        .set_connector(TenantId::generate(), "quickbooks", true)
        .await;
    assert!(
        matches!(refused, Err(TenancyError::NotFound)),
        "an unknown tenant is not found, not {refused:?}"
    );
}
