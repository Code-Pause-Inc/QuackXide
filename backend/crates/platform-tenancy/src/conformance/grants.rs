//! [`GrantRegistry`] checks.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, FixedOffset};
use platform_core::TenantId;

use super::{RACERS, fresh_id, race, require_multi_thread};
use crate::{DatasetGrant, GrantOutcome, GrantRegistry, Reactivation};

/// The [`GrantRegistry`] checks.
pub async fn grant_registry_conformance(registry: Arc<dyn GrantRegistry>) {
    require_multi_thread("grant registry");
    a_grant_covers_one_steward_researcher_and_dataset(&*registry).await;
    create_is_idempotent_and_a_re_grant_un_revokes(&*registry).await;
    create_unless_revoked_creates_once(&*registry).await;
    create_unless_revoked_never_un_revokes(&*registry).await;
    concurrent_creates_of_one_grant_make_one_grant(&registry).await;
    only_the_steward_revokes_and_others_learn_nothing(&*registry).await;
    a_revoke_records_its_time_and_a_re_grant_keeps_it(&*registry).await;
    revoking_a_revoked_grant_records_the_later_time(&*registry).await;
    every_revoke_raises_the_revocation_generation(&*registry).await;
    reactivate_if_re_activates_only_at_the_expected_generation(&*registry).await;
    only_the_steward_re_activates_and_others_learn_nothing(&*registry).await;
    racing_re_activations_at_one_generation_re_activate_once(&registry).await;
    racing_revokes_each_raise_the_generation_once(&registry).await;
    revoke_all_revokes_every_grant_on_the_dataset_and_nothing_else(&*registry).await;
    revoke_all_is_never_undone_by_a_racing_re_activation(&registry).await;
    find_and_get_return_a_grant_in_any_state(&*registry).await;
    list_for_shows_both_parties_and_no_one_else(&*registry).await;
}

/// A steward and a researcher new to the registry.
fn parties() -> (TenantId, TenantId) {
    (TenantId::generate(), TenantId::generate())
}

fn time(iso: Option<&str>) -> DateTime<FixedOffset> {
    let iso = iso.expect("a revoke records its time");
    DateTime::parse_from_rfc3339(iso).expect("an RFC 3339 time")
}

async fn listed(registry: &dyn GrantRegistry, tenant: TenantId) -> Vec<DatasetGrant> {
    registry.list_for(tenant).await.expect("list")
}

async fn a_grant_covers_one_steward_researcher_and_dataset(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    assert_eq!(
        (grant.steward_tenant, grant.researcher_tenant),
        (steward, researcher)
    );
    assert_eq!(grant.connector, "health");
    assert!(!grant.revoked, "a new grant is active");
    assert_eq!(grant.revoked_at_iso, None);
    assert_eq!(grant.revocation_generation, 0, "never revoked");

    let find = |researcher, steward, dataset| registry.find_active(researcher, steward, dataset);
    assert_eq!(
        find(researcher, steward, "health").await.expect("find"),
        Some(grant.clone())
    );
    // The steward is not thereby a researcher; nor does the grant cover
    // another dataset, another steward's dataset of the same slug, or
    // another researcher.
    for (who, whose, dataset) in [
        (steward, researcher, "health"),
        (researcher, steward, "odoo"),
        (researcher, TenantId::generate(), "health"),
        (TenantId::generate(), steward, "health"),
    ] {
        assert_eq!(
            find(who, whose, dataset).await.expect("find"),
            None,
            "a grant covers only its own steward, researcher and dataset"
        );
    }

    registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    assert_eq!(
        find(researcher, steward, "health").await.expect("find"),
        None,
        "a revoked grant is not active"
    );
}

async fn create_is_idempotent_and_a_re_grant_un_revokes(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let first = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let again = registry
        .create(steward, researcher, "health")
        .await
        .expect("create again");
    assert_eq!(
        again, first,
        "creating an active grant returns it unchanged"
    );

    registry
        .revoke(steward, &first.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    let regranted = registry
        .create(steward, researcher, "health")
        .await
        .expect("re-grant");
    assert_eq!(regranted.grant_id, first.grant_id, "the same grant");
    assert!(!regranted.revoked, "a re-grant un-revokes");
    assert_eq!(
        registry
            .find_active(researcher, steward, "health")
            .await
            .expect("find")
            .map(|g| g.grant_id),
        Some(first.grant_id)
    );
    assert_eq!(listed(registry, steward).await.len(), 1, "no second grant");
}

async fn create_unless_revoked_creates_once(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let GrantOutcome::Active(first) = registry
        .create_unless_revoked(steward, researcher, "health")
        .await
        .expect("create")
    else {
        panic!("no grant existed, so none can be revoked");
    };
    assert!(!first.revoked);
    assert_eq!(
        registry
            .find_active(researcher, steward, "health")
            .await
            .expect("find"),
        Some(first.clone())
    );

    let GrantOutcome::Active(again) = registry
        .create_unless_revoked(steward, researcher, "health")
        .await
        .expect("create again")
    else {
        panic!("an active grant was reported revoked");
    };
    assert_eq!(again, first, "an active grant comes back unchanged");
    assert_eq!(listed(registry, steward).await.len(), 1, "nothing is added");
}

async fn create_unless_revoked_never_un_revokes(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let revoked = registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");

    let GrantOutcome::Revoked(found) = registry
        .create_unless_revoked(steward, researcher, "health")
        .await
        .expect("create unless revoked")
    else {
        panic!("a revoked grant was re-activated");
    };
    assert_eq!(found, revoked, "the revoked grant comes back unchanged");
    assert_eq!(
        registry
            .find_active(researcher, steward, "health")
            .await
            .expect("find"),
        None
    );
    assert_eq!(
        listed(registry, steward).await.len(),
        1,
        "no fresh grant beside the revoked one"
    );

    // An explicit re-grant still re-activates the same grant.
    let regranted = registry
        .create(steward, researcher, "health")
        .await
        .expect("re-grant");
    assert_eq!(regranted.grant_id, grant.grant_id);
    assert!(!regranted.revoked);
}

async fn concurrent_creates_of_one_grant_make_one_grant(registry: &Arc<dyn GrantRegistry>) {
    let (steward, researcher) = parties();
    // Half create, half create_unless_revoked: both insert if absent.
    let created = race(RACERS, |i| {
        let registry = Arc::clone(registry);
        async move {
            if i % 2 == 0 {
                registry.create(steward, researcher, "health").await
            } else {
                match registry
                    .create_unless_revoked(steward, researcher, "health")
                    .await?
                {
                    GrantOutcome::Active(grant) => Ok(grant),
                    GrantOutcome::Revoked(grant) => panic!("never revoked: {grant:?}"),
                }
            }
        }
    })
    .await;
    let ids: HashSet<String> = created
        .into_iter()
        .map(|g| g.expect("racing create").grant_id)
        .collect();
    assert_eq!(ids.len(), 1, "every racing create returns one grant");
    let grant_id = ids.into_iter().next().expect("one id");
    assert_eq!(listed(&**registry, steward).await.len(), 1, "one grant");

    registry
        .revoke(steward, &grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    let checked = race(RACERS, |_| {
        let registry = Arc::clone(registry);
        async move {
            registry
                .create_unless_revoked(steward, researcher, "health")
                .await
        }
    })
    .await;
    for outcome in checked {
        match outcome.expect("racing check") {
            GrantOutcome::Revoked(grant) => assert_eq!(grant.grant_id, grant_id),
            GrantOutcome::Active(grant) => panic!("a racing check un-revoked {grant:?}"),
        }
    }
    assert_eq!(
        registry
            .find_active(researcher, steward, "health")
            .await
            .expect("find"),
        None,
        "the grant stays revoked"
    );
    assert_eq!(
        listed(&**registry, steward).await.len(),
        1,
        "still one grant"
    );
}

async fn only_the_steward_revokes_and_others_learn_nothing(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");

    // The grant's researcher, another tenant, and any id that names no
    // grant: the same `None`, and the grant is untouched.
    for (who, id) in [
        (researcher, grant.grant_id.clone()),
        (TenantId::generate(), grant.grant_id.clone()),
        (steward, fresh_id()),
        (steward, "not-a-grant-id".to_owned()),
    ] {
        assert_eq!(
            registry.revoke(who, &id).await.expect("revoke"),
            None,
            "not yours and unknown look the same"
        );
    }
    assert_eq!(
        registry
            .find_active(researcher, steward, "health")
            .await
            .expect("find"),
        Some(grant),
        "the grant is still active and unchanged"
    );
}

async fn a_revoke_records_its_time_and_a_re_grant_keeps_it(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let revoked = registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    assert!(revoked.revoked);
    let revoked_at = time(revoked.revoked_at_iso.as_deref());

    let regranted = registry
        .create(steward, researcher, "health")
        .await
        .expect("re-grant");
    assert!(!regranted.revoked);
    assert_eq!(
        time(regranted.revoked_at_iso.as_deref()),
        revoked_at,
        "re-activation keeps the revoke time"
    );
    assert_eq!(
        regranted.revocation_generation, revoked.revocation_generation,
        "and the revocation generation"
    );
}

async fn revoking_a_revoked_grant_records_the_later_time(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let first = registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    tokio::time::sleep(Duration::from_millis(10)).await;
    let second = registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke again")
        .expect("still the steward's grant");
    assert!(second.revoked);
    assert!(
        time(second.revoked_at_iso.as_deref()) > time(first.revoked_at_iso.as_deref()),
        "a second revoke records its own, later time"
    );
}

async fn every_revoke_raises_the_revocation_generation(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let revoke = || async {
        registry
            .revoke(steward, &grant.grant_id)
            .await
            .expect("revoke")
            .expect("the steward's grant")
            .revocation_generation
    };
    assert_eq!(revoke().await, 1);
    // Revoking a revoked grant raises it again.
    assert_eq!(revoke().await, 2);
    let regranted = registry
        .create(steward, researcher, "health")
        .await
        .expect("re-grant");
    assert_eq!(regranted.revocation_generation, 2, "a re-grant keeps it");
    assert_eq!(revoke().await, 3);
    let GrantOutcome::Revoked(found) = registry
        .create_unless_revoked(steward, researcher, "health")
        .await
        .expect("check")
    else {
        panic!("the grant was revoked");
    };
    assert_eq!(found.revocation_generation, 3, "the generation is stored");
}

async fn reactivate_if_re_activates_only_at_the_expected_generation(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let id = grant.grant_id.clone();
    let revoke = || async {
        registry
            .revoke(steward, &id)
            .await
            .expect("revoke")
            .expect("the steward's grant")
    };
    let revoked = revoke().await;
    assert_eq!(revoked.revocation_generation, 1);

    // Read at generation 0, before the revoke: the revoke is not undone.
    match registry
        .reactivate_if(steward, &id, 0)
        .await
        .expect("reactivate")
    {
        Some(Reactivation::Changed(found)) => assert_eq!(found, revoked, "left as it was"),
        other => panic!("a stale generation re-activated: {other:?}"),
    }
    assert_eq!(
        registry
            .find_active(researcher, steward, "health")
            .await
            .expect("find"),
        None
    );

    // At the generation it stands at, it re-activates, keeping it.
    let reactivated = match registry
        .reactivate_if(steward, &id, 1)
        .await
        .expect("reactivate")
    {
        Some(Reactivation::Reactivated(grant)) => grant,
        other => panic!("the current generation did not re-activate: {other:?}"),
    };
    assert!(!reactivated.revoked);
    assert_eq!(reactivated.revocation_generation, 1);
    assert_eq!(
        registry
            .find_active(researcher, steward, "health")
            .await
            .expect("find"),
        Some(reactivated.clone())
    );
    // Again, it is already active at that generation.
    assert_eq!(
        registry
            .reactivate_if(steward, &id, 1)
            .await
            .expect("reactivate"),
        Some(Reactivation::Active(reactivated))
    );

    let revoked = revoke().await;
    assert_eq!(revoked.revocation_generation, 2);
    assert_eq!(
        registry
            .reactivate_if(steward, &id, 1)
            .await
            .expect("reactivate"),
        Some(Reactivation::Changed(revoked)),
        "a revoke since the read is never undone"
    );
}

async fn only_the_steward_re_activates_and_others_learn_nothing(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let revoked = registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    for (who, id) in [
        (researcher, grant.grant_id.clone()),
        (TenantId::generate(), grant.grant_id.clone()),
        (steward, fresh_id()),
        (steward, "not-a-grant-id".to_owned()),
        (steward, grant.grant_id.to_uppercase()),
    ] {
        assert_eq!(
            registry
                .reactivate_if(who, &id, 1)
                .await
                .expect("reactivate"),
            None,
            "not yours and unknown look the same"
        );
    }
    assert_eq!(
        registry.get(&grant.grant_id).await.expect("get"),
        Some(revoked),
        "the grant is untouched"
    );
}

async fn racing_re_activations_at_one_generation_re_activate_once(
    registry: &Arc<dyn GrantRegistry>,
) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    let outcomes = race(RACERS, |_| {
        let registry = Arc::clone(registry);
        let id = grant.grant_id.clone();
        async move { registry.reactivate_if(steward, &id, 1).await }
    })
    .await;
    let mut reactivated = 0;
    for outcome in outcomes {
        match outcome.expect("racing re-activation") {
            Some(Reactivation::Reactivated(_)) => reactivated += 1,
            Some(Reactivation::Active(grant)) => assert!(!grant.revoked),
            other => panic!("a racing re-activation answered {other:?}"),
        }
    }
    assert_eq!(reactivated, 1, "exactly one racer re-activates");
}

async fn racing_revokes_each_raise_the_generation_once(registry: &Arc<dyn GrantRegistry>) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    let revoked = race(RACERS, |_| {
        let registry = Arc::clone(registry);
        let id = grant.grant_id.clone();
        async move { registry.revoke(steward, &id).await }
    })
    .await;
    let mut generations: Vec<u64> = revoked
        .into_iter()
        .map(|r| {
            r.expect("racing revoke")
                .expect("the steward's grant")
                .revocation_generation
        })
        .collect();
    generations.sort_unstable();
    assert_eq!(
        generations,
        (1..=RACERS as u64).collect::<Vec<_>>(),
        "each revoke raises the generation once"
    );
}

async fn revoke_all_revokes_every_grant_on_the_dataset_and_nothing_else(
    registry: &dyn GrantRegistry,
) {
    let steward = TenantId::generate();
    let (first, second) = (TenantId::generate(), TenantId::generate());
    let active = registry
        .create(steward, first, "health")
        .await
        .expect("create");
    tokio::time::sleep(Duration::from_millis(10)).await;
    let revoked = registry
        .create(steward, second, "health")
        .await
        .expect("create");
    registry
        .revoke(steward, &revoked.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    // The steward's grant on another dataset, and another steward's grant
    // on a dataset of the same slug.
    let other_dataset = registry
        .create(steward, first, "odoo")
        .await
        .expect("create");
    let other_steward = registry
        .create(TenantId::generate(), first, "health")
        .await
        .expect("create");

    let all = registry
        .revoke_all(steward, "health")
        .await
        .expect("revoke all");
    let ids: Vec<&str> = all.iter().map(|g| g.grant_id.as_str()).collect();
    assert_eq!(
        ids,
        [active.grant_id.as_str(), revoked.grant_id.as_str()],
        "every grant on the dataset, oldest first"
    );
    assert!(all.iter().all(|g| g.revoked && g.revoked_at_iso.is_some()));
    assert_eq!(
        all.iter()
            .map(|g| g.revocation_generation)
            .collect::<Vec<_>>(),
        [1, 2],
        "each generation rises by one, a revoked grant's included"
    );
    for (who, grant) in [(first, &active), (second, &revoked)] {
        assert_eq!(
            registry
                .find_active(who, steward, "health")
                .await
                .expect("find"),
            None
        );
        assert_eq!(
            registry.get(&grant.grant_id).await.expect("get").as_ref(),
            all.iter().find(|g| g.grant_id == grant.grant_id),
            "stored as returned"
        );
    }
    for untouched in [&other_dataset, &other_steward] {
        assert_eq!(
            registry.get(&untouched.grant_id).await.expect("get"),
            Some(untouched.clone()),
            "only the steward's grants on the dataset"
        );
    }

    // No approval decided before it re-activates a grant it revoked.
    assert!(matches!(
        registry
            .reactivate_if(steward, &active.grant_id, 0)
            .await
            .expect("reactivate"),
        Some(Reactivation::Changed(_))
    ));
    // Again, every generation rises again.
    let again = registry
        .revoke_all(steward, "health")
        .await
        .expect("revoke all again");
    assert_eq!(
        again
            .iter()
            .map(|g| g.revocation_generation)
            .collect::<Vec<_>>(),
        [2, 3]
    );
    // Nothing granted, nothing revoked: a dataset without grants, the
    // dataset's researcher, and a slug no dataset has.
    for (who, dataset) in [
        (steward, "billing"),
        (first, "health"),
        (steward, "Not A Slug"),
    ] {
        assert!(
            registry
                .revoke_all(who, dataset)
                .await
                .expect("revoke all")
                .is_empty(),
            "{dataset}"
        );
    }
    assert_eq!(
        registry.get(&other_dataset.grant_id).await.expect("get"),
        Some(other_dataset),
        "still untouched"
    );
}

async fn revoke_all_is_never_undone_by_a_racing_re_activation(registry: &Arc<dyn GrantRegistry>) {
    for _ in 0..RACERS {
        let (steward, researcher) = parties();
        let grant = registry
            .create(steward, researcher, "health")
            .await
            .expect("create");
        // Revoked at generation 1, as an approval about to re-activate it
        // read it.
        registry
            .revoke(steward, &grant.grant_id)
            .await
            .expect("revoke")
            .expect("the steward's grant");
        race(2, |i| {
            let registry = Arc::clone(registry);
            let id = grant.grant_id.clone();
            async move {
                if i == 0 {
                    registry
                        .reactivate_if(steward, &id, 1)
                        .await
                        .expect("reactivate");
                } else {
                    registry
                        .revoke_all(steward, "health")
                        .await
                        .expect("revoke all");
                }
            }
        })
        .await;
        let stored = registry
            .get(&grant.grant_id)
            .await
            .expect("get")
            .expect("the grant");
        assert!(
            stored.revoked,
            "the re-activation landed before revoke_all, or saw its revoke"
        );
        assert_eq!(stored.revocation_generation, 2);
    }
}

async fn find_and_get_return_a_grant_in_any_state(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    assert_eq!(
        registry
            .find(steward, researcher, "health")
            .await
            .expect("find"),
        Some(grant.clone())
    );
    assert_eq!(
        registry.get(&grant.grant_id).await.expect("get"),
        Some(grant.clone())
    );
    let revoked = registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    assert_eq!(
        registry
            .find(steward, researcher, "health")
            .await
            .expect("find"),
        Some(revoked.clone()),
        "find returns a revoked grant"
    );
    assert_eq!(
        registry.get(&grant.grant_id).await.expect("get"),
        Some(revoked)
    );
    for (s, r, dataset) in [
        (researcher, steward, "health"),
        (steward, researcher, "odoo"),
        (steward, TenantId::generate(), "health"),
    ] {
        assert_eq!(
            registry.find(s, r, dataset).await.expect("find"),
            None,
            "only its own steward, researcher and dataset"
        );
    }
    for id in [
        fresh_id(),
        "not-a-grant-id".to_owned(),
        grant.grant_id.to_uppercase(),
    ] {
        assert_eq!(
            registry.get(&id).await.expect("get"),
            None,
            "{id} names no grant"
        );
    }
}

async fn list_for_shows_both_parties_and_no_one_else(registry: &dyn GrantRegistry) {
    let (steward, researcher) = parties();
    let grant = registry
        .create(steward, researcher, "health")
        .await
        .expect("create");
    assert_eq!(listed(registry, steward).await, vec![grant.clone()]);
    assert_eq!(listed(registry, researcher).await, vec![grant.clone()]);
    assert!(listed(registry, TenantId::generate()).await.is_empty());

    let revoked = registry
        .revoke(steward, &grant.grant_id)
        .await
        .expect("revoke")
        .expect("the steward's grant");
    assert_eq!(
        listed(registry, steward).await,
        vec![revoked.clone()],
        "a revoked grant stays its steward's"
    );
    assert_eq!(listed(registry, researcher).await, vec![revoked]);
}
