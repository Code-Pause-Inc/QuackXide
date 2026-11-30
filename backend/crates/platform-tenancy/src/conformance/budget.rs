//! [`BudgetLedger`] checks.

use std::sync::Arc;

use super::{RACERS, fresh_id, race, require_multi_thread};
use crate::{BudgetError, BudgetLedger, BudgetState};

/// The [`BudgetLedger`] checks.
pub async fn budget_ledger_conformance(ledger: Arc<dyn BudgetLedger>) {
    require_multi_thread("budget ledger");
    an_unknown_grant_has_no_standing_and_fails_closed(&*ledger).await;
    open_is_insert_if_absent_so_a_re_grant_never_resets_spend(&*ledger).await;
    charge_spends_until_exhausted_and_a_refusal_spends_nothing(&*ledger).await;
    a_charge_never_spends_part_of_its_cost(&*ledger).await;
    a_zero_limit_grant_is_born_exhausted(&*ledger).await;
    top_up_raises_the_limit_and_restores_access(&*ledger).await;
    top_ups_saturate_and_never_lower_the_limit(&*ledger).await;
    top_up_once_applies_each_key_once(&*ledger).await;
    top_up_once_creates_a_missing_entry_once(&*ledger).await;
    spend_never_falls_and_the_limit_never_falls(&*ledger).await;
    concurrent_writes_to_one_entry_each_apply_once(&ledger).await;
    concurrent_charges_spend_exactly_the_limit(ledger).await;
}

fn standing(grant_id: &str, limit: u64, spent: u64) -> BudgetState {
    BudgetState {
        grant_id: grant_id.to_owned(),
        limit,
        spent,
    }
}

async fn stored(ledger: &dyn BudgetLedger, grant: &str) -> BudgetState {
    ledger
        .state(grant)
        .await
        .expect("read the standing")
        .expect("an entry")
}

async fn an_unknown_grant_has_no_standing_and_fails_closed(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    assert_eq!(ledger.state(&grant).await.expect("state"), None);
    let charge = ledger.charge(&grant, 1).await;
    assert!(
        matches!(charge, Err(BudgetError::UnknownGrant)),
        "a charge without an entry is refused, not {charge:?}"
    );
    let top_up = ledger.top_up(&grant, 1).await;
    assert!(
        matches!(top_up, Err(BudgetError::UnknownGrant)),
        "a top-up without an entry is refused, not {top_up:?}"
    );
    assert_eq!(
        ledger.state(&grant).await.expect("state"),
        None,
        "refusals create no entry"
    );
}

async fn open_is_insert_if_absent_so_a_re_grant_never_resets_spend(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    let opened = ledger.open(&grant, 5).await.expect("open");
    assert_eq!(opened, standing(&grant, 5, 0));
    ledger.charge(&grant, 4).await.expect("charge");

    let reopened = ledger.open(&grant, 100).await.expect("open again");
    assert_eq!(
        reopened,
        standing(&grant, 5, 4),
        "opening an existing entry returns it unchanged"
    );
    assert_eq!(stored(ledger, &grant).await, standing(&grant, 5, 4));
}

async fn charge_spends_until_exhausted_and_a_refusal_spends_nothing(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    ledger.open(&grant, 2).await.expect("open");
    let first = ledger.charge(&grant, 1).await.expect("first charge");
    assert_eq!((first.spent, first.remaining()), (1, 1));
    let second = ledger.charge(&grant, 1).await.expect("second charge");
    assert_eq!((second.spent, second.remaining()), (2, 0));

    match ledger.charge(&grant, 1).await {
        Err(BudgetError::Exhausted(state)) => assert_eq!(
            state,
            standing(&grant, 2, 2),
            "a refusal carries the standing"
        ),
        other => panic!("an exhausted grant was charged: {other:?}"),
    }
    assert_eq!(
        stored(ledger, &grant).await,
        standing(&grant, 2, 2),
        "a refusal spends nothing"
    );
}

async fn a_charge_never_spends_part_of_its_cost(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    ledger.open(&grant, 3).await.expect("open");
    match ledger.charge(&grant, 5).await {
        Err(BudgetError::Exhausted(state)) => assert_eq!(state, standing(&grant, 3, 0)),
        other => panic!("a charge past the limit was not refused: {other:?}"),
    }
    assert_eq!(stored(ledger, &grant).await.spent, 0, "nothing was spent");
}

async fn a_zero_limit_grant_is_born_exhausted(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    ledger.open(&grant, 0).await.expect("open");
    let charge = ledger.charge(&grant, 1).await;
    assert!(
        matches!(charge, Err(BudgetError::Exhausted(_))),
        "a zero budget refuses every charge, not {charge:?}"
    );
}

async fn top_up_raises_the_limit_and_restores_access(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    ledger.open(&grant, 1).await.expect("open");
    ledger.charge(&grant, 1).await.expect("charge");
    assert!(ledger.charge(&grant, 1).await.is_err(), "exhausted");

    let topped = ledger.top_up(&grant, 2).await.expect("top up");
    assert_eq!(topped, standing(&grant, 3, 1));
    assert_eq!(topped.remaining(), 2);
    ledger
        .charge(&grant, 1)
        .await
        .expect("a top-up restores access");
}

async fn top_ups_saturate_and_never_lower_the_limit(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    ledger.open(&grant, u64::MAX - 1).await.expect("open");
    let topped = ledger.top_up(&grant, 10).await.expect("top up");
    assert_eq!(topped.limit, u64::MAX, "a top-up saturates");
    let once = ledger
        .top_up_once(&grant, "request-1", 10)
        .await
        .expect("top up once");
    assert_eq!(once.limit, u64::MAX, "a keyed top-up saturates too");
    let charged = ledger.charge(&grant, 1).await.expect("charge");
    assert_eq!(charged.remaining(), u64::MAX - 1);

    let grant = fresh_id();
    ledger.open(&grant, 7).await.expect("open");
    assert_eq!(
        ledger.top_up(&grant, 0).await.expect("zero top up").limit,
        7,
        "a zero top-up changes nothing"
    );
}

async fn top_up_once_applies_each_key_once(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    ledger.open(&grant, 2).await.expect("open");
    ledger.charge(&grant, 2).await.expect("spend");

    let after = ledger
        .top_up_once(&grant, "request-2", 3)
        .await
        .expect("top up");
    assert_eq!(after, standing(&grant, 5, 2));
    // The same key again is a no-op; another key adds.
    let again = ledger
        .top_up_once(&grant, "request-2", 3)
        .await
        .expect("again");
    assert_eq!(again, standing(&grant, 5, 2), "a key applies once");
    let other = ledger
        .top_up_once(&grant, "request-3", 1)
        .await
        .expect("other key");
    assert_eq!(other, standing(&grant, 6, 2));
}

async fn top_up_once_creates_a_missing_entry_once(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    let made = ledger
        .top_up_once(&grant, "request-1", 4)
        .await
        .expect("create");
    assert_eq!(
        made,
        standing(&grant, 4, 0),
        "the entry starts at the top-up"
    );
    let again = ledger
        .top_up_once(&grant, "request-1", 4)
        .await
        .expect("again");
    assert_eq!(again, standing(&grant, 4, 0));
    let other = ledger
        .top_up_once(&grant, "request-2", 1)
        .await
        .expect("other key");
    assert_eq!(other, standing(&grant, 5, 0));
}

/// Every call on an entry, refusals included, leaves `spent` and `limit`
/// at least where they were.
async fn spend_never_falls_and_the_limit_never_falls(ledger: &dyn BudgetLedger) {
    let grant = fresh_id();
    let mut last = ledger.open(&grant, 3).await.expect("open");
    let mut check = |next: BudgetState, step: &str| {
        assert!(
            next.spent >= last.spent && next.limit >= last.limit,
            "{step} lowered the standing: {last:?} to {next:?}"
        );
        last = next;
    };
    check(ledger.charge(&grant, 2).await.expect("charge"), "a charge");
    check(ledger.top_up(&grant, 5).await.expect("top up"), "a top-up");
    check(ledger.open(&grant, 100).await.expect("open"), "a re-open");
    check(
        ledger
            .top_up_once(&grant, "request-1", 1)
            .await
            .expect("top up once"),
        "a keyed top-up",
    );
    match ledger.charge(&grant, 1_000).await {
        Err(BudgetError::Exhausted(state)) => check(state, "a refused charge"),
        other => panic!("an oversized charge was not refused: {other:?}"),
    }
    check(ledger.charge(&grant, 1).await.expect("charge"), "a charge");
    check(stored(ledger, &grant).await, "the stored standing");
    assert_eq!(stored(ledger, &grant).await, standing(&grant, 9, 3));
}

/// Opens, top-ups and keyed top-ups of one entry, each run by several
/// callers at once: the first open sets the limit, every top-up adds once,
/// and a key adds once however many race with it.
async fn concurrent_writes_to_one_entry_each_apply_once(ledger: &Arc<dyn BudgetLedger>) {
    let grant = fresh_id();
    let opened = race(RACERS, |i| {
        let ledger = Arc::clone(ledger);
        let grant = grant.clone();
        async move { ledger.open(&grant, 100 + i as u64).await }
    })
    .await;
    let limit = stored(&**ledger, &grant).await.limit;
    assert!((100..100 + RACERS as u64).contains(&limit));
    for open in opened {
        assert_eq!(
            open.expect("racing open"),
            standing(&grant, limit, 0),
            "every racing open returns the one entry"
        );
    }

    let topped = race(RACERS, |_| {
        let ledger = Arc::clone(ledger);
        let grant = grant.clone();
        async move { ledger.top_up(&grant, 1).await }
    })
    .await;
    assert!(topped.iter().all(Result::is_ok), "{topped:?}");
    let limit = limit + RACERS as u64;
    assert_eq!(
        stored(&**ledger, &grant).await,
        standing(&grant, limit, 0),
        "no top-up is lost"
    );

    let keyed = race(RACERS, |_| {
        let ledger = Arc::clone(ledger);
        let grant = grant.clone();
        async move { ledger.top_up_once(&grant, "request-1", 5).await }
    })
    .await;
    for top_up in keyed {
        assert_eq!(
            top_up.expect("racing keyed top-up"),
            standing(&grant, limit + 5, 0),
            "a key adds once, and every racer sees it added"
        );
    }
}

/// `charge` is one atomic step: on a grant of `LIMIT` units, `CHARGES`
/// one-unit charges released at once succeed exactly `LIMIT` times, each
/// seeing a different spend from 1 to `LIMIT`, and the rest are refused as
/// exhausted. So spend never passes the limit and no charge is lost.
async fn concurrent_charges_spend_exactly_the_limit(ledger: Arc<dyn BudgetLedger>) {
    // Enough charges that a ledger reading and writing under separate locks
    // fails reliably; 16 and 64 missed about one run in four.
    const LIMIT: u64 = 64;
    const CHARGES: usize = 256;

    let grant = fresh_id();
    ledger.open(&grant, LIMIT).await.expect("open the grant");
    let charges = race(CHARGES, |_| {
        let ledger = Arc::clone(&ledger);
        let grant = grant.clone();
        async move { ledger.charge(&grant, 1).await }
    })
    .await;

    let exhausted = standing(&grant, LIMIT, LIMIT);
    let mut spent_after = Vec::new();
    let mut refused = 0;
    for charge in charges {
        match charge {
            Ok(after) => spent_after.push(after.spent),
            Err(BudgetError::Exhausted(standing)) => {
                assert_eq!(
                    standing, exhausted,
                    "a refusal carries the exhausted standing"
                );
                refused += 1;
            }
            Err(other) => panic!("a concurrent charge failed with {other:?}, not Exhausted"),
        }
    }
    spent_after.sort_unstable();
    assert_eq!(
        spent_after,
        (1..=LIMIT).collect::<Vec<_>>(),
        "exactly {LIMIT} charges succeed, each applied once"
    );
    assert_eq!(
        refused,
        CHARGES - LIMIT as usize,
        "the other charges are refused"
    );
    assert_eq!(
        stored(&*ledger, &grant).await,
        exhausted,
        "spend ends at the limit"
    );
}
