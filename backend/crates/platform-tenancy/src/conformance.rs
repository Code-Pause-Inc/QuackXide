//! Checks every registry backend must pass, written once against the trait
//! object; a backend's tests run them on a fresh instance. Test-only: the
//! module exists with the `test-support` feature, which test builds turn on.

use std::sync::Arc;

use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

use crate::{BudgetError, BudgetLedger, BudgetState};

/// The [`BudgetLedger`] checks. Run them on a ledger with no entries, from a
/// multi-thread runtime (`#[tokio::test(flavor = "multi_thread")]`), so
/// concurrent charges race on several threads.
pub async fn budget_ledger_conformance(ledger: Arc<dyn BudgetLedger>) {
    concurrent_charges_spend_exactly_the_limit(ledger).await;
}

/// `charge` is one atomic step: on a grant of `LIMIT` units, `CHARGES`
/// one-unit charges released at once succeed exactly `LIMIT` times, each
/// seeing a different spend from 1 to `LIMIT`, and the rest are refused as
/// exhausted. So spend never passes the limit and no charge is lost.
async fn concurrent_charges_spend_exactly_the_limit(ledger: Arc<dyn BudgetLedger>) {
    const GRANT: &str = "conformance-concurrent-charges";
    // Enough charges that a ledger reading and writing under separate locks
    // fails reliably; 16 and 64 missed about one run in four.
    const LIMIT: u64 = 64;
    const CHARGES: u64 = 256;

    assert_eq!(
        Handle::current().runtime_flavor(),
        RuntimeFlavor::MultiThread,
        "run the budget ledger checks on a multi-thread runtime"
    );
    assert_eq!(
        ledger.state(GRANT).await.expect("read the standing"),
        None,
        "run the budget ledger checks on a ledger with no entries"
    );
    ledger.open(GRANT, LIMIT).await.expect("open the grant");

    let start = Arc::new(Barrier::new(CHARGES as usize));
    let mut charges = JoinSet::new();
    for _ in 0..CHARGES {
        let ledger = Arc::clone(&ledger);
        let start = Arc::clone(&start);
        charges.spawn(async move {
            start.wait().await;
            ledger.charge(GRANT, 1).await
        });
    }

    let exhausted = BudgetState {
        grant_id: GRANT.to_owned(),
        limit: LIMIT,
        spent: LIMIT,
    };
    let mut spent_after = Vec::new();
    let mut refused = 0;
    while let Some(charge) = charges.join_next().await {
        match charge.expect("charge task") {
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
    assert_eq!(refused, CHARGES - LIMIT, "the other charges are refused");
    assert_eq!(
        ledger.state(GRANT).await.expect("read the standing"),
        Some(exhausted),
        "spend ends at the limit"
    );
}
