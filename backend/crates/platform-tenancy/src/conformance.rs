//! Checks every registry backend must pass, written once per trait against
//! the trait object; a backend's tests run them on a new, empty instance,
//! from a multi-thread runtime (`#[tokio::test(flavor = "multi_thread")]`),
//! so concurrent calls race on several threads. Test-only: the module exists
//! with the `test-support` feature, which test builds turn on.
//!
//! Each check uses ids of its own, so the checks of one suite share an
//! instance. They cover what the trait documents: idempotent creates that
//! make one record however many race, steward-only actions whose refusal
//! says nothing about whether the record exists, budget spend that never
//! falls and never passes its limit, and limits that only rise.

use std::future::Future;
use std::sync::Arc;

use platform_core::TenantId;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

mod budget;
mod catalog;
mod grants;
mod tenants;

pub use budget::budget_ledger_conformance;
pub use catalog::catalog_registry_conformance;
pub use grants::grant_registry_conformance;
pub use tenants::tenant_registry_conformance;

/// How many copies of an idempotent call race in each concurrency check.
const RACERS: usize = 16;

/// Refuses a current-thread runtime, where racing calls would take turns.
fn require_multi_thread(suite: &str) {
    assert_eq!(
        Handle::current().runtime_flavor(),
        RuntimeFlavor::MultiThread,
        "run the {suite} checks on a multi-thread runtime"
    );
}

/// An id no other check uses.
fn fresh_id() -> String {
    TenantId::generate().to_string()
}

/// Runs `call(0)` to `call(n - 1)` at once, released together, and returns
/// their results in the order they finished.
async fn race<T, F, Fut>(n: usize, call: F) -> Vec<T>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let start = Arc::new(Barrier::new(n));
    let mut calls = JoinSet::new();
    for i in 0..n {
        let start = Arc::clone(&start);
        let call = call(i);
        calls.spawn(async move {
            start.wait().await;
            call.await
        });
    }
    let mut results = Vec::with_capacity(n);
    while let Some(result) = calls.join_next().await {
        results.push(result.expect("racing call"));
    }
    results
}
