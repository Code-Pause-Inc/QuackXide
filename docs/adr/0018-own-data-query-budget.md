# 0018. A query budget on own-data queries

* Status: Accepted (2026-12-05, with #298)
* Date: 2026-12-04

## Context

`POST /api/v1/query` runs a tenant's SQL over its own datasets. With
`ZkMode::Enabled`, which production requires (ADR 0009:
`ConfigPolicy::RELEASE` refuses `FEATURE_ZK_ENABLED` off), the disclosure
gate stops a single query from returning rows. It does not bound
differencing across queries: the route has no budget, so anyone holding
the tenant's access token can run overlapping aggregates without limit
and rebuild suppressed cohorts one record at a time.
`docs/THREAT_MODEL.md` records this as a residual, including the
stolen-token case: an access token cannot be revoked and works until it
expires. #92 chose to document the gap first and bound it later; this
record bounds it.

Research queries are already bounded. Each charges one unit to its
grant's entry in `BudgetLedger` after the grant, attestation and
snapshot-record checks and before the plaintext slot and key release
(P54). Every refusal or failure after the charge costs the unit, and
charges are never refunded. An exhausted grant gets 429 until the steward
tops it up. Spend only grows and limits only rise, so no budget is ever
reset.

Three facts shape the decision:

* **The attacker is the tenant's own token.** The case to bound is a
  stolen tenant access token. Anything that token can do, such as raising
  its own budget, the thief can do too.
* **The only privilege above a tenant token is the operator's.** `adm` is
  a platform-administrator claim, set only from a server-side allowlist
  keyed by `(iss, sub)` and never issued without TOTP (ADR 0006).
  `require_admin` guards the operator's tenant routes. There is no
  tenant-administrator role, and multi-member tenants are out of scope for
  v1 (ADR 0006), so a tenant is one user.
* **The durable ledger keys entries by record id.** The registry store
  (ADR 0016) keeps a budget at `control/registry/budgets/{grant}.json` and
  refuses a key that does not parse as a `RecordId`, so a key such as
  `own:{tenant}:{dataset}` cannot be stored there.

## Decision

**A budget per tenant and dataset.** In ZK mode, every own-data query
charges one unit to the budget for its `(tenant, connector)`. That is the
unit of exposure: what differencing rebuilds is one dataset's rows. A
budget per user would add nothing in v1, where a tenant has one user, and
one budget for the whole tenant would let analysis of one dataset starve
another. Queries with ZK off are not charged; production cannot run with
ZK off.

**For the dataset's lifetime.** A budget never refills or resets: spend
only grows and the limit only rises, as for research budgets. Waiting
gains a thief or a patient user nothing, so the budget bounds how much
differencing can ever reveal, not only how fast.

**The same order as research queries.** The charge comes after the
attestation gate and before the plaintext slot, key release and
decryption. Every refusal or failure from the charge on costs the unit,
including a refusal by the disclosure gate, a resource limit (ADR 0013)
and a dataset with no objects. Charges are not refunded.

**A separate ledger in the same store.** The registry store's budget
ledger takes its path prefix as a parameter, and own-data budgets live in
a second instance at `control/registry/own-data-budgets/{id}.json`. The
id is a version-8 UUID made from the first 16 bytes of a domain-separated
SHA-256 of the tenant id and connector slug, so it is a `RecordId`, the
same pair always maps to the same entry, and no own-data entry can
collide with a grant's. `sha2` is already a dependency; `uuid`'s v5 would
add one. The second instance runs the existing `BudgetLedger` conformance
suite. Development uses `InMemoryBudgetLedger`, as for research. A
release build keeps no budget in memory: a query service not given the
durable ledger refuses ZK own-data queries and top-ups (503), so a
missed wiring step cannot reset budgets on every restart.

**The operator sets the limit and tops it up.**

* A new entry starts at `OWN_DATA_QUERY_BUDGET`. Its range is 1 to 10⁶,
  with a default of 1000, ten times the research default, until
  `budget_remaining` and the audit records show real use. No value turns
  the budget off, and an invalid value refuses startup. The first query
  on a dataset charges; if no entry exists yet, it opens one at the
  default (insert-if-absent, so a concurrent first query cannot reset
  spend) and charges again. A changed default applies only to new
  entries, so raising it later means topping up the datasets that
  already have one.
* `OWN_DATA_QUERY_BUDGET` is not a bound value in the attested
  configuration, like `RESEARCH_DEFAULT_QUERY_BUDGET`. The operator can
  raise any budget, so binding the starting value would constrain
  nothing, and a new bound name would change the configuration digest
  the browser module checks.
* Top-ups go through a new route on the operator's tenant routes, behind
  `require_admin`:
  `POST /admin/tenants/{tenant_id}/connectors/{slug}/query-budget` raises
  a tenant's budget for one connector by a positive `additional`, opening
  it at the default first if the tenant has not queried it yet. A
  tenant's own token cannot raise its own budget. A tenant asks the
  operator for more, outside the API.

**Refusals and audit.**

* An exhausted budget gets 429 with its own stable code,
  `own_data_budget_exhausted`, so the research refusal's message and code
  stay as they are.
* A ledger that does not answer fails closed with 502
  (`ApiError::Backend`), never as exhaustion, as for research.
* Every refused charge and every top-up writes an `own_data.budget`
  audit event under the tenant the budget belongs to.
* In ZK mode, a successful response carries `budget_remaining`.

## Consequences

* Differencing through own-data queries is bounded. A stolen access
  token can spend at most the remaining budget before it expires. The
  residual row in `docs/THREAT_MODEL.md` and the own-data text in
  `docs/ARCHITECTURE.md` change from unbounded to bounded.
* **New availability cost.** A thief, or the tenant's own heavy use, can
  exhaust a dataset's budget and stop the tenant's analysis of it until
  the operator tops it up. The threat model records this. Both are visible
  in the audit log.
* Top-ups need the operator, so a tenant that runs out waits for a
  person. For v1's tenant count that is acceptable.
* Budgets are a constant cost per query, like research budgets. The
  formal privacy-loss accountant that the threat model names as the later
  replacement would replace both.
* Research and own-data budgets are separate. A steward's own queries
  never spend a researcher's grant, and the other way round.
* A durable deployment makes one extra store round trip on a dataset's
  first query, to open its entry, and one per query after that, the same
  as research.

## Alternatives considered

* **The tenant tops up its own budget.** Rejected. It bounds only
  accidental overuse, since a stolen token could refill the budget too.
  Up to an operator-set ceiling it is no better: a stolen token could
  raise the budget to the ceiling, so the ceiling is the real limit, the
  same bound as setting the limit there, with a second stored field.
* **A daily budget instead of a lifetime one.** Rejected. It bounds the
  rate, not the total: a tenant's own user, or a thief who keeps getting
  fresh tokens, could difference without limit given time. Against one
  stolen access token it is about the same as a lifetime budget, since
  the token expires first. It would recover from a burned budget on its
  own, with no top-up. It needs no change to the ledger: folding the UTC
  date into the derived id gives each day a fresh entry. That trusts the
  enclave's clock, which the host sets, but gives the operator no power
  that top-ups do not already give. Each tenant, dataset and day leaves
  a stored record, since the registry store never deletes. The
  privacy-loss accountant that would replace both budgets counts
  cumulative loss, which is a lifetime measure.
* **A daily cap as well as the lifetime budget.** Not chosen. Each query
  would charge two entries: the day's, then the lifetime one. A burned
  day would recover on its own, and the lifetime budget would still
  bound the total. But it doubles the store writes per query, loses a
  day's unit when the lifetime charge refuses after the daily one
  succeeded, and leaves a record per tenant, dataset and day that the
  registry store never deletes, while no UI calls this route yet and an
  operator top-up covers a burned budget. Revisit if a UI starts calling
  the route or tenants reach the limit.
* **Grant-style string keys in the research ledger.** Rejected. The
  durable store keys budgets by `RecordId` and would refuse them, and
  sharing one namespace with grants would invite a collision.
* **Leave the route unbounded.** That is the status quo #92 accepted only
  for now. It leaves a way around the no-naked-data invariant for the
  tenant's own users.
