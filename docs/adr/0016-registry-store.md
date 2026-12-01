# 0016. Registry store: versioned records in the vault bucket

* Status: Proposed
* Date: 2026-11-30

## Context

`TenantRegistry`, `GrantRegistry`, `BudgetLedger` and `CatalogRegistry`
(`platform-tenancy`) have only in-memory implementations, so tenants,
grants, budgets, listings and access requests are lost on every restart
(definition-of-done item 4). Each is a trait, a durable backend implements
the same trait, and every backend must pass the trait's checks in
`platform_tenancy::conformance`.

What a store has to provide:

* **Two controls live here.** The grant check, and the budget that bounds
  differencing (`docs/THREAT_MODEL.md`, A1). A unit is spent before the
  query runs and never refunded, `spent` never falls, and concurrent
  charges never pass the limit, so a charge is one atomic step.
* **Idempotent calls.** Provisioning a subscription, a grant per steward,
  researcher and dataset, a listing per steward and dataset, one pending
  request per researcher and listing, and a keyed top-up must stay
  idempotent when several calls race, on one instance or several.
* **Tests everywhere.** `cargo test --workspace` runs in
  `scripts/check.sh` and on every CI runner, `macos-latest` included,
  which has no service containers.
* **What exists.** The workspace has no database dependency. The vault
  talks to GCS through `object_store` 0.13 (ADR 0008). Its GCS client
  sends a create-only write as `x-goog-if-generation-match: 0` and an
  update-if-unchanged write (`PutMode::Update`) as
  `x-goog-if-generation-match: <generation>`, and its in-memory store
  enforces both.
* **Small volume.** Tenants and listings in the tens to hundreds, and at
  most a few research queries a minute on one grant.

Options considered:

* **Postgres (Cloud SQL).** Transactions would make a grant and its budget
  one write. But it is a server: tests need a service container, which
  `macos-latest` lacks, or a gated Linux job. It adds a driver and a
  connection pool, a second credential and network path out of the
  enclave, and `BIGINT` is signed, so a `u64` limit needs a mapping.
* **SQLite on a persistent disk.** Embedded, so it tests everywhere. But
  the disk belongs to one VM, so several instances cannot share it, and a
  backup is a file copy that has to be coordinated with writes.
* **Versioned records in the vault bucket.** No new crate or service, the
  vault's client and IAM, and tests on the in-memory store everywhere.
  Atomicity is per object, so every guarantee has to be one conditional
  write to one object.

## Decision

The registries are versioned JSON records in the vault's GCS bucket
(`STORAGE_BUCKET`), under `control/registry/`, changed only by conditional
writes. P62 builds the backends for these four registries; P63 puts the
identity and session stores in the same store.

### Layout

One object per record, named by its id, and one object per uniqueness
key the traits promise, named by the key and holding the id it maps to:

```text
control/registry/schema.json                                       schema version of the store
control/registry/tenants/{tenant}.json                             tenant record
control/registry/subscriptions/{subscription hash}.json            its tenant id
control/registry/grants/{grant}.json                               grant
control/registry/grant-keys/{steward}/{researcher}/{dataset}.json  its grant id
control/registry/grants-of/{tenant}/{grant}                        the tenant is a party (empty)
control/registry/budgets/{grant}.json                              limit, spent, applied top-up keys
control/registry/listings/{listing}.json                           listing and its data dictionary
control/registry/listing-keys/{steward}/{dataset}.json             its listing id
control/registry/requests/{request}.json                           access request
control/registry/requests-of/{tenant}/{request}                    the tenant is a party (empty)
control/registry/pending/{listing}/{researcher}.json               id of the researcher's pending request
```

Record ids are the canonical UUIDs the registries mint, tenants are
`TenantId`s and datasets `ConnectorSlug`s, so every segment is a
validated identifier. A subscription id is Paddle's, so its segment is
the lowercase hex SHA-256 of it. `TenantPaths` builds every path from
typed values, as for the rest of the vault, and nothing here is under a
tenant's `tenants/{t}/` prefix, so no tenant-scoped listing or usage
count reaches it.

### Writes

`VaultStore` gains a read that returns an object's version (its e-tag and
generation) and an update-if-unchanged write that fails with
`StorageError::PreconditionFailed`, over `PutMode::Update`: the update
that P41 left to this decision. The backends use them as follows.

* **Create-only** (`put_if_absent`) for every key, party marker and new
  record. A key that already exists means another call created it: the
  backend reads it and goes on with the winner's id. So concurrent
  creates of one key make one record, and no call fails with a conflict.
* **Update if unchanged** for every change to a record: a revoke or
  re-activation, a status or connector change, a charge, a top-up, a
  re-publish or withdrawal, a resolved request, the pending key moving to
  a new request. The backend reads the object and its version, computes
  the new record, and writes it on condition that the object is still at
  that version. A failed precondition means another write landed, so it
  reads again and recomputes. Each trait guarantee's check and change are
  inside one such write, never a read followed by an unconditional write:
  `charge` refuses or spends against the entry it read, `top_up_once`
  checks and records its key in the entry it updates, and `resolve`
  approves only the Pending request it read.
* **No deletes on the request path.** `object_store` has no conditional
  delete, so a delete could remove an object another call has just
  rewritten. A state change is an update, and a pending key that names a
  resolved request moves to the next one by an update.
* **Key, markers, record.** A creation writes its key, then its party
  markers, then its record, each create-only. A key whose record is
  missing is a creation in progress or one that stopped: the next call
  that needs the key finishes it, and the first record written wins.
  Readers skip a marker whose record is missing.
* **Retries.** A call retries a failed precondition while other writes to
  the object keep landing; the route's time limit bounds it. Cloud
  Storage accepts about one write per second to one object and answers
  faster ones with 429, which the client retries with backoff
  (`STORAGE_*` settings), so writes to one grant's budget take turns at
  that rate.

A grant and its budget stay two records, as the traits are, and each step
of a grant path is one conditional write to one of them. One record for
both would make a grant and its funding one write, but it changes the
traits and every caller, and every charge would then queue behind revokes
on one object. The half-finished states two records allow, an active
grant with no budget and a re-activated grant whose funding failed, are
the ones the API already settles (P27). P62 replaces the in-process lock
that serialises the grant paths, which holds on one instance only, with
writes that report what they found.

### Records

* **Stored forms.** Each record kind has a stored form of its own,
  separate from the API types, so a change to a response is not a change
  to storage. A stored form carries its schema version (`"schema": 1`)
  and is read with unknown fields refused, so a record a newer writer
  extended is unreadable rather than read as an older shape.
* **Text and times.** Text is a JSON string, as the API bounded it, and a
  time an RFC 3339 string, as the types hold it now.
* **Numbers.** `limit` and `spent`, which `top_up` raises by `additional`
  and saturates at `u64::MAX`, a listing's `license_fee_cents`,
  `compute_rate_cents` and `grant_budget`, and an approval's
  `approved_budget` are `u64` in Rust and JSON integers in a record,
  written and read by `serde_json`, which keeps every `u64` exact. A
  saturated limit is stored as 18446744073709551615. No value passes
  through a signed or floating-point type. A value that is not an integer
  from 0 to `u64::MAX` (negative, fractional, in exponent form or out of
  range) makes the record unreadable. The arithmetic stays in Rust: a
  charge checks `remaining() >= cost` before adding to `spent`, so `spent`
  never exceeds `limit`, and a top-up uses `saturating_add`. A reader that
  parses numbers as doubles, as a browser does, holds an integer exactly
  only up to 2⁵³ − 1. Only the backends read records; the portal shows the
  API's numbers, so a larger budget is displayed rounded.
* **Unreadable means unavailable.** A record that does not parse, names a
  schema version the binary does not read, or contradicts itself (a
  budget with `spent` above `limit`, a key naming a record of other
  parties) fails the call with `Unavailable`: closed, never treated as
  absent.

### Schema versions and migrations

* `control/registry/schema.json` holds the store's schema version: the
  last migration applied. A binary reads one version, *N*.
* At startup, before serving: with no schema object the store is new, and
  the binary writes *N* create-only. At *N* it serves. Older, it applies
  each migration in order up to *N*, then moves the schema object to *N*
  with an update-if-unchanged write. Newer, or unreadable or unreachable,
  it refuses to start, with a `service.start` "denied" event naming both
  versions.
* Migrations are forward-only, with no down migration, so a store that a
  binary has migrated never runs an older binary again; a deployment fixes
  forward. A migration rewrites each record it changes with an
  update-if-unchanged write, keyed on the record's own version, so one
  that stops partway, or that two instances start at once, moves each
  record once when run again. The schema object moves last.
* Every change to a stored form's fields takes a new version, since
  readers refuse unknown fields. An instance of the previous version that
  is still running reads a migrated record as unreadable and answers 502
  until it is replaced.

The first version is 1, with no migration.

### Errors

Every registry trait's error type has an `Unavailable` variant
(`TenancyError`, `BudgetError`, `CatalogError`): the store failed, could
not be reached, or holds a record the backend cannot read.

* A backend maps `StorageError::Unavailable` and `Fatal`, an unreadable
  record, and a write it cannot complete to `Unavailable`. `NotFound` on
  a record looked up by id is absence (`None`), and `AlreadyExists` and
  `PreconditionFailed` are lost races the backend settles, never errors.
  The traits have no conflict variant.
* `platform-api` answers `Unavailable` with 502 (`ApiError::Backend`),
  never the 404 of an unknown record, the 403 of a query without a grant
  or the 429 of a spent budget. Transient and permanent failures get the
  same answer: unlike a vault route's transient 503, a registry route
  promises no retry time.
* A research query whose charge fails this way gets 502 and a
  `research.budget` "failed" event (`charge failed … reason=ledger_unavailable`),
  not the 429 and "exhausted" or "no ledger entry" detail of a refusal.
* A call that fails may still have been applied: the write reached the
  store and its answer was lost. Idempotent calls converge when retried.
  `charge` and `top_up` are not idempotent. A failed charge may have spent
  the unit, which is never refunded, and a sealed request keeps its nonce,
  so the same envelope is not charged twice. A steward who retries a
  top-up after a 502 may add it twice, and reads the standing first
  (`GET /api/v1/grants/{grant_id}/budget`).

### Tests

* Every test runs the backends over `ObjectStoreVault` on `object_store`'s
  in-memory store, so `cargo test --workspace`, in `scripts/check.sh` and
  on every CI runner, `macos-latest` included, runs the conformance checks
  and the restart tests: a second backend over the same in-memory store
  reads what the first wrote. No service container, no gated job.
* The in-memory store matches an update against the object's e-tag and
  GCS against its generation, so the backend passes both from its read
  (`ObjectMeta::e_tag` and `version`), and a test wraps the store to check
  that every update carries both.
* fake-gcs-server ignores generation preconditions, so GCS itself is
  checked by hand against the P12 development bucket, as create-only
  writes are (`docs/TESTING.md`): two updates from the same read, of which
  the second must fail with `PreconditionFailed` and leave the first.

### Backups

The bucket has Object Versioning on: every overwrite and delete keeps the
previous generation as a noncurrent version, and a lifecycle rule per
prefix (`matchesPrefix`) deletes noncurrent versions after a retention
period that P76 sets. A point-in-time copy of the registries is, for each
object under `control/registry/`, the generation live at that time. P76
builds the backup and restore procedure on it. A restore of older records
rolls back spend and revocations unless that procedure prevents it.

Versioning covers the whole bucket, so deleted and pruned ciphertext under
`tenants/` also stays for its prefix's retention period, which P76 sets
with P42 (dataset deletion).

### What an operator who can write the bucket can do

The records are plaintext JSON and unsigned. Whoever can write objects
under `control/registry/`, the operator or a stolen credential, can do the
following without going through the API, so no `SECURITY_AUDIT_EVENT`
records it:

* reset or raise a grant's budget, or put back an older version of its
  entry, so the budget the steward set no longer bounds differencing;
* un-revoke a grant, or forge one for any steward, researcher and
  dataset, so a researcher queries a dataset its steward never granted or
  no longer grants;
* rewrite access requests, listings and their data dictionaries, and
  tenants' status;
* delete records, which denies access (availability is not a goal of this
  release).

None of it reads a row: every query still passes the enclave's grant
check, plan gate, p% rule and cohort suppression, and the data stays
sealed. The operator can also read every record: each tenant's
subscription, customer and plan, who holds grants on whose datasets, each
grant's limit and spend and, through the noncurrent versions, when each
charge was made, and listings and access requests with their notes.

`docs/THREAT_MODEL.md` records this as a residual risk (A2, "Rewrite the
registry"). Bucket IAM limits who can write, and Cloud Storage's Data
Access audit logs, where enabled, record each object write (P64, P77).
The closure, proposed outside v1:

* **Steward-signed grants.** The steward's browser signs each grant and
  revocation with a key enrolled like its HPKE key, and the enclave checks
  the signature, and that no later revocation exists, before a query.
* **Ledger anti-rollback.** The enclave authenticates each budget entry
  with a key only the attested workload holds (released as data keys are,
  ADR 0004), so a forged or rewritten entry fails closed, and binds it to
  a counter the operator cannot rewind, so an older authentic entry does
  too.

### Dependencies

No new crate. The backends use `object_store`, `serde_json` and `sha2`,
which the workspace already has and `backend/deny.toml` already accepts.
`platform-tenancy` gains a dependency on `platform-storage`.

## Consequences

* Tenants, grants, budgets, listings and requests survive restarts, and
  every instance reads the same state.
* A research query's grant check reads two objects, and its charge reads
  one and writes it. Listing a tenant's grants or requests lists its
  markers and reads each record; listing the catalog or the tenants reads
  every listing or tenant.
* A grant's charges, top-ups and approvals take turns at about one write
  per second. A burst of queries on one grant waits on the client's
  retries and, past the route's time limit, fails.
* Every guarantee rests on the store's conditional writes, which the
  in-memory tests cannot show for GCS. The manual check against a real
  bucket is needed whenever the backend or `object_store` changes.
* An operator who can write the bucket can lift a budget or a revocation
  (residual risk above).
* `control/tenants/{tenant}.json`, the provisioning marker nothing reads,
  is redundant once tenant records are durable, and P62 removes it.
