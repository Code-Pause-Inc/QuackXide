# 0017. Upgrade DataFusion to 56, Arrow and Parquet to 60, and `object_store` to 0.14

* Status: Accepted (2026-12-06, with #337)
* Date: 2026-11-30

## Context

ADR 0008 moved `datafusion`, `arrow`, `parquet` and `object_store` to 55,
59, 59 and 0.13 as one set: DataFusion's APIs take Arrow types and
`object_store` traits, so `cargo tree -d` must show one version of each.
That set kept two groups of advisories ignored in `backend/deny.toml`:

* `RUSTSEC-2026-0194` and `RUSTSEC-2026-0195` in `quick-xml` 0.39 (fixed in
  0.41), through `object_store` 0.13, which parses the object store's XML
  responses.
* `RUSTSEC-2026-0391`, `RUSTSEC-2026-0398` and `RUSTSEC-2026-0403` in
  `zstd` 0.13 and `zstd-safe` 7 (fixed in `zstd` 0.14.3 and `zstd-safe`
  8.2), through `parquet`, `arrow-ipc` and DataFusion's `async-compression`.

The current releases, DataFusion 56.0.0, `arrow` and `parquet` 60.2.0 and
`object_store` 0.14.2, carry `quick-xml` 0.41 and `zstd` 0.14.

`object_store` 0.14 also splits its `gcp` feature into `gcp-base` (the GCS
client), `reqwest` (its HTTP transport, now `reqwest` 0.13) and `aws-lc-rs`
(the crypto provider for request signing and, through `reqwest`'s `rustls`
feature, for TLS). `object_store` 0.13 used ring for both, as the rest of the
backend does, and ADR 0005 keeps the backend on one crypto provider.

## Decision

Upgrade `backend/Cargo.toml`, `backend/Cargo.lock` and
`backend/fuzz/Cargo.lock`:

| Crate | Previous | Upgraded (`Cargo.toml`) | Resolved in `Cargo.lock` |
| --- | --- | --- | --- |
| `datafusion` | `55` (`55.3.0`) | `56` | `56.0.0` |
| `arrow` | `59` (`59.3.3`) | `60` | `60.2.0` |
| `parquet` | `59` (`59.3.3`) | `60` | `60.2.0` |
| `object_store` | `0.13` (`0.13.2`) | `0.14` | `0.14.2` |

With them `sqlparser` moves from 0.62.0 to 0.63.0, `quick-xml` from 0.39.4
to 0.41.0, and `zstd` from 0.13.3 to 0.14.5 (`zstd-safe` 8.4.0). The
semver-compatible `async-compression` 0.4.54 and `compression-codecs` 0.4.49
move DataFusion's compression codecs to `zstd` 0.14 as well, so no `zstd`
0.13 remains. `rust-version` in `backend/Cargo.toml` rises from 1.94 to 1.95,
`datafusion` 56.0.0's own (`rust-toolchain.toml` pins 1.100.0).

### The GCS client stays on ring

`platform-storage` enables `object_store`'s `gcp-base`, `reqwest` and `ring`
features rather than `gcp`, so requests are signed with ring. That transport
compiles only when `reqwest` has a TLS feature, and `reqwest` 0.13's
`rustls` feature brings `aws-lc-rs`. `object-store-tls`, a workspace
dependency on `reqwest` 0.13 that no code calls, turns on
`rustls-no-provider` instead. That feature makes `reqwest` panic if it
builds a client before a rustls provider is installed, so
`ObjectStoreVault::new_gcs_with_emulator` first installs ring as rustls's
process-wide provider, unless one is installed already. The features live in
`platform-storage`, the one crate that builds a GCS client, because
`object_store`'s `reqwest` feature does not compile without that TLS
feature. The engine takes plain `object_store` for its `ObjectStore` trait
and no longer compiles an HTTP or TLS client. Neither lockfile holds
`aws-lc-rs` or `aws-lc-sys`, and `backend/deny.toml` bans both, so a
dependency change that brings AWS-LC back fails `cargo deny check`.

`reqwest` 0.13 checks the server's certificate with
`rustls-platform-verifier`. On Linux it reads the system's CA certificates
and refuses to build the client when there are none. `reqwest` 0.12, under
`object_store` 0.13, read the same certificates and also the Mozilla bundle
from `webpki-roots`, which the workspace's own `reqwest` feature
(`rustls-tls`) turned on for both. GCS is now trusted through the system's
certificates only, so the production image (P49) must carry them, as the
simulated TEE's images do (`ca-certificates`). Without them `platform-api`
and `connector-worker` fail at startup.

Rejected: the `gcp` feature, which adds AWS-LC as a second crypto library
beside ring; `reqwest`'s `native-tls`, which is OpenSSL on Linux; and a
hand-written `HttpConnector`, which needs the same TLS feature and more code.

### Default-function diff

From `SessionContext::new().state()` on each version, the same defaults as
`QueryScope`'s `SessionStateBuilder::with_default_features()`, with aliases
counted as names:

* **Table functions (2 → 2, unchanged):** `generate_series`, `range`.
* **Window functions (11 → 11, unchanged).**
* **Aggregate functions (46 → 46, unchanged).**
* **Scalar functions (261 → 262, one added, none removed):**
  `timezone(zone, expression)`, which converts a timestamp to another time
  zone. It reads only its arguments and performs no I/O. DataFusion 56 also
  plans `expression AT TIME ZONE zone` as this function, where 55 planned a
  cast to a zoned timestamp, which the expression check (ADR 0011) passed
  only on a literal. `timezone` is not in `policy::TOTAL_FUNCTIONS`, so a
  gated query that uses it or `AT TIME ZONE` is refused as
  `expression_may_fail` (checked on 56).

No table function and no I/O-capable function is new.

### Disclosure gate

`policy::PERMITTED_AGGREGATES` and the plan shapes `policy::is_aggregate_only`
accepts are unchanged, as are `disclosure::verify_count_column` and the
dominance rewrite: `policy.rs`, `disclosure.rs` and `dominance.rs` have no
edits. The engine's one change is an API migration in `lib.rs`:
`TableProvider::scan` takes its projection as `Option<&[usize]>`.
`quackxide-engine/tests/` is unchanged and passes. Every SQL string,
expected outcome and `Rows(n)` count in `bypass.rs`, `disclosure.rs` and
`engine_query.rs` holds; no case moves between `Unplannable` and a refusal,
and `two_n_columns` remains the one `Unplannable` case.

## Consequences

* `backend/deny.toml` no longer ignores RUSTSEC-2026-0194, -0195, -0391,
  -0398 or -0403. `cargo deny check` passes in `backend/`, and
  `cargo deny check advisories` in `backend/fuzz/`.
* `thrift` (GHSA-2f9f-gq7v-9h6m), `paste` (RUSTSEC-2024-0436) and
  `rustls-pemfile` (RUSTSEC-2025-0134) are in neither lockfile, and
  `.github/workflows/dependency-review.yml` has no exception for them.
* The `chrono`, `chrono-tz` and `humantime` ignores stay: DataFusion 56,
  `arrow-array` 60 and `object_store` 0.14 still depend on them.
* `cargo tree -d` shows one version each of `datafusion`, `arrow`, `parquet`
  and `object_store` in `backend/` and `backend/fuzz/`. New duplicates are
  `reqwest` 0.12 and 0.13 (the workspace's own HTTP clients stay on 0.12),
  `parking_lot` 0.12 and 0.13, and `lock_api` 0.4 and 0.5; `cargo deny`
  warns on duplicates and does not fail.
* `rustls-platform-verifier` 0.7 comes in with `reqwest` 0.13. The
  `jni` and `webpki-root-certs` crates it locks are for Android and wasm32,
  which the backend does not build.
* The conditional writes ADR 0016's registry store relies on are the same in
  `object_store` 0.14: GCS gets a create-only write as
  `x-goog-if-generation-match: 0` and an update-if-unchanged write
  (`PutMode::Update`) as the object's generation, and the in-memory store
  enforces both. The simple upload (`PUT /{bucket}/{object}`) is also
  unchanged, so `fake-gcs-server` still refuses it (#153).
* parquet 60 converts a file's embedded `ARROW:schema` with arrow-ipc's
  `try_fb_to_schema`, which returns an error where 59's `fb_to_schema`
  panicked on a schema it could not convert (a list without its child, an
  unknown time unit, a decimal out of range). `QueryScope` therefore
  refuses such an upload as a stored fault (`QueryError::Parquet`, 502)
  instead of panicking (#303). The schema vector
  `hint-list-without-child.parquet` and
  `an_embedded_schema_the_reader_cannot_convert_is_refused_in_the_enclave`
  hold it; on parquet 59 the same footer read panics.
* The engine benchmarks (`docs/BENCHMARKS.md`) are within the 10 % rule on
  one machine (Apple M4, `scripts/bench-compare.sh`): `filter` is 3 to 4 %
  faster at every size, `count` 4.6 % faster at 10 000 rows and within
  ±0.5 % at the other sizes.
