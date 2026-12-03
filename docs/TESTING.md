# Testing

How QuackXide is tested: where each kind of test lives, which file to copy
when adding one, the convention for negative tests and audit assertions,
and what CI cannot exercise. `scripts/check.sh` runs every layer below
except fuzzing; `CONTRIBUTING.md` lists what CI runs on each pull request.

## Test layers

| Layer | Location | Copy from |
| --- | --- | --- |
| Crate unit tests | `#[cfg(test)] mod tests` beside the code, in each crate under `backend/crates/` | `backend/crates/platform-storage/src/lib.rs` |
| Registry conformance | `backend/crates/platform-tenancy/src/conformance.rs` and `conformance/`, run from each registry backend's unit tests | `in_memory_ledger_passes_the_conformance_checks` in `backend/crates/platform-tenancy/src/budget.rs` |
| API integration tests | `backend/crates/platform-api/tests/*.rs` | `backend/crates/platform-api/tests/research_api.rs` |
| Audit assertions | `backend/crates/platform-api/tests/audit_coverage.rs` | the same file |
| Disclosure attacks | `backend/crates/quackxide-engine/tests/bypass.rs` | add a case to `CASES`, `ZK_CASES` or `DOMINANCE_CASES`, with the reason it is refused for |
| Property tests (Rust) | `proptest!` blocks inside a crate's unit tests | `backend/crates/platform-auth/src/verify.rs` |
| Property tests (TypeScript) | `frontend/src/**/*.property.test.ts` (fast-check) | `frontend/src/lib/vault/wire.property.test.ts` |
| Frontend unit tests | `frontend/src/**/*.test.ts` (vitest `node` project) | `frontend/src/lib/vault/wire.test.ts` |
| Frontend component tests | `frontend/src/**/*.test.tsx` (vitest `dom` project, jsdom) | `frontend/src/components/DrivePanel.test.tsx` |
| Browser tests | `frontend/src/**/*.browser.test.ts` (vitest `browser` project, Playwright) | `frontend/src/lib/crypto/worker.browser.test.ts` |
| Fuzz targets | `backend/fuzz/fuzz_targets/` | `backend/fuzz/fuzz_targets/jwt_verify.rs` |

### Crate unit tests

Test one crate's logic without the HTTP layer. Run them with
`cargo test -p <crate>` from `backend/`.

### Registry conformance

`platform_tenancy::conformance` holds the checks a registry backend must
pass, one suite per trait, written once against the trait object:
`tenant_registry_conformance` (which also takes the connectors the
registry seeds), `grant_registry_conformance`, `budget_ledger_conformance`
and `catalog_registry_conformance`. They check what each trait's
documentation promises, and hold what were the registries' unit tests. A
new guarantee on a trait gets a check there, not a unit test beside one
backend.

* **Races.** Each idempotent call (provision, grant create and
  `create_unless_revoked`, budget open and keyed top-up, publish, access
  request) runs 16 times at once, and the check requires one record and
  every caller to get it. Sixteen concurrent plain top-ups must each add
  once.
* **No oracle.** A steward-only action (revoke, unpublish, resolve) by
  another tenant and one naming an unknown id get the same answer, and
  leave the record unchanged.
* **Budgets.** Spend never falls and never passes the limit, a refusal
  spends nothing, `open` never resets spend, and a top-up saturates and
  never lowers the limit. `budget_ledger_conformance` also releases 256
  one-unit charges at once on a grant of 64 units and asserts that exactly
  64 succeed, each seeing a different spend from 1 to 64, that the rest
  are refused as exhausted with the exhausted standing, and that spend
  ends at the limit.

Each check uses ids of its own, so a suite's checks share one instance. A
backend's unit tests call each suite on a new, empty instance from a
multi-thread runtime (`#[tokio::test(flavor = "multi_thread")]`), as the
`InMemory*` types' do; a suite refuses a current-thread runtime, where
the racing calls would take turns. The module exists only with the
test-only `test-support` feature; `platform-tenancy` lists itself as a
dev-dependency with that feature on, so test builds enable it.

A durable backend (`platform_tenancy::store`, ADR 0016) runs on
`ObjectStoreVault::new_in_memory()`, so its tests need no service and run
on every CI runner. Copy `store/tenants.rs`'s tests, which run:

* the suite on one instance, and again on two instances over one vault
  that take turns call by call (`TakingTurns`), so every check reads
  through one instance what the other wrote and racing calls land on
  both;
* a restart test: write through one instance, drop it, open the store
  again over the same vault and read everything back;
* fail-closed tests: a record that does not parse, names another schema
  version, carries an unknown field or contradicts itself (another id
  than its path's, a key naming another party's record) makes every call
  that reads it `Unavailable`, and so does a vault that is down
  (`store::testing::FailingVault`);
* partial failures: a vault that refuses writes after the first few, and
  a retry that finishes what the failed call started.

The grant paths span two stores, so `research_api.rs` also runs them on the
durable stores (`common::durable_stores`). `RegistryFaults` fails the next
writes under one registry prefix (`GRANT_RECORDS`, `BUDGET_ENTRIES`), which
cuts a direct grant, a re-grant or an approval off partway, and each test
then checks that the retry converges. `two_instances` builds two apps over
one registry store, each with its own locks, as two instances behind a
load balancer; their tests run conflicting grant paths on both at once, on
a multi-thread runtime so the requests run in parallel, and check that no
budget is dropped or added twice. `RevokeAfterDecision` lands another
instance's revoke between an approval's decision and its re-activation.

### API integration tests

Each file builds the full router with `platform_api::build_app` and sends
requests through `tower::ServiceExt::oneshot`, so no port is bound. Tests
that need research access build it with `platform_api::dev::DevResearchStack`,
the same wiring the `devstack` server runs; `research_api.rs` is the
template:

* `DevResearchStack::new()` is an in-memory vault with no tenant keys, and
  `with_vault` takes another vault (for example one that fails some
  writes);
* `commit_snapshot` seals a dataset to a tenant's keypair, commits it as
  that tenant's connector snapshot, and keeps the keypair so queries can
  open it;
* `register_key` keeps a tenant's keypair without writing anything, for
  data that arrives later through the upload route;
* `query_service` runs research queries through the `ResearchService` it
  is given, on the simulated TEE: simulated tokens, with keys from the
  in-process key-release stand-in. Give `AppState::research` the same
  `Arc`, as `common::research_app` does, so the research routes and the
  research query share one set of grants and budgets. Build the service
  over the stack's vault (`stack.vault()`), so publishing a listing sees
  the stack's snapshots;
  `query_service_with_attestation` takes the attestation provider and
  whether attestation is required, for attestation-refusal tests, and
  opens keys from process memory.

`platform_enclave::simulated_token::TamperedTokenProvider` produces each
token the verifier must refuse (`Tamper::ALL`), for refusal tests.

`platform_api::dev` exists only with the `dev` feature. `platform-api`
lists itself as a dev-dependency with that feature on, so test builds
enable it and `cargo test` needs no flag.

`tests/common/mod.rs` holds the shared helpers; a test file uses them with
`mod common;`. It has the HS256 token minters (`token_for`, `admin_token`,
taking the file's secret), the request helpers (`send`, `send_with_headers`,
`send_json`, `call`, `post`, `post_query`), the app builders (`app_state`,
`synced_vault`, `research_app`, `research_app_with_stores`,
`research_app_over`, which also takes the vault and the attestation
provider, and `upload_research_app`), the steward upload
helpers (`sealed_upload` and `cohorts_upload` seal a body as the browser
does, with `platform_api::dev::seal_upload`, which the `seal-upload` tool
of the simulated TEE also runs; `put_upload` sends it, `next_version`
picks a newer snapshot version), `FlakyVault`, an in-memory vault that
fails the operations chosen in `Faults` with a transient (`outage`) or
permanent (`misconfigured`) storage error, and `RegistryOutage`, which
implements every registry trait and fails each call with its
`Unavailable` error, for `research_app_with_stores` or a
`ProvisioningService`; each registry has an outage test that asserts the
502. Use them rather than writing new ones, and add a helper
there when a second file needs it. Tests that need RS256 tokens use its
`rs256_token` and `rs256_verifier` (see [Managed sign-in](#managed-sign-in)).

### Audit assertions

`platform_telemetry::capture::AuditCapture` records the
`SECURITY_AUDIT_EVENT` records emitted while it is installed. Install it on
the first line of the test, run the flow, then assert:

```rust
let capture = AuditCapture::install();
// ... drive the flow ...
assert!(capture.contains("auth.decision", "denied"), "{:?}", capture.events());
```

Two rules come from `backend/crates/platform-telemetry/src/capture.rs`:

* **Single-threaded.** The capture is thread-local. Use plain
  `#[tokio::test]` (current-thread runtime), never
  `flavor = "multi_thread"`, and do not emit from spawned threads.
* **Process-exclusive.** Only one capture is active per process; `install`
  blocks until any other capture is dropped. Keep the capture alive until
  the last assertion, and do not install a second one in the same test.

### Disclosure attacks

`bypass.rs` runs adversarial queries against the zero-knowledge and research
gates, over the fixture in `quackxide-engine/tests/common/mod.rs`. Each case
must be refused for the reason it names (`Refused("join")`, the code the
API returns as `reason`) or return only rows with `n >= K` that carry no
identifier or small-cohort value, and every reason has a case
(`every_refusal_reason_has_a_case`). An accepted case also runs over
tables of identical rows (one row, and `K + 1` copies of it, for each
department), where it must count each row at most once and count some
row, so no accepted shape returns overlapping groups. A dominated sum is
not a value that check can recognise, so `DOMINANCE_CASES` compare whole
results. A new disclosure rule or query shape adds cases here, not a new
file, and a new refusal reason adds its code to `PlanRefusal` or
`DisclosureRefusal`, a case here and an example in
`docs/RESEARCHER_GUIDE.md`. `researcher_guide.rs` runs every SQL example in
that guide over the same fixture and checks the outcome its first comment
line states (`-- Rows:`, `-- Suppressed:`, `-- Refused:` or
`-- Error: query_invalid`), and that every reason has an example.
`disclosure.rs` beside it covers the gate's expected behaviour, and
`docs/THREAT_MODEL.md`'s A1 table names the tests behind each control:
name a new test there when it covers a row.

### Property tests

Use them for parsers, encoders, and verifiers where the claim is "for every
input": round-trips, and "arbitrary input is never accepted". Rust uses
`proptest` inside the crate's unit tests. TypeScript uses fast-check in a
`*.property.test.ts` file next to the module it tests.

### Frontend tests

`frontend/vite.config.ts` defines four vitest projects. The `node` project
runs `*.test.ts` and has no DOM. The `dom` project runs `*.test.tsx` under
jsdom with `src/test/setup.ts`. Run both with `npm test` from `frontend/`.

The `browser` project runs `*.browser.test.ts` in real headless browsers
through Playwright with little mocked: the module crypto worker, Web
Crypto keys and IndexedDB are real, and the attestation test stubs only
`fetch`. The worker loads the wasm modules (build them
first with `scripts/build-wasm.sh`), but no browser test seals with the
seal module yet. It needs no backend. Failure screenshots and Playwright traces go to
`frontend/.vitest/`, which the `browser` workflow keeps when a job fails. `npm test` does not run it;
from `frontend/`:

```sh
npx playwright install chromium firefox webkit   # once
npm run test:browser                              # Chromium
BROWSERS=chromium,firefox,webkit npm run test:browser
```

The `seal` project runs `*.browser.perf.ts` in headless Chromium: the
wasm envelope seal benchmark, which needs generated data, so run it through
`scripts/bench-wasm-seal.sh` (`docs/BENCHMARKS.md`). `npm test`,
`npm run test:browser` and `npm run bench:browser` never run it.

The `e2e` project runs `e2e/**/*.e2e.ts` in Node, driving Chromium with
Playwright against the production build and a real API. Run it through
`scripts/test-browser-e2e.sh` from the repository root, with Docker and
Playwright's Chromium: the script starts `sim-attestation`,
`key-release-service` and `enclave-api` from
`docker-compose.simulated-tee.yml`, mints a steward token with `devtoken`,
builds the frontend in `http` vault mode with that token and serves it with
`vite preview`. The spec enrolls the browser's key from the Drive tab and
uploads `fixtures/parquet/upload-cohort.parquet` from the steward's upload
form. The script then copies `enclave-api`'s vault and requires exactly the
upload's object and manifest as `HPK2` envelopes, its record, and the
enrolled key, with no Parquet anywhere (`scripts/check-vault.sh`, shared with
`scripts/test-simulated-tee.sh`). The `e2e (chromium)` job of the `browser`
workflow runs it and keeps the Playwright trace from `frontend/.vitest/e2e/`
when it fails. `npm test` never runs it.

The researcher's lifecycle in the browser is not covered yet; see
[Acceptance tests](#acceptance-tests-for-definition-of-done-items-1-3).

### Browser timings

`npm run bench:browser` (from `frontend/`) is a Vitest bench in the
`browser` project (`src/lib/crypto/timings.browser.bench.ts`). It times
chunk encryption (`encryptPayload` at 4 KiB and 4 MiB) and the wasm
envelope module's cold start, the load plus the first seal, because V8
compiles wasm functions on their first call. `BROWSERS=chromium,firefox,webkit`
runs the other browsers, one after the other. `npm test` and
`npm run test:browser` never run it: bench files have their own glob,
`*.browser.bench.ts`, which only `vitest bench` reads.

Browsers coarsen `performance.now()` (to 1 ms in Firefox and WebKit), so one
call per sample would read as zero. Each sample is instead a batch of calls
that lasts at least 50 ms, reported as its per-call mean, and the bench
takes 64 samples. Vitest's bench reports p50 and p99 (tinybench has no p95)
over those batch means, so a slow single call is averaged away; read them as
the spread of the typical cost, not as per-call tail latency. The cold start
is one sample per page, reported as one value. The timings run on the page's
main thread, while the app does this work in the crypto worker.

The numbers are report only. The `browser` workflow writes them from
Vitest's JSON output, with the runner's CPU, the browser version and the
module's raw and gzipped size, to each run's job summary: Chromium on pull
requests, and Chromium, Firefox and WebKit on `main`, nightly and on demand.
The step fails, without failing the run, if the bench run fails or prints no
results. Recorded numbers belong in `docs/BENCHMARKS.md`. On a pull request
that touches the timed code, the `bench` workflow's `browser-timings` job
also times them in Chromium at the base commit and the head, and flags a
significant slowdown of more than 10 % as a warning ("Comparing a change"
in `docs/BENCHMARKS.md`, which also says how a new benchmark joins it).

### Envelope vectors

`fixtures/envelope/` holds the vectors that keep the browser and the backend
on one envelope format. `hpk2.json` (test-only recipient keys derived from
published seeds, enrollment keys, `info` strings, research-query bindings,
and envelopes that open or must fail, among them a real `HPK1` envelope)
is written by `backend/crates/envelope-wasm/tests/vectors.rs`,
which fails when the file and its generator disagree; regenerate with
`UPDATE_ENVELOPE_VECTORS=1 cargo test -p envelope-wasm --test vectors`.
`hpk2-browser-sealed.json` holds envelopes sealed by the wasm module
(`node scripts/browser-sealed-vectors.mjs` from `frontend/`, after
`scripts/build-wasm.sh`), which the Rust test must open.
`frontend/src/lib/crypto/envelope.test.ts` checks the same files against the
wasm module, and `platform-api/tests/envelope_vectors.rs` runs the
enrollment cases through the enrollment route and the badly framed
envelopes through the upload route.
`hpk2-browser-upload.json` is a whole upload body sealed by the browser's
upload code (`WRITE_UPLOAD_VECTORS=1 npx vitest run --project node
src/lib/crypto/datasetUpload.vectors.test.ts` from `frontend/`), which
`platform-api/tests/dataset_upload_api.rs` stores through the upload route
and queries.
`hpk2-kem.json` (X-Wing known-answer values from `@noble/post-quantum`) and
`hpk2-js-sealed.json` (`HPK2` frames sealed by `hpke-js`, plus negatives)
come from implementations other than ours (ADR 0007); regenerate them with
`node scripts/hpk2-vectors.mjs` from `frontend/`, and
`backend/crates/platform-crypto/tests/hpk2_vectors.rs` checks them.

`fixtures/attestation/bundles.json` holds the evidence-bundle cases of ADR
0010 (`bound`, `other`, `loosened`, `hpk1`: each a bundle without its token
plus the container env and binding nonce the token must carry) and the simulator's image digest, for the Rust and
TypeScript verifier tests. Regenerate it with
`cargo test -p platform-enclave --test attestation_vectors -- --ignored write_vectors`
from `backend/`. It holds no tokens: each test mints one at run time.

### Sealed result vectors

`fixtures/research/sealed-results.json` holds a research request (tenant,
grant, request nonce, SQL), a test-only recipient key and enclave
result-signing keys derived from published seeds, the result `info`, and
sealed responses that open or must be refused, each with the step that
refuses it: unknown version, another key set, a malformed frame, a
classical-only (`HPK1`) frame, an unsigned, tampered or wrongly signed
result, one for another nonce, grant, query or researcher, one sealed to
another key, and one that is not a result. It is written by
`backend/crates/enclave-check-wasm/tests/sealed_results.rs`, which runs the
browser's checks in Rust and fails when the file and its generator
disagree; regenerate with
`UPDATE_RESEARCH_VECTORS=1 cargo test -p enclave-check-wasm --test sealed_results`.
`frontend/src/lib/crypto/researchResult.test.ts` opens or refuses every
response with the wasm builds, and `platform-api/tests/research_result_vectors.rs`
checks that the server's `result_info` builds the recorded `info` and that
every response has the route's shape.

### Parquet schema vectors

`fixtures/parquet/` holds small synthetic Parquet files whose schema the
steward's browser and the enclave must read alike (ADR 0014), and
`schema-vectors.json` what each side does with each: the schema both
declare, or why each refuses. The generator is in
`backend/crates/quackxide-engine/tests/parquet_schema_vectors.rs`; rerun it
with `cargo test -p quackxide-engine --test parquet_schema_vectors --locked
-- --ignored` after changing a case. That test runs the enclave's own
declared-schema check on the files and fails when the JSON and the
generator disagree; `frontend/src/lib/datasets/footer.test.ts` checks the
browser's footer reader against the same files. Add a vector whenever a
writer turns up a schema the two could read differently.

### Fuzz targets

`backend/fuzz` holds the targets for the untrusted-input parsers. It sits
outside the backend workspace and needs a nightly toolchain and
`cargo install cargo-fuzz`:

```bash
cd backend/fuzz
cargo +nightly fuzz run <target>
```

Every pull request checks that each target compiles (`cargo check
--manifest-path backend/fuzz/Cargo.toml --locked --bins`, on stable), and
the targets run weekly in CI.
A new parser of untrusted input gets a target.

## Negative tests and audit assertions

Definition-of-done item 8 (`docs/PROJECT_SCOPE.md`) requires a negative test
for every failure path, and an audit assertion for every security decision.
The PR that adds a refusal adds both, and ticks the matching line in the
refusal checklist in P78.

**Naming.** The name states what is refused and the outcome, as a sentence
in snake_case: `<subject>_is_refused`, `<subject>_is_rejected`,
`<subject>_is_<status>`, or `cannot_<action>`. For example:
`ungranted_research_query_is_forbidden`, `requests_without_a_token_are_401`,
`cannot_grant_to_self`. Do not use the prefixes `test_` or `negative_`.

**Placement.**

| The refusal comes from | The negative test goes in |
| --- | --- |
| An API route | the `platform-api/tests/` file for that route module (`drive_api.rs`, `research_api.rs`, `catalog_api.rs`, `admin_api.rs`, ...), next to its happy-path test |
| The disclosure gate | `quackxide-engine/tests/bypass.rs`, as a new case |
| One crate's own logic | that crate's `#[cfg(test)] mod tests` |
| The frontend | the component's or module's `*.test.ts(x)`, asserting the rendered error state |

Each test asserts the exact status code, not only that the request failed.
A table of inputs inside one test is fine when the refusals share a cause,
as in `malformed_inputs_are_rejected` in `drive_api.rs`.

**Audit assertions.** Assert every new `audit_kind`, or new outcome of an
existing one, in `audit_coverage.rs`. Assert both outcomes: `ok`, and
`denied` or `miss`. Add the assertion to the test for that flow, or add one
test per new flow, named `<flow>_is_audited` (for example
`attestation_refusal_is_audited`). A kind that tests cannot emit
(for example `service.start`, which only the binaries emit) is listed in P78
with the reason.

## What CI cannot exercise

GitHub-hosted runners have no Intel TDX hardware, no account at the managed
sign-in provider, and no GCS bucket. These substitutes are agreed for every
test. The issues named below build them; this guide only records the choice.

### Confidential Space on TDX

* **In CI:** recorded Confidential Space attestation tokens, captured on
  the TDX cloud environment (#36 phase B, and P48) and checked by the
  token verifier (P47). The simulated TEE (P84, #49) issues
  Confidential Space-shaped tokens and runs the same verifier and release
  policy for development and lifecycle tests. In tests, sign tokens with
  `platform_enclave::simulated_token::TokenSigner` (feature `simulated`,
  on in every test build) and verify them with a `TokenVerifier` built from
  its `jwks()`; `with_claims` reuses the key for tamper cases.
* **On hardware:** the manual or dispatched hardware test job (P71).

### Managed sign-in

Generate an RS256 key in the test with the public
`platform_auth::generate_rs256_keypair`, sign tokens with
`TokenSigner::rs256_from_pem`, and verify with
`JwtVerifier::rs256_from_jwks`. `rs256_token` and `rs256_verifier` in
`platform-api/tests/common/mod.rs` do this, with the keypair generated once
per test binary in a `OnceLock`. Do not use `keygen::fixtures`: it is
`#[cfg(test)]` and private to `platform-auth`.

### GCS

Use the in-memory `ObjectStoreVault::new_in_memory()`. For a storage
failure seen by the API, use `FlakyVault` from `tests/common/mod.rs`; each
drive operation has an outage test in `drive_api.rs`. To check how an
`object_store` error is classified, wrap a store and pass it to
`ObjectStoreVault::new`, as `FaultyStore` in `platform-storage/src/lib.rs`
does. Timeouts and retries need the real HTTP client: point
`ObjectStoreVault::new_gcs_with_emulator` at a local listener that stalls or
answers 503, as `fake_gcs` in `platform-storage/src/lib.rs` and
`stalled_storage_fails_within_the_documented_bound` in `drive_api.rs` do.

`InMemory` enforces `VaultStore::put_if_absent` and `put_if_unchanged`
natively, matching an update against the object's e-tag, but the GCS
emulator does not: fake-gcs-server ignores `ifGenerationMatch`. GCS
matches an update against the object's generation instead, so
`updates_name_the_e_tag_and_the_generation_they_read` in
`platform-storage/src/lib.rs` wraps the in-memory store to keep a
generation per object, as GCS does, and checks that every update names
both fields of the read. Check both writes against a real bucket by hand
(the P12 development bucket) whenever the conditional-write path, a
registry backend or the `object_store` version changes:

* write an object with `put_if_absent` and then write it again: the second
  write must fail with `StorageError::AlreadyExists` and leave the first
  object unchanged;
* read it with `get_versioned` and make two `put_if_unchanged` writes from
  that one read: the first must succeed, and the second must fail with
  `StorageError::PreconditionFailed` and leave the first write's bytes.

## Acceptance tests for definition-of-done items 1-3

* **P72:** browser end-to-end tests in CI. Stage A runs the crypto worker
  and keystore in real browsers. Stage B runs the lifecycles against the
  simulated TEE: so far the steward's upload, stored as ciphertext; the
  researcher's request, query and sealed result join it as their browser
  flows land.
* **P82:** the v1.0 acceptance run. It runs P72's specs once against staging
  on genuine Intel TDX hardware, and records the evidence in the acceptance
  checklist.

If P72 moves to v1.1, the acceptance test for items 1-3 is the manual
browser run on staging that P82 records under its checklist.
