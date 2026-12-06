# QuackXide — Project Scope

The work that takes QuackXide to its first production release, and the
definition of done for it. The USF core contribution team owns this scope
(see `CONTRIBUTORS.md`).

QuackXide is a secure database and data-processing system for sensitive and
protected data: encrypted in, at rest, and out, with plaintext confined to
attested enclave memory for one query. See `README.md` for the overview.

## Engineering goals

QuackXide is built to run in real-world production environments, not as a
proof of concept. Every change is judged against five goals:

| Goal | What it means here |
| --- | --- |
| **Security** | The invariants above hold on every path, including failure paths. Fail closed. Established cryptography only. |
| **Efficiency** | Plaintext and key material live for the shortest possible time; columnar storage and query pushdown keep decrypt-and-scan work to what the query needs. |
| **Speed** | Query latency and encryption throughput are measured, benchmarked, and tracked for regressions. |
| **Reliability** | Durable state, restart safety, idempotent operations, clear error semantics, and observability through the audit stream and operational logs. |
| **Real-world operation** | Reproducible deployment on confidential-computing hardware, configuration from the environment, documented operations. |

## Starting point

The architecture is implemented and tested end-to-end against synthetic data
(see `docs/ARCHITECTURE.md`). The tables below mark each step **Built**
(exists and is tested), **Harden** (exists; needs production-grade
completion, review, and failure-path tests), or **Build** (does not exist).

## The two lifecycles

### Dataset lifecycle (steward)

| Step | State | Notes |
| --- | --- | --- |
| Steward signs in | **Build** | Managed sign-in service. RS256/JWKS verification and a TOTP module exist; local development uses HS256 dev tokens. |
| Upload | **Harden** | Browser-side drive encryption exists (Web Crypto, per-file keys, AAD-bound chunks). Research datasets enter through connector pipelines or the steward upload route (`PUT /api/v1/datasets/{dataset}`, ADR 0012), which stores Parquet sealed in the browser, and `GET /api/v1/datasets` lists the datasets a steward holds. The research portal reads a file's footer, seals the file in the crypto worker and uploads it (ADR 0014), in `HPK1` until P36, so until then an upload is stored and listed only in development and opens only under its test key providers; it uses a development token until sign-in (P32). |
| Hybrid post-quantum encryption | **Build** | X25519 + ML-KEM-768 key encapsulation; Ed25519 + ML-DSA-65 signatures. Tenant envelopes are hybrid (`HPK2`) on the backend; the browser is X25519 until P36. No silent downgrade to classical-only. |
| Encrypted storage | **Harden** | `VaultStore` with GCS and in-memory backends; typed tenant paths. |

### Research lifecycle (researcher)

| Step | State | Notes |
| --- | --- | --- |
| Portal and sign-in | **Harden** / **Build** | Portal components exist; sign-in shares the managed sign-in work above. |
| Grant check | **Harden** | `GrantRegistry`, steward-scoped, revocable, no existence oracle. |
| Attestation | **Build** | Verification of Google's Confidential Space attestation token on Intel TDX (ADR 0004). The provider currently refuses (fails closed). |
| Key release | **Build** | Production `EnclaveKeyProvider`: Cloud KMS unwraps each dataset's data key only for the attested workload (ADR 0004). Query endpoints return 503 until wired; the path is proven by `DevKeyProvider` and `query-demo`. |
| Query | **Harden** | DataFusion inside `QueryScope`, plaintext zeroized after use; a query decodes only the columns it reads, after the plan gates; per-query time, memory, input, decode and result limits, and nothing spilled to disk. |
| Disclosure control | **Harden** | Plan gate, genuine-count check, `MinCountThreshold`, budget ledger. |
| Result | **Harden** | Aggregates, suppressed-row count, and remaining budget. |
| Encrypted results | **Build** | Results sealed to the researcher's key inside the enclave and opened only in the researcher's browser. A sealed research query's result leaves sealed and signed, and `enclave-check open-result` opens it; the browser does not open results yet (P56), and own-data results leave as JSON over TLS. |

### Across both lifecycles

| Item | State | Notes |
| --- | --- | --- |
| Durable registries | **Harden** | The tenant, grant, budget and catalog registries are durable, as versioned records in the vault bucket ([ADR 0016](adr/0016-registry-store.md)), and pass each trait's conformance checks on one instance and on two over one bucket; an outage is an `Unavailable` error the API answers with 502. Remaining: the manual check of GCS's conditional writes against a real bucket (`docs/TESTING.md`) and backups (P76). |
| Deployment | **Build** | Reproducible deployment of `platform-api`, with the query engine in-process, as a Confidential Space workload on an attested Intel TDX Confidential VM, with TLS terminating inside the VM and the frontend served from the same origin (ADR 0005). |
| Benchmarks | **Build** | `HPK1` and `HPK2` envelope keygen, seal and open benchmarks, research-query latency in `quackxide-engine`, and chunk encryption, the wasm module's cold start and the wasm envelope seal in real browsers exist (`docs/BENCHMARKS.md`); CI benchmarks the base and head of each pull request, native benchmarks and browser timings alike, and flags a significant regression of more than 10 % as a warning. Still to build: enclave overhead. |
| Operations | **Build** | Health checks, structured operational metrics, backup and restore of ciphertext and registries, key-rotation procedure, and a runbook. |
| DataFusion upgrade | **Built** | DataFusion 56, Arrow/Parquet 60, and `object_store` 0.14 ([ADR 0017](adr/0017-datafusion-56-upgrade.md), after [ADR 0008](adr/0008-datafusion-55-upgrade.md)); the `thrift`, `quick-xml` and `zstd` advisories cleared; disclosure allowlist and `tests/bypass.rs` verified unchanged. |
| Dominance rule | **Built** | `MIN` and `MAX` are refused, since each returns one person's value, and the p% rule releases a `SUM` or `AVG` that one or two rows dominate as null, inside the plan, so nothing above the aggregate reads the unmasked total ([ADR 0015](adr/0015-refuse-min-max-and-mask-dominated-sums.md)); `RESEARCH_DOMINANCE_PERCENT` sets *p*. |
| A test for every failure path | **Harden** | Every refusal (403, 422, 429, 503, attestation, malformed input) has a negative test. |

## Stack

Rust, Apache DataFusion, Arrow, Parquet, Axum; Intel TDX with Confidential
Space and Cloud KMS; AES-256-GCM and HPKE, with hybrid X25519 + ML-KEM-768
and Ed25519 + ML-DSA-65 as the target suites; React 19, TypeScript, Web
Crypto, Vite, Tailwind. Established
libraries only (as ADR 0007 defines them), and no silent downgrade to
classical-only cryptography.

## Constraints

* **Synthetic and public datasets only during development.** QuackXide is
  built to protect sensitive data in production; no protected health
  information or other real sensitive data touches this repository or its
  development environments. See `docs/DATA_POLICY.md`.
* **Fail closed.** Missing key material, unverifiable attestation, and
  malformed input are refused, never defaulted.
* **`scripts/check.sh` passes** before every push.

## Definition of done

The first complete release is done when all of the following hold:

1. A steward can sign in, upload a dataset that is encrypted in the browser
   under the hybrid post-quantum suite, and see it stored as ciphertext.
2. A researcher can sign in, request and receive a grant, and run an
   aggregate query that passes attestation on genuine Intel TDX hardware,
   receives the dataset key inside the enclave only, and returns a
   disclosure-controlled result sealed to the researcher's key.
3. Every step of both lifecycles is **Built**; no step returns 503 for
   missing wiring in production mode (defined in `docs/ARCHITECTURE.md`).
4. Registries are durable across restarts.
5. The system deploys reproducibly from this repository's documentation.
6. Benchmarks are committed with their method, results, and performance
   targets, and run in a way that catches regressions.
7. The system survives restarts and failures without data loss or a
   weakened invariant, and can be backed up, restored, and operated from
   the runbook.
8. Every failure path has a negative test, and the audit-coverage test
   covers every new security decision.
9. `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, and `README.md`
   describe the system as built, with no "to build" items left in the
   release scope.
10. `scripts/check.sh` passes on `main`.

## Not in v1.0

These exist in the repository or the documentation but are not part of the
first release. Each stays off or unshipped in production until a later
release takes it on.

* **Live connector sync for real tenants.** `HttpJsonSource`, persistence of
  OAuth credentials, and a sync-job registry driven by the admin connector
  toggles are deferred. `connector-worker` runs fixture jobs for
  development and the simulated TEE only: it is not a release artifact and
  is not deployed. The storage and grant model keyed by connector slug
  stays, because research datasets, listings and grants are built on it;
  the steward upload uses the same layout, as its ADR records.
* **Admin connector toggles.** Nothing reads them in v1. The toggle route
  answers 503 unless `FEATURE_ADMIN_CONNECTOR_TOGGLES=true`, which defaults
  to false.
* **Billing beyond tenant status.** The merchant-of-record webhook stays:
  it provisions tenants and applies pause, resume and cancel (ADR 0006).
  Enforcing tenant status is part of sign-in. Charging researchers the
  catalog prices is deferred; prices are recorded only.
* **Blind-index search.** The engine library stays, but no route produces
  the indexed column and there is no key management for it.
* **Closing differencing.** Query budgets bound differencing on research
  queries, and own-data queries are not bounded. A perturbation policy and
  a privacy-loss accountant are deferred; `docs/THREAT_MODEL.md` records
  the residual risk.

## Team

A core team of four. Team members
are credited in `CONTRIBUTORS.md`, the git history, `README.md`, and the
release notes in `CHANGELOG.md`.
