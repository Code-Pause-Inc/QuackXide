# QuackXide — Threat Model

What QuackXide protects, from whom, how, and what it does not claim. Read
with `docs/ARCHITECTURE.md`, which describes the mechanisms named here.
Where a control is not yet built, this document says so; the current state
is also listed under "Status and known limitations" in `README.md`.

## Design goal

Data goes in. Analysis comes out. The dataset doesn't.

Trusted research environments trust the researcher (who sees rows), the
reviewer (who checks exports by hand), and the operator (whose disks hold
plaintext). QuackXide replaces each with a mechanism: researchers never
receive rows, disclosure control runs in the query engine, and the operator
never holds a key that opens the data. Every control below is held to
production requirements, including its failure paths.

## Assets

| Asset | Where it lives | Protection |
| --- | --- | --- |
| Dataset plaintext | Steward's browser before upload; enclave memory during a query | Never persisted in the clear; zeroized after use |
| Dataset ciphertext | Object store (`tenants/{t}/…`) | HPKE envelopes / AES-256-GCM, context-bound AAD |
| Steward HPKE private keys | Steward's browser: encrypted in IndexedDB under a non-extractable Web Crypto seed key, AAD-bound to tenant and public key (ADR 0007); plaintext only in the crypto worker and wasm memory for one open, then zeroed | Never sent to the server; a copy of the IndexedDB records is useless off the device (see residual risks) |
| Researcher result private keys | Researcher's browser, held as steward keys are (ADR 0007); results open there, in the crypto worker (P56) | Never sent to the server; the enclave seals each sealed research query's result to the enrolled public key (ADR 0010), and the worker opens it only after both signatures verify over the `info` it recomputes from its own request. Losing the device loses every result sealed to it (`docs/RESEARCHER_GUIDE.md`, "If you lose this device") |
| Dataset data keys | Beside each dataset, wrapped to a Cloud KMS key; unwrapped only in enclave memory for one query | KMS decapsulates only for the attested workload (ADR 0004); its private key cannot be exported |
| Research grants and budgets | `platform-tenancy` registries: versioned records in the vault bucket (ADR 0016) | Steward-scoped; no existence oracle; every backend passes the conformance checks; records in the bucket are plaintext and unsigned (see residual risks) |
| Aggregate results | Researcher portal | Plan gate, genuine-count check, cohort suppression, budget |
| Audit stream | `SECURITY_AUDIT_EVENT` log target | Identifiers and outcomes only; no content |
| Platform credentials | Environment (`JWT_*`, webhook secrets) | Never committed; the configuration copy is a `SecretString`, zeroized on drop and redacted in `Debug`; the environment copy remains (see residual risks) |

## Principals

* **Steward** — owns a dataset and holds its key. Publishes listings,
  grants, meters, and revokes researcher access.
* **Researcher** — holds a grant. May run aggregate queries within a finite
  budget. Never receives rows.
* **Operator** — runs the infrastructure (API hosts, object store,
  enclaves). Outside the trust boundary for dataset content.
* **Administrator** — provisions tenants and toggles connectors. Has no
  decrypt capability.

## Adversaries and controls

### A1. Malicious or careless researcher

Goal: obtain record-level data, or re-identify individuals from aggregates.

The Test column names the tests that hold each control. Test files are in
`backend/crates/quackxide-engine/tests/` and
`backend/crates/platform-api/tests/` unless another crate is named. A
`bypass.rs` case is an entry of its `CASES` or `ZK_CASES` table, run by
`research_gate_withstands_bypass_attempts` and
`zk_gate_withstands_bypass_attempts`, which also run every accepted case over
tables of identical rows to check that no result's groups overlap; every
other name is a test function.

| Attack | Control | Status | Test |
| --- | --- | --- | --- |
| `SELECT *`, bare columns, `DISTINCT` row dumps | Logical-plan allowlist (`policy::is_aggregate_only`), applied in ZK and research mode; ZK mode is on unless explicitly disabled | Built, tested | `bypass.rs` cases `select_star`, `bare_columns`, `distinct`, `limit_raw`, `subquery_rows`, `values`, `cte_rows`; `engine_query.rs`: `zk_mode_permits_aggregates_but_blocks_row_egress`; `disclosure.rs`: `row_egress_still_blocked_under_research_mode`; `query_api.rs`: `zk_mode_blocks_row_egress_at_the_endpoint`; `research_api.rs`: `researcher_cannot_egress_raw_rows_or_skip_count`; `platform-config`: `defaults_are_neutral_and_fail_closed` (ZK on when unset) |
| Rebuilding the dataset one group per person (`GROUP BY id`) | Genuine `COUNT(*) AS n` required and cohorts below *k* suppressed, in ZK and research mode | Built, tested | `bypass.rs` cases `group_by_id`, `group_by_unique_expr`, `group_by_salary`, `group_by_id_and_value` |
| Inflated cohort counts (self-joins, `UNION ALL`, `UNNEST`, table functions) | Plan allowlist: one scan of a dataset table under one aggregate; joins and set operations refused, and a table function, joined or alone, is no dataset table | Built, tested | `bypass.rs` cases `self_join`, `cross_join`, `comma_join`, `union_inflation`, `cte_union`, `unnest_inflation`, `series_join`, `series_alone`, `range_alone`, `series_in_subquery`, `series_in_cte` |
| Inflated cohort counts through storage (repeated connector syncs or steward re-uploads leaving every row several times) | A query reads one committed snapshot per dataset, and a re-upload replaces the snapshot rather than adding to it; a manifest that lists an object twice fails closed ([ADR 0003](adr/0003-connector-data-as-versioned-snapshots.md), [ADR 0012](adr/0012-steward-dataset-upload.md)) | Built, tested | `query_api.rs`: `repeated_syncs_never_inflate_counts`, `an_uncommitted_sync_changes_nothing_queries_see`, `a_manifest_listing_an_object_twice_fails_closed`; `dataset_upload_api.rs`: `a_re_upload_replaces_the_current_snapshot`, `a_retry_at_the_same_version_replaces_the_failed_attempt`; `platform-connectors` `pipeline_e2e.rs`: `full_confidential_sync_round_trip` |
| Singling out one person inside a large group (`SUM(CASE WHEN id = …)`, computed columns, subquery expressions) | Aggregate arguments must be plain columns; subquery expressions refused | Built, tested | `bypass.rs` cases `case_in_sum`, `arith_isolation`, `filter_on_value`, `computed_below`, `scalar_subquery_value`, `in_subquery`, `exists_subquery`, `having_subquery` |
| Value-returning aggregates (`ARRAY_AGG`, `STRING_AGG`, `FIRST_VALUE`) | Aggregate allowlist: `COUNT`, `SUM`, `AVG` | Built, tested | `bypass.rs` cases `array_agg`, `string_agg`, `first_value` |
| One person's value through an extreme (`MAX(salary)` over *k* or more rows; `WHERE salary < <that max>` for the next value; an id range to say whose) | `MIN` and `MAX` refused wherever they appear, `HAVING` and `ORDER BY` included ([ADR 0015](adr/0015-refuse-min-max-and-mask-dominated-sums.md)) | Built, tested | `bypass.rs` cases `min_max`, `max_total`, `max_walk`, `min_walk`, `max_id_range`, `max_in_having`, `min_in_order_by` |
| One or two people's values through a dominated sum or mean (with the six `eng` salaries, the one `ceo`'s is 94% of the total; `AVG` is that total over `n`) | p% rule, inside the plan: a `SUM` or `AVG` is released as null when its group's absolute values, less the two largest, total under *p*% of the largest, so `HAVING`, `ORDER BY` and derived columns read the masked value and no hidden value reaches the result; `DISTINCT` and intervals refused. *p* is `RESEARCH_DOMINANCE_PERCENT`: 10 when unset, an unparseable value refuses startup, and 0 refuses every gated query ([ADR 0015](adr/0015-refuse-min-max-and-mask-dominated-sums.md)) | Built, tested | `bypass.rs`: `dominated_sums_and_means_are_masked`, `masking_adds_no_columns_to_the_result`, `a_dominance_rule_below_one_percent_refuses_every_query`, cases `sum_distinct`, `avg_distinct`, `sum_interval`; `research_api.rs`: `dominated_sums_are_masked_in_research_and_own_data_responses`, `a_zero_dominance_percent_refuses_every_gated_query`; `platform-config`: `dominance_percent_is_read_and_malformed_values_refuse_startup` |
| Overlapping groups in one result (`ROLLUP`, `CUBE`, `GROUPING SETS`: a subtotal minus its published groups reveals a suppressed cohort) | Plan allowlist refuses grouping sets ([ADR 0002](adr/0002-refuse-grouping-sets-and-positional-subsets.md)) | Built, tested | `bypass.rs` cases `rollup`, `rollup_complement`, `cube_with_id`, `grouping_sets`, `grouping_sets_in_subquery`, `grouping_sets_in_cte`, `cube_in_subquery`, and every accepted case over tables of identical rows, a check that `the_identical_rows_check_finds_overlapping_groups` shows to find each grouping set |
| Picking rows by position below the aggregate (`ORDER BY … LIMIT`/`OFFSET` in a subquery or CTE) | Plan allowlist: only filters and column renames below the aggregate | Built, tested | `bypass.rs` cases `limit_below_sum`, `limit_below_cte`, `offset_below_sum`, `plain_limit_below`, `offset_below_avg` |
| Running statements before the gate (`CREATE TABLE … AS`, `DROP TABLE`, `SET`, `PREPARE`) | Statements are refused before planning finishes, so nothing runs ahead of the plan gate | Built, tested | `bypass.rs`: `only_read_only_queries_run_in_every_mode` |
| Spoofed cohort size (`9999 AS n`) | `disclosure::verify_count_column` requires a genuine `COUNT(*) AS n` | Built, tested | `bypass.rs` cases `literal_n`, `cast_n`, `cast_count_n`, `sum_n`, `count_plus`, `count_div`, `count_named_source`; `disclosure.rs`: `spoofed_count_column_is_rejected`, `source_column_named_like_count_is_rejected`, `research_query_without_count_n_is_rejected` |
| Runtime-error oracle (a conditional division by zero or failing cast answers one bit about rows below *k*) | Expression allowlist on the analyzed plan ([ADR 0011](adr/0011-refuse-expressions-that-can-fail-at-runtime.md)) | Built, tested | `bypass.rs`: `error_probes_are_refused_whatever_the_data`; `research_api.rs`: `error_probe_gets_the_same_refusal_whatever_the_data` |
| Small-cohort queries that isolate individuals | `MinCountThreshold` drops rows with `n < RESEARCH_MIN_COHORT_SIZE`. Configuration can raise it but not set it below the floor the build compiles in (11, or the simulator's 2 in `dev` builds): startup refuses a lower value, and the query service refuses every gated query if handed one | Built, tested | `disclosure.rs`: `small_cohorts_are_suppressed_below_threshold`; `bypass.rs`: every accepted case releases only rows with `n >= K`, `zk_mode_without_a_cohort_threshold_refuses_every_query`; `research_api.rs`: `granted_researcher_gets_disclosure_controlled_aggregates`, `a_cohort_size_below_the_floor_refuses_every_gated_query`; `platform-config`: `a_cohort_size_below_the_compiled_floor_is_refused`, `the_compiled_floor_is_the_attestation_policys` |
| Learning values from refusals (an error message that quotes a cell, or a refusal reason that depends on the data) | Refusals are a fixed vocabulary: a stable `code`, a fixed message, and for a refused query a reason that the gate derives from the plan, which follows from the SQL and the schema alone; no response holds upstream error text, and malformed requests get the same fixed bodies. A gated query's memory and time refusals share the `disclosure_control` reason that no SQL explains (ADR 0013). The audit record keeps only the coarse reason class, since the operator reads it and a sealed query's SQL is the researcher's | Built, tested | `bypass.rs`: `every_refusal_reason_has_a_case` and the reason of every case; `log_leak.rs`: `query_literals_and_cell_values_never_reach_logs_or_responses`; `platform-api` `error_contract`: `every_code_is_documented_with_its_status`, `a_gated_limit_is_answered_as_the_disclosure_control_refusal`; `edge_api.rs`: `malformed_requests_are_refused_with_a_code`; `query_api.rs`: `a_researcher_cannot_tell_a_memory_or_time_refusal_from_a_disclosure_refusal` |
| Unlimited adaptive probing | `BudgetLedger`: one unit per research query, charged after the grant, attestation and snapshot-record checks and before the plaintext slot, key release and execution, so a plan-gate refusal or any failure after the charge costs it; no refunds; monotonic per grant | Built, tested | `research_api.rs`: `budget_exhausts_and_steward_top_up_restores_access`, `rejected_queries_still_consume_budget`, `refused_attestation_charges_no_budget`, `a_snapshot_the_key_cannot_open_charges_no_budget`, `cannot_reset_budget_spend_by_regranting`, `a_budget_ledger_outage_is_502_never_404_or_429` (a charge the ledger cannot make runs nothing); `query_api.rs`: `a_research_query_refused_for_a_slot_is_charged`, `research_queries_refused_by_a_size_limit_are_charged`, `research_queries_that_fail_after_the_charge_are_charged`; `platform-tenancy`: `in_memory_ledger_passes_the_conformance_checks`, `vault_budget_ledger_passes_the_conformance_checks`, `two_instances_over_one_bucket_pass_the_conformance_checks` (256 charges from two ledgers over one bucket spend exactly the limit) |
| Querying without a grant, or after revocation | `GrantRegistry` check before any decryption (403); a registry outage there is 502 and runs nothing | Built, tested | `research_api.rs`: `ungranted_research_query_is_forbidden`, `revoked_grant_blocks_further_queries`, `queries_outside_the_granted_dataset_are_forbidden`, `a_grant_registry_outage_is_502_never_403_or_404`; `catalog_api.rs`: `denial_records_outcome_and_leaves_no_access`; `research_api.rs`: `a_revoke_on_another_instance_between_an_approval_and_its_reactivation_stands`; `platform-tenancy`: `in_memory_grant_registry_passes_the_conformance_checks`, `vault_grant_registry_passes_the_conformance_checks` (a re-activation never undoes a revoke it did not see) |
| Querying a dataset its steward deleted, or one being deleted: through a grant the deletion has not revoked yet, a re-grant or approval, a query already in flight, or data a sync or upload brings back | The deletion is recorded before anything else changes, and the marker stays: from then on a research query is refused as without a grant (403) before its charge, and one already charged fails closed (502) before it reads; syncs and uploads refuse the dataset, so it is never refilled; then the listing is withdrawn, pending requests denied and every grant revoked (`GrantRegistry::revoke_all`), and every object deleted, manifests first. Grants and approvals on a deleted dataset are refused, and a publish that raced the deletion withdraws its listing. Budget entries are kept, so spend stays monotonic | Built, tested | `research_api.rs`: `deleting_a_dataset_withdraws_every_access_and_deletes_its_snapshot`, `a_publish_racing_a_deletion_leaves_no_listing`, `an_approval_retried_after_its_dataset_is_deleted_makes_no_grant`, `a_research_query_in_flight_before_its_charge_is_refused_as_an_unknown_dataset`, `a_charged_research_query_in_flight_fails_closed_when_its_dataset_is_deleted`, `a_deletion_stopped_by_a_storage_failure_is_never_readable_and_a_repeat_finishes_it`, `a_deletion_stopped_before_its_revokes_is_never_readable_and_a_repeat_finishes_it`, `a_sync_after_deletion_does_not_restore_queryable_data`; `dataset_upload_api.rs`: `an_upload_to_a_deleted_dataset_is_409_and_stores_nothing`; `platform-connectors`: `a_sync_of_a_deleted_dataset_is_refused_and_writes_nothing`, `a_connector_writer_does_not_commit_a_deleted_dataset`; `platform-tenancy`: `in_memory_grant_registry_passes_the_conformance_checks`, `vault_grant_registry_passes_the_conformance_checks` (`revoke_all` revokes every grant on the dataset, and a racing re-activation never undoes it) |
| Discovering unpublished datasets or other grants | No-oracle responses: revoked, unknown, and foreign look identical | Built, tested | `research_api.rs`: `nonexistent_or_revoked_dataset_gets_the_same_refusal_as_an_ungranted_one`, `unknown_and_foreign_grant_ids_get_the_same_404`, `budget_is_visible_to_parties_only_and_steward_controls_top_up`; `catalog_api.rs`: `catalog_scoping_and_input_bounds`, `publishing_a_dataset_the_steward_does_not_hold_is_404`, `unpublish_is_the_stewards_alone_and_removes_the_listing`; `research_api.rs`: `deleting_another_tenants_dataset_gets_the_same_404_as_an_unknown_one`; `platform-tenancy`: `in_memory_grant_registry_passes_the_conformance_checks`, `in_memory_catalog_passes_the_conformance_checks`, `vault_grant_registry_passes_the_conformance_checks`, `vault_catalog_passes_the_conformance_checks` (every backend: not yours and unknown give the same answer) |
| Differencing overlapping aggregates | Budget bounds it; perturbation `DisclosurePolicy` seam exists | **Residual risk** — see below | None: a residual, not a control. `bypass.rs`: `suppressed_rows_answers_one_bit_per_query_about_cohorts_below_k` pins what it leaves open |

### A2. Curious or compromised operator

Goal: read dataset content from infrastructure the operator controls.

The controls rely on Google for hardware verification, workload identity
and key custody (ADR 0004): the enclave is a Confidential Space workload
on Intel TDX, and Cloud KMS releases data keys only to it. The
administrator of the KMS key project can authorize another image, which
could then decrypt; policy changes and break-glass access are audited
(P77).

| Attack | Control | Status |
| --- | --- | --- |
| Read the object store | Ciphertext only; envelopes sealed to a key the operator does not hold | Built |
| Read API host disk or logs | Plaintext never persisted; audit events carry no content, SQL, or filenames, and are written whatever `RUST_LOG` says; DataFusion and sqlparser output, which can quote SQL, never reaches the logs; engine errors keep no upstream text | Built, tested (`tests/log_leak.rs`, `audit_records_ignore_the_operational_filter`) |
| Make a query write decrypted rows to disk (`COPY … TO`, `CREATE EXTERNAL TABLE`) | Only read-only queries run: DDL, DML, `COPY` and session statements are refused before anything executes, in every mode; a query scope has no object store, so no plan can reach the host's files | Built, tested (`tests/bypass.rs`, `query_api.rs`, `research_api.rs`) |
| Make a query spill decrypted rows to disk under memory pressure (sorts, aggregations) | Each query scope has its own fixed memory pool (`QUERY_MEMORY_MIB`) and DataFusion's disk manager disabled, and `SET` on DataFusion's runtime keys is refused like every statement, so an operator that would spill fails the query with 422 instead of writing a temporary file ([ADR 0013](adr/0013-per-query-resource-limits.md)) | Built, tested (`quackxide-engine` unit tests, `bypass.rs`, `query_api.rs`) |
| Decrypt drive content server-side | Drive keys exist only in the browser; no server decrypt path | Built |
| Run a query outside a genuine enclave, or a modified binary inside one | Attestation gate with `TEE_ATTESTATION_REQUIRED=true`; Google's attestation token must name TDX hardware with Secure Boot, a production Confidential Space image, debug disabled and an allowed image digest | Seam and token verifier built (`platform_enclave::token`, tested on the simulated TEE); **token acquisition and verified gates on hardware to build** (P48) — fails closed until then |
| Run production on the simulated TEE, a development-only path whose memory the host can read | `TEE_ATTESTATION_REQUIRED=true` refuses simulated evidence; a verifier holding Google's keys rejects tokens signed by the simulator's key; responses report `tee_platform`. The simulator and the key-release stand-in, which accepts tenant private keys over HTTP, compile only with the `dev` feature; a build without it refuses to start when `KEY_RELEASE_URL` is set and refuses every attestation when `TEE_ATTESTATION_REQUIRED=false`. Production mode, the default unless `APP_ENV=development` is set in the process environment, refuses to start when `TEE_ATTESTATION_REQUIRED=false`, `SIM_ATTESTATION_URL` or `KEY_RELEASE_URL` is set, so production refuses these by default (ADR 0009); `APP_ENV=development` re-enables them (see residual risks) | Built, tested (CI `release build has no dev binaries`; `platform-api/tests/startup.rs`) |
| Obtain a dataset's key for a query | Cloud KMS unwraps the dataset's data key only for the attested workload, per query, with nothing cached (ADR 0004); the steward's private key never leaves their browser | Seam built (`EnclaveKeyProvider`); **production key release to build** — returns 503 until then |
| Authorize a modified image | The KMS key and its release policy live in a separate key project that no deployment identity administers (ADR 0004) | **Residual risk** for the key project's administrator — see below |
| Read queries at the API edge | The researcher's client checks the enclave's evidence (ADR 0010's five checks: Google's signature, the platform claims, the image digest, its own challenge, and the binding of the enclave's keys and bound configuration) and seals each research query to the attested request key; only the enclave opens it. A loosened bound configuration (attestation or ZK off, k below the floor) fails the check, and key release refuses it too (ADR 0005) | Built, tested (`platform_enclave::evidence`, `sealed_research_query.rs`, `enclave_check.rs`, the simulated-TEE script, `researchQuery.test.ts` and its browser run) |
| Replay a researcher's sealed query to spend their budget | Each request nonce is recorded per key set just before the charge; the same envelope again gets the stored response uncharged, another envelope under the nonce is refused | Built, tested (`sealed_research_query.rs`) |
| Read results at the API edge | Results sealed inside the enclave to the recipient key in the researcher's sealed request, which must equal the researcher's enrolled key on every call, retries included, and signed with the attested result-signing key (ADR 0010); error responses carry no result data. Create-once enrollment (P33) stops the API from overwriting the enrolled key, but the identity registry and the enrollment record sit in storage the operator controls: an operator who edits both, or who holds a researcher's token and writes their enrollment, can send its own request under its own recipient key and read the result (an A2 residual for v1, ADR 0010) | Built and tested on the sealed research route (`platform_api::sealed`, `sealed_research_query.rs`, `log_leak.rs`, `enclave_check.rs`); `enclave-check open-result` and the browser (`researchResult.ts`, against `fixtures/research/sealed-results.json`) check and open a result; until TLS inside the VM (P67), bearer tokens are visible where TLS ends, so sealed results do not hold against that operator |
| Swap or replay ciphertext between objects | HPKE `info` / AES-GCM AAD bind tenant, object, role, and chunk | Built, tested |
| Rewrite the registry: reset, raise or roll back a grant's budget, un-revoke or forge a grant, rewrite requests, listings or tenant status | Durable registries are plaintext, unsigned records in the vault bucket (ADR 0016), so none; bucket IAM limits who can write, the API audits only its own changes, and Cloud Storage's Data Access audit logs, where enabled, record each object write (P64, P77). No row leaves: queries still pass the grant check, plan gate and suppression inside the enclave | **Residual risk** — see below |

### A3. External attacker

Goal: gain access through the API.

| Attack | Control | Status |
| --- | --- | --- |
| Forged or algorithm-confused tokens | RS256 verifier with a fixed algorithm allowlist; HS256-with-public-key forgery rejected | Built, tested |
| Skipping the second factor, or using a refresh token as an access token | Only `typ = access` tokens pass the API's authentication; `preauth` and `refresh` tokens and tokens with no `typ` get 401 on every data and admin route | Built, tested (`tests/token_types.rs`) |
| Cross-tenant reads, lists, deletes | Tenant only from the verified `tid` claim; `VaultPath` constructible only from typed ids. The one cross-tenant read, the drive orphan sweep's listing, stays private to `platform-storage` and returns only single-tenant drive paths | Built, tested |
| Missing configuration used as a bypass | Unset auth secret → 503; unwired key release → 503; ZK gate and attestation requirement default to on | Built, tested |
| Oversized or malformed connector input | NDJSON limits checked before allocation; a bad line fails the batch; connector and token-endpoint response bodies capped while streaming | Built, tested |
| Oversized or malformed dataset uploads | A body limit from `DATASET_MAX_MIB` (bounded; an invalid value refuses startup); every length checked before it is read past; header bounded and validated; both envelopes must be complete frames of a known suite; refused with 413 or 422 and audited; uploads only into the caller's own `upload_` namespace; the enclave refuses data unlike its declared schema or row cap ([ADR 0012](adr/0012-steward-dataset-upload.md)) | Built, tested (`dataset_upload_api.rs`, fuzz target `upload_body`) |
| Connector credentials sent in cleartext or redirected elsewhere | Token and connector endpoints must be `https` (loopback `http` for test servers); redirects refused | Built, tested |
| Script injection in the app origin drives the crypto worker's non-extractable keys | The page CSP (`backend/crates/platform-api/page-headers.txt`): scripts, workers, styles and images only from the page's own origin plus `'wasm-unsafe-eval'` for the wasm modules; `connect-src` adds only the attestation key set's exact URL; no inline script, no `eval`, no framing, no `<base>`, form or plugin. `platform-api` sends it on every response and `vite preview` on the page and worker script. The release build refuses a cross-origin `VITE_API_BASE_URL` and any attestation key-set URL but Google's, and the key-set fetch refuses redirects, which would skip the CSP's path check. CSP does not stop a top-level navigation carrying data out; its job is that injected script cannot run | Built, tested (`edge_api.rs`, `check-page-headers.sh`, `csp-smoke.mjs`); [#181](https://github.com/Code-Pause-Inc/QuackXide/issues/181) serves the page under it |
| Forged billing webhooks | Signature verification with replay tolerance | Built, tested |
| Account takeover of a steward, researcher or administrator | Sign-in through Auth0, then the platform's TOTP before any `access` token is issued, for every role including administrators (ADR 0006); TOTP replay and rate limits; recovery only by audited administrator reset, with an out-of-band identity check, no self-reset and at least two administrators | **To build** (P29, P30) — TOTP module exists |
| Theft of the token signing key, which can mint any `tid` and `adm` token | Key held in Cloud KMS and released only to the attested identity-service Confidential VM (ADR 0006, ADR 0004 option A); never on an API replica | **To build** (P29) |
| Self-assigned administrator access | `adm` set only from a server-side allowlist keyed by the provider's `(iss, sub)`, never from a provider attribute (ADR 0006) | **To build** (P29) |
| Access by a suspended or unknown tenant | The exchange and `require_tenant` / `require_admin` refuse unknown, Suspended or Canceled tenants with 403 (ADR 0006) | **To build** (P29) — today any validly signed `tid` passes |
| Login CSRF or a replayed sign-in response | Authorization code with PKCE (S256), single-use `state` and OIDC `nonce` checked by the identity service, exact-match redirect URIs; no token in a URL (ADR 0006) | **To build** (P13, P29, P32) |
| Rebuilding records through own-data queries with a stolen access token | ZK gate stops single-query row export; in ZK mode each own-data query spends one unit of the tenant's budget for the dataset, which only the operator can raise (ADR 0018), so differencing is bounded by what is left | **Residual risk** — see below |
| Stolen or replayed refresh token | Rotation on every use; reuse revokes the token family; sign-out and administrator disable revoke immediately (ADR 0006) | **To build** (P30) |
| Token theft from browser storage | Access token held in memory only, never `localStorage`, `sessionStorage` or IndexedDB; provider tokens never reach the browser (ADR 0006) | **To build** (P31, P32) |

### A4. Future cryptanalytic adversary ("harvest now, decrypt later")

Goal: store ciphertext today and decrypt it once large quantum computers
exist.

| Attack | Control | Status |
| --- | --- | --- |
| Break X25519 key encapsulation | Hybrid X25519 + ML-KEM-768 (X-Wing in HPKE, frame `HPK2`, ADR 0007) | **Built** — tenant envelopes, the enclave's request key, and the browser's device key, uploads and research queries are `HPK2`; development still accepts `HPK1` (see the downgrade row) |
| Forge signatures | Hybrid Ed25519 + ML-DSA-65, including platform tokens (ADR 0006, P37) | **To build** — current tokens use RS256 |
| Silent downgrade to classical-only | Versioned framing (`HPK2`); every key loader takes a suite policy, and a key opens only frames of its own suite. Production refuses `HPK1` frames and X25519 keys with `crypto.suite_refused`; there is no migration mode (ADR 0007) | **Built** — development (`APP_ENV=development`) still accepts `HPK1` keys and frames, and replaces an enrolled `HPK1` key with an `HPK2` one; production is the default when `APP_ENV` is unset |

The suite seams are `EnvelopeSuite` (add a suite and move `CURRENT`), the
`JwtVerifier` construction site and the frame magic. See "Cryptography posture" in `docs/ARCHITECTURE.md`.

## Out of scope

* **Compromise of the steward's own device or browser.** The steward holds
  the key; malware on that device can read what the steward can read.
* **Side channels against the TEE.** QuackXide relies on Intel TDX
  guarantees and Google's attestation service; microarchitectural attacks
  on the hardware itself are outside this model.
* **Denial of service.** Availability is not a security goal of this
  release. Per-query limits (`QUERY_*`, see "Query" in
  `docs/ARCHITECTURE.md`) bound how long one query waits for and holds
  plaintext, how much it decrypts and decodes, its memory and its result,
  `QUERY_MAX_CONCURRENT` bounds how many queries hold plaintext at once,
  and `QUERY_TOTAL_MEMORY_MIB` what they may hold together. The time limit
  stops a running plan at its next batch boundary; one operator step,
  bounded by the memory pool, can run past it. Rate limiting and
  per-tenant fairness are outside v1: one tenant's queries can hold every
  plaintext slot while others wait and are refused with 503. The HTTP
  edge bounds each route group's time (see "HTTP edge" in
  `docs/ARCHITECTURE.md`), but the listener sets no header-read timeout,
  so a client that sends its request headers slowly is not bounded yet.
* **Correctness of the underlying libraries.** RustCrypto, `hpke`,
  DataFusion, and Web Crypto are trusted. QuackXide implements no
  cryptographic primitives. The post-quantum crates (`x-wing`, `ml-kem`,
  `ml-dsa`) and `hpke` have no independent audit; ADR 0007 records this
  as an accepted risk and the cross-implementation vectors that check
  them. Attestation tokens are verified with `jsonwebtoken` (RustCrypto
  backend), and Google's attestation service is trusted for what its
  tokens claim (ADR 0004).
* **Collusion between a steward and a researcher.** A steward can share
  their own data by other means.

## Residual risks

* **Overlapping-query differencing.** Two aggregate queries whose cohorts
  differ by one record can reveal that record. For research queries the
  budget makes this finite and priced; it does not prevent it within an
  allocation. The p% rule protects one released total at a time, so a
  masked total can still be the difference of released totals over other
  groups or columns (ADR 0015). Suppression metadata leaks too, one bit per
  query about cohorts below *k*: a non-zero `suppressed_rows` says that some
  cohort below *k* matched the query's `WHERE` and `HAVING`, so bisecting a
  threshold on the bypass fixture finds the one `ceo`'s salary in 14
  queries; the budget bounds it, and it is weaker than the differencing
  accepted here, where a total over `WHERE dept <> 'legal'` minus a
  `GROUP BY dept` gives that salary in two (ADR 0002; both pinned by
  `suppressed_rows_answers_one_bit_per_query_about_cohorts_below_k`). The
  closure is a perturbation `DisclosurePolicy` composed at the existing
  choke point, followed by a formal privacy-loss accountant in place of the
  constant per-query cost.
* **Differencing on own-data queries.** `ZkMode::Enabled` on
  `POST /api/v1/query` stops a single query from exporting rows, and each
  query spends one unit of the tenant's budget for the dataset
  (`OWN_DATA_QUERY_BUDGET` to start; ADR 0018). The budget bounds
  differencing, not prevents it: the tenant's own users, or anyone who
  steals one of their access tokens, can run as many overlapping
  aggregates as the budget has left. A stolen access token can't be
  revoked; it works until it expires (10 minutes under ADR 0006). Only the
  operator can raise the budget, so the token cannot refill it. In turn, a
  thief, or the tenant's own heavy use, can spend the budget and stop the
  tenant's analysis of that dataset until the operator tops it up; both
  show in the `own_data.budget` audit records.
* **Unzeroized working memory.** Decrypted Parquet bytes, OAuth secrets,
  connector response bodies, `Dataset` cells, the Parquet output buffer
  and the query-result JSON buffer are zeroized. Decoded Arrow arrays, the
  internal buffers of the Parquet encoder, the Parquet decoder and the HTTP
  client, and parsed `serde_json` values are freed without zeroization
  (clearing them would require `unsafe` or changes to those libraries).
  Plaintext is confined to enclave memory, so this matters only against an
  attacker who can read that memory.
* **Credentials in the process environment.** Configuration reads
  `JWT_HS256_SECRET` and `MOR_WEBHOOK_SECRET` into zeroizing
  `SecretString`s, but the original values stay in the process
  environment for the life of the process, readable by anything that can
  read that process's memory or `/proc/<pid>/environ`.
* **Development mode on a production host.** Production mode (ADR 0009)
  refuses development-only paths by default, but `APP_ENV` is set by the
  operator, and the in-memory vault, HS256 verifier and demo seed are
  compiled into release binaries. `APP_ENV=development` on a production
  host turns them all back on; the startup audit event records the mode.
  Attestation binds `APP_ENV`, so a release verifier (the browser,
  `enclave-check`) refuses a token that reports development and seals no
  query to it, but the API's other routes still run in development mode.
  The binding holds only if the token reports `APP_ENV`, which depends on
  how P49's image and launch policy set it.
  The simulator and key-release stand-in are not affected: they compile
  only with the `dev` feature.
* **Resource limits as a side channel.** Whether a query runs out of its
  memory pool or its time limit depends on the rows it reads, including
  rows in cohorts that suppression withholds. A gated query (ZK own-data or
  research) gets both refusals as the disclosure-control refusal that no
  SQL explains (reason `disclosure_control`, which a misconfigured
  threshold or dominance rule also gets), so the response does not say
  which limit tripped (ADR 0013). It still shows that the query was
  refused. Every other refusal's reason follows from the caller's own SQL
  and the schema, and the response names it, so a query refused as
  `disclosure_control` by a correctly configured deployment still answers
  one question about the rows it read. A time refusal also arrives
  only after the time limit, as response time otherwise shows. Size limits
  on the input and on decoding depend only on the dataset and the columns
  the SQL reads, and the result limits only on the rows released. Each
  probe costs a query one unit: a research query's from its grant, an
  own-data query's from the tenant's budget for the dataset.
* **Rows, not people.** The cohort threshold and the p% rule count rows.
  A dataset in which one person has several rows (visits, transactions)
  must be prepared one row per person; otherwise a cohort of *k* rows can
  hold fewer than *k* people, and one person's rows can dominate a total
  that no single row dominates.
* **Browser private keys during an open.** The envelope suite's KEM is not
  in Web Crypto, so the device's HPKE private key is decrypted in the crypto
  worker and copied into wasm memory for each open. Both copies are zeroed
  when the open ends, but code running in the worker during an open can
  read the key. That is the trust ADR 0005 already places in the served
  bundle; a compromised device is out of scope.
* **Metadata.** The server sees tenant ids, object ids, ciphertext lengths,
  and timestamps, including when each connector snapshot was written. For
  each uploaded dataset, published or not, it also sees the dataset's name
  and snapshot versions, which are storage path segments (a version
  carries its write time, chosen by the steward's browser and at most five
  minutes ahead of the server's clock), and, in a plaintext record beside
  each snapshot, the envelope suite and the steward's declared row cap and
  schema: column names and type families (ADR 0012). A connector
  snapshot's record holds only its suite. For a sealed research query it
  sees the grant id, sent in the clear so the enclave can open the frame,
  and the sealed request's length, which bounds the SQL's; the sealed
  result's length; each error class; and, in the `engine.query` audit
  record that billing reads, the exact row and suppressed-row counts. A
  published listing's data dictionary, the columns its steward describes
  (names, type families and free-text descriptions), is readable by every
  signed-in tenant as well as the operator. It is what the steward chose
  to publish, and nothing checks that a description holds no data values.
  The operator also reads the durable registries' records in the bucket
  (ADR 0016): each tenant's subscription, customer, plan, status and
  connector toggles, who holds grants on whose datasets and how often each
  was revoked, each grant's limit and spend and, through the bucket's
  noncurrent versions, when each charge was made, and listings and access
  requests with the researcher's note. It also sees which datasets each
  steward deleted: a deletion's marker
  (`tenants/{t}/dataset-deletions/{slug}`) stays after the dataset is
  gone.
* **Deleted ciphertext.** Deleting a dataset removes its objects from the
  bucket's live view only. Object Versioning keeps each one as a
  noncurrent version until its retention ends (ADR 0016), and backups keep
  their copies, as P76 sets out; both are ciphertext sealed to the
  steward's key. The marker is a plaintext object like the others, so an
  operator who deletes it lets the dataset's name be written again, and
  one who writes it refuses research queries on a dataset, as deleting its
  objects already could.
* **Sealed results against the operator.** Create-once enrollment (P33)
  holds only through the API: the identity registry and the enrollment
  record sit in storage the operator controls. An operator who edits both,
  or who holds a researcher's bearer token and writes their enrollment, can
  send its own sealed request under its own recipient key and read the
  result (ADR 0010). TLS inside the VM (P67) hides bearer tokens; it does
  not stop the direct edit.
* **Unsealed own-data results.** `POST /api/v1/query`, a steward's query on
  their own data, returns JSON over TLS (ADR 0010), readable wherever TLS
  ends until P67.
* **Forged refusals.** Error responses are not signed, so an operator on
  the path can replace a sealed result with a refusal, or one refusal with
  another. It cannot forge a result: the browser checks the signature.
* **The served client and its checker.** The checks run in code the
  server delivers, so an operator who changes the served bundle can skip
  them. `enclave-check` lets anyone check a deployment from outside; it
  does not yet check the TLS key binding (P67) or the served bundle's
  digest (P49), and a release build of it compiles in no trust anchors
  until P49 and P50 publish them, so whoever runs it supplies the issuer,
  key-set URL and image digests. Its `seal-query` takes the SQL on the
  command line, where other users of the same machine can see it in the
  process list; it serves the simulated-TEE script, not researchers.
* **Configuration bound so far.** Attestation binds
  `TEE_ATTESTATION_REQUIRED`, `FEATURE_ZK_ENABLED`,
  `RESEARCH_MIN_COHORT_SIZE`, `RESEARCH_DOMINANCE_PERCENT` and `APP_ENV`.
  `RESEARCH_DEFAULT_QUERY_BUDGET`, `JWT_ISSUER` and `JWT_AUDIENCE`, which
  ADR 0005 also names, are not bound yet.
* **Forged or rolled-back snapshots.** Connector objects, uploaded objects
  and snapshot manifests are sealed to the tenant's public key, which binds
  them to tenant, dataset and object or version but does not authenticate
  the writer. An operator can therefore write a fabricated snapshot, or
  delete the newest manifest so queries read an older one, and can rewrite
  the plaintext record, which makes queries fail but opens nothing. For
  uploads the API cannot check that the browser-sealed manifest lists what
  it stored; a manifest that names a missing object fails closed. The
  steward's dataset listing (`GET /api/v1/datasets`) reports storage as
  it finds it, so it shows a forged snapshot, a rollback or a rewritten
  record's suite as the current state. Closing this needs an enclave
  signing key bound to attestation.
* **Unauthenticated registry records.** Durable registries are plaintext
  JSON records in the vault bucket, changed only through conditional
  writes but neither signed nor encrypted (ADR 0016). Whoever can write
  the bucket can rewrite a tenant's status or connector toggles, reset or
  raise a grant's budget, put back an older version of its entry,
  un-revoke a grant or forge one, and rewrite access requests and
  listings, with no audit event from the API. The budget then no longer bounds differencing for that
  grant, and a forged grant lets a researcher run aggregate queries the
  steward never allowed; rows never leave, since every query still passes
  the gates in the enclave. The operator can also read the records (see
  "Metadata"). The closure, proposed outside v1, is steward-signed grants
  and revocations that the enclave checks before a query, and budget
  entries authenticated by a key only the attested workload holds and
  bound to a counter the operator cannot rewind.
* **The key project's administrator.** Whoever administers the KMS key
  project can add an image digest to the release policy, and that image
  can then decrypt. This is the maintainer; changes are audited (P77),
  not prevented. Google is trusted for hardware verification, workload
  identity and key custody, and the platform is tied to GCP.
* **Differencing across snapshots.** Querying before and after a dataset
  update, a connector sync or a steward re-upload, can reveal the rows
  that changed. On research queries the budget bounds it like any other
  overlapping-query differencing, and so does the own-data budget on
  own-data queries.
* **Unfinished controls.** Every item marked "to build" above is a gap, and
  the corresponding path fails closed until it is built.
