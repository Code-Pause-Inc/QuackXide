# QuackXide — Architecture

Trust boundaries first, then dataflows, then the enforcement mechanisms that
make the boundaries real. Everything asserted here about the current system
is asserted by a test; release targets are labeled as targets.

## The invariant

**No naked data.** There is no normal application path by which an analytics
user retrieves an unrestricted plaintext dataset. Data enters encrypted or is
encrypted before persistence; it rests encrypted; it is processed inside a
protected execution boundary; and it leaves only as authorized analytical
results that have passed disclosure controls. Export endpoints, table dumps,
and row-level egress for ordinary users are intentionally absent.

## Trust model in one paragraph

The platform is designed so that **the operator is outside the trust boundary
for customer data**. Drive content is encrypted with browser-held keys the
server never sees. A steward's research dataset is sealed in the steward's
browser before it is uploaded. Connector data is plaintext only inside
hardware-attested TEE memory, and is re-encrypted to the tenant's public key
before it touches any persistent medium (live connector sync is not in
v1.0, `docs/PROJECT_SCOPE.md`). Analytics run inside the same enclave
boundary over encrypted Parquet. Compromise of the object store, of the
API host's disk, or of an operator credential yields ciphertext only.

## Deployment topology (target)

ADR 0005 fixes the boundary. `platform-api`, with the query engine
in-process, runs as a Confidential Space workload on an attested Intel TDX
Confidential VM (ADR 0004); "the enclave" in this document means that
process inside that VM. TLS terminates in
`platform-api`, and the frontend is served from the same origin. Every
setting the operator can pass to the VM is untrusted: security-relevant
settings are constants, bounded in code, or part of a deployment
configuration bound into the attestation evidence, and secrets arrive only
by release to the attested workload. Today `platform-api` serves plain HTTP
and reads all configuration from the environment.

## Dataflows

### 1. Drive (zero-knowledge storage)

```
Browser UI thread          Crypto worker (isolated)              API (Axum)          Object store
─────────────────          ────────────────────────              ──────────          ────────────
drag & drop (inert UI) ──▶ KEK: non-extractable AES-256-GCM
                           per-file DEK, wrapped under KEK
                           chunk AES-GCM + AAD binding  ──TLS──▶ authn (JWT)
                           manifest (filename/meta) encrypted    tenant boundary check ─▶ tenants/{t}/drive/{obj}
◀── Blob (download) ◀───── decrypt in worker memory ◀────────────────────────────────────┘
```

Client key architecture:

* **KEK (master key)** — AES-256-GCM, generated `extractable: false`, usages
  wrap/unwrap only. Persisted as an opaque handle in IndexedDB; no code path
  can export it (JS *or* WASM — the browser's crypto engine holds the bytes,
  which is why WebCrypto custody beats an in-page WASM implementation).
* **DEK (per-file key)** — random per file; extractable only in the instant
  before being wrapped under the KEK; every unwrapped copy is created
  non-extractable.
* **HPKE private key** — the device's tenant key, which envelopes are sealed
  to. Web Crypto cannot run the envelope suite's KEM, so this key is the
  exception to the KEK note above (ADR 0007, "Browser private-key
  storage"). It is a 32-byte X-Wing seed (`HPK2`), stored only
  AES-256-GCM-encrypted under a separate non-extractable **seed key**
  (encrypt/decrypt only), with AAD
  `xwing-seed-v1|{tenant}|{SHA-256 of the public key}`
  (`lib/crypto/devicekey.ts`). The worker decrypts it immediately before an
  open, hands it to wasm, and both copies are zeroed when the open ends.
  Device records saved before this scheme held a Web Crypto key that could
  never open anything, and older records an `HPK1` (X25519) key; the worker
  replaces either with a new key in this form and keeps the KEK, and
  enrollment moves the account to the new key in development (below).
* **Keys per identity** — the IndexedDB key store (`lib/crypto/keystore.ts`,
  database version 2) holds one row per verified identity (`iss`, `sub`,
  `tid`), and the tenant id bound into every AAD is the session's `tid`.
  A row that does not match the session is refused. Local mode, with no
  session, has one fixed identity. Version 1's single `device` row, whose
  tenant id was a random UUID, is left unread: data sealed under it is
  unsupported pre-v1 data.
* **Key enrollment** (ADR 0004) — `PUT /api/v1/drive/enrollment` is
  create-once. The record at `control/enrollments/{tenant}.json` holds the
  base64 public key, `key_id` (lowercase hex SHA-256 of the raw public
  key, `TenantPublicKey::fingerprint`), the key's suite name and
  `created_at_unix`. The same key again is a success; a different key is
  409 and a `crypto.key_enrollment` denial, which the browser shows as a
  second-device refusal (v1 has no multi-device keys or recovery). A
  stored record that fails `verify_enrollment_record` is a backend fault
  (502, audited "failed"), as `enrolled_suite` treats one.
  `POST /api/v1/drive/enrollment/rotate` is the only way to replace a key;
  it refuses (403, audited) until it requires a fresh second factor (P30).
  In development only, an `HPK1` key may be replaced by an `HPK2` key (the
  P36 migration), audited as a migration. Anything that seals to an
  enrolled key reads it through `verify_enrollment_record`.
* **Worker isolation** — all key handling, encryption, and vault I/O run in a
  dedicated Web Worker (`lib/crypto/worker.ts`). The DOM/UI thread exchanges
  only opaque ids, decrypted summaries it asked for, and download Blobs. A
  steward upload's Parquet footer is read in a short-lived worker of its own
  (`lib/datasets/footer.worker.ts`, ADR 0014), so the footer is parsed only
  there: the UI thread gets the declared schema and row count, and the
  key-holding worker reads the file only to seal it.
* **AAD discipline** — every AES-GCM operation binds
  `tenant|object|role(|chunk-index)`, so a vault cannot reorder chunks,
  splice records across objects, or re-attach wrapped keys undetected.
* **Crypto-agility seam** — the crypto core sits behind `lib/crypto/core.ts`,
  `lib/crypto/envelope.ts` and the worker protocol. `envelope.ts` loads the
  wasm32 build of the backend's own envelope code (`envelope-wasm`, built by
  `scripts/build-wasm.sh`), so the browser and the enclave share one
  implementation. It seals to a tenant's raw public key, seals a research
  query to the enclave's `HPK2` request key (`sealResearchQuery`), opens
  with the device's HPKE private key (`openWithDeviceKey`) and derives the
  public key it enrolls. `enclaveCheck.ts` loads a second module, the
  backend's own evidence checks (`enclave-check-wasm`), and runs ADR 0010's enclave
  checks on an evidence bundle (`verifyAttestation`) and on a sealed
  result's two signatures (`verifyResultSignature`); only the researcher's
  attestation and result paths load it, so steward pages never download it. Neither
  module sees the KEK or file keys. The frame magic names the suite, so a
  new suite changes no caller. Only the worker loads the modules (an ESLint
  rule refuses their glue elsewhere). Two worker operations seal:
  `uploadDataset`, a steward's upload (section 2), and `researchQuery`
  (section 5). One opens: `openResearchResult` opens the result of a query
  the worker itself sent (section 5) and returns only the parsed result; no
  operation opens bytes the page supplies, and none returns a key. The worker's `verifyEnclave`
  fetches the attestation bundle and the issuer's key set, runs the checks
  and keeps the verified enclave in worker memory until its token nears
  expiry.
* **Vault backends** — the worker picks by `VITE_VAULT_MODE`: `LocalVault`
  (IndexedDB, offline) or `HttpVault` (drive API), both behind the same
  ciphertext-only `VaultClient` interface. Server side, one
  `ObjectStoreVault` covers GCS (production), in-memory (dev/tests) and,
  in `dev` builds only, a local directory (`STORAGE_LOCAL_DIR`, used by
  the simulated TEE stack). A release build refuses `STORAGE_LOCAL_DIR`.
  Storage errors are classified: missing objects are 404, lost
  create-only writes 409, transient failures (after the storage client's
  own retries) 503 with `Retry-After`, and permanent ones (credentials,
  permissions, configuration) 502. The GCS client's timeouts and retries
  are set from `STORAGE_*` settings (`backend/.env.example`), each bounded,
  so a stalled backend fails within retry timeout + backoff + request
  timeout (55 s by default). It refuses plain HTTP except to a local
  emulator. Its TLS is rustls on ring, the backend's one crypto provider,
  and trusts the system's CA certificates; with none, startup fails
  (ADR 0017).
* **JWT tenant boundary** — tenant identity enters the API only as the
  verified `tid` claim; handlers never read a tenant from paths or bodies.
  No secret configured ⇒ authenticated routes refuse with 503 (fail closed).
  Integration tests verify that cross-tenant reads, lists, and deletes are
  refused.

A drive listing returns at most 1000 objects (`MAX_LISTED_OBJECTS`), newest
first, reading their manifests 16 at a time. A drive holding more is refused
with 422 rather than listed in part; v1 has no pagination.

Deleting an object removes its chunks first and its manifest last, so a
delete that fails partway leaves the object listed and a retry finishes it.
Until then the object's download fails, since some chunks are gone. An
object whose manifest is gone is a 404.

An upload sends its chunks first and its manifest last. The manifest PUT
is refused with 409 unless every chunk `0..chunk_count` is stored, so a
listed object always had all its chunks when it was committed.

An upload that stops before its manifest leaves chunks nothing points to.
`platform-api` sweeps every hour (`platform_api::sweep`): it deletes an
object's chunks when the object has no manifest and no chunk of it has been
written for 24 hours (`ORPHAN_MIN_AGE`). An upload that pauses longer than
that between chunks loses the chunks it had sent, and its manifest is then
refused.

The sweep and a manifest PUT for the same object cannot both succeed.
Before deleting, the sweep claims the object by creating a marker
(`tenants/{tenant}/drive/sweeping/{object}`, create-only), then checks for
a manifest and re-lists the chunks, so a manifest or chunk written since
its first listing saves the object. It removes the marker only after its
last delete. The manifest PUT checks the marker and the chunks, writes the
manifest, then checks both again and deletes the manifest it wrote if
either check fails. Each side writes before it reads what the other wrote,
so either the sweep finds the manifest and deletes nothing, or the upload
finds the marker or a missing chunk and gets 409. An object another run has
claimed is skipped. A marker left by a run that stopped partway keeps its
object refused until a later run finds the marker older than
`ORPHAN_MIN_AGE` and removes it. Replacing an existing manifest skips the
second check: the sweep never deletes the chunks of an object that has a
manifest.

Each deletion is audited; a run that deletes nothing audits nothing. One
object's storage error does not stop the run. The sweep's cross-tenant
listing stays inside `platform-storage` (`list_drive_entries_all_tenants`),
which returns only single-tenant drive paths. Ages are the store's
last-modified times, so the API host's clock must be within hours of the
store's. The claim depends on the store's create-only write; the local GCS
emulator does not enforce it, so two sweeps there can both claim an object,
which deletes the same orphan twice and nothing else.

The server knows tenant id, object id, ciphertext length, and timestamps;
it does not know filenames, content, or keys.

### 2. Steward upload (confidential ingress from the browser)

```
Browser footer worker
─────────────────────
Parquet file (device only): read the footer tail only
declare schema and row cap, or refuse
  (the rules of the enclave's reader, ADR 0014)
                │
Browser crypto worker                API (Axum)                                   Object store
─────────────────────                ──────────                                   ────────────
enrolled key == device key?  ──no──▶ refused before sealing
seal object to steward key
  steward-upload-v2|t|ds|obj
seal manifest {version, [obj]}
  tenant-snapshot-manifest-v2|t|ds|v
header: version, obj, row cap,
  declared schema ──────────TLS────▶ PUT /api/v1/datasets/{ds}
                                     authn (JWT); tenant from the token only
                                     ds in the upload_ namespace?    ──no──▶ 404
                                     size, framing, header, suite    ──bad─▶ 413 / 422
                                     newer version, same schema?     ──no──▶ 409 / 422
                                     object ────────────────────────────────────▶ tenants/{t}/connectors/{ds}/snapshots/{v}/{obj}.parquet
                                     record: suite, row cap, schema ────────────▶ tenants/{t}/connectors/{ds}/records/{v}.json
                                     manifest, written last (commit) ───────────▶ tenants/{t}/connectors/{ds}/manifests/{v}.manifest
                                     prune what the snapshot does not list
```

`PUT /api/v1/datasets/{dataset}` ([ADR 0012](adr/0012-steward-dataset-upload.md)):

* **Dataset namespace.** An uploaded dataset is named by a slug that
  starts with `upload_`, chosen by the steward, under the same
  `tenants/{t}/connectors/` prefix as connector datasets. No connector's
  slug may start with it and the connector writer refuses one, so a
  dataset's kind follows from its slug. The slug is also the grant,
  listing and request key and the SQL table name. Any other slug is
  refused with 404.
* **Sealed in the browser.** The steward's browser seals the Parquet and
  the snapshot manifest to the steward's key; the upload route opens and
  seals nothing. The browser chooses the object id and the version before
  sealing. The API refuses a version that is not newer than the dataset's
  current one (409) or is more than five minutes ahead of its clock (422).
  A body sealed for another tenant or object is stored but never opens,
  so queries over it fail closed.
* **Checked without opening.** The route has its own body limit
  (`DATASET_MAX_MIB`, default 64, refused at startup when out of range).
  The parser (`platform_connectors::upload`, fuzzed) checks every length
  before reading past it, bounds the header, and requires both envelopes
  to be complete frames of one suite it reads (`HPK1` or `HPK2`). The route
  then refuses an upload whose suite the deployment does not accept
  (`HPK1` in production, 422), and `commit_upload` one that differs from
  the suite of the tenant's enrolled key (422), since neither could ever
  open; each is also a `crypto.suite_refused` event. With no enrolled key
  to name the suite, `commit_upload` refuses (422) an upload whose suite
  differs from the current snapshot's, the same way; with one, a previous
  snapshot in
  another suite does not block it, so re-enrolling in `HPK2` (P36) lets the
  next upload replace an `HPK1` snapshot. In development an `HPK1` upload opens only under the test
  key providers (`DevKeyProvider`, `MultiTenantDevKeyProvider`):
  development key release is `HPK2`-only. A declared schema
  unlike the dataset's recorded one is refused (422). Every refusal after
  authentication, except a malformed dataset id (400), is an audited
  `data.access` denial with a fixed reason.
* **Snapshots** (ADR 0003). An upload is one complete snapshot: the
  object, then the plaintext record, then the manifest as the commit,
  then pruning of everything the snapshot does not list, including an
  object that an earlier attempt at the same version left. The record and
  the manifest are written create-only, so a version keeps the first
  record stored for it and commits once: another attempt at a committed
  version, or one declaring another record, gets 409. A retry declaring
  the same record goes through. The first upload creates the dataset, a
  re-upload replaces it, and an upload that stops before its manifest
  changes nothing a query reads.
* **One upload at a time.** A steward's uploads take turns, with each
  other and with changes to its enrolled key (`datasets::lock_steward`,
  one of 64 locks striped by tenant): an upload holds its turn from
  reading the enrollment to its commit, and an enrollment while it writes
  the key. So the checks above and the commit see one state: two uploads
  to one dataset can never both pass them against the same snapshot, and
  an enrollment never changes between an upload's check of its suite and
  the commit. The turns are taken in one process; several instances would
  need a conditional write per dataset.
* **Record.** Each snapshot's plaintext record holds its suite and, for an
  upload, the declared row cap and schema (column names and type
  families), so the API can describe a dataset without key release. A
  query refuses a snapshot whose record is missing or malformed, or names
  a suite this build does not read (502).
* **Catalog registration.** A steward can publish a listing only for a
  dataset it holds, one with a committed snapshot whose deletion it has not
  recorded ("Research access", "Dataset deletion").
* **Listing.** `GET /api/v1/datasets` lists every dataset the caller's
  tenant holds, connectors' and uploads' alike: exactly the ones it may
  publish (`platform_connectors::snapshot::held_datasets` decides "holds"
  with the same function as `holds`). Each entry describes the current
  snapshot only, from storage and the plaintext record, opening nothing:
  its version and write time, the ids, count and total ciphertext bytes
  of the objects stored at that version, and the suite the record names
  (`null` if the record is missing at the current version, malformed or
  names a suite this build does not read) and, for an upload, the row cap
  and schema the same record declares, which a re-upload must declare
  again. The response also gives the upload size limit
  (`dataset_max_bytes`). Superseded snapshots and
  uploads that have not committed are not counted. If a snapshot's record
  is gone when it is read, because an upload or sync committed during the
  listing and pruned it, the dataset is read again, once, and described
  as it is then; a dataset no longer held is left out. More than 1000
  datasets (`MAX_LISTED_OBJECTS`), or objects across them, is refused
  with 422 rather than listed in part, and a storage failure is an error
  (503 or 502), never an empty list. The response also names the deleted
  datasets whose deletion did not finish (`unfinished_deletions`, section
  6), which count toward the cap. Each listing is a `data.access` event.

Both routes need only the vault and the configuration, so they work
where the query service is not configured. `DELETE` on the same path
deletes a dataset (section 6).

The browser half ([ADR 0014](adr/0014-browser-upload-footer-reader.md)) is
the research portal's stewardship panel, which lists the stored datasets
from `GET /api/v1/datasets` and publishes listings for them only:

* **Footer first.** A worker of its own reads only the file's tail (the
  8-byte trailer, then a footer of at most 1 MiB) with hyparquet's Thrift
  decoder, and declares each column's name and type family by the rules of
  the enclave's Parquet reader, refined by the file's embedded Arrow
  schema. A file the enclave could not read, a column no family covers, and
  a flat column whose embedded type is nested are refused; so is a schema
  unlike the dataset's recorded one, a
  re-upload whose recorded schema is unreadable, and a file whose sealed
  object would exceed `dataset_max_bytes`. `fixtures/parquet/` holds files
  both sides must read alike. The enclave checks again.
* **Sealed in the crypto worker.** The upload operation uses the device's
  existing key and never creates one, and refuses before reading the file
  unless the tenant's enrolled key is that key. It draws the object id and
  version, binds the session's `tid`, seals the object and the manifest in
  `HPK2`, zeroes its copy of the plaintext and sends the body
  under the session's token. Refusals are shown in the form, 401 and 403
  included. The form says, before the upload, that column names and types
  are stored in plaintext.

The operator can see the tenant id, the dataset name, the object id, the
snapshot versions and their times, ciphertext lengths, the suite, and the
declared row cap and schema. The rows are plaintext only in the steward's
browser and, during a query, in enclave memory.

### 3. Connectors (confidential ingress)

```
External APIs      TEE enclave (TDX, attested)                    Object store
─────────────      ─────────────────────────────────              ────────────
OAuth2 ──────────▶ fetch → normalize → Arrow/Parquet (RAM only)
                   HPKE seal to tenant public key ───────────────▶ tenants/{t}/connectors/{slug}/snapshots/{v}/{obj}.parquet
                   zeroize plaintext buffers
                   record (suite) ───────────────────────────────▶ tenants/{t}/connectors/{slug}/records/{v}.json
                   seal manifest, written last ──────────────────▶ tenants/{t}/connectors/{slug}/manifests/{v}.manifest
```

`platform-connectors`:

* **Attestation gate first.** Every sync starts at
  `EnclavePipeline::attestation_gate`. With `TEE_ATTESTATION_REQUIRED=true`,
  only hardware evidence passes — development evidence or attestation
  failure refuses the sync (tested). No production provider exists yet: the
  current hardware provider probes for an SEV-SNP guest device and refuses,
  and acquiring Google's Confidential Space token on hardware (P48) is to
  build. Fail closed until proven attested. When attestation is not
  required, a dev build verifies simulated tokens; a build without the
  simulator refuses every sync (tested in CI).
* **Zero-MFA sync**: RFC 6749 refresh-token grant for user-enrolled sources
  (consent + MFA happen once at enrollment); RFC 6749 §4.4
  client-credentials for machine-to-machine sources. Secrets live in
  zeroizing, Debug-redacted containers, and token-endpoint error bodies are
  never echoed (error pages can contain credentials).
* **Credentials only over TLS**: token and connector endpoints must be
  `https` (plain `http` only on loopback, for local test servers).
  Redirects are refused rather than followed, requests time out, and
  response bodies stream into zeroizing buffers under a cap (64 KiB for
  token responses, 64 MiB for connector payloads).
* **RAM-only plaintext**: payload → typed `Dataset` (validated at the row
  boundary — arity and column types; cells zeroized on drop) → Parquet in a zeroize-on-drop buffer →
  HPKE envelope → vault. The plaintext buffer is zeroized the instant its
  ciphertext exists.
* **Bounded untrusted input**: NDJSON payloads parse under explicit limits
  (lines, line bytes, total bytes) checked before allocation, and a
  malformed line fails the whole batch rather than being skipped — a
  silently dropped row would understate a cohort count, and cohort counts
  are what disclosure control relies on. Parse errors carry line numbers,
  never line content.
* **Envelope binding**: the HPKE `info` string is
  `tenant-envelope-v2|{tenant}|{slug}|{object}` (`-v1` for `HPK1`) — an
  envelope replayed under a different object id does not open (tested).
  Framing is versioned (`magic || encapped_key || ciphertext`, magic `HPK2`
  or `HPK1`) and the pipeline seals in the tenant key's suite.
* **Snapshots** ([ADR 0003](adr/0003-connector-data-as-versioned-snapshots.md)):
  every sync is a full sync, so each one writes a complete snapshot under
  a new time-ordered version, then a plaintext record naming its suite,
  and commits it by writing a sealed manifest last. The record and the
  manifest are written create-only, so a version keeps one record and
  commits once. Queries read only the
  newest committed snapshot, so repeated syncs never multiply rows (which
  would inflate cohort counts past *k*) and a sync that stops partway
  changes nothing a query sees. Superseded snapshots, records included,
  are deleted after the commit. The manifest's HPKE `info` is
  `tenant-snapshot-manifest-v2|{tenant}|{slug}|{version}` (`-v1` for
  `HPK1`). Steward uploads share this layout and code (section 2). A sync
  of a dataset its steward deleted is refused before anything is fetched,
  and a commit checks again before it writes the manifest (section 6), so
  a sync never brings a deleted dataset back.
* **Scheduler**: fixed-cadence `SyncScheduler`; one job's failure never
  aborts siblings. On SIGTERM or Ctrl-C it lets the sync in flight commit
  and starts no more. The `connector-worker` binary runs fixture jobs
  end-to-end without live credentials. It is a development tool, not a
  release artifact: live sync through `HttpJsonSource` (OAuth refresh →
  GET → mapper) is not in v1.0 (`docs/PROJECT_SCOPE.md`).

### 4. Query (zero-trust analytics)

```
POST /api/v1/query ──▶ attestation gate ──▶ ZK: own-data budget charge (spent ⇒ 429; ledger down ⇒ 502)
   (JWT tenant)        (gate_execution)       │
                                              plaintext slot (none within the wait ⇒ 503)
                                              ── from here within the time limit (⇒ 503; ZK: 422) ──
                                              newest committed snapshot
                                              tenants/{t}/connectors/{slug}/manifests/*
                                              its record (no record ⇒ 502)
                                              its objects within the input limits? (no ⇒ 422)
                                              │
                          key released into enclave (EnclaveKeyProvider)
                          open HPKE envelopes (info by dataset kind) → Parquet in RAM
                          QueryScope reads the footers only, from its own wiped copy:
                            objects' columns alike? (no ⇒ 502)
                            upload: schema and row cap as declared? (no ⇒ 502)
                            rows within the decode row limit? (no ⇒ 422)
                          zeroize the service's blobs
                                              │
                          QueryScope: DataFusion SQL, nothing decoded yet
                          ZkMode::Enabled → plan allowlist
                          each scan: its columns' footers within the decode limits? (no ⇒ 422)
                            decode only those columns (corrupt object ⇒ 502)
                          fixed memory pool, no disk (pool exhausted ⇒ 422; ZK: as disclosure)
                          ZkMode::Enabled → cohort threshold
                          result within its row and byte limits? (no ⇒ 422)
                          Drop releases the scope's copy and the Arrow frames
                                              │
                                        JSON result rows (unsealed: the own-data
                                        route stays unsealed, ADR 0010)
```

`quackxide-engine` + `platform-api::query`:

* **One query path in v1.0.** *In-enclave analytics*: DataFusion SQL over
  the decrypted frame. The engine library also has a *ciphertext scan*:
  equality filters over a blind-index column (HMAC-SHA256/128), matching
  HMAC images without seeing the plaintext query term or values. No route
  produces that column and there is no key management for it, so
  blind-index search is not in v1.0 (`docs/PROJECT_SCOPE.md`).
* **`QueryScope` memory hygiene.** Owns the DataFusion `SessionContext` and,
  for each registered table, a zeroizing copy of every decrypted Parquet
  object with its footer, parsed without the column statistics (whose
  minimum and maximum are values from the data). Registering a table reads
  only the footers, and the query service then zeroizes its own copies of
  the objects. Nothing is decoded until the query's plan has passed every
  gate. Each table scan in the final plan then decodes, from every object,
  only the columns the query reads, into an in-memory plan that is
  dropped with the query; a query the gate refuses decodes nothing.
  `Drop` deregisters the tables, releasing the scope's copies and any
  Arrow frames still held. Decrypted Parquet bytes live in zeroizing
  buffers and are wiped on every exit path, including errors; decoded
  Arrow arrays are not (see "Unzeroized working memory" in
  `docs/THREAT_MODEL.md`). Decryption is still whole-object in v1: each
  object is one HPKE envelope, so a query decrypts every object of the
  snapshot, and projection reduces decode work, not decrypt work.
* **Bounded plaintext.** `max_concurrent_queries` (`QUERY_MAX_CONCURRENT`)
  caps how many queries hold decrypted data at once, and a limit of zero
  refuses with 503. A query waits at most `QUERY_SLOT_WAIT_SECS` for a slot,
  then gets 503 with `Retry-After`, a refusal distinct from the 503 of a
  query service that is not wired. From taking its slot through
  decryption, decoding, execution and serialization it runs within
  `QUERY_TIMEOUT_SECS`; on expiry the work is dropped and the query gets
  503, or a gated query the disclosure-control 422 (see "Resource limits"
  below). Every operator yields to the runtime as it produces a batch, so a
  running plan stops at its next batch boundary, on the tasks running its
  partitions too. One operator step between batches runs to its end first:
  a nested-loop join compares a probe batch with its whole build side,
  which the memory pool bounds. However a query ends (a result, an error,
  the time limit, the caller going away, or a panic unwinding, which the
  release profile does), the decrypted blobs are zeroized and the slot is
  released.
* **Resource limits** ([ADR 0013](adr/0013-per-query-resource-limits.md)).
  `platform_core::QueryLimits`, read by `platform-config`, where each value
  is bounded and an invalid one refuses startup (`backend/.env.example`
  lists them). Together they must fit `QUERY_TOTAL_MEMORY_MIB`:
  `QUERY_MAX_CONCURRENT` times one query's worst case (its pool, its
  decoded table, three copies of its input and two of its result), or
  startup is refused. Before any key is released,
  the objects stored at the snapshot's version must fit
  `QUERY_MAX_INPUT_OBJECTS` and, in ciphertext bytes, `DATASET_MAX_MIB`, the
  upload limit, so every stored upload stays queryable; a sealed manifest
  over the upload route's 16 KiB bound fails closed (502). Both input
  limits are checked again on what the manifest lists, cumulatively, before
  each object is opened. `QueryScope` refuses a table whose footers report
  more rows than `QUERY_MAX_DECODED_ROWS`. Each table scan decodes every
  row of the columns it reads, so before a scan decodes anything, the rows
  and the uncompressed bytes the footers report for its columns, summed
  over the query's scans (a self-join reads its table twice), must fit
  `QUERY_MAX_DECODED_ROWS` and `QUERY_MAX_DECODED_MIB`, since DataFusion's
  memory pool does not track decoded columns. Both are counted again as
  the batches decode: the rows, and the Arrow memory each batch of 1024 rows
  holds, summed over the query's scans, since a footer's uncompressed sizes
  understate columns that dictionary or run-length encoding shrinks. String
  and binary columns, plain or declared as dictionaries, decode as view
  arrays, which point into the pages and dictionaries they came from. Plain
  ones are measured before they expand, so a value repeated across rows is
  refused before it is copied once per row, and dictionaries are rebuilt
  from the views, each distinct value once. Fixed-width columns are checked
  from their widths before each batch decodes. The decoded columns can pass
  `QUERY_MAX_DECODED_MIB` only by the batch's list columns, and its strings
  or binary inside a struct, which are counted only after they expand; a
  page decompresses whole, to the size its own header states, and a
  `DELTA_BYTE_ARRAY` page, which rebuilds each value from the one before it,
  can copy up to its own size once per row of the batch. Decoding is
  synchronous, so these limits also bound the one stretch the time limit
  cannot interrupt. Operators run in a pool of `QUERY_MEMORY_MIB` with
  DataFusion's disk manager disabled, so a sort or aggregation that runs out
  fails the query instead of spilling decrypted rows to a temporary file. A
  result with more rows than `QUERY_MAX_RESULT_ROWS` after disclosure
  control, or more JSON than `QUERY_MAX_RESULT_MIB`, is refused, never
  truncated. The pool does not track the rows collected for a result, so
  without a disclosure policy the result streams and the query stops at
  the first row over the limit; with one, suppression sees the whole
  aggregate, whose groups the pool held. Each size limit is refused with 422, code `query_limit`,
  the limit's name as `reason` and a message of its own, never the 400 of
  SQL that cannot run, and each limit refusal is an
  `engine.query` "denied" event of reason class `resource` naming the
  limit. A research query is
  charged before all of them (see "Rate level" below). In a gated query
  (ZK own-data or research), running out of memory or time can depend on
  rows that suppression withholds. Both refusals get exactly the response
  of the disclosure-control refusal that no SQL explains (422,
  `query_rejected`, reason `disclosure_control`), which a misconfigured
  threshold or dominance rule also gets, and only the audit event names
  the limit.
* **The snapshot as written.** Before any key is released or budget
  charged, the query reads the newest snapshot's plaintext record (a
  research query reads it before its charge, then again, with the snapshot
  then current, once it holds a slot); a snapshot without a valid one
  fails closed (502), as does one whose record names another suite than
  the tenant's key (502, `crypto.suite_refused`) and a manifest that lists
  a missing object. Objects open under the
  record's suite and their dataset kind's binding: `tenant-envelope-v2`
  for a connector's, `steward-upload-v2` for an upload's (`-v1` under
  `HPK1`), so an envelope of another suite fails to open. For an upload,
  `QueryScope::register_parquet_declared` checks each object's schema
  and the rows its footer reports against what the steward declared before
  decoding, and the decoded rows after; a mismatch is refused with 502
  (`QueryError::DeclarationMismatch`, which names no column). A research
  query is charged before this check. Objects of one snapshot whose
  columns differ, and an object that fails to decode, are the storage's
  fault, never the caller's SQL: 502 (`QueryError::Parquet`).
* **ZK gate.** In `ZkMode::Enabled` every query passes the same disclosure
  gate as research access: the plan allowlist, a genuine `COUNT(*) AS n`,
  the p% rule for sums and means (`RESEARCH_DOMINANCE_PERCENT`), and
  suppression of cohorts below `RESEARCH_MIN_COHORT_SIZE` (see "Research
  access" below). Refusals return HTTP 422 with code `query_rejected` and
  a reason (see "Refusals" under "HTTP edge"); results report
  `suppressed_rows`. A ZK scope without a threshold, or with `k = 0` or
  `p = 0`, refuses every query.
* **What the ZK gate does not bound, and the budget does.** On own-data
  queries the gate stops a single query from returning rows, and nothing
  more. Differencing across queries is bounded by a budget per tenant and
  dataset (ADR 0018): in ZK mode, each `POST /api/v1/query` spends one
  unit after the attestation gate and before key release, every refusal or
  failure from then on included, and nothing is refunded. A budget opens
  at `OWN_DATA_QUERY_BUDGET` on its dataset's first query, in a
  `BudgetLedger` of its own (the registry store's
  `control/registry/own-data-budgets/`, under an id derived from the
  tenant and slug, so it never meets a grant's budget). Only the operator
  raises it: `POST /admin/tenants/{tenant_id}/connectors/{slug}/query-budget`
  with `{"additional": n}`, behind the admin claim. An exhausted budget is
  429 `own_data_budget_exhausted`; a ledger that does not answer is 502,
  never exhaustion. Only `dev` builds fall back to an in-memory ledger; a
  release build's query service that is not given one refuses ZK
  own-data queries with 503 `query_unavailable`. With ZK mode off, which
  production refuses, nothing is charged.
* **Key-release trust boundary.** The server cannot decrypt tenant data on
  its own (envelopes are sealed to a private key it does not hold at rest).
  In a `dev` build, when `KEY_RELEASE_URL` is configured,
  `AttestedKeyProvider` acquires a per-query `ReleasedKeySession` from
  `KeyReleaseRelyingParty`: it fetches a single-use challenge nonce, binds
  the nonce and its in-RAM `EnclaveIdentity` key set into 64 bytes (binding
  v2, ADR 0010: the nonce, then a digest of its `HPK2` request key, both
  result-signing keys and its configuration), presents a simulated
  Confidential Space token
  carrying that binding as its nonces, and unwraps the HPKE-sealed tenant
  key into a zeroize-on-drop `TenantKeypair` for the duration of that
  query. The relying party checks the token with the production verifier
  (`platform_enclave::token`) against the `sim-attestation` key set, and
  accepts only the enclave audience: the public evidence token
  (`GET /api/v1/attestation`) carries the browser audience, so a caller who
  fetched it cannot open key release. When `KEY_RELEASE_URL` is unset, the query,
  research-query and attestation endpoints fail closed with 503; research
  access (below) does not need key release. That relying party is the development and
  simulation stand-in (ADR 0004): it and its clients compile only with the
  `dev` feature, and a build without it refuses to start when
  `KEY_RELEASE_URL` is set. In production each dataset has its own
  data key, wrapped to a Cloud KMS key that decapsulates only for the
  attested Confidential Space workload, once per query; the steward's
  private key never leaves their browser. That path is to build (P50).

`FEATURE_ZK_ENABLED` sets the platform default and is `true` when unset.
Disabling it permits row-level queries and removes the no-naked-data
guarantee for that deployment.

**Own-data results.** `POST /api/v1/query` answers with `rows`,
`row_count`, `suppressed_rows` (0 when ZK mode is off), `object_count`,
`zk_mode` and `tee_platform`, and in ZK mode `budget_remaining`, the
dataset's own-data units left after this query's charge, as JSON and
unsealed (ADR 0010), including the same empty answer for a dataset with
no data objects. The research
result contract (see "Research results" below) does not cover it;
`an_own_data_result_has_exactly_its_documented_fields` (`query_api.rs`)
pins this shape.

### 5. Research access (two principals)

The research product is the query path with a second principal. The
**steward** holds the key and seals the data, through a connector or an
upload; the **researcher** may run aggregate queries but never read rows.

```
Researcher ──▶ POST /api/v1/research/query {version, key_id, grant_id, envelope}
                 key_id names the enclave's key set?  ──no──▶ 409 reattest
                 open envelope with the request key (research-query info)  ──no──▶ 400
                 recipient key = the researcher's enrolled key?  ──no──▶ 403 + audit
                 grant check (GrantRegistry): active steward→researcher grant,
                     the one grant_id names, on a dataset not deleted?  ──no──▶ 403 + audit
                 attestation gate
                 snapshot record: valid, names the key's suite?  ──no──▶ 502 + audit
                 replay store: request nonce new?  ──same envelope──▶ stored response, uncharged
                                                   ──otherwise──▶ 409 nonce_used /
                                                       query_running / response_expired
                 budget charge (BudgetLedger): remaining ≥ cost?  ──no──▶ 429 + audit
                 slot, time and size limits as in Query, gated (charged)  ──no──▶ 503 / 422 + audit
                 key released into enclave → decrypt steward's Parquet (RAM)
                 QueryScope, ZkMode FORCED Enabled:
                     plan gate: aggregate-only (no row egress)
                     plan gate: COUNT(*) AS n present and genuine (not a literal)
                     plan rewrite: dominated SUM / AVG released as null (p% rule)
                     DataFusion decodes the columns the plan reads, and executes
                     DisclosurePolicy (result gate): drop rows where n < k
                 zeroize plaintext; Drop releases frames
                 result (rows, suppressed_rows, budget_remaining, …) sealed to the
                     recipient key and signed with the result-signing key; the replay
                     store keeps these bytes
               ─▶ {version, key_id, sealed_result, signature} + metering audit event
                  (cleartext: the status code and error bodies, which carry no result data)
```

Before a research query, the browser's crypto worker verifies the enclave
(`verifyEnclave`). It runs ADR 0010's five checks on the attestation bundle
(`platform_enclave::bundle::verify_bundle`, which `enclave-check` and the
browser module share): Google's signature and the token's validity, the
platform claims, the image digest, its own challenge, and the binding of the
enclave's keys and of the configuration the token reports
(`TEE_ATTESTATION_REQUIRED`, `FEATURE_ZK_ENABLED`,
`RESEARCH_MIN_COHORT_SIZE`, `RESEARCH_DOMINANCE_PERCENT`, `APP_ENV`). Two
inputs steer them, both set by the build.
The configuration policy (`ConfigPolicy`) is the simulator's in development
and test builds and the release one in every other. The trust values (the
issuer, the key-set URL and the image digests) come from
`VITE_ATTESTATION_*`; only development and test builds fall back to the
simulator's, and any other build without them refuses to verify. The worker
reads the key set through the browser's HTTP cache and fetches it once more,
past the cache, when the token names a key the set does not hold.

The worker's `researchQuery` operation then seals the query to the
bundle's request key (ADR 0010 "Sealed request"), so its SQL is plaintext
only in the researcher's client and inside the enclave; `enclave-check
seal-query` does the same from the command line. The worker verifies (or
reuses the verified enclave) before anything about the query leaves it,
seals under the session's tenant and a fresh request nonce, and sends.
The result is sealed to the device's `HPK2` key; a browser still holding
an `HPK1` key has no data key until key setup replaces it. On 409
`reattest` it verifies again, re-seals and sends once more. When no
answer arrives, or a 502, 503 or 504 does, it sends the identical body
once more, never a new nonce, which would be a second charged query;
whatever answers that resend, short of a result, a 409 `reattest`
included, is reported as possibly charged. It refuses a result whose
`key_id` is not the key set the query was sealed to.

The worker keeps the request it sent (the session's tenant, the grant,
the SQL, the request nonce it drew, the verified enclave and the device
keys) with the sealed result, in memory, and hands the page only a handle.
Its `openResearchResult` operation (`researchResult.ts`) takes the handle,
once, and checks the result against that request and nothing the page or
the API supplies, in this order: the response version (1), the key set,
the encoding, the `HPK2` frame magic (a classical-only `HPK1` result is
refused), then both signatures (Ed25519 and ML-DSA-65, in the
enclave-check module, `verifyResultSignature`) over the result `info` it
recomputes from its own tenant, grant, nonce and SQL. Only then does it
decrypt the device seed and open the frame (the envelope module), and it
parses the payload into the result contract's fields. A failed check
discards the result, unopened or unread, and names the step; the page
renders a result only after a successful open, and a release build
refuses to render one the worker did not open. A tenant change drops
waiting results. The cross-implementation vectors in
`fixtures/research/sealed-results.json` pin every step against the
enclave's own `result_info` and wire type. The research portal runs key
setup (`setupKeys`, the same operation the drive uses) before the first
query, with a briefing and the key's fingerprint; development builds can
still send the plaintext body when the researcher asks, for the local
stack, which serves no attestation key set.
A sealed query runs in a task of its own, so a client that
disconnects does not cancel it: its response is stored for an hour, and
the same envelope sent again gets it with no new charge. A stored error
replays unchanged, `Retry-After` included, so a client retries an error
under a new nonce. A refused charge spends nothing, so its nonce is not
kept. A charge the budget ledger could not make may have spent the unit,
so its 502 is stored like any failure after the charge. Development
builds also take the plaintext body `{steward_tenant, connector, sql}`; a
release build does not compile it.

Four enforcement layers at one choke point, all in code:

* **Plan level** (`policy::is_aggregate_only` + `disclosure::verify_count_column`,
  shared with ZK mode): an allowlist, not a denylist. A plan is a single
  scan of a dataset table, one the query scope registered, so never a
  table function such as `generate_series`, whose rows the query makes
  itself; optionally filtered or column-renamed (nothing else may sit
  below the aggregate, so it reads every matching row), feeding exactly
  one `Aggregate` with plain `GROUP BY`, with only projection, filter,
  sort, and limit above it. Aggregates are limited to `COUNT`, `SUM` and
  `AVG` over plain columns, with no `DISTINCT` on a sum or mean, and `n`
  must be a genuine `COUNT(*)`. Joins,
  set operations, window functions, grouping sets (`ROLLUP`, `CUBE`,
  `GROUPING SETS`), sorts or limits below the aggregate, subquery
  expressions, table functions, `VALUES`, computed aggregate arguments,
  and value-returning aggregates (`MIN`, `MAX`, `ARRAY_AGG`, `STRING_AGG`,
  `FIRST_VALUE`) are refused, wherever they appear, `HAVING` and
  `ORDER BY` included — each can inflate a cohort count, single out an
  individual, or put a subtotal beside its parts in one result. `MIN` and
  `MAX` return one row's value however large the cohort (ADR 0015).
  After type coercion, every expression must also be one that cannot fail
  at runtime (`policy::expressions_cannot_fail`, ADR 0011): comparisons,
  boolean logic, `IN`, `LIKE` with a pattern of at most 1,000 characters,
  `BETWEEN`, integer and float arithmetic, division by a literal other
  than 0 and −1, `CASE`, `COALESCE`, `NULLIF`, `lower`, `upper`,
  `TRY_CAST`, and casts that accept every value; the gate evaluates
  constant subexpressions itself. A failure on some rows would otherwise
  answer a question about rows that suppression hides. A refusal names its
  reason (`policy::PlanRefusal`, `disclosure::DisclosureRefusal`), the first
  construct the gate refuses walking down from the top of the plan; the
  plan follows from the SQL and the schema alone, so a reason describes the
  query, never the data. `tests/bypass.rs` holds the adversarial cases,
  each with the reason it is refused for, and has a case for every reason;
  add to it whenever the allowlist changes.
* **Cell level** (`dominance::mask_dominated`, ADR 0015): once the plan
  passes the gate, the engine adds one hidden aggregate per `SUM` or `AVG`
  argument to the plan's `Aggregate`, and a projection directly above it
  that releases a group's sums and means of that argument as null when
  one or two rows dominate them: when the group's absolute values, less
  the two largest, total under *p*% of the largest
  (`RESEARCH_DOMINANCE_PERCENT`, default 10). Anyone who knows the
  second-largest value would otherwise learn the largest to within *p*%.
  `HAVING`, `ORDER BY`, derived columns and outer queries read the masked
  value, and the hidden columns never leave the plan. The row keeps `n`
  and its other cells, and `suppressed_rows` does not count masked cells.
  A sum over an interval, which has no magnitude, is refused.
* **Result level** (`disclosure::DisclosurePolicy`): `MinCountThreshold`
  suppresses sub-`k` cohorts; a perturbation/DP policy composes after it via
  `CompositePolicy` without touching the engine. `k` is
  `RESEARCH_MIN_COHORT_SIZE`, at least the floor the build compiles in
  (`platform_config::MIN_COHORT_FLOOR`: 11, the release attestation
  policy's, or 2, the simulator's, in `dev` builds). Startup refuses a lower
  value in every mode, and the query service, wherever its `k` came from,
  refuses every zero-knowledge and research query when `k` is below it.
* **Rate level** (`platform_tenancy::BudgetLedger`): each research query
  spends one unit of the grant's budget, a query credit rather than a
  payment, with no refunds. The unit is
  charged after the grant check, the attestation gate and the check of the
  current snapshot's record, and before the plaintext slot, key release,
  decryption and planning. Every refusal before the charge is free: a
  malformed request, no active grant or a dataset its steward deleted
  (403), failed attestation (503), a snapshot record the steward's key can
  never open or a storage failure reading it, a sealed request's replay
  check, and exhaustion itself, which returns 429 with a `research.budget`
  event. Everything after the charge costs the unit, failures included: no
  plaintext slot (503), a key release, storage or decode failure, a
  dataset that does not match its declaration, a resource limit, a
  plan-gate refusal (422), SQL that does not plan or fails while it runs
  (400, `query_invalid` and `query_failed`), and a dataset deleted while
  the query ran (502). Probing the plan gate therefore costs budget, and
  so does an outage after the charge, which the steward can top up. A
  charge the
  ledger cannot make because its store is down is neither: it returns 502
  with a `research.budget` "failed" event, never the 429 of exhaustion,
  and may have spent the unit. A registry outage at the grant check is a
  502 too, never the 403. Spend is
  monotonic per grant id; re-granting cannot reset it. The `cost`
  parameter is the seam for a sensitivity-scaled or privacy-loss (ε)
  accountant.

**Research results.** A successful research query answers with exactly
these fields, the payload the portal shows:

| Field | Value | What it discloses |
| --- | --- | --- |
| `rows` | The released rows, each with `n` at least *k*; a dominated `SUM` or `AVG` is null, which the JSON leaves out | Aggregates over cohorts of at least *k* |
| `row_count` | How many rows `rows` holds | Nothing more than `rows` |
| `suppressed_rows` | How many result rows the cohort threshold withheld (masked cells are not counted) | Whether cohorts below *k* matched the query's `WHERE` and `HAVING`, and how many: at least one bit per query, which the budget bounds (`docs/THREAT_MODEL.md`, "Overlapping-query differencing") |
| `object_count` | The data objects the query decrypted | How the steward's snapshot is stored. Kept for compatibility; clients must not depend on it |
| `min_cohort` | *k* | The deployment's configuration, which attestation reports too |
| `mode` | `"research"` | Nothing |
| `budget_remaining` | The grant's units left after this query's charge | The grant's standing, which its parties can read anyway |
| `tee_platform` | The platform that passed the attestation gate: `amd-sev-snp`, `simulated` or `development` | The deployment |

A dataset that holds no data objects (nothing committed yet) gets 200 with
`rows: []` and `row_count`, `suppressed_rows` and `object_count` all 0. The
query is charged, and the engine does not run, so the answer is the same
whatever the SQL. A sealed request's result is this whole payload,
serialized and sealed (ADR 0010), and its response carries only `version`
(1), `key_id`, `sealed_result` and `signature` in the clear.
The sealed research route builds that response with `platform_api::sealed`.
The payload has no `schema_version`, and the result's `info` binds an
empty one, until a change to the payload would break its clients; the
envelope's `version` stays as it is.
`a_research_result_has_exactly_the_contract_fields`,
`a_dataset_with_no_data_objects_gives_an_empty_result_and_is_charged`
(`research_api.rs`) and `only_the_envelope_fields_are_in_the_clear`
(`platform_api::sealed`) pin the contract.

Grants (`platform_tenancy::GrantRegistry`) are steward-scoped, revocable by
the granting steward only, and do not expire. A grant covers one dataset of
one steward: another steward's dataset of the same slug, or another of the
steward's datasets, is refused as if there were no grant. That refusal
(403, an `auth.decision` denial) comes before the attestation gate and the
budget charge, and is byte-identical (code `grant_refused`) whether the
grant never existed or was revoked, whether the steward and dataset
exist, and whether the steward deleted the dataset, so it leaks nothing
about existence. A malformed steward id or slug
is refused with 400 (`malformed_request`) first, from the request alone. Budget standing is visible to the grant's parties
only; revoke and top-up are steward-only. `DELETE /api/v1/grants/{id}`,
`GET /api/v1/grants/{id}/budget` and `POST /api/v1/grants/{id}/budget`
answer a grant id that is unknown and one the caller may not act on with
the same 404 body, each audited as a denial. A steward's revoked grant
stays its own: revoking it again succeeds, raises its revocation generation
again and records the later time, and its budget can still be read and
topped up, which does not restore access.
`POST /api/v1/grants` for an active grant that already has a budget is
refused with 409 (a `tenant.provisioned` `denied` event) and a body that
points to `POST /api/v1/grants/{grant_id}/budget`, where the steward raises
the budget. A grant with no budget yet (a failed approval left it so) is
funded. A revoked grant is re-activated first, with a `tenant.provisioned`
`reactivated` event at once, and keeps its budget: the request's
`query_budget` is added on top, and nothing when it is omitted. If that
funding fails, the grant stays active with its old budget; a retry is then
refused like any direct grant of an active grant if the grant already had a
budget, and funds it otherwise, so nothing is added twice or dropped. Every
top-up that raises the limit emits a `research.budget` event naming what
that write added.

A grant and its budget live in two stores, so each step of a grant path is
one conditional write that reports what it found, and no step writes on the
strength of an earlier read: `open` says whether it inserted the budget
(whether the grant already had one), a top-up returns the limit just before
it (so the raise it audits is exactly its own), and a re-activation is
conditional on the grant's revocation generation. Every revoke raises that
generation, a revoke of a revoked grant included. An approval records the
generation it was decided at, in the same step as the decision: a first
approval re-activates a revoked grant only at that generation, so a revoke
that lands after the decision, on any instance, stands and the approval is
refused (404, a `research.catalog` `denied` event, `reason=revoked_since`);
a retry is refused once the grant's generation is past it, a revoke and
re-grant since the approval. A direct re-grant re-activates at the
generation it just read, so of two re-grants at once one re-activates and
the other is refused with 409. On one instance, a direct grant, an approval
and a revoke of the same grant also take that grant's lock, one of 64
stripes, so a revoke lands before or after a grant in flight, never between
its re-activation and its reply, while other grants go on; a top-up and a
denial take none. Metering rides the `engine.query` event and doubles as
the billing meter.

Catalog, access requests, grants and budgets need no key material. They
live in `research::ResearchService` (`AppState::research`), which
`platform_api::wiring::build_state` always builds from
`RESEARCH_MIN_COHORT_SIZE`, `RESEARCH_DOMINANCE_PERCENT` and
`RESEARCH_DEFAULT_QUERY_BUDGET`, so their
routes answer without key release; with no research service they refuse
with 503. The query service holds the same `Arc`, so a research query
checks and charges the grant those routes created. Listings, access
requests, grants and budgets are durable, in the registry store (ADR
0016). The service also holds the app's vault,
which it reads only to check that a steward holds a dataset before
publishing it.

**Catalog** (`platform_tenancy::CatalogRegistry`, frontend Research tab):
publishing a listing — title, description, license fee, compute rate,
included budget, prices in integer cents, and a data dictionary — is the
steward's opt-in to discoverability. It is refused (404, a `research.catalog` denial) for a
dataset the steward does not hold, one with no committed snapshot under
its tenant or whose deletion it recorded
(`platform_connectors::snapshot::holds`), so the steward's dataset listing
(section 2) shows exactly what it can publish.

The data dictionary is how a researcher learns to query a dataset, since
`DESCRIBE` is refused and every query costs a unit. It holds the SQL table
name, which the API derives from the slug and double-quotes where SQL
needs it (`health`, `"2026-cohorts"`; `quackxide_engine::sql_table_name`;
`QueryScope` registers the table under exactly the slug), and the columns
the steward describes, each a name, a type family and an optional
description. The server cannot read the columns without decrypting, so
the steward declares them, and nothing checks them against the data. The
API refuses more than 512 columns, a name a declared schema could not
hold or one given twice, a description over 500 characters, or a
dictionary not of that shape (400); a re-publish replaces the columns.
`GET /api/v1/connectors` gives the columns each built-in connector's
mapper writes, which the publish form starts a connector dataset's
dictionary from; an upload's starts from the schema it declared, as the
dataset listing gives it (ADR 0014). The portal shows the dictionary on
every listing and each authorized dataset, with a
`SELECT COUNT(*) AS n` example over the table name.

Researchers file
access requests (idempotent while pending); approval mints the grant
(re-activating a revoked one, which a direct grant does the same way) and
adds its query budget to it once, keyed by the request: a follow-up request
tops up a grant that already exists (spend is kept), and a retry adds
nothing. The budget write creates the entry if there is none, so a failure
leaves no placeholder entry. A
pending request whose listing has been unpublished can be denied but not
approved (404, `denied` event); an approval reads the listing before it
records the decision, so a withdrawal that lands in between does not stop
it, as one just after would not. The approval is recorded first, with its
query budget and the revocation generation it was decided at, so a failure
partway leaves an approved request, never a grant behind a pending or
denied one. A new grant is then unusable until funded; a revoked grant the
approval re-activated (audited at once, as a direct grant's) is usable on
its old budget. The steward's retry re-runs the
idempotent grant and budget steps with the approved budget; a retry cannot
change it. A retry never undoes a revoke: while the steward's grant to that
researcher for that connector is revoked, the retry is refused (404) with a
`denied` event, and only an explicit re-grant or a new request restores
access. A retry is also refused once the grant was revoked after the
approval, even if it has since been re-granted: its revocation generation
is past the recorded one. Denied is terminal. `research.catalog` events carry identifiers
only.

**Residual risk:** overlapping-query differencing. See
`docs/THREAT_MODEL.md`.

### 6. Dataset deletion (steward)

```
DELETE /api/v1/datasets/{ds}
  authn (JWT); tenant from the token only
  research service?                       ──no──▶ 503
  held, or its deletion recorded?         ──no──▶ 404 + audit
  1. record the deletion ────────────────────────────▶ tenants/{t}/dataset-deletions/{ds} (empty, kept)
  2. unpublish the listing, deny pending requests,
     revoke every grant (GrantRegistry::revoke_all) ──▶ control/registry/ (budget entries kept)
  3. delete every manifest, oldest first, then
     everything else under the dataset ──────────────▶ tenants/{t}/connectors/{ds}/ (empty)
```

`DELETE /api/v1/datasets/{dataset}` (`platform_api::datasets`) deletes a
dataset of the caller's tenant, a connector's or an upload's. The tenant
comes from the token only, so another tenant's dataset of that name is one
the caller does not hold, and its 404 is byte for byte the one for a name
no one holds. The steps run in order, each idempotent:

* **Recorded first.** The deletion's marker is written before anything
  else changes and is never removed (`snapshot::record_deletion`). From
  then on the steward no longer holds the dataset ("holds" checks the
  marker), so it is not listed and cannot be published (a publish that
  passed that check as the marker was written checks the marker again
  once its listing is written, withdraws the listing and is refused);
  no grant or approval is made on it (404, audited); a research query
  on it is refused exactly as one without a grant (403 `grant_refused`),
  checked right after the grant and again once the snapshot is resolved,
  before the charge, so a grant made on another instance meanwhile reads
  nothing either; a research query
  already charged fails closed (502) when it resolves the snapshot it
  would read, which it does after the marker check, since the marker is
  written before any manifest is deleted, so it never answers with the
  empty result of a dataset with nothing committed, or with an older
  snapshot; a sync of the dataset is refused, and so is an upload to its
  name (409 `dataset_deleted`): a deleted dataset's name is not used
  again. Both writers check the marker again just before the manifest
  that commits a snapshot. The steward's own query (`POST /api/v1/query`)
  reads what is committed, so it finds nothing once the manifests are
  gone.
* **Access withdrawn.** The listing is unpublished, every access request
  still pending on the dataset is denied, and every grant on it is
  revoked (`ResearchService::withdraw_dataset`), each revoke raising the
  grant's revocation generation, so no approval decided earlier
  re-activates one. Budget entries are kept, so spend stays monotonic.
  The steps hold every grant lock, so a grant, approval or revoke in
  flight on this instance lands before them, and a grant or approval that
  starts after, an approval's retry included, finds the marker under its
  grant's lock and is refused. Across instances, a grant path that read
  no marker just before it was written can still mint a grant after the
  withdrawal; the marker refuses every query that grant names, and
  repeating the deletion revokes it.
* **Data deleted.** Every manifest goes first, oldest to newest, so the
  current snapshot is the last to leave the read path and no older one
  becomes current, then every other object under the dataset's prefix:
  the snapshots' objects and plaintext records, those of writes that never
  committed included (`snapshot::Deletion::delete_stored`).

A failure at any step returns its error (502 for the registry, 503 or 502
for storage) with the deletion still recorded, so the dataset is never
readable half-deleted. The same request finishes it, and answers 200, as a
repeat after it finished does. Until nothing is left under the dataset,
`GET /api/v1/datasets` names it in `unfinished_deletions`, and the console
offers to finish it; ciphertext a writer stored after the deletion, from
another process, is listed the same way. The steward's uploads and
deletions take turns in one process (`datasets::lock_steward`).

The response says what the call withdrew and deleted
(`listings_withdrawn`, `requests_denied`, `grants_revoked`,
`manifests_deleted`, `objects_deleted`). The deletion is audited as
`data.access` (recorded, deleted, refused, failed), the listing and each
request as `research.catalog`, and each revoked grant as
`tenant.provisioned`, as every revoke is. The bucket keeps deleted objects
as noncurrent versions until their retention ends (ADR 0016), which P76
sets with backups; they are ciphertext sealed to the steward's key.

## Authorization model (target)

ADR 0006 decides how a person signs in and what the API
trusts. None of this is built yet; today the API accepts any validly
signed token whose `typ` is `access`.

```
browser ──redirect──▶ Auth0 Universal Login (OIDC code + PKCE)
   │                        │ code
   │                        ▼
   │                identity service ── exchanges code, verifies Auth0 ID token (JWKS)
   │                        │            looks up (iss, sub) → tid, adm
   │◀── preauth ────────────┤            refuses unknown, Suspended or Canceled tenants
   │── TOTP code ──────────▶│
   │◀── access + refresh ───┘
   │
   └── Authorization: Bearer <access> ──▶ platform-api (verifies platform tokens only)
```

* **One verifier, one format.** The API verifies only platform tokens
  minted by the identity service, a separate binary in its own attested
  Confidential VM (`sub`, `tid`, `iss`, `aud`, `exp`,
  `adm`, `typ`). Auth0 tokens never reach the browser or the API. Only the
  identity service fetches Auth0's keys, and only it holds the platform
  signing key, released by Cloud KMS only to the attested identity-service
  workload (ADR 0004 option A); API replicas hold public material only.
* **Token types.** `preauth` is issued after Auth0 sign-in and is good
  only for the second-factor step. `access` is issued only after the
  second factor and is the only type `authenticate` accepts. `refresh`
  rotates on every use, and reuse of a rotated token revokes its family.
* **Tenant identity.** Each signed-in person maps to exactly one tenant
  through the identity registry, keyed by the provider's `(iss, sub)`,
  never by email. `tid` remains the only source of tenant identity in the
  API, and an unknown, Suspended or Canceled tenant is refused.
* **Roles.** Steward and researcher stay grant relationships between
  tenants (see "Research access"); tokens carry no role claims. `adm`
  grants cross-tenant administrative powers and comes only from a
  server-side allowlist, never from a provider attribute.
* **Second factor.** The platform's TOTP, required for stewards,
  researchers and administrators before any `access` token is issued.
* **Browser session.** The access token is held in memory and passed to
  the crypto worker; never `localStorage`, `sessionStorage` or IndexedDB.
  No token is ever placed in a URL.
* **Signatures.** Platform tokens use hybrid Ed25519 + ML-DSA-65
  (ADR 0006, built in P37); see "Cryptography posture".

## Crate boundaries (backend/crates/)

| Crate | Owns | Never contains |
| --- | --- | --- |
| platform-core | Typed ids (`TenantId`, `ObjectId`, `ConnectorSlug` and its upload namespace, `SnapshotVersion`), `DeclaredSchema`, `ZkMode` | I/O, crypto |
| platform-config | Env → `PlatformConfig` (brand/server/storage/research/dataset size) | Hardcoded brand strings |
| platform-telemetry | JSON tracing init, `SECURITY_AUDIT_EVENT` emitter | Secrets/customer content in events |
| platform-crypto | AEAD seal/open, HPKE suite pin, envelope frame check and suite names, envelope `info` strings, blind indexes, TOTP, `SecretBytes` | Tenant drive private keys (they don't exist server-side) |
| envelope-wasm | wasm32 build of `platform-crypto`'s envelope seal and open, public-key derivation and `info` strings, for the browser's crypto worker (without the `server` feature: no AEAD helpers, blind indexes or TOTP) | Private keys beyond one open or derivation (zeroized before returning), the drive KEK or file keys; I/O or log output |
| enclave-check-wasm | wasm32 build of `platform-enclave`'s evidence-bundle checks (`verifyAttestation`, ADR 0010) and of `platform-crypto`'s result-signature check (`verifyResultSignature`), loaded only by the researcher's attestation and result paths in the crypto worker | A second verifier implementation; key material; I/O or log output (`tracing` is linked through `platform-enclave`, with no subscriber) |
| platform-auth | JWT verification (HS256 dev / RS256+JWKS), `TokenSigner`, keygen | Signing keys on verify-only replicas |
| platform-storage | `TenantPaths` (sole `VaultPath` factory), `VaultStore` trait, the plaintext `SnapshotRecord` | Raw-string storage paths |
| platform-enclave | `AttestationProvider` seam, Confidential Space token verifier, the evidence-bundle wire types and `verify_bundle` (builds for wasm32, because `enclave-check-wasm` links it), fail-closed dev stub; token simulator behind the dev-only `simulated` feature | "Trust me" attestation bypasses |
| platform-connectors | Connector catalog with each mapper's columns, OAuth2 grants, NDJSON bounds, Parquet-out, dataset snapshots (commit, prune, "holds", deletion), the upload body parser and writer | Plaintext persistence |
| platform-tenancy | Tenant/grant/budget/catalog registries (traits + in-memory), the registry store in the vault and its durable backends (ADR 0016), listings' data dictionaries, the backend conformance checks (test-only) | Disclosure decisions |
| platform-billing | MoR (Paddle) webhook signature verification, replay guard, status-change ordering by `occurred_at` | Webhook secrets in Debug output |
| quackxide-engine | `QueryScope` RAII, declared-shape check, plan gate, p% rule, disclosure policies, SQL table names | Customer-facing naming |
| platform-api | HTTP edge, routing, JWT tenant middleware | Business logic |
| synth-data (dev-only) | Seeded synthetic Parquet (`cohort`, `wide`) for tests, benchmarks and demos | Real or personal data; dependencies on other workspace crates |

Registries in `platform-tenancy` are traits with in-memory
implementations. [ADR 0016](adr/0016-registry-store.md) stores them durably
as versioned JSON records in the vault bucket under `control/registry/`,
changed only by create-only and update-if-unchanged writes
(`VaultStore::put_if_absent`, `put_if_unchanged`), with no deletes; the
binary builds all four there (`platform_tenancy::store`:
`VaultTenantRegistry`, `VaultGrantRegistry`, `VaultBudgetLedger`,
`VaultCatalogRegistry`). A charge is one update of the grant's budget
entry, so concurrent charges from any number of instances never pass the
limit or lose a charge. A researcher's pending key on a listing names
their pending request; a request after that one is resolved moves the key
by an update, so racing requests make one and resolved history never
blocks a fresh one. Ids
from a caller (a grant id in a route or a sealed request) are parsed as
canonical record ids before any path is built; anything else names no
record. A durable backend keeps nothing in memory, so
every instance over one bucket reads the same records and a restart loses
none. Each record kind has a stored form of its own, separate from the API
types, with its schema version (`"schema": 1`) and unknown fields refused.
At startup, before serving, `platform_api::wiring::open_registry_store`
opens the store: a new store gets schema version 1 by a create-only write,
and a store that is newer than the binary reads, has an unreadable schema
record or cannot be reached refuses startup with a `service.start`
"denied" event (a newer store's names both versions). The dev-only
local-directory vault has no conditional writes, so beside it the
registries stay in memory. Every call answers from its store or fails with its error type's
`Unavailable` (the store failed, could not be reached, or holds a record
the backend cannot read), which the API answers with 502: an outage is
never reported as absence (404), a missing grant (403) or a spent budget
(429). Idempotent calls settle a lost race themselves,
so no call fails with a conflict. Every backend must pass its trait's
suite in `platform_tenancy::conformance` (`docs/TESTING.md`), which pins
what the traits promise: concurrent creates make one record, a refused
steward-only action does not say whether the record exists, concurrent
charges never spend past the limit or lose a charge, and spend never
falls.

## Cryptography posture

* All primitives come from RustCrypto (`aes-gcm`, `hmac`, `sha2`,
  `rsa`) and the `hpke` crate; TOTP is RFC 6238 over the existing HMAC stack
  and is tested against the RFC's own vectors.
* Suites are pinned at single seams (one `EnvelopeSuite` enum, whose
  `CURRENT` is the suite new keys and envelopes use, and one
  `JwtVerifier` construction site) and encrypted framing is versioned, so
  algorithm migration is a code change plus a version bump — not a storage
  redesign.
* Verification and signing are separated: `JwtVerifier` holds public
  material only; `TokenSigner` (private key) belongs on a signer process,
  never a verify-only API replica. The RS256 verifier's algorithm allowlist
  is fixed at construction — an HS256 token forged with the public modulus
  bytes is rejected; a test covers this case.
* Transient secrets are zeroize-on-drop with redacted `Debug`; crypto errors
  carry no key material or content.

### Current and target suites

The release target is hybrid post-quantum cryptography, so ciphertext
stored today stays protected against a future quantum adversary ("harvest
now, decrypt later"). Tenant envelopes are hybrid on the backend and in the
browser; signatures are still classical.

| Use | Current | Target |
| --- | --- | --- |
| Key encapsulation (envelopes, enrollment) | HPKE base mode, X-Wing (X25519 + ML-KEM-768, KEM 0x647a, draft-06) with HKDF-SHA256 and AES-256-GCM, frame `HPK2`, on the backend and in the browser (`envelope-wasm`). The enclave's request key is `HPK2` too, and the browser seals research queries to it. Development still accepts X25519, frame `HPK1` | `HPK2` only, in every mode (#186) |
| Bulk encryption | AES-256-GCM | AES-256-GCM |
| Signatures (tokens, attestation-bound material) | RS256 (RSA); HS256 for local development | Hybrid Ed25519 + ML-DSA-65 for keys only an attested workload holds; tokens per ADR 0006 |

ADR 0007 records the construction, the libraries (`hpke` 0.14 on the
backend and, built for wasm32, in the browser), how the browser stores an
X-Wing seed, and the cross-implementation vectors that prove the two
sides agree.

Migration rules:

* Established implementations only, as ADR 0007 defines the term
  (RustCrypto, `hpke`, and Web Crypto where the browser supports the
  algorithm). No invented primitives.
* The suite changes at the existing seams — `EnvelopeSuite` (add a suite
  and move `CURRENT`), the `JwtVerifier` construction site, the browser
  crypto core — with a new frame version alongside `HPK1`.
* Every key loader takes a `SuitePolicy`. Tenant enrollment and the demo
  tenant build it from `APP_ENV` (ADR 0009): production accepts only `HPK2`
  keys, development also `HPK1`, so an account enrolled with an `HPK1` key
  can move to the browser's `HPK2` key. The enclave's request key, the
  key-release stand-in, released keys and the browser build accept only
  `HPK2` in every mode. A key opens only frames of its own
  suite, and a query opens only a snapshot whose record names its key's
  suite. Refusals at enrollment, upload, key release, query and open emit
  `crypto.suite_refused`.
* No silent downgrade: production refuses `HPK1` frames and X25519
  enrollment keys. v1 has no migration mode or re-seal tool (ADR 0007):
  nothing has been sealed under `HPK1` outside development.

The work is tracked in `docs/PROJECT_SCOPE.md`; the threat it closes is A4
in `docs/THREAT_MODEL.md`.

## Security telemetry

Emitter: `platform_telemetry::security_audit_event` — one structured JSON
record per security-relevant action, `target: SECURITY_AUDIT_EVENT`, fields
`audit_kind`, `tenant_id`, `outcome`, `detail`.

| `audit_kind` | Emitted on |
| --- | --- |
| `service.start` | API or connector-worker boot |
| `crypto.key_enrollment` | Tenant HPKE public-key enrollment (ok/denied; every refusal, a suite refusal included, is a denial) |
| `crypto.key_release` | Attestation-gated tenant key release into enclave memory (ok/denied/failed) |
| `tee.attestation` | Every pipeline and query attestation decision |
| `tenant.provisioned` | Provisioning, suspension, connector toggles; research grants created, re-activated, refused and revoked (one at a time or by a dataset deletion), and refused revokes |
| `data.access` | Every vault read, write, delete, and list — including misses; each steward upload's stored object, commit, pruned or unprunable superseded snapshot, pruned leftover objects at the committed version, and refusal; each dataset deletion recorded, its objects deleted, a refused or failed deletion, and a charged research query refused because its dataset was deleted |
| `connector.sync` | Each sealed dataset flush, snapshot commit, and pruned or unprunable superseded snapshot; a sync or commit refused because the steward deleted the dataset |
| `engine.query` | Every confidential query that passes the attestation gate (a research query, and an own-data query in ZK mode, also its charge), with metering fields: "ok"; "denied" for a refusal, with its reason class `reason=plan`, `count_column`, `threshold_configuration`, `execution` (SQL that does not plan or fails while it runs) or `resource` (a resource limit also names it, `limit=<name>`); and "failed" for a failure (5xx), before or in the engine. Never the SQL, and never the finer reason the caller is told, which would tell the operator about a sealed query's SQL. Every charged research query is one record |
| `auth.decision` | Every rejected token, admin denial, signature rejection, and research query without an active grant or on a deleted dataset |
| `research.budget` | Budget top-ups, exhaustion refusals, refused top-ups and budget reads, and a research query's charge that the ledger could not make ("failed") |
| `own_data.budget` | Own-data query budgets (ADR 0018), under the tenant they belong to: exhaustion refusals ("denied"), the operator's top-ups ("ok"), and a charge or top-up the ledger could not make ("failed") |
| `research.catalog` | Listing and access-request lifecycle, including a refused publish, and the listing withdrawn and pending requests denied by a dataset deletion |
| `research.replay` | A sealed research query's envelope sent again: its stored response ("replayed") or a retry while it runs or after that response expired ("retry"). Never charged, so never `engine.query` |
| `crypto.suite_refused` | A key or envelope of a suite the deployment refuses (`HPK1` in production), or an envelope, upload or snapshot record whose suite does not match its key |

Grant events stay under `tenant.provisioned` rather than a `research.grant`
kind of their own: a grant is the steward provisioning access to its own
tenant's data, and keeping them there keeps the audit vocabulary
(`AuditKind`) fixed. Their details tell them apart (`granted …`,
`reactivated …`, `grant refused …`, `revoked …`, `revoke refused …`). Budget actions on a grant are
`research.budget`, and a research query's grant check is an
`auth.decision`. A refused revoke, top-up or budget read records the
caller's tenant and the grant id, or `grant=malformed` when the path
segment is not an id, with `reason=unknown_or_foreign`: like the 404, it
does not say whether the grant exists.

Rules, enforced by the capture tests:

1. Identifiers and outcomes only — no key material, plaintext, filenames,
   or SQL text, including on failure paths.
2. Denials and misses are events too: rejected tokens, refused attestations,
   rejected webhook signatures, malformed enrollment keys, budget
   exhaustions, research queries without a grant, refused grant revokes,
   top-ups and budget reads, and 404 reads (cross-tenant probe visibility)
   all appear in the stream. On the grant and research-query routes, input
   refused with 400 before any lookup (a malformed tenant id or slug, a
   zero top-up, a grant to oneself) is not audited: the check reads only
   the request and the caller's own tenant id. The same holds for a
   malformed attestation nonce on the unauthenticated attestation route.
3. Coverage is tested: `platform_telemetry::capture::AuditCapture` records
   emitted events in-process, and `platform-api/tests/audit_coverage.rs`
   asserts the contract for data access (ok + miss), auth denial, key
   enrollment (ok + denied), suite refusals (enrollment and open), query
   attestation + execution (ok + denied), query refusals by each reason
   class and each kind of resource limit (denied), a charged research
   query that fails (failed), provisioning, steward uploads (ok, committed,
   pruned, denied), the dataset listing (ok + denied over its cap),
   dataset deletion (ok, denied, failed, and the refusals it causes: the
   research query, before and after its charge, the upload and the sync),
   connector snapshot commit and prune, the research catalog (ok +
   denied): publish and its refusal, request, approval and its retry, deny,
   and the refused retry and deny, and research grants and budgets (ok +
   denied): grant, revoke, the query refused without a grant (before the
   attestation gate), top-up, exhaustion, a charge the ledger could not
   make (failed), and refused revokes, top-ups and
   budget reads of unknown, foreign and malformed grant ids, and sealed
   research queries refused (an unsupported version, an unknown key set, a
   frame that does not open, a reused nonce, no enrolled key, a recipient
   key other than the enrolled one, an enrollment record that does not
   verify), each an `auth.decision` naming its reason, key release refusing a deployment's configuration
   (a digest the token does not carry, or a loosened control), each a
   `crypto.key_release` denial naming its reason, and a replayed stored
   response (`research.replay` "replayed", with no second `engine.query`).

Audit records ignore `RUST_LOG`. `platform_telemetry::init_from_env`
installs the subscriber that `build_subscriber` returns: two JSON layers on
stdout. `RUST_LOG` filters only the operational layer; the audit layer
writes every `SECURITY_AUDIT_EVENT` record whatever it says, so no setting
turns the stream off. `audit_records_ignore_the_operational_filter` in
`platform-telemetry` checks this under `error`, `off`,
`SECURITY_AUDIT_EVENT=off` and `trace`.

Query content stays out of the operational log. `tracing-subscriber` is
built without its `log` bridge (`backend/Cargo.toml`), so DataFusion and
sqlparser output, which quotes SQL text and plan literals, is never logged
by any binary. `QueryError` holds no upstream error text, which can quote
cell values: `QueryError::Parquet` and `QueryError::Execution` hold a fixed
stage, and planning and serialization failures hold nothing.
`platform-api/tests/log_leak.rs` runs a research query at `RUST_LOG=trace`
whose SQL literal and failing cell value are unique, and checks that
neither reaches a log line, an audit record or the HTTP response, including
a sealed research query whose released cohort is that cell value: it opens
only with the researcher's key.

Readiness probes (`GET /readyz`) emit no events. They run every few
seconds, touch no tenant data, and only list an empty control prefix and
run the attestation check. The response is only `ready` or `not_ready`;
which check failed goes to the operational log.

Operational metrics are separate from this stream: request counts and
latency, error responses by kind, and the wait for a plaintext slot, in
OpenMetrics text format (which Prometheus scrapes) on a loopback-only
listener (`METRICS_BIND_ADDR`, default `127.0.0.1:9464`), never on the
API's port. Labels are route patterns, methods, status codes and error
kinds only: no tenant ids, paths, messages, SQL text or engine name.

## HTTP edge

`platform_api::build_apps` wraps every route `routes()` defines
(`/api/v1/*`, `/admin/*`, `/healthz`, `/readyz`), not the loopback metrics
router. Layers, outermost first:

1. **Headers.** `Content-Security-Policy`, `X-Content-Type-Options:
   nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` and
   `Cache-Control: no-store`, each overriding anything a handler set, so
   every response (auth rejections, 404s, timeouts and panics included)
   carries exactly one of each.
2. **Request metrics** (`metrics::track`), so timeouts and caught panics
   are counted.
3. **Panic containment.** A handler panic answers 500
   `{"error":"internal","code":"internal"}`
   and the edge logs one `tracing::error!` with a fixed message and no
   panic text (not a security audit event). The process's panic hook
   (`platform_telemetry::install_panic_hook`, installed by `init_from_env`
   in every binary) replaces Rust's default, which prints the panic's
   message to stderr: it logs one error event with the panic's location
   and never its message. The release profile unwinds, so this catches.
4. **Timeouts, per route group.** Query routes (`POST /api/v1/query`,
   `POST /api/v1/research/query`): `QUERY_SLOT_WAIT_SECS` plus
   `QUERY_TIMEOUT_SECS` plus a 60 s margin for key release, storage reads
   and writing the response, so the query's own limits end it first. Upload
   routes (drive `PUT`s, `PUT /api/v1/datasets/{dataset}`): no total, a 30 s
   gap between body reads (408). Everything else: 60 s. A server timeout
   answers 503 with an empty body.

The first four headers in layer 1 are the page headers, one `Name: value`
line each in `backend/crates/platform-api/page-headers.txt`, embedded by
`platform-api` (`edge::page_headers`) and read by `vite.config.ts` for
`vite preview`; no setting can widen them (ADR 0005: the environment may
only tighten controls). `Cache-Control: no-store` is not in the file: every
response `platform-api` sends today is an API response, and #181, which
will serve the static files, decides their caching. `vite preview` stands
in for that and sends the page headers without `no-store`.
`scripts/check-page-headers.sh` (part of `scripts/check.sh`) builds the
release bundle, serves it and checks the page, `/index.html` and the
crypto worker script for exactly one of each header in the file, with its
value, and no `no-store`. `frontend/scripts/csp-smoke.mjs`
(`check-page-headers.sh --smoke`, the `browser` workflow) loads the page in
Chromium and runs a worker operation that instantiates the wasm module, and
fails on any policy violation.

**Refusals.** Every refusal and failure a handler returns is an
`ApiError`, whose body is JSON: `error`, a fixed message that never holds
input, data or upstream error text; `code`, a stable machine-readable code
(`ApiError::code`); and `reason`, for a refused query (`query_rejected`, the
gate's reason) or a size limit (`query_limit`, the limit's name). Clients
tell refusals apart by `code`, never by the message or the status alone:
the three 503s of missing wiring are `attestation_unavailable`,
`query_unavailable` and `research_unavailable`. Handlers extract through
`platform_api::extract` (`Json`, `Path`, `Query`, `Body`), not axum's
extractors, so a malformed request is an `ApiError` too: a body that is not
JSON or not the expected fields, or a path segment or query string that
does not parse (400 `malformed_request`), a body without a JSON content
type (415 `unsupported_media_type`), and a body over its route's limit (413
`payload_too_large`). A malformed body is 400, never axum's 422, so on the
query routes 422 means a refused query or a size limit. The upload routes'
body gap answers 408 `request_timeout`. `docs/RESEARCHER_GUIDE.md` lists
every code with its status, and the `error_contract` tests in
`platform-api` check both against `ApiError`;
`malformed_requests_are_refused_with_a_code` (`edge_api.rs`) covers every
route that reads a JSON body, a typed path or a query string. Only the
server timeout's 503 and the router's own 404 and 405, for a route it does
not know, have empty bodies.

There is no CORS layer: the page and the API share one origin (ADR 0005),
so no cross-origin caller is allowed. The release build refuses a non-empty
`VITE_API_BASE_URL`.

## Production mode

Production mode is the deployment mode of `platform-api` and
`connector-worker`, chosen by `APP_ENV` (ADR 0009). It is the default:
unset, blank, or any value other than `development` is production. `APP_ENV`
is read from the process environment before anything else, and `.env` is
loaded only in development, so a stray `.env` can neither select
development nor change a production setting.

Leave `APP_ENV` unset in production. Attestation binds it (ADR 0010): the
workload digests the value in its own environment, and a value the image
sets with a Dockerfile `ENV` may not appear in the token, so every verifier
would refuse the enclave. Unset, it adds nothing to the digest, so a
verifier built before `APP_ENV` was bound still accepts the deployment.

At startup each service calls `PlatformConfig::check_production` before it
builds anything. In production it refuses to start, with every reason
listed and a `service.start` "denied" audit event naming keys only, when:

* the bound configuration fails the release attestation policy
  (`ConfigPolicy::RELEASE`, ADR 0010): `TEE_ATTESTATION_REQUIRED` or
  `FEATURE_ZK_ENABLED` off, `RESEARCH_MIN_COHORT_SIZE` below 11, or
  `RESEARCH_DOMINANCE_PERCENT` below 10, so production runs only a
  configuration a release verifier accepts;
* `JWT_HS256_SECRET` is set (shared-secret tokens are development-only);
* `STORAGE_BUCKET` is unset (the in-memory vault, and the registries in
  it, which a restart loses);
* `SIM_ATTESTATION_URL` is set (the simulated attestation provider);
* `KEY_RELEASE_URL` is set (the key-release stand-in, which trusts only the
  simulated root);
* for `connector-worker`, the demo tenant is configured or the jobs are the
  embedded fixtures (today, always).

Later plan items add their refusals to the same function. The registries
live in the bucket (ADR 0016), so production, which needs it, never runs
them in memory. Until the production key provider,
verification keys, durable registries and identity stores land,
production mode cannot boot, and local runs, CI and the simulated TEE set
`APP_ENV=development`.

The `dev` Cargo feature is separate: it decides which development code is
compiled at all (`devstack`, `devtoken`, `key-release`, `query-demo`,
`seal-upload`, `sim-attestation`, the simulated token provider). Release
builds omit it; production mode refuses development configuration in any
build.

The frontend's release build (`npm run build:release`, `vite build --mode
release`, run by `release.yml`) fails unless `VITE_VAULT_MODE` is `http` and
`VITE_DEV_JWT` and `VITE_ADMIN_JWT` are empty.

## Structural enforcement

* Cross-tenant storage access is unrepresentable: `VaultPath` has no public
  constructor; ids are UUID-validated at parse time.
* Fail closed is the default everywhere: unset auth secret → 503; unwired
  key release → 503 on the query, research-query and attestation routes;
  no research service → 503 on the catalog, access-request, grant and
  budget routes; a registry outage → 502, never 404, 403 or 429;
  `KEY_RELEASE_URL` without the `dev` feature → refusal
  to start; any development-only path in production mode → refusal to
  start; unverifiable attestation → refusal; fabricated dev evidence
  requires an explicit, logged `allow_insecure_dev()`.
* Workspace-wide `unsafe_code = "deny"`.
* `scripts/check.sh` fails the build if the engine name appears in the
  shipped frontend bundle (white-label guard) or the deployment domain
  appears outside env templates.
