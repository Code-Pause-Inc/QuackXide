# Simulated TEE to Google Cloud Confidential Computing — Developer Guide

This document maps each component of the local simulated TEE to its production counterpart. Production is a Confidential Space workload on Intel TDX with Cloud KMS (ADR 0004). The simulation issues Confidential Space-shaped attestation tokens and checks them with the production verifier and release policy, so dev and CI exercise the evidence path production runs. Everything simulated is development-only and built only with the `dev` feature (`platform-enclave`'s `simulated`).

---

## 1. Component-by-Component Mapping: Simulation vs. Production

| QuackXide Component | What It Does in Local Simulation (`TeePlatform::Simulated`) | Production Counterpart (ADR 0004) |
| --- | --- | --- |
| **`sim-attestation` (`TokenSigner`, `bin/sim-attestation.rs`)** | Signs RS256 tokens with a throwaway RSA-2048 key generated at start, with Google's claim layout: `iss`, `aud`, `iat`, `exp`, `nbf`, `eat_nonce`, `hwmodel`, `secboot`, `swname`, `dbgstat`, `submods.confidential_space.support_attributes`, `submods.container.image_digest`, `submods.container.env`. `GET /jwks` publishes the key set. It signs any audience and nonces a caller sends, and any bound configuration it reports (only the names attestation binds; others are refused with 400), so anyone who can reach it (published on `127.0.0.1:8070`) can mint a token key release accepts. | Google's attestation service, which verifies the TDX quote and signs the token ([token claims](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims)). |
| **`SimulatedTokenProvider` (`AttestationProvider`)** | Requests a token from `sim-attestation` with `POST /v1/token {audience, nonces, env, token_type: "OIDC"}`, where `env` is the workload's bound configuration, as the launcher reports the container's, and verifies its own tokens with `TokenVerifier` (dev gates). | A Confidential Space provider (P48) requesting the token from the launcher (`/run/container_launcher/teeserver.sock`) with the same request shape. |
| **`TokenVerifier` (`platform_enclave::token`)** | The production verifier: RS256 only; issuer, audience, `exp`/`nbf` (60 s leeway), a required `iat` no later than now plus the leeway, an `exp` no earlier than `iat` and at most one hour after it, nonces; `hwmodel == GCP_INTEL_TDX`, `secboot == true`, `swname == CONFIDENTIAL_SPACE`, `dbgstat == disabled-since-boot`, `STABLE`, allowed image digest. | The same code, given Google's key set (ADR 0004 open question 3) and the image digests P49 publishes. |
| **Nonces (`EnclaveKeyBinding`, binding v2)** | Two 32-byte nonces, base64url: the freshness nonce, and SHA-256 over `attestation-binding-v2` and the labelled, length-prefixed request key (suite magic and raw key), Ed25519 and ML-DSA-65 result-signing keys, KMS public key (empty until P50), TLS key digest (empty until P67) and configuration digest (ADR 0010). | The same binding (ADR 0004, "Freshness and binding"; ADR 0010, "Binding v2"). |
| **`SIM_TOKEN_DBGSTAT`, `SIM_TOKEN_IMAGE_DIGEST`, `SIM_TOKEN_HWMODEL`** | Change the claims `sim-attestation` signs, to prove refusals. | A debug Confidential Space image, a different image, or other hardware. |
| **`EnclaveIdentity` (`platform-api::key_release`)** | The key set generated in RAM at process start: an `HPK2` request key and an Ed25519 + ML-DSA-65 result-signing key, with a `key_id` (ADR 0010). The private keys never leave process memory. | The same key generation inside the TDX guest, whose memory TDX encrypts. |
| **`GET /api/v1/attestation?nonce=...`** | Takes the caller's 32-byte nonce in base64url (400 if it is missing or malformed) and returns ADR 0010's evidence bundle: the token bound to that nonce and the enclave's key set, plus the public keys. | The same endpoint, returning Google's token for the browser (P85). |
| **`KeyReleaseRelyingParty` (`bin/key-release.rs`, dev only)** | Issues single-use 60 s challenge nonces, verifies the token with `TokenVerifier` against the `sim-attestation` key set (refetched at most every 5 s on an unknown key id), requires the configuration the token reports to be the one the request binds and to pass the simulator's policy, and HPKE-seals the tenant private key (`quackxide-key-release-v1\|{tenant_id}\|{nonce_b64}`) to the enclave's request key. Tenant keys are enrolled over plain HTTP (`PUT /v1/keys`). | Cloud KMS in the maintainer's key project. Each dataset's data key is wrapped to a KMS X-Wing key, and KMS decapsulates only for a workload identity federation principal whose token meets the release policy (P50). |
| **`AttestedKeyProvider` & `ReleasedKeySession` (dev only)** | Challenge, token and HPKE unwrap **once per query**, holding the tenant key in RAM for the query and zeroizing it on `Drop`. | A production `EnclaveKeyProvider` asking KMS to decapsulate the data keys a query needs, once per query, with nothing cached (P50). |

---

## 2. How Workload Identity Works on Google Cloud

A Confidential VM's launch measurement covers Google's firmware, not the container on it, so a raw hardware report cannot prove which `platform-api` image runs. Confidential Space closes that gap, which is why ADR 0004 chose it:

* **Host VM image:** `projects/confidential-space-images/global/images/family/confidential-space` on an Intel TDX machine type that P12 confirms (`confidential-space-debug` only for development; its tokens report debug and never pass the release policy).
* **How the image is measured:** the launcher pulls the workload image by digest, applies its launch policy (`tee.launch_policy.*` labels on the production image from P49), and Google's attestation service puts the image digest and policy in the token.
* **How `platform-api` uses it:** it requests a token with its own audience and nonces from the launcher (P48). The token is what the gates, KMS and the browser verify.

---

## 3. Key Release: Simulation vs. Cloud KMS

```
enclave-api                      sim-attestation              key-release-service
───────────                      ───────────────              ───────────────────
1. POST /v1/challenge ───────────────────────────────────────▶ single-use 32-byte nonce (60 s)
2. binding = nonce ‖ SHA-256(tag ‖ keys ‖ config)
3. POST /v1/token ─────────────▶ signs RS256 token with
   {audience, nonces}              the binding as eat_nonce
                 ◀────────────────
4. POST /v1/release {tenant, token, bound values} ──────────▶ consumes the nonce, recomputes the binding,
                                                               TokenVerifier + release policy,
                                                               seals the tenant key to the enclave HPKE key
5. unwraps in RAM → decrypts the snapshot → query → zeroizes
```

The stand-in releases the whole tenant key; production releases per-dataset data keys through KMS (P50), so data-key handling is not exercised until then.

### Production: Confidential Space + Workload Identity Federation + Cloud KMS

ADR 0004 requires an off-the-shelf release mechanism, so production uses no QuackXide release service. In the key project, which only the maintainer administers (P12, P50):

1. Create a **Workload Identity Pool** and an OIDC provider trusting `https://confidentialcomputing.googleapis.com`.
2. Attach an **Attribute Condition** that enforces Intel TDX with Secure Boot, a production Confidential Space image with debug disabled, and an allowed `platform-api` image digest:
   ```cel
   assertion.swname == 'CONFIDENTIAL_SPACE' &&
   assertion.hwmodel == 'GCP_INTEL_TDX' &&
   assertion.secboot &&
   assertion.dbgstat == 'disabled-since-boot' &&
   'STABLE' in assertion.submods.confidential_space.support_attributes &&
   assertion.submods.container.image_digest == 'sha256:<APPROVED_PLATFORM_API_DIGEST>'
   ```
3. Grant that federated principal decapsulation on the KMS key, and nothing else. No deployment identity has IAM on the key project.

---

## 4. Containerized Simulated TEE Topology

`Dockerfile` and `docker-compose.simulated-tee.yml` package the simulation into a local Docker topology verified by `scripts/test-simulated-tee.sh`. All images are built with the `dev` feature and are never deployed; the production image is P49's, in `deploy/`.

```
                  Host / Browser Client
                            │ HTTP :8080 (public_net)
                            ▼
┌───────────────────────────────────────────────────────┐
│  enclave-api (simulated workload, uid 65532)          │
│  - read_only rootfs, cap_drop: [ALL]                  │
│  - SimulatedTokenProvider → sim-attestation           │
└──────────┬──────────────────┬─────────────────────────┘
           │ enclave_internal_net (internal: true)
           ▼                  ▼
┌──────────────────┐ ┌──────────────────┐
│ sim-attestation  │ │ key-release-     │
│ (Google's part)  │ │ service (KMS     │
│ /v1/token, /jwks │ │ stand-in)        │
└──────────────────┘ └──────────────────┘
```

`enclave-api` starts with an empty vault, which it keeps in a directory on the `enclave_vault` volume (`STORAGE_LOCAL_DIR`, which only `dev` builds accept); its data arrives as a steward upload. `fake-gcs-server` routes `object_store` 0.13's simple uploads (`PUT /{bucket}/{object}`) to its JSON upload handler and refuses them (still so in 1.56.1; #153), so the stack has no storage emulator; the GCS client is covered by `platform-storage`'s tests against local fake servers.

`setup_net` (not internal) connects `key-release-service` and `sim-attestation` to `127.0.0.1` ports, only so the test script can enroll a tenant key and wait for the simulator: Docker publishes no ports for containers that are only on an internal network.

| Simulated TEE Component | Production Equivalent | How the Simulation Relates to Production |
| :--- | :--- | :--- |
| **`enclave-api` (`Dockerfile` target `enclave-api`)** | **Confidential Space workload** on an Intel TDX Confidential VM, from the production image (P49) | Runs `platform-api` built with the `dev` feature as non-root with `read_only: true`, `cap_drop: ["ALL"]` and `no-new-privileges:true`. The production image is built without `dev`. |
| **`sim-attestation` (target `sim-attestation`)** | **Google's attestation service** | Issues the token format and claims production verifies; its key is throwaway, so a verifier holding Google's keys refuses its tokens. |
| **`key-release-service` (target `key-release`)** | **Cloud KMS + Workload Identity Federation** in the maintainer's key project | Checks the same claims as the attribute condition above before release. Holds tenant private keys itself; production KMS holds a non-exportable key and per-dataset data keys are wrapped to it. |
| **`enclave_internal_net` (`internal: true`)** | **VPC Service Controls perimeter + Private Google Access** | Keeps enclave-to-KMS and enclave-to-storage traffic off the public ingress network (`public_net`). |
| **`enclave-check` (target `enclave-check`, profile `tools`)** | **The researcher's browser** (#239) | Runs ADR 0010's five checks on the enclave's evidence bundle, fetching the simulator's key set itself, and seals a research query to the attested request key (`seal-query`); `open-result` checks a sealed result's signatures and opens it with the researcher's key; `keygen` makes the researcher's key. A development build holds the simulator's policy: `TEE_ATTESTATION_REQUIRED` may be `false` and the cohort floor is 2. It runs on the internal network. |
| **`seal-upload` (target `seal-upload`, profile `tools`)** | **The steward's browser** (P40) | Seals a synthetic cohort and its snapshot manifest to the steward's public key, as the browser's crypto worker seals an upload (ADR 0012), and writes the upload body to stdout. It runs on demand with no network and holds no private key; the test script sends the body. |

### Running the Local Simulated TEE Verification Suite

```bash
./scripts/test-simulated-tee.sh
```

It runs ten stages:
1. Builds every image and starts `sim-attestation` and `key-release-service`.
2. Enrolls the steward's `HPK2` key (`PUT /v1/keys`, which returns the public key).
3. Starts `enclave-api` with an empty vault.
4. Seals a synthetic cohort with `seal-upload` and uploads it as the steward (`PUT /api/v1/datasets/{dataset}`); requires `HTTP 401` without a token, `404` outside the upload namespace and `409` when the same version is sent again.
5. Copies the vault out of the container and requires exactly three files, at the version and object id in the upload's header: the object and manifest as `HPK2` envelopes, and the plaintext record holding the suite and the row cap and schema the steward declared. It also requires no Parquet magic bytes anywhere.
6. Checks that `GET /api/v1/attestation` returns a token and that `POST /api/v1/query` returns rows after token-gated key release.
7. Checks the enclave with `enclave-check verify` and enrolls the researcher's key (`PUT /api/v1/drive/enrollment`), then runs the research lifecycle on the upload with every query sealed by `enclave-check seal-query` and every result checked and opened by `enclave-check open-result`: publish, request, approve, a query under disclosure control and a budget, its result refused for another request nonce, the same envelope again answered from the store at no charge, revoke; then requires `HTTP 404` for an approval retry and `403` for the query after it.
8. Restarts `sim-attestation` with a debug image, an unlisted image digest and non-TDX hardware in turn, and requires `HTTP 503` each time; then restores the default claims and requires `HTTP 200`.
9. Copies the vault out again and repeats stage 5's check, now also expecting the researcher's enrollment record (`control/enrollments/{researcher}.json`, a public key), so any other file the queries wrote fails the run.
10. Restarts `enclave-api` with the p% rule's p at 9, below the policy's floor of 10 (k cannot be lowered: the API refuses to start below its compiled floor): a query sealed before the restart gets `409 reattest`, `enclave-check` fails check 5 and seals nothing, and key release refuses the loosened configuration (`HTTP 503`).

---

## 5. From the Simulation to Production

The production path is built by its own plan items, not by pointing the simulation at hardware:

1. **Token acquisition and verified gates (P48):** a Confidential Space provider requesting tokens from the launcher; the gates act on the verified token. The verifier (P47) is already shared with the simulation.
2. **Key release (P50):** Cloud KMS behind workload identity federation, as in Section 3.
3. **Production gate enforcement (`TEE_ATTESTATION_REQUIRED=true`):** both gates reject `TeePlatform::Simulated` and `TeePlatform::Development`. A build without `dev` has no simulator, and when attestation is not required it refuses every attestation.

---

## 6. What the Simulation Proves — and What It Does Not

* **What it proves in local Docker and CI:** the token format and claims, the RS256 verifier with its algorithm allowlist, issuer, audience, validity and nonce checks, the release policy (TDX, Secure Boot, Confidential Space, debug disabled, `STABLE`, image digest), the key-set refetch after a simulator restart, single-use challenge nonces, HPKE key wrapping (`quackxide-key-release-v1`) and once-per-query key sessions, end to end across isolated containers.
* **What it does not provide:**
  * Host memory encryption. In local Docker the host can read container memory. Protection from a compromised host exists only on Intel TDX hardware under Confidential Space.
  * Real hardware evidence: the TDX quote and its verification by Google are outside the simulation, and Google's own key set is not used.
  * Per-dataset data keys: the stand-in releases whole tenant keys (P50).
