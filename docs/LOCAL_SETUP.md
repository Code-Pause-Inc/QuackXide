# Run QuackXide locally

See the [development guide](DEVELOPMENT.md) for prerequisites, tests, and
troubleshooting. Run the commands below from the repository root unless a
different working directory is specified.

## Development

Backend (Rust, pinned in `rust-toolchain.toml`), from `backend/`:

```sh
cp .env.example .env
cargo run -p platform-api        # /healthz, /readyz, /api/v1/meta; metrics on 127.0.0.1:9464/metrics
```

Frontend (Node, pinned in `.nvmrc`), from `frontend/`. The crypto worker
loads wasm builds of the backend's envelope code and enclave checks, which
`scripts/build-wasm.sh` writes into `frontend/src/lib/crypto/wasm/` (not
committed). It needs the `wasm32-unknown-unknown` target, which
`rust-toolchain.toml` lists, and the `wasm-bindgen` CLI at the version
`backend/Cargo.lock` pins. Rerun it after changing either.

The drive works in current Chromium, Firefox and Safari (WebKit), which CI
tests (`npm run test:browser`).

```sh
cargo install --locked wasm-bindgen-cli --version 0.2.126   # once
../scripts/build-wasm.sh
cp .env.example .env
npm install && npm run dev       # http://localhost:5173
```

The dev server proxies `/api`, `/admin` and `/healthz` to the backend
(`API_PROXY_TARGET`, default `http://127.0.0.1:8080`), so the browser calls
its own origin and needs no CORS. Leave `VITE_API_BASE_URL` empty.

End-to-end locally, from `backend/`. The secret goes in `backend/.env`
(gitignored) so both terminals read the same value:

```sh
sed -i.bak "s/^JWT_HS256_SECRET=.*/JWT_HS256_SECRET=\"$(openssl rand -hex 32)\"/" .env && rm .env.bak
export APP_ENV=development                   # both terminals; unset means production (ADR 0009)
cargo run -p platform-api                    # terminal 1
cargo run -p platform-api --features dev --bin devtoken   # terminal 2: prints a token
# frontend/.env: VITE_VAULT_MODE="http", VITE_DEV_JWT="<token>"
cargo run -p platform-api --features dev --bin query-demo   # sealed-query round trip over simulated tokens + KeyReleaseRelyingParty
```

### Local research stack (dev only)

`devstack` runs the API with the research routes wired and seeded, so the
steward and researcher lifecycle runs on one machine without TEE
hardware. It is insecure by design: tenant keys live in process memory, the
TEE is simulated (in-process tokens checked by the production verifier, with
keys released by the key-release stand-in), and all state is in memory and
lost when it stops.
It is built only with the `dev` feature, listens only on a loopback
`BIND_ADDR`, and refuses to start unless the command sets
`DEVSTACK_ALLOW_INSECURE=1` (a value in `.env` does not count) and
`JWT_HS256_SECRET` is set in `backend/.env`, as above.

Terminal 1, from `backend/`. Leave it running:

```sh
DEVSTACK_ALLOW_INSECURE=1 cargo run -p platform-api --features dev --bin devstack
```

At startup it seals a synthetic cohort (`synth-data`, with groups on both
sides of `RESEARCH_MIN_COHORT_SIZE`) as a steward's `health` dataset,
publishes its catalog listing with a data dictionary of the cohort's
columns, and prints a token for the steward and one for a researcher.

Terminal 2: put the two tokens in variables, list the steward's datasets
as stored (the `health` snapshot's version, object ids, ciphertext size,
suite and write time), then run the researcher's access request, the
steward's approval and the researcher's query:

```sh
S_TOKEN='<steward token>'
R_TOKEN='<researcher token>'
API=http://127.0.0.1:8080
curl -s "$API/api/v1/datasets" -H "Authorization: Bearer $S_TOKEN"
CATALOG=$(curl -s "$API/api/v1/catalog" -H "Authorization: Bearer $R_TOKEN")
LISTING=$(echo "$CATALOG" | sed -E 's/.*"listing_id":"([^"]+)".*/\1/')
STEWARD=$(echo "$CATALOG" | sed -E 's/.*"steward_tenant":"([^"]+)".*/\1/')
REQ=$(curl -s -X POST "$API/api/v1/catalog/$LISTING/request" -H "Authorization: Bearer $R_TOKEN" -H 'Content-Type: application/json' -d '{"note":"local test"}' | sed -E 's/.*"request_id":"([^"]+)".*/\1/')
curl -s -X POST "$API/api/v1/research/requests/$REQ/approve" -H "Authorization: Bearer $S_TOKEN" -H 'Content-Type: application/json' -d '{}'
curl -s "$API/api/v1/research/query" -H "Authorization: Bearer $R_TOKEN" -H 'Content-Type: application/json' -d "{\"steward_tenant\":\"$STEWARD\",\"connector\":\"health\",\"sql\":\"SELECT condition, COUNT(*) AS n FROM health GROUP BY condition ORDER BY condition\"}"
```

The local stack is a development build, so it takes this plaintext query; a
release build takes only a query sealed to the enclave (ADR 0010). The query
releases only conditions with at least `RESEARCH_MIN_COHORT_SIZE` rows and
counts the rest in `suppressed_rows`: with the default of 11, seven are
released and two suppressed.

The same lifecycle runs in the browser. With the frontend running (above),
open **Research**, paste the researcher token, choose **Open portal** and
request access to the listing. Paste the steward token, open the portal
again and approve the request. Paste the researcher token again: the
dataset now appears under "Authorized datasets" with a query box. Run the
query above to see the released groups, the suppressed count and the
remaining allowance, or `SELECT * FROM health` to see a refusal. The portal sends
queries sealed to the enclave by default, and the local stack serves no
attestation key set, so tick **Send queries in the clear** (development
builds only) to send the plaintext query, like the `curl` steps. Against
the simulated TEE the sealed query runs as in production: the portal sets
up the researcher's key on first use, and the result is opened in the
browser.

### Simulated TEE (local Docker)

`docker-compose.simulated-tee.yml` runs the production topology of ADR 0004
locally across isolated networks (`public_net` and `internal: true`
`enclave_internal_net`) with `read_only: true` and `cap_drop: ["ALL"]`:

* **`enclave-api`** — the workload (`platform-api`). It asks
  `sim-attestation` for Confidential Space-shaped tokens whose nonces bind
  its in-RAM key set (an `HPK2` request key and Ed25519 + ML-DSA-65
  result-signing keys; binding v2, ADR 0010), and checks them with the
  production token verifier.
* **`sim-attestation`** — plays Google's attestation service
  (`bin/sim-attestation`): signs RS256 tokens with a throwaway key and
  publishes the key set at `/jwks`. `SIM_TOKEN_DBGSTAT`,
  `SIM_TOKEN_IMAGE_DIGEST` and `SIM_TOKEN_HWMODEL` change the claims, to
  test refusals.
* **`key-release-service`** — the stand-in for Cloud KMS (`bin/key-release`,
  ADR 0004): it checks the single-use challenge nonce and the token
  (signature, issuer, audience, expiry, TDX hardware, Secure Boot,
  Confidential Space, debug disabled, `STABLE`, allowed image digest)
  before wrapping a tenant's private key via HPKE (`key-release-v1`) for a
  single query.
* **`seal-upload`** — plays the steward's browser (`bin/seal-upload`,
  ADR 0012), run on demand and never by `up` (profile `tools`): it seals a
  synthetic cohort and its snapshot manifest to the steward's public key
  and writes the body of `PUT /api/v1/datasets/{dataset}` to stdout. It has
  no network and no private key.

`enclave-api` starts with an empty vault and keeps its sealed snapshots in
a directory on the `enclave_vault` volume (`STORAGE_LOCAL_DIR`, dev builds
only). The test script uploads the steward's dataset with `seal-upload`'s
body. After the upload, and again after the queries, it checks that the
vault holds only that upload: its object and manifest as ciphertext, and
its plaintext record, which holds the suite and the row cap and schema the
steward declared. No GCS emulator is part of the stack: `fake-gcs-server`
does not accept the uploads `object_store` sends (#153).

The simulation runs production's evidence path (the token verifier, its
release policy, key release through the stand-in, sealed queries) on any
machine. It does not protect
anything: the host can read the simulated enclave's memory, and the
stand-in accepts tenant private keys over plain HTTP, so it is for
development and CI only. The images are built with the `dev` feature;
`key-release`, `sim-attestation`, `query-demo` and `seal-upload`, and the
simulated token provider, exist only in such builds. A build without `dev`
refuses to start when `KEY_RELEASE_URL` is set, and refuses every
attestation when `TEE_ATTESTATION_REQUIRED=false`. Production mode
(`docs/ARCHITECTURE.md`) refuses to start on any of these paths in every
build, so the stack sets `APP_ENV=development`.
`TEE_ATTESTATION_REQUIRED=true` refuses simulated evidence, and query and
research responses report `"tee_platform": "simulated"`.

`connector-worker` outside Docker needs the same pieces: run
`sim-attestation`, then the worker with the simulator and its URL.

```sh
cargo run -p platform-api --features dev --bin sim-attestation   # terminal 1
APP_ENV=development SIM_ATTESTATION_URL=http://127.0.0.1:8070 \
  cargo run -p platform-connectors --features simulated --bin connector-worker   # terminal 2
```

Without them, a local `connector-worker` refuses every sync.

Run the full Docker stack or execute the automated suite: a steward
upload and its refusals, the research lifecycle on it, and tamper refusal
(debug image, unlisted image digest, non-TDX hardware):

```sh
docker compose -f docker-compose.simulated-tee.yml up --build
./scripts/test-simulated-tee.sh
```

See `docs/SIMULATED_TEE_GCP_GUIDE.md` for how each simulated component maps to
Confidential Space on Intel TDX, Cloud KMS, and VPC Service Controls.

Synthetic data (dev-only), from `backend/`:

```sh
cargo run -p synth-data -- --schema cohort --seed 7 --rows 1000
cargo run -p synth-data -- --schema cohort --seed 7 --rows 200 --k 5
cargo run --release -p synth-data -- --schema wide --seed 1 --rows 1000000
cargo run -p synth-data -- --help
```

Without `--out`, files go to `backend/target/synth-data/`, which is
gitignored. Each run prints the file's path and the command that writes it
again.

Before every push, run `scripts/check.sh` and enable the hooks once with
`git config core.hooksPath scripts/hooks`.

**White-label.** Customer-facing names, domains, and endpoints are
configuration (`APP_PUBLIC_NAME`, `APP_DOMAIN_NAME`, `VITE_APP_*`).
`scripts/check.sh` fails if the engine name reaches the frontend bundle.
