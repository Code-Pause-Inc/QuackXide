#!/usr/bin/env bash
# Browser end to end on the local Docker simulated TEE (#223 stage B): the
# production frontend build, served by `vite preview` against enclave-api,
# runs the steward's upload in Chromium (frontend/e2e/upload.e2e.ts); then
# enclave-api's vault must hold only what the upload stores, as HPK2
# ciphertext, beside the key the browser enrolled (scripts/check-vault.sh).
# On failure, frontend/.vitest/e2e/ keeps the Playwright trace.
# Needs Docker, curl, jq, Node with the frontend's dependencies and
# Playwright's Chromium, and what scripts/build-wasm.sh needs.
set -euo pipefail

cd "$(dirname "$0")/.."

COMPOSE_FILE="docker-compose.simulated-tee.yml"
TENANT_ID="7e3d9b2a-3333-4444-8555-666677778888"
DATASET="upload_cohort"
OUT_DIR="frontend/.vitest/e2e"
PREVIEW_PID=""

cleanup() {
  local status=$?
  if [[ ${status} -ne 0 ]]; then
    docker compose -f "${COMPOSE_FILE}" logs --tail 20 >&2 || true
  fi
  if [[ -n "${PREVIEW_PID}" ]]; then
    kill "${PREVIEW_PID}" 2>/dev/null || true
  fi
  docker compose -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
  if [[ -n "${WORK_DIR:-}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}

wait_for_http() {
  local url="$1"
  local attempts=60
  for ((i=1; i<=attempts; i++)); do
    if curl -fsS "${url}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "ERROR: timed out waiting for ${url}" >&2
  return 1
}

# A stack or preview left from an earlier run would answer in place of this
# run's (and hold an older vault): refuse before starting anything.
for port in 8070 8080 8090 4173; do
  if curl -s -o /dev/null "http://127.0.0.1:${port}/"; then
    echo "ERROR: port ${port} is in use; stop what holds it first" >&2
    exit 1
  fi
done

trap cleanup EXIT
WORK_DIR=$(mktemp -d)
rm -rf "${OUT_DIR}"

echo "==> [1/6] Building the wasm modules..."
scripts/build-wasm.sh

echo "==> [2/6] Building and starting the simulated TEE stack..."
docker compose -f "${COMPOSE_FILE}" build sim-attestation key-release-service enclave-api
docker compose -f "${COMPOSE_FILE}" up -d sim-attestation key-release-service enclave-api
wait_for_http "http://127.0.0.1:8070/healthz"
wait_for_http "http://127.0.0.1:8090/healthz"
wait_for_http "http://127.0.0.1:8080/healthz"

echo "==> [3/6] Minting the steward's token..."
# The compose file's defaults for enclave-api, set here so a backend/.env
# cannot change them.
TOKEN=$(cd backend && JWT_HS256_SECRET="simulated-tee-local-jwt-secret-32b!!" \
  JWT_ISSUER="quackxide.local" JWT_AUDIENCE="quackxide-api" \
  cargo run --locked -q -p platform-api --features dev --bin devtoken "${TENANT_ID}")

echo "==> [4/6] Building the frontend and serving it with vite preview..."
# Set here, so a frontend/.env cannot change them: Vite prefers the
# environment to .env files.
(cd frontend && VITE_VAULT_MODE=http VITE_DEV_JWT="${TOKEN}" VITE_API_BASE_URL="" npm run build)
# The preview forwards /api to API_PROXY_TARGET, which a .env file could
# otherwise point elsewhere.
(cd frontend && API_PROXY_TARGET="http://127.0.0.1:8080" exec npx vite preview --host 127.0.0.1 --port 4173 --strictPort) &
PREVIEW_PID=$!
wait_for_http "http://127.0.0.1:4173/"

echo "==> [5/6] Running the steward's upload in Chromium..."
(cd frontend && npm run test:e2e)

echo "==> [6/6] Checking that the vault holds only the upload, sealed, and the enrolled key..."
mkdir "${WORK_DIR}/vault"
docker compose -f "${COMPOSE_FILE}" cp enclave-api:/var/lib/quackxide/vault/. "${WORK_DIR}/vault"
# The browser enrolls its public key through enclave-api, which stores it in
# the same vault.
scripts/check-vault.sh "${WORK_DIR}/vault" "${TENANT_ID}" "${DATASET}" "$(cat "${OUT_DIR}/declared.json")" \
  --also "control/enrollments/${TENANT_ID}.json"

echo "All browser end-to-end checks passed"
