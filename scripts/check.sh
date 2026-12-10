#!/usr/bin/env bash
# =============================================================================
# check.sh — full validation: backend fmt/check/clippy/test, the browser
# envelope module (wasm), frontend typecheck/lint/test/build, the release
# build's page headers, the white-label guards, the secret scan, and the
# attribution guard.
# Must pass before every push.
# =============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "== backend: rustfmt =="
cargo fmt --manifest-path "$ROOT/backend/Cargo.toml" --all -- --check

echo "== backend: cargo check (workspace, all targets) =="
cargo check --manifest-path "$ROOT/backend/Cargo.toml" --workspace --all-targets --locked

echo "== backend: clippy (warnings are errors) =="
cargo clippy --manifest-path "$ROOT/backend/Cargo.toml" --workspace --all-targets --locked -- -D warnings

echo "== backend: clippy, production feature set (no dev feature) =="
# --all-targets above unifies in the test-only `dev` feature; the release
# binaries are built without it, so lint them as shipped.
cargo clippy --manifest-path "$ROOT/backend/Cargo.toml" -p platform-api -p platform-connectors --bins --locked -- -D warnings

echo "== backend: cargo test =="
cargo test --manifest-path "$ROOT/backend/Cargo.toml" --workspace --locked

echo "== wasm: clippy for the browser target (warnings are errors) =="
cargo clippy --manifest-path "$ROOT/backend/Cargo.toml" -p envelope-wasm -p enclave-check-wasm --target wasm32-unknown-unknown --locked -- -D warnings

echo "== wasm: browser envelope module =="
"$ROOT/scripts/build-wasm.sh"

echo "== frontend: clean install =="
(cd "$ROOT/frontend" && npm ci --no-audit --no-fund)

echo "== frontend: typecheck =="
(cd "$ROOT/frontend" && npm run typecheck)

echo "== frontend: lint (warnings are errors) =="
(cd "$ROOT/frontend" && npm run lint)

echo "== frontend: unit tests =="
(cd "$ROOT/frontend" && npm test)

echo "== frontend: production build =="
(cd "$ROOT/frontend" && npm run build)

echo "== release build: page headers (CSP file, policy headers, worker script) =="
"$ROOT/scripts/check-page-headers.sh"

echo "== white-label guard: the engine name must not reach the shipped bundle =="
if grep -riq "quackxide" "$ROOT/frontend/dist"; then
    echo "FAIL: engine name leaked into the customer-facing bundle"
    exit 1
fi

echo "== config guard: domain references live only in env templates =="
# The deployment domain is configuration; any hit in source means it was
# hardcoded, breaking the dynamic-branding rule.
if grep -rn "yourdomain" "$ROOT/backend/crates" "$ROOT/frontend/src" 2>/dev/null; then
    echo "FAIL: hardcoded domain reference outside .env.example templates"
    exit 1
fi

echo "== config guard: neutral brand fallback lives only in the config seams =="
# The neutral default name may exist exactly where config defines it (and its
# tests); everywhere else must read it from configuration.
if grep -rn "Confidential Drive" "$ROOT/backend/crates" "$ROOT/frontend/src" 2>/dev/null \
    | grep -v "platform-config/src/lib.rs" \
    | grep -v "frontend/src/config/brand.ts" \
    | grep -v "frontend/src/config/brand.test.ts"; then
    echo "FAIL: brand fallback hardcoded outside the config seams"
    exit 1
fi

echo "== data guard: data files live only in fixtures/ (docs/DATA_POLICY.md) =="
# The data files among the paths on stdin that are outside a fixtures/
# directory at any depth, the repository's top-level one included.
data_outside_fixtures() {
    grep -iE '\.(csv|tsv|parquet|ndjson|jsonl|xlsx?|sav|dta|sas7bdat|xpt|rds|rdata|feather|arrow|avro|orc|vcf|bam|cram|fastq|dcm|hl7|sqlite|db)$' \
        | grep -vE '(^|/)fixtures/' || true
}
# Selftest: what the guard must flag and what it must let through.
selftest="$(printf '%s\n' fixtures/a.parquet backend/fixtures/b.csv data.csv notfixtures/c.parquet \
    fixtures-old/d.ndjson README.md | data_outside_fixtures)"
if [ "$selftest" != "$(printf '%s\n' data.csv notfixtures/c.parquet fixtures-old/d.ndjson)" ]; then
    echo "FAIL: data guard selftest flagged: $selftest"
    exit 1
fi
outside="$(git -C "$ROOT" ls-files | data_outside_fixtures)"
if [ -n "$outside" ]; then
    printf '%s\n' "$outside"
    echo "FAIL: data file outside a fixtures/ directory"
    exit 1
fi

echo "== secret scan: no credentials in history (docs/DATA_POLICY.md) =="
# CI always runs it; locally it runs only when gitleaks is installed.
if command -v gitleaks >/dev/null 2>&1; then
    # The branch's history; CI scans its merge with main.
    "$ROOT/scripts/secret-scan.sh" selftest
    "$ROOT/scripts/secret-scan.sh"
else
    echo "skipped: gitleaks is not installed (CI runs it on every pull request)"
fi

echo "== CODEOWNERS guard: every pattern matches a tracked path =="
"$ROOT/scripts/check-codeowners.sh"

echo "== bench-compare: the regression rule on fixtures (docs/BENCHMARKS.md) =="
# CI always runs it; locally it runs only when jq is installed.
if command -v jq >/dev/null 2>&1; then
    "$ROOT/scripts/bench-compare.sh" selftest
else
    echo "skipped: jq is not installed (CI runs it on every pull request)"
fi

echo "== vault check: what the simulated TEE runs accept as stored =="
# CI always runs it; locally it runs only when jq is installed.
if command -v jq >/dev/null 2>&1; then
    "$ROOT/scripts/check-vault.sh" selftest
else
    echo "skipped: jq is not installed (CI runs it on every pull request)"
fi

echo "== attribution guard: tools are never credited =="
"$ROOT/scripts/attribution-guard.sh" selftest
"$ROOT/scripts/attribution-guard.sh" tree

echo "ALL CHECKS PASSED"
