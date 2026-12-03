#!/usr/bin/env bash
# The vault check of the simulated TEE end-to-end runs: requires a copy of
# enclave-api's vault to hold exactly what one upload stores (ADR 0012), at
# the version and object id the steward declared.
#
#   check-vault.sh VAULT_DIR TENANT DATASET DECLARED_JSON [--also PATH]...
#   check-vault.sh selftest
#
# DECLARED_JSON is the upload header. Each --also names one more file the
# caller's flow stores (relative to VAULT_DIR); any other file fails.
# Needs jq.
set -euo pipefail

check() {
  local vault="$1" tenant="$2" dataset_name="$3" declared="$4"
  shift 4
  local also=()
  while [[ $# -gt 0 ]]; do
    [[ "$1" == "--also" && $# -ge 2 ]] || { echo "ERROR: unexpected argument: $1" >&2; return 1; }
    also+=("$2")
    shift 2
  done
  local version object stored expected envelope
  version=$(printf '%s' "${declared}" | jq -r .version)
  object=$(printf '%s' "${declared}" | jq -r .object)
  local dataset="tenants/${tenant}/connectors/${dataset_name}"
  local snapshot="${dataset}/snapshots/${version}/${object}.parquet"
  local manifest="${dataset}/manifests/${version}.manifest"
  local record="${dataset}/records/${version}.json"
  stored=$(cd "${vault}" && find . ! -type d | sed 's|^\./||' | sort)
  expected=$(printf '%s\n' "${snapshot}" "${manifest}" "${record}" ${also[@]+"${also[@]}"} | sort)
  if [[ "${stored}" != "${expected}" ]]; then
    printf 'ERROR: the vault should hold exactly\n%s\nbut it holds\n%s\n' "${expected}" "${stored}" >&2
    return 1
  fi
  # The record must hold its suite and what the steward declared, and nothing
  # else (`docs/THREAT_MODEL.md`, "Metadata").
  if ! jq -e --argjson declared "${declared}" \
      '. == ($declared | {version, suite: "HPK2", row_cap, schema})' \
      "${vault}/${record}" >/dev/null 2>&1; then
    echo "ERROR: ${record} holds more or other than its suite and what the steward declared" >&2
    return 1
  fi
  # An HPK2 envelope (platform-crypto's frame, ADR 0007): the magic, a
  # 1120-byte X-Wing encapsulated key, then ciphertext ending in a 16-byte
  # GCM tag.
  for envelope in "${snapshot}" "${manifest}"; do
    if ! cmp -s -n 4 <(printf 'HPK2') "${vault}/${envelope}" \
        || (( $(wc -c < "${vault}/${envelope}") < 1140 )); then
      echo "ERROR: ${envelope} is not an HPK2 envelope" >&2
      return 1
    fi
  done
  # The magic bytes that open and close every Parquet file, whatever its
  # compression. (A cell value would be found only while the Parquet is
  # uncompressed.)
  if grep -rlF -- "PAR1" "${vault}" >&2; then
    echo "ERROR: plaintext Parquet stored in the vault (files above)" >&2
    return 1
  fi
}

selftest() {
  local dir tenant dataset declared base good
  dir=$(mktemp -d)
  trap 'rm -rf "${dir}"' RETURN
  tenant="6f2c8a2e-1111-4222-8333-444455556666"
  dataset="upload_cohort"
  declared='{"version":"v1","object":"o1","row_cap":6,"schema":[{"name":"a","type":"INT64"}],"magic":"x"}'
  base="tenants/${tenant}/connectors/${dataset}"

  # make_vault NAME: a vault holding exactly what the upload stores.
  make_vault() {
    local v="${dir}/$1"
    mkdir -p "${v}/${base}/snapshots/v1" "${v}/${base}/manifests" "${v}/${base}/records"
    { printf 'HPK2'; head -c 1136 /dev/zero; } > "${v}/${base}/snapshots/v1/o1.parquet"
    { printf 'HPK2'; head -c 1136 /dev/zero; } > "${v}/${base}/manifests/v1.manifest"
    printf '%s' "${declared}" | jq -c '{version, suite: "HPK2", row_cap, schema}' \
      > "${v}/${base}/records/v1.json"
    printf '%s' "${v}"
  }
  passes() {
    check "$@" 2>/dev/null || { echo "FAIL: vault check selftest refused: $1" >&2; exit 1; }
  }
  fails() {
    ! check "$@" 2>/dev/null || { echo "FAIL: vault check selftest accepted: $1" >&2; exit 1; }
  }

  good=$(make_vault good)
  passes "${good}" "${tenant}" "${dataset}" "${declared}"

  local v
  v=$(make_vault hpk1)
  { printf 'HPK1'; head -c 1136 /dev/zero; } > "${v}/${base}/snapshots/v1/o1.parquet"
  fails "${v}" "${tenant}" "${dataset}" "${declared}"

  v=$(make_vault short)
  { printf 'HPK2'; head -c 1135 /dev/zero; } > "${v}/${base}/manifests/v1.manifest"
  fails "${v}" "${tenant}" "${dataset}" "${declared}"

  v=$(make_vault extra)
  printf 'x' > "${v}/stray"
  fails "${v}" "${tenant}" "${dataset}" "${declared}"
  passes "${v}" "${tenant}" "${dataset}" "${declared}" --also stray

  v=$(make_vault record)
  jq -c '. + {rows: 6}' "${v}/${base}/records/v1.json" > "${dir}/r" && mv "${dir}/r" "${v}/${base}/records/v1.json"
  fails "${v}" "${tenant}" "${dataset}" "${declared}"

  v=$(make_vault parquet)
  printf 'PAR1' > "${v}/stray"
  fails "${v}" "${tenant}" "${dataset}" "${declared}" --also stray

  echo "vault check selftest passed"
}

if [[ "${1:-}" == "selftest" ]]; then
  selftest
else
  check "$@"
fi
