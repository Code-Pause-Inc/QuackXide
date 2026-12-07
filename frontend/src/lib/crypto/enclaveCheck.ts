// The enclave evidence checks in the crypto worker: the wasm32 build of the
// backend's own checks (backend/crates/enclave-check-wasm, built into
// ./wasm/ by scripts/build-wasm.sh), ADR 0010. A module of its own that
// only the researcher's attestation path loads, so steward pages never fetch
// it. Only worker-side code imports this module, and ESLint refuses the wasm
// glue anywhere else.

import type { AttestationTrust } from "../../config/attestation";
import enclaveCheckWasmUrl from "./wasm/enclave_check_bg.wasm?url";
import init, {
  keySetHoldsTokenKey as wasmKeySetHoldsTokenKey,
  verifyAttestation,
  verifyResultSignature as wasmVerifyResultSignature,
} from "./wasm/enclave_check";

let loading: Promise<void> | null = null;

/** Instantiate the module once. A failed load is not cached, so the next
 *  call retries; until one succeeds every verification is refused. */
export function loadEnclaveCheckModule(source: string | URL = enclaveCheckWasmUrl): Promise<void> {
  loading ??= init({ module_or_path: source }).then(
    () => undefined,
    (err: unknown) => {
      loading = null;
      throw err;
    },
  );
  return loading;
}

/** What a verified attestation bundle vouches for. */
export interface VerifiedEnclave {
  keyId: string;
  /** Seconds since the epoch. */
  expiresAt: number;
  requestKey: { suite: string; publicKey: string };
  signingKeys: { ed25519: string; mlDsa65: string };
}

/** Run the five attestation checks (the wasm export does all of them) on a
 *  fetched bundle and key set against `challenge`. Rejects with the failed
 *  check's message; nothing is returned for a bundle that fails any. */
export async function verifyAttestationBundle(
  bundleJson: string,
  challenge: Uint8Array,
  jwksJson: string,
  trust: AttestationTrust,
): Promise<VerifiedEnclave> {
  await loadEnclaveCheckModule();
  const verified = JSON.parse(
    verifyAttestation(
      bundleJson,
      challenge,
      jwksJson,
      trust.issuer,
      trust.imageDigests,
      !trust.release,
    ),
  ) as {
    key_id: string;
    expires_at: number;
    request_key: { suite: string; public_key: string };
    signing_keys: { ed25519: string; ml_dsa_65: string };
  };
  return {
    keyId: verified.key_id,
    expiresAt: verified.expires_at,
    requestKey: { suite: verified.request_key.suite, publicKey: verified.request_key.public_key },
    signingKeys: {
      ed25519: verified.signing_keys.ed25519,
      mlDsa65: verified.signing_keys.ml_dsa_65,
    },
  };
}

/** Whether the key set holds the key the bundle's token names; false when
 *  either doesn't parse. */
export async function keySetHoldsTokenKey(bundleJson: string, jwksJson: string): Promise<boolean> {
  await loadEnclaveCheckModule();
  return wasmKeySetHoldsTokenKey(bundleJson, jwksJson);
}

/** Check both signatures over a sealed research result (ADR 0010 "Sealed and
 *  signed result"): Ed25519 and ML-DSA-65 over `info` and the sealed frame,
 *  against the result-signing keys of the enclave verified for the query.
 *  Keys and signatures are base64url, as the bundle and the response carry
 *  them. Rejects unless both verify; the message names no contents. */
export async function verifyResultSignature(
  signingKeys: VerifiedEnclave["signingKeys"],
  signature: { ed25519: string; ml_dsa_65: string },
  info: Uint8Array,
  frame: Uint8Array,
): Promise<void> {
  await loadEnclaveCheckModule();
  wasmVerifyResultSignature(
    signingKeys.ed25519,
    signingKeys.mlDsa65,
    signature.ed25519,
    signature.ml_dsa_65,
    info,
    frame,
  );
}
