// Opening a sealed research result (ADR 0010 "Sealed and signed result")
// against the cross-implementation vectors in
// fixtures/research/sealed-results.json, with the real wasm modules: the
// signatures are checked by the enclave-check module and the frame opened by
// the envelope module, as in the crypto worker. Every vector is refused at
// the step the Rust generator records, and nothing is opened before both
// signatures verify.

import { beforeAll, describe, expect, it, vi } from "vitest";
import vectors from "../../../../fixtures/research/sealed-results.json";
import { fromB64url, toB64url } from "../encoding";
import type { VerifiedEnclave } from "./attestation";
import { encryptPayload, generateSeedKey, generateMasterKey, privateKeyAad } from "./core";
import { openWithDeviceKey } from "./devicekey";
import { loadEnclaveCheckModule, verifyResultSignature } from "./enclaveCheck";
import { envelopeInfo, loadEnvelopeModule } from "./envelope";
import type { DeviceKeys } from "./keystore";
import type { SealedQueryResponse } from "./researchQuery";
import {
  openSealedResult,
  resultInfo,
  SealedResultRefusal,
  type OpenResultDeps,
  type ResultRefusalStep,
  type SentQuery,
} from "./researchResult";
import enclaveCheckWasmInline from "./wasm/enclave_check_bg.wasm?url&inline";
import envelopeWasmInline from "./wasm/envelope_bg.wasm?url&inline";

const { request, recipient, enclave: vectorEnclave, payload } = vectors;
const VALID = vectors.results[0]!;

/** The vector recipient's seed held as the worker holds a device key:
 *  encrypted under a non-extractable seed key, bound to tenant and key. */
async function deviceKeys(tenantId: string): Promise<DeviceKeys> {
  const publicKeyRaw = fromB64url(recipient.public_b64url);
  const seed = new Uint8Array(fromB64url(recipient.private_b64url_test_only));
  const seedKey = await generateSeedKey();
  const sealedPrivateKey = await encryptPayload(
    seedKey,
    await privateKeyAad(tenantId, publicKeyRaw),
    seed.buffer,
  );
  const identity = { iss: "https://issuer.test", sub: "researcher", tid: tenantId };
  return {
    identity,
    tenantId,
    kek: await generateMasterKey(),
    hpke: { seedKey, publicKeyRaw, sealedPrivateKey },
    createdAtIso: "2026-12-06T00:00:00.000Z",
  };
}

const verifiedEnclave: VerifiedEnclave = {
  keyId: vectorEnclave.key_id,
  expiresAt: 4_102_444_800,
  // The request key plays no part in opening a result.
  requestKey: { suite: "HPK2", publicKey: "" },
  signingKeys: {
    ed25519: vectorEnclave.signing_keys.ed25519,
    mlDsa65: vectorEnclave.signing_keys.ml_dsa_65,
  },
};

async function sentQuery(overrides: Partial<SentQuery> = {}): Promise<SentQuery> {
  const tid = overrides.tid ?? request.researcher_tenant;
  return {
    tid,
    grantId: request.grant_id,
    sql: request.sql,
    requestNonce: new Uint8Array(fromB64url(request.request_nonce_b64url)),
    enclave: verifiedEnclave,
    keys: await deviceKeys(tid),
    ...overrides,
  };
}

function spiedDeps() {
  const deps = {
    verify: vi.fn(verifyResultSignature),
    info: envelopeInfo,
    open: vi.fn(openWithDeviceKey),
  } satisfies OpenResultDeps;
  return deps;
}

async function refusalOf(promise: Promise<unknown>): Promise<ResultRefusalStep> {
  const err = await promise.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(SealedResultRefusal);
  return (err as SealedResultRefusal).step;
}

const responseOf = (entry: (typeof vectors.results)[number]) =>
  entry.response as unknown as SealedQueryResponse;

beforeAll(async () => {
  await loadEnclaveCheckModule(enclaveCheckWasmInline);
  await loadEnvelopeModule(envelopeWasmInline);
});

describe("resultInfo", () => {
  it("recomputes the info the enclave sealed and signed under", async () => {
    const info = await resultInfo(await sentQuery(), envelopeInfo);
    expect(toB64url(info)).toBe(vectors.info_b64url);
  });
});

describe("openSealedResult against the vectors", () => {
  it("opens the valid result to its payload, contract fields only", async () => {
    const result = await openSealedResult(await sentQuery(), responseOf(VALID), spiedDeps());
    expect(result).toEqual({
      rows: payload.rows,
      row_count: payload.row_count,
      suppressed_rows: payload.suppressed_rows,
      min_cohort: payload.min_cohort,
      budget_remaining: payload.budget_remaining,
      tee_platform: payload.tee_platform,
    });
  });

  const refusals = vectors.results.filter((entry) => entry.refused_at !== null);
  it("has a vector for every refusal step", () => {
    expect(new Set(refusals.map((entry) => entry.refused_at))).toEqual(
      new Set(["version", "enclave", "malformed", "suite", "signature", "open", "payload"]),
    );
  });

  it.each(refusals.map((entry) => [entry.name, entry] as const))("refuses: %s", async (_, entry) => {
    const deps = spiedDeps();
    const step = await refusalOf(openSealedResult(await sentQuery(), responseOf(entry), deps));
    expect(step).toBe(entry.refused_at);
    // Nothing is opened unless both signatures verified.
    const before = ["version", "enclave", "malformed", "suite"].includes(step);
    expect(deps.verify).toHaveBeenCalledTimes(before ? 0 : 1);
    if (before || step === "signature") expect(deps.open).not.toHaveBeenCalled();
  });
});

describe("openSealedResult against the request the worker sent", () => {
  it("refuses a result for another tenant's request than the session's", async () => {
    // The worker sealed under another tid: the valid vector's info no longer
    // matches what it recomputes.
    const sent = await sentQuery({ tid: "22222222-2222-4333-8444-555555555555" });
    expect(await refusalOf(openSealedResult(sent, responseOf(VALID), spiedDeps()))).toBe("signature");
  });

  it("refuses the valid result as the answer to another nonce, grant or query", async () => {
    const other = [
      { requestNonce: new Uint8Array(32).fill(7) },
      { grantId: "6f2c8a2e-aaaa-4bbb-8ccc-000000000009" },
      { sql: `${request.sql} ` },
    ];
    for (const overrides of other) {
      const sent = await sentQuery(overrides);
      expect(await refusalOf(openSealedResult(sent, responseOf(VALID), spiedDeps()))).toBe("signature");
    }
  });

  it("refuses a result whose key set differs from the one the query was sealed to", async () => {
    const sent = await sentQuery({ enclave: { ...verifiedEnclave, keyId: "another-key-set" } });
    expect(await refusalOf(openSealedResult(sent, responseOf(VALID), spiedDeps()))).toBe("enclave");
  });

  it("refuses when the enclave verified for the query holds other signing keys", async () => {
    const swapped = {
      ...verifiedEnclave,
      signingKeys: { ...verifiedEnclave.signingKeys, ed25519: toB64url(new Uint8Array(32).fill(1)) },
    };
    const sent = await sentQuery({ enclave: swapped });
    expect(await refusalOf(openSealedResult(sent, responseOf(VALID), spiedDeps()))).toBe("signature");
  });

  it("refuses a device without a data key, before any signature check", async () => {
    const sent = await sentQuery();
    const deps = spiedDeps();
    const step = await refusalOf(openSealedResult({ ...sent, keys: { ...sent.keys, hpke: null } }, responseOf(VALID), deps));
    expect(step).toBe("open");
    expect(deps.verify).not.toHaveBeenCalled();
  });

  it("refuses when the stored key record is bound to another tenant", async () => {
    const sent = await sentQuery();
    const moved = await deviceKeys("33333333-2222-4333-8444-555555555555");
    expect(
      await refusalOf(openSealedResult({ ...sent, keys: { ...moved, tenantId: sent.tid } }, responseOf(VALID), spiedDeps())),
    ).toBe("open");
  });

  it("names the step in its message and never the result", async () => {
    const tampered = vectors.results.find((entry) => entry.name === "tampered sealed result")!;
    const err = await openSealedResult(await sentQuery(), responseOf(tampered), spiedDeps()).catch((e: unknown) => e);
    expect(String(err)).toMatch(/signature/);
    expect(String(err)).not.toMatch(/asthma|flu/);
  });
});
