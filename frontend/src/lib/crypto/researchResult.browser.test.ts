// Opening a sealed research result in real browsers (vitest `browser`
// project): both wasm modules load by URL as in the app, and the device key
// is held as the worker holds it, under a non-extractable Web Crypto key.
// The node suite (researchResult.test.ts) runs every vector; this checks
// that the signature check and the open run in each engine, and that a
// refused result is never opened.

import { describe, expect, it, vi } from "vitest";
import vectors from "../../../../fixtures/research/sealed-results.json";
import { fromB64url } from "../encoding";
import { encryptPayload, generateMasterKey, generateSeedKey, privateKeyAad } from "./core";
import { openWithDeviceKey } from "./devicekey";
import { verifyResultSignature } from "./enclaveCheck";
import { envelopeInfo } from "./envelope";
import type { SealedQueryResponse } from "./researchQuery";
import { openSealedResult, SealedResultRefusal, type SentQuery } from "./researchResult";

const { request, recipient, enclave } = vectors;

async function sentQuery(): Promise<SentQuery> {
  const tid = request.researcher_tenant;
  const publicKeyRaw = fromB64url(recipient.public_b64url);
  const seedKey = await generateSeedKey();
  const sealedPrivateKey = await encryptPayload(
    seedKey,
    await privateKeyAad(tid, publicKeyRaw),
    fromB64url(recipient.private_b64url_test_only),
  );
  return {
    tid,
    grantId: request.grant_id,
    sql: request.sql,
    requestNonce: new Uint8Array(fromB64url(request.request_nonce_b64url)),
    enclave: {
      keyId: enclave.key_id,
      expiresAt: 4_102_444_800,
      requestKey: { suite: "HPK2", publicKey: "" },
      signingKeys: { ed25519: enclave.signing_keys.ed25519, mlDsa65: enclave.signing_keys.ml_dsa_65 },
    },
    keys: {
      identity: { iss: "i", sub: "s", tid },
      tenantId: tid,
      kek: await generateMasterKey(),
      hpke: { seedKey, publicKeyRaw, sealedPrivateKey },
      createdAtIso: "2026-12-06T00:00:00.000Z",
    },
  };
}

const response = (name: string) =>
  vectors.results.find((entry) => entry.name === name)!.response as unknown as SealedQueryResponse;

describe("openSealedResult in a browser", () => {
  it("verifies and opens the valid result", async () => {
    const result = await openSealedResult(await sentQuery(), response("valid"), {
      verify: verifyResultSignature,
      info: envelopeInfo,
      open: openWithDeviceKey,
    });
    expect(result.rows).toEqual(vectors.payload.rows);
    expect(result.budget_remaining).toBe(vectors.payload.budget_remaining);
  });

  it.each([
    ["tampered sealed result", "signature"],
    ["replayed: the result of another request nonce", "signature"],
    ["signed by another enclave", "signature"],
    ["sealed to another key", "open"],
    ["classical-only (HPK1) frame signed over the expected info", "suite"],
  ])("refuses %s at %s", async (name, step) => {
    const open = vi.fn(openWithDeviceKey);
    const err = await openSealedResult(await sentQuery(), response(name), {
      verify: verifyResultSignature,
      info: envelopeInfo,
      open,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SealedResultRefusal);
    expect((err as SealedResultRefusal).step).toBe(step);
    if (step !== "open") expect(open).not.toHaveBeenCalled();
  });
});
