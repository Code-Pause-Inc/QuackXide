// Browser timings for #185, report only (`npm run bench:browser`): chunk
// encryption with `encryptPayload`, the wasm envelope module's cold start,
// and opening a sealed research result, as Vitest benches in real browsers.
// Nothing here asserts a speed.
// Browsers coarsen `performance.now()` (0.1 ms in Chromium, up to 1 ms in
// Firefox and WebKit), so each sample is a batch of calls lasting at least
// MIN_SAMPLE_MS, reported as its per-call mean. Percentiles are therefore
// over batch means, not over single calls.

import { test } from "vitest";

import vectors from "../../../../fixtures/envelope/hpk2.json";
import results from "../../../../fixtures/research/sealed-results.json";
import { fromB64, fromB64url } from "../encoding";
import {
  CHUNK_SIZE_BYTES,
  chunkAad,
  encryptPayload,
  generateFileKey,
  generateMasterKey,
  generateSeedKey,
  privateKeyAad,
} from "./core";
import { openWithDeviceKey } from "./devicekey";
import { verifyResultSignature } from "./enclaveCheck";
import { envelopeInfo, sealToTenant } from "./envelope";
import type { SealedQueryResponse } from "./researchQuery";
import { openSealedResult, type SentQuery } from "./researchResult";

const MIN_SAMPLE_MS = 50;

/** One tinybench sample: `fn` repeated until MIN_SAMPLE_MS has passed, timed per call. */
function batch(fn: () => Promise<unknown>) {
  return async () => {
    const start = performance.now();
    let calls = 0;
    do {
      await fn();
      calls += 1;
    } while (performance.now() - start < MIN_SAMPLE_MS);
    const total = performance.now() - start;
    // overriddenIterationCost keeps tinybench's time budget at the batch's real length.
    return { overriddenDuration: total / calls, overriddenIterationCost: total };
  };
}

// Must stay first: the wasm module is loaded once per page.
test("wasm cold start", async ({ bench }) => {
  const recipient = fromB64(vectors.recipients[0]!.public_b64);
  const info = new Uint8Array([105]); // any info: the seal only has to run
  const plaintext = new Uint8Array(4 * 1024).buffer;
  // Wasm functions compile on their first call in V8, so a load alone misses that cost.
  const cold = bench("wasm cold start (load + first seal)", async () => {
    const start = performance.now();
    await sealToTenant(recipient, info, plaintext);
    return { overriddenDuration: performance.now() - start };
  });
  await cold.run({ iterations: 1, time: 0, warmup: false });
});

test("encryptPayload", async ({ bench }) => {
  const key = await generateFileKey();
  const aad = chunkAad("timing-tenant", "timing-object", 0);
  for (const [label, size] of [
    ["4KiB", 4 * 1024],
    ["4MiB", CHUNK_SIZE_BYTES],
  ] as const) {
    const plaintext = new Uint8Array(size);
    // getRandomValues fills at most 64 KiB; AES-GCM's speed does not depend on the data.
    crypto.getRandomValues(plaintext.subarray(0, Math.min(size, 65536)));
    await bench(`encryptPayload ${label}`, batch(() => encryptPayload(key, aad, plaintext.buffer))).run();
  }
});

// The crypto worker's whole open of a sealed research result (ADR 0010), on
// the shared vector: recompute the result `info`, check both signatures
// (Ed25519 and ML-DSA-65) in the enclave-check module, decrypt the device
// seed under its non-extractable key, open the HPK2 frame and parse the
// payload. The modules are loaded and warm; their load is not timed.
test("open research result", async ({ bench }) => {
  const { request, recipient, enclave } = results;
  const tid = request.researcher_tenant;
  const publicKeyRaw = fromB64url(recipient.public_b64url);
  const seedKey = await generateSeedKey();
  const sent: SentQuery = {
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
      identity: { iss: "bench", sub: "bench", tid },
      tenantId: tid,
      kek: await generateMasterKey(),
      hpke: {
        seedKey,
        publicKeyRaw,
        sealedPrivateKey: await encryptPayload(
          seedKey,
          await privateKeyAad(tid, publicKeyRaw),
          fromB64url(recipient.private_b64url_test_only),
        ),
      },
      createdAtIso: "2026-12-06T00:00:00.000Z",
    },
  };
  const response = results.results[0]!.response as unknown as SealedQueryResponse;
  const deps = { verify: verifyResultSignature, info: envelopeInfo, open: openWithDeviceKey };
  // Load both modules first, and fail here rather than time a refusal.
  await openSealedResult(sent, response, deps);
  await bench("open research result (verify + open)", batch(() => openSealedResult(sent, response, deps))).run();
});
