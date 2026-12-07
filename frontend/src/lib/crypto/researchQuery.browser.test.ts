// The sealed research query in real browsers (vitest `browser` project): both
// wasm modules load by URL as in the app, tokens are minted with Web Crypto,
// and only `fetch` is stubbed. The node suite (researchQuery.test.ts) covers
// retries and refusals from the API; this checks the seal runs in each engine
// and that nothing is sent after a failed check.

import { describe, expect, it } from "vitest";
import fixture from "../../../../fixtures/attestation/bundles.json";
import { API, refusalTrust, refusals, stub, trust, type StubOptions } from "../../test/attestationStub";
import { fromB64url } from "../encoding";
import { EnclaveCache } from "./attestation";
import { sealResearchQuery } from "./envelope";
import type { DeviceKeys } from "./keystore";
import { sendSealedQuery } from "./researchQuery";

const QUERY_URL = `${API}/api/v1/research/query`;
const SEALED = {
  version: 1,
  key_id: fixture.bundles.bound.bundle.key_id,
  sealed_result: "c2VhbGVk",
  signature: { ed25519: "ZWQ", ml_dsa_65: "bWw" },
};
const FIELDS = {
  grantId: "grant-1",
  steward: "6f2c8a2e-1111-4222-8333-444455556666",
  connector: "upload-cohort",
  sql: "SELECT condition, COUNT(*) AS n FROM t GROUP BY condition",
};

async function harness(options: StubOptions = {}, refusal?: string) {
  const s = await stub(options);
  const posts: string[] = [];
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) !== QUERY_URL) return s.fetch(input, init);
    s.calls.push({ url: QUERY_URL, init });
    posts.push(String(init?.body));
    return new Response(JSON.stringify(SEALED));
  }) as typeof fetch;
  const ctx = {
    keys: { hpke: { publicKeyRaw: new Uint8Array(1216).fill(9).buffer } } as unknown as DeviceKeys,
    session: { token: "session-token", claims: { iss: "i", sub: "s", tid: "11111111-2222-4333-8444-555555555555" } },
    apiBaseUrl: API,
    enclave: new EnclaveCache(() => ({
      apiBaseUrl: API,
      trust: refusal ? refusalTrust(refusal) : trust,
      fetch: fetchFn,
      now: Date.now,
    })),
    fetch: fetchFn,
    seal: sealResearchQuery,
  };
  return { ctx, calls: s.calls, posts };
}

describe("sendSealedQuery in a browser", () => {
  it("seals_and_sends_in_a_browser", async () => {
    const h = await harness();
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.posts).toHaveLength(1);
    const envelope = (JSON.parse(h.posts[0]!) as { envelope: string }).envelope;
    const magic = new TextDecoder().decode(new Uint8Array(fromB64url(envelope)).slice(0, 4));
    expect(magic).toBe("HPK2");
    expect(outcome).toEqual({
      sealed: SEALED,
      requestNonce: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      enclave: expect.objectContaining({ keyId: SEALED.key_id }),
    });
  });

  it.each(refusals)("sends nothing after %s in a browser", async (name, options, prefix) => {
    const resolved = typeof options === "function" ? await options() : options;
    const h = await harness(resolved, name);
    const err = await sendSealedQuery(h.ctx, FIELDS).then(
      () => null,
      (e: unknown) => e,
    );
    const message = String(err instanceof Error ? err.message : err);
    expect(message.startsWith(prefix), message).toBe(true);
    expect(h.posts).toHaveLength(0);
    expect(h.calls.some((c) => new Headers(c.init?.headers).has("Authorization"))).toBe(false);
  });
});
