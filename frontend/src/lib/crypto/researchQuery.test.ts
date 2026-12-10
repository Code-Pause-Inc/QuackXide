// The crypto worker's sealed research query (ADR 0010 "Sealed request"),
// against the shared attestation vectors with the real wasm modules: the
// enclave is verified, then the query is sealed and sent. A stub fetch
// serves the attestation and scripts the query route's answers.

import { beforeAll, describe, expect, it } from "vitest";
import fixture from "../../../../fixtures/attestation/bundles.json";
import plaintextFixture from "../../../../fixtures/research/sealed-query-plaintext.json";
import { API, refusalTrust, refusals, stub, trust, type StubOptions } from "../../test/attestationStub";
import { fromB64url } from "../encoding";
import { EnclaveCache } from "./attestation";
import { loadEnclaveCheckModule } from "./enclaveCheck";
import { loadEnvelopeModule, sealResearchQuery } from "./envelope";
import type { DeviceKeys } from "./keystore";
import {
  type ResearchQueryContext,
  type ResearchQueryFields,
  researchRequestPlaintext,
  sendSealedQuery,
} from "./researchQuery";
import enclaveCheckWasmInline from "./wasm/enclave_check_bg.wasm?url&inline";
import envelopeWasmInline from "./wasm/envelope_bg.wasm?url&inline";

const { bound } = fixture.bundles;
const QUERY_URL = `${API}/api/v1/research/query`;
const SESSION = {
  token: "session-token",
  claims: { iss: "https://issuer.test", sub: "researcher", tid: "11111111-2222-4333-8444-555555555555" },
};
const keysOf = (bytes: number) =>
  ({ hpke: { publicKeyRaw: new Uint8Array(bytes).fill(9).buffer } }) as unknown as DeviceKeys;
const KEYS = keysOf(1216);
const FIELDS: ResearchQueryFields = {
  grantId: "grant-1",
  steward: "6f2c8a2e-1111-4222-8333-444455556666",
  connector: "upload-cohort",
  sql: "SELECT condition, COUNT(*) AS n FROM t GROUP BY condition",
};
const SEALED = {
  version: 1,
  key_id: bound.bundle.key_id,
  sealed_result: "c2VhbGVk",
  signature: { ed25519: "ZWQ", ml_dsa_65: "bWw" },
};

type Answer = () => Response | Error;
const json = (status: number, body: unknown): Answer => () =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const ok = json(200, SEALED);
const reattest = json(409, { error: "re-attest", code: "reattest" });
const offline: Answer = () => new TypeError("offline");
const unavailable = json(503, { error: "unavailable", code: "storage_unavailable" });

interface Post {
  body: string;
  headers: Headers;
}

async function harness(answers: Answer[], options: StubOptions = {}, refusal?: string) {
  const s = await stub(options);
  const posts: Post[] = [];
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url !== QUERY_URL) return s.fetch(input, init);
    s.calls.push({ url, init });
    posts.push({ body: String(init?.body), headers: new Headers(init?.headers) });
    const answer = answers.shift()?.() ?? new Response("", { status: 500 });
    if (answer instanceof Error) throw answer;
    return answer;
  }) as typeof fetch;
  const enclave = new EnclaveCache(() => ({
    apiBaseUrl: API,
    trust: refusal ? refusalTrust(refusal) : trust,
    fetch: fetchFn,
    now: Date.now,
  }));
  const sealTenants: string[] = [];
  const sealPlaintexts: string[] = [];
  const ctx: ResearchQueryContext = {
    keys: KEYS,
    session: SESSION,
    apiBaseUrl: API,
    enclave,
    fetch: fetchFn,
    seal: (key, tenant, grantId, plaintext) => {
      sealTenants.push(tenant);
      sealPlaintexts.push(new TextDecoder().decode(plaintext));
      return sealResearchQuery(key, tenant, grantId, plaintext);
    },
  };
  const attestations = () => s.calls.filter((c) => c.url.startsWith(`${API}/api/v1/attestation?`)).length;
  return { ctx, calls: s.calls, posts, sealTenants, sealPlaintexts, attestations };
}

const bodyOf = (post: Post) => JSON.parse(post.body) as Record<string, unknown>;
const magicOf = (post: Post) =>
  new TextDecoder().decode(new Uint8Array(fromB64url(bodyOf(post).envelope as string)).slice(0, 4));

beforeAll(async () => {
  await loadEnclaveCheckModule(enclaveCheckWasmInline);
  await loadEnvelopeModule(envelopeWasmInline);
});

describe("sendSealedQuery", () => {
  it("seals_and_sends_after_verifying", async () => {
    const h = await harness([ok]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.attestations()).toBe(1);
    expect(h.posts).toHaveLength(1);
    const post = h.posts[0]!;
    expect(Object.keys(bodyOf(post)).sort()).toEqual(["envelope", "grant_id", "key_id", "version"]);
    expect(bodyOf(post)).toMatchObject({ version: 1, key_id: bound.bundle.key_id, grant_id: FIELDS.grantId });
    expect(magicOf(post)).toBe("HPK2");
    expect(post.headers.get("Authorization")).toBe(`Bearer ${SESSION.token}`);
    expect(post.headers.get("Content-Type")).toBe("application/json");
    expect(outcome).toEqual({
      sealed: SEALED,
      requestNonce: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      enclave: expect.objectContaining({ keyId: bound.bundle.key_id }),
    });
  });

  it("seals_under_the_session_tenant", async () => {
    const h = await harness([ok]);
    await sendSealedQuery(h.ctx, FIELDS);
    expect(h.sealTenants).toEqual([SESSION.claims.tid]);
  });

  it("names_the_recipient_key_hpk2", async () => {
    const h = await harness([ok]);
    await sendSealedQuery(h.ctx, FIELDS);
    const sent = JSON.parse(h.sealPlaintexts[0]!) as { recipient_key: { suite: string } };
    expect(sent.recipient_key.suite).toBe("HPK2");
  });

  it.each([32, 33])("refuses_a_%i_byte_device_key_as_no_data_key", async (bytes) => {
    // A stored HPK1 (X25519) key, or any other non-HPK2 key: the result must
    // never be sealed to it.
    const h = await harness([ok]);
    await expect(sendSealedQuery({ ...h.ctx, keys: keysOf(bytes) }, FIELDS)).rejects.toThrow("no data key");
    expect(h.calls).toHaveLength(0);
  });

  it("builds_the_fixture_plaintext", () => {
    const { inputs, plaintext } = plaintextFixture;
    const built = researchRequestPlaintext(
      { grantId: "unused", steward: inputs.steward, connector: inputs.connector, sql: inputs.sql },
      new Uint8Array(fromB64url(inputs.request_nonce_b64)),
      { suite: inputs.recipient_suite, publicKeyRaw: fromB64url(inputs.recipient_public_key_b64) },
    );
    expect(built).toBe(plaintext);
  });

  it.each(refusals)("sends nothing after %s", async (name, options, prefix) => {
    const resolved = typeof options === "function" ? await options() : options;
    const h = await harness([ok], resolved, name);
    const err = await sendSealedQuery(h.ctx, FIELDS).then(
      () => null,
      (e: unknown) => e,
    );
    const message = String(err instanceof Error ? err.message : err);
    expect(message.startsWith(prefix), message).toBe(true);
    expect(h.posts).toHaveLength(0);
    expect(h.calls.some((c) => new Headers(c.init?.headers).has("Authorization"))).toBe(false);
  });

  it("refuses_without_a_session", async () => {
    const h = await harness([ok]);
    await expect(sendSealedQuery({ ...h.ctx, session: null }, FIELDS)).rejects.toThrow("not signed in");
    expect(h.calls).toHaveLength(0);
  });

  it("refuses_without_a_data_key", async () => {
    const h = await harness([ok]);
    const noKey = { hpke: null } as unknown as DeviceKeys;
    await expect(sendSealedQuery({ ...h.ctx, keys: noKey }, FIELDS)).rejects.toThrow("no data key");
    await expect(sendSealedQuery({ ...h.ctx, keys: null }, FIELDS)).rejects.toThrow("no data key");
    expect(h.calls).toHaveLength(0);
  });

  it("refuses_multibyte_sql_over_the_byte_limit", async () => {
    const h = await harness([ok]);
    // 33,000 characters, 66,000 UTF-8 bytes: over the 64 KiB plaintext limit.
    await expect(sendSealedQuery(h.ctx, { ...FIELDS, sql: "é".repeat(33_000) })).rejects.toThrow("too long");
    expect(h.calls).toHaveLength(0);
  });

  it("reattest_then_ok", async () => {
    const h = await harness([reattest, ok]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.attestations()).toBe(2);
    expect(h.posts).toHaveLength(2);
    expect(bodyOf(h.posts[0]!).envelope).not.toBe(bodyOf(h.posts[1]!).envelope);
    expect(outcome).toMatchObject({ sealed: SEALED });
  });

  it("reattest_twice_is_a_refusal", async () => {
    const h = await harness([reattest, reattest, ok]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.posts).toHaveLength(2);
    expect(outcome).toEqual({
      refused: { status: 409, code: "reattest", reason: null, message: "re-attest" },
      maybeCharged: false,
    });
  });

  it.each([
    ["network failure", offline],
    ["503", unavailable],
  ])("%s resends the same body", async (_name, lost) => {
    const h = await harness([lost, ok]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.posts).toHaveLength(2);
    expect(h.posts[1]!.body).toBe(h.posts[0]!.body);
    expect(h.attestations()).toBe(1);
    expect(outcome).toMatchObject({ sealed: SEALED });
  });

  it.each([
    ["network failure", offline],
    ["503", unavailable],
  ])("a_reattest_to_a_resend_after_%s_is_maybe_charged", async (_name, lost) => {
    // The first send's outcome is unknown, so a fresh seal could be a second
    // charged query: the refusal is reported, not re-sealed.
    const h = await harness([lost, reattest, ok]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.posts).toHaveLength(2);
    expect(h.posts[1]!.body).toBe(h.posts[0]!.body);
    expect(h.attestations()).toBe(1);
    expect(outcome).toEqual({
      refused: { status: 409, code: "reattest", reason: null, message: "re-attest" },
      maybeCharged: true,
    });
  });

  it("two_lost_answers_say_maybe_charged", async () => {
    const dropped = await harness([offline, offline]);
    await expect(sendSealedQuery(dropped.ctx, FIELDS)).rejects.toThrow("may have been charged");
    expect(dropped.posts).toHaveLength(2);

    const failing = await harness([unavailable, unavailable]);
    const outcome = await sendSealedQuery(failing.ctx, FIELDS);
    expect(failing.posts).toHaveLength(2);
    expect(outcome).toEqual({
      refused: { status: 503, code: "storage_unavailable", reason: null, message: "unavailable" },
      maybeCharged: true,
    });
  });

  it("a_refusal_after_a_resend_says_maybe_charged", async () => {
    // The first send may have started the charged query: a 409 `query_running`
    // (or any refusal) to the resend must not read as "not charged".
    const running = json(409, { error: "still running", code: "query_running" });
    const h = await harness([offline, running]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.posts).toHaveLength(2);
    expect(outcome).toEqual({
      refused: { status: 409, code: "query_running", reason: null, message: "still running" },
      maybeCharged: true,
    });
  });

  it("other_statuses_are_refusals", async () => {
    const h = await harness([json(429, { error: "budget", code: "budget_exhausted" })]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.posts).toHaveLength(1);
    expect(outcome).toEqual({
      refused: { status: 429, code: "budget_exhausted", reason: null, message: "budget" },
      maybeCharged: false,
    });
  });

  it("401_is_a_refusal_without_retry", async () => {
    const h = await harness([json(401, { error: "not authenticated", code: "unauthorized" }), ok]);
    const outcome = await sendSealedQuery(h.ctx, FIELDS);
    expect(h.posts).toHaveLength(1);
    expect(outcome).toMatchObject({ refused: { status: 401, code: "unauthorized" }, maybeCharged: false });
  });

  it("rejects_a_malformed_200", async () => {
    for (const body of ["<html>502</html>", "{}", JSON.stringify({ ...SEALED, signature: {} })]) {
      const h = await harness([() => new Response(body, { status: 200 })]);
      await expect(sendSealedQuery(h.ctx, FIELDS)).rejects.toThrow("malformed sealed response");
    }
  });

  it("refuses_a_200_from_another_key_set", async () => {
    const h = await harness([json(200, { ...SEALED, key_id: "another-key-set" })]);
    await expect(sendSealedQuery(h.ctx, FIELDS)).rejects.toThrow("another enclave key set");
    expect(h.posts).toHaveLength(1);
  });

  it("uses_one_session_snapshot", async () => {
    const h = await harness([ok]);
    const pending = sendSealedQuery(h.ctx, FIELDS);
    const other = { ...SESSION.claims, tid: "99999999-2222-4333-8444-555555555555" };
    h.ctx.session = { token: "other-token", claims: other };
    await pending;
    expect(h.posts[0]!.headers.get("Authorization")).toBe(`Bearer ${SESSION.token}`);
    expect(h.sealTenants).toEqual([SESSION.claims.tid]);
  });

  it("concurrent_queries_share_one_attestation", async () => {
    const h = await harness([ok, ok]);
    const [a, b] = await Promise.all([sendSealedQuery(h.ctx, FIELDS), sendSealedQuery(h.ctx, FIELDS)]);
    expect(h.attestations()).toBe(1);
    expect(h.posts).toHaveLength(2);
    expect(bodyOf(h.posts[0]!).envelope).not.toBe(bodyOf(h.posts[1]!).envelope);
    expect((a as { requestNonce: string }).requestNonce).not.toBe((b as { requestNonce: string }).requestNonce);
  });

  it("two_queries_draw_different_nonces", async () => {
    const h = await harness([ok, ok]);
    const first = await sendSealedQuery(h.ctx, FIELDS);
    const second = await sendSealedQuery(h.ctx, FIELDS);
    expect((first as { requestNonce: string }).requestNonce).not.toBe(
      (second as { requestNonce: string }).requestNonce,
    );
  });
});
