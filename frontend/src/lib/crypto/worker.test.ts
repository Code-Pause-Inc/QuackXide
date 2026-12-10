// Drives the crypto worker through its message protocol: session delivery,
// refresh, malformed tokens and the missing-token refusal in http mode.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resolveAttestationTrust } from "../../config/attestation";
import { resolveBrand } from "../../config/brand";
import type { AttestationDeps } from "./attestation";
import type { WorkerResponse } from "./protocol";

const stored = vi.hoisted(() => ({
  /** Whether the stored keys already hold an HPKE key. */
  hasHpke: false,
  /** Public key length of the stored HPKE key: 1216 is HPK2, 32 is HPK1. */
  hpkeBytes: 1216,
  /** Whether the envelope module loads, so a new HPKE key can be made. */
  moduleLoads: false,
  enrollStatus: 204,
}));

const hpkeKey = vi.hoisted(() => (fill: number, bytes = 1216) => ({
  seedKey: {} as CryptoKey,
  publicKeyRaw: new Uint8Array(bytes).fill(fill).buffer,
  sealedPrivateKey: { iv: new ArrayBuffer(12), data: new ArrayBuffer(48) },
}));

vi.mock("./keystore", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./keystore")>();
  return {
    ...actual,
    loadDeviceKeys: vi.fn(async (identity: { iss: string; sub: string; tid: string }) => ({
      identity,
      tenantId: identity.tid,
      kek: { stand_in: "kek" } as unknown as CryptoKey,
      hpke: stored.hasHpke ? hpkeKey(1, stored.hpkeBytes) : null,
      createdAtIso: "2026-01-01T00:00:00.000Z",
    })),
    saveDeviceKeys: vi.fn(),
  };
});

vi.mock("./devicekey", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./devicekey")>()),
  createDeviceHpkeKey: vi.fn(async () => {
    if (!stored.moduleLoads) throw new Error("envelope module unavailable");
    return hpkeKey(9);
  }),
}));

// The real upload runs; the spy shows which keys the worker handed it.
vi.mock("./datasetUpload", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./datasetUpload")>();
  return { ...actual, uploadDataset: vi.fn(actual.uploadDataset) };
});

// The envelope WebAssembly is a build artifact; sealing is not under test.
vi.mock("./envelope", () => ({
  loadEnvelopeModule: vi.fn(async () => undefined),
  sealResearchQuery: vi.fn(),
  envelopeInfo: {},
}));

// Stand-in drive layer: makes one vault request and reports the session
// claims the worker handed to the crypto core.
vi.mock("./drive", () => ({
  listFiles: vi.fn(async (ctx: { vault: { listManifests(): Promise<unknown> }; session: unknown }) => {
    await ctx.vault.listManifests();
    return ctx.session;
  }),
  uploadFile: vi.fn(),
  downloadFile: vi.fn(),
  removeFile: vi.fn(),
}));

// Sending and opening are under test in researchQuery.test.ts and
// researchResult.test.ts; here only what the worker keeps and hands out is.
vi.mock("./researchQuery", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./researchQuery")>();
  return { ...actual, sendSealedQuery: vi.fn(actual.sendSealedQuery) };
});
vi.mock("./researchResult", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./researchResult")>()),
  openSealedResult: vi.fn(),
}));
vi.mock("./enclaveCheck", () => ({ verifyResultSignature: vi.fn() }));

// The cache is under test in attestation.test.ts; here only the wiring is.
const { cache, EnclaveCacheCtor } = vi.hoisted(() => {
  const cache = { current: vi.fn(), invalidate: vi.fn(), clear: vi.fn() };
  return {
    cache,
    EnclaveCacheCtor: vi.fn(function () {
      return cache;
    }),
  };
});
vi.mock("./attestation", () => ({ EnclaveCache: EnclaveCacheCtor }));

function b64url(value: unknown): string {
  return btoa(JSON.stringify(value)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function jwt(sub: string, tid = "tenant-1"): string {
  return `${b64url({ alg: "HS256" })}.${b64url({ iss: "quackxide-dev", sub, tid })}.sig`;
}

let handler: ((ev: MessageEvent) => void) | null = null;
let responses: WorkerResponse[] = [];
let authHeaders: (string | null)[] = [];
let enrolled: string[] = [];
let nextId = 1;

async function send(msg: Record<string, unknown>): Promise<WorkerResponse> {
  const id = nextId++;
  handler?.(new MessageEvent("message", { data: { ...msg, id } }));
  await vi.waitFor(() => {
    if (!responses.some((r) => r.id === id && r.type !== "progress")) throw new Error("pending");
  });
  return responses.find((r) => r.id === id && r.type !== "progress") as WorkerResponse;
}

beforeEach(async () => {
  vi.resetModules();
  stored.hasHpke = false;
  stored.hpkeBytes = 1216;
  stored.moduleLoads = false;
  stored.enrollStatus = 204;
  responses = [];
  authHeaders = [];
  enrolled = [];
  cache.current.mockReset();
  cache.invalidate.mockReset();
  cache.clear.mockReset();
  EnclaveCacheCtor.mockClear();
  vi.stubEnv("VITE_VAULT_MODE", "http");
  vi.stubGlobal("addEventListener", (_type: string, cb: (ev: MessageEvent) => void) => {
    handler = cb;
  });
  vi.stubGlobal("postMessage", (msg: WorkerResponse) => responses.push(msg));
  vi.stubGlobal("location", { origin: "http://localhost:5173" });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith("/enrollment") && init?.method === "PUT") {
        enrolled.push(JSON.parse(String(init.body)).hpke_public_key_b64);
        return new Response(null, { status: stored.enrollStatus });
      }
      authHeaders.push(new Headers(init?.headers).get("Authorization"));
      return new Response("[]", { status: 200, headers: { "Content-Type": "application/json" } });
    }),
  );
  await import("./worker");
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  handler = null;
});

describe("crypto worker session", () => {
  it("delivers a token and exposes its claims to the crypto core", async () => {
    expect(await send({ op: "session", token: jwt("user-1") })).toMatchObject({ type: "result" });
    const listed = await send({ op: "list" });
    expect(listed).toEqual({
      id: listed.id,
      type: "result",
      result: { iss: "quackxide-dev", sub: "user-1", tid: "tenant-1" },
    });
    expect(authHeaders).toEqual([`Bearer ${jwt("user-1")}`]);
  });

  it("uses a refreshed token without a restart", async () => {
    await send({ op: "session", token: jwt("user-1") });
    await send({ op: "list" });
    await send({ op: "session", token: jwt("user-2") });
    const listed = await send({ op: "list" });
    expect(listed).toMatchObject({ type: "result", result: { sub: "user-2" } });
    expect(authHeaders).toEqual([`Bearer ${jwt("user-1")}`, `Bearer ${jwt("user-2")}`]);
  });

  it("refuses a malformed token and exposes no claims", async () => {
    await send({ op: "session", token: jwt("user-1") });
    expect(await send({ op: "session", token: "not.a-jwt" })).toMatchObject({
      type: "error",
      message: "malformed session token",
    });
    // The earlier session is cleared, not kept.
    expect(await send({ op: "list" })).toMatchObject({ type: "error", message: "no session token" });
    expect(authHeaders).toEqual([]);
  });

  it("never relays a response it could not parse", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(new Response("secret-row,42", { status: 200 }));
    await send({ op: "session", token: jwt("user-1") });
    const listed = await send({ op: "list" });
    expect(listed).toMatchObject({ type: "error", message: "the service's answer could not be read" });
    expect(JSON.stringify(listed)).not.toContain("secret-row");
  });

  it("refuses vault calls in http mode without a token", async () => {
    expect(await send({ op: "list" })).toMatchObject({ type: "error", message: "no session token" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("never echoes the token in a response", async () => {
    const token = jwt("user-1");
    await send({ op: "session", token });
    await send({ op: "session", token: "bad" });
    await send({ op: "list" });
    expect(JSON.stringify(responses)).not.toContain(token);
  });
});

describe("crypto worker keys and enrollment", () => {
  it("binds the keys and tenant id to the session identity", async () => {
    await send({ op: "session", token: jwt("user-1", "tenant-9") });
    const init = await send({ op: "setupKeys" });
    expect(init).toMatchObject({
      type: "result",
      result: {
        tenantId: "tenant-9",
        identityKey: JSON.stringify(["quackxide-dev", "user-1", "tenant-9"]),
      },
    });
  });

  it("has no keys without a session in http mode", async () => {
    expect(await send({ op: "setupKeys" })).toMatchObject({ type: "error", message: "no session token" });
  });

  it("reports an enrolled key, and a refused one from another device", async () => {
    stored.hasHpke = true;
    await send({ op: "session", token: jwt("user-1") });
    expect(await send({ op: "setupKeys" })).toMatchObject({ result: { enrollment: "enrolled" } });

    stored.enrollStatus = 409;
    expect(await send({ op: "setupKeys" })).toMatchObject({ result: { enrollment: "refused" } });
  });

  it("adds an HPKE key later without replacing the master key", async () => {
    const keystore = await import("./keystore");
    await send({ op: "session", token: jwt("user-1") });
    expect(await send({ op: "setupKeys" })).toMatchObject({ result: { enrollment: "unavailable" } });
    expect(keystore.saveDeviceKeys).not.toHaveBeenCalled();

    // The envelope module now loads; a new worker starts.
    stored.moduleLoads = true;
    vi.resetModules();
    await import("./worker");
    const ks = await import("./keystore");
    await send({ op: "session", token: jwt("user-1") });
    expect(await send({ op: "setupKeys" })).toMatchObject({ result: { enrollment: "enrolled" } });
    expect(ks.saveDeviceKeys).toHaveBeenCalledWith(
      expect.objectContaining({
        kek: { stand_in: "kek" },
        hpke: expect.objectContaining({ publicKeyRaw: expect.any(ArrayBuffer) }),
      }),
    );
  });

  it("replaces a stored HPK1 key with an HPK2 key and enrolls it", async () => {
    stored.hasHpke = true;
    stored.hpkeBytes = 32;
    stored.moduleLoads = true;
    const keystore = await import("./keystore");
    await send({ op: "session", token: jwt("user-1") });
    const init = await send({ op: "setupKeys" });
    const saved = vi.mocked(keystore.saveDeviceKeys).mock.calls.at(-1)?.[0];
    expect(saved?.hpke?.publicKeyRaw.byteLength).toBe(1216);
    expect(init).toMatchObject({ result: { hpkeKeyAvailable: true, enrollment: "enrolled" } });
    const b64 = (init as { result: { hpkePublicKeyB64: string } }).result.hpkePublicKeyB64;
    expect(atob(b64)).toHaveLength(1216);
    expect(enrolled).toEqual([b64]);
  });

  it("replacing an HPK1 key keeps the master key and the record's identity", async () => {
    stored.hasHpke = true;
    stored.hpkeBytes = 32;
    stored.moduleLoads = true;
    const keystore = await import("./keystore");
    await send({ op: "session", token: jwt("user-1") });
    await send({ op: "setupKeys" });
    expect(keystore.saveDeviceKeys).toHaveBeenCalledWith({
      identity: { iss: "quackxide-dev", sub: "user-1", tid: "tenant-1" },
      tenantId: "tenant-1",
      kek: { stand_in: "kek" },
      hpke: expect.objectContaining({ publicKeyRaw: expect.any(ArrayBuffer) }),
      createdAtIso: "2026-01-01T00:00:00.000Z",
    });
  });

  it("keeps the stored HPK1 record when no HPK2 key can be made", async () => {
    stored.hasHpke = true;
    stored.hpkeBytes = 32;
    const keystore = await import("./keystore");
    await send({ op: "session", token: jwt("user-1") });
    expect(await send({ op: "setupKeys" })).toMatchObject({
      result: { hpkeKeyAvailable: false, hpkePublicKeyB64: null, enrollment: "unavailable" },
    });
    expect(keystore.saveDeviceKeys).not.toHaveBeenCalled();
    expect(enrolled).toEqual([]);
  });
});

describe("crypto worker dataset uploads", () => {
  const upload = {
    op: "uploadDataset",
    file: new File(["PAR1"], "cohort.parquet"),
    dataset: "upload_cohorts",
    schema: [{ name: "n", type: "int64" }],
    rowCap: 1,
    currentVersion: null,
    maxBytes: 1024,
  };

  it("refuses an upload without a session, before any request", async () => {
    expect(await send(upload)).toMatchObject({ type: "error", message: "no session token" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("refuses an upload on a device without a data key, and creates none", async () => {
    const { saveDeviceKeys } = await import("./keystore");
    const { createDeviceHpkeKey } = await import("./devicekey");
    await send({ op: "session", token: jwt("user-1", "6f2c8a2e-1111-4222-8333-444455556666") });
    const response = await send(upload);
    expect(response).toMatchObject({ type: "error" });
    expect((response as { message: string }).message).toMatch(/no data key/);
    expect(createDeviceHpkeKey).not.toHaveBeenCalled();
    expect(saveDeviceKeys).not.toHaveBeenCalled();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("refuses an upload on a device with no key record, and creates none", async () => {
    const { loadDeviceKeys, saveDeviceKeys } = await import("./keystore");
    const { createDeviceHpkeKey } = await import("./devicekey");
    vi.mocked(loadDeviceKeys).mockResolvedValueOnce(null);
    await send({ op: "session", token: jwt("user-1", "6f2c8a2e-1111-4222-8333-444455556666") });
    const response = await send(upload);
    expect(response).toMatchObject({ type: "error" });
    expect((response as { message: string }).message).toMatch(/no data key/);
    expect(createDeviceHpkeKey).not.toHaveBeenCalled();
    expect(saveDeviceKeys).not.toHaveBeenCalled();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("hands an upload no key when the stored key is HPK1, and creates none", async () => {
    stored.hasHpke = true;
    stored.hpkeBytes = 32;
    const { uploadDataset } = await import("./datasetUpload");
    const { saveDeviceKeys } = await import("./keystore");
    const { createDeviceHpkeKey } = await import("./devicekey");
    await send({ op: "session", token: jwt("user-1", "6f2c8a2e-1111-4222-8333-444455556666") });
    const response = await send(upload);
    expect(response).toMatchObject({ type: "error" });
    expect((response as { message: string }).message).toMatch(/no data key/);
    expect(vi.mocked(uploadDataset).mock.calls[0]?.[0].keys?.hpke).toBeNull();
    expect(createDeviceHpkeKey).not.toHaveBeenCalled();
    expect(saveDeviceKeys).not.toHaveBeenCalled();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("ignores a malformed upload request", async () => {
    const id = nextId++;
    handler?.(new MessageEvent("message", { data: { ...upload, id, dataset: "health" } }));
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(responses.some((r) => r.id === id)).toBe(false);
  });
});

describe("crypto worker enclave operations", () => {
  it("answers the key id and expiry and never the keys", async () => {
    cache.current.mockResolvedValue({
      keyId: "k1",
      expiresAt: 1_800_000_000,
      requestKey: { suite: "s", publicKey: "pk" },
      signingKeys: { ed25519: "a", mlDsa65: "b" },
    });
    const res = await send({ op: "verifyEnclave" });
    expect(res).toEqual({
      id: res.id,
      type: "result",
      result: { keyId: "k1", expiresAtIso: "2027-01-15T08:00:00.000Z" },
    });
    expect(JSON.stringify(res)).not.toContain("requestKey");
  });

  it("reports a failed check with its message", async () => {
    cache.current.mockRejectedValue(new Error("attestation signature invalid"));
    expect(await send({ op: "verifyEnclave" })).toMatchObject({
      type: "error",
      message: "attestation signature invalid",
    });
  });

  it("refuses a research query without a session and sends nothing", async () => {
    const res = await send({
      op: "researchQuery",
      grantId: "grant-1",
      steward: "6f2c8a2e-1111-4222-8333-444455556666",
      connector: "upload-cohort",
      sql: "SELECT 1",
    });
    expect(res).toMatchObject({ type: "error", message: "not signed in" });
    expect(fetch).not.toHaveBeenCalled();
    expect(cache.current).not.toHaveBeenCalled();
  });

  it("invalidates the cache on request", async () => {
    expect(await send({ op: "invalidateEnclave" })).toMatchObject({ type: "result" });
    expect(cache.invalidate).toHaveBeenCalledTimes(1);
  });

  it("clears the cache when the tenant changes, not otherwise", async () => {
    await send({ op: "session", token: jwt("user-1", "tenant-1") });
    expect(cache.clear).toHaveBeenCalledTimes(1);
    cache.clear.mockClear();
    await send({ op: "session", token: jwt("user-1", "tenant-1") });
    expect(cache.clear).not.toHaveBeenCalled();
    await send({ op: "session", token: jwt("user-1", "tenant-2") });
    expect(cache.clear).toHaveBeenCalledTimes(1);
  });

  it("clears the cache on a malformed token", async () => {
    await send({ op: "session", token: jwt("user-1") });
    cache.clear.mockClear();
    await send({ op: "session", token: "not.a-jwt" });
    expect(cache.clear).toHaveBeenCalledTimes(1);
  });
});

describe("crypto worker research results", () => {
  const FIELDS = {
    grantId: "grant-1",
    steward: "6f2c8a2e-1111-4222-8333-444455556666",
    connector: "upload-cohort",
    sql: "SELECT condition, COUNT(*) AS n FROM t GROUP BY condition",
  };
  const NONCE = new Uint8Array(32).fill(0x42);
  const SEALED = {
    version: 1,
    key_id: "k1",
    sealed_result: "c2VhbGVkLXJlc3VsdC1ieXRlcw",
    signature: { ed25519: "ZWQtc2lnbmF0dXJl", ml_dsa_65: "bWwtZHNhLXNpZ25hdHVyZQ" },
  };
  const ENCLAVE = {
    keyId: "k1",
    expiresAt: 1_800_000_000,
    requestKey: { suite: "HPK2", publicKey: "cmVxdWVzdC1rZXk" },
    signingKeys: { ed25519: "c2lnbmluZy1lZA", mlDsa65: "c2lnbmluZy1tbA" },
  };
  const VIEW = {
    rows: [{ condition: "flu", n: 23 }],
    row_count: 1,
    suppressed_rows: 0,
    min_cohort: 11,
    budget_remaining: 9,
    tee_platform: "simulated",
  };

  async function sealedQuery(): Promise<string> {
    const { sendSealedQuery } = await import("./researchQuery");
    vi.mocked(sendSealedQuery).mockResolvedValueOnce({
      sealed: SEALED,
      requestNonce: btoa(String.fromCharCode(...NONCE)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
      enclave: ENCLAVE,
    });
    const res = await send({ op: "researchQuery", ...FIELDS });
    const resultId = (res as { result: { sealed: { resultId: string } } }).result.sealed.resultId;
    return resultId;
  }

  beforeEach(async () => {
    stored.hasHpke = true;
    await send({ op: "session", token: jwt("researcher", "tenant-r") });
  });

  it("hands the page a handle, never the sealed result, nonce or enclave keys", async () => {
    const { sendSealedQuery } = await import("./researchQuery");
    vi.mocked(sendSealedQuery).mockResolvedValueOnce({ sealed: SEALED, requestNonce: "QkJC", enclave: ENCLAVE });
    const res = await send({ op: "researchQuery", ...FIELDS });
    expect(res).toMatchObject({ type: "result", result: { sealed: { resultId: expect.any(String) } } });
    const text = JSON.stringify(res);
    for (const secret of [SEALED.sealed_result, SEALED.signature.ml_dsa_65, ENCLAVE.signingKeys.ed25519, "QkJC"]) {
      expect(text).not.toContain(secret);
    }
  });

  it("passes the API's refusal through", async () => {
    const { sendSealedQuery } = await import("./researchQuery");
    const refused = { refused: { status: 403, code: "grant_refused", reason: null, message: "no" }, maybeCharged: false };
    vi.mocked(sendSealedQuery).mockResolvedValueOnce(refused);
    expect(await send({ op: "researchQuery", ...FIELDS })).toMatchObject({ type: "result", result: refused });
  });

  it("opens a result against the request it sent, once", async () => {
    const { openSealedResult } = await import("./researchResult");
    vi.mocked(openSealedResult).mockResolvedValueOnce(VIEW);
    const resultId = await sealedQuery();
    expect(await send({ op: "openResearchResult", resultId })).toMatchObject({
      type: "result",
      result: { result: VIEW },
    });
    const [sent, response] = vi.mocked(openSealedResult).mock.calls[0]!;
    expect(sent).toMatchObject({ tid: "tenant-r", grantId: FIELDS.grantId, sql: FIELDS.sql, enclave: ENCLAVE });
    expect([...sent.requestNonce]).toEqual([...NONCE]);
    expect(sent.keys.identity.tid).toBe("tenant-r");
    expect(response).toEqual(SEALED);
    // A second attempt finds nothing: a result is offered for opening once.
    expect(await send({ op: "openResearchResult", resultId })).toMatchObject({
      type: "error",
      message: "no sealed result is waiting under this handle",
    });
  });

  it("reports a refused result as discarded, with its step", async () => {
    const { openSealedResult, SealedResultRefusal } = await import("./researchResult");
    vi.mocked(openSealedResult).mockRejectedValueOnce(new SealedResultRefusal("signature"));
    const resultId = await sealedQuery();
    expect(await send({ op: "openResearchResult", resultId })).toMatchObject({
      type: "result",
      result: { discarded: { step: "signature", message: expect.stringMatching(/signature/) } },
    });
    expect(await send({ op: "openResearchResult", resultId })).toMatchObject({ type: "error" });
  });

  it("drops waiting results when the tenant changes", async () => {
    const { openSealedResult } = await import("./researchResult");
    const resultId = await sealedQuery();
    await send({ op: "session", token: jwt("researcher", "tenant-other") });
    expect(await send({ op: "openResearchResult", resultId })).toMatchObject({ type: "error" });
    expect(openSealedResult).not.toHaveBeenCalled();
  });

  it("keeps waiting results across a refreshed token for the same tenant", async () => {
    const { openSealedResult } = await import("./researchResult");
    vi.mocked(openSealedResult).mockResolvedValueOnce(VIEW);
    const resultId = await sealedQuery();
    await send({ op: "session", token: jwt("researcher-refreshed", "tenant-r") });
    expect(await send({ op: "openResearchResult", resultId })).toMatchObject({ result: { result: VIEW } });
  });

  it("ignores an open request whose handle is not one it issues", async () => {
    handler?.(new MessageEvent("message", { data: { id: 999, op: "openResearchResult", resultId: "../x" } }));
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(responses.some((r) => r.id === 999)).toBe(false);
  });
});

describe("crypto worker enclave deps", () => {
  const releaseEnv = {
    VITE_ATTESTATION_ISSUER: "https://issuer.example",
    VITE_ATTESTATION_JWKS_URL: "https://issuer.example/jwks",
    VITE_ATTESTATION_IMAGE_DIGESTS: "sha256:aa,sha256:bb",
  };

  function deps(): AttestationDeps | null {
    const factory = (EnclaveCacheCtor.mock.calls as unknown[][])[0]?.[0] as (() => AttestationDeps | null) | undefined;
    if (!factory) throw new Error("EnclaveCache was not constructed");
    return factory();
  }

  it("fetches without the session token or credentials, and passes the call through", async () => {
    await send({ op: "session", token: jwt("user-1") });
    const init = { method: "GET", headers: { Accept: "application/json" } };
    await deps()?.fetch("https://api.example/attestation", init);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith("https://api.example/attestation", init);
    const sent = vi.mocked(fetch).mock.calls[0]?.[1];
    expect(new Headers(sent?.headers).get("Authorization")).toBeNull();
    expect(sent?.credentials).not.toBe("include");
    expect(authHeaders).toEqual([null]);
  });

  it("uses the brand's API base URL and the clock", () => {
    const d = deps();
    expect(d?.apiBaseUrl).toBe(resolveBrand(import.meta.env).apiBaseUrl);
    expect(d?.now).toBe(Date.now);
  });

  it("resolves the simulator trust in a dev build", () => {
    vi.stubEnv("MODE", "development");
    expect(deps()?.trust).toEqual(resolveAttestationTrust({}, "development"));
    expect(deps()?.trust.release).toBe(false);
  });

  it("resolves the configured trust in a release build", () => {
    vi.stubEnv("MODE", "release");
    for (const [key, value] of Object.entries(releaseEnv)) vi.stubEnv(key, value);
    expect(deps()?.trust).toEqual({
      issuer: "https://issuer.example",
      jwksUrl: "https://issuer.example/jwks",
      imageDigests: ["sha256:aa", "sha256:bb"],
      release: true,
    });
  });

  it("is not configured in a release build without attestation variables", () => {
    vi.stubEnv("MODE", "release");
    for (const key of Object.keys(releaseEnv)) vi.stubEnv(key, "");
    expect(deps()).toBeNull();
  });
});
