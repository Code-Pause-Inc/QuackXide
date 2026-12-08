// The crypto worker: the only context that holds key handles or plaintext
// file bytes. The UI thread talks to it through protocol.ts and can neither
// reach the key store nor observe key material.

import { resolveAttestationTrust } from "../../config/attestation";
import { resolveBrand } from "../../config/brand";
import { resolveVaultConfig } from "../../config/vault";
import { fromB64url, toB64 } from "../encoding";
import { errorMessage, UNREADABLE_ANSWER } from "../format";
import { EnrollmentRefusedError, HttpVault } from "../vault/httpVault";
import { LocalVault } from "../vault/localVault";
import type { VaultClient } from "../vault/types";
import { EnclaveCache } from "./attestation";
import { generateMasterKey, keyFingerprint } from "./core";
import { uploadDataset } from "./datasetUpload";
import { createDeviceHpkeKey, isHybridKey, openWithDeviceKey } from "./devicekey";
import { downloadFile, listFiles, removeFile, uploadFile, type DriveContext } from "./drive";
import { verifyResultSignature } from "./enclaveCheck";
import { envelopeInfo, sealResearchQuery } from "./envelope";
import {
  identityKey,
  LOCAL_IDENTITY,
  loadDeviceKeys,
  sameIdentity,
  saveDeviceKeys,
  type DeviceKeys,
  type KeyIdentity,
} from "./keystore";
import { decodeSessionClaims, parseWorkerRequest } from "./protocol";
import type {
  EnclaveStatus,
  KeySetupResult,
  OpenedResearchResult,
  ResearchQueryAnswer,
  SessionClaims,
  WorkerRequest,
  WorkerResponse,
} from "./protocol";
import { sendSealedQuery, type ResearchQueryContext, type ResearchQueryFields, type SealedQueryResponse } from "./researchQuery";
import { openSealedResult, SealedResultRefusal, type SentQuery } from "./researchResult";

type WorkerScope = {
  addEventListener(type: "message", cb: (ev: MessageEvent) => void): void;
  postMessage(msg: unknown): void;
  location: { origin: string };
};

const scope = globalThis as unknown as WorkerScope;

let deviceKeys: DeviceKeys | null = null;
let vaultInstance: VaultClient | null = null;

/** The session bearer token and its decoded claims, in memory only: never
 *  written to localStorage or IndexedDB. Replaced by each session message. */
let session: { token: string; claims: SessionClaims } | null = null;

/** The verified enclave, in worker memory only. Uses the plain global
 *  fetch: the attestation endpoint is public, so no token or credentials. */
const enclave = new EnclaveCache(() => {
  const trust = resolveAttestationTrust(import.meta.env, import.meta.env.MODE);
  if (!trust) return null;
  return {
    apiBaseUrl: resolveBrand(import.meta.env).apiBaseUrl,
    trust,
    fetch: (input, init) => fetch(input, init),
    now: Date.now,
  };
});

/** Research queries this worker sent whose sealed result is not opened yet,
 *  by result handle, in memory only: the request each answers, which the
 *  result is checked against, never the page's account of it. An entry is
 *  taken by its one open attempt, and all are dropped when the tenant
 *  changes; the oldest is dropped past `MAX_WAITING_RESULTS`. */
const waitingResults = new Map<string, { sent: SentQuery; response: SealedQueryResponse }>();
const MAX_WAITING_RESULTS = 16;

async function handleVerifyEnclave(): Promise<EnclaveStatus> {
  const { keyId, expiresAt } = await enclave.current();
  return { keyId, expiresAtIso: new Date(expiresAt * 1000).toISOString() };
}

function handleSession(token: string): null {
  const claims = decodeSessionClaims(token);
  if (!claims) {
    // Clear rather than keep the previous session, so a broken refresh can
    // never leave stale credentials in use.
    session = null;
    enclave.clear();
    waitingResults.clear();
    throw new Error("malformed session token");
  }
  // A verified enclave, and results waiting to open, are not carried
  // across tenants.
  if (session?.claims.tid !== claims.tid) {
    enclave.clear();
    waitingResults.clear();
  }
  session = { token, claims };
  return null;
}

function vaultFor(keys: DeviceKeys): VaultClient {
  const vaultConfig = resolveVaultConfig(import.meta.env);
  // Refuse before any request leaves the worker.
  if (vaultConfig.mode === "http" && !session) throw new Error("no session token");
  if (!vaultInstance) {
    const brand = resolveBrand(import.meta.env);
    vaultInstance =
      vaultConfig.mode === "http"
        ? new HttpVault({
            baseUrl: brand.apiBaseUrl,
            getToken: () => session?.token ?? null,
            tenantId: keys.tenantId,
          })
        : new LocalVault();
  }
  return vaultInstance;
}

function respond(msg: WorkerResponse): void {
  scope.postMessage(msg);
}

/** Give `keys` an `HPK2` key if it has none: on first setup, after the
 *  envelope module failed to load before, for a record saved before ADR
 *  0007's key storage, or in place of a stored `HPK1` key (enrollment then
 *  moves the account to the new key in development). The master key is
 *  kept, so no file is lost. Without the module the drive still works, the
 *  stored record is left as it is, and the next call tries again. */
async function withHpkeKey(keys: DeviceKeys): Promise<DeviceKeys> {
  if (keys.hpke && isHybridKey(keys.hpke)) return keys;
  let hpke;
  try {
    hpke = await createDeviceHpkeKey(keys.tenantId);
  } catch (err) {
    console.warn("envelope module unavailable; no device HPKE key yet", err);
    return { ...keys, hpke: null };
  }
  const upgraded: DeviceKeys = { ...keys, hpke };
  await saveDeviceKeys(upgraded);
  return upgraded;
}

/** The identity whose keys this worker may use. In http mode it is the
 *  session's verified identity, and there are no keys without a session. In
 *  local mode (development, no server) it is one fixed local identity. */
function currentIdentity(): KeyIdentity {
  if (resolveVaultConfig(import.meta.env).mode === "local") {
    return LOCAL_IDENTITY;
  }
  if (!session) throw new Error("no session token");
  const { iss, sub, tid } = session.claims;
  return { iss, sub, tid };
}

let ensuring: Promise<{ keys: DeviceKeys; created: boolean }> | null = null;

/** One key setup at a time: two requests arriving together must not each
 *  generate, and save, a different key. */
function ensureKeys(): Promise<{ keys: DeviceKeys; created: boolean }> {
  ensuring ??= loadOrCreateKeys().finally(() => {
    ensuring = null;
  });
  return ensuring;
}

async function loadOrCreateKeys(): Promise<{ keys: DeviceKeys; created: boolean }> {
  const identity = currentIdentity();
  if (deviceKeys && !sameIdentity(deviceKeys.identity, identity)) {
    // Another identity signed in: drop the previous keys and vault client.
    deviceKeys = null;
    vaultInstance = null;
  }
  if (deviceKeys?.hpke && isHybridKey(deviceKeys.hpke)) return { keys: deviceKeys, created: false };

  const existing = deviceKeys ?? (await loadDeviceKeys(identity));
  if (existing) {
    deviceKeys = await withHpkeKey(existing);
    return { keys: deviceKeys, created: false };
  }

  const fresh: DeviceKeys = {
    identity,
    tenantId: identity.tid,
    kek: await generateMasterKey(),
    hpke: null,
    createdAtIso: new Date().toISOString(),
  };
  await saveDeviceKeys(fresh);
  deviceKeys = await withHpkeKey(fresh);
  return { keys: deviceKeys, created: true };
}

async function handleSetupKeys(): Promise<KeySetupResult> {
  // When no HPKE key is stored yet, ensureKeys loads the envelope module to
  // create one, so a browser that cannot run it is reported here rather than
  // first on an upload. With a stored key the module loads on first use.
  const { keys, created } = await ensureKeys();
  const publicKeyRaw = keys.hpke?.publicKeyRaw ?? null;
  const hpkePublicKeyB64 = publicKeyRaw ? toB64(publicKeyRaw) : null;

  // Enroll the public key. Enrollment is create-once on the server, so this
  // never replaces an `HPK2` key: a different key already enrolled for the
  // account (another device, or a cleared browser) is refused, and the UI
  // says so. Development alone replaces an enrolled `HPK1` key.
  // An unreachable backend does not block the drive; the next init retries.
  let enrollment: KeySetupResult["enrollment"] = "unavailable";
  const vault = vaultFor(keys);
  if (hpkePublicKeyB64 && vault.enrollTenantKey) {
    try {
      await vault.enrollTenantKey(hpkePublicKeyB64);
      enrollment = "enrolled";
    } catch (err) {
      if (err instanceof EnrollmentRefusedError) {
        enrollment = "refused";
      } else {
        enrollment = "failed";
        console.warn("tenant key enrollment failed (will retry next init)", err);
      }
    }
  }

  return {
    created,
    tenantId: keys.tenantId,
    hpkeKeyAvailable: publicKeyRaw !== null,
    hpkePublicKeyB64,
    fingerprint: publicKeyRaw ? await keyFingerprint(publicKeyRaw) : null,
    identityKey: identityKey(keys.identity),
    enrollment,
  };
}

async function context(id?: number): Promise<DriveContext> {
  const { keys } = await ensureKeys();
  return {
    keys,
    vault: vaultFor(keys),
    session: session ? { ...session.claims } : null,
    onProgress:
      id === undefined
        ? undefined
        : (done, total) => respond({ id, type: "progress", done, total }),
  };
}

/** A dataset upload or a research query uses the device's existing key and
 *  never creates one: key setup (`setupKeys`) belongs to the first-run
 *  acknowledgement, the drive's or the research portal's. Only an
 *  `HPK2` key is offered: a stored `HPK1` key reads as no key, so no caller
 *  can seal to it. */
async function existingKeys(): Promise<DeviceKeys | null> {
  let identity: KeyIdentity;
  try {
    identity = currentIdentity();
  } catch {
    return null;
  }
  if (deviceKeys?.hpke && sameIdentity(deviceKeys.identity, identity)) {
    return hybridOnly(deviceKeys);
  }
  const ensured = (await ensuring)?.keys;
  if (ensured && sameIdentity(ensured.identity, identity)) return hybridOnly(ensured);
  return hybridOnly(await loadDeviceKeys(identity));
}

/** Seal and send a research query; keep the request with its sealed result
 *  and hand the page only a handle to it. */
async function handleResearchQuery(fields: ResearchQueryFields): Promise<ResearchQueryAnswer> {
  const ctx: ResearchQueryContext = {
    keys: await existingKeys(),
    // One snapshot, which the query is sealed under and its result checked
    // against.
    session: session ? { token: session.token, claims: { ...session.claims } } : null,
    apiBaseUrl: resolveBrand(import.meta.env).apiBaseUrl.replace(/\/$/, ""),
    enclave,
    fetch: (input, init) => fetch(input, init),
    seal: sealResearchQuery,
  };
  const outcome = await sendSealedQuery(ctx, fields);
  if ("refused" in outcome) return outcome;
  // sendSealedQuery sends nothing without both.
  if (!ctx.session || !ctx.keys) throw new Error("not signed in");
  const sent: SentQuery = {
    tid: ctx.session.claims.tid,
    grantId: fields.grantId,
    sql: fields.sql,
    requestNonce: new Uint8Array(fromB64url(outcome.requestNonce)),
    enclave: outcome.enclave,
    keys: ctx.keys,
  };
  const resultId = crypto.randomUUID();
  if (waitingResults.size >= MAX_WAITING_RESULTS) {
    const oldest = waitingResults.keys().next().value;
    if (oldest !== undefined) waitingResults.delete(oldest);
  }
  waitingResults.set(resultId, { sent, response: outcome.sealed });
  return { sealed: { resultId } };
}

/** Check and open a waiting sealed result. A result that fails a check is
 *  reported as discarded, with the step that refused it. */
async function handleOpenResearchResult(resultId: string): Promise<OpenedResearchResult> {
  const waiting = waitingResults.get(resultId);
  // One attempt per result: a refused result cannot be offered again.
  waitingResults.delete(resultId);
  if (!waiting) throw new Error("no sealed result is waiting under this handle");
  if (session?.claims.tid !== waiting.sent.tid) throw new Error("the session changed; the result was discarded");
  try {
    const result = await openSealedResult(waiting.sent, waiting.response, {
      verify: verifyResultSignature,
      info: envelopeInfo,
      open: openWithDeviceKey,
    });
    return { result };
  } catch (err) {
    if (err instanceof SealedResultRefusal) {
      return { discarded: { step: err.step, message: err.message } };
    }
    throw err;
  }
}

/** `keys` without its HPKE key unless that key is an `HPK2` key. */
function hybridOnly(keys: DeviceKeys | null): DeviceKeys | null {
  if (!keys?.hpke || isHybridKey(keys.hpke)) return keys;
  return { ...keys, hpke: null };
}

async function dispatch(req: WorkerRequest): Promise<unknown> {
  switch (req.op) {
    case "session":
      return handleSession(req.token);
    case "uploadDataset":
      return uploadDataset(
        {
          keys: await existingKeys(),
          session: session ? { token: session.token, claims: { ...session.claims } } : null,
          apiBaseUrl: resolveBrand(import.meta.env).apiBaseUrl.replace(/\/$/, ""),
        },
        req,
      );
    case "researchQuery":
      return handleResearchQuery(req);
    case "openResearchResult":
      return handleOpenResearchResult(req.resultId);
    case "verifyEnclave":
      return handleVerifyEnclave();
    case "invalidateEnclave":
      enclave.invalidate();
      return null;
    case "setupKeys":
      return handleSetupKeys();
    case "upload":
      return uploadFile(await context(req.id), req.file);
    case "list":
      return listFiles(await context());
    case "download":
      return downloadFile(await context(req.id), req.objectId);
    case "remove":
      return removeFile(await context(), req.objectId);
  }
}

scope.addEventListener("message", (ev: MessageEvent) => {
  // A dedicated worker only receives messages from the page that created it,
  // which arrive with an empty origin; refuse anything else.
  if (ev.origin !== "" && ev.origin !== scope.location.origin) return;
  const req = parseWorkerRequest(ev.data);
  if (!req) return;
  void dispatch(req)
    .then((result) => respond({ id: req.id, type: "result", result }))
    .catch((err: unknown) => {
      // Crypto failures surface as generic OperationErrors, so messages carry
      // no key material or content. A SyntaxError's message quotes the
      // response that failed to parse, so it is replaced.
      const message = err instanceof SyntaxError ? UNREADABLE_ANSWER : errorMessage(err, "operation failed");
      respond({ id: req.id, type: "error", message });
    });
});
