// The crypto worker: the only context that holds key handles or plaintext
// file bytes. The UI thread talks to it through protocol.ts and can neither
// reach the key store nor observe key material.

import { resolveAttestationTrust } from "../../config/attestation";
import { resolveBrand } from "../../config/brand";
import { resolveVaultConfig } from "../../config/vault";
import { toB64 } from "../encoding";
import { errorMessage } from "../format";
import { EnrollmentRefusedError, HttpVault } from "../vault/httpVault";
import { LocalVault } from "../vault/localVault";
import type { VaultClient } from "../vault/types";
import { EnclaveCache } from "./attestation";
import { generateMasterKey, keyFingerprint } from "./core";
import { uploadDataset } from "./datasetUpload";
import { createDeviceHpkeKey, isHybridKey } from "./devicekey";
import { downloadFile, listFiles, removeFile, uploadFile, type DriveContext } from "./drive";
import { sealResearchQuery } from "./envelope";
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
import type { EnclaveStatus, InitResult, SessionClaims, WorkerRequest, WorkerResponse } from "./protocol";
import { sendSealedQuery } from "./researchQuery";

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
    throw new Error("malformed session token");
  }
  // A verified enclave is not carried across tenants.
  if (session?.claims.tid !== claims.tid) enclave.clear();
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

async function handleInit(): Promise<InitResult> {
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
  let enrollment: InitResult["enrollment"] = "unavailable";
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

/** A dataset upload seals to the device's existing key and never creates
 *  one: key setup belongs to the drive's first-run acknowledgement. Only an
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
      return sendSealedQuery(
        {
          keys: await existingKeys(),
          session: session ? { token: session.token, claims: { ...session.claims } } : null,
          apiBaseUrl: resolveBrand(import.meta.env).apiBaseUrl.replace(/\/$/, ""),
          enclave,
          fetch: (input, init) => fetch(input, init),
          seal: sealResearchQuery,
        },
        req,
      );
    case "verifyEnclave":
      return handleVerifyEnclave();
    case "invalidateEnclave":
      enclave.invalidate();
      return null;
    case "init":
      return handleInit();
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
      // no key material or content.
      respond({ id: req.id, type: "error", message: errorMessage(err, "operation failed") });
    });
});
