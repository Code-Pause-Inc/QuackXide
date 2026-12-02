// UI thread <-> crypto worker protocol. The worker owns keys and ciphertext;
// the UI sees only opaque ids, requested summaries, and download Blobs.

import {
  SNAPSHOT_VERSION,
  UPLOAD_DATASET,
  isDeclaredSchema,
  isRowCap,
  type DeclaredColumn,
} from "../datasets/schema";
import type { ResearchQueryFields } from "./researchQuery";

/** A tenant id as the API spells it; an `info` string binds this spelling. */
export const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** `platform_core::ConnectorSlug`'s rule. */
const CONNECTOR_SLUG = /^[a-z0-9_-]{1,64}$/;
const MAX_GRANT_ID_CHARS = 128;
/** ADR 0010's sealed plaintext limit; the SQL alone can't be longer. */
const MAX_SQL_BYTES = 64 * 1024;

export interface InitResult {
  /** True when device keys were generated for the first time in this call. */
  created: boolean;
  tenantId: string;
  /** False while the envelope module cannot load on this device, so it has
   *  no HPKE key yet; the drive works without one. */
  hpkeKeyAvailable: boolean;
  /** Raw X-Wing (`HPK2`) public key (base64); null without an HPKE key. */
  hpkePublicKeyB64: string | null;
  /** Fingerprint of the device public key; null without an HPKE key. */
  fingerprint: string | null;
  /** Stable name of the signed-in identity the keys belong to. */
  identityKey: string;
  /**
   * The server's answer to this device's key enrollment: "enrolled" (first
   * enrollment or the same key again), "refused" (the account already has a
   * different key, e.g. enrolled from another device), "unavailable" (no
   * HPKE key on this browser, or no server), or "failed" (will retry).
   */
  enrollment: "enrolled" | "refused" | "unavailable" | "failed";
}

export interface DriveFileSummary {
  objectId: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  chunkCount: number;
  createdAtIso: string;
}

/** A steward's dataset upload (ADR 0012): the Parquet file and what its
 *  footer declares, sealed and sent by the worker (`datasetUpload.ts`). */
export interface DatasetUploadFields {
  file: File;
  /** The dataset id, in the `upload_` namespace. */
  dataset: string;
  schema: DeclaredColumn[];
  rowCap: number;
  /** The dataset's current snapshot version, or null for a new dataset. */
  currentVersion: string | null;
  /** The upload size limit the listing gave. */
  maxBytes: number;
}

/** What the UI may learn about the verified enclave; never its keys. */
export interface EnclaveStatus {
  keyId: string;
  expiresAtIso: string;
}

export type WorkerRequest =
  | { id: number; op: "init" }
  | { id: number; op: "upload"; file: File }
  | { id: number; op: "list" }
  | { id: number; op: "download"; objectId: string }
  | { id: number; op: "remove"; objectId: string }
  /** Run (or reuse) the enclave attestation checks. */
  | { id: number; op: "verifyEnclave" }
  /** Drop the verified enclave so the next use re-checks it. */
  | { id: number; op: "invalidateEnclave" }
  /** Deliver or replace the session bearer token. Held in worker memory only. */
  | { id: number; op: "session"; token: string }
  | ({ id: number; op: "uploadDataset" } & DatasetUploadFields)
  /** Seal a research query to the verified enclave and send it. */
  | ({ id: number; op: "researchQuery" } & ResearchQueryFields);

function parseDatasetUpload(req: Record<string, unknown>): DatasetUploadFields | null {
  const { file, dataset, schema, rowCap, currentVersion, maxBytes } = req;
  const ok =
    file instanceof File &&
    typeof dataset === "string" &&
    UPLOAD_DATASET.test(dataset) &&
    isDeclaredSchema(schema) &&
    typeof rowCap === "number" &&
    isRowCap(rowCap) &&
    (currentVersion === null || (typeof currentVersion === "string" && SNAPSHOT_VERSION.test(currentVersion))) &&
    typeof maxBytes === "number" &&
    Number.isSafeInteger(maxBytes) &&
    maxBytes > 0;
  if (!ok) return null;
  return {
    file,
    dataset,
    // A copy with only the declared fields, so nothing else is sent.
    schema: schema.map(({ name, type }) => ({ name, type })),
    rowCap,
    currentVersion: currentVersion as string | null,
    maxBytes,
  };
}

function parseResearchQuery(req: Record<string, unknown>): ResearchQueryFields | null {
  const { grantId, steward, connector, sql } = req;
  const ok =
    typeof grantId === "string" &&
    grantId.length > 0 &&
    grantId.length <= MAX_GRANT_ID_CHARS &&
    !grantId.includes("|") &&
    typeof steward === "string" &&
    CANONICAL_UUID.test(steward) &&
    typeof connector === "string" &&
    CONNECTOR_SLUG.test(connector) &&
    typeof sql === "string" &&
    sql.length > 0 &&
    new TextEncoder().encode(sql).length <= MAX_SQL_BYTES;
  return ok ? { grantId, steward, connector, sql } : null;
}

/** Validate an untrusted message as a `WorkerRequest`; anything else is null. */
export function parseWorkerRequest(data: unknown): WorkerRequest | null {
  if (typeof data !== "object" || data === null) return null;
  const req = data as Record<string, unknown>;
  if (!Number.isSafeInteger(req.id)) return null;
  const id = req.id as number;
  switch (req.op) {
    case "uploadDataset": {
      const fields = parseDatasetUpload(req);
      return fields ? { id, op: "uploadDataset", ...fields } : null;
    }
    case "researchQuery": {
      const fields = parseResearchQuery(req);
      return fields ? { id, op: "researchQuery", ...fields } : null;
    }
    case "init":
    case "list":
    case "verifyEnclave":
    case "invalidateEnclave":
      return { id, op: req.op };
    case "upload":
      return req.file instanceof File ? { id, op: "upload", file: req.file } : null;
    case "download":
    case "remove":
      return typeof req.objectId === "string" && req.objectId.length > 0
        ? { id, op: req.op, objectId: req.objectId }
        : null;
    case "session":
      return typeof req.token === "string" && req.token.length > 0
        ? { id, op: "session", token: req.token }
        : null;
    default:
      return null;
  }
}

/** Identity claims read from the session token. */
export interface SessionClaims {
  iss: string;
  sub: string;
  tid: string;
}

/**
 * Decode the `iss`, `sub` and `tid` claims from a JWT; anything malformed is
 * null. This does NOT verify the signature (the browser cannot check HS256):
 * the API verifies the token on every request, and the API accepting the same
 * token is what makes `tid` authoritative.
 */
export function decodeSessionClaims(token: string): SessionClaims | null {
  const parts = token.split(".");
  const encoded = parts[1];
  if (parts.length !== 3 || parts.some((part) => part.length === 0) || !encoded) return null;
  let payload: unknown;
  try {
    const b64 = encoded.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, "="));
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (typeof payload !== "object" || payload === null) return null;
  const { iss, sub, tid } = payload as Record<string, unknown>;
  const valid = (v: unknown): v is string => typeof v === "string" && v.length > 0;
  return valid(iss) && valid(sub) && valid(tid) ? { iss, sub, tid } : null;
}

export interface DownloadResult {
  summary: DriveFileSummary;
  blob: Blob;
}

export type WorkerResponse =
  | { id: number; type: "result"; result: unknown }
  | { id: number; type: "error"; message: string }
  | { id: number; type: "progress"; done: number; total: number };
