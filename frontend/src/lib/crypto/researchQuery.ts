// A research query sealed to a verified enclave (ADR 0010 "Sealed request"),
// run in the crypto worker. The enclave is verified (or the verified one
// reused) before anything about the query leaves the worker; the query is
// then sealed to its HPK2 request key under a fresh request nonce and sent.
// This returns the sealed result as received; researchResult.ts checks it
// against the request and opens it.
//
// Imported only by worker-side code.

import { fromB64url, toB64url } from "../encoding";
import { readRefusal } from "../research/client";
import type { EnclaveCache, VerifiedEnclave } from "./attestation";
import { isHybridKey } from "./devicekey";
import type { sealResearchQuery } from "./envelope";
import type { DeviceKeys } from "./keystore";
import type { SessionClaims } from "./protocol";

/** ADR 0010's limit on the plaintext the enclave parses. */
export const MAX_SEALED_QUERY_PLAINTEXT_BYTES = 64 * 1024;
const REQUEST_NONCE_BYTES = 32;
/** Statuses that may have come after the enclave charged the query, so the
 *  same envelope is sent once more (the replay store answers it free). */
const LOST_ANSWER = new Set([502, 503, 504]);
const MAYBE_CHARGED = "the query may have been charged, but no answer arrived; try again later";

export interface ResearchQueryFields {
  grantId: string;
  steward: string;
  connector: string;
  sql: string;
}

export interface SealedQueryResponse {
  version: number;
  key_id: string;
  sealed_result: string;
  signature: { ed25519: string; ml_dsa_65: string };
}

export interface QueryRefusal {
  status: number;
  code: string | null;
  reason: string | null;
  message: string;
}

/** A sealed result with what #222 needs to open it: the request nonce, and
 *  the verified enclave the query was sealed to, whose signing keys the
 *  result is checked against. Or the API's refusal: `maybeCharged` is true
 *  when the refusal answered the resend after a lost answer, since the first
 *  send may have been charged. */
export type ResearchQueryOutcome =
  | { sealed: SealedQueryResponse; requestNonce: string; enclave: VerifiedEnclave }
  | { refused: QueryRefusal; maybeCharged: boolean };

export interface ResearchQueryContext {
  keys: DeviceKeys | null;
  session: { token: string; claims: SessionClaims } | null;
  apiBaseUrl: string;
  enclave: Pick<EnclaveCache, "current" | "invalidate">;
  fetch: typeof fetch;
  seal: typeof sealResearchQuery;
}

const encoder = new TextEncoder();

/** The request plaintext the enclave parses (`SealedQueryPlaintext`). */
export function researchRequestPlaintext(
  fields: ResearchQueryFields,
  requestNonce: Uint8Array,
  recipient: { suite: string; publicKeyRaw: ArrayBuffer },
): string {
  return JSON.stringify({
    steward_tenant: fields.steward,
    connector: fields.connector,
    sql: fields.sql,
    request_nonce: toB64url(requestNonce),
    recipient_key: { suite: recipient.suite, public_key: toB64url(recipient.publicKeyRaw) },
  });
}

function sealedResponse(body: unknown): SealedQueryResponse {
  const r = body as Partial<SealedQueryResponse> | null;
  const text = (v: unknown) => typeof v === "string";
  if (
    typeof r?.version !== "number" ||
    !text(r.key_id) ||
    !text(r.sealed_result) ||
    !text(r.signature?.ed25519) ||
    !text(r.signature?.ml_dsa_65)
  ) {
    throw new Error("malformed sealed response");
  }
  return {
    version: r.version,
    key_id: r.key_id!,
    sealed_result: r.sealed_result!,
    signature: { ed25519: r.signature!.ed25519, ml_dsa_65: r.signature!.ml_dsa_65 },
  };
}

export async function sendSealedQuery(
  ctx: ResearchQueryContext,
  fields: ResearchQueryFields,
): Promise<ResearchQueryOutcome> {
  // One snapshot: a session change mid-query must not mix tenants.
  const session = ctx.session;
  const hpke = ctx.keys?.hpke;
  if (!session) throw new Error("not signed in");
  // A stored `HPK1` key reads as no key, as for an upload: the result must
  // never be sealed to a classical key.
  if (!hpke || !isHybridKey(hpke)) {
    throw new Error("this browser has no data key yet; set up your key in the research portal first");
  }
  const { token, claims } = session;
  const recipient = { suite: "HPK2", publicKeyRaw: hpke.publicKeyRaw };
  // The nonce has a fixed length, so the size is known before attesting.
  const size = encoder.encode(
    researchRequestPlaintext(fields, new Uint8Array(REQUEST_NONCE_BYTES), recipient),
  ).length;
  if (size > MAX_SEALED_QUERY_PLAINTEXT_BYTES) throw new Error("the query is too long");

  const seal = async (enclave: VerifiedEnclave) => {
    const nonce = crypto.getRandomValues(new Uint8Array(REQUEST_NONCE_BYTES));
    const plaintext = encoder.encode(researchRequestPlaintext(fields, nonce, recipient));
    const requestKey = new Uint8Array(fromB64url(enclave.requestKey.publicKey));
    const envelope = await ctx.seal(requestKey, claims.tid, fields.grantId, plaintext);
    const body = JSON.stringify({
      version: 1,
      key_id: enclave.keyId,
      grant_id: fields.grantId,
      envelope: toB64url(envelope),
    });
    return { nonce, body, enclave };
  };
  const post = (body: string) =>
    ctx.fetch(`${ctx.apiBaseUrl}/api/v1/research/query`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body,
    });
  // A lost answer gets the identical body once more: never a fresh nonce,
  // which would be a second, charged query.
  const send = async (body: string): Promise<{ response: Response; resent: boolean }> => {
    try {
      const response = await post(body);
      if (!LOST_ANSWER.has(response.status)) return { response, resent: false };
    } catch {
      // No response: fall through to the one resend.
    }
    try {
      return { response: await post(body), resent: true };
    } catch {
      throw new Error(MAYBE_CHARGED);
    }
  };
  const refused = async (response: Response, resent: boolean): Promise<ResearchQueryOutcome> => {
    const { status, code, reason, message } = await readRefusal(response, "query failed");
    return { refused: { status, code, reason, message }, maybeCharged: resent };
  };

  let request = await seal(await ctx.enclave.current());
  let { response, resent } = await send(request.body);
  if (response.status === 409) {
    const refusal = await readRefusal(response, "query failed");
    // After a resend the first send may have been charged, so a fresh seal
    // could run a second charged query: report the refusal instead.
    if (refusal.code !== "reattest" || resent) {
      const { status, code, reason, message } = refusal;
      return { refused: { status, code, reason, message }, maybeCharged: resent };
    }
    // The enclave no longer holds the key set: verify again and re-seal.
    ctx.enclave.invalidate();
    request = await seal(await ctx.enclave.current());
    ({ response, resent } = await send(request.body));
  }
  if (!response.ok) return refused(response, resent);
  const body: unknown = await response.json().catch(() => null);
  const sealed = sealedResponse(body);
  // The result must come from the key set the query was sealed to; any other
  // would be verified against the wrong signing keys.
  if (sealed.key_id !== request.enclave.keyId) {
    throw new Error("the sealed result names another enclave key set than the query was sealed to");
  }
  return { sealed, requestNonce: toB64url(request.nonce), enclave: request.enclave };
}
