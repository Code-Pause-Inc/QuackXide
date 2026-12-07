// Opening a sealed research result in the crypto worker (ADR 0010 "Sealed
// and signed result"). The worker keeps the request it sent: the grant, the
// SQL, the request nonce it drew, the enclave key set it sealed to, and the
// device keys whose public key it named as the recipient. A result is
// checked against that request and nothing the page or the API supplies:
// its version and key set, its suite, then both signatures over the `info`
// recomputed from the request, and only then is it opened with the device
// key. Any failure discards the result unopened, or its plaintext unread.
//
// Imported only by worker-side code. The device's private key is decrypted
// for the one open and wiped (devicekey.ts, envelope.ts); it never leaves
// the worker.

import { fromB64url } from "../encoding";
import type { ResearchResultView } from "../research/client";
import type { VerifiedEnclave } from "./attestation";
import { openWithDeviceKey } from "./devicekey";
import type { verifyResultSignature } from "./enclaveCheck";
import type { envelopeInfo } from "./envelope";
import type { DeviceKeys } from "./keystore";
import type { SealedQueryResponse } from "./researchQuery";

/** The one response version this browser opens. */
export const SEALED_RESULT_VERSION = 1;
/** The hybrid suite's frame magic. A result in any other suite, the
 *  classical `HPK1` among them, is refused (ADR 0007, "No downgrade"). */
const HYBRID_MAGIC = [0x48, 0x50, 0x4b, 0x32]; // "HPK2"

/** A query the worker sealed and sent, as it sent it. */
export interface SentQuery {
  /** The session's tenant the query was sealed under (`tid`). */
  tid: string;
  grantId: string;
  sql: string;
  /** The 32-byte nonce the worker drew for this request. */
  requestNonce: Uint8Array;
  /** The enclave key set the query was sealed to; its signing keys must
   *  have signed the result. */
  enclave: VerifiedEnclave;
  /** The device keys whose public key the request named as recipient. */
  keys: DeviceKeys;
}

/** The step at which a result was refused, in the order they run. */
export type ResultRefusalStep =
  | "version"
  | "enclave"
  | "malformed"
  | "suite"
  | "signature"
  | "open"
  | "payload";

const MESSAGES: Record<ResultRefusalStep, string> = {
  version: "the sealed result has a version this browser does not know",
  enclave: "the sealed result names another enclave key set than the query was sealed to",
  malformed: "the sealed result is malformed",
  suite: "the sealed result is not sealed with the hybrid suite; a classical-only result is refused",
  signature:
    "the sealed result's signature does not match the verified enclave and this query (its grant, nonce and SQL)",
  open: "the sealed result does not open with this browser's key",
  payload: "the opened result is not a research result",
};

/** A result refused at `step`. The message names the step, never contents. */
export class SealedResultRefusal extends Error {
  constructor(readonly step: ResultRefusalStep) {
    super(MESSAGES[step]);
    this.name = "SealedResultRefusal";
  }
}

export interface OpenResultDeps {
  verify: typeof verifyResultSignature;
  info: Pick<typeof envelopeInfo, "researchQueryBinding" | "researchResult">;
  open: typeof openWithDeviceKey;
}

/** The result `info` for `sent`, as the enclave builds it: `research_result`
 *  over the researcher's tenant and the binding of grant, nonce and SQL. */
export async function resultInfo(
  sent: Pick<SentQuery, "tid" | "grantId" | "sql" | "requestNonce">,
  info: OpenResultDeps["info"],
): Promise<Uint8Array> {
  const query = await info.researchQueryBinding(sent.grantId, sent.requestNonce, sent.sql);
  return info.researchResult(sent.tid, query);
}

const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isRow = (v: unknown) => typeof v === "object" && v !== null && !Array.isArray(v);

/** The opened payload as a result view, or null when it is not one. The
 *  payload is signed by the enclave, so extra fields are not an attack, but
 *  a missing or mistyped one would render wrong: it is refused. */
function resultView(value: unknown): ResearchResultView | null {
  const r = value as Partial<ResearchResultView> | null;
  if (
    typeof r !== "object" ||
    r === null ||
    !Array.isArray(r.rows) ||
    !r.rows.every(isRow) ||
    !isCount(r.row_count) ||
    !isCount(r.suppressed_rows) ||
    !isCount(r.min_cohort) ||
    !isCount(r.budget_remaining) ||
    typeof r.tee_platform !== "string"
  ) {
    return null;
  }
  return {
    rows: r.rows,
    row_count: r.row_count,
    suppressed_rows: r.suppressed_rows,
    min_cohort: r.min_cohort,
    budget_remaining: r.budget_remaining,
    tee_platform: r.tee_platform,
  };
}

function frameOf(response: SealedQueryResponse): Uint8Array {
  try {
    return new Uint8Array(fromB64url(response.sealed_result));
  } catch {
    throw new SealedResultRefusal("malformed");
  }
}

/** Check `response` against the request the worker sent and open it.
 *  Resolves with the result, or rejects with a {@link SealedResultRefusal}
 *  naming the first check that failed; nothing is opened before the
 *  signature verifies. */
export async function openSealedResult(
  sent: SentQuery,
  response: SealedQueryResponse,
  deps: OpenResultDeps,
): Promise<ResearchResultView> {
  if (response.version !== SEALED_RESULT_VERSION) throw new SealedResultRefusal("version");
  if (response.key_id !== sent.enclave.keyId) throw new SealedResultRefusal("enclave");
  const frame = frameOf(response);
  if (!HYBRID_MAGIC.every((byte, i) => frame[i] === byte)) throw new SealedResultRefusal("suite");
  const hpke = sent.keys.hpke;
  if (!hpke) throw new SealedResultRefusal("open");

  const info = await resultInfo(sent, deps.info);
  try {
    await deps.verify(sent.enclave.signingKeys, response.signature, info, frame);
  } catch {
    throw new SealedResultRefusal("signature");
  }

  let plaintext: Uint8Array;
  try {
    plaintext = new Uint8Array(await deps.open(sent.keys.tenantId, hpke, info, frame.slice().buffer));
  } catch {
    throw new SealedResultRefusal("open");
  }
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
    } catch {
      throw new SealedResultRefusal("payload");
    }
    const view = resultView(parsed);
    if (!view) throw new SealedResultRefusal("payload");
    return view;
  } finally {
    // The result lives on only as the parsed view handed to the page.
    plaintext.fill(0);
  }
}
