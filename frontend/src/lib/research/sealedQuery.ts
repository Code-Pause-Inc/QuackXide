// A research query as the portal runs it: sealed to the verified enclave in
// the crypto worker, and its result opened there (ADR 0010). The page gets
// the result only after the worker checked it against the request it sent
// and opened it; it never sees the request nonce, the sealed bytes or a key.

import type { DriveWorkerClient } from "../crypto/workerClient";
import { ApiRefusal, ResultDiscarded, type GrantView, type ShownResult } from "./client";

type Worker = Pick<DriveWorkerClient, "setSession" | "researchQuery" | "openResearchResult">;

/** Run `sql` on `grant` through `worker` under `token`. Rejects with an
 *  {@link ApiRefusal} for the API's refusal, a {@link ResultDiscarded} for a
 *  result that failed a check, or the worker's error (no data key, the
 *  enclave not verified, a lost answer) with its message. */
export async function runSealedQuery(
  worker: Worker,
  token: string,
  grant: Pick<GrantView, "grant_id" | "steward_tenant" | "connector">,
  sql: string,
): Promise<ShownResult> {
  await worker.setSession(token);
  const answer = await worker.researchQuery({
    grantId: grant.grant_id,
    steward: grant.steward_tenant,
    connector: grant.connector,
    sql,
  });
  if ("refused" in answer) {
    const { status, code, reason, message } = answer.refused;
    throw new ApiRefusal(status, code, reason, message, answer.maybeCharged);
  }
  const opened = await worker.openResearchResult(answer.sealed.resultId);
  if ("discarded" in opened) {
    throw new ResultDiscarded(opened.discarded.step, opened.discarded.message);
  }
  return { view: opened.result, sealed: true };
}
