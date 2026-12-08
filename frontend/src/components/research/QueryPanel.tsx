import { useId, useState } from "react";
import { ApiRefusal, ResultDiscarded, type BudgetView, type ShownResult } from "../../lib/research/client";
import { UNREADABLE_ANSWER } from "../../lib/format";
import QueryResultView from "./QueryResultView";
import { inputCls, primaryBtnCls } from "./styles";

// Query box and result for one granted dataset. Refusals are told apart by
// the API's stable `code` (P60, docs/RESEARCHER_GUIDE.md), never by the
// status or message alone.

/** The researcher-facing message for a refusal. `grant_refused` has one
 *  message whatever its cause, so missing, revoked, unknown and foreign
 *  grants cannot be told apart. */
export function refusalMessage(err: unknown): string {
  if (err instanceof ResultDiscarded) {
    return `The result was discarded unopened: ${err.message}. Nothing from it is shown.`;
  }
  if (!(err instanceof ApiRefusal)) {
    // A SyntaxError is a response that is not JSON; its message quotes the
    // body, so it is not shown.
    if (err instanceof SyntaxError) return `The query did not complete: ${UNREADABLE_ANSWER}.`;
    // The crypto worker's messages name what failed (no data key, the
    // enclave not verified, a lost answer) and never carry query contents. A
    // TypeError is fetch's own network failure.
    return err instanceof Error && !(err instanceof TypeError) && err.message
      ? `The query did not complete: ${err.message}.`
      : "The query could not be sent. Check your connection and try again.";
  }
  switch (err.code) {
    case "unauthorized":
      return "Your session is not authenticated. Enter a valid token and open the portal again.";
    case "grant_refused":
      return "You do not have active access to this dataset.";
    case "query_rejected":
      return "Disclosure control refused this query.";
    case "query_limit":
      return "The query exceeded a size limit.";
    case "budget_exhausted":
      return "This dataset’s query allowance is used up. Ask the steward for a top-up.";
    case "malformed_request":
      return "The request was malformed (an invalid steward or dataset, or a body the API could not read) and was not run.";
    case "query_invalid":
      return "The SQL could not be planned: check the table and column names and the syntax.";
    case "query_failed":
      return "The query failed while it ran.";
    case "backend":
    case "dataset_mismatch":
    case "internal":
      return "The service hit a backend error. Try again later.";
    case "attestation_unavailable":
      return "The secure enclave could not be verified (enclave attestation unavailable). Try again later.";
    case "query_unavailable":
      return "Confidential queries are not available on this deployment.";
    case "research_unavailable":
      return "Research access is not configured on this deployment.";
    case "query_busy":
    case "storage_unavailable":
      return "The service is busy. Try again shortly.";
    default:
      return err.message;
  }
}

/** Codes that cost a unit, and codes that never do, from the researcher
 *  guide's table. Anything else (no code, or one charged before or after
 *  the charge point) makes no claim: the re-fetched allowance says. */
const CHARGED = new Set(["query_invalid", "query_failed", "query_rejected", "query_limit", "dataset_mismatch", "query_busy"]);
const FREE = new Set([
  "malformed_request",
  "unauthorized",
  "grant_refused",
  "budget_exhausted",
  "attestation_unavailable",
  "query_unavailable",
  "research_unavailable",
  "unsupported_media_type",
  "payload_too_large",
]);

export function chargeLine(err: unknown): string | null {
  // A sealed result arrived, so the query most likely ran and was charged;
  // the allowance line shows the API's figure.
  if (err instanceof ResultDiscarded) return "A result arrived, so this attempt was likely charged against your allowance.";
  if (err instanceof ApiRefusal && err.maybeCharged) {
    return "The first answer was lost and the resend was refused, so this attempt may have been charged.";
  }
  if (!(err instanceof ApiRefusal) || !err.code) return null;
  if (CHARGED.has(err.code)) return "This attempt was charged against your allowance.";
  if (FREE.has(err.code)) return "This attempt was not charged.";
  return null;
}

export default function QueryPanel({
  initialSql,
  table,
  budget,
  run,
  onRan,
}: {
  initialSql: string;
  /** The SQL table name, shown beside the box. */
  table: string;
  /** The grant's allowance as last loaded: undefined while unavailable. */
  budget: BudgetView | undefined;
  /** Runs the query; resolves with the result to show, which the crypto
   *  worker opened from a sealed response unless `sealed` is false. */
  run: (sql: string) => Promise<ShownResult>;
  /** Every run, refused or not, may spend a unit: reload the allowance.
   *  A refusal's allowance line waits for this, so it shows the figure the
   *  API reports after the run, never one inferred from the status. */
  onRan: () => Promise<void> | void;
}) {
  const ids = useId();
  const [sql, setSql] = useState(initialSql);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<ShownResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [refused, setRefused] = useState(false);

  const submit = async () => {
    setRunning(true);
    setRefused(false);
    setError(null);
    setResult(null);
    try {
      setResult(await run(sql));
    } catch (err) {
      setError(err);
      setRefused(true);
    } finally {
      try {
        await onRan();
      } finally {
        setRunning(false);
      }
    }
  };

  const reason = error instanceof ApiRefusal ? error.reason : null;
  const charge = chargeLine(error);

  return (
    <div className="mt-3 space-y-2 rounded-lg bg-slate-50 p-3 ring-1 ring-slate-100">
      <label htmlFor={`${ids}-sql`} className="block text-xs font-medium text-slate-600">
        SQL query
      </label>
      <p id={`${ids}-hint`} className="text-[11px] text-slate-500">
        Table <code>{table}</code>. Aggregate results only, with <code>COUNT(*) AS n</code>; groups
        under the minimum cohort are suppressed.
      </p>
      <textarea
        id={`${ids}-sql`}
        aria-describedby={`${ids}-hint`}
        value={sql}
        onChange={(ev) => setSql(ev.target.value)}
        rows={3}
        spellCheck={false}
        className={`${inputCls} w-full font-mono`}
      />
      <button
        type="button"
        onClick={submit}
        disabled={running || !sql.trim()}
        className={primaryBtnCls}
      >
        {running ? "Running…" : "Run query"}
      </button>
      {refused && (
        <div role="alert" className="space-y-1 rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
          <p>{refusalMessage(error)}</p>
          {reason && (
            <p>
              Reason <code className="font-mono">{reason}</code> (see the researcher guide).
            </p>
          )}
          {charge && <p>{charge}</p>}
          {!running && (
            <p>
              {budget
                ? `Allowance: ${budget.remaining} of ${budget.limit} queries left.`
                : "Your remaining allowance could not be loaded."}
            </p>
          )}
        </div>
      )}
      {result && <QueryResultView result={result.view} sealed={result.sealed} />}
    </div>
  );
}
