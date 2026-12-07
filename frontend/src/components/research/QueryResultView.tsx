import type { ResearchResultView } from "../../lib/research/client";

// A research query's result, as the crypto worker opened it from a sealed
// response (ADR 0010), or, in a development build only, as the plain query
// returned it. A release build refuses to render a result that was not
// opened from a sealed response.

/** Whether a build may render a result: a release build only a sealed one. */
export function mayRender(sealed: boolean, release = import.meta.env.MODE === "release"): boolean {
  return sealed || !release;
}

function columnsOf(rows: readonly Record<string, unknown>[]): string[] {
  const seen = new Set<string>();
  for (const row of rows) for (const key of Object.keys(row)) seen.add(key);
  return [...seen];
}

function cell(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div>
      <dt className="text-[11px] uppercase tracking-wide text-slate-400">{label}</dt>
      <dd className="text-sm font-medium tabular-nums text-slate-800">{value}</dd>
    </div>
  );
}

export default function QueryResultView({
  result,
  sealed,
  release,
}: {
  result: ResearchResultView;
  /** True when the crypto worker opened it from a sealed response. */
  sealed: boolean;
  /** The build's mode, for tests; a release build otherwise. */
  release?: boolean;
}) {
  if (!mayRender(sealed, release)) {
    return (
      <p role="alert" className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
        This result was not sealed to your key, so it is not shown. This build shows only results
        opened in your browser.
      </p>
    );
  }
  const rows = Array.isArray(result.rows) ? result.rows : [];
  const columns = columnsOf(rows);
  return (
    <div className="space-y-3 rounded-lg bg-white p-3 ring-1 ring-slate-200">
      {sealed ? (
        <p className="text-[11px] text-slate-500">
          Sealed to your key, signed by the verified enclave, and opened in this browser.
        </p>
      ) : (
        <p
          role="note"
          className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-medium text-amber-800"
        >
          Unsealed result (development build): the query and its result crossed the network in the
          clear
        </p>
      )}
      {result.tee_platform === "simulated" && (
        <p
          role="note"
          className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-medium text-amber-800"
        >
          Simulated TEE: development only, no hardware protection
        </p>
      )}
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat label="Rows" value={result.row_count} />
        <Stat label="Suppressed rows" value={result.suppressed_rows} />
        <Stat label="Minimum cohort" value={result.min_cohort} />
        <Stat label="Queries left" value={result.budget_remaining} />
      </dl>
      {result.suppressed_rows > 0 && (
        <p className="text-xs text-slate-500">
          {result.suppressed_rows} {result.suppressed_rows === 1 ? "group was" : "groups were"}{" "}
          withheld because {result.suppressed_rows === 1 ? "it" : "they"} covered fewer than{" "}
          {result.min_cohort} records.
        </p>
      )}
      {rows.length === 0 ? (
        <p className="text-xs text-slate-500">No groups released.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <caption className="sr-only">Query result</caption>
            <thead className="text-[11px] uppercase tracking-wide text-slate-400">
              <tr>
                {columns.map((c) => (
                  <th key={c} scope="col" className="py-1 pr-4 font-medium">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {rows.map((row, i) => (
                <tr key={i}>
                  {columns.map((c) => (
                    <td key={c} className="py-1 pr-4">
                      {cell(row[c])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
