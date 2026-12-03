import type { ResearchResultView } from "../../lib/research/client";

// A research query's result. It takes an already-decoded result object, not
// the HTTP response, so opening a sealed result (#222) can sit in front of it
// without changing this component.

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

export default function QueryResultView({ result }: { result: ResearchResultView }) {
  const rows = Array.isArray(result.rows) ? result.rows : [];
  const columns = columnsOf(rows);
  return (
    <div className="space-y-3 rounded-lg bg-white p-3 ring-1 ring-slate-200">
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
