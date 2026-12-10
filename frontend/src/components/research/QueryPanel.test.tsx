import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import {
  ApiRefusal,
  type BudgetView,
  type ResearchResultView,
  ResultDiscarded,
  type ShownResult,
  readRefusal,
} from "../../lib/research/client";
import QueryPanel from "./QueryPanel";

const RESULT: ResearchResultView = {
  rows: [{ dept: "eng", n: 6 }],
  row_count: 1,
  suppressed_rows: 2,
  min_cohort: 5,
  budget_remaining: 41,
  tee_platform: "amd-sev-snp",
};

const BUDGET: BudgetView = { grant_id: "g", limit: 50, spent: 9, remaining: 41 };

/** A refusal as the API sends it, read by the real client parser. */
async function refusal(status: number, body: object | string) {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return readRefusal(new Response(text, { status }), "query failed");
}

async function runWith(
  run: (sql: string) => Promise<ShownResult>,
  { budget }: { budget?: BudgetView } = { budget: BUDGET },
) {
  const onRan = vi.fn(async () => undefined);
  render(
    <QueryPanel
      initialSql="SELECT COUNT(*) AS n FROM people"
      table="people"
      budget={budget}
      run={run}
      onRan={onRan}
    />,
  );
  await userEvent.click(screen.getByRole("button", { name: "Run query" }));
  return onRan;
}

describe("QueryPanel", () => {
  it("labels the query box and shows the table name", () => {
    render(
      <QueryPanel initialSql="SELECT 1" table='"labs-2026"' budget={BUDGET} run={vi.fn()} onRan={vi.fn()} />,
    );
    expect(screen.getByLabelText("SQL query")).toHaveValue("SELECT 1");
    expect(screen.getByText('"labs-2026"')).toBeInTheDocument();
  });

  it("shows the released groups of a result and reloads the allowance", async () => {
    const onRan = await runWith(() => Promise.resolve({ view: RESULT, sealed: true }));
    expect(await screen.findByRole("cell", { name: "eng" })).toBeInTheDocument();
    expect(screen.getByText(/2 groups were withheld/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(onRan).toHaveBeenCalledTimes(1);
  });

  // [name, status, body, message, charge line or null]
  const cases: [string, number, object | string, string, string | null][] = [
    ["401", 401, { error: "unauthorized", code: "unauthorized" }, "not authenticated", "not charged"],
    [
      "403 (no active grant; revoked, unknown and foreign alike)",
      403,
      { error: "forbidden", code: "grant_refused" },
      "You do not have active access to this dataset.",
      "not charged",
    ],
    [
      "422 disclosure rejection",
      422,
      { error: "query rejected", code: "query_rejected", reason: "join" },
      "Disclosure control refused this query.",
      "was charged",
    ],
    [
      "422 size limit",
      422,
      { error: "result exceeds the row limit", code: "query_limit", reason: "result_rows" },
      "The query exceeded a size limit.",
      "was charged",
    ],
    [
      "429",
      429,
      { error: "research query budget exhausted", code: "budget_exhausted" },
      "Ask the steward for a top-up.",
      "not charged",
    ],
    [
      "400 invalid steward or connector",
      400,
      { error: "invalid connector slug", code: "malformed_request" },
      "was malformed",
      "not charged",
    ],
    [
      "400 query could not be planned",
      400,
      { error: "query invalid", code: "query_invalid" },
      "could not be planned",
      "was charged",
    ],
    [
      "400 query failed while it ran",
      400,
      { error: "query failed", code: "query_failed" },
      "failed while it ran",
      "was charged",
    ],
    ["502", 502, { error: "storage backend error", code: "backend" }, "backend error", null],
    [
      "503 attestation",
      503,
      { error: "enclave attestation unavailable", code: "attestation_unavailable" },
      "enclave could not be verified",
      "not charged",
    ],
    [
      "503 confidential query",
      503,
      { error: "confidential query not available", code: "query_unavailable" },
      "Confidential queries are not available",
      "not charged",
    ],
    [
      "503 research",
      503,
      { error: "research access not configured", code: "research_unavailable" },
      "Research access is not configured",
      "not charged",
    ],
  ];

  it.each(cases)("shows its own message for %s", async (_n, status, body, message, charge) => {
    const err = await refusal(status, body);
    const onRan = await runWith(() => Promise.reject(err));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain(message);
    if (charge) expect(alert.textContent).toContain(charge);
    else expect(alert.textContent).not.toMatch(/charged/);
    // The allowance as reloaded after the run, never inferred from the status.
    expect(onRan).toHaveBeenCalledTimes(1);
    expect(alert).toHaveTextContent("Allowance: 41 of 50 queries left.");
  });

  it("tells the 503 causes apart by code, not status", async () => {
    const err = await refusal(503, { error: "x", code: "research_unavailable" });
    await runWith(() => Promise.reject(err));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Research access is not configured",
    );
  });

  it("shows a refused query's reason code", async () => {
    const err = new ApiRefusal(422, "query_rejected", "join", "joins are not permitted");
    await runWith(() => Promise.reject(err));
    expect(await screen.findByRole("alert")).toHaveTextContent("Reason join");
  });

  it("makes no charge claim without a code", async () => {
    const err = await refusal(503, "");
    await runWith(() => Promise.reject(err));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).not.toMatch(/charged/);
  });

  it("says so when the allowance could not be reloaded", async () => {
    const err = await refusal(429, { error: "x", code: "budget_exhausted" });
    await runWith(() => Promise.reject(err), {});
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Your remaining allowance could not be loaded.",
    );
  });

  it("explains a network failure", async () => {
    await runWith(() => Promise.reject(new TypeError("fetch")));
    expect(await screen.findByRole("alert")).toHaveTextContent("could not be sent");
  });

  it("shows a sealed result as opened in the browser", async () => {
    await runWith(() => Promise.resolve({ view: RESULT, sealed: true }));
    expect(await screen.findByText(/opened in this browser/)).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "eng" })).toBeInTheDocument();
  });

  it("shows nothing of a discarded result, and says it was likely charged", async () => {
    const err = new ResultDiscarded("signature", "the sealed result's signature does not match");
    await runWith(() => Promise.reject(err));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("The result was discarded unopened");
    expect(alert).toHaveTextContent("signature does not match");
    expect(alert).toHaveTextContent("likely charged");
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("names the crypto worker's reason when a sealed query did not complete", async () => {
    await runWith(() => Promise.reject(new Error("enclave attestation unavailable (timeout)")));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The query did not complete: enclave attestation unavailable (timeout).",
    );
  });

  it("does not quote an answer that was not JSON", async () => {
    const err = new SyntaxError(`Unexpected token 's', "secret-row,42" is not valid JSON`);
    await runWith(() => Promise.reject(err));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("The query did not complete: the service's answer could not be read.");
    expect(alert.textContent).not.toContain("secret-row");
  });

  it("says a refused resend may have been charged", async () => {
    const err = new ApiRefusal(409, "nonce_used", null, "nonce used", true);
    await runWith(() => Promise.reject(err));
    expect(await screen.findByRole("alert")).toHaveTextContent("may have been charged");
  });
});
