import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ApiRefusal, type ResearchResultView } from "../../lib/research/client";
import QueryPanel from "./QueryPanel";

const RESULT: ResearchResultView = {
  rows: [{ dept: "eng", n: 6 }],
  row_count: 1,
  suppressed_rows: 2,
  min_cohort: 5,
  budget_remaining: 41,
  tee_platform: "simulated",
};

async function runWith(run: () => Promise<ResearchResultView>) {
  const onRan = vi.fn();
  render(<QueryPanel initialSql="SELECT COUNT(*) AS n FROM people" run={run} onRan={onRan} />);
  await userEvent.click(screen.getByRole("button", { name: "Run query" }));
  return onRan;
}

describe("QueryPanel", () => {
  it("shows a refused query's message and reason, and reloads the allowance", async () => {
    const refusal = new ApiRefusal(422, "query_rejected", "join", "joins are not permitted");
    const onRan = await runWith(() => Promise.reject(refusal));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("joins are not permitted (422) · reason join");
    expect(onRan).toHaveBeenCalledTimes(1);
  });

  it("shows a size limit's name as its reason", async () => {
    const refusal = new ApiRefusal(422, "query_limit", "result_rows", "result exceeds the row limit");
    await runWith(() => Promise.reject(refusal));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "result exceeds the row limit (422) · reason result_rows",
    );
  });

  it("shows a refusal without a reason by its message and status", async () => {
    const refusal = new ApiRefusal(429, "budget_exhausted", null, "research query budget exhausted");
    await runWith(() => Promise.reject(refusal));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("research query budget exhausted (429)");
    expect(alert).not.toHaveTextContent("reason");
  });

  it("shows the released groups of a result", async () => {
    const onRan = await runWith(() => Promise.resolve(RESULT));
    expect(await screen.findByRole("cell", { name: "eng" })).toBeInTheDocument();
    expect(screen.getByText(/2 groups suppressed below 5/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(onRan).toHaveBeenCalledTimes(1);
  });
});
