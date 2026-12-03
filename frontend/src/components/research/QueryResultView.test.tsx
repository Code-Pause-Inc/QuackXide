import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ResearchResultView } from "../../lib/research/client";
import QueryResultView from "./QueryResultView";

const result: ResearchResultView = {
  rows: [
    { condition: "E11", n: 42 },
    { condition: "I10", n: 17 },
  ],
  row_count: 2,
  suppressed_rows: 3,
  min_cohort: 11,
  budget_remaining: 37,
  tee_platform: "amd-sev-snp",
};

describe("QueryResultView", () => {
  it("renders from a plain, already-decoded result object", () => {
    render(<QueryResultView result={result} />);
    const table = screen.getByRole("table", { name: "Query result" });
    expect(within(table).getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "condition",
      "n",
    ]);
    expect(within(table).getByText("E11")).toBeInTheDocument();
    expect(within(table).getByText("42")).toBeInTheDocument();
  });

  it("shows row_count, suppressed_rows, min_cohort and budget_remaining", () => {
    render(<QueryResultView result={result} />);
    const stat = (label: string) => screen.getByText(label).nextElementSibling?.textContent;
    expect(stat("Rows")).toBe("2");
    expect(stat("Suppressed rows")).toBe("3");
    expect(stat("Minimum cohort")).toBe("11");
    expect(stat("Queries left")).toBe("37");
    expect(screen.getByText(/3 groups were withheld/)).toHaveTextContent("fewer than 11 records");
  });

  it("says when nothing was released", () => {
    render(<QueryResultView result={{ ...result, rows: [], row_count: 0, suppressed_rows: 0 }} />);
    expect(screen.getByText("No groups released.")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows a persistent notice for a simulated TEE", () => {
    const { rerender } = render(<QueryResultView result={{ ...result, tee_platform: "simulated" }} />);
    expect(screen.getByRole("note")).toHaveTextContent(
      "Simulated TEE: development only, no hardware protection",
    );
    rerender(<QueryResultView result={result} />);
    expect(screen.queryByText(/Simulated TEE/)).not.toBeInTheDocument();
  });
});
