import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { DatasetView } from "../../lib/research/client";
import DatasetList from "./DatasetList";

const VERSION = `01763116830123456789-${"0".repeat(32)}`;

function stored(dataset: string): DatasetView {
  return {
    dataset,
    version: VERSION,
    written_at: "2025-11-14T10:40:30.123Z",
    suite: "HPK2",
    row_cap: null,
    schema: null,
    object_count: 1,
    ciphertext_bytes: 4096,
    objects: ["00000000-aaaa-4bbb-8ccc-000000000001"],
  };
}

const DATASETS = [stored("survey"), stored("upload_cohorts")];

function row(dataset: string) {
  const list = screen.getByRole("list", { name: "Stored datasets" });
  return within(within(list).getByText(dataset).closest("li")!);
}

describe("DatasetList", () => {
  it("deletes a dataset only on the second click, after saying what deleting does", async () => {
    const user = userEvent.setup();
    const onDelete = vi.fn();
    render(<DatasetList datasets={DATASETS} onDelete={onDelete} onReupload={vi.fn()} />);

    const cohorts = row("upload_cohorts");
    expect(cohorts.queryByText(/cannot be undone/)).not.toBeInTheDocument();
    await user.click(cohorts.getByRole("button", { name: "Delete upload_cohorts" }));
    expect(onDelete).not.toHaveBeenCalled();
    expect(cohorts.getByText(/revokes every grant on it/)).toHaveTextContent(
      "This cannot be undone, and its name cannot be used again.",
    );
    // Re-upload is out of reach while the deletion waits for its second click.
    expect(cohorts.queryByRole("button", { name: /re-upload/i })).not.toBeInTheDocument();
    // The other row is untouched.
    expect(row("survey").getByRole("button", { name: "Delete survey" })).toHaveTextContent("Delete");

    await user.click(cohorts.getByRole("button", { name: "Confirm deleting upload_cohorts" }));
    expect(onDelete).toHaveBeenCalledExactlyOnceWith("upload_cohorts");
    expect(cohorts.queryByText(/cannot be undone/)).not.toBeInTheDocument();
  });

  it("warns that deleting a connector's dataset stops that connector syncing", async () => {
    const user = userEvent.setup();
    render(<DatasetList datasets={[stored("odoo"), stored("upload_cohorts")]} onDelete={vi.fn()} />);

    const odoo = row("odoo");
    await user.click(odoo.getByRole("button", { name: "Delete odoo" }));
    expect(odoo.getByText(/revokes every grant on it/)).toHaveTextContent(
      "The odoo connector will not sync for this tenant again.",
    );

    // An upload is no connector: its warning says nothing of syncing.
    const cohorts = row("upload_cohorts");
    await user.click(cohorts.getByRole("button", { name: "Delete upload_cohorts" }));
    expect(cohorts.getByText(/revokes every grant on it/).textContent).not.toMatch(/sync/);
  });

  it("cancels a deletion without deleting anything", async () => {
    const user = userEvent.setup();
    const onDelete = vi.fn();
    render(<DatasetList datasets={DATASETS} onDelete={onDelete} />);

    const survey = row("survey");
    await user.click(survey.getByRole("button", { name: "Delete survey" }));
    await user.click(survey.getByRole("button", { name: "Cancel" }));
    expect(survey.getByRole("button", { name: "Delete survey" })).toHaveTextContent("Delete");
    expect(survey.queryByText(/cannot be undone/)).not.toBeInTheDocument();
    // The next click asks again.
    await user.click(survey.getByRole("button", { name: "Delete survey" }));
    expect(onDelete).not.toHaveBeenCalled();
  });

  it("waits while another action runs, and marks the dataset being deleted", () => {
    render(
      <DatasetList datasets={DATASETS} busy deleting="survey" onDelete={vi.fn()} />,
    );
    expect(row("survey").getByRole("button", { name: "Delete survey" })).toHaveTextContent(
      "Deleting…",
    );
    expect(row("survey").getByRole("button", { name: "Delete survey" })).toBeDisabled();
    expect(row("upload_cohorts").getByRole("button", { name: "Delete upload_cohorts" })).toBeDisabled();
  });

  it("lists a deletion that did not finish, which one click finishes", async () => {
    const user = userEvent.setup();
    const onDelete = vi.fn();
    render(
      <DatasetList datasets={[]} unfinishedDeletions={["upload_old"]} onDelete={onDelete} />,
    );
    expect(screen.queryByText(/no stored datasets/i)).not.toBeInTheDocument();
    const old = row("upload_old");
    expect(old.getByText(/deletion did not finish/i)).toHaveTextContent(
      "Nothing of it can be queried",
    );
    await user.click(old.getByRole("button", { name: "Finish deleting upload_old" }));
    expect(onDelete).toHaveBeenCalledExactlyOnceWith("upload_old");
  });

  it("offers no delete action without a handler", () => {
    render(<DatasetList datasets={DATASETS} unfinishedDeletions={["upload_old"]} />);
    expect(screen.queryByRole("button", { name: /delet/i })).not.toBeInTheDocument();
  });

  it("says so when nothing is stored", () => {
    render(<DatasetList datasets={[]} onDelete={vi.fn()} />);
    expect(screen.getByText(/no stored datasets/i)).toBeInTheDocument();
  });
});
