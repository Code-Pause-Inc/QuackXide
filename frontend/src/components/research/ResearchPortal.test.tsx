import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AccessRequestView,
  BudgetView,
  CatalogView,
  ConnectorView,
  DataDictionaryView,
  DatasetListingView,
  GrantView,
  ListingView,
} from "../../lib/research/client";
import type { KeySetupResult } from "../../lib/crypto/protocol";
import ResearchPortal, { researchKeyState } from "./ResearchPortal";

const api = vi.hoisted(() => ({
  constructed: vi.fn(),
  catalog: vi.fn(),
  connectors: vi.fn(),
  grants: vi.fn(),
  budget: vi.fn(),
  myRequests: vi.fn(),
  requestAccess: vi.fn(),
  publishListing: vi.fn(),
  withdrawListing: vi.fn(),
  approveRequest: vi.fn(),
  denyRequest: vi.fn(),
  topUpBudget: vi.fn(),
  revokeGrant: vi.fn(),
  datasets: vi.fn(),
  deleteDataset: vi.fn(),
  researchQuery: vi.fn(),
}));

const worker = vi.hoisted(() => ({
  constructed: vi.fn(),
  setSession: vi.fn(async () => null),
  uploadDataset: vi.fn(),
  setupKeys: vi.fn(),
  researchQuery: vi.fn(),
  openResearchResult: vi.fn(),
  terminate: vi.fn(),
}));

vi.mock("../../lib/crypto/workerClient", () => ({
  DriveWorkerClient: class {
    constructor() {
      worker.constructed();
    }
    setSession = worker.setSession;
    uploadDataset = worker.uploadDataset;
    setupKeys = worker.setupKeys;
    researchQuery = worker.researchQuery;
    openResearchResult = worker.openResearchResult;
    terminate = worker.terminate;
  },
}));

const footer = vi.hoisted(() => ({ read: vi.fn() }));

vi.mock("../../lib/datasets/footerClient", () => ({ readFooterInWorker: footer.read }));

vi.mock("../../lib/research/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../lib/research/client")>()),
  ResearchClient: class {
    constructor(baseUrl: string, token: string) {
      api.constructed(baseUrl, token);
    }
    catalog = api.catalog;
    connectors = api.connectors;
    grants = api.grants;
    budget = api.budget;
    myRequests = api.myRequests;
    requestAccess = api.requestAccess;
    publishListing = api.publishListing;
    withdrawListing = api.withdrawListing;
    approveRequest = api.approveRequest;
    denyRequest = api.denyRequest;
    topUpBudget = api.topUpBudget;
    revokeGrant = api.revokeGrant;
    datasets = api.datasets;
    deleteDataset = api.deleteDataset;
    researchQuery = api.researchQuery;
  },
}));

const ME = "aaaaaaaa-1111-4222-8333-444455556666";
const STEWARD = "bbbbbbbb-1111-4222-8333-444455556666";
const RESEARCHER = "cccccccc-1111-4222-8333-444455556666";
const STUCK = "dddddddd-1111-4222-8333-444455556666";
const REVOKED = "eeeeeeee-1111-4222-8333-444455556666";
const TOKEN = `e30.${btoa(JSON.stringify({ tid: ME }))}.sig`;
const RAW_ROW = "patient-7731,1962-04-18,E11.9";
const STAMP = "2026-07-30T10:00:00.000Z";

function listing(
  listing_id: string,
  steward_tenant: string,
  connector: string,
  title: string,
  data_dictionary: DataDictionaryView = { table: connector, columns: [] },
): ListingView {
  return {
    listing_id,
    steward_tenant,
    connector,
    title,
    description: `${title} description`,
    license_fee_cents: 120_000,
    compute_rate_cents: 40,
    grant_budget: 50,
    data_dictionary,
    published: true,
    created_at_iso: STAMP,
    updated_at_iso: STAMP,
  };
}

function grant(
  grant_id: string,
  steward_tenant: string,
  researcher_tenant: string,
  connector: string,
): GrantView {
  return {
    grant_id,
    steward_tenant,
    researcher_tenant,
    connector,
    revoked: false,
    created_at_iso: STAMP,
    updated_at_iso: STAMP,
  };
}

function request(
  request_id: string,
  target: ListingView,
  researcher_tenant: string,
  status: AccessRequestView["status"],
  note = "",
): AccessRequestView {
  return {
    request_id,
    listing_id: target.listing_id,
    steward_tenant: target.steward_tenant,
    researcher_tenant,
    connector: target.connector,
    note,
    status,
    created_at_iso: STAMP,
    updated_at_iso: STAMP,
  };
}

const authorizedListing = listing("l-auth", STEWARD, "claims", "Claims aggregates", {
  table: "claims",
  columns: [
    { name: "condition", type: "string", description: "Diagnosis group" },
    { name: "paid_cents", type: "int64", description: "" },
  ],
});
// The API quotes a slug SQL cannot read unquoted.
const pendingListing = listing("l-pending", STEWARD, "labs-2026", "Lab panels", {
  table: '"labs-2026"',
  columns: [{ name: "panel", type: "string", description: "Panel code" }],
});
const deniedListing = listing("l-denied", STEWARD, "imaging", "Imaging metadata");
const openListing = listing("l-open", STEWARD, "survey", "Survey responses");
const ownListing = listing("l-own", ME, "health", "Outcomes registry");

const myGrant = grant("g-mine", STEWARD, ME, "claims");
const issuedGrant = grant("g-issued", ME, RESEARCHER, "health");
const unmeteredGrant = grant("g-unmetered", ME, RESEARCHER, "other");

const catalog: CatalogView = {
  currency: "USD",
  listings: [authorizedListing, pendingListing, deniedListing, openListing, ownListing],
};

// Unexpected fields must never reach the page, whatever the API returns.
const leakyCatalog = { ...catalog, rows: [RAW_ROW], sample: RAW_ROW } as CatalogView;

const quickbooks: ConnectorView = {
  slug: "quickbooks",
  display_name: "QuickBooks",
  kind: "accounting",
  columns: [
    { name: "id", type: "string" },
    { name: "total", type: "float64" },
  ],
};

const budgets: Record<string, BudgetView> = {
  "g-mine": { grant_id: "g-mine", limit: 50, spent: 12, remaining: 38 },
  "g-issued": { grant_id: "g-issued", limit: 20, spent: 5, remaining: 15 },
};

const STORED_VERSION = `01763116830123456789-${"0".repeat(32)}`;
const storedDatasets: DatasetListingView = {
  datasets: [
    {
      dataset: "survey",
      version: STORED_VERSION,
      written_at: "2025-11-14T10:40:30.123Z",
      suite: "HPK2",
      row_cap: null,
      schema: null,
      object_count: 1,
      ciphertext_bytes: 4096,
      objects: ["00000000-aaaa-4bbb-8ccc-000000000001"],
    },
    {
      dataset: "upload_cohorts",
      version: STORED_VERSION,
      written_at: "2025-11-14T10:40:30.123Z",
      suite: "HPK1",
      row_cap: 7,
      schema: [
        { name: "condition", type: "string" },
        { name: "age", type: "int64" },
      ],
      object_count: 1,
      ciphertext_bytes: 1932,
      objects: ["00000000-aaaa-4bbb-8ccc-000000000002"],
    },
  ],
  unfinished_deletions: [],
  dataset_max_bytes: 64 * 1024 * 1024,
};
/** The stored datasets and a QuickBooks connector's. */
const withQuickbooks: DatasetListingView = {
  ...storedDatasets,
  datasets: [
    ...storedDatasets.datasets,
    { ...storedDatasets.datasets[0]!, dataset: "quickbooks", suite: "HPK2" },
  ],
};

const IDENTITY = JSON.stringify(["https://issuer.test", "me", ME]);
const KEY_INFO: KeySetupResult = {
  created: false,
  tenantId: ME,
  hpkeKeyAvailable: true,
  hpkePublicKeyB64: "AAAA",
  fingerprint: "ab12-cd34-ef56-7890",
  identityKey: IDENTITY,
  enrollment: "enrolled",
};

function seed() {
  // A researcher who already set up a key and read the briefing here.
  localStorage.setItem(`research-key-acknowledged:${IDENTITY}`, "1");
  worker.setupKeys.mockResolvedValue(KEY_INFO);
  api.datasets.mockResolvedValue(storedDatasets);
  api.catalog.mockResolvedValue(leakyCatalog);
  api.connectors.mockResolvedValue([quickbooks]);
  api.grants.mockResolvedValue([myGrant, issuedGrant, unmeteredGrant]);
  api.budget.mockImplementation(async (grantId: string) => {
    const budget = budgets[grantId];
    return budget ? { ...budget, rows: [RAW_ROW] } : null;
  });
  api.myRequests.mockResolvedValue([
    request("r-pending", pendingListing, ME, "pending"),
    request("r-denied", deniedListing, ME, "denied"),
    request("r-incoming", ownListing, RESEARCHER, "pending", "IRB-2026-114"),
  ]);
}

async function openPortal() {
  const user = userEvent.setup();
  render(<ResearchPortal />);
  const input = screen.getByPlaceholderText(/bearer jwt/i);
  await user.clear(input);
  await user.click(input);
  await user.paste(TOKEN);
  await user.click(screen.getByRole("button", { name: "Open portal" }));
  return user;
}

/** Approved requests: two on my datasets that did not finish (no grant; a
 *  grant with no budget), one finished, one whose grant I revoked, and my
 *  own request as a researcher, which is not mine to retry. Pending and
 *  denied requests have no grant either, and are not approvals. */
function seedApproved() {
  api.grants.mockResolvedValue([
    myGrant,
    issuedGrant,
    unmeteredGrant,
    { ...grant("g-revoked", ME, REVOKED, "health"), revoked: true },
  ]);
  api.myRequests.mockResolvedValue([
    request("r-stuck", ownListing, STUCK, "approved"),
    request("r-unfunded", listing("l-other", ME, "other", "Other"), RESEARCHER, "approved"),
    request("r-done", ownListing, RESEARCHER, "approved"),
    request("r-revoked", ownListing, REVOKED, "approved"),
    request("r-mine", openListing, ME, "approved"),
    request("r-waiting", listing("l-fresh", ME, "fresh", "Fresh"), RESEARCHER, "pending"),
    request("r-refused", listing("l-gone", ME, "gone", "Gone"), RESEARCHER, "denied"),
  ]);
}

function unfinishedSection() {
  return within(
    screen.getByRole("heading", { name: "Unfinished approvals" }).parentElement!,
  );
}

function catalogItem(title: string) {
  const section = within(screen.getByRole("heading", { name: "Dataset catalog" }).parentElement!);
  return within(section.getByText(title).closest("li")!);
}

function authorizedItem(title: string) {
  const section = within(
    screen.getByRole("heading", { name: "Authorized datasets" }).parentElement!,
  );
  return within(section.getByText(title).closest("li")!);
}

describe("ResearchPortal", () => {
  beforeEach(seed);

  it("requires a token and shows nothing before connecting", () => {
    render(<ResearchPortal />);
    expect(screen.getByRole("button", { name: "Open portal" })).toBeDisabled();
    expect(screen.queryByText("Research data access")).not.toBeInTheDocument();
  });

  it("shows a loading state while the portal loads", async () => {
    api.catalog.mockReturnValue(new Promise(() => {}));
    await openPortal();
    expect(screen.getByRole("button", { name: "Loading…" })).toBeDisabled();
    expect(api.constructed).toHaveBeenCalledWith(expect.any(String), TOKEN);
  });

  it("shows the client's error message and no data when loading fails", async () => {
    api.catalog.mockRejectedValue(new Error("research access is not enabled on this deployment"));
    await openPortal();
    expect(
      await screen.findByText("research access is not enabled on this deployment"),
    ).toBeInTheDocument();
    expect(screen.queryByText("Research data access")).not.toBeInTheDocument();
  });

  it("shows the empty states", async () => {
    api.catalog.mockResolvedValue({ currency: "USD", listings: [] });
    api.grants.mockResolvedValue([]);
    api.myRequests.mockResolvedValue([]);
    await openPortal();
    expect(await screen.findByText(/none yet/i)).toBeInTheDocument();
    expect(screen.getByText("No datasets are currently published.")).toBeInTheDocument();
    expect(screen.getByText(/nothing published/i)).toBeInTheDocument();
    expect(screen.queryByText("Access requests")).not.toBeInTheDocument();
    expect(screen.queryByText("Issued access")).not.toBeInTheDocument();
  });

  it("states the aggregate-only and suppression guarantees", async () => {
    await openPortal();
    expect(
      await screen.findByText(/small cohorts are suppressed before release/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/aggregate-only queries · small-cohort suppression/i),
    ).toBeInTheDocument();
  });

  it("shows query allowances, and marks unavailable ones", async () => {
    await openPortal();
    expect(await screen.findByText("38 of 50 queries left")).toBeInTheDocument();
    expect(screen.getByText("5 of 20 queries used")).toBeInTheDocument();
    expect(screen.getByText("allowance unavailable")).toBeInTheDocument();
  });

  it("never renders dataset rows returned alongside the view", async () => {
    await openPortal();
    await screen.findByText("Research data access");
    expect(document.body.textContent).not.toContain(RAW_ROW);
  });

  it("shows each catalog listing's price and access state", async () => {
    await openPortal();
    await screen.findByText("Research data access");

    expect(catalogItem("Claims aggregates").getByText("Access active")).toBeInTheDocument();
    expect(catalogItem("Claims aggregates").getByText("$1,200")).toBeInTheDocument();
    expect(catalogItem("Claims aggregates").getByText("$0.40 / query")).toBeInTheDocument();
    expect(catalogItem("Lab panels").getByText("Pending")).toBeInTheDocument();
    expect(catalogItem("Imaging metadata").getByText("Declined")).toBeInTheDocument();
    expect(
      catalogItem("Imaging metadata").getByRole("button", { name: "Request again" }),
    ).toBeInTheDocument();
    expect(
      catalogItem("Survey responses").getByRole("button", { name: "Request access" }),
    ).toBeInTheDocument();
    expect(catalogItem("Outcomes registry").getByText("Your dataset")).toBeInTheDocument();
  });

  it("requests access with a trimmed note and reloads", async () => {
    api.requestAccess.mockResolvedValue(request("r-new", openListing, ME, "pending"));
    const user = await openPortal();
    await screen.findByText("Research data access");

    await user.click(
      catalogItem("Survey responses").getByRole("button", { name: "Request access" }),
    );
    const note = screen.getByPlaceholderText(/purpose of access/i);
    expect(note).toHaveAttribute("maxLength", "1000");
    await user.type(note, "  IRB-2026-200 ");
    await user.click(screen.getByRole("button", { name: "Submit request" }));

    expect(api.requestAccess).toHaveBeenCalledExactlyOnceWith("l-open", "IRB-2026-200");
    expect(api.catalog).toHaveBeenCalledTimes(2);
    expect(screen.queryByPlaceholderText(/purpose of access/i)).not.toBeInTheDocument();
  });

  it("keeps the request open and shows the error when it fails", async () => {
    api.requestAccess.mockRejectedValue(new Error("this dataset is no longer available"));
    const user = await openPortal();
    await screen.findByText("Research data access");

    await user.click(
      catalogItem("Survey responses").getByRole("button", { name: "Request access" }),
    );
    await user.click(screen.getByRole("button", { name: "Submit request" }));

    expect(await screen.findByText("this dataset is no longer available")).toBeInTheDocument();
    expect(screen.getByPlaceholderText(/purpose of access/i)).toBeInTheDocument();
  });

  it("lets a steward review incoming requests", async () => {
    api.approveRequest.mockResolvedValue({});
    api.denyRequest.mockRejectedValue(new Error("decline failed (409)"));
    const user = await openPortal();

    const incoming = within((await screen.findByText("“IRB-2026-114”")).closest("li")!);
    expect(incoming.getByText(/researcher cccccccc/)).toBeInTheDocument();

    await user.click(incoming.getByRole("button", { name: "Approve" }));
    expect(api.approveRequest).toHaveBeenCalledWith("r-incoming");

    await user.click(incoming.getByRole("button", { name: "Decline" }));
    expect(api.denyRequest).toHaveBeenCalledWith("r-incoming");
    expect(await screen.findByText("decline failed (409)")).toBeInTheDocument();
  });

  it("lists my approvals that left no grant or no budget", async () => {
    seedApproved();
    await openPortal();
    await screen.findByText("Data stewardship");

    const rows = unfinishedSection().getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByText(/researcher dddddddd/)).toBeInTheDocument();
    expect(within(rows[1]!).getByText("other")).toBeInTheDocument();
    expect(within(rows[1]!).getByText(/researcher cccccccc/)).toBeInTheDocument();
  });

  it("hides the section when every approval finished", async () => {
    api.myRequests.mockResolvedValue([request("r-done", ownListing, RESEARCHER, "approved")]);
    await openPortal();
    await screen.findByText("Data stewardship");
    expect(screen.queryByText("Unfinished approvals")).not.toBeInTheDocument();
  });

  it("does not list a finished approval whose budget failed to load", async () => {
    api.myRequests.mockResolvedValue([request("r-done", ownListing, RESEARCHER, "approved")]);
    api.budget.mockImplementation(async (grantId: string) => {
      if (grantId === "g-issued") throw new Error("failed to load budget standing (502)");
      return budgets[grantId] ?? null;
    });
    await openPortal();
    await screen.findByText("Data stewardship");
    expect(screen.queryByText("Unfinished approvals")).not.toBeInTheDocument();
  });

  it("retries an unfinished approval, and the finished one leaves the list", async () => {
    seedApproved();
    api.approveRequest.mockResolvedValue({});
    const user = await openPortal();
    await screen.findByText("Data stewardship");

    // The retry issues the grant and its budget, so the reload finds both.
    api.grants.mockResolvedValue([
      myGrant,
      issuedGrant,
      unmeteredGrant,
      { ...grant("g-revoked", ME, REVOKED, "health"), revoked: true },
      grant("g-stuck", ME, STUCK, "health"),
    ]);
    api.budget.mockImplementation(async (grantId: string) =>
      grantId === "g-stuck"
        ? { grant_id: "g-stuck", limit: 10, spent: 0, remaining: 10 }
        : (budgets[grantId] ?? null),
    );

    const stuck = within(unfinishedSection().getByText(/researcher dddddddd/).closest("li")!);
    await user.click(stuck.getByRole("button", { name: "Retry approval" }));
    expect(api.approveRequest).toHaveBeenCalledExactlyOnceWith("r-stuck");
    await waitFor(() => expect(unfinishedSection().getAllByRole("listitem")).toHaveLength(1));
    expect(unfinishedSection().queryByText(/researcher dddddddd/)).not.toBeInTheDocument();
  });

  it("shows the error when a retry is refused", async () => {
    seedApproved();
    api.approveRequest.mockRejectedValue(new Error("approve: not found"));
    const user = await openPortal();
    await screen.findByText("Data stewardship");

    const stuck = within(unfinishedSection().getByText(/researcher dddddddd/).closest("li")!);
    await user.click(stuck.getByRole("button", { name: "Retry approval" }));
    expect(await screen.findByText("approve: not found")).toBeInTheDocument();
    expect(stuck.getByRole("button", { name: "Retry approval" })).toBeEnabled();
  });

  it("publishes a listing from the stewardship panel and closes the form", async () => {
    api.publishListing.mockResolvedValue(ownListing);
    const user = await openPortal();

    await user.click(await screen.findByRole("button", { name: "Publish a dataset" }));
    await user.selectOptions(screen.getByLabelText("Dataset"), "survey");
    await user.type(screen.getByPlaceholderText(/listing title/), "Survey waves");
    await user.type(screen.getByPlaceholderText(/license fee/), "100");
    await user.type(screen.getByPlaceholderText(/rate per query/), "0.25");
    await user.click(screen.getByRole("button", { name: "Publish listing" }));

    expect(api.publishListing).toHaveBeenCalledWith({
      connector: "survey",
      title: "Survey waves",
      description: "",
      license_fee_cents: 10_000,
      compute_rate_cents: 25,
      data_dictionary: { columns: [] },
    });
    expect(await screen.findByRole("button", { name: "Publish a dataset" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Dataset")).not.toBeInTheDocument();
  });

  it("lists the stored datasets as ciphertext, from the listing route on every load", async () => {
    const user = await openPortal();
    const list = await screen.findByRole("list", { name: "Stored datasets" });
    expect(within(list).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      expect.stringContaining("survey1 object · 4 KB ciphertext · HPK2 · written 2025-11-14 10:40 UTC"),
      expect.stringContaining("upload_cohorts1 object · 1.9 KB ciphertext · HPK1"),
    ]);
    // A reload reads the route again.
    await user.click(screen.getByRole("button", { name: "Open portal" }));
    await waitFor(() => expect(api.datasets).toHaveBeenCalledTimes(2));
    expect(screen.getByRole("list", { name: "Stored datasets" })).toBeInTheDocument();
  });

  it("keeps the portal usable when the dataset listing fails", async () => {
    api.datasets.mockRejectedValue(new Error("storage is unavailable (503); try again later"));
    await openPortal();
    expect(await screen.findByText(/your datasets could not be loaded/i)).toHaveTextContent(
      "storage is unavailable (503)",
    );
    expect(screen.getByRole("button", { name: "Upload a dataset" })).toBeDisabled();
    expect(screen.getByRole("heading", { name: "Research data access" })).toBeInTheDocument();
  });

  it("seals an upload in the crypto worker under the portal's token, then reloads", async () => {
    const file = new File(["PAR1"], "cohort.parquet");
    footer.read.mockResolvedValue({
      ok: true,
      schema: storedDatasets.datasets[1]!.schema,
      rows: 7,
      footerBytes: 100,
    });
    worker.uploadDataset.mockResolvedValue({
      dataset: "upload_cohorts",
      version: `01800000000000000000-${"1".repeat(32)}`,
      object: "00000000-aaaa-4bbb-8ccc-000000000003",
      suite: "HPK1",
      ciphertextBytes: 56,
    });
    const user = await openPortal();
    await user.click(await screen.findByRole("button", { name: /re-upload upload_cohorts/i }));
    expect(screen.getByLabelText("Dataset name")).toHaveValue("upload_cohorts");
    await user.upload(screen.getByLabelText("Parquet file"), file);
    await user.click(await screen.findByRole("button", { name: "Seal and upload" }));

    await waitFor(() => expect(worker.uploadDataset).toHaveBeenCalledTimes(1));
    expect(worker.setSession).toHaveBeenCalledWith(TOKEN);
    expect(worker.uploadDataset).toHaveBeenCalledWith({
      file,
      dataset: "upload_cohorts",
      schema: storedDatasets.datasets[1]!.schema,
      rowCap: 7,
      currentVersion: STORED_VERSION,
      maxBytes: storedDatasets.dataset_max_bytes,
    });
    await waitFor(() => expect(api.datasets).toHaveBeenCalledTimes(2));
    expect(await screen.findByRole("status")).toHaveTextContent("Stored upload_cohorts");
  });

  it("deletes a stored dataset once confirmed, then reloads without it", async () => {
    api.deleteDataset.mockResolvedValue({
      dataset: "upload_cohorts",
      listings_withdrawn: 0,
      requests_denied: 0,
      grants_revoked: 0,
      manifests_deleted: 1,
      objects_deleted: 2,
    });
    const user = await openPortal();
    const list = await screen.findByRole("list", { name: "Stored datasets" });
    const cohorts = within(within(list).getByText("upload_cohorts").closest("li")!);

    await user.click(cohorts.getByRole("button", { name: "Delete upload_cohorts" }));
    expect(api.deleteDataset).not.toHaveBeenCalled();
    // The reload after the deletion no longer finds it.
    api.datasets.mockResolvedValue({
      ...storedDatasets,
      datasets: storedDatasets.datasets.filter((d) => d.dataset !== "upload_cohorts"),
    });
    await user.click(cohorts.getByRole("button", { name: "Confirm deleting upload_cohorts" }));

    expect(api.deleteDataset).toHaveBeenCalledExactlyOnceWith("upload_cohorts");
    await waitFor(() => expect(api.datasets).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(
        within(screen.getByRole("list", { name: "Stored datasets" })).queryByText("upload_cohorts"),
      ).not.toBeInTheDocument(),
    );
    expect(
      within(screen.getByRole("list", { name: "Stored datasets" })).getByText("survey"),
    ).toBeInTheDocument();
  });

  it("keeps a dataset whose deletion failed, with the error, so it can be deleted again", async () => {
    api.deleteDataset.mockRejectedValueOnce(
      new Error("the deletion did not finish (503); delete it again to finish it"),
    );
    const user = await openPortal();
    const list = await screen.findByRole("list", { name: "Stored datasets" });
    const survey = within(within(list).getByText("survey").closest("li")!);

    await user.click(survey.getByRole("button", { name: "Delete survey" }));
    await user.click(survey.getByRole("button", { name: "Confirm deleting survey" }));
    expect(
      await screen.findByText("the deletion did not finish (503); delete it again to finish it"),
    ).toBeInTheDocument();
    expect(api.datasets).toHaveBeenCalledTimes(1);

    api.deleteDataset.mockResolvedValue({});
    await user.click(survey.getByRole("button", { name: "Delete survey" }));
    await user.click(survey.getByRole("button", { name: "Confirm deleting survey" }));
    expect(api.deleteDataset).toHaveBeenCalledTimes(2);
    expect(api.deleteDataset).toHaveBeenLastCalledWith("survey");
  });

  it("finishes a deletion that did not finish", async () => {
    api.datasets.mockResolvedValue({ ...storedDatasets, unfinished_deletions: ["upload_old"] });
    api.deleteDataset.mockResolvedValue({});
    const user = await openPortal();
    const list = await screen.findByRole("list", { name: "Stored datasets" });
    const old = within(within(list).getByText("upload_old").closest("li")!);
    expect(old.getByText(/deletion did not finish/i)).toBeInTheDocument();

    await user.click(old.getByRole("button", { name: "Finish deleting upload_old" }));
    expect(api.deleteDataset).toHaveBeenCalledExactlyOnceWith("upload_old");
    await waitFor(() => expect(api.datasets).toHaveBeenCalledTimes(2));
  });

  it("tops up and revokes issued access", async () => {
    api.topUpBudget.mockResolvedValue(budgets["g-issued"]);
    api.revokeGrant.mockResolvedValue(issuedGrant);
    const user = await openPortal();

    const issued = within((await screen.findByText("5 of 20 queries used")).closest("li")!);
    const add = issued.getByRole("button", { name: "Add" });
    expect(add).toBeDisabled();
    await user.type(issued.getByPlaceholderText("+ queries"), "10");
    await user.click(add);
    expect(api.topUpBudget).toHaveBeenCalledWith("g-issued", 10);

    await user.click(issued.getByRole("button", { name: "Revoke" }));
    expect(api.revokeGrant).not.toHaveBeenCalled();
    await user.click(issued.getByRole("button", { name: "Confirm revoke" }));
    expect(api.revokeGrant).toHaveBeenCalledWith("g-issued");
  });

  it("shows each listing's data dictionary with its example query", async () => {
    await openPortal();
    await screen.findByText("Research data access");

    const claims = catalogItem("Claims aggregates");
    expect(claims.getByText("Data dictionary · 2 columns")).toBeInTheDocument();
    const rows = within(claims.getByRole("table", { name: "Columns of claims" })).getAllByRole(
      "row",
    );
    expect(rows.map((row) => row.textContent)).toEqual([
      "ColumnTypeDescription",
      "conditionstringDiagnosis group",
      "paid_centsint64",
    ]);
    expect(claims.getByText("SELECT COUNT(*) AS n FROM claims")).toBeInTheDocument();

    // The table name is the API's, quoted where SQL needs it.
    expect(
      catalogItem("Lab panels").getByText('SELECT COUNT(*) AS n FROM "labs-2026"'),
    ).toBeInTheDocument();

    const survey = catalogItem("Survey responses");
    expect(survey.getByText("Data dictionary · columns not described")).toBeInTheDocument();
    expect(survey.getByText(/has not described this dataset’s columns/)).toBeInTheDocument();
    expect(survey.getByText("SELECT COUNT(*) AS n FROM survey")).toBeInTheDocument();
  });

  it("copies the example query, and says so when copying fails", async () => {
    const user = await openPortal();
    await screen.findByText("Research data access");

    const labs = catalogItem("Lab panels");
    await user.click(labs.getByRole("button", { name: "Copy example query" }));
    expect(await navigator.clipboard.readText()).toBe('SELECT COUNT(*) AS n FROM "labs-2026"');
    expect(labs.getByRole("status")).toHaveTextContent("Copied.");

    // Refused, the query is selected for the keyboard to copy instead.
    vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("denied"));
    const claims = catalogItem("Claims aggregates");
    await user.click(claims.getByRole("button", { name: "Copy example query" }));
    expect(await claims.findByRole("alert")).toHaveTextContent("Copying failed");
    expect(window.getSelection()?.toString()).toBe("SELECT COUNT(*) AS n FROM claims");
  });

  it("shows the dictionary on each authorized dataset, and the table once a listing is withdrawn", async () => {
    api.grants.mockResolvedValue([myGrant, grant("g-gone", STEWARD, ME, "gone-2")]);
    await openPortal();
    await screen.findByText("Research data access");

    const claims = authorizedItem("Claims aggregates");
    expect(claims.getByText("Data dictionary · 2 columns")).toBeInTheDocument();
    expect(claims.getByText("Diagnosis group")).toBeInTheDocument();
    // The example, not the query box it prefills.
    expect(claims.getByText("SELECT COUNT(*) AS n FROM claims", { selector: "code" })).toBeInTheDocument();

    // No listing names it now: the slug, quoted, still queries it.
    const gone = authorizedItem("gone-2");
    expect(gone.getByText("Data dictionary · listing withdrawn")).toBeInTheDocument();
    expect(gone.getByText(/withdrew this listing/)).toBeInTheDocument();
    expect(gone.getByText('SELECT COUNT(*) AS n FROM "gone-2"', { selector: "code" })).toBeInTheDocument();
  });

  it("pre-fills a connector dataset's dictionary in the publish form", async () => {
    api.datasets.mockResolvedValue(withQuickbooks);
    api.publishListing.mockResolvedValue(ownListing);
    const user = await openPortal();

    await user.click(await screen.findByRole("button", { name: "Publish a dataset" }));
    await user.selectOptions(screen.getByLabelText("Dataset"), "quickbooks");
    expect(screen.getByRole("textbox", { name: "Column 1 name" })).toHaveValue("id");
    expect(screen.getByRole("textbox", { name: "Column 2 name" })).toHaveValue("total");
    await user.type(screen.getByPlaceholderText(/listing title/), "Invoices");
    await user.type(screen.getByPlaceholderText(/license fee/), "0");
    await user.type(screen.getByPlaceholderText(/rate per query/), "0");
    await user.click(screen.getByRole("button", { name: "Publish listing" }));

    expect(api.publishListing).toHaveBeenCalledWith(
      expect.objectContaining({
        connector: "quickbooks",
        data_dictionary: {
          columns: [
            { name: "id", type: "string", description: "" },
            { name: "total", type: "float64", description: "" },
          ],
        },
      }),
    );
  });

  it("pre-fills an upload's dictionary from the schema it declared", async () => {
    api.publishListing.mockResolvedValue(ownListing);
    const user = await openPortal();

    await user.click(await screen.findByRole("button", { name: "Publish a dataset" }));
    await user.selectOptions(screen.getByLabelText("Dataset"), "upload_cohorts");
    expect(screen.getByText(/Pre-filled from the uploaded file/)).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText(/listing title/), "Cohorts");
    await user.type(screen.getByPlaceholderText(/license fee/), "0");
    await user.type(screen.getByPlaceholderText(/rate per query/), "0");
    await user.click(screen.getByRole("button", { name: "Publish listing" }));

    expect(api.publishListing).toHaveBeenCalledWith(
      expect.objectContaining({
        connector: "upload_cohorts",
        data_dictionary: {
          columns: [
            { name: "condition", type: "string", description: "" },
            { name: "age", type: "int64", description: "" },
          ],
        },
      }),
    );
  });

  it("opens without connector columns, leaving them to the steward", async () => {
    api.datasets.mockResolvedValue(withQuickbooks);
    api.connectors.mockRejectedValue(new Error("failed to load connector columns (502)"));
    const user = await openPortal();

    await user.click(await screen.findByRole("button", { name: "Publish a dataset" }));
    await user.selectOptions(screen.getByLabelText("Dataset"), "quickbooks");
    expect(screen.queryByRole("textbox", { name: "Column 1 name" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add column" })).toBeEnabled();
    expect(screen.queryByText(/failed to load connector columns/)).not.toBeInTheDocument();
  });
});

describe("ResearchPortal key setup and sealed queries", () => {
  const VIEW = {
    rows: [{ condition: "flu", n: 23 }],
    row_count: 1,
    suppressed_rows: 2,
    min_cohort: 11,
    budget_remaining: 37,
    tee_platform: "simulated",
  };
  const RESULT_ID = "fad986e9-b0b7-4108-854a-4c8b415eefe3";

  beforeEach(() => {
    seed();
    worker.setupKeys.mockClear();
    worker.setSession.mockClear();
    worker.researchQuery.mockReset();
    worker.openResearchResult.mockReset();
    api.researchQuery.mockReset();
  });

  it("maps a key setup to the state the portal shows", () => {
    expect(researchKeyState(KEY_INFO, true)).toEqual({ phase: "ready" });
    expect(researchKeyState(KEY_INFO, false)).toEqual({ phase: "gate", info: KEY_INFO });
    expect(researchKeyState({ ...KEY_INFO, enrollment: "refused" }, true)).toMatchObject({ phase: "refused" });
    expect(researchKeyState({ ...KEY_INFO, hpkeKeyAvailable: false, enrollment: "unavailable" }, true)).toEqual({
      phase: "unsupported",
    });
    expect(researchKeyState({ ...KEY_INFO, enrollment: "failed" }, true)).toMatchObject({ phase: "failed" });
    // A key with no service to enroll it with: a development build on the local vault.
    expect(researchKeyState({ ...KEY_INFO, enrollment: "unavailable" }, true)).toEqual({
      phase: "failed",
      error: expect.stringContaining("Set VITE_VAULT_MODE=http"),
    });
  });

  it("sets up the researcher's key in the crypto worker under the portal's token", async () => {
    await openPortal();
    await waitFor(() => expect(worker.setupKeys).toHaveBeenCalledTimes(1));
    expect(worker.setSession).toHaveBeenCalledWith(TOKEN);
    expect(await authorizedItem("Claims aggregates").findByRole("button", { name: "Run query" })).toBeInTheDocument();
  });

  it("sets up no key when the portal has no authorized dataset", async () => {
    api.grants.mockResolvedValue([issuedGrant]);
    await openPortal();
    await screen.findByText(/None yet/);
    expect(worker.setupKeys).not.toHaveBeenCalled();
  });

  it("sets up the key when a later reload first finds a grant, and only once", async () => {
    api.grants.mockResolvedValue([issuedGrant]);
    api.requestAccess.mockResolvedValue(request("r-new", openListing, ME, "pending"));
    const user = await openPortal();
    await screen.findByText(/None yet/);
    expect(worker.setupKeys).not.toHaveBeenCalled();

    // A steward approved meanwhile: the reload after the next action finds the grant.
    api.grants.mockResolvedValue([myGrant, issuedGrant]);
    const requestAccess = async () => {
      await user.click(catalogItem("Survey responses").getByRole("button", { name: "Request access" }));
      await user.click(screen.getByRole("button", { name: "Submit request" }));
    };
    await requestAccess();
    expect(await authorizedItem("Claims aggregates").findByRole("button", { name: "Run query" })).toBeInTheDocument();
    expect(worker.setupKeys).toHaveBeenCalledTimes(1);

    // Later reloads keep the key rather than setting it up again.
    await requestAccess();
    await waitFor(() => expect(api.requestAccess).toHaveBeenCalledTimes(2));
    expect(worker.setupKeys).toHaveBeenCalledTimes(1);
  });

  it("briefs a researcher with the key's fingerprint before the first query on this browser", async () => {
    localStorage.clear();
    const user = await openPortal();
    expect(await screen.findByText("Query results open only on this device")).toBeInTheDocument();
    expect(screen.getByText(KEY_INFO.fingerprint!)).toBeInTheDocument();
    expect(screen.getByText(/If you lose this device/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run query" })).not.toBeInTheDocument();
    const proceed = screen.getByRole("button", { name: "Continue to my datasets" });
    expect(proceed).toBeDisabled();
    await user.click(screen.getByRole("checkbox", { name: /results open only with the key/ }));
    await user.click(proceed);
    expect(await screen.findByRole("button", { name: "Run query" })).toBeInTheDocument();
    expect(localStorage.getItem(`research-key-acknowledged:${IDENTITY}`)).toBe("1");
  });

  it("refuses a second device, with no query box", async () => {
    worker.setupKeys.mockResolvedValue({ ...KEY_INFO, enrollment: "refused" });
    await openPortal();
    expect(await screen.findByText(/keys are on another device/i)).toBeInTheDocument();
    expect(screen.getByText(/run your queries from the original device/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run query" })).not.toBeInTheDocument();
  });

  it("refuses a browser that cannot hold a hybrid key, and sends nothing", async () => {
    worker.setupKeys.mockResolvedValue({
      ...KEY_INFO,
      hpkeKeyAvailable: false,
      hpkePublicKeyB64: null,
      fingerprint: null,
      enrollment: "unavailable",
    });
    await openPortal();
    expect(await screen.findByText(/cannot run the encryption module/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run query" })).not.toBeInTheDocument();
    expect(worker.researchQuery).not.toHaveBeenCalled();
    expect(api.researchQuery).not.toHaveBeenCalled();
  });

  it("retries a key setup that failed", async () => {
    worker.setupKeys.mockRejectedValueOnce(new Error("no session token"));
    const user = await openPortal();
    expect(await screen.findByText(/Your key could not be set up: no session token/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("button", { name: "Run query" })).toBeInTheDocument();
    expect(worker.setupKeys).toHaveBeenCalledTimes(2);
  });

  it("runs a query sealed and renders the result only once the worker opened it", async () => {
    worker.researchQuery.mockResolvedValue({ sealed: { resultId: RESULT_ID } });
    worker.openResearchResult.mockResolvedValue({ result: VIEW });
    const user = await openPortal();
    const item = authorizedItem("Claims aggregates");
    await user.click(await item.findByRole("button", { name: "Run query" }));
    expect(await item.findByRole("cell", { name: "flu" })).toBeInTheDocument();
    expect(item.getByText(/opened in this browser/)).toBeInTheDocument();
    expect(worker.researchQuery).toHaveBeenCalledWith({
      grantId: "g-mine",
      steward: STEWARD,
      connector: "claims",
      sql: expect.stringContaining("claims"),
    });
    expect(worker.openResearchResult).toHaveBeenCalledWith(RESULT_ID);
    expect(api.researchQuery).not.toHaveBeenCalled();
  });

  it("shows nothing of a result the worker discarded", async () => {
    worker.researchQuery.mockResolvedValue({ sealed: { resultId: RESULT_ID } });
    worker.openResearchResult.mockResolvedValue({
      discarded: { step: "signature", message: "the sealed result's signature does not match" },
    });
    const user = await openPortal();
    const item = authorizedItem("Claims aggregates");
    await user.click(await item.findByRole("button", { name: "Run query" }));
    expect(await item.findByText(/The result was discarded unopened/)).toBeInTheDocument();
    expect(item.queryByRole("table", { name: "Query result" })).not.toBeInTheDocument();
  });

  it("shows the API's refusal of a sealed query by its code", async () => {
    worker.researchQuery.mockResolvedValue({
      refused: { status: 429, code: "budget_exhausted", reason: null, message: "exhausted" },
      maybeCharged: false,
    });
    const user = await openPortal();
    const item = authorizedItem("Claims aggregates");
    await user.click(await item.findByRole("button", { name: "Run query" }));
    expect(await item.findByText(/query allowance is used up/)).toBeInTheDocument();
    expect(worker.openResearchResult).not.toHaveBeenCalled();
  });

  it("sends the plain query only when a development build is asked to", async () => {
    api.researchQuery.mockResolvedValue(VIEW);
    const user = await openPortal();
    await user.click(await screen.findByRole("checkbox", { name: /Send queries in the clear/ }));
    const item = authorizedItem("Claims aggregates");
    await user.click(await item.findByRole("button", { name: "Run query" }));
    expect(await item.findByText(/Unsealed result \(development build\)/)).toBeInTheDocument();
    expect(api.researchQuery).toHaveBeenCalledWith(STEWARD, "claims", expect.any(String));
    expect(worker.researchQuery).not.toHaveBeenCalled();
  });
});
