// Browser end to end (#223 stage B): the production build, served against
// enclave-api on the Docker simulated TEE. Run by scripts/test-browser-e2e.sh,
// which starts the stack and the preview and then checks the vault.
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { chromium, type Browser } from "playwright";
import { afterAll, beforeAll, expect, test } from "vitest";

const BASE_URL = process.env.E2E_BASE_URL ?? "http://127.0.0.1:4173";
const OUT_DIR = fileURLToPath(new URL("../.vitest/e2e/", import.meta.url));
const FIXTURE = fileURLToPath(new URL("../../fixtures/parquet/upload-cohort.parquet", import.meta.url));
const DATASET = "upload_cohort";
// `platform_connectors::upload::UPLOAD_MAGIC`, then the header's 4-byte
// big-endian length and the header JSON.
const UPLOAD_MAGIC = "DSU1";

let browser: Browser;

beforeAll(async () => {
  mkdirSync(OUT_DIR, { recursive: true });
  browser = await chromium.launch();
});

afterAll(async () => {
  await browser?.close();
});

test("a steward's upload is sealed in the browser and stored as HPK2 ciphertext", async () => {
  const context = await browser.newContext();
  await context.tracing.start({ screenshots: true, snapshots: true });
  // The crypto worker sends the upload; the context's routes see its requests.
  const uploads: Buffer[] = [];
  await context.route(`**/api/v1/datasets/${DATASET}`, async (route) => {
    const request = route.request();
    if (request.method() === "PUT") uploads.push(request.postDataBuffer() ?? Buffer.alloc(0));
    await route.continue();
  });
  let passed = false;
  try {
    const page = await context.newPage();
    await page.goto(BASE_URL);

    // The Drive tab creates the browser's key and enrolls it.
    await expect
      .poll(() => page.getByRole("heading", { name: "Encryption keys were generated on this device" }).isVisible(), {
        timeout: 60_000,
      })
      .toBe(true);
    await page.getByRole("checkbox").check();
    await page.getByRole("button", { name: "Open my encrypted drive" }).click();

    // The steward's upload, from the Research tab under the same token.
    await page.getByRole("button", { name: "Research", exact: true }).click();
    await page.getByRole("button", { name: "Open portal" }).click();
    await page.getByRole("button", { name: "Upload a dataset" }).click();
    await page.getByLabel("Dataset name").fill(DATASET);
    await page.getByLabel("Parquet file").setInputFiles(FIXTURE);
    const seal = page.getByRole("button", { name: "Seal and upload" });
    await expect.poll(() => seal.isEnabled(), { timeout: 30_000 }).toBe(true);
    await seal.click();

    const status = page.getByRole("status");
    await status.waitFor({ timeout: 60_000 });
    const stored = await status.textContent();
    expect(stored).toContain(`Stored ${DATASET} as`);
    expect(stored).toContain("(HPK2)");

    // What the browser declared, for the vault check.
    expect(uploads, "the upload request was not seen").toHaveLength(1);
    const body = uploads[0]!;
    expect(body.subarray(0, 4).toString("latin1")).toBe(UPLOAD_MAGIC);
    const headerLength = body.readUInt32BE(4);
    const header = JSON.parse(body.subarray(8, 8 + headerLength).toString("utf8")) as unknown;
    writeFileSync(`${OUT_DIR}declared.json`, JSON.stringify(header));
    passed = true;
  } finally {
    // The trace is kept for CI only when the test failed.
    await context.tracing.stop(passed ? {} : { path: `${OUT_DIR}trace.zip` });
    await context.close();
  }
});
