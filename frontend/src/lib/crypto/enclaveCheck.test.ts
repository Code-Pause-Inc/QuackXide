// The enclave-check module loader. Its own file, since attestation.test.ts
// loads the module before every test and module state lasts per file.

import { describe, expect, it } from "vitest";
import { loadEnclaveCheckModule } from "./enclaveCheck";
import enclaveCheckWasmInline from "./wasm/enclave_check_bg.wasm?url&inline";

describe("loadEnclaveCheckModule", () => {
  it("a failed load is not cached; the next call loads", async () => {
    await expect(loadEnclaveCheckModule("data:application/wasm;base64,AA==")).rejects.toThrow();
    await expect(loadEnclaveCheckModule(enclaveCheckWasmInline)).resolves.toBeUndefined();
  });
});
