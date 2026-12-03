/// <reference types="vitest/config" />
import { readFileSync } from "node:fs";

import tailwindcss from "@tailwindcss/vite";
import { playwright } from "@vitest/browser-playwright";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type ProxyOptions } from "vite";

import { parsePageHeaders } from "./src/config/pageHeaders";
import { releaseEnvProblems } from "./src/config/release";

// Browsers for the `browser` test project: a comma list in BROWSERS
// (chromium, firefox, webkit), Chromium when unset.
const BROWSERS = ["chromium", "firefox", "webkit"] as const;
type Browser = (typeof BROWSERS)[number];

function browserInstances(list: string | undefined): { browser: Browser }[] {
  return (list?.trim() || "chromium")
    .split(",")
    .map((name) => name.trim())
    .filter((name) => name.length > 0)
    .map((name) => {
      const browser = BROWSERS.find((known) => known === name);
      if (!browser) throw new Error(`BROWSERS: unknown browser "${name}" (use ${BROWSERS.join(", ")})`);
      return { browser };
    });
}

// The page headers the backend also sends (one source of truth). Resolved
// from this file, not the shell's working directory.
const PAGE_HEADERS = parsePageHeaders(
  readFileSync(new URL("../backend/crates/platform-api/page-headers.txt", import.meta.url), "utf8"),
);

// Branding and endpoints come from VITE_* env vars (see .env.example).
export default defineConfig(({ mode }) => {
  // Dev server only: API_PROXY_TARGET has no VITE_ prefix, so it never
  // reaches the bundle. The browser calls the dev server's own origin and
  // the proxy forwards, so no CORS preflight crosses origins.
  const env = loadEnv(mode, ".", "");
  const target = env.API_PROXY_TARGET?.trim() || "http://127.0.0.1:8080";
  const browsers = browserInstances(env.BROWSERS);
  // Release builds (`npm run build:release`, release.yml) refuse
  // development paths (ADR 0009).
  if (mode === "release") {
    const problems = releaseEnvProblems(loadEnv(mode, ".", "VITE_"));
    if (problems.length > 0) {
      throw new Error(`release build refused:\n- ${problems.join("\n- ")}`);
    }
  }
  const proxy: Record<string, ProxyOptions> = Object.fromEntries(
    ["/api", "/admin", "/healthz"].map((prefix) => [prefix, { target, changeOrigin: true }]),
  );
  // Dev only: the simulator's key set (compose publishes it on 127.0.0.1:8070).
  proxy["/sim-attestation"] = {
    target: "http://127.0.0.1:8070",
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/sim-attestation/, ""),
  };

  return {
    plugins: [react(), tailwindcss()],
    // Tests ignore .env files so local tokens and branding cannot change results.
    envDir: mode === "test" ? false : undefined,
    server: {
      port: 5173,
      proxy,
      // Tests load the shared vectors in the repository's fixtures/ (the
      // Parquet schema vectors of ADR 0014 among them); nothing else may
      // reach files outside frontend/.
      ...(mode === "test" ? { fs: { allow: [".", "../fixtures"] } } : {}),
    },
    // Stands in for static serving (#181): the page headers, without the
    // API's Cache-Control: no-store.
    // Release preview must not inherit server.proxy: the page is same-origin.
    preview: {
      headers: PAGE_HEADERS,
      proxy: mode === "release" ? {} : undefined,
    },
    test: {
      projects: [
        {
          extends: true,
          test: {
            name: "node",
            environment: "node",
            include: ["src/**/*.test.ts"],
            exclude: ["src/**/*.browser.test.ts"],
          },
        },
        {
          extends: true,
          test: {
            name: "dom",
            environment: "jsdom",
            include: ["src/**/*.test.tsx"],
            setupFiles: ["src/test/setup.ts"],
          },
        },
        {
          // Real browsers (Playwright): the crypto worker, Web Crypto and
          // IndexedDB. Run with `npm run test:browser`, not `npm test`.
          extends: true,
          test: {
            name: "browser",
            include: ["src/**/*.browser.test.ts"],
            // Timings: `npm run bench:browser`; `vitest run` never picks them up.
            benchmark: { include: ["src/**/*.browser.bench.ts"] },
            browser: {
              enabled: true,
              provider: playwright(),
              headless: true,
              instances: browsers,
              // Failure screenshots and traces land in .vitest/ (CI keeps them).
              trace: { mode: "retain-on-failure", tracesDir: ".vitest/traces" },
            },
          },
        },
        {
          // Browser end to end against the simulated TEE (#223 stage B). Run
          // with scripts/test-browser-e2e.sh, which starts the stack.
          extends: true,
          test: {
            name: "e2e",
            environment: "node",
            include: ["e2e/**/*.e2e.ts"],
            testTimeout: 120_000,
            fileParallelism: false,
          },
        },
        {
          // Wasm envelope seal benchmark in Chromium (docs/BENCHMARKS.md).
          // Run with scripts/bench-wasm-seal.sh, which generates its data.
          extends: true,
          test: {
            name: "seal",
            // Not `*.browser.bench.ts`, the `browser` project's timings: this
            // is a run-mode test over generated data, not a Vitest bench.
            include: ["src/**/*.browser.perf.ts"],
            // One measurement at a time, so files never compete for the CPU.
            fileParallelism: false,
            browser: {
              enabled: true,
              provider: playwright(),
              headless: true,
              instances: [{ browser: "chromium" }],
            },
          },
        },
      ],
    },
  };
});