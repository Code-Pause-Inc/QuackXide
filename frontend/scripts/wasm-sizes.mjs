// Each browser wasm module's size: raw, gzip -9 and brotli -11, one line per
// module ("none" when the file is missing, as on a base commit from before
// the split). With --warn, prints only a GitHub warning per module over its
// brotli target instead. Report only: always exits 0.
//
//   node scripts/wasm-sizes.mjs <wasm dir> [--warn]

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

// Brotli targets, agreed with the maintainer (docs/BENCHMARKS.md, "Targets").
const MODULES = [
  { label: "seal", file: "envelope_bg.wasm", target: 80 * 1024 },
  { label: "enclave-check", file: "enclave_check_bg.wasm", target: 256 * 1024 },
];

const [dir, flag] = process.argv.slice(2);
if (!dir) throw new Error("usage: wasm-sizes.mjs <wasm dir> [--warn]");

for (const { label, file, target } of MODULES) {
  const path = join(dir, file);
  if (!existsSync(path)) {
    if (flag !== "--warn") console.log(`${label} (${file}): none`);
    continue;
  }
  const bytes = readFileSync(path);
  const brotli = brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length;
  if (flag === "--warn") {
    if (brotli > target) {
      console.log(`::warning::${label} is ${brotli} B brotli, over its ${target} B target (docs/BENCHMARKS.md)`);
    }
  } else {
    const gzip = gzipSync(bytes, { level: 9 }).length;
    console.log(`${label} (${file}): ${bytes.length} bytes, ${gzip} gzip, ${brotli} brotli`);
  }
}
