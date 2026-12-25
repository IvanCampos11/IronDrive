// Prints the size of the WASM build: raw, gzip -9 and brotli 11.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const dir = process.argv[2];
let md = "### irondrive-crypto WASM size\n\n| File | Raw | gzip -9 | brotli 11 |\n|---|---|---|---|\n";
const kb = (n) => `${(n / 1024).toFixed(1)} KiB`;
for (const f of readdirSync(dir).filter((f) => f.endsWith(".wasm") || f.endsWith(".js")).sort()) {
  const b = readFileSync(join(dir, f));
  const gz = gzipSync(b, { level: 9 }).length;
  const br = brotliCompressSync(b, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length;
  md += `| ${f} | ${kb(b.length)} | ${kb(gz)} | ${kb(br)} |\n`;
}
console.log(md);
