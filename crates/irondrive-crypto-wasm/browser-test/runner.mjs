// Serves crates/ over HTTP on localhost and runs test.js in headless
// Chromium, Firefox and WebKit. Prints a table of the timings, and appends
// it to the GitHub job summary when there is one.
import { appendFileSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";

const root = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const types = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".json": "application/json", ".wasm": "application/wasm" };

const server = createServer((req, res) => {
  const path = normalize(join(root, decodeURIComponent(new URL(req.url, "http://x").pathname)));
  if (!path.startsWith(root)) { res.writeHead(403).end(); return; }
  try {
    if (!statSync(path).isFile()) throw new Error("not a file");
    res.writeHead(200, { "content-type": types[extname(path)] || "application/octet-stream" });
    res.end(readFileSync(path));
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const url = `http://localhost:${server.address().port}/irondrive-crypto-wasm/browser-test/index.html`;

const wanted = (process.env.BROWSERS || "chromium,firefox,webkit").split(",");
const engines = { chromium, firefox, webkit };
const results = {};
let failed = false;
for (const name of wanted) {
  const browser = await engines[name].launch();
  try {
    const page = await browser.newPage();
    page.on("console", (m) => console.log(`[${name}] ${m.text()}`));
    page.on("pageerror", (e) => console.log(`[${name}] page error: ${e.message}`));
    await page.goto(url);
    await page.waitForFunction(() => window.__result !== undefined, null, { timeout: 600_000 });
    const r = await page.evaluate(() => window.__result);
    results[name] = r;
    if (!r.ok) { failed = true; console.log(`[${name}] FAILED: ${r.error}`); }
    else console.log(`[${name}] ok: ${r.vectors.total} vector checks, ${r.checks.join(", ")} (${browser.version()})`);
  } finally {
    await browser.close();
  }
}
server.close();

const rows = [
  ["Vectors (all files) run in", "vectors_ms", "ms"],
  ["X-Wing key pair from seed", "xwing_keygen_ms", "ms"],
  ["Seal a 32-byte key", "seal_key_ms", "ms"],
  ["Open a seal", "open_seal_ms", "ms"],
  ["Ed25519 sign", "ed25519_sign_ms", "ms"],
  ["Ed25519 verify", "ed25519_verify_ms", "ms"],
  ["Argon2id, KDF v1 (64 MiB, t=3)", "argon2id_64mib_ms", "ms"],
  ["IDE1 chunks, WASM AES-GCM encrypt", "wasm_encrypt_mib_s", "MiB/s"],
  ["IDE1 chunks, WASM AES-GCM decrypt", "wasm_decrypt_mib_s", "MiB/s"],
  ["IDE1 chunks, WebCrypto encrypt", "webcrypto_encrypt_mib_s", "MiB/s"],
];
const names = Object.keys(results);
let md = `### irondrive-crypto in browsers\n\n| | ${names.join(" | ")} |\n|---|${names.map(() => "---").join("|")}|\n`;
md += `| Vector checks | ${names.map((n) => results[n].ok ? String(results[n].vectors.total) : "FAILED").join(" | ")} |\n`;
for (const [label, key, unit] of rows) {
  md += `| ${label} (${unit}) | ${names.map((n) => results[n].ok ? results[n].timings[key].toFixed(unit === "ms" ? 2 : 0) : "–").join(" | ")} |\n`;
}
console.log(md);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + "\n");
process.exit(failed ? 1 : 0);
