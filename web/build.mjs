// Builds the browser app into web/dist (docs/design/e2ee.md §12.2).
//
//   node build.mjs              WASM (cargo + wasm-bindgen), then the app
//   node build.mjs --no-wasm    reuse build/wasm from an earlier run
//
// The output is reproducible: the same sources, lock files and toolchain
// (see README.md) give the same bytes, and CI checks that the committed
// web/dist matches a fresh build. Steps:
//
// 1. The crypto crate twice for wasm32: `crypto` (everything the Workers
//    need) and `strength` (only the password rule with its dictionaries,
//    loaded on password screens). Paths are remapped so the build doesn't
//    depend on where the checkout or the cargo home is.
// 2. Workers, bundled one file each. Their SHA-384 and the WASM hashes are
//    compiled into app.js, which fetches them with `integrity` and starts
//    them from exactly those bytes.
// 3. app.js and app.css, then index.html with their SRI hashes: the root of
//    trust for the build.
// 4. app-manifest.json: version, then file → SHA-384 for every file.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const web = dirname(fileURLToPath(import.meta.url));
const repo = resolve(web, "..");
const dist = join(web, "dist");
const wasmOut = join(web, "build", "wasm");
const args = new Set(process.argv.slice(2));

const sri = (bytes) => "sha384-" + createHash("sha384").update(bytes).digest("base64");

function cargoVersion(manifest) {
  const m = /^version\s*=\s*"([^"]+)"/m.exec(readFileSync(manifest, "utf8"));
  if (!m) throw new Error(`no version in ${manifest}`);
  return m[1];
}

function buildWasm() {
  const cargoHome = process.env.CARGO_HOME || join(homedir(), ".cargo");
  const rustflags = [
    "-D warnings",
    "-C target-feature=+simd128",
    `--remap-path-prefix=${repo}=/irondrive`,
    `--remap-path-prefix=${cargoHome}=/cargo`,
  ].join(" ");
  const env = { ...process.env, RUSTFLAGS: rustflags };
  const built = join(repo, "target", "wasm32-unknown-unknown", "wasm-release", "irondrive_crypto_wasm.wasm");
  for (const [name, features] of [["crypto", []], ["strength", ["--no-default-features", "--features", "strength"]]]) {
    execFileSync("cargo", [
      "build", "-p", "irondrive-crypto-wasm", "--target", "wasm32-unknown-unknown",
      "--profile", "wasm-release", "--locked", ...features,
    ], { cwd: repo, env, stdio: "inherit" });
    const out = join(wasmOut, name);
    rmSync(out, { recursive: true, force: true });
    mkdirSync(out, { recursive: true });
    const input = join(out, "input.wasm");
    copyFileSync(built, input);
    execFileSync("wasm-bindgen", ["--target", "web", "--out-dir", out, "--out-name", "glue", input], { stdio: "inherit" });
    rmSync(input);
  }
}

async function bundle(entry, define = {}) {
  const result = await esbuild.build({
    entryPoints: [join(web, entry)],
    bundle: true,
    write: false,
    format: "iife",
    target: "es2022",
    minify: true,
    legalComments: "none",
    charset: "utf8",
    absWorkingDir: web,
    alias: {
      "wasm-crypto": "./build/wasm/crypto/glue.js",
      "wasm-strength": "./build/wasm/strength/glue.js",
    },
    define,
    // wasm-bindgen's default loader reads import.meta.url; the app always
    // hands it a compiled module instead.
    logOverride: { "empty-import-meta": "silent" },
  });
  return Buffer.from(result.outputFiles[0].contents);
}

async function main() {
  if (!args.has("--no-wasm")) buildWasm();
  for (const name of ["crypto", "strength"]) statSync(join(wasmOut, name, "glue_bg.wasm"));

  const pkg = JSON.parse(readFileSync(join(web, "package.json"), "utf8"));
  const files = new Map();
  files.set("crypto.wasm", readFileSync(join(wasmOut, "crypto", "glue_bg.wasm")));
  files.set("strength.wasm", readFileSync(join(wasmOut, "strength", "glue_bg.wasm")));
  files.set("crypto-worker.js", await bundle("src/workers/crypto.ts"));
  files.set("argon2-worker.js", await bundle("src/workers/argon2.ts"));

  const assets = {};
  for (const [name, bytes] of files) assets[name] = sri(bytes);
  const build = {
    version: pkg.version,
    crypto: cargoVersion(join(repo, "crates", "irondrive-crypto", "Cargo.toml")),
    assets,
  };
  files.set("app.js", await bundle("src/main.ts", { __BUILD__: JSON.stringify(build) }));
  files.set("app.css", readFileSync(join(web, "static", "app.css")));
  files.set("icon.svg", readFileSync(join(web, "static", "icon.svg")));

  const html = readFileSync(join(web, "static", "index.html"), "utf8")
    .replace("{{app.js}}", sri(files.get("app.js")))
    .replace("{{app.css}}", sri(files.get("app.css")));
  if (html.includes("{{")) throw new Error("index.html has a placeholder left");
  files.set("index.html", Buffer.from(html));

  const manifest = {
    name: "IronDrive web app",
    version: pkg.version,
    crypto: build.crypto,
    files: Object.fromEntries([...files.keys()].sort().map((n) => [n, sri(files.get(n))])),
  };
  files.set("app-manifest.json", Buffer.from(JSON.stringify(manifest, null, 2) + "\n"));

  rmSync(dist, { recursive: true, force: true });
  mkdirSync(dist, { recursive: true });
  for (const [name, bytes] of files) writeFileSync(join(dist, name), bytes);

  const { gzipSync, brotliCompressSync } = await import("node:zlib");
  const kib = (n) => `${(n / 1024).toFixed(1)} KiB`;
  const rows = [...files].sort().map(([n, b]) => `| ${n} | ${kib(b.length)} | ${kib(gzipSync(b, { level: 9 }).length)} | ${kib(brotliCompressSync(b).length)} |`);
  console.log(`| File | Size | gzip | brotli |\n|---|---|---|---|\n${rows.join("\n")}`);
  console.log(`\nManifest ${sri(files.get("app-manifest.json"))}, ${readdirSync(dist).length} files in web/dist`);
}

await main();
