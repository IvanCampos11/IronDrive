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
//    depend on where the checkout or the cargo home is. wasm-bindgen, then
//    wasm-opt (binaryen, pinned like the rest: README.md).
// 2. Workers (crypto, Argon2id, upload, and the Service Worker), bundled
//    one file each. Their SHA-384 and the WASM hashes are compiled into
//    app.js, which fetches them with `integrity` and starts them from
//    exactly those bytes (the Service Worker by URL, after that check).
// 3. app.js and app.css, then index.html with their SRI hashes: the root of
//    trust for the build. preview.html (with preview.css), the document
//    previews open in.
// 4. app-manifest.json: version, then file → SHA-384 for every file.
// 5. Brotli and gzip copies (`<file>.br`, `<file>.gz`), which the server
//    sends with `Content-Encoding`. They aren't in the manifest: browsers
//    check SRI on the decoded bytes, so they're the same files. Their bytes
//    depend on the zlib and brotli inside Node, so CI checks them by
//    decoding (`node build.mjs --check-encoded`), not byte for byte.
//
//   node build.mjs --check-encoded   only check the copies in web/dist
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, brotliDecompressSync, constants as zlib, gunzipSync, gzipSync } from "node:zlib";
import * as esbuild from "esbuild";

const web = dirname(fileURLToPath(import.meta.url));
const repo = resolve(web, "..");
const dist = join(web, "dist");
const wasmOut = join(web, "build", "wasm");
const args = new Set(process.argv.slice(2));

// wasm-opt per module: crypto.wasm runs Argon2id, so it's optimised for
// speed; strength.wasm only for size. The features are the ones rustc
// targets (the module's target_features section says the same).
const WASM_OPT = { crypto: "-O2", strength: "-Oz" };
const WASM_FEATURES = [
  "--enable-simd",
  "--enable-bulk-memory",
  "--enable-nontrapping-float-to-int",
  "--enable-sign-ext",
  "--enable-mutable-globals",
  "--enable-reference-types",
  "--enable-multivalue",
];

// Which files get brotli and gzip copies: text and WASM of at least 1 KiB,
// except the manifest, which lists the files (and isn't one of them).
const ENCODINGS = [
  { ext: ".br", decode: brotliDecompressSync },
  { ext: ".gz", decode: gunzipSync },
];
const encoded = (name, bytes) => name !== "app-manifest.json" && /\.(html|js|css|json|svg|wasm)$/.test(name) && bytes.length >= 1024;
const isEncoding = (name) => ENCODINGS.some((e) => name.endsWith(e.ext));

function encode(name, bytes) {
  const text = !name.endsWith(".wasm");
  return {
    ".br": brotliCompressSync(bytes, {
      params: {
        [zlib.BROTLI_PARAM_QUALITY]: zlib.BROTLI_MAX_QUALITY,
        [zlib.BROTLI_PARAM_MODE]: text ? zlib.BROTLI_MODE_TEXT : zlib.BROTLI_MODE_GENERIC,
        [zlib.BROTLI_PARAM_SIZE_HINT]: bytes.length,
      },
    }),
    ".gz": gzipSync(bytes, { level: 9 }),
  };
}

/** Check the brotli and gzip copies in web/dist: every file that should
 * have them does, and each decodes to exactly its file. */
function checkEncoded() {
  const names = readdirSync(dist);
  const problems = [];
  for (const name of names.filter((n) => !isEncoding(n))) {
    const bytes = readFileSync(join(dist, name));
    const want = encoded(name, bytes);
    for (const { ext, decode } of ENCODINGS) {
      const has = names.includes(name + ext);
      if (has !== want) problems.push(`${name}${ext} ${want ? "is missing" : "shouldn't be there"}`);
      else if (has && !decode(readFileSync(join(dist, name + ext))).equals(bytes)) problems.push(`${name}${ext} doesn't decode to ${name}`);
    }
  }
  for (const name of names.filter(isEncoding)) {
    if (!names.includes(name.slice(0, -3))) problems.push(`${name} has no file to go with`);
  }
  if (problems.length) {
    console.error(problems.join("\n"));
    process.exit(1);
  }
  console.log(`The brotli and gzip copies in web/dist decode to their files.`);
}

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
    const wasm = join(out, "glue_bg.wasm");
    // One thread, so the output can't depend on scheduling.
    execFileSync("wasm-opt", [WASM_OPT[name], ...WASM_FEATURES, "--strip-debug", "--strip-producers", wasm, "-o", wasm], {
      env: { ...process.env, BINARYEN_CORES: "1" },
      stdio: "inherit",
    });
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
  files.set("upload-worker.js", await bundle("src/workers/upload.ts"));
  // The Service Worker: registered by URL, so its hash is checked by the
  // page before registering (src/lib/loader.ts).
  files.set("sw.js", await bundle("src/workers/sw.ts"));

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

  // The document previews open in: no script, only the sandboxed frame the
  // app adds (src/pages/preview.ts). The server gives it its own CSP.
  files.set("preview.css", readFileSync(join(web, "static", "preview.css")));
  const preview = readFileSync(join(web, "static", "preview.html"), "utf8").replace("{{preview.css}}", sri(files.get("preview.css")));
  if (preview.includes("{{")) throw new Error("preview.html has a placeholder left");
  files.set("preview.html", Buffer.from(preview));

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
  const sizes = new Map();
  for (const [name, bytes] of files) {
    if (!encoded(name, bytes)) continue;
    const copies = encode(name, bytes);
    for (const [ext, data] of Object.entries(copies)) writeFileSync(join(dist, name + ext), data);
    sizes.set(name, copies);
  }

  const kib = (n) => `${(n / 1024).toFixed(1)} KiB`;
  const rows = [...files].sort().map(([n, b]) => {
    const c = sizes.get(n);
    return `| ${n} | ${kib(b.length)} | ${c ? kib(c[".gz"].length) : "–"} | ${c ? kib(c[".br"].length) : "–"} |`;
  });
  console.log(`| File | Size | gzip | brotli |\n|---|---|---|---|\n${rows.join("\n")}`);
  console.log(`\nManifest ${sri(files.get("app-manifest.json"))}, ${readdirSync(dist).length} files in web/dist`);
}

if (args.has("--check-encoded")) checkEncoded();
else await main();
