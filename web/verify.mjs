#!/usr/bin/env node
// Checks the E2EE web app against a release (docs/design/e2ee.md §12.2.8),
// without running any of the server's code. Node 20 or later, no packages.
//
//   node web/verify.mjs [--key K] --sig app-manifest.json.minisig app-manifest.json
//       Check the release's minisign signature over its manifest.
//
//   node web/verify.mjs [--key K] --sig app-manifest.json.minisig --url https://drive.example.com
//   node web/verify.mjs --url https://drive.example.com app-manifest.json
//       Check what a server sends: its /app/ build is the hash of its
//       manifest, the manifest is the signed one (or the same bytes as the
//       given file), and every file it serves matches the manifest.
//
// --key defaults to web/app-manifest.pub, the project's release key
// (minisign format; .github/RELEASING.md). Signatures are minisign's:
// Ed25519 over the file (legacy "Ed") or over its BLAKE2b-512 ("ED"), plus
// the signature over the trusted comment.
//
// Exit status: 0 everything matches, 1 something doesn't, 2 bad usage or
// no release key set up yet.
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_KEY = join(dirname(fileURLToPath(import.meta.url)), "app-manifest.pub");
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

export class VerifyError extends Error {
  constructor(message, status = 1) {
    super(message);
    this.status = status;
  }
}

/** The base64 lines of a minisign file (comments dropped). */
function payloadLines(text) {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("untrusted comment:"));
}

/** A minisign public key: `{id, key}` (key ID, 8 bytes; Ed25519 key). */
export function parsePublicKey(text) {
  for (const line of payloadLines(text)) {
    const raw = Buffer.from(line, "base64");
    if (raw.length === 42 && raw.subarray(0, 2).toString("latin1") === "Ed") {
      return { id: raw.subarray(2, 10), key: createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw.subarray(10)]), format: "der", type: "spki" }) };
    }
  }
  throw new VerifyError("There's no release key in this file yet (the project hasn't set one up). See .github/RELEASING.md.", 2);
}

/** A minisign signature file. */
export function parseSignature(text) {
  const lines = text.split(/\r?\n/);
  const at = lines.findIndex((l) => l.startsWith("trusted comment: "));
  const sigLine = payloadLines(lines.slice(0, Math.max(at, 0)).join("\n"))[0];
  if (at < 1 || !sigLine || !lines[at + 1]) throw new VerifyError("That isn't a minisign signature file.", 2);
  const raw = Buffer.from(sigLine, "base64");
  const alg = raw.subarray(0, 2).toString("latin1");
  if (raw.length !== 74 || (alg !== "Ed" && alg !== "ED")) throw new VerifyError("That isn't a minisign signature file.", 2);
  const global = Buffer.from(lines[at + 1].trim(), "base64");
  if (global.length !== 64) throw new VerifyError("That isn't a minisign signature file.", 2);
  return {
    prehashed: alg === "ED",
    id: raw.subarray(2, 10),
    signature: raw.subarray(10),
    trustedComment: lines[at].slice("trusted comment: ".length),
    global,
  };
}

/** Check a minisign signature over `bytes`; returns the trusted comment. */
export function verifySignature(bytes, sigText, keyText) {
  const pub = parsePublicKey(keyText);
  const sig = parseSignature(sigText);
  if (!sig.id.equals(pub.id)) throw new VerifyError("The manifest was signed with a different key than the release key.");
  const message = sig.prehashed ? createHash("blake2b512").update(bytes).digest() : bytes;
  if (!verify(null, message, pub.key, sig.signature)) throw new VerifyError("The signature doesn't match the manifest.");
  const comment = Buffer.concat([sig.signature, Buffer.from(sig.trustedComment, "utf8")]);
  if (!verify(null, comment, pub.key, sig.global)) throw new VerifyError("The signature's trusted comment was changed.");
  return sig.trustedComment;
}

const sri384 = (bytes) => "sha384-" + createHash("sha384").update(bytes).digest("base64");
const buildId = (bytes) => createHash("sha256").update(bytes).digest("hex").slice(0, 16);

/**
 * Check a server's app: `/app/` leads to `/app/<build>/`, `<build>` is the
 * hash of the manifest found there, and every file listed matches. With
 * `expect` (the release's manifest bytes) the manifest must be exactly
 * that. Returns `{build, manifest, files}`.
 */
export async function checkServer(url, { expect, fetch: get = fetch } = {}) {
  const base = new URL(url);
  const start = await get(new URL("/app/", base), { redirect: "manual" });
  const location = start.headers.get("location");
  const m = location && /^\/app\/([0-9a-f]{16})\/$/.exec(new URL(location, base).pathname);
  if (!m) throw new VerifyError(`${base.origin}/app/ didn't lead to a build (HTTP ${start.status}).`);
  const build = m[1];
  const at = (name) => new URL(`/app/${build}/${name}`, base);
  const manifestRes = await get(at("app-manifest.json"), { cache: "no-store" });
  if (!manifestRes.ok) throw new VerifyError(`app-manifest.json: HTTP ${manifestRes.status}`);
  const manifest = Buffer.from(await manifestRes.arrayBuffer());
  if (buildId(manifest) !== build) throw new VerifyError("The build path isn't the hash of the manifest the server sends.");
  if (expect && !manifest.equals(expect)) throw new VerifyError("The server's manifest isn't the release's.");
  const files = JSON.parse(manifest.toString("utf8")).files ?? {};
  const wrong = [];
  for (const [name, sri] of Object.entries(files)) {
    // fetch decodes brotli and gzip, as browsers do before checking SRI.
    const res = await get(at(name), { cache: "no-store" });
    const bytes = Buffer.from(await res.arrayBuffer());
    if (!res.ok || sri384(bytes) !== sri) wrong.push(name);
  }
  // `/app/<build>/` is the page itself.
  const page = Buffer.from(await (await get(at(""), { cache: "no-store" })).arrayBuffer());
  if (files["index.html"] && sri384(page) !== files["index.html"]) wrong.push("/app/<build>/");
  if (wrong.length) throw new VerifyError(`These files don't match the manifest: ${wrong.join(", ")}.`);
  return { build, manifest, files: Object.keys(files).length };
}

function parseArgs(argv) {
  const opts = { key: DEFAULT_KEY, sig: null, url: null, manifest: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--key" || a === "--sig" || a === "--url") {
      if (!argv[i + 1]) throw new VerifyError(`${a} needs a value.`, 2);
      opts[a.slice(2)] = argv[++i];
    } else if (a.startsWith("--")) {
      throw new VerifyError(`Unknown option ${a}.`, 2);
    } else if (!opts.manifest) {
      opts.manifest = a;
    } else {
      throw new VerifyError("Only one manifest file.", 2);
    }
  }
  if (!opts.url && !(opts.sig && opts.manifest)) {
    throw new VerifyError("Usage: node web/verify.mjs [--key K] --sig app-manifest.json.minisig (app-manifest.json | --url https://…)", 2);
  }
  if (opts.url && !opts.sig && !opts.manifest) {
    throw new VerifyError("With --url, also give the release's signature (--sig) or its manifest, to compare against.", 2);
  }
  return opts;
}

export async function main(argv, log = console.log) {
  const opts = parseArgs(argv);
  const local = opts.manifest ? readFileSync(opts.manifest) : null;
  if (local && opts.sig) {
    const comment = verifySignature(local, readFileSync(opts.sig, "utf8"), readFileSync(opts.key, "utf8"));
    log(`Signature good: ${opts.manifest} (${comment})`);
  }
  if (opts.url) {
    const result = await checkServer(opts.url, { expect: local ?? undefined });
    if (!local) {
      const comment = verifySignature(result.manifest, readFileSync(opts.sig, "utf8"), readFileSync(opts.key, "utf8"));
      log(`Signature good: the server's manifest (${comment})`);
    }
    log(`${opts.url}: build ${result.build}, manifest ${sri384(result.manifest)}, all ${result.files} files match.`);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(e instanceof VerifyError ? e.message : e);
    process.exit(e instanceof VerifyError ? e.status : 1);
  });
}
