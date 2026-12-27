// web/verify.mjs: minisign signatures over the app manifest, and checking
// a live server against a release without running the server's code.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkServer, main, verifySignature, VerifyError } from "../verify.mjs";
import { appPath, startServer } from "./helpers.mjs";

const committedKey = readFileSync(fileURLToPath(new URL("../app-manifest.pub", import.meta.url)), "utf8");

/** A minisign key pair made with node:crypto, in minisign's formats. */
function testKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const id = randomBytes(8);
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(12);
  const pub = `untrusted comment: minisign public key\n${Buffer.concat([Buffer.from("Ed"), id, raw]).toString("base64")}\n`;
  const signFile = (bytes, { prehashed = true, comment = "timestamp:1 file:app-manifest.json" } = {}) => {
    const message = prehashed ? createHash("blake2b512").update(bytes).digest() : bytes;
    const sig = sign(null, message, privateKey);
    const global = sign(null, Buffer.concat([sig, Buffer.from(comment)]), privateKey);
    const head = Buffer.concat([Buffer.from(prehashed ? "ED" : "Ed"), id, sig]).toString("base64");
    return `untrusted comment: signature from a test key\n${head}\ntrusted comment: ${comment}\n${global.toString("base64")}\n`;
  };
  return { pub, signFile };
}

const MANIFEST = Buffer.from('{\n  "name": "IronDrive web app",\n  "files": {}\n}\n');

const throwsVerify = (f, status, pattern) =>
  assert.throws(f, (e) => e instanceof VerifyError && e.status === status && pattern.test(e.message));

test("a minisign signature over the manifest verifies, prehashed or not", () => {
  const k = testKey();
  assert.equal(verifySignature(MANIFEST, k.signFile(MANIFEST), k.pub), "timestamp:1 file:app-manifest.json");
  assert.equal(verifySignature(MANIFEST, k.signFile(MANIFEST, { prehashed: false }), k.pub), "timestamp:1 file:app-manifest.json");
});

test("a changed manifest, comment or key doesn't verify", () => {
  const k = testKey();
  const sig = k.signFile(MANIFEST);
  throwsVerify(() => verifySignature(Buffer.concat([MANIFEST, Buffer.from(" ")]), sig, k.pub), 1, /doesn't match the manifest/);
  const comment = sig.replace("trusted comment: timestamp:1", "trusted comment: timestamp:2");
  throwsVerify(() => verifySignature(MANIFEST, comment, k.pub), 1, /trusted comment was changed/);
  throwsVerify(() => verifySignature(MANIFEST, sig, testKey().pub), 1, /different key/);
  throwsVerify(() => verifySignature(MANIFEST, "not a signature\n", k.pub), 2, /isn't a minisign signature/);
});

test("the committed release key rejects signatures from any other key", () => {
  const k = testKey();
  throwsVerify(() => verifySignature(MANIFEST, k.signFile(MANIFEST), committedKey), 1, /different key/);
});

test("signatures made by minisign itself verify", (t) => {
  try {
    execFileSync("minisign", ["-v"], { stdio: "ignore" });
  } catch {
    t.skip("minisign isn't installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "irondrive-minisign-"));
  try {
    const file = join(dir, "app-manifest.json");
    writeFileSync(file, MANIFEST);
    const run = (args) => execFileSync("minisign", args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"], timeout: 30_000 });
    run(["-G", "-W", "-f", "-p", "test.pub", "-s", "test.key"]);
    run(["-S", "-s", "test.key", "-m", file, "-t", "IronDrive test web app"]);
    const pub = readFileSync(join(dir, "test.pub"), "utf8");
    const sig = readFileSync(`${file}.minisig`, "utf8");
    assert.equal(verifySignature(MANIFEST, sig, pub), "IronDrive test web app");
    throwsVerify(() => verifySignature(Buffer.from("{}"), sig, pub), 1, /doesn't match/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

let server;
before(async () => {
  server = await startServer();
});
after(async () => {
  await server?.stop();
});

test("a live server is checked against the signed manifest", async () => {
  const path = await appPath(server);
  const manifest = Buffer.from(await (await fetch(`${server.url}${path}app-manifest.json`)).arrayBuffer());
  const k = testKey();
  const dir = mkdtempSync(join(tmpdir(), "irondrive-verify-"));
  try {
    writeFileSync(join(dir, "key.pub"), k.pub);
    writeFileSync(join(dir, "app-manifest.json.minisig"), k.signFile(manifest));
    writeFileSync(join(dir, "app-manifest.json"), manifest);
    writeFileSync(join(dir, "other.json"), MANIFEST);
    const lines = [];
    await main(["--key", join(dir, "key.pub"), "--sig", join(dir, "app-manifest.json.minisig"), "--url", server.url], (l) => lines.push(l));
    assert.match(lines.join("\n"), /Signature good: the server's manifest/);
    assert.match(lines.join("\n"), new RegExp(`build ${path.split("/")[2]}, .* all \\d+ files match`));

    // Against the release's manifest file instead of a signature.
    const result = await checkServer(server.url, { expect: manifest });
    assert.equal(result.build, path.split("/")[2]);
    await assert.rejects(checkServer(server.url, { expect: MANIFEST }), /isn't the release's/);
    // A signature over another manifest doesn't fit the server's.
    writeFileSync(join(dir, "other.minisig"), k.signFile(MANIFEST));
    await assert.rejects(
      main(["--key", join(dir, "key.pub"), "--sig", join(dir, "other.minisig"), "--url", server.url], () => {}),
      /doesn't match the manifest/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a server whose files don't match is caught", async () => {
  const path = await appPath(server);
  const real = globalThis.fetch;
  // The same server, but one file comes back changed.
  const tampered = async (url, init) => {
    const res = await real(url, init);
    if (String(url).endsWith(`${path}app.js`)) return new Response("alert(1)", { status: 200 });
    return res;
  };
  await assert.rejects(checkServer(server.url, { fetch: tampered }), /don't match the manifest: app\.js/);
});
