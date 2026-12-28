// The folder zip stream (src/workers/zip.ts) against a fake server: a zip
// either holds every file exactly, or the stream fails. A corrupted or
// truncated blob, or a file without a key, never gives a zip that looks
// complete.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildSync } from "esbuild";

const { outputFiles } = buildSync({
  stdin: {
    contents: `export { zipStream, crc32 } from "./workers/zip.ts"; export { encryptChunk } from "./lib/chunks.ts";`,
    resolveDir: new URL("../src/", import.meta.url).pathname,
    loader: "ts",
  },
  bundle: true,
  format: "esm",
  write: false,
});
const { zipStream, crc32, encryptChunk } = await import(`data:text/javascript;base64,${Buffer.from(outputFiles[0].text).toString("base64")}`);

const CHUNK = 1 << 16;
const H = 200;

/** A blob for `plain`: `H` filler header bytes, then the encrypted chunks. */
async function blobFor(plain) {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
  const headerHash = crypto.getRandomValues(new Uint8Array(32));
  const n = Math.max(1, Math.ceil(plain.length / CHUNK));
  const parts = [new Uint8Array(H)];
  for (let i = 0; i < n; i++) parts.push(await encryptChunk(key, headerHash, i, i === n - 1, plain.subarray(i * CHUNK, (i + 1) * CHUNK)));
  const blob = Buffer.concat(parts);
  return { raw, headerHash, blob, layout: { headerLength: H, chunkSize: CHUNK, blobSize: blob.length, size: plain.length } };
}

/** Serve `blobs` (versionId → bytes) for Range requests. */
function serve(blobs) {
  globalThis.fetch = async (url, init) => {
    const id = decodeURIComponent(/versions\/([^/]+)\/blob/.exec(String(url))[1]);
    const m = /bytes=(\d+)-(\d+)/.exec(init.headers.range);
    const body = blobs[id].subarray(Number(m[1]), Number(m[2]) + 1);
    return new Response(body, { status: 206 });
  };
}

async function zipOf(files, { dropKey = false } = {}) {
  const entries = [{ path: "top", dir: true, mtime: Date.now() }];
  const keys = [null];
  for (const [i, f] of files.entries()) {
    entries.push({ path: `top/f${i}`, dir: false, mtime: Date.now(), versionId: `v${i}`, headerHash: f.headerHash, layout: f.layout });
    keys.push(dropKey ? null : await crypto.subtle.importKey("raw", f.raw, "AES-GCM", false, ["decrypt"]));
  }
  return zipStream({ kind: "zip", id: "x", name: "top.zip", token: "t", entries }, keys);
}

async function readAll(stream) {
  return Buffer.from(await new Response(stream).arrayBuffer());
}

const plain = new Uint8Array(3 * CHUNK + 17).map((_, i) => (i * 131 + (i >> 9)) & 0xff);

test("a zip holds every file byte for byte, at the length it announced", async () => {
  const f = await blobFor(plain);
  serve({ v0: f.blob });
  const { stream, length } = await zipOf([f]);
  const bytes = await readAll(stream);
  assert.equal(bytes.length, length);
  assert.ok(bytes.includes(Buffer.from(plain)), "the file is stored as is");
  const crc = Buffer.alloc(4);
  crc.writeUInt32LE(crc32(0, plain));
  assert.ok(bytes.includes(crc), "its CRC is in the zip");
});

test("a corrupted chunk fails the zip", async () => {
  const f = await blobFor(plain);
  const bad = Buffer.from(f.blob);
  bad[H + CHUNK + 16 + 5] ^= 1; // inside chunk 1
  serve({ v0: bad });
  const { stream } = await zipOf([f]);
  await assert.rejects(readAll(stream), /decrypt_failed/);
});

test("a blob cut short fails the zip", async () => {
  const f = await blobFor(plain);
  serve({ v0: f.blob.subarray(0, f.blob.length - CHUNK) });
  const { stream } = await zipOf([f]);
  await assert.rejects(readAll(stream), /truncated/);
});

test("a blob that ends on a chunk boundary early fails the zip", async () => {
  // The server drops the last chunk and says the blob is that much shorter.
  const f = await blobFor(plain);
  const cut = f.blob.subarray(0, H + 3 * (CHUNK + 16));
  serve({ v0: cut });
  const { stream } = await zipOf([{ ...f, layout: { ...f.layout, blobSize: cut.length } }]);
  await assert.rejects(readAll(stream), /invalid_layout|decrypt_failed/);
});

test("chunks swapped around fail the zip", async () => {
  const f = await blobFor(plain);
  const s = CHUNK + 16;
  const swapped = Buffer.concat([f.blob.subarray(0, H), f.blob.subarray(H + s, H + 2 * s), f.blob.subarray(H, H + s), f.blob.subarray(H + 2 * s)]);
  serve({ v0: swapped });
  const { stream } = await zipOf([f]);
  await assert.rejects(readAll(stream), /decrypt_failed/);
});

test("a file without its key fails the zip instead of being written empty", async () => {
  const f = await blobFor(plain);
  serve({ v0: f.blob });
  const { stream } = await zipOf([f], { dropKey: true });
  await assert.rejects(readAll(stream), /missing_file/);
});
