// Runs in the browser. Loads the WASM build with the test vectors compiled
// in, runs them, checks the bindings and the WebCrypto chunk path, and times
// the main operations. The result ends up in window.__result.
import init, * as c from "../pkg-selftest/irondrive_crypto_wasm.js";

const enc = new TextEncoder();
const out = document.getElementById("out");
const log = (line) => { out.textContent += "\n" + line; console.log(line); };

function equal(a, b, what) {
  const x = new Uint8Array(a), y = new Uint8Array(b);
  if (x.length !== y.length || x.some((v, i) => v !== y[i])) throw new Error(`${what}: bytes differ`);
}

function hex(s) {
  return Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
}

function uuid(h) {
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function time(n, f) {
  const t = performance.now();
  for (let i = 0; i < n; i++) f();
  return (performance.now() - t) / n;
}

async function timeAsync(n, f) {
  const t = performance.now();
  for (let i = 0; i < n; i++) await f();
  return (performance.now() - t) / n;
}

async function main() {
  const result = { userAgent: navigator.userAgent, timings: {}, checks: [] };
  const t0 = performance.now();
  await init();
  result.timings.init_ms = performance.now() - t0;

  // 1. Every vector, inside WASM: the same checks as the native tests.
  const t1 = performance.now();
  result.vectors = JSON.parse(c.runVectors());
  result.timings.vectors_ms = performance.now() - t1;
  log(`vectors: ${result.vectors.total} checks`);

  // 2. The bindings.
  const seed = c.randomKey();
  const pk = c.kemPublicKey(seed);
  const info = c.sealInfo("device_slot", JSON.stringify({
    user_id: "0f8fad5b-d9cb-469f-a165-70867728950e", device_id: "7c9e6679-7425-40de-944b-e07fc1f90ae7", ark_version: 1,
  }));
  const ark = c.randomKey();
  const sealed = c.seal(pk, info, ark);
  if (sealed.length !== 1175) throw new Error("seal length");
  equal(c.openSeal(seed, info, sealed), ark, "seal round trip");
  let refused = "";
  try { c.openSeal(seed, enc.encode("other"), sealed); } catch (e) { refused = e.message; }
  if (refused !== "decrypt_failed") throw new Error(`wrong info gave ${refused || "nothing"}`);
  result.checks.push("seal");

  const sigSeed = c.randomKey();
  const sig = c.sign(sigSeed, enc.encode("message"));
  c.verify(c.signingPublicKey(sigSeed), enc.encode("message"), sig);
  result.checks.push("signature");

  // 3. IDE1 through the bindings, and the WebCrypto chunk path (§12.2.2):
  // WebCrypto must make and open exactly the bytes the crate does.
  const vectors = await (await fetch("../../irondrive-crypto/vectors/ide1.json")).json();
  const small = vectors.blobs.find((b) => b.name === "small");
  const header = hex(small.header);
  const k = header[76] * 256 + header[77];
  const chain = header.slice(78, 78 + k);
  const vk = hex(vectors.tree.vk);
  const entry = uuid(vectors.entry_id), version = uuid(small.version_id);
  for (const len of [0, 1, 65535, 65536, 65537, 200000]) {
    const plain = new Uint8Array(len).map((_, i) => (i * 31 + 7) & 255);
    const meta = JSON.stringify({ name: "f.bin", path: [], size: len, mtime: 0, mime: "application/octet-stream", sha256: "00".repeat(32) });
    const fe = new c.FileEncryptor(vk, entry, version, 16, chain, meta, false);
    const head = fe.header();
    const cs = fe.chunkSize();
    const n = Math.max(1, Math.ceil(len / cs));
    const chunks = [];
    for (let i = 0; i < n; i++) chunks.push(fe.encryptChunk(plain.subarray(i * cs, (i + 1) * cs), i === n - 1));
    const blob = new Uint8Array(head.length + chunks.reduce((s, x) => s + x.length, 0));
    blob.set(head, 0);
    chunks.reduce((at, x) => (blob.set(x, at), at + x.length), head.length);
    equal(c.decryptFile(blob, vk, entry, version, undefined), plain, `IDE1 round trip ${len}`);
    const fd = new c.FileDecryptor(head, vk, entry, version, undefined);
    const ck = await crypto.subtle.importKey("raw", fd.contentKey(), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    for (let i = 0; i < n; i++) {
      const params = { name: "AES-GCM", iv: c.chunkNonce(i, i === n - 1), additionalData: fd.headerHash(), tagLength: 128 };
      const opened = await crypto.subtle.decrypt(params, ck, chunks[i]);
      equal(opened, plain.subarray(i * cs, (i + 1) * cs), `WebCrypto decrypt chunk ${i} of ${len}`);
      const made = await crypto.subtle.encrypt(params, ck, plain.subarray(i * cs, (i + 1) * cs));
      equal(made, chunks[i], `WebCrypto encrypt chunk ${i} of ${len}`);
      equal(fd.decryptChunk(i, chunks[i], i === n - 1), opened, `WASM decrypt chunk ${i} of ${len}`);
    }
  }
  equal(c.unwrapChain(header, hex(vectors.tree.root)), vk, "unwrap chain");
  // A reader refuses a blob other than the one it asked for (§5.4).
  const other = uuid(vectors.entry_id.slice(0, 31) + (vectors.entry_id[31] === "0" ? "1" : "0"));
  for (const [args, code] of [[[other, version, undefined], "entry_id_mismatch"], [[entry, other, undefined], "version_id_mismatch"],
                              [[entry, version, other], "rendition_mismatch"]]) {
    let got = "";
    try { new c.FileDecryptor(header, vk, ...args); } catch (e) { got = e.message; }
    if (got !== code) throw new Error(`asking for another blob gave ${got || "nothing"}, expected ${code}`);
  }
  result.checks.push("ide1", "webcrypto", "blob ids");

  // 4. Timings.
  const T = result.timings;
  T.xwing_keygen_ms = time(20, () => c.kemPublicKey(seed));
  T.seal_key_ms = time(20, () => c.seal(pk, info, ark));
  T.open_seal_ms = time(20, () => c.openSeal(seed, info, sealed));
  T.ed25519_sign_ms = time(50, () => c.sign(sigSeed, info));
  const sigPub = c.signingPublicKey(sigSeed);
  T.ed25519_verify_ms = time(50, () => c.verify(sigPub, enc.encode("message"), sig));
  const salt = new Uint8Array(16).fill(1);
  T.argon2id_64mib_ms = time(2, () => c.passwordKeys(1, "correct horse battery staple", salt));
  const mib = new Uint8Array(1 << 20).fill(7);
  const bigMeta = JSON.stringify({ name: "f.bin", path: [], size: 16 << 20, mtime: 0, mime: "application/octet-stream", sha256: "00".repeat(32) });
  const fe = new c.FileEncryptor(vk, entry, version, 20, chain, bigMeta, false);
  const stored = [];
  const tw = performance.now();
  for (let i = 0; i < 16; i++) stored.push(fe.encryptChunk(mib, i === 15));
  T.wasm_encrypt_mib_s = 16 / ((performance.now() - tw) / 1000);
  const fd = new c.FileDecryptor(fe.header(), vk, entry, version, undefined);
  const td = performance.now();
  for (let i = 0; i < 16; i++) fd.decryptChunk(i, stored[i], i === 15);
  T.wasm_decrypt_mib_s = 16 / ((performance.now() - td) / 1000);
  const ck = await crypto.subtle.importKey("raw", fd.contentKey(), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const hh = fd.headerHash();
  const tc = performance.now();
  await timeAsync(16, () => crypto.subtle.encrypt({ name: "AES-GCM", iv: c.chunkNonce(0, false), additionalData: hh, tagLength: 128 }, ck, mib));
  T.webcrypto_encrypt_mib_s = 16 / ((performance.now() - tc) / 1000);
  log(JSON.stringify(T));
  return result;
}

main().then(
  (r) => { window.__result = { ok: true, ...r }; },
  (e) => { log(`FAILED: ${e.message}`); window.__result = { ok: false, error: String(e && e.message || e) }; },
);
