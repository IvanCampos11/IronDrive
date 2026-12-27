// "Remember this browser" (e2ee.md §12.2.3), inside the crypto Worker. The
// device's two seeds and its device token are stored in IndexedDB,
// encrypted with AES-256-GCM under a non-extractable CryptoKey that is
// stored next to them. No script can read or export that key, but it
// isn't protected on disk: Chromium and Firefox keep its bytes in their
// IndexedDB files (only Safari wraps them with a key from the system
// keychain). So whoever can read this browser profile (a disk without
// encryption, a backup, malware running as the user) can open the seeds,
// and code running in this origin can use the key, so a browser device is
// also only as safe as the code the server sends (§12.2.8).

const DB = "irondrive-e2ee";
const STORE = "device";
const KEY = "this";

/** What the page may know about the stored device. */
export interface DeviceInfo {
  deviceId: string;
  userId: string;
  username: string;
  name: string;
  /** The account's signing key when the browser was remembered: a later
   * unlock that brings another key is refused. */
  sigPub: string;
}

interface Stored extends DeviceInfo {
  key: CryptoKey;
  seedsIv: Uint8Array;
  seeds: ArrayBuffer;
  tokenIv: Uint8Array;
  token: ArrayBuffer;
}

function open(): Promise<IDBDatabase> {
  return new Promise((ok, fail) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => ok(req.result);
    req.onerror = () => fail(req.error);
  });
}

async function run<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((ok, fail) => {
      const tx = db.transaction(STORE, mode);
      const req = f(tx.objectStore(STORE));
      tx.oncomplete = () => ok(req.result);
      tx.onerror = () => fail(tx.error);
      tx.onabort = () => fail(tx.error);
    });
  } finally {
    db.close();
  }
}

const iv = () => crypto.getRandomValues(new Uint8Array(12));
const enc = (key: CryptoKey, nonce: Uint8Array, data: Uint8Array) =>
  crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce as BufferSource }, key, data as BufferSource);
const dec = (key: CryptoKey, nonce: Uint8Array, data: ArrayBuffer) =>
  crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce as BufferSource }, key, data);

/** Store the device. `seeds` is wiped. */
export async function remember(info: DeviceInfo, seeds: Uint8Array, token: string): Promise<void> {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const seedsIv = iv();
  const tokenIv = iv();
  const record: Stored = {
    ...info,
    key,
    seedsIv,
    seeds: await enc(key, seedsIv, seeds),
    tokenIv,
    token: await enc(key, tokenIv, new TextEncoder().encode(token)),
  };
  seeds.fill(0);
  await run("readwrite", (s) => s.put(record, KEY));
}

/** The stored device, its seeds (the caller wipes them) and token. */
export async function load(): Promise<{ info: DeviceInfo; seeds: Uint8Array; token: string } | null> {
  const r = (await run("readonly", (s) => s.get(KEY))) as Stored | undefined;
  if (!r) return null;
  const seeds = new Uint8Array(await dec(r.key, r.seedsIv, r.seeds));
  const token = new TextDecoder().decode(await dec(r.key, r.tokenIv, r.token));
  const { deviceId, userId, username, name, sigPub } = r;
  return { info: { deviceId, userId, username, name, sigPub }, seeds, token };
}

export async function info(): Promise<DeviceInfo | null> {
  const r = (await run("readonly", (s) => s.get(KEY))) as Stored | undefined;
  if (!r) return null;
  const { deviceId, userId, username, name, sigPub } = r;
  return { deviceId, userId, username, name, sigPub };
}

export async function forget(): Promise<void> {
  await run("readwrite", (s) => s.delete(KEY));
}
