// Uploads (e2ee.md §7.1, §12.2.4). Each one gets its own upload Worker,
// which holds that version's content key and encrypts; the page sends the
// transport chunks it hands over (with retries, paused while offline) and
// commits. The session is kept in IndexedDB, so an upload resumes after a
// reload once the same file is picked again.
//
// After every commit the upload is read back: the stored blob is
// downloaded, its header opened in the vault, every chunk decrypted, and
// the plaintext's SHA-256 and size compared with the file that was picked.
// Only then is it reported as uploaded. If what the server stored doesn't
// open to the same bytes, the new version doesn't stay current: a new file
// goes to the trash, a new version is replaced by the one before it and set
// aside, a conflict version is set aside.
import { api, ApiError, current } from "./api";
import { b64, hex, unb64 } from "./bytes";
import { blobSize } from "./chunks";
import { cryptoWorker, WorkerClient } from "./client";
import { openVersion } from "./downloads";
import { childNamed, entry, freshen, keep, library, list, path, pathNames, type Entry, type Version } from "./files";
import { startWorker, wasmModule } from "./loader";
import { CodedError, codeOf } from "./rpc";
import { dropUpload, saveUpload, storedUploads, type OpenUpload, type StoredUpload } from "./upload-store";
import { rollBack } from "./versions";

export type UploadState = "waiting" | "hashing" | "sending" | "committing" | "checking" | "done" | "conflict" | "failed";

/** The file an upload replaces, as the user saw it when picking: a write
 * that lands after that makes this upload a conflict version. */
interface Base {
  id: string;
  etag: string;
  versionId: string | null;
}

export interface Upload {
  key: number;
  name: string;
  folder: string;
  base?: Base;
  size: number;
  state: UploadState;
  paused: boolean;
  done: number;
  total: number;
  message?: string;
  entryId?: string;
  uploadId?: string;
}

interface ServerUpload {
  upload_id: string;
  chunk_size: number;
  total_chunks: number;
  state: "uploading" | "assembled" | "committed" | "released";
  received: { index: number; size: number; sha256: string }[];
}

interface Ready {
  session: OpenUpload;
  contentKey: Uint8Array;
  headerHash: Uint8Array;
  chunkSize: number;
}

const all: Upload[] = [];
const listeners = new Set<() => void>();
let nextKey = 1;

export function uploads(): readonly Upload[] {
  return all;
}

export function onUploads(f: () => void): () => void {
  listeners.add(f);
  return () => listeners.delete(f);
}

function changed(): void {
  for (const f of listeners) f();
}

function set(u: Upload, state: UploadState, message?: string): void {
  u.state = state;
  u.message = message;
  changed();
}

// Three at a time (§12.2.4).
const queue: (() => Promise<void>)[] = [];
let running = 0;

function schedule(job: () => Promise<void>): void {
  queue.push(job);
  pump();
}

function pump(): void {
  while (running < 3 && queue.length) {
    const job = queue.shift() as () => Promise<void>;
    running++;
    void job().finally(() => {
      running--;
      pump();
    });
  }
}

function track(name: string, folder: string, size: number): Upload {
  const u: Upload = { key: nextKey++, name, folder, size, state: "waiting", paused: false, done: 0, total: size };
  all.push(u);
  changed();
  return u;
}

export function pause(u: Upload, paused: boolean): void {
  u.paused = paused;
  changed();
}

/** Upload `files` into `folder`. */
export function uploadFiles(folder: string, files: File[]): void {
  for (const file of files) {
    const u = track(file.name.normalize("NFC"), folder, file.size);
    const seen = childNamed(folder, u.name);
    if (seen?.item.kind === "file") u.base = { id: seen.entry.id, etag: seen.entry.etag, versionId: seen.entry.version?.id ?? null };
    schedule(() => run(u, file));
  }
}

/** `s` with the name and hash from its header, opened in the vault. */
async function describe(s: StoredUpload): Promise<OpenUpload> {
  const o = await library();
  const header = unb64(s.header);
  const open = () =>
    o.worker.call<{ metadata: { name: string; sha256: string } }>("openVersion", [{ id: s.entry_id }, { id: s.version_id, key_record: s.key_record }, header]);
  await list(s.folder_id).catch(() => {});
  // A new file's key isn't in the folder's listing yet.
  if (s.new_entry) await reopen(s).then((r) => r.contentKey.fill(0)).catch(() => {});
  const { metadata } = await open().catch(async () => {
    // Committed, then moved: its key comes with the entry where it is now.
    const e = await api<Entry>("GET", `/e2ee/entries/${encodeURIComponent(s.entry_id)}`);
    await path(e.parent_id);
    await keep(e);
    return open();
  });
  return { ...s, name: metadata.name, sha256: hex(unb64(metadata.sha256)) };
}

/** Uploads a reload interrupted, for the signed-in user. One that can't be
 * opened any more (its folder is gone, say) comes without a name and can
 * only be cancelled. */
export async function unfinished(): Promise<(OpenUpload | StoredUpload)[]> {
  const s = current();
  if (!s) return [];
  const mine = await storedUploads(s.userId);
  const busy = new Set(all.filter((u) => !["done", "failed", "conflict"].includes(u.state)).map((u) => u.uploadId));
  return Promise.all(mine.filter((m) => !busy.has(m.upload_id)).map((m) => describe(m).catch(() => m)));
}

/** Resume `stored` with `file`, which must be the same file. */
export function resume(stored: OpenUpload, file: File | null): void {
  const u = track(stored.name, stored.folder_id, stored.size);
  u.uploadId = stored.upload_id;
  schedule(() => run(u, file, stored));
}

/** Give up an unfinished upload: the server releases what it has. */
export async function cancel(stored: StoredUpload): Promise<void> {
  await api("DELETE", `/e2ee/uploads/${encodeURIComponent(stored.upload_id)}`).catch(() => {});
  await dropUpload(stored.upload_id);
}

const workers = new Set<WorkerClient>();

async function uploadWorker(): Promise<WorkerClient> {
  const [w, module] = await Promise.all([startWorker("upload-worker.js"), wasmModule("crypto.wasm")]);
  const client = new WorkerClient(w);
  workers.add(client);
  await client.call("init", [module]);
  return client;
}

/** Stop every upload (Lock): each Worker holds a version key. Their
 * sessions stay, so they resume once the app is unlocked again. */
export function stopUploads(): void {
  for (const w of workers) w.terminate();
  workers.clear();
}

const sleep = (ms: number) => new Promise((ok) => setTimeout(ok, ms));

async function until(ok: () => boolean): Promise<void> {
  while (!ok()) await sleep(300);
}

function safeMime(file: File): string {
  return /^[\x21-\x7e]{1,100}$/.test(file.type) ? file.type : "application/octet-stream";
}

/** A new session for `file`: a new version of the file of that name, or a new file. */
async function prepare(u: Upload, file: File, sha: string): Promise<Ready> {
  const o = await library();
  const listing = await list(u.folder);
  const same = listing.items.find((i) => i.name === u.name);
  if (same?.kind === "folder") throw new CodedError("name_taken");
  // A new version of the file the user saw; if none was there when they
  // picked it, a new file (a name taken meanwhile gets " (2)" at commit).
  const existing = same && u.base?.id === same.id ? entry(same.id) : undefined;
  const base = existing ? u.base : undefined;
  await freshen(u.folder, existing?.id);
  const req = {
    entry_id: existing?.id,
    parent_id: u.folder,
    name: u.name,
    size: file.size,
    mtime: file.lastModified,
    mime: safeMime(file),
    sha256: sha,
    path: pathNames(u.folder),
  };
  const p = await o.worker.call<{
    entry_id: string;
    version_id: string;
    header: string;
    content_key: string;
    header_hash: string;
    chunk_size: number;
    key_record: string;
    enc_meta: string;
    file_key?: string;
    name?: { enc_name: string; name_key_version: number; name_mac: string };
  }>("prepareUpload", [req]);
  const size = blobSize(unb64(p.header).length, file.size, p.chunk_size);
  const up = await api<ServerUpload>("POST", "/e2ee/uploads", { container_id: o.library.id, entry_id: p.entry_id, version_id: p.version_id, size });
  u.uploadId = up.upload_id;
  const session: OpenUpload = {
    upload_id: up.upload_id,
    user_id: current()?.userId ?? "",
    folder_id: u.folder,
    entry_id: p.entry_id,
    version_id: p.version_id,
    name: u.name,
    size: file.size,
    last_modified: file.lastModified,
    sha256: sha,
    header: p.header,
    key_record: p.key_record,
    enc_meta: p.enc_meta,
    blob_size: size,
    new_entry: p.file_key && p.name ? { parent_id: u.folder, ...p.name, key: p.file_key } : undefined,
    if_match: base?.etag,
    previous_version_id: base?.versionId ?? null,
    created_at: Date.now(),
  };
  await saveUpload(session);
  return { session, contentKey: unb64(p.content_key), headerHash: unb64(p.header_hash), chunkSize: p.chunk_size };
}

/** Open a kept session again in the vault (after a reload). */
async function reopen(s: StoredUpload): Promise<Omit<Ready, "session">> {
  const o = await library();
  await list(s.folder_id);
  const r = await o.worker.call<{ content_key: string; header_hash: string; chunk_size: number }>("resumeUpload", [
    { entry_id: s.entry_id, version_id: s.version_id, header: s.header, key_record: s.key_record, file_key: s.new_entry?.key },
  ]);
  return { contentKey: unb64(r.content_key), headerHash: unb64(r.header_hash), chunkSize: r.chunk_size };
}

/** PUT one transport chunk, retrying with backoff; waits while paused or offline. */
async function putChunk(u: Upload, uploadId: string, index: number, bytes: Uint8Array): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    await until(() => !u.paused && navigator.onLine);
    try {
      await api("PUT", `/e2ee/uploads/${encodeURIComponent(uploadId)}/chunks/${index}`, undefined, undefined, {
        raw: bytes as BodyInit,
        headers: { "content-type": "application/octet-stream" },
      });
      if (u.message) set(u, u.state);
      return;
    } catch (e) {
      const err = e as ApiError;
      if (err.code === "chunk_differs") throw new CodedError("file_changed");
      const again = err.status === 0 || err.status >= 500 || err.status === 429;
      if (!again || attempt >= 6) throw e;
      set(u, u.state, "Connection trouble, trying again…");
      await sleep(Math.min(30_000, 1000 * 2 ** attempt));
    }
  }
}

/** Encrypt and send everything the server doesn't have yet; returns the
 * ciphertext SHA-256 (hex). */
async function send(u: Upload, w: WorkerClient, file: File, r: Ready, up: ServerUpload): Promise<string> {
  set(u, "sending");
  const channel = new MessageChannel();
  channel.port1.onmessage = (e: MessageEvent) => {
    const { index, bytes } = e.data as { index: number; bytes: Uint8Array };
    putChunk(u, up.upload_id, index, bytes).then(
      () => channel.port1.postMessage({ ok: true }),
      (err) => channel.port1.postMessage({ ok: false, code: codeOf(err) }),
    );
  };
  const job = {
    header: unb64(r.session.header),
    contentKey: r.contentKey,
    headerHash: r.headerHash,
    chunkSize: r.chunkSize,
    transportSize: up.chunk_size,
    totalChunks: up.total_chunks,
    received: up.received,
  };
  try {
    return await w.call<string>("send", [file, job, channel.port2], [channel.port2]);
  } finally {
    r.contentKey.fill(0);
    channel.port1.close();
  }
}

interface Committed {
  entry: Entry;
  version: Version;
  conflict: boolean;
}

async function versionOf(entryId: string, versionId: string): Promise<Committed> {
  const [e, h] = await Promise.all([
    api<Entry>("GET", `/e2ee/entries/${encodeURIComponent(entryId)}`),
    api<{ current_version_id: string | null; versions: Version[] }>("GET", `/e2ee/entries/${encodeURIComponent(entryId)}/versions`),
  ]);
  const version = h.versions.find((v) => v.id === versionId);
  if (!version) throw new CodedError("not_found");
  return { entry: e, version, conflict: version.state === "conflict" };
}

async function commit(s: OpenUpload, digest: string): Promise<Committed> {
  const keys = await cryptoWorker();
  const device = current()?.deviceId ?? null;
  const author_sig = await keys.call<string>("signVersion", [
    { entry_id: s.entry_id, version_id: s.version_id, previous_version_id: s.previous_version_id, ciphertext_sha256: digest, enc_meta: s.enc_meta, device_id: device },
  ]);
  const headers: Record<string, string> = { "content-digest": `sha-256=:${b64(hexBytes(digest))}:` };
  if (s.if_match) headers["if-match"] = `"${s.if_match}"`;
  const version = { key_record: s.key_record, enc_meta: s.enc_meta, previous_version_id: s.previous_version_id, device_id: device, author_sig };
  let newEntry = s.new_entry;
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await api<{ entry: Entry; version: Version }>("POST", `/e2ee/uploads/${encodeURIComponent(s.upload_id)}/commit`, { version, entry: newEntry }, undefined, { headers });
      return { ...res, conflict: false };
    } catch (e) {
      const err = e as ApiError;
      const details = err.details as { conflict_version_id?: string } | undefined;
      // Someone else wrote meanwhile: this upload is kept as a conflict version.
      if (err.status === 412 && details?.conflict_version_id) return versionOf(s.entry_id, details.conflict_version_id);
      // Another file took the name meanwhile: the staged blob is kept, so
      // the same commit goes in under another name.
      if (err.code === "name_taken" && newEntry && attempt < 5) {
        const dot = s.name.lastIndexOf(".");
        const name = dot > 0 ? `${s.name.slice(0, dot)} (${attempt + 1})${s.name.slice(dot)}` : `${s.name} (${attempt + 1})`;
        newEntry = { ...newEntry, ...(await keys.call<object>("sealName", [s.entry_id, s.folder_id, name])) };
        continue;
      }
      throw e;
    }
  }
}

function hexBytes(h: string): Uint8Array {
  return new Uint8Array((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
}

// Codes that mean the read-back couldn't run, not that it found something wrong.
const UNREACHABLE = /^(offline|unauthorized|locked|worker_failed|worker_stopped|http_(5\d\d|429))$/;

/** Download what the server stored and check that it opens to the file. */
async function readBack(u: Upload, w: WorkerClient, s: OpenUpload, c: Committed, digest: string | null): Promise<void> {
  set(u, "checking");
  u.done = 0;
  u.total = s.size;
  let problem: string | null = null;
  try {
    const o = await openVersion(c.entry, c.version);
    if (o.metadata.size !== s.size || hex(unb64(o.metadata.sha256)) !== s.sha256) problem = "metadata";
    else if (digest && c.version.sha256 !== digest) problem = "digest";
    else {
      const job = { origin: location.origin, versionId: c.version.id, token: current()?.token, contentKey: o.contentKey, headerHash: o.headerHash, ...o.layout };
      const r = await w.call<{ cipherSha256: string; sha256: string; size: number }>("verify", [job]);
      o.contentKey.fill(0);
      if (r.sha256 !== s.sha256 || r.size !== s.size || r.cipherSha256 !== c.version.sha256) problem = "content";
    }
  } catch (e) {
    const code = codeOf(e);
    if (UNREACHABLE.test(code)) {
      set(u, "failed", "It's uploaded, but the check afterwards couldn't finish. Download it to make sure it opens.");
      return;
    }
    problem = code;
  }
  await dropUpload(s.upload_id);
  if (problem) {
    const done = await rollBack(c, !!s.new_entry).catch(() => false);
    set(
      u,
      "failed",
      "The check after uploading failed: what the server stored doesn't open to your file. " +
        (done ? "It wasn't kept as the current version. " : "Open its versions and restore an older one. ") +
        "Your file on this device is unchanged. Try again.",
    );
    return;
  }
  u.entryId = c.entry.id;
  await keep(c.entry).catch(() => {});
  if (c.conflict) set(u, "conflict", "Someone changed this file meanwhile. Yours is kept as a conflict version: open its versions to choose.");
  else set(u, "done", "Uploaded and checked.");
}

async function run(u: Upload, file: File | null, stored?: OpenUpload): Promise<void> {
  let w: WorkerClient | null = null;
  try {
    w = await uploadWorker();
    const worker = w;
    worker.on("progress", (d) => {
      const p = d as { done: number; total: number };
      u.done = p.done;
      u.total = p.total;
      changed();
    });
    let s = stored;
    if (s) {
      const up = await api<ServerUpload>("GET", `/e2ee/uploads/${encodeURIComponent(s.upload_id)}`).catch(() => null);
      if (up?.state === "committed") return await readBack(u, worker, s, await versionOf(s.entry_id, s.version_id), null);
      if (!up || up.state === "released") {
        await dropUpload(s.upload_id);
        s = undefined;
      }
    }
    if (!file) throw new CodedError("file_needed");
    set(u, "hashing");
    const sha = await worker.call<string>("hash", [file]);
    if (s && (sha !== s.sha256 || file.size !== s.size || file.lastModified !== s.last_modified)) {
      // Not the same file: never encrypt other bytes under the same key.
      await cancel(s);
      s = undefined;
    }
    for (let attempt = 0; ; attempt++) {
      const ready: Ready = s ? { session: s, ...(await reopen(s)) } : await prepare(u, file, sha);
      const up = await api<ServerUpload>("GET", `/e2ee/uploads/${encodeURIComponent(ready.session.upload_id)}`);
      try {
        const digest = await send(u, worker, file, ready, up);
        set(u, "committing");
        const committed = await commit(ready.session, digest);
        return await readBack(u, worker, ready.session, committed, digest);
      } catch (e) {
        const code = codeOf(e);
        // The file changed under us, or the folder moved: start over with
        // a new version and key.
        if ((code === "file_changed" || code === "stale_key") && attempt === 0) {
          await cancel(ready.session);
          s = undefined;
          continue;
        }
        throw e;
      }
    }
  } catch (e) {
    set(u, "failed", uploadMessage(codeOf(e), (e as Error).message));
  } finally {
    if (w) {
      workers.delete(w);
      w.terminate();
    }
  }
}

export function uploadMessage(code: string, fallback?: string): string {
  switch (code) {
    case "quota_exceeded":
      return "There isn't enough space left in your library.";
    case "payload_too_large":
      return "This file is bigger than the server accepts.";
    case "name_taken":
      return "There's already a folder with this name here.";
    case "file_changed":
      return "The file changed while it was uploading. Pick it again.";
    case "file_needed":
      return "Pick the same file again to continue.";
    case "worker_stopped":
      return "Stopped when the app locked. Pick the file again to continue.";
    case "in_trash":
      return "This folder is in the trash.";
    case "offline":
      return "Can't reach the server. It continues when you're back online.";
    default:
      return fallback && fallback !== code ? fallback : `The upload failed (${code}).`;
  }
}
