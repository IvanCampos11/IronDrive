// Downloads and media (e2ee.md §12.2.5). The crypto Worker checks a
// version's header (its IDs and the key commitment) and gives out that one
// version's content key, which goes to the Service Worker for one download
// ID. The page then opens `dl/<id>/<name>`, which the Service Worker answers
// with the decrypted stream; media elements use the same URL with ranges.
// Without a Service Worker, files up to a limit are decrypted into a Blob.
// A folder downloads as a zip the Service Worker writes as it decrypts.
import { current } from "./api";
import { hex, random, unb64 } from "./bytes";
import { headerLength, rangeFetcher, type Layout } from "./chunks";
import { cryptoWorker, WorkerClient } from "./client";
import { entry as cachedEntry, list, type Entry, type Version } from "./files";
import { registerServiceWorker, startWorker, wasmModule } from "./loader";
import { CodedError } from "./rpc";
import { type ZipEntry } from "../workers/zip";
import { safePath } from "./zippath";

/** A version opened in the vault. */
export interface OpenedVersion {
  contentKey: Uint8Array;
  headerHash: Uint8Array;
  layout: Layout;
  metadata: { name: string; size: number; mime: string; mtime: number; sha256: string };
}

function token(): string {
  const t = current()?.token;
  if (!t) throw new CodedError("locked");
  return t;
}

const blobUrl = (versionId: string) => `/api/v1/e2ee/versions/${encodeURIComponent(versionId)}/blob`;

/** The first `H` bytes of a version's blob. */
export async function fetchHeader(versionId: string, blobSize: number): Promise<Uint8Array> {
  const fetchRange = rangeFetcher(blobUrl(versionId), token());
  const prefix = await fetchRange(0, Math.min(blobSize, 65536));
  const h = headerLength(prefix);
  if (prefix.length < h) throw new CodedError("truncated");
  return prefix.slice(0, h);
}

/** Open `version` of `entry` for reading. The vault checks that the header
 * names it (or its source, for a copy) and the key commitment. */
export async function openVersion(entry: Entry, version: Version): Promise<OpenedVersion> {
  const header = await fetchHeader(version.id, version.size);
  const keys = await cryptoWorker();
  const o = await keys.call<{
    content_key: string;
    header_hash: string;
    header_length: number;
    chunk_size: number;
    metadata: OpenedVersion["metadata"];
  }>("openVersion", [entry, version, header]);
  return {
    contentKey: unb64(o.content_key),
    headerHash: unb64(o.header_hash),
    layout: { headerLength: o.header_length, chunkSize: o.chunk_size, blobSize: version.size, size: o.metadata.size },
    metadata: o.metadata,
  };
}

// The Service Worker of this build: registered once, `null` where there is
// none (some private windows).
let worker: Promise<ServiceWorker | null> | null = null;
// How to make each running download's job again (a stopped Service Worker
// asks), and how to wipe the keys in it once it's posted.
interface Factory {
  make(): Promise<object>;
  wipe(job: object): void;
}
const factories = new Map<string, Factory>();

async function setUpWorker(): Promise<ServiceWorker | null> {
  if (!("serviceWorker" in navigator)) return null;
  const reg = await registerServiceWorker();
  for (const r of await navigator.serviceWorker.getRegistrations()) if (r.scope !== reg.scope) void r.unregister();
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) {
    await new Promise<void>((ok) => {
      const timer = setTimeout(ok, 5000);
      navigator.serviceWorker.addEventListener("controllerchange", () => (clearTimeout(timer), ok()), { once: true });
    });
  }
  // A stopped Service Worker asks for a download it forgot.
  navigator.serviceWorker.addEventListener("message", (e: MessageEvent) => {
    const msg = e.data as { op?: string; id?: string };
    const port = e.ports[0];
    if (msg?.op !== "resend" || !port || !msg.id) return;
    const f = factories.get(msg.id);
    (f ? f.make() : Promise.resolve(null)).then(
      (job) => {
        port.postMessage({ job });
        if (job && f) f.wipe(job);
      },
      () => port.postMessage({ job: null }),
    );
  });
  return navigator.serviceWorker.controller ?? reg.active;
}

export function serviceWorker(): Promise<ServiceWorker | null> {
  if (!worker) worker = setUpWorker().catch(() => null);
  return worker;
}

function tell(sw: ServiceWorker, msg: unknown): Promise<void> {
  const channel = new MessageChannel();
  return new Promise((ok, fail) => {
    const timer = setTimeout(() => fail(new CodedError("service_worker")), 10_000);
    channel.port1.onmessage = (e) => {
      clearTimeout(timer);
      if ((e.data as { ok: boolean }).ok) ok();
      else fail(new CodedError("service_worker"));
    };
    sw.postMessage(msg, [channel.port2]);
  });
}

/** WebKit (Safari, and every browser on iOS) doesn't send a `download`
 * link through the Service Worker: the server would answer instead. Its
 * downloads go through a Blob; its media still streams. */
export const WEBKIT = /AppleWebKit\//.test(navigator.userAgent) && !/(Chrome|Chromium)\//.test(navigator.userAgent);

/** Files up to this size open without a Service Worker. */
export const BLOB_LIMIT = /Android|iPhone|iPad/.test(navigator.userAgent) ? 64 << 20 : 256 << 20;

/** A Service Worker URL for `version` of `entry`, as `name`. `inline` is a
 * media type for players; downloads are attachments. `null` without a
 * Service Worker. */
export async function streamUrl(entry: Entry, version: Version, name: string, inline?: string): Promise<string | null> {
  const sw = await serviceWorker();
  if (!sw) return null;
  const id = hex(random(16));
  const make = async () => {
    const o = await openVersion(entry, version);
    return { kind: "file", id, versionId: version.id, token: token(), contentKey: o.contentKey, headerHash: o.headerHash, layout: o.layout, name, inline };
  };
  const wipe = (job: object) => (job as { contentKey: Uint8Array }).contentKey.fill(0);
  const job = await make();
  try {
    await tell(sw, { op: "add", job });
  } finally {
    wipe(job);
  }
  factories.set(id, { make, wipe });
  return new URL(`dl/${id}/${encodeURIComponent(name)}`, location.href).pathname;
}

/** Let the Service Worker forget a download or a player's stream. */
export async function forget(url: string): Promise<void> {
  const id = /\/dl\/([0-9a-f]{32})\//.exec(url)?.[1];
  if (!id) return;
  factories.delete(id);
  const sw = await serviceWorker();
  if (sw) await tell(sw, { op: "forget", id }).catch(() => {});
}

/** Forget every download (Lock and Sign out). */
export async function forgetAll(): Promise<void> {
  factories.clear();
  const sw = worker ? await worker : null;
  if (sw) await tell(sw, { op: "forget-all" }).catch(() => {});
}

/** Decrypt into a Blob in a Worker, for browsers without a Service Worker. */
export async function decryptToBlob(entry: Entry, version: Version, mime: string): Promise<Blob> {
  const o = await openVersion(entry, version);
  if (o.layout.size > BLOB_LIMIT) throw new CodedError("too_large");
  const [w, module] = await Promise.all([startWorker("upload-worker.js"), wasmModule("crypto.wasm")]);
  const client = new WorkerClient(w);
  try {
    await client.call("init", [module]);
    const job = { origin: location.origin, versionId: version.id, token: token(), contentKey: o.contentKey, headerHash: o.headerHash, ...o.layout };
    return await client.call<Blob>("decryptToBlob", [job, mime]);
  } finally {
    client.terminate();
  }
}

/** A link to `url` (from `download`) that saves it as `name`. Chromium
 * sends a link with a `download` attribute straight to the server, past the
 * Service Worker, so Service Worker URLs go without one: their answer is an
 * attachment, so the browser saves it and the page stays. A `blob:` URL
 * needs the attribute for the name. */
export function downloadLink(url: string, name: string): HTMLAnchorElement {
  const a = document.createElement("a");
  a.href = url;
  if (url.startsWith("blob:")) a.download = name;
  return a;
}

/** Start a download of `version` of `entry` as `name`. Returns the URL the
 * download came from (offered again as "Retry"). */
export async function download(entry: Entry, version: Version, name: string): Promise<string> {
  let url = WEBKIT ? null : await streamUrl(entry, version, name);
  if (!url) {
    if (version.size > BLOB_LIMIT + (1 << 20)) throw new CodedError("too_large");
    url = URL.createObjectURL(await decryptToBlob(entry, version, "application/octet-stream"));
  }
  const a = downloadLink(url, name);
  a.hidden = true;
  document.body.appendChild(a);
  a.click();
  a.remove();
  return url;
}

/** Folders and files below a zip's top folder: names as paths, each file
 * opened in the vault (header and key commitment checked). */
async function zipEntries(folder: string, prefix: string[], out: ZipEntry[]): Promise<ZipEntry[]> {
  if (out.length > 50_000 || prefix.length > 64) throw new CodedError("too_many");
  out.push({ path: safePath(prefix), dir: true, mtime: Date.now() });
  const listing = await list(folder);
  for (const it of listing.items) {
    if (it.error || it.name === undefined) throw new CodedError(it.error ?? "malformed");
    const path = [...prefix, it.name];
    if (it.kind === "folder") {
      await zipEntries(it.id, path, out);
      continue;
    }
    const e = cachedEntry(it.id);
    // Never a zip that silently leaves a file out.
    if (!e?.version) throw new CodedError("missing_file");
    const o = await openVersion(e, e.version);
    out.push({ path: safePath(path), dir: false, mtime: o.metadata.mtime, versionId: e.version.id, contentKey: o.contentKey, headerHash: o.headerHash, layout: o.layout });
  }
  return out;
}

/** Download the folder `folderId` as `<name>.zip`. Needs a Service Worker. */
export async function downloadZip(folderId: string, name: string): Promise<string> {
  const sw = await serviceWorker();
  if (!sw) throw new CodedError("no_service_worker");
  const id = hex(random(16));
  const make = async () => ({ kind: "zip", id, name: `${name}.zip`, token: token(), entries: await zipEntries(folderId, [name], []) });
  const wipe = (job: object) => (job as { entries: ZipEntry[] }).entries.forEach((e) => e.contentKey?.fill(0));
  const job = await make();
  try {
    await tell(sw, { op: "add", job });
  } finally {
    wipe(job);
  }
  factories.set(id, { make, wipe });
  const url = new URL(`dl/${id}/${encodeURIComponent(name)}.zip`, location.href).pathname;
  const a = downloadLink(url, `${name}.zip`);
  a.hidden = true;
  document.body.appendChild(a);
  a.click();
  a.remove();
  return url;
}
