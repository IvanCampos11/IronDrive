// The Service Worker (e2ee.md §12.2.5): streams decrypted downloads, media
// ranges and zips of folders. The page opens a version in the crypto Worker and hands
// over its content key for one download ID; this worker answers
// `<scope>dl/<id>/<name>` itself: it fetches the ciphertext with `Range`,
// checks and decrypts it chunk by chunk, and streams the plaintext. Keys
// are only ever in memory here, so a stopped worker forgets them; it then
// asks the page that made the download to hand it over again.
import { plaintext, rangeFetcher, type Layout } from "../lib/chunks";
import { zipStream, type ZipJob } from "./zip";

const sw = self as unknown as ServiceWorkerGlobalScope;

/** One download: a file (one version) or a zip of a folder. */
export interface FileJob {
  kind: "file";
  id: string;
  versionId: string;
  token: string;
  contentKey: Uint8Array;
  headerHash: Uint8Array;
  layout: Layout;
  name: string;
  /** Served inline with this type (media); otherwise an attachment. */
  inline?: string;
}

type Job = FileJob | ZipJob;

interface Ready {
  job: Job;
  /** The file's key, or each zip entry's (`null` for folders). */
  keys: (CryptoKey | null)[];
  expires: number;
}

const jobs = new Map<string, Ready>();
// Downloads that haven't started expire; media stays while it's used.
const TTL_MS = 10 * 60 * 1000;

async function importKey(raw: Uint8Array | undefined): Promise<CryptoKey | null> {
  if (!raw) return null;
  const key = await crypto.subtle.importKey("raw", raw as BufferSource, "AES-GCM", false, ["decrypt"]);
  raw.fill(0);
  return key;
}

async function keep(job: Job): Promise<void> {
  const keys = job.kind === "zip" ? await Promise.all(job.entries.map((e) => importKey(e.contentKey))) : [await importKey(job.contentKey)];
  jobs.set(job.id, { job, keys, expires: Date.now() + TTL_MS });
}

sw.addEventListener("install", (e) => e.waitUntil(sw.skipWaiting()));
sw.addEventListener("activate", (e) => e.waitUntil(sw.clients.claim()));

sw.addEventListener("message", (e: ExtendableMessageEvent) => {
  const msg = e.data as { op: string; job?: Job; id?: string };
  const port = e.ports[0];
  e.waitUntil(
    (async () => {
      try {
        if (msg.op === "add" && msg.job) await keep(msg.job);
        else if (msg.op === "forget" && msg.id) jobs.delete(msg.id);
        else if (msg.op === "forget-all") jobs.clear();
        port?.postMessage({ ok: true });
      } catch {
        port?.postMessage({ ok: false });
      }
    })(),
  );
});

/** A job this worker forgot (it was stopped): ask the page that made it. */
async function ask(clientId: string, id: string): Promise<Ready | undefined> {
  const client = clientId ? await sw.clients.get(clientId) : undefined;
  const all = client ? [client] : await sw.clients.matchAll({ type: "window" });
  for (const c of all) {
    const channel = new MessageChannel();
    const answer = new Promise<Job | null>((ok) => {
      const timer = setTimeout(() => ok(null), 5000);
      channel.port1.onmessage = (m) => {
        clearTimeout(timer);
        ok((m.data as { job: Job | null }).job);
      };
    });
    c.postMessage({ op: "resend", id }, [channel.port2]);
    const job = await answer;
    if (job) {
      await keep(job);
      return jobs.get(id);
    }
  }
  return undefined;
}

function text(status: number, body: string, extra: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", ...extra } });
}

/** `Content-Disposition` with an ASCII fallback and the UTF-8 name. */
export function disposition(kind: "inline" | "attachment", name: string): string {
  const ascii = name.replace(/[^\x20-\x7e]|["\\%]/g, "_");
  const utf8 = encodeURIComponent(name).replace(/['()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  return `${kind}; filename="${ascii}"; filename*=UTF-8''${utf8}`;
}

/** One `bytes=` range of `size` bytes: `[from, to)`, `null` for the whole
 * file, or `"bad"` when it can't be satisfied. */
export function parseRange(header: string | null, size: number): [number, number] | null | "bad" {
  if (!header) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
  // Several ranges, or another unit: the whole file (RFC 9110 allows it).
  if (!m) return null;
  const [, a, b] = m;
  if (a === "" && b === "") return "bad";
  if (a === "") {
    const n = Number(b);
    if (n === 0 || size === 0) return "bad";
    return [Math.max(0, size - n), size];
  }
  const from = Number(a);
  if (from >= size) return "bad";
  const to = b === "" ? size : Math.min(size, Number(b) + 1);
  if (to <= from) return "bad";
  return [from, to];
}

const SAFE_HEADERS = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  // Never a document that runs anything, even if it's opened on its own.
  "content-security-policy": "default-src 'none'; sandbox",
  "cross-origin-resource-policy": "same-origin",
};

function serveFile(req: Request, ready: Ready, job: FileJob): Response {
  const size = job.layout.size;
  const range = parseRange(req.headers.get("range"), size);
  if (range === "bad") return text(416, "", { "content-range": `bytes */${size}` });
  const [from, to] = range ?? [0, size];
  const key = ready.keys[0] as CryptoKey;
  const fetchRange = rangeFetcher(`/api/v1/e2ee/versions/${encodeURIComponent(job.versionId)}/blob`, job.token);
  const pieces = plaintext(job.layout, key, job.headerHash, fetchRange, from, to);
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { value, done } = await pieces.next();
        if (done) controller.close();
        else controller.enqueue(value.slice());
      } catch (e) {
        // The browser marks the download as failed and never completes it.
        controller.error(e);
      }
    },
    cancel() {
      void pieces.return(undefined);
    },
  });
  const headers: Record<string, string> = {
    ...SAFE_HEADERS,
    "content-type": job.inline ?? "application/octet-stream",
    "content-disposition": disposition(job.inline ? "inline" : "attachment", job.name),
    "content-length": String(to - from),
    "accept-ranges": "bytes",
  };
  if (range) headers["content-range"] = `bytes ${from}-${to - 1}/${size}`;
  return new Response(body, { status: range ? 206 : 200, headers });
}

async function respond(e: FetchEvent, id: string): Promise<Response> {
  let ready = jobs.get(id);
  if (ready && ready.expires < Date.now()) {
    jobs.delete(id);
    ready = undefined;
  }
  ready ??= await ask(e.clientId || e.resultingClientId, id);
  if (!ready) return text(404, "This download has expired. Go back to IronDrive and start it again.");
  ready.expires = Date.now() + TTL_MS;
  const job = ready.job;
  if (job.kind === "zip") {
    const { stream, length } = zipStream(job, ready.keys);
    return new Response(stream, {
      status: 200,
      headers: {
        ...SAFE_HEADERS,
        "content-type": "application/zip",
        "content-disposition": disposition("attachment", job.name),
        "content-length": String(length),
      },
    });
  }
  return serveFile(e.request, ready, job);
}

sw.addEventListener("fetch", (e: FetchEvent) => {
  const url = new URL(e.request.url);
  const prefix = new URL("dl/", sw.registration.scope);
  if (url.origin !== prefix.origin || !url.pathname.startsWith(prefix.pathname)) return;
  if (e.request.method !== "GET") return;
  const id = url.pathname.slice(prefix.pathname.length).split("/")[0];
  if (!/^[0-9a-f]{32}$/.test(id)) return;
  e.respondWith(respond(e, id));
});
