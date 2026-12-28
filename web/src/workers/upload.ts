// An upload Worker (e2ee.md §12.2.1, §12.2.4): one per upload, holding one
// version's content key and nothing else. It reads the file twice: once
// for the plaintext SHA-256 the metadata carries, then to encrypt it in
// crypto chunks with WebCrypto AES-GCM (byte for byte what the crate makes)
// and hand the ciphertext to the page in transport chunks, which the page
// sends. It keeps a running SHA-256 of the ciphertext for the commit's
// Content-Digest.
//
// Resuming (§7.1): it encrypts the file again from the start and compares
// every transport chunk the server already has with the SHA-256 the server
// recorded, before anything new goes out. Any difference means the file
// changed (`file_changed`): the page drops the session and starts over with
// a new version, since the same key and nonces must never encrypt other
// plaintext.
//
// After the commit it reads back what the server stored (`verify`): the
// whole blob, every chunk decrypted and checked, the plaintext hashed, so
// the page only reports success for a file that opens to exactly what was
// picked.
import init, { Sha256Hasher } from "wasm-crypto";
import { hex } from "../lib/bytes";
import { encryptChunk, plaintext, rangeFetcher, type FetchRange } from "../lib/chunks";
import { CodedError, emit, reportViolations, serve } from "../lib/rpc";

const scope = self as unknown as DedicatedWorkerGlobalScope;
reportViolations(scope);

/** What the page hands over for one upload. */
export interface SendJob {
  header: Uint8Array;
  contentKey: Uint8Array;
  headerHash: Uint8Array;
  /** Plaintext bytes per crypto chunk. */
  chunkSize: number;
  /** Bytes per transport chunk. */
  transportSize: number;
  totalChunks: number;
  /** What the server has: transport chunk index and the SHA-256 it computed. */
  received: { index: number; sha256: string }[];
}

/** What the page hands over to read a stored version back. */
export interface ReadJob {
  /** The page's origin: a Worker started from a `blob:` URL can't resolve
   * `/api/…` on its own. */
  origin: string;
  versionId: string;
  token: string;
  contentKey: Uint8Array;
  headerHash: Uint8Array;
  headerLength: number;
  chunkSize: number;
  blobSize: number;
  size: number;
}

/** Reads a stream in exact pieces of `size` bytes (the last may be short). */
async function* pieces(stream: ReadableStream<Uint8Array>, size: number): AsyncGenerator<Uint8Array> {
  const reader = stream.getReader();
  let buf = new Uint8Array(size);
  let fill = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    let off = 0;
    while (off < value.length) {
      const n = Math.min(value.length - off, size - fill);
      buf.set(value.subarray(off, off + n), fill);
      fill += n;
      off += n;
      if (fill === size) {
        yield buf;
        buf = new Uint8Array(size);
        fill = 0;
      }
    }
  }
  if (fill > 0) yield buf.subarray(0, fill);
}

/** Hand one transport chunk to the page and wait until it's sent. */
function deliver(port: MessagePort, index: number, bytes: Uint8Array): Promise<void> {
  return new Promise((ok, fail) => {
    port.onmessage = (e: MessageEvent) => {
      const r = e.data as { ok: boolean; code?: string };
      if (r.ok) ok();
      else fail(new CodedError(r.code ?? "upload_failed"));
    };
    port.postMessage({ index, bytes }, [bytes.buffer as ArrayBuffer]);
  });
}

function importKey(raw: Uint8Array, use: KeyUsage): Promise<CryptoKey> {
  const key = crypto.subtle.importKey("raw", raw as BufferSource, "AES-GCM", false, [use]);
  raw.fill(0);
  return key;
}

serve(scope, {
  async init(module: WebAssembly.Module) {
    await init({ module_or_path: module });
  },

  /** SHA-256 of the file's bytes, hex. */
  async hash(file: File) {
    const hasher = new Sha256Hasher();
    try {
      let done = 0;
      for await (const piece of pieces(file.stream(), 1 << 20)) {
        hasher.update(piece);
        done += piece.length;
        emit(scope, "progress", { phase: "hash", done, total: file.size });
      }
      if (done !== file.size) throw new CodedError("file_changed");
      return hex(hasher.digest());
    } finally {
      hasher.free();
    }
  },

  /** Encrypt `file` and hand it to the page over `port`; returns the
   * ciphertext SHA-256, hex. */
  async send(file: File, job: SendJob, port: MessagePort) {
    const key = await importKey(job.contentKey, "encrypt");
    const have = new Map(job.received.map((r) => [r.index, r.sha256]));
    const hasher = new Sha256Hasher();
    const total = job.header.length + file.size + 16 * Math.max(1, Math.ceil(file.size / job.chunkSize));
    let buf = new Uint8Array(job.transportSize);
    let fill = 0;
    let index = 0;
    let done = 0;

    const flush = async () => {
      const chunk = fill === buf.length ? buf : buf.slice(0, fill);
      buf = new Uint8Array(job.transportSize);
      fill = 0;
      const known = have.get(index);
      if (known !== undefined) {
        const sha = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", chunk as BufferSource)));
        if (known !== sha) throw new CodedError("file_changed");
      } else {
        await deliver(port, index, chunk);
      }
      done += chunk.length;
      emit(scope, "progress", { phase: "send", done, total });
      index++;
    };
    const push = async (bytes: Uint8Array) => {
      hasher.update(bytes);
      let off = 0;
      while (off < bytes.length) {
        const n = Math.min(bytes.length - off, buf.length - fill);
        buf.set(bytes.subarray(off, off + n), fill);
        fill += n;
        off += n;
        if (fill === buf.length) await flush();
      }
    };

    try {
      await push(job.header);
      const chunks = Math.max(1, Math.ceil(file.size / job.chunkSize));
      let i = 0;
      for await (const piece of pieces(file.stream(), job.chunkSize)) {
        if (i >= chunks) throw new CodedError("file_changed");
        await push(await encryptChunk(key, job.headerHash, i, i === chunks - 1, piece));
        i++;
      }
      if (file.size === 0) {
        await push(await encryptChunk(key, job.headerHash, 0, true, new Uint8Array(0)));
        i = 1;
      }
      if (i !== chunks) throw new CodedError("file_changed");
      if (fill > 0) await flush();
      if (index !== job.totalChunks) throw new CodedError("file_changed");
      return hex(hasher.digest());
    } finally {
      hasher.free();
      port.close();
    }
  },

  /** Read a stored version back: the ciphertext's SHA-256 and the
   * plaintext's SHA-256 and size, every chunk checked on the way. */
  async verify(job: ReadJob) {
    const key = await importKey(job.contentKey, "decrypt");
    const cipher = new Sha256Hasher();
    const plain = new Sha256Hasher();
    try {
      const fetchRange = rangeFetcher(`${job.origin}/api/v1/e2ee/versions/${encodeURIComponent(job.versionId)}/blob`, job.token);
      const hashed: FetchRange = async (start, end) => {
        const bytes = await fetchRange(start, end);
        cipher.update(bytes);
        return bytes;
      };
      const header = await fetchRange(0, job.headerLength);
      if (header.length !== job.headerLength) throw new CodedError("truncated");
      cipher.update(header);
      const layout = { headerLength: job.headerLength, chunkSize: job.chunkSize, blobSize: job.blobSize, size: job.size };
      let size = 0;
      for await (const piece of plaintext(layout, key, job.headerHash, hashed, 0, job.size, true)) {
        plain.update(piece);
        size += piece.length;
        emit(scope, "progress", { phase: "check", done: size, total: job.size });
      }
      return { cipherSha256: hex(cipher.digest()), sha256: hex(plain.digest()), size };
    } finally {
      cipher.free();
      plain.free();
    }
  },

  /** A version decrypted into a Blob, for browsers without Service Workers
   * (§12.2.5; the page limits the size). */
  async decryptToBlob(job: ReadJob, mime: string) {
    const key = await importKey(job.contentKey, "decrypt");
    const fetchRange = rangeFetcher(`${job.origin}/api/v1/e2ee/versions/${encodeURIComponent(job.versionId)}/blob`, job.token);
    const layout = { headerLength: job.headerLength, chunkSize: job.chunkSize, blobSize: job.blobSize, size: job.size };
    const parts: Uint8Array[] = [];
    for await (const piece of plaintext(layout, key, job.headerHash, fetchRange)) parts.push(piece.slice());
    return new Blob(parts as BlobPart[], { type: mime });
  },
});
