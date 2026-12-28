// IDE1 chunks (e2ee.md §5.3) with WebCrypto AES-GCM, shared by the upload
// Worker, the Service Worker and the fallback without one. A content key
// opens one version's chunks and nothing else; the header (and its hash,
// the associated data) comes from the vault, which checked it.

/** The 12-byte nonce of chunk `index`: `u64(index) ‖ 00 00 00 ‖ last`. */
export function chunkNonce(index: number, last: boolean): Uint8Array {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(0, BigInt(index));
  n[11] = last ? 1 : 0;
  return n;
}

/** Where the chunks of a blob are. */
export interface Layout {
  /** `H`. */
  headerLength: number;
  /** Plaintext bytes per chunk (`2^s`). */
  chunkSize: number;
  /** Bytes of the whole blob. */
  blobSize: number;
  /** The file's true size, from its metadata. */
  size: number;
}

export function storedChunk(l: Layout): number {
  return l.chunkSize + 16;
}

/** Chunks in the blob. A layout that can't hold `size` bytes (§5.5) is
 * refused before anything is decrypted. */
export function chunkCount(l: Layout): number {
  const r = l.blobSize - l.headerLength;
  const n = Math.ceil(r / storedChunk(l));
  const lastLen = r - (n - 1) * storedChunk(l);
  if (r < 16 || n < 1 || lastLen < 16) throw new Error("invalid_layout");
  if (n * l.chunkSize < l.size || (n - 1) * l.chunkSize + lastLen - 16 < l.size) throw new Error("invalid_layout");
  return n;
}

/** Byte range `[start, end)` of stored chunk `i`. */
export function chunkRange(l: Layout, i: number): [number, number] {
  const start = l.headerLength + i * storedChunk(l);
  return [start, Math.min(start + storedChunk(l), l.blobSize)];
}

function params(index: number, last: boolean, headerHash: Uint8Array): AesGcmParams {
  return { name: "AES-GCM", iv: chunkNonce(index, last) as BufferSource, additionalData: headerHash as BufferSource, tagLength: 128 };
}

export async function decryptChunk(
  key: CryptoKey,
  headerHash: Uint8Array,
  index: number,
  last: boolean,
  stored: Uint8Array,
): Promise<Uint8Array> {
  try {
    return new Uint8Array(await crypto.subtle.decrypt(params(index, last, headerHash), key, stored as BufferSource));
  } catch {
    throw new Error("decrypt_failed");
  }
}

export async function encryptChunk(
  key: CryptoKey,
  headerHash: Uint8Array,
  index: number,
  last: boolean,
  plain: Uint8Array,
): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.encrypt(params(index, last, headerHash), key, plain as BufferSource));
}

/** Fetches `[start, end)` of the blob. */
export type FetchRange = (start: number, end: number) => Promise<Uint8Array>;

/**
 * The plaintext bytes `[from, to)` of a file, chunk by chunk, each chunk
 * checked before any of it is handed on. Bytes after the metadata's size
 * must be zero (§5.4); a chunk that fails, or a short blob, throws. With
 * `all`, every chunk of the blob is read and checked, also those after
 * `to` (a full read-back).
 */
export async function* plaintext(
  l: Layout,
  key: CryptoKey,
  headerHash: Uint8Array,
  fetchRange: FetchRange,
  from = 0,
  to = l.size,
  all = false,
): AsyncGenerator<Uint8Array> {
  const n = chunkCount(l);
  const first = Math.min(n - 1, Math.floor(from / l.chunkSize));
  const lastNeeded = all ? n - 1 : Math.min(n - 1, Math.floor(Math.max(to - 1, 0) / l.chunkSize));
  // A few chunks per request, so fetches aren't tiny.
  const batch = 4;
  for (let i = first; i <= lastNeeded; i += batch) {
    const j = Math.min(lastNeeded, i + batch - 1);
    const [start] = chunkRange(l, i);
    const [, end] = chunkRange(l, j);
    const bytes = await fetchRange(start, end);
    if (bytes.length !== end - start) throw new Error("truncated");
    for (let k = i; k <= j; k++) {
      const [a, b] = chunkRange(l, k);
      const plain = await decryptChunk(key, headerHash, k, k === n - 1, bytes.subarray(a - start, b - start));
      if (k < n - 1 && plain.length !== l.chunkSize) throw new Error("invalid_layout");
      const offset = k * l.chunkSize;
      // Padding after the true size has to be zeros.
      const real = Math.max(0, Math.min(plain.length, l.size - offset));
      for (let z = real; z < plain.length; z++) if (plain[z] !== 0) throw new Error("trailing_data");
      const lo = Math.max(0, from - offset);
      const hi = Math.min(real, to - offset);
      if (hi > lo) yield plain.subarray(lo, hi);
    }
  }
}

/** The fetch of a blob range with the bearer token. */
export function rangeFetcher(url: string, token: string): FetchRange {
  return async (start, end) => {
    if (end <= start) return new Uint8Array(0);
    let res: Response;
    try {
      res = await fetch(url, {
        headers: { authorization: `Bearer ${token}`, range: `bytes=${start}-${end - 1}` },
        credentials: "omit",
        cache: "no-store",
      });
    } catch {
      throw new Error("offline");
    }
    if (res.status !== 206 && res.status !== 200) throw new Error(res.status === 401 ? "unauthorized" : `http_${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    // A server that ignores Range sends everything.
    return res.status === 200 ? bytes.subarray(start, end) : bytes;
  };
}

/** `H` from a blob's first 12 bytes (the vault checks the rest). */
export function headerLength(prefix: Uint8Array): number {
  if (prefix.length < 12 || prefix[0] !== 0x49 || prefix[1] !== 0x44 || prefix[2] !== 0x45 || prefix[3] !== 0x31) {
    throw new Error("unsupported_format");
  }
  const h = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength).getUint32(8);
  if (h < 114 || h > 65536) throw new Error("malformed");
  return h;
}

/** Bytes of the blob for a file of `size` bytes (shortest layout, §4.10). */
export function blobSize(headerLength: number, size: number, chunkSize: number): number {
  return headerLength + size + 16 * Math.max(1, Math.ceil(size / chunkSize));
}
