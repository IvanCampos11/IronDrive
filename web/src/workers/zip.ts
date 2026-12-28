// Client-side zip of a folder (e2ee.md §12.2.5, §16.3), streamed by the
// Service Worker: store-only (no compression), entry by entry, each file
// decrypted and checked chunk by chunk as it's written, so nothing holds a
// whole file. CRCs go into data descriptors after each file; ZIP64 fields
// are used where a size or an offset needs them. Sizes are known up front,
// so the length is too.
import { plaintext, rangeFetcher, type Layout } from "../lib/chunks";

/** One entry: a folder (`dir`) or a file version with its content key. */
export interface ZipEntry {
  path: string;
  dir: boolean;
  mtime: number;
  versionId?: string;
  contentKey?: Uint8Array;
  headerHash?: Uint8Array;
  layout?: Layout;
}

export interface ZipJob {
  kind: "zip";
  id: string;
  name: string;
  token: string;
  entries: ZipEntry[];
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(crc: number, bytes: Uint8Array): number {
  let c = ~crc >>> 0;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return ~c >>> 0;
}

/** DOS date and time of `ms` (local time, 2-second steps, from 1980). */
function dosTime(ms: number): [number, number] {
  const d = new Date(Math.max(ms, Date.UTC(1980, 0, 2)));
  const time = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
  const date = ((Math.min(d.getFullYear(), 2107) - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  return [time, date];
}

/** A path safe to unpack: no empty, `.` or `..` parts, no back slashes. */
export function safePath(parts: string[]): string {
  return parts.map((p) => (p === "" || p === "." || p === ".." ? "_" : p.replace(/[/\\]/g, "_"))).join("/");
}

const MAX32 = 0xffffffff;

class Writer {
  bytes: Uint8Array;
  view: DataView;
  at = 0;
  constructor(n: number) {
    this.bytes = new Uint8Array(n);
    this.view = new DataView(this.bytes.buffer);
  }
  u16(v: number) {
    this.view.setUint16(this.at, v, true);
    this.at += 2;
  }
  u32(v: number) {
    this.view.setUint32(this.at, v >>> 0, true);
    this.at += 4;
  }
  u64(v: number) {
    this.view.setBigUint64(this.at, BigInt(v), true);
    this.at += 8;
  }
  raw(b: Uint8Array) {
    this.bytes.set(b, this.at);
    this.at += b.length;
  }
}

interface Planned {
  e: ZipEntry;
  name: Uint8Array;
  size: number;
  offset: number;
  big: boolean;
  time: number;
  date: number;
  crc: number;
}

const FLAGS = 0x0008 | 0x0800; // data descriptor, UTF-8 names

function localHeader(p: Planned): Uint8Array {
  const w = new Writer(30 + p.name.length);
  w.u32(0x04034b50);
  w.u16(p.big ? 45 : 20);
  w.u16(FLAGS);
  w.u16(0);
  w.u16(p.time);
  w.u16(p.date);
  w.u32(0);
  w.u32(0);
  w.u32(0);
  w.u16(p.name.length);
  w.u16(0);
  w.raw(p.name);
  return w.bytes;
}

function descriptor(p: Planned): Uint8Array {
  const w = new Writer(p.big ? 24 : 16);
  w.u32(0x08074b50);
  w.u32(p.crc);
  if (p.big) {
    w.u64(p.size);
    w.u64(p.size);
  } else {
    w.u32(p.size);
    w.u32(p.size);
  }
  return w.bytes;
}

function zip64Extra(p: Planned): number {
  const fields = (p.big ? 2 : 0) + (p.offset >= MAX32 ? 1 : 0);
  return fields ? 4 + 8 * fields : 0;
}

function centralEntry(p: Planned): Uint8Array {
  const extra = zip64Extra(p);
  const w = new Writer(46 + p.name.length + extra);
  const needs64 = extra > 0;
  w.u32(0x02014b50);
  w.u16(needs64 ? 45 : 20);
  w.u16(needs64 ? 45 : 20);
  w.u16(FLAGS);
  w.u16(0);
  w.u16(p.time);
  w.u16(p.date);
  w.u32(p.crc);
  w.u32(p.big ? MAX32 : p.size);
  w.u32(p.big ? MAX32 : p.size);
  w.u16(p.name.length);
  w.u16(extra);
  w.u16(0);
  w.u16(0);
  w.u16(0);
  w.u32(p.e.dir ? 0x10 : 0);
  w.u32(p.offset >= MAX32 ? MAX32 : p.offset);
  w.raw(p.name);
  if (extra) {
    w.u16(0x0001);
    w.u16(extra - 4);
    if (p.big) {
      w.u64(p.size);
      w.u64(p.size);
    }
    if (p.offset >= MAX32) w.u64(p.offset);
  }
  return w.bytes;
}

function end(count: number, cdOffset: number, cdSize: number): Uint8Array {
  const zip64 = count >= 0xffff || cdOffset >= MAX32 || cdSize >= MAX32;
  const w = new Writer(22 + (zip64 ? 56 + 20 : 0));
  if (zip64) {
    const at = cdOffset + cdSize;
    w.u32(0x06064b50);
    w.u64(44);
    w.u16(45);
    w.u16(45);
    w.u32(0);
    w.u32(0);
    w.u64(count);
    w.u64(count);
    w.u64(cdSize);
    w.u64(cdOffset);
    w.u32(0x07064b50);
    w.u32(0);
    w.u64(at);
    w.u32(1);
  }
  w.u32(0x06054b50);
  w.u16(0);
  w.u16(0);
  w.u16(zip64 ? 0xffff : count);
  w.u16(zip64 ? 0xffff : count);
  w.u32(zip64 ? MAX32 : cdSize);
  w.u32(zip64 ? MAX32 : cdOffset);
  w.u16(0);
  return w.bytes;
}

/** The zip as a stream, and its exact length. `keys` are the entries'
 * content keys, imported (`null` for folders). */
export function zipStream(job: ZipJob, keys: (CryptoKey | null)[]): { stream: ReadableStream<Uint8Array>; length: number } {
  const enc = new TextEncoder();
  const plan: Planned[] = [];
  let offset = 0;
  for (const e of job.entries) {
    const name = enc.encode(e.dir ? `${e.path}/` : e.path);
    const size = e.dir ? 0 : (e.layout?.size ?? 0);
    const big = size >= MAX32;
    const [time, date] = dosTime(e.mtime);
    const p: Planned = { e, name, size, offset, big, time, date, crc: 0 };
    plan.push(p);
    offset += 30 + name.length + size + (big ? 24 : 16);
  }
  const cdOffset = offset;
  const cdSize = plan.reduce((n, p) => n + 46 + p.name.length + zip64Extra(p), 0);
  const length = cdOffset + cdSize + end(plan.length, cdOffset, cdSize).length;

  async function* pieces(): AsyncGenerator<Uint8Array> {
    for (let i = 0; i < plan.length; i++) {
      const p = plan[i];
      yield localHeader(p);
      const key = keys[i];
      if (!p.e.dir && key && p.e.layout && p.e.headerHash && p.e.versionId) {
        const fetchRange = rangeFetcher(`/api/v1/e2ee/versions/${encodeURIComponent(p.e.versionId)}/blob`, job.token);
        let n = 0;
        for await (const piece of plaintext(p.e.layout, key, p.e.headerHash, fetchRange)) {
          p.crc = crc32(p.crc, piece);
          n += piece.length;
          yield piece.slice();
        }
        if (n !== p.size) throw new Error("truncated");
      }
      yield descriptor(p);
    }
    for (const p of plan) yield centralEntry(p);
    yield end(plan.length, cdOffset, cdSize);
  }

  const it = pieces();
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { value, done } = await it.next();
        if (done) controller.close();
        else controller.enqueue(value);
      } catch (e) {
        controller.error(e);
      }
    },
    cancel() {
      void it.return(undefined);
    },
  });
  return { stream, length };
}
