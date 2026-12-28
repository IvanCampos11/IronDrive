// The end-to-end encrypted library (e2ee.md §7): listing, folders,
// renames, moves and the trash. Keys stay in the crypto Worker; names come
// back from it as text and only ever go into the page as text.
import { api, ApiError } from "./api";
import { cryptoWorker, type WorkerClient } from "./client";

export interface NodeKey {
  key_version: number;
  parent_id: string;
  parent_key_version: number;
  epoch: number;
  record: string;
}

export interface Version {
  id: string;
  entry_id: string;
  size: number;
  sha256: string;
  enc_meta: string;
  key_record: string;
  file_key_version: number;
  state: "ok" | "conflict";
  current: boolean;
  previous_version_id: string | null;
  source_entry_id: string | null;
  source_version_id: string | null;
  author_id: string;
  created_at: string;
  deleted_at: string | null;
}

/** An entry as the server sends it (`E2eeEntry`, docs/API.md). */
export interface Entry {
  id: string;
  container_id: string;
  parent_id: string;
  kind: "file" | "folder";
  enc_name: string;
  name_key_version: number;
  name_mac: string;
  keys: NodeKey[];
  etag: string;
  version: Version | null;
  conflicts: number;
  created_at: string;
  deleted_at: string | null;
}

/** What the crypto Worker opened of an entry. */
export interface Item {
  id: string;
  kind: "file" | "folder";
  parent_id: string;
  etag: string;
  name?: string;
  size?: number;
  mime?: string;
  mtime?: number;
  version_id?: string;
  conflicts?: number;
  deleted_at?: string | null;
  error?: string;
}

export interface Library {
  id: string;
  epoch: number;
  etag: string;
  root_keys: unknown[];
  stored_bytes: number;
}

interface Opened {
  worker: WorkerClient;
  library: Library;
  entries: Map<string, Entry>;
  items: Map<string, Item>;
}

let opened: Opened | null = null;
let opening: { worker: WorkerClient; done: Promise<Opened> } | null = null;

/** The library, opened in the current crypto Worker (made on first use). A
 * new Worker (after Lock) opens it again. */
export async function library(): Promise<Opened> {
  const keys = await cryptoWorker();
  if (opened?.worker === keys) return opened;
  if (opening && opening.worker === keys) return opening.done;
  const now = { worker: keys, done: openLibrary(keys) };
  opening = now;
  now.done.catch(() => {
    if (opening === now) opening = null;
  });
  return now.done;
}

async function openLibrary(keys: WorkerClient): Promise<Opened> {
  let lib: Library;
  try {
    lib = await api<Library>("GET", "/e2ee/library");
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "e2ee_no_library") throw e;
    const made = await keys.call<{ id: string; root_key: string }>("newLibrary");
    lib = await api<Library>("POST", "/e2ee/library", made);
  }
  await keys.call("openLibrary", [lib]);
  opened = { worker: keys, library: lib, entries: new Map(), items: new Map() };
  return opened;
}

/** Open server entries in the vault, parents first; keeps both views. */
async function remember(o: Opened, entries: Entry[]): Promise<Item[]> {
  const items = await o.worker.call<Item[]>("openEntries", [entries]);
  entries.forEach((e, i) => {
    o.entries.set(e.id, e);
    o.items.set(e.id, items[i]);
  });
  return items;
}

export function entry(id: string): Entry | undefined {
  return opened?.entries.get(id);
}

export function item(id: string): Item | undefined {
  return opened?.items.get(id);
}

/** The folders from the top down to `id` (`id` included; empty for the
 * root), with their keys opened. */
export async function path(id: string): Promise<Item[]> {
  const o = await library();
  const chain: Entry[] = [];
  let at = id;
  while (at !== o.library.id) {
    if (chain.length > 64) throw new ApiError(0, "malformed", "Folders nest too deep.");
    // Fresh each time: another tab or device may have moved a folder.
    const e = await api<Entry>("GET", `/e2ee/entries/${encodeURIComponent(at)}`);
    chain.unshift(e);
    at = e.parent_id;
  }
  if (!chain.length) return [];
  return remember(o, chain);
}

export interface Listing {
  folder: string;
  etag: string;
  items: Item[];
}

/** The folder `id` (or the root): its entries, folders first. */
export async function list(id: string): Promise<Listing> {
  const o = await library();
  await path(id);
  const res = await api<{ id: string; etag: string; entries: Entry[] }>("GET", `/e2ee/entries/${encodeURIComponent(id)}/children`);
  const items = await remember(o, res.entries);
  items.sort((a, b) => (a.kind === b.kind ? (a.name ?? "").localeCompare(b.name ?? "") : a.kind === "folder" ? -1 : 1));
  return { folder: res.id, etag: res.etag, items };
}

export async function rootId(): Promise<string> {
  return (await library()).library.id;
}

function ifMatch(etag: string): Record<string, string> {
  return { "if-match": `"${etag}"` };
}

const enc = encodeURIComponent;

/** Re-key the path down to `folder` (and the file `fileId` in it) where a
 * folder above it moved: a write has to use key versions on the current
 * path (§4.4, `POST …/keys`). */
export async function freshen(folder: string, fileId?: string): Promise<void> {
  const o = await library();
  await path(folder);
  const chain: Entry[] = [];
  for (let at = folder; at !== o.library.id && chain.length <= 64; ) {
    const e = o.entries.get(at);
    if (!e) break;
    chain.unshift(e);
    at = e.parent_id;
  }
  const file = fileId ? o.entries.get(fileId) : undefined;
  if (file) chain.push(file);
  if (!chain.length) return;
  const records = await o.worker.call<string[]>("freshPath", [chain]);
  if (!records.length) return;
  const changed = await api<Entry>("POST", `/e2ee/entries/${enc(chain[chain.length - 1].id)}/keys`, { keys: records });
  await remember(o, [changed]);
}

export async function newFolder(parent: string, name: string): Promise<Item> {
  const o = await library();
  await freshen(parent);
  const body = await o.worker.call<Record<string, unknown>>("newFolder", [parent, name.normalize("NFC")]);
  const made = await api<Entry>("POST", `/e2ee/entries/${enc(parent)}/folders`, body);
  return (await remember(o, [made]))[0];
}

/** Rename in place, or move into `parent` with a new name. */
export async function rename(id: string, name: string, parent?: string): Promise<Item> {
  const o = await library();
  const e = o.entries.get(id);
  if (!e) throw new ApiError(0, "not_found", "Reload the folder and try again.");
  const to = parent ?? e.parent_id;
  await freshen(to);
  const body: Record<string, unknown> = await o.worker.call("sealName", [id, to, name.normalize("NFC")]);
  if (to !== e.parent_id) {
    body.parent_id = to;
    body.key = await o.worker.call<string>("moveKey", [id, to]);
  }
  const changed = await api<Entry>("PATCH", `/e2ee/entries/${enc(id)}`, body, undefined, { headers: ifMatch(e.etag) });
  return (await remember(o, [changed]))[0];
}

export async function trash(id: string): Promise<void> {
  const o = await library();
  const e = o.entries.get(id);
  if (!e) throw new ApiError(0, "not_found", "Reload the folder and try again.");
  await api("DELETE", `/e2ee/entries/${enc(id)}`, undefined, undefined, { headers: ifMatch(e.etag) });
}

/** What's in the trash, with names. */
export async function trashed(): Promise<Item[]> {
  const o = await library();
  const res = await api<{ entries: Entry[] }>("GET", "/e2ee/trash");
  // Their folders' keys first, so the names open.
  for (const e of res.entries) await path(e.parent_id).catch(() => []);
  return remember(o, res.entries);
}

/** Bring an entry back from the trash; if its name is taken meanwhile, as
 * "<name> (restored)". */
export async function restore(id: string): Promise<Item> {
  const o = await library();
  let back: Entry;
  try {
    back = await api<Entry>("POST", `/e2ee/entries/${enc(id)}/restore`);
  } catch (err) {
    const e = o.entries.get(id);
    const name = o.items.get(id)?.name;
    if (!(err instanceof ApiError) || err.code !== "name_taken" || !e || !name) throw err;
    await freshen(e.parent_id);
    const dot = name.lastIndexOf(".");
    const renamed = dot > 0 ? `${name.slice(0, dot)} (restored)${name.slice(dot)}` : `${name} (restored)`;
    const body = await o.worker.call("sealName", [id, e.parent_id, renamed]);
    back = await api<Entry>("POST", `/e2ee/entries/${enc(id)}/restore`, body);
  }
  return (await remember(o, [back]))[0];
}

/** Empty the trash for good. */
export async function emptyTrash(): Promise<number> {
  await library();
  return (await api<{ deleted: number }>("DELETE", "/e2ee/trash")).deleted;
}

export async function deleteForever(id: string): Promise<void> {
  await library();
  await api("DELETE", `/e2ee/entries/${enc(id)}?permanent=true`);
}

/** The ancestors' names of `id`, top-down (the metadata's `path`). */
export function pathNames(folder: string): string[] {
  const names: string[] = [];
  let at = folder;
  for (let i = 0; i < 64 && opened && at !== opened.library.id; i++) {
    const it = opened.items.get(at);
    const e = opened.entries.get(at);
    if (!it || !e) break;
    names.unshift(it.name ?? "");
    at = e.parent_id;
  }
  return names;
}

/** The live entry called `name` in `folder`, as last listed here. */
export function childNamed(folder: string, name: string): { entry: Entry; item: Item } | undefined {
  if (!opened) return undefined;
  for (const [id, it] of opened.items) {
    const e = opened.entries.get(id);
    if (e && it.name === name && e.parent_id === folder && !e.deleted_at) return { entry: e, item: it };
  }
  return undefined;
}

/** Remember an entry the server sent back (after an upload). */
export async function keep(e: Entry): Promise<Item> {
  const o = await library();
  return (await remember(o, [e]))[0];
}
