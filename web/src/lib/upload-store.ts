// Unfinished uploads, kept in IndexedDB so they resume after a reload
// (e2ee.md §7.1, §12.2.4). A session holds what the commit needs and what
// proves the file is the same one: the header (which the server stores
// anyway, and whose encrypted metadata has the file's name and SHA-256), the
// version key wrapped under the file key, a new file's key wrapped under its
// folder and its encrypted name, and the file's size and modification time.
// No key, file name or plaintext hash is stored in the clear; showing or
// resuming a session needs the app unlocked.

export interface StoredUpload {
  upload_id: string;
  user_id: string;
  folder_id: string;
  entry_id: string;
  version_id: string;
  size: number;
  last_modified: number;
  header: string;
  key_record: string;
  enc_meta: string;
  blob_size: number;
  /** A new file: its key record and the `entry` part of the commit. */
  new_entry?: { parent_id: string; enc_name: string; name_key_version: number; name_mac: string; key: string };
  /** A new version of an existing file: what it's based on. */
  if_match?: string;
  previous_version_id?: string | null;
  created_at: number;
}

/** A session with what its header's encrypted metadata says, in memory only. */
export interface OpenUpload extends StoredUpload {
  name: string;
  /** Plaintext SHA-256, hex. */
  sha256: string;
}

const DB = "irondrive-uploads";
const STORE = "sessions";

function open(): Promise<IDBDatabase> {
  return new Promise((ok, fail) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: "upload_id" });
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

/** Keep a session, without the name and hash an open one carries. */
export function saveUpload(s: StoredUpload | OpenUpload): Promise<IDBValidKey> {
  const { name: _name, sha256: _sha256, ...kept } = s as OpenUpload;
  return run("readwrite", (store) => store.put(kept));
}

export function dropUpload(uploadId: string): Promise<undefined> {
  return run("readwrite", (store) => store.delete(uploadId));
}

export async function storedUploads(userId: string): Promise<StoredUpload[]> {
  const all = (await run("readonly", (store) => store.getAll())) as StoredUpload[];
  // Sessions from earlier versions have the name and hash in the clear.
  for (const s of all) if ("name" in s || "sha256" in s) await saveUpload(s);
  return all.filter((s) => s.user_id === userId).sort((a, b) => a.created_at - b.created_at);
}

/** Every session of `userId` (signing out). */
export async function dropUploadsOf(userId: string): Promise<void> {
  for (const s of await storedUploads(userId)) await dropUpload(s.upload_id);
}
