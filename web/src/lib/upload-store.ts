// Unfinished uploads, kept in IndexedDB so they resume after a reload
// (e2ee.md §7.1, §12.2.4). A session holds what the commit needs and what
// proves the file is the same one: the header (which the server stores
// anyway), the version key wrapped under the file key, a new file's key
// wrapped under its folder and its encrypted name, the file's identity and
// its SHA-256. No key is stored in the clear; resuming needs the app
// unlocked.

export interface StoredUpload {
  upload_id: string;
  user_id: string;
  folder_id: string;
  entry_id: string;
  version_id: string;
  /** Shown in the list; it's the user's own file name on this browser. */
  name: string;
  size: number;
  last_modified: number;
  /** Plaintext SHA-256, hex. */
  sha256: string;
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

export function saveUpload(s: StoredUpload): Promise<IDBValidKey> {
  return run("readwrite", (store) => store.put(s));
}

export function dropUpload(uploadId: string): Promise<undefined> {
  return run("readwrite", (store) => store.delete(uploadId));
}

export async function storedUploads(userId: string): Promise<StoredUpload[]> {
  const all = (await run("readonly", (store) => store.getAll())) as StoredUpload[];
  return all.filter((s) => s.user_id === userId).sort((a, b) => a.created_at - b.created_at);
}

/** Every session of `userId` (signing out). */
export async function dropUploadsOf(userId: string): Promise<void> {
  for (const s of await storedUploads(userId)) await dropUpload(s.upload_id);
}
