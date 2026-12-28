// Version history (e2ee.md §7.2, §7.3): restoring an older version, and the
// choices for a conflict version: "Use this one", "Keep both" or setting it
// aside. Restores and copies reuse the stored blob: the vault wraps the
// same version key again under the target file's key and signs a version
// record that names the source, so nothing is uploaded again.
import { api, current } from "./api";
import { entry, keep, library, list, type Entry, type Item, type Version } from "./files";
import { CodedError } from "./rpc";

export interface History {
  entry_id: string;
  current_version_id: string | null;
  versions: Version[];
}

const enc = encodeURIComponent;

export function history(entryId: string): Promise<History> {
  return api<History>("GET", `/e2ee/entries/${enc(entryId)}/versions`);
}

/** The original a version's blob belongs to: itself, or a copy's source. */
function original(h: History, v: Version): Version {
  if (!v.source_version_id) return v;
  const src = h.versions.find((x) => x.id === v.source_version_id);
  if (!src) throw new CodedError("source_gone");
  return src;
}

/** A copy of `source` (a version of `sourceEntry`) as a new version of
 * `target`, made in the vault. */
async function copy(targetId: string, sourceEntryId: string, source: Version, previous: string | null): Promise<Record<string, unknown>> {
  const o = await library();
  return o.worker.call<Record<string, unknown>>("copyVersion", [
    {
      target_id: targetId,
      source_entry: { id: sourceEntryId },
      source_version: source,
      previous_version_id: previous,
      device_id: current()?.deviceId ?? null,
    },
  ]);
}

/** Make `versionId` the current version of `entryId` (restore, or "Use
 * this one" on a conflict, which is then set aside). With `etag`, only if
 * the entry still has it (`412` otherwise); without, over whatever is
 * current now. */
export async function makeCurrent(entryId: string, versionId: string, etag?: string): Promise<Item> {
  await library();
  const e = (await api<Entry>("GET", `/e2ee/entries/${enc(entryId)}`)) as Entry;
  await list(e.parent_id);
  const h = await history(entryId);
  const v = h.versions.find((x) => x.id === versionId);
  if (!v) throw new CodedError("not_found");
  const src = original(h, v);
  const body = await copy(entryId, src.entry_id, src, h.current_version_id);
  const changed = await api<Entry>("POST", `/e2ee/entries/${enc(entryId)}/versions`, body, undefined, {
    headers: { "if-match": `"${etag ?? e.etag}"` },
  });
  if (v.state === "conflict" && !v.deleted_at) await setAside(versionId);
  return keep(changed);
}

/** "Keep both": a new file next to this one whose first version reuses
 * the conflict version's blob; the conflict is then set aside. */
export async function keepBoth(entryId: string, versionId: string, name: string): Promise<Item> {
  const o = await library();
  const e = entry(entryId) ?? (await api<Entry>("GET", `/e2ee/entries/${enc(entryId)}`));
  await list(e.parent_id);
  const h = await history(entryId);
  const v = h.versions.find((x) => x.id === versionId);
  if (!v) throw new CodedError("not_found");
  const src = original(h, v);
  // A file's key is the same kind of record as a folder's.
  const made = await o.worker.call<Record<string, unknown> & { id: string }>("newFolder", [e.parent_id, name]);
  const version = await copy(made.id, src.entry_id, src, null);
  const file = await api<Entry>("POST", `/e2ee/entries/${enc(e.parent_id)}/files`, { ...made, version });
  if (v.state === "conflict" && !v.deleted_at) await setAside(versionId);
  return keep(file);
}

/** Set a version that isn't current aside (purged after the trash
 * retention period). */
export async function setAside(versionId: string): Promise<void> {
  await api("DELETE", `/e2ee/versions/${enc(versionId)}`);
}

/** After a failed read-back: don't leave what doesn't open as current. A
 * new file goes to the trash; a new version gives way to the one before it
 * and is set aside; a conflict version is set aside. True if done.
 *
 * Both writes are pinned to `c.entry.etag`, so they only happen while what
 * failed is still current: a version another device wrote since stays
 * (`412`, and the message says to restore by hand). One that isn't current
 * any more, or a conflict, is only set aside. */
export async function rollBack(c: { entry: Entry; version: Version; conflict: boolean }, newFile: boolean): Promise<boolean> {
  if (c.conflict || c.entry.version?.id !== c.version.id) {
    await setAside(c.version.id);
    return true;
  }
  if (newFile) {
    await api("DELETE", `/e2ee/entries/${enc(c.entry.id)}`, undefined, undefined, { headers: { "if-match": `"${c.entry.etag}"` } });
    return true;
  }
  const previous = c.version.previous_version_id;
  if (!previous) return false;
  await makeCurrent(c.entry.id, previous, c.entry.etag);
  await setAside(c.version.id);
  return true;
}
