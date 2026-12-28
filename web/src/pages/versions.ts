// A file's versions (e2ee.md §7.2, §7.3): download any of them, restore an
// older one, and for a conflict version "Use this one", "Keep both" or set
// it aside.
import { button, h, link, replace, status } from "../lib/dom";
import { download } from "../lib/downloads";
import { item, library, list, type Entry, type Version } from "../lib/files";
import { go, returnLater } from "../lib/router";
import { api, current as signedIn } from "../lib/api";
import { isUnlocked } from "../lib/session";
import { history, keepBoth, makeCurrent, setAside } from "../lib/versions";
import { dateText, filesMessage, sizeText } from "./files";

function conflictName(name: string, when: string): string {
  const day = new Date(when).toISOString().slice(0, 10);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? `${name.slice(0, dot)} (conflict ${day})${name.slice(dot)}` : `${name} (conflict ${day})`;
}

export async function versionsPage(params: URLSearchParams): Promise<Node> {
  if (!isUnlocked()) {
    // After a reload: unlock (a remembered browser opens on its own), then come back.
    returnLater();
    go(signedIn() ? "locked" : "");
    return h("p", { class: "loading" }, "…");
  }
  const id = params.get("e") ?? "";
  if (!/^[0-9a-f-]{36}$/.test(id)) {
    go("files");
    return h("p", { class: "loading" }, "…");
  }
  const msg = status();
  const rows = h("ul", { class: "list", attrs: { "data-testid": "versions" } });
  const title = h("h1");
  const back = h("p");

  async function refresh(): Promise<void> {
    const o = await library();
    const e = await api<Entry>("GET", `/e2ee/entries/${encodeURIComponent(id)}`);
    await list(e.parent_id);
    const name = item(id)?.name ?? "this file";
    replace(title, `Versions of “${name}”`);
    replace(back, link(`#/files?f=${encodeURIComponent(e.parent_id)}`, "Back to the folder"));
    const h_ = await history(id);
    // Each version's own metadata (size, time), opened like an entry.
    const opened = await o.worker.call<{ size?: number; mtime?: number; error?: string }[]>(
      "openEntries",
      [h_.versions.map((v) => ({ ...e, version: v }))],
    );
    const items = h_.versions.map((v, i) => ({ v, meta: opened[i] })).reverse();
    replace(rows, ...items.map(({ v, meta }) => row(e, v, name, meta, v.id === h_.current_version_id)));
  }

  function act(f: () => Promise<unknown>): () => void {
    return () => {
      msg.clear();
      f().then(
        () => refresh(),
        (err) => {
          const er = err as { code?: string; message?: string };
          msg.show(filesMessage(er.code, er.message));
          void refresh();
        },
      );
    };
  }

  function row(e: Entry, v: Version, name: string, meta: { size?: number; mtime?: number; error?: string }, current: boolean): HTMLElement {
    const conflict = v.state === "conflict";
    const label = current ? "Current" : v.deleted_at ? "Set aside" : conflict ? "Conflict" : "Earlier version";
    const facts = meta.error ? `Can't be opened (${meta.error})` : `${sizeText(meta.size)} · saved ${dateText(v.created_at)}`;
    const choices =
      conflict && !v.deleted_at
        ? [
            button("Use this one", act(() => makeCurrent(id, v.id)), "btn-text"),
            button("Keep both", act(async () => {
              await keepBoth(id, v.id, conflictName(name, v.created_at));
              msg.show(`Kept as “${conflictName(name, v.created_at)}” next to it.`, "ok");
            }), "btn-text"),
            button("Set aside", act(() => setAside(v.id)), "btn-text"),
          ]
        : !current && !v.deleted_at
          ? [button("Restore", act(() => makeCurrent(id, v.id)), "btn-text")]
          : [];
    return h(
      "li",
      { attrs: { "data-testid": "version", "data-state": label.toLowerCase(), "data-version": v.id } },
      h("span", { class: "entry-main" }, h("span", { class: conflict && !v.deleted_at ? "badge badge-warn" : "badge" }, label), h("span", { class: "meta" }, facts)),
      h(
        "span",
        { class: "row-actions" },
        button("Download", act(() => download(e, v, name)), "btn-text"),
        ...choices,
      ),
    );
  }

  try {
    await refresh();
  } catch (err) {
    const er = err as { code?: string; message?: string };
    msg.show(filesMessage(er.code, er.message));
  }
  return h("section", { class: "card wide" }, title, back, msg, rows);
}
