// The trash of the end-to-end encrypted library: what was moved there
// (with everything inside it), to restore or delete for good. Nothing
// leaves it on its own before the server's retention period.
import { button, h, link, replace, status } from "../lib/dom";
import { deleteForever, emptyTrash, restore, trashed, type Item } from "../lib/files";
import { go, returnLater } from "../lib/router";
import { current as signedIn } from "../lib/api";
import { isUnlocked } from "../lib/session";
import { dateText, filesMessage } from "./files";

export async function trashPage(): Promise<Node> {
  if (!isUnlocked()) {
    // After a reload: unlock (a remembered browser opens on its own), then come back.
    returnLater();
    go(signedIn() ? "locked" : "");
    return h("p", { class: "loading" }, "…");
  }
  const msg = status();
  const rows = h("ul", { class: "list", attrs: { "data-testid": "trash" } });
  const empty = h("div", { class: "actions" });

  async function refresh(): Promise<void> {
    const items = await trashed();
    replace(rows, ...items.map(row));
    if (!items.length) replace(rows, h("li", { class: "muted" }, "The trash is empty."));
    replace(empty, items.length ? confirm("Empty the trash", "Delete everything in the trash for good?", () => emptyTrash()) : null);
  }

  function act(f: () => Promise<unknown>): () => void {
    return () => {
      msg.clear();
      f().then(refresh, (err) => {
        const e = err as { code?: string; message?: string };
        msg.show(filesMessage(e.code, e.message));
        void refresh();
      });
    };
  }

  /** A button that asks once more, in place. */
  function confirm(label: string, question: string, f: () => Promise<unknown>): HTMLElement {
    const box = h("span", { class: "confirm" });
    const ask = () =>
      replace(box, h("span", null, question, " "), button("Delete for good", act(f), "btn btn-danger"), button("Cancel", () => replace(box, first), "btn-text"));
    const first = button(label, ask, "btn-text");
    replace(box, first);
    return box;
  }

  function row(it: Item): HTMLElement {
    return h(
      "li",
      { attrs: { "data-testid": "trashed", "data-name": it.name ?? "" } },
      h("span", { class: "entry-main" }, h("span", null, it.name ?? `(${it.error ?? "can't be opened"})`), h("span", { class: "meta" }, `${it.kind === "folder" ? "Folder" : "File"} · moved to the trash ${dateText(it.deleted_at)}`)),
      h("span", { class: "row-actions" }, button("Restore", act(() => restore(it.id)), "btn-text"), confirm("Delete for good", "Delete it for good?", () => deleteForever(it.id))),
    );
  }

  try {
    await refresh();
  } catch (err) {
    const e = err as { code?: string; message?: string };
    msg.show(filesMessage(e.code, e.message));
  }
  return h("section", { class: "card wide" }, h("h1", null, "Trash"), h("p", null, link("#/files", "Back to your files")), msg, rows, empty);
}
