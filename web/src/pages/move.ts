// "Move to…": pick a folder, one level at a time.
import { button, h, replace } from "../lib/dom";
import { list, path, rename, type Item } from "../lib/files";

export function movePicker(it: Item, root: string, act: (f: () => Promise<unknown>) => () => void): void {
  const title = h("h2", null, `Move “${it.name}”`);
  const where = h("p", { class: "muted", attrs: { "data-testid": "move-where" } });
  const folders = h("ul", { class: "list", attrs: { "data-testid": "move-folders" } });
  const dialog = h("dialog", { class: "dialog", attrs: { "aria-label": "Move" } });
  let at = root;

  const close = () => {
    dialog.close();
    dialog.remove();
  };

  async function show(folder: string): Promise<void> {
    at = folder;
    const [listing, up] = await Promise.all([list(folder), path(folder)]);
    replace(where, "In: ", ["Your files", ...up.map((f) => f.name ?? "?")].join(" / "));
    const back = up.length ? button("Up one level", () => void show(up.length > 1 ? up[up.length - 2].id : root), "btn-text") : null;
    replace(
      folders,
      back ? h("li", null, back) : null,
      // A folder can't go inside itself.
      ...listing.items
        .filter((f) => f.kind === "folder" && f.id !== it.id && f.name !== undefined)
        .map((f) => h("li", null, button(f.name as string, () => void show(f.id), "btn-text"))),
    );
  }

  replace(
    dialog,
    title,
    where,
    folders,
    h(
      "div",
      { class: "actions" },
      button("Move here", () => {
        const target = at;
        close();
        act(() => rename(it.id, it.name ?? "", target))();
      }),
      button("Cancel", close, "btn-outline"),
    ),
  );
  document.body.appendChild(dialog);
  dialog.showModal();
  void show(root);
}
