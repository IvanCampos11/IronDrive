// The end-to-end encrypted library, one folder at a time (e2ee.md §12.2).
// Names come from the crypto Worker and only ever go into the page as
// text. Images and text open in a sandboxed preview, audio and video play
// from the Service Worker (which decrypts only the ranges the player asks
// for), everything else downloads; folders download as a zip.
import { button, h, input, link, replace, status } from "../lib/dom";
import { download, downloadLink, downloadZip } from "../lib/downloads";
import { entry, list, newFolder, path, rename, rootId, trash, type Item } from "../lib/files";
import { go, returnLater } from "../lib/router";
import { current as signedIn } from "../lib/api";
import { isUnlocked } from "../lib/session";
import { uploadFiles } from "../lib/uploads";
import { movePicker } from "./move";
import { mediaType, player } from "./player";
import { preview, previewType } from "./preview";
import { uploadsPanel } from "./uploads-panel";

export function sizeText(n?: number): string {
  if (n === undefined) return "";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export function dateText(t?: string | number | null): string {
  if (t === undefined || t === null) return "";
  return new Date(t).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** What to say for an error code from the server or the vault. */
export function filesMessage(code?: string, fallback?: string): string {
  switch (code) {
    case "name_taken":
      return "There's already something with this name here.";
    case "precondition_failed":
      return "It changed meanwhile. Here's the current state; try again.";
    case "stale_key":
      return "A folder above moved meanwhile. Try again.";
    case "in_trash":
      return "This folder is in the trash.";
    case "validation":
      return fallback ?? "That isn't possible here.";
    case "not_found":
      return "It isn't there any more.";
    case "malformed":
    case "too_long":
      return "That name can't be used.";
    case "too_large":
      return "This file is too big to open in this window. Use a normal window or the desktop app.";
    case "too_large_preview":
      return "This file is too big to preview. Download it instead.";
    case "no_service_worker":
      return "Folders download as a zip only in a normal window, not in this one.";
    case "too_many":
      return "This folder has too much in it to download as one zip.";
    case "missing_file":
      return "A file in this folder can't be read right now, so no zip was made. Download its files one by one, or check their versions.";
    default:
      return fallback && fallback !== code ? fallback : `Something went wrong (${code ?? "unknown"}).`;
  }
}

const loading = () => h("p", { class: "loading" }, "…");

export async function filesPage(params: URLSearchParams): Promise<Node> {
  if (!isUnlocked()) {
    // After a reload: unlock (a remembered browser opens on its own), then come back.
    returnLater();
    go(signedIn() ? "locked" : "");
    return loading();
  }
  const root = await rootId();
  const folder = params.get("f") || root;
  const msg = status();
  const crumbs = h("nav", { class: "crumbs", attrs: { "aria-label": "Folders" } });
  const rows = h("ul", { class: "list entries", attrs: { "data-testid": "entries" } });
  const extra = h("div");

  const fail = (e: unknown) => {
    const err = e as { code?: string; message?: string };
    msg.show(filesMessage(err.code, err.message));
  };

  async function refresh(): Promise<void> {
    try {
      const listing = await list(folder);
      const up = await path(folder);
      replace(crumbs, link("#/files", "Your files"), ...up.flatMap((f) => [" / ", link(`#/files?f=${encodeURIComponent(f.id)}`, f.name ?? "?")]));
      replace(rows, ...listing.items.map(row));
      if (!listing.items.length) replace(rows, h("li", { class: "muted" }, "Nothing here yet. Upload files or drop them here."));
    } catch (e) {
      fail(e);
    }
  }

  function act(f: () => Promise<unknown>): () => void {
    return () => {
      msg.clear();
      f().then(refresh, (e) => {
        fail(e);
        void refresh();
      });
    };
  }

  function renameForm(li: HTMLElement, it: Item): void {
    const name = input({ value: it.name ?? "", "aria-label": "New name", "data-testid": "rename-input" });
    const form = h(
      "form",
      { class: "inline-form", on: { submit: (e) => (e.preventDefault(), act(() => rename(it.id, name.value.trim()))()) } },
      name,
      h("button", { class: "btn", attrs: { type: "submit" } }, "Save"),
      button("Cancel", () => void refresh(), "btn-text"),
    );
    replace(li, form);
    name.focus();
  }

  /** Download a file, or a folder as a zip, and offer the same URL again
   * ("Retry", §12.2.5). */
  async function startDownload(it: Item): Promise<void> {
    msg.clear();
    if (!it.name) return;
    let url: string;
    let as = it.name;
    if (it.kind === "folder") {
      msg.show(`Preparing “${it.name}.zip”…`, "note");
      url = await downloadZip(it.id, it.name);
      as = `${it.name}.zip`;
    } else {
      const e = entry(it.id);
      if (!e?.version) return;
      url = await download(e, e.version, it.name);
    }
    const again = downloadLink(url, as);
    again.className = "link";
    again.dataset.testid = "retry-download";
    again.dataset.name = as;
    again.textContent = "Retry";
    msg.show("", "note");
    replace(msg, `Downloading “${as}”. If it doesn't start or stops, `, again, ".");
  }

  async function open(it: Item): Promise<void> {
    const e = entry(it.id);
    if (!e?.version || !it.name) return;
    const done = () => replace(extra);
    const media = mediaType(it.name);
    if (media) return replace(extra, await player(e, e.version, it.name, media, done));
    const shown = previewType(it.name);
    if (shown) return replace(extra, await preview(e, e.version, it.name, shown, done));
    return startDownload(it);
  }

  function row(it: Item): HTMLElement {
    const li = h("li", { class: "entry", attrs: { "data-testid": "entry", "data-name": it.name ?? "", "data-kind": it.kind } });
    if (it.error || it.name === undefined) {
      replace(li, h("span", { class: "muted" }, `This entry can't be opened (${it.error ?? "unknown"}).`));
      return li;
    }
    const name =
      it.kind === "folder"
        ? link(`#/files?f=${encodeURIComponent(it.id)}`, it.name, "link entry-name")
        : button(it.name, () => void open(it).catch(fail), "btn-text entry-name");
    const meta = it.kind === "folder" ? "Folder" : `${sizeText(it.size)} · ${dateText(it.mtime)}`;
    const conflicts = it.conflicts ? link(`#/versions?e=${encodeURIComponent(it.id)}`, `${it.conflicts} conflict${it.conflicts > 1 ? "s" : ""}`, "badge badge-warn") : null;
    const actions = h(
      "span",
      { class: "row-actions" },
      button(it.kind === "folder" ? "Download as zip" : "Download", () => void startDownload(it).catch(fail), "btn-text"),
      button("Rename", () => renameForm(li, it), "btn-text"),
      button("Move", () => movePicker(it, root, act), "btn-text"),
      it.kind === "file" ? link(`#/versions?e=${encodeURIComponent(it.id)}`, "Versions", "btn-text") : null,
      button("Move to trash", act(() => trash(it.id)), "btn-text"),
    );
    replace(li, h("span", { class: "entry-main" }, name, conflicts, h("span", { class: "meta" }, meta)), actions);
    return li;
  }

  // New folder.
  const folderName = input({ placeholder: "Folder name", "aria-label": "Folder name", "data-testid": "folder-name" });
  const folderForm = h(
    "form",
    {
      class: "inline-form",
      attrs: { hidden: true },
      on: {
        submit: (e) => {
          e.preventDefault();
          const name = folderName.value.trim();
          if (!name) return;
          act(async () => {
            await newFolder(folder, name);
            folderName.value = "";
            folderForm.hidden = true;
          })();
        },
      },
    },
    folderName,
    h("button", { class: "btn", attrs: { type: "submit" } }, "Create"),
  );

  // Upload: a file input behind a button, or drop files anywhere here.
  const picker = h("input", { class: "file-input", attrs: { type: "file", multiple: true, "data-testid": "upload-input" } });
  picker.addEventListener("change", () => {
    if (picker.files?.length) uploadFiles(folder, [...picker.files]);
    picker.value = "";
  });

  const section = h(
    "section",
    { class: "card wide files", attrs: { "data-folder": folder } },
    h("h1", null, "Your files"),
    crumbs,
    h(
      "div",
      { class: "actions toolbar" },
      h("label", { class: "btn" }, "Upload files", picker),
      button("New folder", () => {
        folderForm.hidden = !folderForm.hidden;
        folderName.focus();
      }, "btn-outline"),
      link("#/trash", "Trash", "btn-text"),
      link("#/home", "Account", "btn-text"),
    ),
    folderForm,
    msg,
    extra,
    rows,
    uploadsPanel(folder, () => void refresh()),
  );
  section.addEventListener("dragover", (e) => e.preventDefault());
  section.addEventListener("drop", (e) => {
    e.preventDefault();
    const files = [...(e.dataTransfer?.files ?? [])];
    if (files.length) uploadFiles(folder, files);
  });
  await refresh();
  return section;
}
