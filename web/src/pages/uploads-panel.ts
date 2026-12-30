// Uploads in progress, and the ones a reload interrupted: picking the same
// file again resumes them (§7.1); the server's chunks are compared with the
// file encrypted again before anything new is sent.
import { api } from "../lib/api";
import { button, h, replace } from "../lib/dom";
import { cancel, onUploads, pause, resume, unfinished, uploads, type Upload } from "../lib/uploads";
import { type OpenUpload, type StoredUpload } from "../lib/upload-store";
import { sizeText } from "./files";

const STATE: Record<Upload["state"], string> = {
  waiting: "Waiting",
  hashing: "Reading the file",
  sending: "Encrypting and uploading",
  committing: "Saving",
  checking: "Checking what the server stored",
  done: "Uploaded",
  conflict: "Kept as a conflict version",
  failed: "Failed",
};

function uploadRow(u: Upload): HTMLElement {
  const active = !["done", "conflict", "failed"].includes(u.state);
  return h(
    "li",
    { attrs: { "data-testid": "upload", "data-name": u.name, "data-state": u.paused ? "paused" : u.state } },
    h(
      "span",
      { class: "entry-main" },
      h("span", null, u.name),
      h("span", { class: "meta" }, `${u.paused ? "Paused" : STATE[u.state]}${active && u.total ? ` · ${sizeText(u.done)} of ${sizeText(u.total)}` : ""}`),
      active ? h("progress", { attrs: { max: String(u.total || 1), value: String(u.done) } }) : null,
      u.message ? h("span", { class: u.state === "failed" ? "upload-error" : "meta", attrs: { "data-testid": "upload-message" } }, u.message) : null,
    ),
    u.state === "sending" ? button(u.paused ? "Resume" : "Pause", () => pause(u, !u.paused), "btn-text") : null,
  );
}

async function storedRow(s: OpenUpload | StoredUpload, redraw: () => void): Promise<HTMLElement> {
  const up = await api<{ state: string; received: { size: number }[] }>("GET", `/e2ee/uploads/${encodeURIComponent(s.upload_id)}`).catch(() => null);
  const sent = up?.received.reduce((n, c) => n + c.size, 0) ?? 0;
  const li = h("li", { attrs: { "data-testid": "unfinished", "data-name": "name" in s ? s.name : "" } });
  const drop = button("Cancel", async () => {
    await cancel(s);
    redraw();
  }, "btn-text");
  if (!("name" in s)) {
    replace(li, h("span", { class: "entry-main" }, h("span", null, "An unfinished upload"), h("span", { class: "meta" }, "It can't be opened here right now.")), drop);
    return li;
  }
  if (up?.state === "committed") {
    replace(li, h("span", { class: "entry-main" }, h("span", null, s.name), h("span", { class: "meta" }, "Uploaded, not checked yet")), button("Check it", () => (resume(s, null), redraw())));
    return li;
  }
  const again = h("input", { class: "file-input", attrs: { type: "file", "data-testid": "resume-input" } });
  again.addEventListener("change", () => {
    const file = again.files?.[0];
    if (file) {
      resume(s, file);
      redraw();
    }
  });
  replace(
    li,
    h(
      "span",
      { class: "entry-main" },
      h("span", null, s.name),
      h("span", { class: "meta" }, `Didn't finish: ${sizeText(sent)} of ${sizeText(s.blob_size)} sent. Pick the same file to continue.`),
    ),
    h("label", { class: "btn-outline" }, "Choose the file again", again),
    drop,
  );
  return li;
}

/** The uploads part of a folder's page. `onFinished` runs when an upload
 * into `folder` ends. */
export function uploadsPanel(folder: string, onFinished: () => void): HTMLElement {
  const current = h("ul", { class: "list" });
  const earlier = h("ul", { class: "list", attrs: { "data-testid": "unfinished-list" } });
  const box = h("section", { class: "uploads", attrs: { "data-testid": "uploads" } }, h("h2", null, "Uploads"), current, earlier);
  const seen = new Map<number, string>();

  const drawStored = async () => {
    const list = await unfinished().catch(() => []);
    replace(earlier, ...(await Promise.all(list.map((s) => storedRow(s, () => void drawStored())))));
    box.hidden = !uploads().length && !list.length;
  };
  const draw = () => {
    if (!box.isConnected && seen.size) {
      off();
      return;
    }
    replace(current, ...uploads().map(uploadRow));
    box.hidden = !uploads().length && !earlier.childElementCount;
    for (const u of uploads()) {
      const before = seen.get(u.key);
      seen.set(u.key, u.state);
      if (before !== undefined && before !== u.state && ["done", "conflict", "failed"].includes(u.state) && u.folder === folder) onFinished();
    }
  };
  const off = onUploads(draw);
  draw();
  void drawStored();
  return box;
}
