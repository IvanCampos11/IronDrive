// Previews (e2ee.md §12.2.7, §16): decrypted content never runs in the
// app's origin. Images and text open in an `<iframe sandbox>` without any
// allow- token (so no scripts, forms, popups or navigation, and an opaque
// origin), fed from a `blob:` URL whose type is ours: picked from the
// file name's extension out of a short allowlist, never taken from the
// file or its metadata. Its document also inherits the app's CSP. HTML,
// SVG, XML and PDF are never shown, only downloaded: they're documents
// that can run code or load things, and a PDF viewer can't run in a
// sandbox without scripts (Chromium refuses it, Firefox's runs the PDF's
// own scripts). Audio and video play in media elements (pages/player.ts).
import { button, h } from "../lib/dom";
import { decryptToBlob } from "../lib/downloads";
import { type Entry, type Version } from "../lib/files";
import { CodedError } from "../lib/rpc";

const IMAGES: Record<string, string> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  avif: "image/avif",
  bmp: "image/bmp",
};

const TEXT = new Set(["txt", "text", "md", "markdown", "csv", "tsv", "log", "json", "yaml", "yml", "toml", "ini", "conf", "cfg", "rs", "ts", "js", "mjs", "py", "rb", "go", "java", "c", "h", "cpp", "hpp", "sh", "css", "sql"]);

/** Text only up to this size; images up to the other. */
export const TEXT_LIMIT = 2 << 20;
export const IMAGE_LIMIT = 50 << 20;

/** The type a file previews as, from its name; `null` if it doesn't. */
export function previewType(name: string): string | null {
  const ext = /\.([a-z0-9]{1,10})$/i.exec(name)?.[1]?.toLowerCase();
  if (!ext) return null;
  if (IMAGES[ext]) return IMAGES[ext];
  if (TEXT.has(ext)) return "text/plain; charset=utf-8";
  return null;
}

export async function preview(entry: Entry, version: Version, name: string, type: string, onClose: () => void): Promise<HTMLElement> {
  const limit = type.startsWith("image/") ? IMAGE_LIMIT : TEXT_LIMIT;
  // The stored size is a little more than the file's; the Worker checks too.
  if (version.size > limit + (1 << 16)) throw new CodedError("too_large_preview");
  const blob = await decryptToBlob(entry, version, type);
  const url = URL.createObjectURL(blob);
  const frame = h("iframe", {
    class: type.startsWith("image/") ? "preview preview-image" : "preview",
    attrs: { sandbox: "", referrerpolicy: "no-referrer", title: name, "data-testid": "preview" },
  });
  frame.src = url;
  const close = () => {
    URL.revokeObjectURL(url);
    onClose();
  };
  return h("figure", { class: "player" }, frame, h("figcaption", null, name, " ", button("Close", close, "btn-text")));
}
