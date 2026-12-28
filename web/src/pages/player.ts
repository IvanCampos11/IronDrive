// Audio and video (e2ee.md §12.2.5): the player's URL is a Service Worker
// download ID, which maps each requested range to the chunks that hold it
// and decrypts only those. Media elements can't run script, and the type
// is ours (from the file name), never the file's own claim.
import { button, h } from "../lib/dom";
import { BLOB_LIMIT, decryptToBlob, forget, streamUrl } from "../lib/downloads";
import { type Entry, type Version } from "../lib/files";
import { CodedError } from "../lib/rpc";

const MEDIA: Record<string, string> = {
  mp4: "video/mp4",
  m4v: "video/mp4",
  webm: "video/webm",
  ogv: "video/ogg",
  mp3: "audio/mpeg",
  m4a: "audio/mp4",
  aac: "audio/aac",
  oga: "audio/ogg",
  ogg: "audio/ogg",
  opus: "audio/ogg",
  wav: "audio/wav",
  flac: "audio/flac",
};

/** The media type a file plays as, from its name; `null` for anything else. */
export function mediaType(name: string): string | null {
  const ext = /\.([a-z0-9]{1,5})$/i.exec(name)?.[1]?.toLowerCase();
  return (ext && MEDIA[ext]) || null;
}

export async function player(entry: Entry, version: Version, name: string, type: string, onClose: () => void): Promise<HTMLElement> {
  let url = await streamUrl(entry, version, name, type);
  let blob = false;
  if (!url) {
    if (version.size > BLOB_LIMIT) throw new CodedError("too_large");
    url = URL.createObjectURL(await decryptToBlob(entry, version, type));
    blob = true;
  }
  const media = type.startsWith("video/")
    ? h("video", { class: "media", attrs: { controls: true, preload: "metadata", "data-testid": "player" } })
    : h("audio", { class: "media", attrs: { controls: true, preload: "metadata", "data-testid": "player" } });
  media.src = url;
  const src = url;
  const close = () => {
    media.pause();
    media.removeAttribute("src");
    media.load();
    if (blob) URL.revokeObjectURL(src);
    else void forget(src);
    onClose();
  };
  return h("figure", { class: "player" }, media, h("figcaption", null, name, " ", button("Close", close, "btn-text")));
}
