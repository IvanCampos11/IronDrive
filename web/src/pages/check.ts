// "Check this app" (e2ee.md §12.2.8): what this browser is running, so
// anyone can compare it with what the project published.
//
// It shows the build, the app version and the SHA-384 of the build's
// manifest, and checks that the pieces agree: the build path is the hash
// of the manifest, the Workers and WASM the running app.js loads are the
// ones the manifest lists, and every file the server sends matches it.
//
// What it can't do: this page comes from the server it checks. A server
// that wanted to hide a change could change this page too, so a green
// result here only catches broken or half-updated servers. The real checks
// happen elsewhere: comparing the manifest hash with the signed release, or
// running `web/verify.mjs` against the server from a checkout of the
// release, which doesn't run any of the server's code.
import { sri384 } from "../lib/bytes";
import { cryptoWorker } from "../lib/client";
import { h, link } from "../lib/dom";
import { BUILD } from "../lib/loader";

const RELEASES = "https://github.com/IvanCampos11/IronDrive/releases";

function row(label: string, value: Node | string): HTMLElement {
  return h("div", { class: "row" }, h("dt", null, label), h("dd", null, value));
}

function code(text: string, testId: string): HTMLElement {
  return h("code", { class: "mono", attrs: { "data-testid": testId } }, text);
}

interface Manifest {
  version?: string;
  files: Record<string, string>;
}

/** The build ID of a manifest: the first 16 hex digits of its SHA-256. */
async function buildId(manifest: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", manifest as BufferSource));
  return Array.from(digest.subarray(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Where the running app disagrees with the manifest, in words. */
export async function disagreements(path: string, raw: Uint8Array, manifest: Manifest): Promise<string[]> {
  const out: string[] = [];
  if (path !== (await buildId(raw))) out.push("the build path isn't the hash of its manifest");
  if (manifest.version !== BUILD.version) out.push("the manifest is for another app version");
  for (const [name, sri] of Object.entries(BUILD.assets)) {
    if (manifest.files[name] !== sri) out.push(`the running app loads a ${name} the manifest doesn't list`);
  }
  return out;
}

export async function checkPage(): Promise<Node> {
  const build = location.pathname.split("/").filter(Boolean)[1] ?? "";
  const res = await fetch("./app-manifest.json", { cache: "no-store" });
  const raw = new Uint8Array(await res.arrayBuffer());
  const manifest = JSON.parse(new TextDecoder().decode(raw)) as Manifest;
  const hash = await sri384(raw);
  const health = (await fetch("/health").then((r) => r.json()).catch(() => ({}))) as { version?: string };

  const files = h("p", { attrs: { "data-testid": "files" } }, "Checking every file of this build…");
  const wasm = h("span", null, "…");
  const wrong = await disagreements(build, raw, manifest);
  const agree = wrong.length
    ? h("p", { class: "status status-error", attrs: { "data-testid": "agree" } }, `This app doesn't add up: ${wrong.join("; ")}. Don't use it.`)
    : h("p", { class: "status status-ok", attrs: { "data-testid": "agree" } }, "The build, its manifest and the scripts running now agree.");
  const command = `node web/verify.mjs --url ${location.origin} --sig app-manifest.json.minisig`;

  const page = h(
    "section",
    { class: "card wide" },
    h("h1", null, "Check this app"),
    h(
      "p",
      null,
      "In a browser you're trusting this server's code. For the strongest protection use the desktop app. " +
        "To check that this server sends the app the project published, compare the manifest hash below with the one in the release notes.",
    ),
    h(
      "dl",
      { class: "facts" },
      row("App version", code(BUILD.version, "version")),
      row("Build", code(build, "build")),
      row("Manifest", code(hash, "manifest-hash")),
      row("Crypto library", code(BUILD.crypto, "crypto")),
      row("Crypto library in the Worker", wasm),
      row("Server", health.version ? code(health.version, "server-version") : "unknown"),
    ),
    agree,
    files,
    h("h2", null, "What this page can't tell you"),
    h(
      "p",
      null,
      "This page comes from the server it checks. A server that wanted to hide a change could change this page too, " +
        "so these checks only catch a broken or half-updated server. To check without trusting it, compare the manifest hash on another device, " +
        "or run this from the IronDrive source of the release, next to its signed manifest:",
    ),
    h("p", null, code(command, "verify-command")),
    h(
      "p",
      null,
      "Each release publishes its app-manifest.json, signed with the project's release key, under ",
      link(health.version ? `${RELEASES}/tag/v${health.version}` : RELEASES, "the release on GitHub"),
      ".",
    ),
    h("h2", null, "How your files are protected"),
    h(
      "ul",
      { class: "plain" },
      h("li", null, "Keys are sealed with HPKE (RFC 9180) and X-Wing: ML-KEM-768 with X25519, post-quantum from the start."),
      h("li", null, "Signatures: Ed25519. Contents, names and keys: AES-256-GCM. Key derivation: HKDF-SHA-256."),
      h("li", null, "Your password goes through Argon2id (64 MiB, 3 passes) in its own Worker, on this device."),
      h("li", null, "Every script and the WebAssembly module are loaded with Subresource Integrity, under a strict Content Security Policy with Trusted Types."),
    ),
    h("p", null, link("#/", "Back")),
  );

  void checkFiles(manifest.files, files);
  void cryptoWorker()
    .then((w) => w.call<string>("version"))
    .then((v) => wasm.replaceChildren(code(v, "wasm-version")))
    .catch(() => wasm.replaceChildren("couldn't start"));
  return page;
}

async function checkFiles(files: Record<string, string>, out: HTMLElement): Promise<void> {
  const names = Object.keys(files);
  const wrong: string[] = [];
  for (const name of names) {
    const bytes = await fetch(`./${name}`, { cache: "no-store" }).then((r) => r.arrayBuffer());
    if ((await sri384(bytes)) !== files[name]) wrong.push(name);
  }
  out.textContent = wrong.length
    ? `These files don't match the manifest: ${wrong.join(", ")}.`
    : `All ${names.length} files of this build match the manifest.`;
  out.className = wrong.length ? "status status-error" : "status status-ok";
}
