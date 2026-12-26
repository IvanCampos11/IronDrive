// "Check this app" (e2ee.md §12.2.8): what this browser is running, so
// anyone can compare it with what the project published. It shows the
// build, the SHA-384 of the manifest the page loaded with, and checks every
// file of the build against that manifest. It can't prove the server is
// honest (it is served by that server); comparing the manifest hash with
// the release notes, or the verifier extension later, can.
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

export async function checkPage(): Promise<Node> {
  const build = location.pathname.split("/").filter(Boolean)[1] ?? "";
  const res = await fetch("./app-manifest.json", { cache: "no-store" });
  const raw = new Uint8Array(await res.arrayBuffer());
  const manifest = JSON.parse(new TextDecoder().decode(raw)) as { files: Record<string, string> };
  const hash = await sri384(raw);
  const health = (await fetch("/health").then((r) => r.json()).catch(() => ({}))) as { version?: string };

  const files = h("p", { attrs: { "data-testid": "files" } }, "Checking every file of this build…");
  const wasm = h("span", null, "…");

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
    files,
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
