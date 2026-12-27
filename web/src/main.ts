// The IronDrive browser app for end-to-end encrypted accounts (e2ee.md §12.2).
// The page holds what's on screen and no keys; keys live in the crypto
// Worker (src/workers/crypto.ts).
import { h, link, replace } from "./lib/dom";
import { current, onRoute } from "./lib/router";
import { missingFeatures } from "./lib/support";
import { checkPage } from "./pages/check";
import { startPage } from "./pages/start";

type Page = (params: URLSearchParams) => Node | Promise<Node>;

const routes: Record<string, Page> = {
  "": startPage,
  check: checkPage,
};

// Any CSP or Trusted Types violation shows up in the console (and fails
// the browser tests).
document.addEventListener("securitypolicyviolation", (e) => {
  console.error("Content-Security-Policy violation:", e.violatedDirective, e.blockedURI || "inline");
});

const root = document.getElementById("app") as HTMLElement;

let rendering = 0;

async function render(): Promise<void> {
  const { name, params } = current();
  const page = routes[name] ?? routes[""];
  const ticket = ++rendering;
  try {
    const node = await page(params);
    if (ticket === rendering) replace(root, node);
  } catch (e) {
    console.error(e);
    if (ticket === rendering) {
      replace(root, h("section", { class: "card" }, h("h1", null, "Something went wrong"), h("p", null, "Reload the page to try again.")));
    }
  }
}

function start(): void {
  const missing = missingFeatures();
  if (missing.length) {
    replace(
      root,
      h(
        "section",
        { class: "card" },
        h("h1", null, "This browser can't open end-to-end encrypted files"),
        h("p", null, `It's missing: ${missing.join(", ")}. Use a current version of Firefox, Chrome, Edge or Safari, or the desktop app.`),
        h("p", null, link("/", "Back to IronDrive")),
      ),
    );
    return;
  }
  onRoute(() => void render());
  void render();
}

start();
