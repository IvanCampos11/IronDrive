// The IronDrive browser app for end-to-end encrypted accounts (e2ee.md §12.2).
// The page holds what's on screen and no keys; keys live in the crypto
// Worker (src/workers/crypto.ts).
import { h, link, replace } from "./lib/dom";
import { current, go, onRoute } from "./lib/router";
import { missingFeatures } from "./lib/support";
import { approvePage } from "./pages/approve";
import { checkPage } from "./pages/check";
import { filesPage } from "./pages/files";
import { homePage, lockedPage } from "./pages/home";
import { pairPage } from "./pages/pair";
import { recoverPage } from "./pages/recover";
import { setupPage } from "./pages/setup";
import { signInPage } from "./pages/signin";
import { startPage } from "./pages/start";
import { trashPage } from "./pages/trash";
import { versionsPage } from "./pages/versions";
import { forgetAll } from "./lib/downloads";
import { onLock, watchIdle, watchSignOut } from "./lib/session";
import { stopUploads } from "./lib/uploads";

type Page = (params: URLSearchParams) => Node | Promise<Node>;

const routes: Record<string, Page> = {
  "": startPage,
  check: checkPage,
  signin: signInPage,
  setup: setupPage,
  home: homePage,
  files: filesPage,
  versions: versionsPage,
  trash: trashPage,
  locked: lockedPage,
  pair: pairPage,
  approve: approvePage,
  recover: recoverPage,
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
  onLock(stopUploads);
  onLock(forgetAll);
  watchIdle(() => go("locked"));
  watchSignOut((notice) => go("signin", { notice }));
  void render();
}

start();
