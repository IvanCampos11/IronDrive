// Previews (e2ee.md §12.2.7): images and text in an `<iframe sandbox>`
// from a `blob:` URL with a type the app picks, never the file's own;
// HTML, SVG and PDF only download. Files that try to run script, reach the
// page or navigate it get nowhere.
import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import { browserNames } from "./helpers.mjs";
import { row, sha256, suite, upload } from "./drive.mjs";

/** A small valid PNG (4×4, red). */
function png() {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (buf) => {
    let c = ~0 >>> 0;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return ~c >>> 0;
  };
  const chunk = (type, body) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(body.length);
    const tb = Buffer.concat([Buffer.from(type), body]);
    const c = Buffer.alloc(4);
    c.writeUInt32BE(crc(tb));
    return Buffer.concat([len, tb, c]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(4, 0);
  ihdr.writeUInt32BE(4, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const rows = Buffer.concat(Array.from({ length: 4 }, () => Buffer.from([0, 255, 0, 0, 255, 0, 0, 255, 0, 0, 255, 0, 0])));
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(rows)), chunk("IEND", Buffer.alloc(0))]);
}

// What a hostile file would try: run script, reach the app, navigate it.
const ATTACK = `<!doctype html><html><head><meta http-equiv="refresh" content="0;url=javascript:top.postMessage('escaped','*')"></head>
<body><script>try{top.postMessage('escaped','*')}catch(e){}try{parent.document.title='escaped'}catch(e){}try{top.location='about:blank#escaped'}catch(e){}</script>
<img src="x" onerror="top.postMessage('escaped','*')"><form action="/api/v1/auth/logout" method="post"><button>x</button></form>
<svg onload="top.postMessage('escaped','*')"></svg></body></html>`;

/** Watch the app for anything a previewed file could cause. */
async function watch(page) {
  await page.evaluate(() => {
    window.__escaped = [];
    window.addEventListener("message", (e) => window.__escaped.push(String(e.data)));
  });
  const dialogs = [];
  page.on("dialog", (d) => {
    dialogs.push(d.message());
    void d.dismiss();
  });
  const popups = [];
  page.context().on("page", (p) => popups.push(p.url()));
  return async () => {
    const seen = await page.evaluate(() => window.__escaped);
    assert.deepEqual(seen, [], "no message from a preview");
    assert.deepEqual(dialogs, []);
    assert.deepEqual(popups, []);
    assert.doesNotMatch(await page.title(), /escaped/);
    assert.doesNotMatch(page.url(), /escaped/);
  };
}

/** Keep every Blob the app makes a `blob:` URL for, so a test can read
 * what a preview shows. The page can't fetch its own `blob:` URLs: the
 * app's CSP has `connect-src 'self'`, as it should. Preview URLs are made
 * in the preview document, so frames (same-origin ones; the sandboxed
 * frame runs nothing) record into the app's list too. */
async function recordBlobs(page) {
  const record = () => {
    const top = window.top;
    const made = (top.__blobs ??= new Map());
    const make = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (b) => {
      const u = make(b);
      made.set(u, b);
      return u;
    };
  };
  // In frames from now on (a function, not a string: no eval under their CSP).
  await page.addInitScript(() => {
    if (window === window.top) return;
    try {
      const top = window.top;
      const made = (top.__blobs ??= new Map());
      const make = URL.createObjectURL.bind(URL);
      URL.createObjectURL = (b) => {
        const u = make(b);
        made.set(u, b);
        return u;
      };
    } catch {}
  });
  await page.evaluate(record);
}

// What browsers log about the sandbox doing its job, and nothing else:
// - every browser: Playwright's own init script can't run in a frame
//   without allow-scripts;
// - Chromium and WebKit: their image and text documents come with inline
//   style, which the inherited CSP (style-src 'self') refuses;
// - WebKit: the probe below that tries to reach into the frame.
const SANDBOX_NOISE = [
  /^console: Blocked script execution in 'blob:[^']+' because the document's frame is sandboxed and the 'allow-scripts' permission is not set\.$/,
  /^console: Applying inline style violates the following Content Security Policy directive 'style-src 'self''/,
  /^console: Refused to apply a stylesheet because its hash, its nonce, or 'unsafe-inline' does not appear in the style-src directive of the Content Security Policy\.$/,
  /^console: Sandbox access violation: Blocked a frame at "[^"]+" from accessing a frame at "[^"]+"\.\s+The frame being accessed is sandboxed and lacks the "allow-same-origin" flag\.$/,
];

/** The open preview: the app's preview document, the sandboxed frame in
 * it, and the Blob that frame's `blob:` URL holds. */
async function previewFrame(p) {
  const host = p.page.getByTestId("preview");
  await host.waitFor();
  await host.evaluate(
    (el) =>
      new Promise((ok, fail) => {
        const t0 = Date.now();
        const look = () => {
          if (el.contentDocument?.querySelector("iframe")?.src) ok();
          else if (Date.now() - t0 > 30_000) fail(new Error("no sandboxed frame in the preview document"));
          else setTimeout(look, 50);
        };
        look();
      }),
  );
  const f = await host.evaluate(async (el) => {
    const doc = el.contentDocument;
    const frames = doc.querySelectorAll("iframe");
    const inner = frames[0];
    let reachable = true;
    try {
      reachable = !!inner.contentDocument || !!inner.contentWindow.document;
    } catch {
      reachable = false;
    }
    const blob = window.__blobs?.get(inner.src);
    const body = blob ? new Uint8Array(await blob.arrayBuffer()) : null;
    const digest = body ? new Uint8Array(await crypto.subtle.digest("SHA-256", body)) : null;
    return {
      host: new URL(doc.URL).pathname,
      hostSandbox: el.hasAttribute("sandbox"),
      hostScripts: doc.scripts.length,
      frames: frames.length,
      sandbox: inner.getAttribute("sandbox"),
      allow: inner.sandbox.length,
      src: inner.src,
      type: blob?.type,
      size: body?.length,
      sha256: digest && [...digest].map((b) => b.toString(16).padStart(2, "0")).join(""),
      reachable,
      srcdoc: inner.hasAttribute("srcdoc"),
    };
  });
  // The app's own document, which runs nothing, holds exactly one frame:
  // the sandboxed one.
  assert.match(f.host, /\/preview\.html$/);
  assert.equal(f.hostScripts, 0);
  assert.equal(f.frames, 1);
  // Let the frame load and the browser say what it says about it.
  await p.page.waitForTimeout(500);
  return f;
}

/** Close the preview; only the sandbox's own messages are let through. */
async function closePreview(p) {
  await p.page.getByRole("button", { name: "Close" }).click();
  await p.page.getByTestId("preview").waitFor({ state: "detached" });
  for (const re of SANDBOX_NOISE) p.allowConsole(re);
}

suite(browserNames, "previews", [
  [
    "images and text preview in a sandbox, with the type the app picks",
    async ({ p, page }) => {
      const check = await watch(page);
      await recordBlobs(page);
      const image = png();
      const text = Buffer.from("Hello, plain text.\n<b>not bold</b>\n");
      await upload(page, [
        { name: "red.png", buffer: image },
        { name: "notes.txt", buffer: text },
      ]);

      await row(page, "red.png").getByRole("button", { name: "red.png" }).click();
      // Nothing so far that the preview's allowances below could hide.
      await p.assertClean();
      let f = await previewFrame(p);
      assert.equal(f.sandbox, "", "sandbox without any allow- token");
      assert.equal(f.allow, 0);
      assert.match(f.src, /^blob:/);
      assert.equal(f.type, "image/png");
      assert.equal(f.size, image.length);
      assert.equal(f.sha256, sha256(image));
      assert.equal(f.reachable, false, "an opaque origin: the app can't reach into it, nor it into the app");
      await closePreview(p);

      await row(page, "notes.txt").getByRole("button", { name: "notes.txt" }).click();
      f = await previewFrame(p);
      assert.equal(f.sandbox, "");
      assert.match(f.type, /^text\/plain;\s*charset=utf-8$/i);
      assert.equal(f.size, text.length);
      assert.equal(f.sha256, sha256(text));
      await closePreview(p);
      await check();
    },
  ],
  [
    "files that try to run script or reach the app get nowhere",
    async ({ p, page }) => {
      const check = await watch(page);
      await recordBlobs(page);
      const files = [
        // Shown as text and as a broken image: never as a document.
        { name: "attack.txt", buffer: Buffer.from(ATTACK) },
        { name: "attack.png", buffer: Buffer.from(ATTACK) },
        // Never shown at all, only downloaded.
        { name: "attack.html", buffer: Buffer.from(ATTACK) },
        { name: "attack.svg", buffer: Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" onload="top.postMessage('escaped','*')"><script>top.postMessage('escaped','*')</script></svg>`) },
        { name: "attack.pdf", buffer: Buffer.from("%PDF-1.4\n1 0 obj<</OpenAction<</S/JavaScript/JS(app.alert('escaped'))>>>>endobj\n%%EOF\n") },
        // A name is text, wherever it shows.
        { name: `<img src=x onerror="top.postMessage('escaped','*')">.txt`, buffer: Buffer.from("x") },
      ];
      await upload(page, files);
      await p.assertClean();

      for (const name of ["attack.txt", "attack.png"]) {
        await row(page, name).getByRole("button", { name }).click();
        const f = await previewFrame(p);
        assert.equal(f.sandbox, "");
        assert.equal(f.srcdoc, false);
        assert.equal(f.reachable, false);
        assert.match(f.type, name.endsWith(".png") ? /^image\/png$/ : /^text\/plain/i);
        assert.equal(f.sha256, sha256(Buffer.from(ATTACK)));
        // Give anything in it time to try.
        await page.waitForTimeout(1500);
        await closePreview(p);
      }
      for (const name of ["attack.html", "attack.svg", "attack.pdf"]) {
        await row(page, name).getByRole("button", { name }).click();
        // A download starts; nothing is shown.
        await page.getByTestId("retry-download").waitFor();
        assert.equal(await page.getByTestId("preview").count(), 0, `${name} isn't previewed`);
        assert.equal(await page.getByTestId("player").count(), 0);
      }
      const odd = files[5].name;
      assert.equal(await row(page, odd).getByRole("button", { name: odd }).count(), 1, "the name is shown as text");
      assert.equal(await page.locator("img[src=x]").count(), 0);
      await page.waitForTimeout(1000);
      await check();
    },
  ],
]);
