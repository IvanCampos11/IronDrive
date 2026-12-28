// Previews (e2ee.md §12.2.7): images and text in an `<iframe sandbox>`
// from a `blob:` URL with a type the app picks, never the file's own;
// HTML, SVG and PDF only download. Files that try to run script, reach the
// page or navigate it get nowhere.
import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import { browserNames } from "./helpers.mjs";
import { row, suite, upload } from "./drive.mjs";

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

/** The open preview: its attributes, and what its blob: URL holds. */
async function previewFrame(page) {
  const frame = page.getByTestId("preview");
  await frame.waitFor();
  return frame.evaluate(async (el) => {
    let reachable = true;
    try {
      reachable = !!el.contentDocument || !!el.contentWindow.document;
    } catch {
      reachable = false;
    }
    const res = await fetch(el.src);
    const body = new Uint8Array(await res.arrayBuffer());
    return { sandbox: el.getAttribute("sandbox"), allow: el.sandbox.length, src: el.src, type: res.headers.get("content-type"), size: body.length, reachable, srcdoc: el.hasAttribute("srcdoc") };
  });
}

suite(browserNames, "previews", [
  [
    "images and text preview in a sandbox, with the type the app picks",
    async ({ page }) => {
      const check = await watch(page);
      const image = png();
      const text = Buffer.from("Hello, plain text.\n<b>not bold</b>\n");
      await upload(page, [
        { name: "red.png", buffer: image },
        { name: "notes.txt", buffer: text },
      ]);

      await row(page, "red.png").getByRole("button", { name: "red.png" }).click();
      let f = await previewFrame(page);
      assert.equal(f.sandbox, "", "sandbox without any allow- token");
      assert.equal(f.allow, 0);
      assert.match(f.src, /^blob:/);
      assert.equal(f.type, "image/png");
      assert.equal(f.size, image.length);
      assert.equal(f.reachable, false, "an opaque origin: the app can't reach into it, nor it into the app");
      await page.getByRole("button", { name: "Close" }).click();
      await page.getByTestId("preview").waitFor({ state: "detached" });

      await row(page, "notes.txt").getByRole("button", { name: "notes.txt" }).click();
      f = await previewFrame(page);
      assert.equal(f.sandbox, "");
      assert.match(f.type, /^text\/plain;\s*charset=utf-8$/i);
      assert.equal(f.size, text.length);
      await page.getByRole("button", { name: "Close" }).click();
      await check();
    },
  ],
  [
    "files that try to run script or reach the app get nowhere",
    async ({ page }) => {
      const check = await watch(page);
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

      for (const name of ["attack.txt", "attack.png"]) {
        await row(page, name).getByRole("button", { name }).click();
        const f = await previewFrame(page);
        assert.equal(f.sandbox, "");
        assert.equal(f.srcdoc, false);
        assert.equal(f.reachable, false);
        assert.match(f.type, name.endsWith(".png") ? /^image\/png$/ : /^text\/plain/i);
        // Give anything in it time to try.
        await page.waitForTimeout(1500);
        await page.getByRole("button", { name: "Close" }).click();
        await page.getByTestId("preview").waitFor({ state: "detached" });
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
