// The app shell: only with E2EE on, strict headers, SRI-loaded Workers and
// WASM, Trusted Types enforced, and "Check this app".
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, before, describe, test } from "node:test";
import { appPath, browserNames, launch, openPage, startServer } from "./helpers.mjs";

const CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; connect-src 'self'; " +
  "img-src 'self' blob:; media-src 'self' blob:; style-src 'self'; font-src 'self'; frame-src 'self'; " +
  "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types irondrive";
// The document previews open in (e2ee.md §12.2.7): the app may frame it.
const PREVIEW_CSP =
  "default-src 'none'; style-src 'self'; img-src blob:; frame-src blob:; frame-ancestors 'self'; base-uri 'none'; " +
  "form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

test("without IRONDRIVE_E2EE_DEV there is no app", async () => {
  const server = await startServer({ e2ee: false });
  try {
    for (const path of ["/app/", "/app/0123456789abcdef/"]) {
      assert.equal((await fetch(server.url + path, { redirect: "manual" })).status, 404, path);
    }
  } finally {
    await server.stop();
  }
});

test("every app response has the strict headers", async () => {
  const server = await startServer();
  try {
    const path = await appPath(server);
    const manifest = Buffer.from(await (await fetch(`${server.url}${path}app-manifest.json`)).arrayBuffer());
    assert.equal(path, `/app/${createHash("sha256").update(manifest).digest("hex").slice(0, 16)}/`);
    const files = Object.keys(JSON.parse(manifest).files);
    assert.ok(files.includes("preview.html"), "the build has its preview document");
    for (const name of ["", ...files]) {
      const res = await fetch(`${server.url}${path}${name}`);
      assert.equal(res.status, 200, name);
      const preview = name === "preview.html";
      assert.equal(res.headers.get("content-security-policy"), preview ? PREVIEW_CSP : CSP, name);
      assert.equal(res.headers.get("x-frame-options"), preview ? "SAMEORIGIN" : "DENY", name);
      assert.equal(res.headers.get("cross-origin-opener-policy"), "same-origin", name);
      assert.equal(res.headers.get("cross-origin-resource-policy"), "same-origin", name);
      assert.equal(res.headers.get("referrer-policy"), "no-referrer", name);
      assert.equal(res.headers.get("x-content-type-options"), "nosniff", name);
      const cache = res.headers.get("cache-control");
      assert.equal(cache, name === "" || name === "index.html" ? "no-cache" : "public, max-age=31536000, immutable", name);
    }
  } finally {
    await server.stop();
  }
});

test("big files go out compressed and decode to what the manifest lists", async () => {
  const server = await startServer();
  try {
    const path = await appPath(server);
    const manifest = JSON.parse(await (await fetch(`${server.url}${path}app-manifest.json`)).text());
    const sri = (bytes) => "sha384-" + createHash("sha384").update(bytes).digest("base64");
    for (const name of ["crypto.wasm", "strength.wasm", "app.js", "crypto-worker.js"]) {
      for (const [accept, encoding] of [
        ["br, gzip", "br"],
        ["gzip", "gzip"],
        ["identity", null],
      ]) {
        // fetch decodes the body, as browsers do before checking SRI.
        const res = await fetch(`${server.url}${path}${name}`, { headers: { "accept-encoding": accept } });
        assert.equal(res.status, 200, name);
        assert.equal(res.headers.get("content-encoding"), encoding, `${name} for ${accept}`);
        assert.equal(res.headers.get("vary"), "Accept-Encoding", name);
        assert.equal(sri(Buffer.from(await res.arrayBuffer())), manifest.files[name], `${name} for ${accept}`);
      }
    }
    const raw = await fetch(`${server.url}${path}crypto.wasm.br`);
    assert.equal(raw.status, 404, "the copies aren't files of their own");
  } finally {
    await server.stop();
  }
});

for (const name of browserNames) {
  describe(name, () => {
    let server;
    let browser;
    before(async () => {
      server = await startServer();
      browser = await launch(name);
    });
    after(async () => {
      await browser?.close();
      await server?.stop();
    });

    test("Check this app matches what the server serves", async () => {
      const p = await openPage(browser);
      try {
        await p.page.goto(`${server.url}/app/#/check`);
        await p.page.getByTestId("files").filter({ hasText: "match the manifest" }).waitFor();
        assert.match(await p.page.getByTestId("files").textContent(), /^All \d+ files of this build match the manifest\.$/);
        assert.equal(await p.page.getByTestId("agree").textContent(), "The build, its manifest and the scripts running now agree.");
        // It says what it can't check, and how to check from outside.
        await p.page.getByText("This page comes from the server it checks.", { exact: false }).waitFor();
        assert.equal(
          await p.page.getByTestId("verify-command").textContent(),
          `node web/verify.mjs --url ${server.url} --sig app-manifest.json.minisig`,
        );

        const path = await appPath(server);
        assert.equal(new URL(p.page.url()).pathname, path);
        const manifest = Buffer.from(await (await fetch(`${server.url}${path}app-manifest.json`)).arrayBuffer());
        const want = "sha384-" + createHash("sha384").update(manifest).digest("base64");
        assert.equal(await p.page.getByTestId("manifest-hash").textContent(), want);
        assert.equal(await p.page.getByTestId("build").textContent(), path.split("/")[2]);
        // The crypto Worker started from the SRI-checked script and WASM.
        const wasm = p.page.getByTestId("wasm-version");
        await wasm.waitFor();
        assert.equal(await wasm.textContent(), JSON.parse(manifest).crypto);
        await p.assertClean();
      } finally {
        await p.close();
      }
    });

    test("only the preview document can be framed, by the app", async () => {
      const p = await openPage(browser);
      try {
        await p.page.goto(`${server.url}/app/`);
        await p.page.getByText("Open your encrypted files").waitFor();
        await p.assertClean();
        const framed = await p.page.evaluate(async () => {
          const open = (src) =>
            new Promise((ok) => {
              const f = document.createElement("iframe");
              let done = false;
              const finish = () => {
                if (done) return;
                done = true;
                let doc = null;
                try {
                  doc = f.contentDocument;
                } catch {}
                const r = { app: !!doc?.getElementById("app"), path: doc ? new URL(doc.URL).pathname : null, scripts: doc ? doc.scripts.length : -1 };
                f.remove();
                ok(r);
              };
              f.addEventListener("load", finish);
              setTimeout(finish, 5000);
              f.src = src;
              document.body.append(f);
            });
          return { preview: await open("preview.html"), shell: await open("./") };
        });
        assert.match(framed.preview.path ?? "", /\/preview\.html$/, "the app frames its preview document");
        assert.equal(framed.preview.scripts, 0, "which has no script");
        assert.equal(framed.shell.app, false, "the app itself can't be framed, not even by the app");
        // Browsers report the refused frame. WebKit puts it in a sandboxed
        // blank document, and looking into that says so.
        await p.page.waitForTimeout(300);
        await p.takeViolations();
        p.allowConsole(
          /^console: Sandbox access violation: Blocked a frame at "[^"]+" from accessing a frame at "[^"]+"\.\s+The frame being accessed is sandboxed and lacks the "allow-same-origin" flag\.$/,
        );
        await p.assertClean();
      } finally {
        await p.close();
      }
    });

    test("Trusted Types and the CSP block injected code", async () => {
      const p = await openPage(browser);
      try {
        await p.page.goto(`${server.url}/app/`);
        await p.page.getByText("Open your encrypted files").waitFor();
        await p.assertClean();

        const html = await p.page.evaluate(() => {
          try {
            document.body.insertAdjacentHTML("beforeend", "<b id=injected>x</b>");
          } catch (e) {
            return e.name;
          }
          return document.getElementById("injected") ? "inserted" : "missing";
        });
        assert.equal(html, "TypeError", "HTML sinks need a TrustedHTML, which no policy makes");

        const ran = await p.page.evaluate(async () => {
          try {
            const s = document.createElement("script");
            s.textContent = "window.__ran = true";
            document.body.append(s);
          } catch {}
          await new Promise((r) => setTimeout(r, 100));
          return window.__ran === true;
        });
        assert.equal(ran, false, "inline script must not run");

        const worker = await p.page.evaluate(() => {
          try {
            new Worker(URL.createObjectURL(new Blob(["1"], { type: "text/javascript" })));
            return "started";
          } catch (e) {
            return e.name;
          }
        });
        assert.equal(worker, "TypeError", "only the app's own policy makes worker URLs");

        const violations = await p.takeViolations();
        assert.ok(violations.length >= 3, `violations were reported: ${violations.join(", ")}`);
        await p.assertClean();
      } finally {
        await p.close();
      }
    });
  });
}
