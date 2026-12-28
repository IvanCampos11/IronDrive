// Steps through the files pages, shared by the file tests.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, before, describe, test } from "node:test";
import { launch, makeUser, openPage, startServer } from "./helpers.mjs";
import { button, setUp, signIn } from "./flows.mjs";

export const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Bytes that don't compress or repeat. */
export function data(len, seed = 1) {
  const out = Buffer.alloc(len);
  let x = (seed * 2654435761 + 1) >>> 0;
  for (let i = 0; i < len; i++) {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    out[i] = (x >>> 3) & 0xff;
  }
  return out;
}

/**
 * One `describe` per browser, a fresh server and an E2EE account per test.
 * `fn(ctx)` gets `{ p, page, server, user, browser }` with the files page
 * open; `opts.chunkSize` sets the server's transport chunk size.
 */
export function suite(browserNames, title, tests, opts = {}) {
  for (const name of browserNames) {
    describe(`${title} (${name})`, () => {
      let browser;
      before(async () => {
        browser = await launch(name);
      });
      after(async () => {
        await browser?.close();
      });
      for (const [what, fn] of tests) {
        test(what, async () => {
          const server = await startServer({ chunkSize: opts.chunkSize });
          const p = await openPage(browser);
          try {
            const user = await makeUser(server, "alice");
            await setUp(p.page, server, user, { remember: !!opts.remember });
            await openFiles(p.page);
            await fn({ p, page: p.page, server, user, browser, browserName: name });
            await p.assertClean();
          } catch (e) {
            // Printed right away: the summary at the end is lost if the job stops.
            console.log(`FAILED ${title} (${name}) ${what}:\n${e.stack ?? e}`);
            await p.assertClean().catch((c) => console.log(c.message));
            console.log(await screen(p.page).catch(() => "(no page)"));
            console.log(server.log().slice(-3000));
            throw e;
          } finally {
            await p.close();
            await server.stop();
          }
        });
      }
    });
  }
}

/** What the page shows: its text, and each upload's state and message. */
export async function screen(page) {
  const uploads = await page
    .locator("[data-testid=upload]")
    .evaluateAll((rows) => rows.map((r) => `${r.dataset.name}: ${r.dataset.state}: ${r.textContent}`))
    .catch(() => []);
  const text = (await page.locator("main, body").first().innerText().catch(() => "")).slice(0, 1500);
  return `uploads:\n${uploads.join("\n")}\npage:\n${text}`;
}

/** From the account page to the files, without reloading the tab. */
export async function openFiles(page) {
  await page.getByRole("link", { name: "Open your files" }).click();
  await page.getByRole("heading", { name: "Your files" }).waitFor({ timeout: 60_000 });
}

/** Reload the tab: a remembered browser opens again on its own and comes
 * back to the page it was on. */
export async function reloadFiles(page) {
  await page.reload();
  await page.getByRole("heading", { name: "Your files" }).waitFor({ timeout: 60_000 });
}

/** Sign the same account in on a second page (its own context, a session). */
export async function secondPage(browser, server, user) {
  const p = await openPage(browser);
  await signIn(p.page, server, user);
  await openFiles(p.page);
  return p;
}

/** Go to a page of the app without a reload (a reload locks a session). */
export async function goHash(page, hash) {
  await page.evaluate((h) => (location.hash = h), hash);
}

/** `s` inside a double-quoted CSS attribute value. */
export const attr = (s) => s.replace(/["\\]/g, "\\$&");

export const row = (page, name) => page.locator(`[data-testid=entry][data-name="${attr(name)}"]`);

export async function waitRow(page, name) {
  await row(page, name).waitFor({ timeout: 60_000 });
}

/** Upload files (`{name, buffer}` or paths) into the open folder and wait
 * until each one is in the state wanted (default: uploaded and checked). */
export async function upload(page, files, state = "done") {
  await page.getByTestId("upload-input").setInputFiles(files);
  for (const f of files) {
    const name = typeof f === "string" ? f.split("/").pop() : f.name;
    try {
      await page.locator(`[data-testid=upload][data-name="${attr(name)}"][data-state="${state}"]`).last().waitFor({ timeout: 60_000 });
    } catch (e) {
      throw new Error(`${name} never got to ${state}\n${await screen(page)}`, { cause: e });
    }
  }
}

export async function newFolder(page, name) {
  await button(page, "New folder").click();
  await page.getByTestId("folder-name").fill(name);
  await button(page, "Create").click();
  await waitRow(page, name);
}

export async function openFolder(page, name) {
  await row(page, name).getByRole("link", { name, exact: true }).click();
  await page.locator(`.crumbs`).getByText(name).waitFor();
}

/** Start a download of `name` and read what it gives. Chromium and Firefox
 * stream it from the Service Worker: the same URL (the "Retry" link) is
 * fetched from the page, `{url, status, size, sha256, headers}` or
 * `{url, error}`. WebKit decrypts into a Blob, and the app's CSP rightly
 * keeps the page from fetching `blob:` URLs (`connect-src 'self'`), so
 * there the browser's own download is read: `{url, saved: true, size,
 * sha256}` or `{url, error}`. */
export async function fetchDownload(page, name, headers = {}) {
  const retry = page.getByTestId("retry-download");
  const before = (await retry.count()) ? await retry.getAttribute("href") : null;
  const click = () => row(page, name).getByRole("button", { name: "Download", exact: true }).click();
  const webkit = page.context().browser()?.browserType().name() === "webkit";
  const saved = webkit ? Promise.all([page.waitForEvent("download", { timeout: 60_000 }), click()]).then(([d]) => d) : click().then(() => null);
  const download = await saved;
  // A new download's link, not the one before it.
  await page.waitForFunction(
    ({ before, name }) => {
      const a = document.querySelector("[data-testid=retry-download]");
      return a && a.dataset.name === name && a.getAttribute("href") !== before;
    },
    { before, name },
    { timeout: 60_000 },
  );
  const url = await retry.getAttribute("href");
  if (!download) return { url, ...(await fetchInPage(page, url, headers)) };
  assert.match(url, /^blob:/, "WebKit downloads through a Blob");
  const failure = await download.failure();
  if (failure) return { url, error: failure };
  const chunks = [];
  for await (const c of await download.createReadStream()) chunks.push(c);
  const body = Buffer.concat(chunks);
  return { url, saved: true, size: body.length, sha256: sha256(body) };
}

/** `fetch(url)` in the page: status, headers, size and SHA-256 of the body. */
export function fetchInPage(page, url, headers = {}) {
  return page.evaluate(
    async ({ url, headers }) => {
      try {
        const res = await fetch(url, { headers });
        const body = new Uint8Array(await res.arrayBuffer());
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
        return {
          status: res.status,
          size: body.length,
          sha256: [...digest].map((b) => b.toString(16).padStart(2, "0")).join(""),
          headers: Object.fromEntries(res.headers.entries()),
          first: [...body.subarray(0, 16)],
        };
      } catch (e) {
        return { error: String(e) };
      }
    },
    { url, headers },
  );
}

/** Content blobs in the server's store, newest first. */
export function blobFiles(server) {
  const root = join(server.dataDir, "blobs", "objects", "content");
  const out = [];
  const walk = (dir) => {
    for (const n of readdirSync(dir)) {
      const path = join(dir, n);
      const st = statSync(path);
      if (st.isDirectory()) walk(path);
      else out.push({ path, size: st.size, mtime: st.mtimeMs });
    }
  };
  walk(root);
  return out.sort((a, b) => b.mtime - a.mtime);
}

/** Flip one byte of the newest stored blob at `offset` from its end. */
export function corruptNewestBlob(server, fromEnd = 40) {
  const [blob] = blobFiles(server);
  assert.ok(blob, "a blob is stored");
  const bytes = readFileSync(blob.path);
  bytes[bytes.length - fromEnd] ^= 0x01;
  chmodSync(blob.path, 0o644);
  writeFileSync(blob.path, bytes);
  return blob.path;
}

/** What another device restoring the version before would do: make it
 * current again, straight in the server's database. */
export function restorePrevious(server, entryId) {
  const db = new DatabaseSync(join(server.dataDir, "..", "db", "irondrive.db"));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    const done = db
      .prepare(
        "UPDATE e2ee_entries SET current_version_id = (SELECT previous_version_id FROM e2ee_versions WHERE id = e2ee_entries.current_version_id) WHERE id = ?",
      )
      .run(entryId);
    assert.equal(done.changes, 1);
  } finally {
    db.close();
  }
}

export { makeUser };
