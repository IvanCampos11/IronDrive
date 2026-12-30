// Uploads (e2ee.md §7.1, §12.2.4): encrypted in an upload Worker, sent in
// transport chunks, resumed after a reload, started over when the file
// changed, and read back after every commit: what the server stored must
// open to exactly the picked file before it counts as uploaded.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { browserNames } from "./helpers.mjs";
import { corruptNewestBlob, data, fetchDownload, goHash, reloadFiles, restorePrevious, row, sha256, suite, upload, waitRow } from "./drive.mjs";

const MiB = 1 << 20;

/** The stored upload sessions of this browser (IndexedDB). */
function sessions(page) {
  return page.evaluate(
    () =>
      new Promise((ok, fail) => {
        const req = indexedDB.open("irondrive-uploads", 1);
        req.onupgradeneeded = () => req.result.createObjectStore("sessions", { keyPath: "upload_id" });
        req.onerror = () => fail(String(req.error));
        req.onsuccess = () => {
          const get = req.result.transaction("sessions", "readonly").objectStore("sessions").getAll();
          get.onsuccess = () => ok(get.result);
        };
      }),
  );
}

/** Write `record` into the stored upload sessions. */
function putSession(page, record) {
  return page.evaluate(
    (r) =>
      new Promise((ok, fail) => {
        const req = indexedDB.open("irondrive-uploads", 1);
        req.onerror = () => fail(String(req.error));
        req.onsuccess = () => {
          const tx = req.result.transaction("sessions", "readwrite");
          tx.objectStore("sessions").put(r);
          tx.oncomplete = () => ok();
        };
      }),
    record,
  );
}

/** Upload `path` until the third transport chunk is about to go out, then
 * reload: two chunks are on the server, the session is in IndexedDB. */
async function interrupted(page, path) {
  let reached;
  const third = new Promise((r) => (reached = r));
  // Refused, not held: when the last route goes, Chromium and Firefox let a
  // held request through to the server, so a held chunk 2 arrived after all.
  // The page retries a refused chunk after a second; the reload comes first,
  // and the route stays until the old page is gone.
  const pattern = "**/api/v1/e2ee/uploads/*/chunks/2";
  await page.route(pattern, (route) => {
    reached();
    return route.abort("connectionreset");
  });
  await page.getByTestId("upload-input").setInputFiles(path);
  await third;
  const [stored] = await sessions(page);
  assert.ok(stored, "the session is kept");
  // Neither the name nor the plaintext's hash is kept in the clear.
  assert.ok(!("name" in stored) && !("sha256" in stored), Object.keys(stored).join());
  assert.ok(!JSON.stringify(stored).includes("big.bin"));
  await reloadFiles(page);
  await page.unroute(pattern);
  return stored;
}

const tmp = () => mkdtempSync(join(tmpdir(), "irondrive-upload-"));

suite(
  browserNames,
  "uploads",
  [
    [
      "uploads are read back before they count, at every size",
      async ({ page }) => {
        const files = [
          { name: "empty.bin", buffer: Buffer.alloc(0) },
          { name: "one.bin", buffer: Buffer.from([7]) },
          { name: "chunk.bin", buffer: data(MiB, 2) },
          { name: "more.bin", buffer: data(3 * MiB + 5, 3) },
        ];
        await upload(page, files);
        for (const f of files) {
          const done = page.locator(`[data-testid=upload][data-name="${f.name}"]`);
          assert.equal(await done.getByTestId("upload-message").textContent(), "Uploaded and checked.");
          const got = await fetchDownload(page, f.name);
          if (!got.saved) assert.equal(got.status, 200, JSON.stringify(got));
          assert.equal(got.size, f.buffer.length);
          assert.equal(got.sha256, sha256(f.buffer));
        }
        assert.deepEqual(await sessions(page), [], "nothing is left to resume");
      },
    ],
    [
      "an upload resumes after a reload without sending again what the server has",
      async ({ page }) => {
        const dir = tmp();
        try {
          const path = join(dir, "big.bin");
          const bytes = data(5 * MiB + 123, 4);
          writeFileSync(path, bytes);
          const stored = await interrupted(page, path);

          const unfinished = page.locator('[data-testid=unfinished][data-name="big.bin"]');
          await unfinished.getByText(/Didn't finish: 2\.0 MB of/).waitFor();
          const sent = [];
          page.on("request", (r) => {
            const m = /\/e2ee\/uploads\/[^/]+\/chunks\/(\d+)$/.exec(r.url());
            if (m && r.method() === "PUT") sent.push(Number(m[1]));
          });
          await unfinished.getByTestId("resume-input").setInputFiles(path);
          await page.locator('[data-testid=upload][data-name="big.bin"][data-state="done"]').waitFor({ timeout: 120_000 });
          assert.deepEqual(sent.sort(), [2, 3, 4, 5], "only the chunks the server didn't have");
          assert.equal((await fetchDownload(page, "big.bin")).sha256, sha256(bytes));

          // The same version: resuming never made a new one.
          await row(page, "big.bin").getByRole("link", { name: "Versions" }).click();
          const versions = page.getByTestId("version");
          await versions.first().waitFor();
          assert.deepEqual(await versions.evaluateAll((r) => r.map((x) => x.dataset.version)), [stored.version_id]);
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      },
    ],
    [
      "a session kept with its name and hash in the clear loses them",
      async ({ page }) => {
        const dir = tmp();
        try {
          const path = join(dir, "big.bin");
          const bytes = data(5 * MiB, 4);
          writeFileSync(path, bytes);
          const stored = await interrupted(page, path);
          await putSession(page, { ...stored, name: "big.bin", sha256: sha256(bytes) });
          await reloadFiles(page);
          await page.locator('[data-testid=unfinished][data-name="big.bin"]').waitFor();
          assert.deepEqual(await sessions(page), [stored]);
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      },
    ],
    [
      "a file that changed starts over with a new version and key",
      async ({ page }) => {
        const dir = tmp();
        try {
          const path = join(dir, "big.bin");
          writeFileSync(path, data(5 * MiB, 5));
          const stored = await interrupted(page, path);

          // Same name, size and modification time, other bytes.
          const changed = data(5 * MiB, 6);
          writeFileSync(path, changed);
          const when = new Date(stored.last_modified);
          utimesSync(path, when, when);
          const unfinished = page.locator('[data-testid=unfinished][data-name="big.bin"]');
          await unfinished.getByTestId("resume-input").setInputFiles(path);
          await page.locator('[data-testid=upload][data-name="big.bin"][data-state="done"]').waitFor({ timeout: 120_000 });
          assert.equal((await fetchDownload(page, "big.bin")).sha256, sha256(changed));

          await row(page, "big.bin").getByRole("link", { name: "Versions" }).click();
          const versions = page.getByTestId("version");
          await versions.first().waitFor();
          const ids = await versions.evaluateAll((r) => r.map((x) => x.dataset.version));
          assert.equal(ids.length, 1);
          assert.notEqual(ids[0], stored.version_id, "a new version, never the old key over other bytes");
          assert.deepEqual(await sessions(page), []);
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      },
    ],
    [
      "a read-back that doesn't match keeps nothing broken as current",
      async ({ page, server }) => {
        // What the server stores gets a flipped bit right after the commit,
        // as an encryption or storage bug would leave it.
        const corruptNextCommit = async () => {
          const pattern = "**/api/v1/e2ee/uploads/*/commit";
          await page.route(pattern, async (route) => {
            const response = await route.fetch();
            corruptNewestBlob(server);
            await route.fulfill({ response });
            await page.unroute(pattern);
          });
        };

        // A new file goes to the trash.
        await corruptNextCommit();
        await upload(page, [{ name: "new.bin", buffer: data(200_000, 7) }], "failed");
        const msg = page.locator('[data-testid=upload][data-name="new.bin"]').getByTestId("upload-message");
        assert.match(await msg.textContent(), /^The check after uploading failed: what the server stored doesn't open to your file\. It wasn't kept as the current version\./);
        assert.equal(await row(page, "new.bin").count(), 0);
        await goHash(page, "#/trash");
        await page.locator('[data-testid=trashed][data-name="new.bin"]').waitFor();
        await goHash(page, "#/files");

        // A new version gives way to the one before it.
        const good = data(300_000, 8);
        await upload(page, [{ name: "doc.bin", buffer: good }]);
        await corruptNextCommit();
        await upload(page, [{ name: "doc.bin", buffer: data(300_000, 9) }], "failed");
        await waitRow(page, "doc.bin");
        assert.equal((await fetchDownload(page, "doc.bin")).sha256, sha256(good));
        await row(page, "doc.bin").getByRole("link", { name: "Versions" }).click();
        await page.locator("[data-testid=version][data-state='set aside']").waitFor();
        await goHash(page, "#/files");

        // Another device makes the version before current again between the
        // commit and the check: the rollback doesn't write over that.
        const before = data(300_000, 10);
        await upload(page, [{ name: "race.bin", buffer: before }]);
        const pattern = "**/api/v1/e2ee/uploads/*/commit";
        await page.route(pattern, async (route) => {
          const response = await route.fetch();
          const { entry } = await response.json();
          corruptNewestBlob(server);
          restorePrevious(server, entry.id);
          await route.fulfill({ response });
          await page.unroute(pattern);
        });
        await upload(page, [{ name: "race.bin", buffer: data(300_000, 11) }], "failed");
        const raced = page.locator('[data-testid=upload][data-name="race.bin"][data-state="failed"]').getByTestId("upload-message");
        assert.match(await raced.textContent(), /Open its versions and restore an older one\./);
        assert.equal((await fetchDownload(page, "race.bin")).sha256, sha256(before));
        await row(page, "race.bin").getByRole("link", { name: "Versions" }).click();
        const versions = page.getByTestId("version");
        await versions.first().waitFor();
        assert.equal(await versions.count(), 2, "no copy written over the other device's choice");
      },
    ],
  ],
  { remember: true, chunkSize: MiB },
);
