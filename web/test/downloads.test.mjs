// Downloads and media through the Service Worker (e2ee.md §12.2.5), and
// the native client (examples/e2ee_client.rs) opening what the browser
// stored and the other way round (§19.2 cross-client).
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { browserNames } from "./helpers.mjs";
import { corruptNewestBlob, data, fetchDownload, fetchInPage, goHash, row, sha256, suite, upload, waitRow } from "./drive.mjs";

const MiB = 1 << 20;
const repo = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const client = process.env.IRONDRIVE_E2EE_CLIENT || join(repo, "target", "debug", "examples", "e2ee_client");

/** A second of a 440 Hz tone, 8 kHz mono 16-bit PCM. */
function wav(seconds = 1, rate = 8000) {
  const n = seconds * rate;
  const b = Buffer.alloc(44 + n * 2);
  b.write("RIFF", 0);
  b.writeUInt32LE(36 + n * 2, 4);
  b.write("WAVEfmt ", 8);
  b.writeUInt32LE(16, 16);
  b.writeUInt16LE(1, 20);
  b.writeUInt16LE(1, 22);
  b.writeUInt32LE(rate, 24);
  b.writeUInt32LE(rate * 2, 28);
  b.writeUInt16LE(2, 32);
  b.writeUInt16LE(16, 34);
  b.write("data", 36);
  b.writeUInt32LE(n * 2, 40);
  for (let i = 0; i < n; i++) b.writeInt16LE(Math.round(Math.sin((2 * Math.PI * 440 * i) / rate) * 8000), 44 + 2 * i);
  return b;
}

/** Click "Download" on `name` and wait for the browser's own download:
 * the first one in a page (Chromium blocks later automatic ones). */
async function browserDownload(page, name) {
  const [download] = await Promise.all([page.waitForEvent("download"), row(page, name).getByRole("button", { name: "Download", exact: true }).click()]);
  return download;
}

/** The player's Service Worker URL for a media file. */
async function playerUrl(page, name) {
  await row(page, name).getByRole("button", { name }).click();
  const player = page.getByTestId("player");
  await player.waitFor();
  return { player, url: await player.evaluate((el) => el.src) };
}

suite(browserNames, "downloads", [
  [
    "downloads stream through the Service Worker, media with ranges",
    async ({ page, browserName }) => {
      const big = data(2 * MiB + 5, 11);
      await upload(page, [{ name: "big.bin", buffer: big }]);
      // Chromium and Firefox stream it from the Service Worker (this failed
      // in Chromium while the link had a `download` attribute); WebKit
      // doesn't send download links there, so it decrypts into a Blob.
      const download = await browserDownload(page, "big.bin");
      assert.equal(download.suggestedFilename(), "big.bin");
      const dir = mkdtempSync(join(tmpdir(), "irondrive-dl-"));
      try {
        const saved = join(dir, "big.bin");
        await download.saveAs(saved);
        assert.equal(sha256(readFileSync(saved)), sha256(big));
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
      const url = await page.getByTestId("retry-download").getAttribute("href");
      if (browserName !== "webkit") {
        // The "Retry" link is the same Service Worker URL, without a
        // `download` attribute: Chromium sends those past the Service Worker.
        assert.equal(await page.getByTestId("retry-download").getAttribute("download"), null);
        const got = await fetchInPage(page, url);
        assert.equal(got.sha256, sha256(big));
        assert.match(new URL(url, "http://x").pathname, /\/dl\/[0-9a-f]{32}\/big\.bin$/);
        assert.equal(got.status, 200);
        assert.equal(got.headers["content-length"], String(big.length));
        assert.match(got.headers["content-disposition"], /^attachment; filename="big\.bin"; filename\*=UTF-8''big\.bin$/);
        assert.equal(got.headers["accept-ranges"], "bytes");
        assert.equal(got.headers["x-content-type-options"], "nosniff");
        assert.match(got.headers["content-security-policy"], /sandbox/);
      } else {
        assert.match(url, /^blob:/);
      }

      // Ranges, in every browser: a long tone, so it spans chunks.
      const tone = wav(70);
      await upload(page, [{ name: "long.wav", buffer: tone }]);
      const { url: media } = await playerUrl(page, "long.wav");
      assert.match(new URL(media).pathname, /\/dl\/[0-9a-f]{32}\/long\.wav$/);
      const across = await fetchInPage(page, media, { range: "bytes=1048570-1048590" });
      assert.equal(across.status, 206);
      assert.equal(across.headers["content-range"], `bytes 1048570-1048590/${tone.length}`);
      assert.equal(across.sha256, sha256(tone.subarray(1048570, 1048591)));
      const tail = await fetchInPage(page, media, { range: "bytes=-7" });
      assert.equal(tail.status, 206);
      assert.equal(tail.sha256, sha256(tone.subarray(tone.length - 7)));
      const open = await fetchInPage(page, media, { range: "bytes=1048000-" });
      assert.equal(open.sha256, sha256(tone.subarray(1048000)));
      const whole = await fetchInPage(page, media);
      assert.equal(whole.status, 200);
      assert.equal(whole.sha256, sha256(tone));
      const past = await fetchInPage(page, media, { range: `bytes=${tone.length}-` });
      assert.equal(past.status, 416);
      assert.equal(past.headers["content-range"], `bytes */${tone.length}`);
      await page.getByRole("button", { name: "Close" }).click();
    },
  ],
  [
    "a corrupted chunk fails the download and never completes it",
    async ({ p, page, server, browserName }) => {
      const big = data(3 * MiB, 12);
      await upload(page, [{ name: "broken.bin", buffer: big }]);
      corruptNewestBlob(server, MiB + 5);
      if (browserName === "webkit") {
        // Decrypting into a Blob stops at the broken chunk: no download.
        await row(page, "broken.bin").getByRole("button", { name: "Download", exact: true }).click();
        await page.getByText("Something went wrong (decrypt_failed).").waitFor();
      } else {
        const download = await browserDownload(page, "broken.bin");
        assert.ok(await download.failure(), "the browser marks the download as failed");
        const url = await page.getByTestId("retry-download").getAttribute("href");
        const got = await fetchInPage(page, url);
        assert.ok(got.error, `the stream fails: ${JSON.stringify(got)}`);
        // The chunks before the broken one still open.
        const start = await fetchInPage(page, url, { range: "bytes=0-999" });
        assert.equal(start.status, 206);
        assert.equal(start.sha256, sha256(big.subarray(0, 1000)));
      }
      // What browsers log about a stream that failed on purpose.
      p.allowConsole(/ServiceWorker intercepted the request and encountered an unexpected error|respondWith received an error|decrypt_failed/);
    },
  ],
  [
    "audio plays from the Service Worker, which serves the ranges it asks for",
    async ({ page, browserName }) => {
      const tone = wav();
      await upload(page, [{ name: "tone.wav", buffer: tone }]);
      const { player, url: src } = await playerUrl(page, "tone.wav");
      assert.match(new URL(src).pathname, /\/dl\/[0-9a-f]{32}\/tone\.wav$/);
      const part = await fetchInPage(page, src, { range: "bytes=0-99" });
      assert.equal(part.status, 206);
      assert.equal(part.headers["content-type"], "audio/wav");
      assert.match(part.headers["content-disposition"], /^inline; /);
      assert.equal(part.sha256, sha256(tone.subarray(0, 100)));
      // WebKit's Linux build may come without the codecs; the ranges above
      // are what it would ask for.
      if (browserName !== "webkit") {
        const duration = await player.evaluate(
          (el) =>
            new Promise((ok, fail) => {
              if (el.readyState >= 1) return ok(el.duration);
              el.addEventListener("loadedmetadata", () => ok(el.duration), { once: true });
              el.addEventListener("error", () => fail(new Error(`media error ${el.error?.code}`)), { once: true });
            }),
        );
        assert.ok(Math.abs(duration - 1) < 0.05, `duration ${duration}`);
      }
      await page.getByRole("button", { name: "Close" }).click();
      await player.waitFor({ state: "detached" });
    },
  ],
  [
    "the native client opens what the browser stored, and the browser what it stored",
    async ({ page, server, user }) => {
      assert.ok(existsSync(client), `build the native client first: cargo build --example e2ee_client (${client})`);
      const run = promisify(execFile);
      const dir = mkdtempSync(join(tmpdir(), "irondrive-native-"));
      try {
        const fromBrowser = data(2 * MiB + 3, 13);
        await upload(page, [{ name: "from-browser.bin", buffer: fromBrowser }]);
        const out = join(dir, "out.bin");
        await run(client, [server.url, user.name, user.password, "get", "from-browser.bin", out], { timeout: 120_000 });
        assert.equal(sha256(readFileSync(out)), sha256(fromBrowser));

        // 64 KiB crypto chunks from the crate's writer.
        const fromNative = data(200 * 1024 + 7, 14);
        const input = join(dir, "in.bin");
        writeFileSync(input, fromNative);
        await run(client, [server.url, user.name, user.password, "put", "from-native.bin", input], { timeout: 120_000 });
        await goHash(page, "#/files?again=1");
        await waitRow(page, "from-native.bin");
        const got = await fetchDownload(page, "from-native.bin");
        assert.equal(got.sha256, sha256(fromNative));
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  ],
]);
