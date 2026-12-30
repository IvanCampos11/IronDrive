// A folder as a zip (e2ee.md §12.2.5, §16.3), written by the Service
// Worker while it decrypts: checked with Python's zipfile (CRCs, sizes,
// names) against what was uploaded.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { browserNames } from "./helpers.mjs";
import { data, newFolder, openFolder, row, sha256, suite, upload } from "./drive.mjs";

const MiB = 1 << 20;

/** Fetch `url` in the page and hand the body back (base64). */
function fetchBytes(page, url) {
  return page.evaluate(async (u) => {
    try {
      const res = await fetch(u);
      const body = new Uint8Array(await res.arrayBuffer());
      let s = "";
      for (let i = 0; i < body.length; i += 0x8000) s += String.fromCharCode(...body.subarray(i, i + 0x8000));
      return { status: res.status, type: res.headers.get("content-type"), length: res.headers.get("content-length"), b64: btoa(s) };
    } catch (e) {
      return { error: String(e) };
    }
  }, url);
}

const PY = `
import hashlib, json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
bad = z.testzip()
out = {"bad": bad, "entries": {}}
for i in z.infolist():
    out["entries"][i.filename] = {"dir": i.is_dir(), "size": i.file_size, "sha256": hashlib.sha256(z.read(i)).hexdigest(), "utf8": bool(i.flag_bits & 0x800), "method": i.compress_type}
print(json.dumps(out))
`;

suite(browserNames, "zip", [
  [
    "a folder downloads as a zip that unpacks to what was uploaded",
    async ({ page, browserName }) => {
      const files = {
        "empty.txt": Buffer.alloc(0),
        "über ✓.txt": Buffer.from("unicode names\n"),
      };
      const nested = data(MiB + 3, 21);
      await newFolder(page, "Zip me");
      await openFolder(page, "Zip me");
      await upload(page, Object.entries(files).map(([name, buffer]) => ({ name, buffer })));
      await newFolder(page, "sub");
      await openFolder(page, "sub");
      await upload(page, [{ name: "b.bin", buffer: nested }]);
      await newFolder(page, "deeper");
      await page.locator(".crumbs").getByRole("link", { name: "Your files" }).click();

      // The browser's own download first (the first one in this page):
      // Chromium and Firefox save it from the Service Worker. With a
      // `download` attribute on the link, Chromium asked the server instead.
      const click = () => row(page, "Zip me").getByRole("button", { name: "Download as zip" }).click();
      if (browserName !== "webkit") {
        const [download] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), click()]);
        assert.equal(download.suggestedFilename(), "Zip me.zip");
        assert.equal(await download.failure(), null, "the browser saved the zip");
      } else await click();
      const retry = page.getByTestId("retry-download");
      await retry.waitFor({ timeout: 60_000 });
      assert.equal(await retry.getAttribute("data-name"), "Zip me.zip");
      assert.equal(await retry.getAttribute("download"), null, "a Service Worker URL, without a download attribute");
      const got = await fetchBytes(page, await retry.getAttribute("href"));
      assert.equal(got.status, 200, JSON.stringify(got).slice(0, 300));
      assert.equal(got.type, "application/zip");
      const bytes = Buffer.from(got.b64, "base64");
      assert.equal(Number(got.length), bytes.length, "the length is known up front");

      const dir = mkdtempSync(join(tmpdir(), "irondrive-zip-"));
      try {
        const path = join(dir, "z.zip");
        writeFileSync(path, bytes);
        const out = JSON.parse(execFileSync("python3", ["-I", "-c", PY, path], { encoding: "utf8" }));
        assert.equal(out.bad, null, "every CRC matches");
        const e = out.entries;
        assert.deepEqual(Object.keys(e).sort(), ["Zip me/", "Zip me/empty.txt", "Zip me/sub/", "Zip me/sub/b.bin", "Zip me/sub/deeper/", "Zip me/über ✓.txt"].sort());
        assert.equal(e["Zip me/sub/deeper/"].dir, true);
        assert.equal(e["Zip me/empty.txt"].size, 0);
        assert.equal(e["Zip me/sub/b.bin"].sha256, sha256(nested));
        assert.equal(e["Zip me/über ✓.txt"].sha256, sha256(files["über ✓.txt"]));
        assert.equal(e["Zip me/über ✓.txt"].utf8, true);
        assert.ok(Object.values(e).every((x) => x.method === 0), "stored, not compressed");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  ],
]);
