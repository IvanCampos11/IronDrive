// The end-to-end encrypted file browser (e2ee.md §7, §12.2): folders,
// renames, moves (and re-keying below a moved folder), the trash, version
// history and conflict versions.
import assert from "node:assert/strict";
import { browserNames } from "./helpers.mjs";
import { button } from "./flows.mjs";
import { data, fetchDownload, goHash, newFolder, openFiles, openFolder, row, sha256, suite, upload, waitRow } from "./drive.mjs";

const versionRows = (page) => page.getByTestId("version");

/** Hold the next upload commit until `release()`, so another write can
 * land first (a conflict). */
async function holdNextCommit(page) {
  let release;
  const held = new Promise((r) => (release = r));
  let first = true;
  const pattern = "**/api/v1/e2ee/uploads/*/commit";
  await page.route(pattern, async (route) => {
    if (first) {
      first = false;
      await held;
    }
    await route.continue();
  });
  return async () => {
    release();
    await page.unroute(pattern);
  };
}

suite(
  browserNames,
  "files",
  [
    [
      "folders, renames, moves and the trash",
      async ({ page }) => {
        const text = data(70_000, 3);
        const text2 = data(90_000, 4);
        const moveTo = async (names) => {
          for (const n of names) await page.getByTestId("move-folders").getByRole("button", { name: n, exact: true }).click();
          await page.getByTestId("move-where").getByText(["Your files", ...names].join(" / ")).waitFor();
          await button(page, "Move here").click();
        };
        const home = () => page.locator(".crumbs").getByRole("link", { name: "Your files" }).click();
        await newFolder(page, "Old");
        await newFolder(page, "Photos");
        await upload(page, [{ name: "a.txt", mimeType: "text/plain", buffer: text }]);
        await waitRow(page, "a.txt");

        // Rename; a name that's taken is refused and nothing changes.
        await row(page, "a.txt").getByRole("button", { name: "Rename" }).click();
        await page.getByTestId("rename-input").fill("notes.txt");
        await button(page, "Save").click();
        await waitRow(page, "notes.txt");
        assert.equal(await row(page, "a.txt").count(), 0);
        await row(page, "notes.txt").getByRole("button", { name: "Rename" }).click();
        await page.getByTestId("rename-input").fill("Old");
        await button(page, "Save").click();
        await page.getByText("There's already something with this name here.").waitFor();
        await waitRow(page, "notes.txt");

        // Old/Docs/notes.txt, then Docs moves into Photos.
        await openFolder(page, "Old");
        await newFolder(page, "Docs");
        await home();
        await row(page, "notes.txt").getByRole("button", { name: "Move", exact: true }).click();
        await moveTo(["Old", "Docs"]);
        await row(page, "notes.txt").waitFor({ state: "detached" });
        await openFolder(page, "Old");
        await row(page, "Docs").getByRole("button", { name: "Move", exact: true }).click();
        await moveTo(["Photos"]);
        await row(page, "Docs").waitFor({ state: "detached" });

        // Below the moved folder, key versions made under its old place
        // don't count any more: a new version re-keys the path first.
        await home();
        await openFolder(page, "Photos");
        await openFolder(page, "Docs");
        await waitRow(page, "notes.txt");
        assert.equal((await fetchDownload(page, "notes.txt")).sha256, sha256(text));
        await upload(page, [{ name: "notes.txt", buffer: text2 }]);
        assert.equal((await fetchDownload(page, "notes.txt")).sha256, sha256(text2));

        // After a reload (this browser is remembered), Old isn't opened on
        // the way, and names made under Docs' first key version still open.
        await page.reload();
        await page.getByText("Your files are end-to-end encrypted").waitFor({ timeout: 60_000 });
        await openFiles(page);
        await openFolder(page, "Photos");
        await openFolder(page, "Docs");
        assert.equal((await fetchDownload(page, "notes.txt")).sha256, sha256(text2));

        // Trash and restore.
        await row(page, "notes.txt").getByRole("button", { name: "Move to trash" }).click();
        await row(page, "notes.txt").waitFor({ state: "detached" });
        await goHash(page, "#/trash");
        const trashed = page.locator('[data-testid=trashed][data-name="notes.txt"]');
        await trashed.getByRole("button", { name: "Restore" }).click();
        await trashed.waitFor({ state: "detached" });
        await goHash(page, "#/files");
        await openFolder(page, "Photos");
        await openFolder(page, "Docs");
        await waitRow(page, "notes.txt");

        // A folder goes to the trash with what's inside, then for good.
        await home();
        await row(page, "Photos").getByRole("button", { name: "Move to trash" }).click();
        await row(page, "Photos").waitFor({ state: "detached" });
        await goHash(page, "#/trash");
        const photos = page.locator('[data-testid=trashed][data-name="Photos"]');
        await photos.getByRole("button", { name: "Delete for good" }).click();
        await photos.getByRole("button", { name: "Delete for good" }).click();
        await page.getByText("The trash is empty.").waitFor();
      },
    ],
    [
      "versions, and conflict versions kept, used or kept as a copy",
      async ({ page }) => {
        const a = data(5000, 1);
        const b = data(6000, 2);
        const c = data(7000, 3);
        const d = data(8000, 4);
        await upload(page, [{ name: "report.txt", buffer: a }]);

        // Two writes based on the same version: the second is kept as a
        // conflict version, never as an overwrite.
        let release = await holdNextCommit(page);
        await page.getByTestId("upload-input").setInputFiles([{ name: "report.txt", buffer: c }]);
        await page.locator('[data-testid=upload][data-name="report.txt"][data-state="committing"]').waitFor({ timeout: 60_000 });
        await page.getByTestId("upload-input").setInputFiles([{ name: "report.txt", buffer: b }]);
        await page.locator('[data-testid=upload][data-name="report.txt"][data-state="done"]').nth(1).waitFor({ timeout: 60_000 });
        await release();
        await page.locator('[data-testid=upload][data-name="report.txt"][data-state="conflict"]').waitFor({ timeout: 60_000 });

        await row(page, "report.txt").getByRole("link", { name: "1 conflict" }).click();
        await versionRows(page).nth(2).waitFor();
        assert.deepEqual(await versionRows(page).evaluateAll((rows) => rows.map((r) => r.dataset.state).sort()), ["conflict", "current", "earlier version"]);

        // Keep both: a new file next to it with the conflict's content.
        await page.locator("[data-testid=version][data-state=conflict]").getByRole("button", { name: "Keep both" }).click();
        await page.getByText(/^Kept as “report \(conflict \d{4}-\d\d-\d\d\)\.txt” next to it\.$/).waitFor();
        await page.locator("[data-testid=version][data-state='set aside']").waitFor();
        await page.getByRole("link", { name: "Back to the folder" }).click();
        const copy = page.locator("[data-testid=entry][data-name^='report (conflict ']");
        await copy.waitFor();
        const copyName = await copy.getAttribute("data-name");
        assert.equal((await fetchDownload(page, copyName)).sha256, sha256(c));
        assert.equal((await fetchDownload(page, "report.txt")).sha256, sha256(b));

        // Restore the first version: a copy that reuses its blob.
        await row(page, "report.txt").getByRole("link", { name: "Versions" }).click();
        await page.locator("[data-testid=version][data-state='earlier version']").first().getByRole("button", { name: "Restore" }).click();
        await versionRows(page).nth(3).waitFor();
        await page.getByRole("link", { name: "Back to the folder" }).click();
        assert.equal((await fetchDownload(page, "report.txt")).sha256, sha256(a));

        // Another conflict, and "Use this one".
        release = await holdNextCommit(page);
        await page.getByTestId("upload-input").setInputFiles([{ name: "report.txt", buffer: d }]);
        await page.locator('[data-testid=upload][data-name="report.txt"][data-state="committing"]').waitFor({ timeout: 60_000 });
        await page.getByTestId("upload-input").setInputFiles([{ name: "report.txt", buffer: b }]);
        await page.locator('[data-testid=upload][data-name="report.txt"][data-state="done"]').nth(2).waitFor({ timeout: 60_000 });
        await release();
        await page.locator('[data-testid=upload][data-name="report.txt"][data-state="conflict"]').nth(1).waitFor({ timeout: 60_000 });
        await row(page, "report.txt").getByRole("link", { name: "1 conflict" }).click();
        await page.locator("[data-testid=version][data-state=conflict]").getByRole("button", { name: "Use this one" }).click();
        await page.locator("[data-testid=version][data-state=conflict]").waitFor({ state: "detached" });
        await page.getByRole("link", { name: "Back to the folder" }).click();
        await waitRow(page, "report.txt");
        assert.equal(await row(page, "report.txt").getByRole("link", { name: /conflict/ }).count(), 0);
        assert.equal((await fetchDownload(page, "report.txt")).sha256, sha256(d));
      },
    ],
  ],
  { remember: true },
);
