// Names inside folder zips (src/lib/zippath.ts): whatever a file's name
// says, unpacking the zip never writes outside the folder it goes into.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { transformSync } from "esbuild";

const source = readFileSync(new URL("../src/lib/zippath.ts", import.meta.url), "utf8");
const { code } = transformSync(source, { loader: "ts", format: "esm" });
const { safePart, safePath } = await import(`data:text/javascript;base64,${Buffer.from(code).toString("base64")}`);

test("parts that could leave the folder are replaced", () => {
  // Empty, `.`, `..`, and what Windows trims to them.
  for (const bad of ["", ".", "..", "...", ".. ", " ..", ". .", " "]) assert.equal(safePart(bad), "_", JSON.stringify(bad));
  // Separators and control characters never reach the zip.
  assert.equal(safePart("a/b"), "a_b");
  assert.equal(safePart("a\\b"), "a_b");
  assert.equal(safePart("..\u0000"), ".._", "a NUL can't cut a name down to ..");
  assert.equal(safePart("a\nb\u007f\u001f"), "a_b__");
  assert.equal(safePath(["Docs", "..", "a/b", "...", "c.txt"]), "Docs/_/a_b/_/c.txt");
});

test("ordinary names stay as they are", () => {
  for (const name of ["report.pdf", ".hidden", "a..b", "über ✓.txt", "x .", "notes ", "日本語"]) {
    assert.equal(safePart(name), name);
  }
  assert.equal(safePath(["Photos", "2026", "a.jpg"]), "Photos/2026/a.jpg");
});
