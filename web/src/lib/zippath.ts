// Names inside a zip of a folder (e2ee.md §12.2.5). Names come from the
// files' encrypted names, which any client of the account can set, so each
// part is made safe to unpack anywhere: never empty, `.` or `..`, nor a
// part Windows trims to one of those (`.. `, `...`), and no slashes, back
// slashes or control characters (a NUL ends a name in C, so `..\0` would
// be `..` to some unzippers).

/** One path part, safe to unpack. */
export function safePart(part: string): string {
  const p = part.replace(/[\u0000-\u001f\u007f/\\]/g, "_");
  return /^[. ]*$/.test(p) ? "_" : p;
}

/** A path inside the zip, from the names on the way to the file. */
export function safePath(parts: string[]): string {
  return parts.map(safePart).join("/");
}
