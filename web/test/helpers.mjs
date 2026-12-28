// Starts real IronDrive servers and opens the app in headless browsers.
//
// IRONDRIVE_BIN   the server binary (default: target/debug/irondrive)
// BROWSERS        comma-separated, default chromium,firefox,webkit
//
// Every test gets a fresh server (own data folder, database and rate
// limits). Any CSP or Trusted Types violation, console error or page error
// fails the test unless the test said it expects one.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";

const repo = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const bin = process.env.IRONDRIVE_BIN || join(repo, "target", "debug", "irondrive");
export const browserNames = (process.env.BROWSERS || "chromium,firefox,webkit").split(",").map((s) => s.trim()).filter(Boolean);
const engines = { chromium, firefox, webkit };

export const PASSWORD = "vivid otter quartz harbor 1988 lantern";
export const NEW_PASSWORD = "copper meadow violin 4711 glacier tram";

function freePort() {
  return new Promise((ok, fail) => {
    const s = createServer();
    s.once("error", fail);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
  });
}

/** A fresh server. `e2ee: false` runs it without IRONDRIVE_E2EE_DEV;
 * `chunkSize` is the transport chunk size of uploads. */
export async function startServer({ e2ee = true, chunkSize } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "irondrive-web-"));
  const port = await freePort();
  const child = spawn(bin, [], {
    cwd: repo,
    env: {
      PATH: process.env.PATH,
      HOME: dir,
      RUST_LOG: "warn",
      ROCKET_ADDRESS: "127.0.0.1",
      ROCKET_PORT: String(port),
      IRONDRIVE_DATA_DIR: join(dir, "data"),
      IRONDRIVE_DB_DIR: join(dir, "db"),
      IRONDRIVE_SECRET_KEY: Buffer.alloc(32, 0x5a).toString("base64"),
      IRONDRIVE_E2EE_DEV: e2ee ? "1" : "0",
      IRONDRIVE_INTEGRITY_SCAN_ENABLED: "false",
      ...(chunkSize ? { IRONDRIVE_CHUNK_SIZE: String(chunkSize) } : {}),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", (d) => (log += d));
  child.stderr.on("data", (d) => (log += d));
  const url = `http://127.0.0.1:${port}`;
  const started = Date.now();
  for (;;) {
    if (child.exitCode !== null) throw new Error(`server exited:\n${log}`);
    try {
      if ((await fetch(`${url}/health`)).ok) break;
    } catch {}
    if (Date.now() - started > 60_000) throw new Error(`server didn't start:\n${log}`);
    await new Promise((r) => setTimeout(r, 200));
  }
  return {
    url,
    /** The server's data folder (its blob store is in `blobs/`). */
    dataDir: join(dir, "data"),
    log: () => log,
    async stop() {
      child.kill("SIGTERM");
      await new Promise((r) => (child.exitCode !== null ? r() : child.once("exit", r)));
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** JSON API call; returns {status, body}. */
export async function api(server, path, { token, body, method } = {}) {
  const res = await fetch(server.url + path, {
    method: method || (body ? "POST" : "GET"),
    headers: { ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, body: json, text, headers: res.headers };
}

/** A user with a library (server tier), not yet E2EE. */
export async function makeUser(server, name, password = PASSWORD) {
  let r = await api(server, "/api/v1/auth/register", { body: { username: name, email: `${name}@example.com`, password } });
  assert.equal(r.status, 200, r.text);
  r = await api(server, "/api/v1/auth/login", { body: { username: name, password } });
  assert.equal(r.status, 200, r.text);
  const token = r.body.token;
  r = await api(server, "/api/v1/auth/setup-library", { token, body: {} });
  assert.equal(r.status, 200, r.text);
  return { name, password, token };
}

export async function launch(name) {
  return engines[name].launch();
}

/** A new browser context whose pages record CSP/Trusted Types violations,
 * console errors and page errors. `page` is its first page. */
export async function openPage(browser) {
  const context = await browser.newContext();
  await context.addInitScript(() => {
    window.__violations = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      window.__violations.push(`${e.violatedDirective} ${e.blockedURI || "inline"}`);
    });
  });
  const problems = [];
  const pages = new Set();
  const watch = (page) => {
    pages.add(page);
    page.on("close", () => pages.delete(page));
    page.on("console", (m) => {
      // Browsers log API answers like 401 or 404 as failed loads; the app
      // expects those.
      if (m.type() === "error" && !/Failed to load resource/.test(m.text())) problems.push(`console: ${m.text()}`);
    });
    page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  };
  context.on("page", watch);
  const page = await context.newPage();
  const aboutPolicy = /Content.Security.Policy|Trusted ?(Types|HTML|Script)|Refused to|violates/i;
  const violations = async () => {
    const all = [];
    for (const pg of pages) all.push(...(await pg.evaluate(() => (window.__violations || []).splice(0)).catch(() => [])));
    return all;
  };
  return {
    context,
    page,
    /** Violations so far, for tests that cause one on purpose. The console
     * messages about them go too. */
    async takeViolations() {
      const v = await violations();
      for (let i = problems.length - 1; i >= 0; i--) if (aboutPolicy.test(problems[i])) problems.splice(i, 1);
      return v;
    },
    /** Drop console errors a test causes on purpose (a broken download). */
    allowConsole(re) {
      for (let i = problems.length - 1; i >= 0; i--) if (re.test(problems[i])) problems.splice(i, 1);
    },
    async assertClean() {
      const all = [...(await violations()).map((v) => `violation: ${v}`), ...problems.splice(0)];
      assert.deepEqual(all, [], `unexpected CSP violations or errors:\n${all.join("\n")}`);
    },
    async close() {
      await context.close();
    },
  };
}

/** The app's build path on `server`, e.g. `/app/0123456789abcdef/`. */
export async function appPath(server) {
  const res = await fetch(`${server.url}/app/`, { redirect: "manual" });
  assert.equal(res.status, 303);
  return res.headers.get("location");
}
