// Device approval (§11.2, §18) and the recovery key (§11.1) in the app.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { browserNames, launch, makeUser, NEW_PASSWORD, openPage, startServer } from "./helpers.mjs";
import { button, setUp, signIn, storedDevices } from "./flows.mjs";

function hasZbar() {
  try {
    execFileSync("zbarimg", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/** Sign in on a second browser whose files can't open with the password:
 * it lands on the pairing screen. Returns its link and digits locators. */
async function newBrowser(q, server, user) {
  await signIn(q.page, server, user, { expectHome: false });
  await q.page.getByText("Approve this browser from another device").waitFor({ timeout: 60_000 });
  const link = q.page.getByTestId("pair-link");
  await link.waitFor();
  return { url: await link.getAttribute("data-url"), digits: q.page.getByTestId("pair-digits") };
}

for (const name of browserNames) {
  describe(name, () => {
    let browser;
    let server;
    before(async () => {
      browser = await launch(name);
    });
    after(async () => {
      await browser?.close();
    });
    const withServer = (title, fn) =>
      test(title, async () => {
        server = await startServer();
        const p = await openPage(browser);
        const q = await openPage(browser);
        try {
          await fn(p, q);
          await p.assertClean();
          await q.assertClean();
        } catch (e) {
          console.log(server.log().slice(-4000));
          throw e;
        } finally {
          await p.close();
          await q.close();
          await server.stop();
        }
      });

    withServer("a new browser is approved after comparing digits, and removed with the password", async (p, q) => {
      const user = await makeUser(server, "alice");
      // Files open only with devices or the recovery key: this browser is
      // remembered, and a new one needs approving.
      await setUp(p.page, server, user, { passwordSlot: false });
      assert.equal(await p.page.getByTestId("password-slot").textContent(), "Off");

      const fresh = await newBrowser(q, server, user);
      const banner = p.page.getByTestId("new-sign-in");
      await banner.waitFor({ timeout: 30_000 });
      await banner.getByRole("button", { name: "Approve" }).click();
      const shown = p.page.getByTestId("approve-digits");
      await shown.waitFor({ timeout: 30_000 });
      await fresh.digits.waitFor({ timeout: 30_000 });
      assert.match(await shown.textContent(), /^\d{3} \d{3}$/);
      assert.equal(await shown.textContent(), await fresh.digits.textContent());
      await button(p.page, "Approve").click();
      await p.page.getByText("can open your files now").waitFor();
      await q.page.getByText("This browser was approved and can open your files.").waitFor({ timeout: 30_000 });

      // Removing it from the first browser asks for the password.
      await p.page.getByRole("link", { name: "Back" }).click();
      const other = p.page.locator("li[data-device]").filter({ hasNotText: "(this browser)" });
      await other.waitFor();
      await other.getByRole("button", { name: "Remove" }).click();
      await other.getByTestId("remove-password").fill(user.password);
      await other.getByRole("button", { name: "Remove" }).click();
      await p.page.getByText("It can't open your files any more.").waitFor({ timeout: 60_000 });
      await other.waitFor({ state: "detached" });
    });

    withServer("the QR link approves without comparing digits", async (p, q) => {
      const user = await makeUser(server, "bob");
      await setUp(p.page, server, user, { passwordSlot: false });
      const fresh = await newBrowser(q, server, user);
      assert.match(fresh.url, /\/app\/#\/approve\?d=[0-9a-f-]+&p=[A-Za-z0-9_-]+$/);
      // As if a phone's camera opened it: a full load of the app.
      await p.page.goto(fresh.url);
      // A link could come from anyone: the page says so, and still shows
      // the digits before Approve.
      await p.page.getByText("Approve only if you just scanned it from the screen of your own new device.", { exact: false }).waitFor({ timeout: 60_000 });
      const shown = p.page.getByTestId("approve-digits");
      await fresh.digits.waitFor({ timeout: 30_000 });
      assert.equal(await shown.textContent(), await fresh.digits.textContent());
      await button(p.page, "Approve").click();
      await q.page.getByText("This browser was approved and can open your files.").waitFor({ timeout: 30_000 });
    });

    withServer("an approve link with anything but a device ID does nothing", async (p) => {
      const user = await makeUser(server, "frank");
      await setUp(p.page, server, user);
      const calls = [];
      p.page.on("request", (r) => {
        if (r.url().includes("/api/") && r.method() !== "GET") calls.push(`${r.method()} ${r.url()}`);
      });
      // Paths that would reach other API routes, and a payload that isn't one.
      const links = [
        "d=..%2Fe2ee%2Faccount%3F",
        "d=../../v1/auth/logout?x=",
        "d=00000000-0000-0000-0000-000000000000/../x",
        "d=",
        "d=6f1c2d3e-4b5a-4c6d-8e7f-8091a2b3c4d5&p=%3Cb%3Ex%3C%2Fb%3E",
      ];
      for (const query of links) {
        await p.page.goto(`${server.url}/app/#/approve?${query}`);
        await p.page.getByTestId("bad-approval").waitFor({ timeout: 30_000 });
        assert.equal(await button(p.page, "Not me").count(), 0, query);
        assert.equal(await button(p.page, "Approve").count(), 0, query);
      }
      assert.deepEqual(calls, [], "nothing was sent");
    });

    withServer("a tab whose sign-in ends on the server drops its keys", async (p, q) => {
      const user = await makeUser(server, "gina");
      await setUp(p.page, server, user, { remember: true });
      // Another browser removes this one (with the password).
      await signIn(q.page, server, user);
      const other = q.page.locator("li[data-device]").filter({ hasNotText: "(this browser)" });
      await other.waitFor({ timeout: 30_000 });
      await other.getByRole("button", { name: "Remove" }).click();
      await other.getByTestId("remove-password").fill(user.password);
      await other.getByRole("button", { name: "Remove" }).click();
      await q.page.getByText("It can't open your files any more.").waitFor({ timeout: 60_000 });
      // The first browser hears it on its next request: keys and stored
      // device gone, back to sign-in.
      await p.page.getByText("This browser was signed out. Sign in again.").waitFor({ timeout: 30_000 });
      assert.equal(await storedDevices(p.page), 0);
    });

    withServer("the pairing QR code decodes to the approval link", async (p, q) => {
      if (!hasZbar()) return;
      const user = await makeUser(server, "carol");
      await setUp(p.page, server, user, { passwordSlot: false });
      const fresh = await newBrowser(q, server, user);
      const dir = mkdtempSync(join(tmpdir(), "qr-"));
      try {
        const file = join(dir, "qr.png");
        // The canvas's own pixels: a screenshot would inject a style, which
        // the CSP rightly refuses in WebKit.
        const png = await q.page.locator("canvas.qr").evaluate((c) => c.toDataURL("image/png"));
        writeFileSync(file, Buffer.from(png.split(",")[1], "base64"));
        const decoded = execFileSync("zbarimg", ["--raw", "-q", file]).toString().trim();
        assert.equal(decoded, fresh.url);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
      await button(q.page, "Cancel").click();
      await q.page.getByText("Open your encrypted files").waitFor();
    });

    withServer("the recovery key sets a new password and signs everything out", async (p) => {
      const page = p.page;
      const user = await makeUser(server, "dave");
      const key = await setUp(page, server, user);
      await button(page, "Sign out").click();

      await page.goto(`${server.url}/app/#/recover`);
      await page.getByTestId("recover-username").fill("dave");
      await page.getByTestId("recovery-key-input").fill("ABCD-EFGH");
      await button(page, "Continue").click();
      await page.getByText("That isn't a recovery key. Check it for typos.").waitFor({ timeout: 30_000 });

      // Forgiving: lower case, spaces instead of dashes.
      await page.getByTestId("recovery-key-input").fill(key.toLowerCase().replace(/-/g, " "));
      await button(page, "Continue").click();
      await page.getByText("Choose a new password").waitFor({ timeout: 60_000 });
      await page.getByTestId("new-password").fill(NEW_PASSWORD);
      await page.getByTestId("new-password-again").fill(NEW_PASSWORD);
      await page.getByTestId("strength").filter({ hasText: /^(Strong|Very strong)\.$/ }).waitFor();
      await button(page, "Change password").click();
      await page.getByText("Your password was changed and every other device was signed out.").waitFor({ timeout: 60_000 });

      await button(page, "Sign out").click();
      await signIn(page, server, user, { expectHome: false });
      await page.getByText("Wrong username or password.").waitFor({ timeout: 60_000 });
      await signIn(page, server, user, { password: NEW_PASSWORD });
    });
  });
}
