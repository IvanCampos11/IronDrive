// Setup (§18), unlock, session vs "Remember this browser" (§12.2.3).
import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { api, browserNames, launch, makeUser, NEW_PASSWORD, openPage, startServer } from "./helpers.mjs";
import { button, setUp, signIn, storedDevices } from "./flows.mjs";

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
    // A fresh server per test: own accounts and rate limits.
    const withServer = (title, fn) =>
      test(title, async () => {
        server = await startServer();
        const p = await openPage(browser);
        try {
          await fn(p, p.page);
          await p.assertClean();
        } catch (e) {
          console.log(server.log().slice(-4000));
          throw e;
        } finally {
          await p.close();
          await server.stop();
        }
      });

    withServer("setup with the defaults, then a session that forgets on reload", async (p, page) => {
      const user = await makeUser(server, "alice");
      const key = await setUp(page, server, user);
      assert.ok(key);
      assert.equal(await page.getByTestId("password-slot").textContent(), "On");
      assert.match(await page.getByTestId("recovery").textContent(), /^Recovery key, added /);
      assert.match(await page.getByTestId("this-browser").textContent(), /^Not remembered/);

      // The password never goes to the server again: the old login is refused.
      const old = await api(server, "/api/v1/auth/login", { body: { username: "alice", password: user.password } });
      assert.equal(old.body?.error?.code, "e2ee_client_required");

      // Session mode: a reload forgets the keys.
      await page.reload();
      await page.getByText("Open your encrypted files").waitFor();
      assert.equal(await storedDevices(page), 0);

      await signIn(page, server, user, { password: "not the password at all", expectHome: false });
      await page.getByText("Wrong username or password.").waitFor({ timeout: 60_000 });
      await signIn(page, server, user);

      // Lock, then unlock with the password.
      await button(page, "Lock").click();
      await page.getByText("Your keys are gone from memory.").waitFor();
      await page.getByTestId("unlock-password").fill(user.password);
      await button(page, "Unlock").click();
      await page.getByText("Your files are end-to-end encrypted").waitFor({ timeout: 60_000 });

      await button(page, "Sign out").click();
      await page.getByText("Open your encrypted files").waitFor();
    });

    withServer("an idle tab locks and drops its keys, also after the computer slept", async (p, page) => {
      const user = await makeUser(server, "frank");
      await page.clock.install();
      await setUp(page, server, user);
      const home = page.getByText("Your files are end-to-end encrypted");
      const locked = page.getByText("Your keys are gone from memory.");
      const workersGone = async () => {
        // Chromium reports Workers going away reliably; the others may not.
        if (name !== "chromium") return;
        for (let i = 0; page.workers().length && i < 50; i++) await page.waitForTimeout(100);
        assert.deepEqual(page.workers().map((w) => w.url()), [], "the crypto Worker is terminated");
      };

      // Awake: input resets the 30 minutes, and they're measured exactly.
      await page.clock.fastForward("29:00");
      await page.waitForTimeout(300);
      assert.equal(await home.isVisible(), true, "not locked after 29 minutes");
      await page.keyboard.press("Shift");
      await page.clock.fastForward("29:00");
      await page.waitForTimeout(300);
      assert.equal(await home.isVisible(), true, "input started the 30 minutes again");
      await page.clock.fastForward("02:00");
      await locked.waitFor();
      await workersGone();

      // Asleep: the wall clock moves on while no timer runs. The tab still
      // locks on its next check instead of 30 minutes after waking up.
      await page.getByTestId("unlock-password").fill(user.password);
      await button(page, "Unlock").click();
      await home.waitFor({ timeout: 60_000 });
      const now = await page.evaluate(() => Date.now());
      await page.clock.setSystemTime(now + 31 * 60 * 1000);
      await locked.waitFor({ timeout: 30_000 });
      await workersGone();
    });

    withServer("a remembered browser opens on reload, and forgetting it removes the device", async (p, page) => {
      const user = await makeUser(server, "bob");
      await setUp(page, server, user);
      await button(page, "Sign out").click();
      await signIn(page, server, user, { remember: true });
      assert.match(await page.getByTestId("this-browser").textContent(), /^Remembered as “/);
      assert.equal(await storedDevices(page), 1);

      await page.reload();
      await page.getByText("Your files are end-to-end encrypted").waitFor({ timeout: 60_000 });
      assert.match(await page.getByTestId("this-browser").textContent(), /^Remembered as /);

      // A new tab of the same browser opens too.
      const other = await p.context.newPage();
      await other.goto(`${server.url}/app/`);
      await other.getByText("Your files are end-to-end encrypted").waitFor({ timeout: 60_000 });
      await other.close();

      await button(page, "Forget this browser").click();
      await page.getByText("Open your encrypted files").waitFor();
      assert.equal(await storedDevices(page), 0);
      await page.reload();
      await page.getByText("Open your encrypted files").waitFor();
    });

    withServer("setup can remember the browser right away", async (p, page) => {
      const user = await makeUser(server, "carol");
      await setUp(page, server, user, { remember: true });
      assert.match(await page.getByTestId("this-browser").textContent(), /^Remembered as /);
      await page.reload();
      await page.getByText("Your files are end-to-end encrypted").waitFor({ timeout: 60_000 });
    });

    withServer("no recovery has to be confirmed and is shown", async (p, page) => {
      const user = await makeUser(server, "dave");
      const key = await setUp(page, server, user, { noRecovery: true });
      assert.equal(key, null);
      assert.match(await page.getByTestId("recovery").textContent(), /^No recovery/);
    });

    withServer("a weak login password needs a separate encryption password", async (p, page) => {
      const user = await makeUser(server, "erin", "password1234");
      await page.goto(`${server.url}/app/#/setup`);
      await page.getByTestId("setup-username").fill(user.name);
      await page.getByTestId("setup-password").fill(user.password);
      await button(page, "Continue").click();
      await button(page, "Continue").click();
      await page.getByTestId("strength").filter({ hasText: /Add another unusual word|Too short/ }).waitFor();
      assert.equal(await button(page, "Continue").isDisabled(), true);
      await page.close();

      // Two-password mode: sign in with the login password, open files
      // with the encryption password.
      const q = await p.context.newPage();
      await setUp(q, server, user, { separate: NEW_PASSWORD });
      await button(q, "Sign out").click();
      await signIn(q, server, user, { encryptionPassword: NEW_PASSWORD });
      await q.close();
    });
  });
}
