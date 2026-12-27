// Steps through the app's screens, shared by the tests.
import assert from "node:assert/strict";
import { PASSWORD } from "./helpers.mjs";

export const button = (page, name) => page.getByRole("button", { name, exact: true });

/** Turn on E2EE for an existing account through the setup screens.
 * Returns the recovery key shown (or null). */
export async function setUp(page, server, user, opts = {}) {
  const { remember = false, noRecovery = false, separate = null, shared = false, passwordSlot = true } = opts;
  await page.goto(`${server.url}/app/#/setup`);
  await page.getByTestId("setup-username").fill(user.name);
  await page.getByTestId("setup-password").fill(user.password);
  if (shared) await page.getByLabel("This is a shared or public computer").check();
  await button(page, "Continue").click();
  await page.getByText("You choose how to get back in").waitFor();
  await button(page, "Continue").click();

  // Password.
  if (separate) {
    await page.getByLabel("Choose a separate encryption password").check();
    await page.getByTestId("encryption-password").fill(separate);
    await page.getByTestId("encryption-password-again").fill(separate);
  }
  await page.getByTestId("strength").filter({ hasText: /^(Strong|Very strong)\.$/ }).waitFor();
  if (!passwordSlot) await page.getByLabel("Open my files with my password").uncheck();
  await button(page, "Continue").click();

  // Recovery.
  let recoveryKey = null;
  if (noRecovery) {
    await page.getByLabel("No recovery").check();
    assert.equal(await button(page, "Continue").isDisabled(), true, "the warning must be confirmed first");
    await page.getByLabel(/I understand that if I lose my password and devices/).check();
    await button(page, "Continue").click();
  } else {
    await button(page, "Continue").click();
    const shown = page.getByTestId("recovery-key");
    await shown.waitFor();
    recoveryKey = (await shown.textContent()).trim();
    assert.match(recoveryKey, /^([0-9A-Z]{4}-){11}[0-9A-Z]{4}$/);
    await button(page, "I've saved it").click();
    const groups = recoveryKey.split("-");
    for (const id of ["group-a", "group-b"]) {
      const field = page.getByTestId(id);
      const n = Number(await field.getAttribute("data-group"));
      await field.fill(groups[n - 1].toLowerCase());
    }
    await button(page, "Continue").click();
  }

  // This browser.
  if (remember && passwordSlot) await page.getByLabel("Remember this browser").check();
  await button(page, "Turn on end-to-end encryption").click();
  await page.getByText("End-to-end encryption is on for your account.").waitFor({ timeout: 60_000 });
  return recoveryKey;
}

/** The sign-in screen. */
export async function signIn(page, server, user, opts = {}) {
  const { remember = false, password = user.password, encryptionPassword = null, expectHome = true } = opts;
  await page.goto(`${server.url}/app/#/signin`);
  await page.getByTestId("username").fill(user.name);
  await page.getByTestId("password").fill(password);
  if (encryptionPassword) {
    await button(page, "I use a separate encryption password").click();
    await page.getByTestId("encryption-password").fill(encryptionPassword);
  }
  if (remember) await page.getByTestId("remember").check();
  await button(page, "Sign in").click();
  if (expectHome) await page.getByText("Your files are end-to-end encrypted").waitFor({ timeout: 60_000 });
}

export async function storedDevices(page) {
  return page.evaluate(
    () =>
      new Promise((ok) => {
        const req = indexedDB.open("irondrive-e2ee", 1);
        req.onupgradeneeded = () => req.result.createObjectStore("device");
        req.onsuccess = () => {
          const tx = req.result.transaction("device", "readonly");
          const count = tx.objectStore("device").count();
          count.onsuccess = () => ok(count.result);
        };
      }),
  );
}

export { PASSWORD };
