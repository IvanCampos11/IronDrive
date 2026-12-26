// The unlocked account: what protects it, this browser, and Lock / Sign out.
import { current, SLOT_PASSWORD, type AccountState } from "../lib/api";
import { button, h, link, replace, status } from "../lib/dom";
import { go } from "../lib/router";
import { account, isUnlocked, lock, rememberedDevice, signOut, unlockWithPassword } from "../lib/session";
import { resumeApproval } from "./approve";
import { devicesSection } from "./devices";
import { message } from "./signin";

function row(label: string, value: Node | string, testId?: string): HTMLElement {
  return h("div", { class: "row" }, h("dt", null, label), h("dd", { attrs: { "data-testid": testId } }, value));
}

function date(text: string): string {
  return new Date(text).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
}

function recoveryText(state: AccountState): string {
  if (state.recovery_key) return `Recovery key, added ${date(state.recovery_key.created_at)}`;
  if (state.no_recovery_at) return `No recovery (you confirmed this on ${date(state.no_recovery_at)})`;
  return "None. Add a recovery key so you can get back in.";
}

export async function homePage(params: URLSearchParams): Promise<Node> {
  if (!isUnlocked()) {
    go(current() ? "locked" : "");
    return h("p", { class: "loading" }, "…");
  }
  if (resumeApproval()) return h("p", { class: "loading" }, "…");
  const s = current();
  const state = await account();
  const device = rememberedDevice();
  const msg = status();
  if (params.get("welcome")) msg.show("End-to-end encryption is on for your account.", "ok");
  if (params.get("paired")) msg.show("This browser was approved and can open your files.", "ok");
  if (params.get("recovered")) msg.show("Your password was changed and every other device was signed out. Check the devices below.", "ok");
  const banner = h("div");

  const lockBtn = button("Lock", async () => {
    await lock();
    go("locked");
  }, "btn-outline");
  const out = button(device ? "Forget this browser" : "Sign out", async () => {
    out.disabled = true;
    try {
      await signOut();
      go("signin");
    } catch (err) {
      const e = err as { code?: string; message?: string };
      msg.show(
        e.code === "last_slot"
          ? "This browser is the only way left to open your files. Add a recovery key or turn the password back on first."
          : message(e.code, e.message),
      );
      out.disabled = false;
    }
  }, "btn-outline");

  const body = h(
    "section",
    { class: "card wide" },
    h("h1", null, "Your files are end-to-end encrypted"),
    msg,
    h(
      "dl",
      { class: "facts" },
      row("Account", s?.username ?? "", "account"),
      row("Password opens your files", state.slots.some((x) => x.kind === SLOT_PASSWORD) ? "On" : "Off", "password-slot"),
      row("Recovery", recoveryText(state), "recovery"),
      row("This browser", device ? `Remembered as “${device.name}”` : "Not remembered: it locks when you close or reload the tab", "this-browser"),
    ),
    state.recovery_needed ? h("p", { class: "status status-error" }, "A device that was a way back in was removed. Add a recovery key.") : null,
    h("p", { class: "muted" }, "Encrypted files and folders come in a later version. In a browser you're trusting this server's code; for the strongest protection use the desktop app."),
    h("div", { class: "actions" }, lockBtn, out, link("#/check", "Check this app")),
    devicesSection(state, banner),
  );
  return h("div", null, banner, body);
}

/** After Lock: unlock again with the stored device or the password. */
export function lockedPage(): Node {
  if (isUnlocked()) {
    go("home");
    return h("p", { class: "loading" }, "…");
  }
  if (!current() && !rememberedDevice()) {
    go("signin");
    return h("p", { class: "loading" }, "…");
  }
  const msg = status();
  const device = rememberedDevice();
  const root = h("section", { class: "card" }, h("h1", null, "Locked"));
  if (device) {
    replace(
      root,
      h("h1", null, "Locked"),
      h("p", null, `Your keys are gone from memory. This browser is remembered as “${device.name}”.`),
      msg,
      h("div", { class: "actions" }, button("Unlock", () => go(""), "btn")),
    );
    return root;
  }
  const pass = h("input", { class: "input", attrs: { type: "password", autocomplete: "current-password", "data-testid": "unlock-password" } });
  const submit = h("button", { class: "btn", attrs: { type: "submit" } }, "Unlock");
  replace(
    root,
    h("h1", null, "Locked"),
    h("p", null, "Your keys are gone from memory. Enter your password to open your files again."),
    h(
      "form",
      {
        on: {
          submit: async (e) => {
            e.preventDefault();
            submit.disabled = true;
            try {
              await unlockWithPassword(pass.value);
              go("home");
            } catch (err) {
              const er = err as { code?: string; message?: string };
              msg.show(er.code === "decrypt_failed" ? "Wrong password." : message(er.code, er.message));
              submit.disabled = false;
            }
          },
        },
      },
      h("label", { class: "field" }, h("span", { class: "field-label" }, "Password"), pass, h("span", { class: "hint" }, "Your encryption password, if you use a separate one.")),
      msg,
      h("div", { class: "actions" }, submit, button("Sign out", async () => {
        await signOut().catch(() => {});
        go("signin");
      }, "btn-text")),
    ),
  );
  return root;
}
