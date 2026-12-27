// Turning on end-to-end encryption (e2ee.md §18). Every key is made in the
// crypto Worker; nothing is sent until the last step, so leaving half-way
// changes nothing.
import { api, now, setSession, type AccountState, type LoginAnswer } from "../lib/api";
import { b64, random, wipe } from "../lib/bytes";
import { cryptoWorker, derivePassword, stopCryptoWorker } from "../lib/client";
import { button, field, h, input, link, replace, status } from "../lib/dom";
import { go } from "../lib/router";
import { browserName, keepDevice, markUnlocked } from "../lib/session";
import { meter } from "../lib/strength";
import { recoveryKeyStep } from "./recovery-key";

const DESKTOP = "https://github.com/IvanCampos11/irondrive-desktop";

interface Plan {
  username: string;
  userId: string;
  email: string;
  loginPassword: string;
  shared: boolean;
  separate: boolean;
  encryptionPassword: string;
  passwordSlot: boolean;
  recovery: "key" | "none";
  remember: boolean;
}

function card(title: string, ...body: (Node | string | null)[]): HTMLElement {
  return h("section", { class: "card" }, h("h1", null, title), ...body);
}

function choice(name: string, value: string, title: string, text: string, checked = false, disabled = false): HTMLLabelElement {
  return h(
    "label",
    { class: "choice", attrs: { "aria-disabled": disabled ? "true" : undefined } },
    h("input", { attrs: { type: "radio", name, value, checked, disabled } }),
    h("span", null, h("span", { class: "choice-title" }, title), h("span", { class: "hint" }, text)),
  );
}

function checkbox(label: string, hint?: string, checked = false): { el: HTMLLabelElement; box: HTMLInputElement } {
  const box = h("input", { attrs: { type: "checkbox", checked } });
  const el = h("label", { class: "check" }, box, h("span", null, label, hint ? h("span", { class: "hint" }, hint) : null));
  return { el, box };
}

export function setupPage(): Node {
  const root = h("div");
  replace(root, signInStep(root));
  return root;
}

function signInStep(root: HTMLElement): Node {
  const user = input({ autocomplete: "username", required: true, "data-testid": "setup-username" });
  const pass = input({ type: "password", autocomplete: "current-password", required: true, "data-testid": "setup-password" });
  const shared = checkbox("This is a shared or public computer");
  const msg = status();
  const go1 = h("button", { class: "btn", attrs: { type: "submit" } }, "Continue");
  const form = h(
    "form",
    {
      on: {
        submit: async (e) => {
          e.preventDefault();
          msg.clear();
          go1.disabled = true;
          try {
            const login = await api<LoginAnswer>("POST", "/auth/login", { username: user.value.trim(), password: pass.value }, null);
            setSession({ token: login.token, userId: login.user.id, username: login.user.username });
            const already = await api<AccountState>("GET", "/e2ee/account").then(
              () => true,
              (err: { code?: string }) => {
                if (err.code === "e2ee_not_set_up") return false;
                throw err;
              },
            );
            if (already) {
              msg.show("End-to-end encryption is already on for this account. Sign in instead.", "note");
              return;
            }
            // Fresh keys in the crypto Worker; nothing is sent yet.
            await stopCryptoWorker();
            await (await cryptoWorker()).call("create", [login.user.id]);
            const plan: Plan = {
              username: login.user.username,
              userId: login.user.id,
              email: login.user.email,
              loginPassword: pass.value,
              shared: shared.box.checked,
              separate: false,
              encryptionPassword: "",
              passwordSlot: true,
              recovery: "key",
              remember: false,
            };
            replace(root, introStep(root, plan));
          } catch (err) {
            const e2 = err as { code?: string; message?: string };
            msg.show(
              e2.code === "e2ee_client_required"
                ? "This account already uses end-to-end encryption. Sign in instead."
                : e2.code === "unauthorized"
                  ? "Wrong username or password."
                  : (e2.message ?? "Something went wrong."),
            );
          } finally {
            go1.disabled = false;
          }
        },
      },
    },
    field("Username", user),
    field("Your login password", pass),
    shared.el,
    msg,
    h("div", { class: "actions" }, go1, link("#/signin", "I already use end-to-end encryption")),
  );
  return card("Turn on end-to-end encryption", h("p", null, "Sign in with your IronDrive account to start."), form);
}

function introStep(root: HTMLElement, plan: Plan): Node {
  return card(
    "Turn on end-to-end encryption",
    h(
      "ul",
      { class: "plain" },
      h("li", null, "Your end-to-end encrypted files can only be opened on your devices. The server can't read them."),
      h("li", null, "You choose how to get back in if you forget your password or lose a device."),
      h("li", null, "If you lose every way in, nobody can open these files, not even the server's admins."),
    ),
    h("p", { class: "status status-note" }, "In a browser you're trusting this server's code. For the strongest protection use the desktop app. ", link(DESKTOP, "Get the desktop app")),
    h("div", { class: "actions" }, button("Continue", () => replace(root, passwordStep(root, plan))), link("/", "Not now", "btn-text")),
  );
}

function passwordStep(root: HTMLElement, plan: Plan): Node {
  const keep = choice("pw", "keep", "Use my login password", "One password signs you in and opens your files.", true);
  const separate = choice("pw", "separate", "Choose a separate encryption password", "Sign in with your login password, open files with this one.");
  const newPw = input({ type: "password", autocomplete: "new-password", "data-testid": "encryption-password" });
  const again = input({ type: "password", autocomplete: "new-password", "data-testid": "encryption-password-again" });
  const separateFields = h("div", { attrs: { hidden: true } }, field("Encryption password", newPw), field("Repeat it", again));
  const slot = checkbox(
    "Open my files with my password",
    "Turn this off to open files only with your devices or recovery key. A new browser then needs approval from another device.",
    true,
  );
  const msg = status();
  const next = h("button", { class: "btn", attrs: { type: "button", disabled: true } }, "Continue");
  let strong = false;

  const usingSeparate = () => (separate.querySelector("input") as HTMLInputElement).checked;
  const refresh = () => {
    separateFields.hidden = !usingSeparate();
    next.disabled = !strong || (usingSeparate() && newPw.value !== again.value);
  };
  // The meter rates the password that will open the files.
  const rated = h("input", { attrs: { type: "hidden" } });
  const sync = () => {
    rated.value = usingSeparate() ? newPw.value : plan.loginPassword;
    rated.dispatchEvent(new Event("input"));
  };
  const strength = meter(rated, () => [plan.username, plan.email], (ok) => {
    strong = ok;
    refresh();
  });
  for (const el of [keep, separate]) el.addEventListener("change", () => (sync(), refresh()));
  newPw.addEventListener("input", sync);
  again.addEventListener("input", refresh);
  queueMicrotask(sync);

  next.addEventListener("click", () => {
    if (usingSeparate() && newPw.value === plan.loginPassword) {
      msg.show("Choose a password that's different from your login password.");
      return;
    }
    plan.separate = usingSeparate();
    plan.encryptionPassword = plan.separate ? newPw.value : plan.loginPassword;
    plan.passwordSlot = slot.box.checked;
    replace(root, recoveryStep(root, plan));
  });

  return card(
    "Your password",
    h("fieldset", { class: "plain" }, keep, separate),
    separateFields,
    strength,
    slot.el,
    msg,
    h("div", { class: "actions" }, next),
  );
}

function recoveryStep(root: HTMLElement, plan: Plan): Node {
  const key = choice("rec", "key", "Recovery key", "A key to print or write down. It opens your files if you forget your password or lose your devices.", true);
  const contact = choice("rec", "contact", "A trusted contact", "Someone on this server who can help you back in. Coming in a later version.", false, true);
  const computer = choice("rec", "computer", "Another computer", "Approve the desktop app on a second computer. Needs the desktop app.", false, true);
  const none = choice("rec", "none", "No recovery", "Only your password and devices can open your files.");
  const understand = checkbox("I understand that if I lose my password and devices, nobody can open my files, not even the server's admins.");
  const warning = h("div", { class: "status status-error", attrs: { hidden: true } }, understand.el);
  const next = button("Continue", () => {
    plan.recovery = noneBox.checked ? "none" : "key";
    if (plan.recovery === "none" && !understand.box.checked) return;
    replace(root, plan.recovery === "key" ? recoveryKeyStep(() => replace(root, browserStep(plan))) : browserStep(plan));
  });
  const noneBox = none.querySelector("input") as HTMLInputElement;
  const refresh = () => {
    warning.hidden = !noneBox.checked;
    next.disabled = noneBox.checked && !understand.box.checked;
  };
  for (const el of [key, none]) el.addEventListener("change", refresh);
  understand.box.addEventListener("change", refresh);
  return card(
    "How you'll get back in",
    h("p", null, "Setup can't finish without a way back in. You can add more later."),
    h("fieldset", { class: "plain" }, key, contact, computer, none),
    warning,
    h("div", { class: "actions" }, next),
  );
}

function browserStep(plan: Plan): Node {
  const remember = checkbox(
    "Remember this browser",
    "Stay unlocked here after you close the tab: this browser becomes one of your devices. Anyone who can use it, or copy its files from the disk, can open your files, so do this only on your own computer.",
    !plan.passwordSlot,
  );
  if (!plan.passwordSlot) remember.box.disabled = true;
  const msg = status();
  const finish = h("button", { class: "btn", attrs: { type: "button" } }, "Turn on end-to-end encryption");
  finish.addEventListener("click", async () => {
    finish.disabled = true;
    msg.show("Setting up your keys…", "note");
    try {
      plan.remember = remember.box.checked && !plan.shared;
      await submit(plan);
      go("home", { welcome: "1" });
    } catch (err) {
      msg.show((err as { message?: string }).message ?? "Something went wrong.");
      finish.disabled = false;
    }
  });
  const sharedNote = plan.shared
    ? h("p", { class: "status status-note" }, plan.passwordSlot ? "This is a shared computer, so it won't be remembered." : "Opening files without a password needs a remembered browser, which a shared computer can't be. Go back and keep the password on.")
    : null;
  if (plan.shared && !plan.passwordSlot) finish.disabled = true;
  return card(
    "This browser",
    plan.shared ? null : remember.el,
    sharedNote,
    msg,
    h("div", { class: "actions" }, finish),
  );
}

/** Make the keys and send the setup request (POST /api/v1/e2ee/account). */
async function submit(plan: Plan): Promise<void> {
  const crypto = await cryptoWorker();
  const parts = await crypto.call<{ bundle: unknown; enc_private: string }>("setupParts", [now()]);

  // The KDF runs over the password that opens files: the login password
  // (which then becomes the auth key's source too), or the separate one.
  const salt = random(16);
  const derived = await derivePassword(1, plan.encryptionPassword, salt);
  const body: Record<string, unknown> = {
    password: plan.loginPassword,
    login: plan.separate ? "server" : "client",
    kdf: { version: 1, salt: b64(salt) },
    ark_version: 1,
    bundle: parts.bundle,
    enc_private: parts.enc_private,
    no_recovery: plan.recovery === "none",
  };
  if (!plan.separate) body.auth_key = b64(derived.authKey);
  wipe(derived.authKey);
  if (plan.passwordSlot) body.password_slot = await crypto.call("passwordSlot", [derived.slotKey]);
  else await crypto.call("dropSlotKey", [derived.slotKey]);
  if (plan.recovery === "key") body.recovery_key = await crypto.call("recoveryKeyRequest");

  // A remembered browser is a device from the start: a device token first
  // (with the login password, still the server's at this point), then the
  // setup request made with it carries the device's keys and slot.
  let token: string | undefined;
  let deviceId: string | undefined;
  if (plan.remember) {
    const made = await api<{ device: { id: string }; token: string }>("POST", "/devices", { name: browserName(), password: plan.loginPassword });
    token = made.token;
    deviceId = made.device.id;
    await crypto.call("newDevice");
    body.device = await crypto.call("selfApproval", [deviceId, browserName(), now()]);
  }
  try {
    await api<AccountState>("POST", "/e2ee/account", body, token);
  } catch (err) {
    if (token) await api("POST", "/auth/logout", undefined, token).catch(() => {});
    await stopCryptoWorker();
    if ((err as { code?: string }).code === "validation" && !plan.separate) {
      throw new Error(`${(err as Error).message} Choose a separate encryption password instead.`);
    }
    throw err;
  }
  markUnlocked();
  if (plan.remember && token && deviceId) {
    // The device token takes over; the sign-in from the first step ends.
    await api("POST", "/auth/logout").catch(() => {});
    await keepDevice({ deviceId, userId: plan.userId, username: plan.username, name: browserName() }, token);
  }
}
