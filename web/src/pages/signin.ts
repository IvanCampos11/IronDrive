// Signing in to an end-to-end encrypted account (e2ee.md §11.3, §18).
import { field, h, input, link, status } from "../lib/dom";
import { go } from "../lib/router";
import { signIn } from "../lib/session";

export function message(code: string | undefined, fallback?: string): string {
  switch (code) {
    case "unauthorized":
      return "Wrong username or password.";
    case "decrypt_failed":
      return "That password doesn't open your files. If you use a separate encryption password, check that one.";
    case "e2ee_client_required":
      return "This account signs in with one password here. Leave the encryption password empty.";
    case "token_revoked":
      return "This browser was signed out. Sign in again.";
    case "signed_out":
      return "You were signed out, so your keys are gone from this tab. Sign in again.";
    case "account_key_changed":
      return "Your account's keys changed since this browser was remembered. Sign in again to check.";
    case "recovered":
      return "Your password was changed and every device was signed out. Sign in with the new password.";
    case "integrity":
      return "Part of the app didn't match this build. Reload the page; if it keeps happening, don't use this server's app.";
    default:
      return fallback ?? "Something went wrong. Try again.";
  }
}

export function signInPage(params: URLSearchParams): Node {
  const user = input({ autocomplete: "username", required: true, "data-testid": "username" });
  const pass = input({ type: "password", autocomplete: "current-password", required: true, "data-testid": "password" });
  const encPass = input({ type: "password", autocomplete: "off", "data-testid": "encryption-password" });
  const encField = field("Encryption password", encPass, "Only if you chose a separate password for your files.");
  encField.hidden = true;
  const toggleEnc = h("button", { class: "btn-text", attrs: { type: "button" } }, "I use a separate encryption password");
  toggleEnc.addEventListener("click", () => {
    encField.hidden = !encField.hidden;
    toggleEnc.textContent = encField.hidden ? "I use a separate encryption password" : "I use one password";
  });
  const shared = h("input", { attrs: { type: "checkbox", "data-testid": "shared" } });
  const remember = h("input", { attrs: { type: "checkbox", "data-testid": "remember" } });
  const rememberRow = h(
    "label",
    { class: "check" },
    remember,
    h("span", null, "Remember this browser", h("span", { class: "hint" }, "Stay unlocked here after you close the tab: this browser becomes one of your devices. Anyone who can use it, or copy its files from the disk, can open your files, so do this only on your own computer.")),
  );
  shared.addEventListener("change", () => {
    rememberRow.hidden = shared.checked;
    if (shared.checked) remember.checked = false;
  });
  const msg = status();
  const notice = params.get("notice");
  if (notice) msg.show(message(notice), "note");
  const submit = h("button", { class: "btn", attrs: { type: "submit" } }, "Sign in");

  const form = h(
    "form",
    {
      on: {
        submit: async (e) => {
          e.preventDefault();
          msg.show("Opening your files…", "note");
          submit.disabled = true;
          try {
            const result = await signIn({
              username: user.value.trim(),
              password: pass.value,
              encryptionPassword: encField.hidden || !encPass.value ? undefined : encPass.value,
              remember: remember.checked && !shared.checked,
            });
            go(result === "pairing" ? "pair" : "home");
          } catch (err) {
            const e2 = err as { code?: string; message?: string };
            msg.show(message(e2.code, e2.message));
          } finally {
            submit.disabled = false;
          }
        },
      },
    },
    field("Username", user),
    field("Password", pass),
    encField,
    h("div", null, toggleEnc),
    h("label", { class: "check" }, shared, h("span", null, "This is a shared or public computer")),
    rememberRow,
    msg,
    h("div", { class: "actions" }, submit),
  );

  return h(
    "section",
    { class: "card" },
    h("h1", null, "Open your encrypted files"),
    form,
    h(
      "p",
      { class: "muted" },
      link("#/recover", "Use recovery key instead"),
      ". Not using end-to-end encryption yet? ",
      link("#/setup", "Turn it on"),
      ". ",
      link("#/check", "Check this app"),
      ".",
    ),
  );
}
