// "Use recovery key" (§11.1, §18): signed out, the recovery key opens the
// account; then a new password replaces the old one, every device is
// signed out, and the device list is shown to review.
import { field, h, input, link, status } from "../lib/dom";
import { go } from "../lib/router";
import { finishRecovery, openWithRecoveryKey, signIn } from "../lib/session";
import { meter } from "../lib/strength";
import { message } from "./signin";

export function recoverPage(): Node {
  const root = h("section", { class: "card" });
  const user = input({ autocomplete: "username", required: true, "data-testid": "recover-username" });
  const key = input({ autocomplete: "off", spellcheck: "false", required: true, "data-testid": "recovery-key-input" });
  const msg = status();
  const submit = h("button", { class: "btn", attrs: { type: "submit" } }, "Continue");
  root.append(
    h("h1", null, "Use your recovery key"),
    h(
      "form",
      {
        on: {
          submit: async (e) => {
            e.preventDefault();
            submit.disabled = true;
            msg.show("Checking your recovery key…", "note");
            try {
              const opened = await openWithRecoveryKey(user.value.trim(), key.value);
              root.replaceChildren(...newPasswordStep(user.value.trim(), opened.challengeId, opened.login));
            } catch (err) {
              const er = err as { code?: string; message?: string };
              msg.show(
                er.code === "recovery_key_typo"
                  ? "That isn't a recovery key. Check it for typos."
                  : er.code === "bad_passphrase"
                    ? "That recovery key doesn't open this account."
                    : message(er.code, er.message),
              );
              submit.disabled = false;
            }
          },
        },
      },
      field("Username", user),
      field("Recovery key", key, "48 letters and digits in groups of four. Dashes and spaces don't matter."),
      msg,
      h("div", { class: "actions" }, submit, link("#/signin", "Back", "btn-text")),
    ),
  );
  return root;
}

function newPasswordStep(username: string, challengeId: string, login: string): Node[] {
  const pw = input({ type: "password", autocomplete: "new-password", "data-testid": "new-password" });
  const again = input({ type: "password", autocomplete: "new-password", "data-testid": "new-password-again" });
  const loginPw = input({ type: "password", autocomplete: "new-password", "data-testid": "new-login-password" });
  const msg = status();
  const save = h("button", { class: "btn", attrs: { type: "submit", disabled: true } }, "Change password");
  let strong = false;
  const refresh = () => (save.disabled = !strong || pw.value !== again.value);
  again.addEventListener("input", refresh);
  const strength = meter(pw, () => [username], (ok) => {
    strong = ok;
    refresh();
  });
  return [
    h("h1", null, "Choose a new password"),
    h("p", null, "Your recovery key opened your account. Every device and browser gets signed out, and you sign in again with the new password."),
    h(
      "form",
      {
        on: {
          submit: async (e) => {
            e.preventDefault();
            save.disabled = true;
            msg.show("Changing your password…", "note");
            try {
              await finishRecovery(challengeId, login, pw.value, login === "client" ? undefined : loginPw.value || undefined);
              if (login === "client") {
                await signIn({ username, password: pw.value, remember: false });
                go("home", { recovered: "1" });
              } else {
                go("signin", { notice: "recovered" });
              }
            } catch (err) {
              const er = err as { code?: string; message?: string };
              msg.show(message(er.code, er.message));
              save.disabled = false;
            }
          },
        },
      },
      field(login === "client" ? "New password" : "New encryption password", pw),
      strength,
      field("Repeat it", again),
      login === "client" ? null : field("New sign-in password (optional)", loginPw, "Only if you forgot your sign-in password too."),
      msg,
      h("div", { class: "actions" }, save),
    ),
  ];
}
