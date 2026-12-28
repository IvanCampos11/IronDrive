// `#/`: where the app goes on load. Unlocked → home. A remembered browser →
// open its device slot. A locked tab → the lock screen. Otherwise → sign in.
import { current } from "../lib/api";
import { h } from "../lib/dom";
import { go, goBack } from "../lib/router";
import { forgetLocally, hasRemembered, isUnlocked, rememberedDevice, unlockRemembered } from "../lib/session";

export async function startPage(): Promise<Node> {
  if (isUnlocked()) {
    goBack();
  } else if (rememberedDevice() || (await hasRemembered())) {
    try {
      await unlockRemembered();
      goBack();
    } catch (err) {
      const code = (err as { code?: string }).code ?? "internal";
      if (code === "token_revoked" || code === "unauthorized" || code === "account_key_changed" || code === "no_slot") {
        // The device is gone (removed elsewhere, or the account was
        // recovered): forget it here too.
        await forgetLocally();
        go("signin", { notice: code === "no_slot" ? "token_revoked" : code });
      } else {
        throw err;
      }
    }
  } else if (current()) {
    go("locked");
  } else {
    go("signin");
  }
  return h("p", { class: "loading" }, "Opening…");
}
