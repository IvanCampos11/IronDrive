// `#/`: where the app goes on load. Unlocked → home. A locked tab → the
// lock screen. A remembered browser → open its device slot. Otherwise →
// sign in.
import { current } from "../lib/api";
import { h } from "../lib/dom";
import { go } from "../lib/router";
import { hasRemembered, isUnlocked, signOut, unlockRemembered } from "../lib/session";
import { cryptoWorker } from "../lib/client";

export async function startPage(): Promise<Node> {
  if (isUnlocked()) {
    go("home");
  } else if (current()) {
    go("locked");
  } else if (await hasRemembered()) {
    try {
      await unlockRemembered();
      go("home");
    } catch (err) {
      const code = (err as { code?: string }).code ?? "internal";
      if (code === "token_revoked" || code === "unauthorized" || code === "account_key_changed" || code === "no_slot") {
        // The device is gone (removed elsewhere, or the account was
        // recovered): forget it here too.
        await (await cryptoWorker()).call("forgetRemembered").catch(() => {});
        await signOut().catch(() => {});
        go("signin", { notice: code === "no_slot" ? "token_revoked" : code });
      } else {
        throw err;
      }
    }
  } else {
    go("signin");
  }
  return h("p", { class: "loading" }, "Opening…");
}
