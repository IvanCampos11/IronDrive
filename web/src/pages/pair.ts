// The new device's side of pairing (§11.2, §18): "Approve this browser from
// another device", with six digits and a QR code.
import { api, current, setSession } from "../lib/api";
import { button, h, link, status } from "../lib/dom";
import { pairThisDevice } from "../lib/pairing";
import { qrCanvas } from "../lib/qr";
import { go } from "../lib/router";
import { finishPairing, lock } from "../lib/session";
import { message } from "./signin";

/** Stop work for a page once the app leaves it. */
export function untilLeft(): AbortSignal {
  const ctrl = new AbortController();
  const here = location.hash;
  const onChange = () => {
    if (location.hash !== here) {
      ctrl.abort();
      window.removeEventListener("hashchange", onChange);
    }
  };
  window.addEventListener("hashchange", onChange);
  return ctrl.signal;
}

export function pairPage(): Node {
  const s = current();
  if (!s?.deviceId) {
    go("signin");
    return h("p", { class: "loading" }, "…");
  }
  const qrBox = h("div");
  const digits = h("p", { class: "digits", attrs: { "data-testid": "pair-digits", hidden: true } });
  const waiting = h("p", { class: "muted" }, "Waiting for the other device…");
  const msg = status();
  const cancel = button("Cancel", async () => {
    await api("POST", "/auth/logout").catch(() => {});
    setSession(null);
    await lock();
    go("signin");
  }, "btn-text");

  const page = h(
    "section",
    { class: "card" },
    h("h1", null, "Approve this browser from another device"),
    h("p", null, "Your files open only with your devices or your recovery key. On a device where IronDrive is open, approve the new sign-in. With a phone, you can scan the code instead."),
    qrBox,
    waiting,
    digits,
    msg,
    h("div", { class: "actions" }, cancel),
    h("p", { class: "muted" }, link("#/recover", "Use recovery key instead")),
  );

  pairThisDevice(
    s,
    {
      started(url) {
        qrBox.replaceChildren(
          qrCanvas(url, "Pairing code for the approving device"),
          h("p", { class: "hint", attrs: { "data-testid": "pair-link", "data-url": url } }, "Or check the six digits that appear on both screens."),
        );
      },
      digits(d) {
        waiting.textContent = "The other device shows six digits. Approve there only if they match these:";
        digits.textContent = `${d.slice(0, 3)} ${d.slice(3)}`;
        digits.hidden = false;
      },
    },
    untilLeft(),
  )
    .then(async (state) => {
      await finishPairing(state);
      go("home", { paired: "1" });
    })
    .catch((err) => {
      const e = err as { code?: string; message?: string };
      if (e.code === "cancelled") return;
      msg.show(e.code === "pairing_expired" ? "This took too long. Sign in again to start over." : message(e.code, e.message));
      waiting.hidden = true;
    });
  return page;
}
