// The approving side of pairing (§11.2, §18): "New sign-in: Firefox on
// Linux. Approve?" with the same six digits, or a scanned QR code.
import { api } from "../lib/api";
import { button, h, link, status } from "../lib/dom";
import { approveDevice } from "../lib/pairing";
import { go } from "../lib/router";
import { isUnlocked } from "../lib/session";
import { untilLeft } from "./pair";
import { message } from "./signin";

const RESUME = "irondrive-approve";

/** After unlocking, go back to an approval that a QR link opened. */
export function resumeApproval(): boolean {
  const saved = sessionStorage.getItem(RESUME);
  if (!saved) return false;
  sessionStorage.removeItem(RESUME);
  location.hash = `#/approve?${saved}`;
  return true;
}

export function approvePage(params: URLSearchParams): Node {
  const deviceId = params.get("d") ?? "";
  if (!isUnlocked()) {
    // Opened from a QR code on a phone: unlock first, then come back.
    sessionStorage.setItem(RESUME, params.toString());
    go("");
    return h("p", { class: "loading" }, "…");
  }
  const title = h("h1", null, "Approve a new sign-in");
  const text = h("p", null, "Waiting for the new device…");
  const digits = h("p", { class: "digits", attrs: { "data-testid": "approve-digits", hidden: true } });
  const msg = status();
  const actions = h("div", { class: "actions" });
  const page = h("section", { class: "card" }, title, text, digits, msg, actions, h("p", null, link("#/home", "Back")));

  const notMe = button("Not me", async () => {
    await api("DELETE", `/devices/${deviceId}`, {}).catch(() => {});
    text.textContent = "That sign-in was refused. If it wasn't you, change your password.";
    digits.hidden = true;
    actions.replaceChildren();
  }, "btn-outline");

  approveDevice(deviceId, params.get("p"), untilLeft())
    .then((a) => {
      title.textContent = `Approve “${a.pairing.device_name}”?`;
      text.textContent = a.qrChecked
        ? "The scanned code matches this sign-in. It can open your files once you approve."
        : `Check that “${a.pairing.device_name}” shows the same six digits. It can open your files once you approve.`;
      digits.textContent = `${a.digits.slice(0, 3)} ${a.digits.slice(3)}`;
      digits.hidden = false;
      const approve = button("Approve", async () => {
        approve.disabled = true;
        try {
          await a.approve();
          title.textContent = "Approved";
          text.textContent = `“${a.pairing.device_name}” can open your files now. Every device gets a notice about it.`;
          digits.hidden = true;
          actions.replaceChildren();
        } catch (err) {
          const e = err as { code?: string; message?: string };
          msg.show(message(e.code, e.message));
          approve.disabled = false;
        }
      });
      actions.replaceChildren(approve, notMe);
    })
    .catch((err) => {
      const e = err as { code?: string; message?: string };
      if (e.code === "cancelled") return;
      text.textContent = "";
      msg.show(
        e.code === "bad_commitment" || e.code === "qr_mismatch"
          ? "This sign-in didn't match what the new device showed. Don't approve it; sign in again on the new device."
          : e.code === "pairing_taken"
            ? "Another device is already approving this sign-in."
            : e.code === "pairing_expired"
              ? "This took too long. Start again on the new device."
              : message(e.code, e.message),
      );
      actions.replaceChildren(notMe);
    });
  return page;
}
