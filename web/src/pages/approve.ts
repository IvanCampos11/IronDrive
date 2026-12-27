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

/** A device ID as the server makes them. */
const DEVICE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** The QR payload (§11.2: 1 + 16 + 32 bytes) in base64url. */
const QR_PAYLOAD = /^[A-Za-z0-9_-]{66}$/;

/**
 * The approval a link asks for, or `null` if it isn't one. Anything else
 * in the link is ignored; the device ID goes into API paths, so it has to
 * be exactly an ID.
 */
export function approvalParams(params: URLSearchParams): { d: string; p: string | null } | null {
  const d = params.get("d") ?? "";
  const p = params.get("p");
  if (!DEVICE_ID.test(d)) return null;
  if (p !== null && !QR_PAYLOAD.test(p)) return null;
  return { d, p };
}

/** After unlocking, go back to an approval that a QR link opened. */
export function resumeApproval(): boolean {
  const saved = sessionStorage.getItem(RESUME);
  if (!saved) return false;
  sessionStorage.removeItem(RESUME);
  const a = approvalParams(new URLSearchParams(saved));
  if (!a) return false;
  go("approve", a.p === null ? { d: a.d } : { d: a.d, p: a.p });
  return true;
}

function notAnApproval(): Node {
  return h(
    "section",
    { class: "card" },
    h("h1", null, "Approve a new sign-in"),
    h("p", { class: "status status-error", attrs: { "data-testid": "bad-approval" } }, "This link isn't a sign-in to approve. Nothing was changed."),
    h("p", null, link("#/home", "Back")),
  );
}

export function approvePage(params: URLSearchParams): Node {
  const req = approvalParams(params);
  if (!req) return notAnApproval();
  const deviceId = req.d;
  if (!isUnlocked()) {
    // Opened from a QR code on a phone: unlock first, then come back.
    sessionStorage.setItem(RESUME, new URLSearchParams(req.p === null ? { d: req.d } : { d: req.d, p: req.p }).toString());
    go("");
    return h("p", { class: "loading" }, "…");
  }
  const title = h("h1", null, "Approve a new sign-in");
  const text = h("p", null, "Waiting for the new device…");
  const digits = h("p", { class: "digits", attrs: { "data-testid": "approve-digits", hidden: true } });
  const msg = status();
  const actions = h("div", { class: "actions" });
  const page = h("section", { class: "card" }, title, text, digits, msg, actions, h("p", null, link("#/home", "Back")));

  // "Not me" only ever removes a sign-in that's waiting for approval: the
  // pairing the server showed us, of this device.
  let pending = false;
  const notMe = button("Not me", async () => {
    if (!pending) return;
    await api("DELETE", `/devices/${encodeURIComponent(deviceId)}`, {}).catch(() => {});
    text.textContent = "That sign-in was refused. If it wasn't you, change your password.";
    digits.hidden = true;
    actions.replaceChildren();
  }, "btn-outline");

  approveDevice(deviceId, req.p, untilLeft(), () => (pending = true))
    .then((a) => {
      title.textContent = `Approve “${a.pairing.device_name}”?`;
      // A link can come from anyone, so the page never takes it for proof:
      // the digits are always shown, and so is what to look out for.
      text.textContent = a.qrChecked
        ? `This matches the code on “${a.pairing.device_name}”. Approve only if you just scanned it from the screen of your own new device. If someone sent you this link, choose Not me.`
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
      actions.replaceChildren(...(pending ? [notMe] : []));
    });
  return page;
}
