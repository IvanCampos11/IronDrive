// The devices list on the home page (§12.2.3, §18): which devices can open
// the files, new sign-ins waiting for approval, and removing a device
// (which asks for the password when that device can open files, so a lost
// device can't remove the others).
import { api, type AccountState, type Device } from "../lib/api";
import { button, h, input, status } from "../lib/dom";
import { go } from "../lib/router";
import { reauthBody } from "../lib/session";
import { message } from "./signin";

function when(text: string | null): string {
  if (!text) return "not used yet";
  return `last used ${new Date(text).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`;
}

/** The devices section, refreshed every few seconds while it's shown. */
export function devicesSection(state: AccountState, banner: HTMLElement): HTMLElement {
  const list = h("ul", { class: "list", attrs: { "data-testid": "devices" } });
  const msg = status();
  const section = h("div", null, h("h2", null, "Devices"), msg, list);
  const withKeys = new Map(state.devices.map((d) => [d.device_id, d]));
  const here = location.hash;

  let shown = "";
  const render = (devices: Device[]) => {
    const pending = devices.filter((d) => d.state === "pending");
    banner.replaceChildren(
      ...pending.map((d) =>
        h(
          "div",
          { class: "banner", attrs: { "data-testid": "new-sign-in" } },
          h("p", null, `New sign-in: ${d.name}. Approve it only if it's you.`),
          button("Approve", () => go("approve", { d: d.id })),
        ),
      ),
    );
    // Only when something changed, and never while a removal is open.
    const now = devices.map((d) => `${d.id}:${d.state}:${d.name}`).join(",");
    if (now === shown || list.querySelector("input")) return;
    shown = now;
    list.replaceChildren(
      ...devices
        .filter((d) => d.state === "active")
        .map((d) => {
          const keys = withKeys.get(d.id);
          const what = keys ? (keys.kind === "app" ? "Desktop app, opens your files" : "Browser, opens your files") : "Signed in, can't open encrypted files";
          const li = h(
            "li",
            { attrs: { "data-device": d.id } },
            h("span", null, h("span", null, d.name, d.current ? " (this browser)" : ""), h("span", { class: "meta" }, ` · ${what} · ${when(d.last_used_at)}`)),
          );
          if (!d.current) li.append(removeControl(d, Boolean(keys), msg, refresh));
          return li;
        }),
    );
  };

  const refresh = async () => {
    try {
      render((await api<{ devices: Device[] }>("GET", "/devices")).devices);
    } catch (err) {
      const e = err as { code?: string; message?: string };
      msg.show(message(e.code, e.message));
    }
  };
  void refresh();
  const timer = setInterval(() => {
    if (location.hash !== here || !section.isConnected) clearInterval(timer);
    else void refresh();
  }, 4000);
  return section;
}

/** "Remove", then the password if the device can open files. */
function removeControl(d: Device, opensFiles: boolean, msg: ReturnType<typeof status>, refresh: () => Promise<void>): HTMLElement {
  const box = h("span", { class: "actions" });
  const pw = input({ type: "password", autocomplete: "current-password", placeholder: "Your password", "data-testid": "remove-password" });
  const confirm = button("Remove", async () => {
    confirm.disabled = true;
    try {
      const body = opensFiles ? await reauthBody(pw.value) : {};
      await api("DELETE", `/devices/${encodeURIComponent(d.id)}`, body);
      msg.show(`“${d.name}” was removed. It can't open your files any more.`, "ok");
      box.closest("li")?.remove();
      await refresh();
    } catch (err) {
      const e = err as { code?: string; message?: string };
      msg.show(
        e.code === "bad_passphrase"
          ? "That password isn't right."
          : e.code === "last_slot"
            ? "That device is the only way left to open your files, so it stays. Add a recovery key first."
            : message(e.code, e.message),
      );
      confirm.disabled = false;
    }
  }, "btn btn-danger");
  const start = button("Remove", () => {
    if (opensFiles) {
      box.replaceChildren(pw, confirm);
      pw.focus();
    } else void confirm.click();
  }, "btn-text");
  box.append(start);
  return box;
}
