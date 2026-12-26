// The first page of the app.
import { h, link } from "../lib/dom";

export function startPage(): Node {
  return h(
    "section",
    { class: "card" },
    h("h1", null, "End-to-end encryption (beta)"),
    h("p", null, "Files in an end-to-end encrypted library can only be read on your devices. The server can't read them, and if you lose every way in, nobody can."),
    h("p", { class: "muted" }, "In a browser you're trusting this server's code. For the strongest protection use the desktop app."),
    h("p", null, link("#/check", "Check this app")),
  );
}
