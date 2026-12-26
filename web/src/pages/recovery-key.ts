// The recovery key page (as in #118): shown once, then two groups typed
// back. The key is made in the crypto Worker; only its printed form comes
// to the page, to be shown.
import { cryptoWorker } from "../lib/client";
import { button, field, h, input, status } from "../lib/dom";

/** Crockford base32 look-alikes, as the crate's parser reads them. */
function normalise(group: string): string {
  return group.trim().toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1");
}

/** A uniform integer in [0, n) for n ≤ 16: four random bits, tried again
 * when they're n or more, so every value is equally likely. */
function below(n: number): number {
  for (;;) {
    const k = crypto.getRandomValues(new Uint8Array(1))[0] & 0x0f;
    if (k < n) return k;
  }
}

/** Two different groups of the twelve, in order. */
function pickTwo(): [number, number] {
  const first = below(12);
  let second = below(11);
  if (second >= first) second++;
  return first < second ? [first, second] : [second, first];
}

/** Show a new recovery key; `done` runs once the user typed two groups
 * back correctly. */
export function recoveryKeyStep(done: () => void): Node {
  const root = h("section", { class: "card" }, h("h1", null, "Your recovery key"), h("p", { class: "loading" }, "Making your recovery key…"));
  void (async () => {
    const crypto = await cryptoWorker();
    const printed = await crypto.call<string>("newRecoveryKey");
    const groups = printed.split("-");
    const shown = h("p", { class: "recovery-key", attrs: { "data-testid": "recovery-key" } }, printed);
    const saved = button("I've saved it", () => {
      saved.hidden = true;
      check.hidden = false;
      first.focus();
    });
    const [a, b] = pickTwo();
    const first = input({ autocomplete: "off", spellcheck: "false", maxlength: "4", "data-testid": "group-a", "data-group": String(a + 1) });
    const second = input({ autocomplete: "off", spellcheck: "false", maxlength: "4", "data-testid": "group-b", "data-group": String(b + 1) });
    const msg = status();
    const check = h(
      "form",
      {
        attrs: { hidden: true },
        on: {
          submit: (e) => {
            e.preventDefault();
            if (normalise(first.value) === groups[a] && normalise(second.value) === groups[b]) done();
            else msg.show("That doesn't match. Check what you wrote down.");
          },
        },
      },
      h("p", null, `To check you have it, type groups ${a + 1} and ${b + 1}.`),
      field(`Group ${a + 1}`, first),
      field(`Group ${b + 1}`, second),
      msg,
      h("div", { class: "actions" }, h("button", { class: "btn", attrs: { type: "submit" } }, "Continue")),
    );
    root.replaceChildren(
      h("h1", null, "Your recovery key"),
      h("p", null, "Print it or write it down, and keep it somewhere safe. It opens your files if you forget your password or lose your devices. It's shown only now."),
      shown,
      h("div", { class: "actions" }, button("Print", () => window.print(), "btn-outline"), saved),
      check,
    );
  })().catch((e) => {
    root.replaceChildren(h("h1", null, "Your recovery key"), h("p", { class: "status status-error" }, `Couldn't make a recovery key (${(e as Error).message}).`));
  });
  return root;
}
