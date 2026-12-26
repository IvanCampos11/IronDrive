// The password rule (§11.3): at least 10 characters and a zxcvbn score of
// at least 3, from the crate's `strength` feature in its own WASM module
// (strength.wasm), loaded only on screens that set a password.
import init, { checkPassword } from "wasm-strength";
import { h } from "./dom";
import { wasmModule } from "./loader";

let ready: Promise<unknown> | null = null;

function load(): Promise<unknown> {
  if (!ready) {
    ready = wasmModule("strength.wasm").then((module) => init({ module_or_path: module }));
    ready.catch(() => (ready = null));
  }
  return ready;
}

export interface Strength {
  chars: number;
  score: number;
  acceptable: boolean;
}

export async function strength(password: string, userInputs: string[]): Promise<Strength> {
  await load();
  const r = checkPassword(password, userInputs);
  try {
    return { chars: r.chars, score: r.score, acceptable: r.acceptable };
  } finally {
    r.free();
  }
}

const WORDS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];

/**
 * A strength meter for `input`. `onChange` gets whether the password may
 * be used; Continue stays off until it may.
 */
export function meter(input: HTMLInputElement, userInputs: () => string[], onChange: (ok: boolean) => void): HTMLElement {
  const bar = h("meter", { attrs: { min: "0", max: "4", low: "2", high: "3", optimum: "4", value: "0" } });
  const text = h("span", { class: "hint", attrs: { "data-testid": "strength" } }, "At least 10 characters. A few unusual words work well.");
  let ticket = 0;
  const update = async () => {
    const mine = ++ticket;
    const value = input.value;
    if (!value) {
      bar.value = 0;
      text.textContent = "At least 10 characters. A few unusual words work well.";
      onChange(false);
      return;
    }
    const s = await strength(value, userInputs());
    if (mine !== ticket) return;
    bar.value = s.score;
    text.textContent =
      s.chars < 10 ? `Too short: ${s.chars} of at least 10 characters.` : s.acceptable ? `${WORDS[s.score]}.` : `${WORDS[s.score]}. Add another unusual word.`;
    onChange(s.acceptable);
  };
  input.addEventListener("input", () => void update());
  void load();
  return h("div", { class: "field" }, bar, text);
}
