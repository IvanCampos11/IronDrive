// Building the page. Text only ever goes in as text nodes and attributes
// through `setAttribute`, never as HTML: names and anything from the
// server can't become markup (§12.2.7). The CSP's Trusted Types rule makes
// any `innerHTML`-style assignment throw anyway.

type Child = Node | string | number | null | undefined | false;

export interface Props {
  class?: string;
  /** Attributes; `on…` handlers and `style` aren't accepted here. */
  attrs?: Record<string, string | boolean | undefined>;
  on?: { [K in keyof HTMLElementEventMap]?: (e: HTMLElementEventMap[K]) => void };
}

const BLOCKED = /^(on|style$|srcdoc$)/i;

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props | null = null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (props?.class) el.className = props.class;
  for (const [name, value] of Object.entries(props?.attrs ?? {})) {
    if (BLOCKED.test(name)) throw new TypeError(`attribute ${name}`);
    if (value === true) el.setAttribute(name, "");
    else if (typeof value === "string") el.setAttribute(name, value);
  }
  for (const [type, handler] of Object.entries(props?.on ?? {})) {
    el.addEventListener(type, handler as EventListener);
  }
  append(el, ...children);
  return el;
}

export function append(parent: Node, ...children: Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    parent.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
  }
}

/** Replace everything in `parent`. */
export function replace(parent: Node, ...children: Child[]): void {
  while (parent.firstChild) parent.removeChild(parent.firstChild);
  append(parent, ...children);
}

/** A link inside the app (`#/…`), to a page of this server (`/…`, not
 * `//host`) or to an `https://` page. */
export function link(href: string, text: string, cls = "link"): HTMLAnchorElement {
  if (!/^(#\/|\/(?![\/\\])|https:\/\/)/.test(href)) throw new TypeError("link");
  const attrs: Record<string, string> = { href };
  if (href.startsWith("https://")) Object.assign(attrs, { target: "_blank", rel: "noopener noreferrer" });
  return h("a", { class: cls, attrs }, text);
}

export function button(text: string, onClick: () => void, cls = "btn"): HTMLButtonElement {
  return h("button", { class: cls, attrs: { type: "button" }, on: { click: onClick } }, text);
}

/** A labelled input. */
export function field(
  label: string,
  input: HTMLInputElement | HTMLSelectElement,
  hint?: string,
): HTMLLabelElement {
  return h("label", { class: "field" }, h("span", { class: "field-label" }, label), input, hint ? h("span", { class: "hint" }, hint) : null);
}

export function input(attrs: Record<string, string | boolean | undefined>): HTMLInputElement {
  return h("input", { class: "input", attrs });
}

/** A message area that can show an error or a note. */
type StatusKind = "error" | "note" | "ok";

export function status(): HTMLParagraphElement & { show(text: string, kind?: StatusKind): void; clear(): void } {
  const p = h("p", { class: "status", attrs: { role: "status", hidden: true } }) as HTMLParagraphElement & {
    show(text: string, kind?: StatusKind): void;
    clear(): void;
  };
  p.show = (text, kind = "error") => {
    p.textContent = text;
    p.className = `status status-${kind}`;
    p.hidden = false;
  };
  p.clear = () => {
    p.textContent = "";
    p.hidden = true;
  };
  return p;
}
