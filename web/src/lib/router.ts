// Pages are `#/<name>?<params>`, so the server never sees which page is open.

let rerender: () => void = () => {};

export function onRoute(render: () => void): void {
  rerender = render;
  window.addEventListener("hashchange", () => render());
}

export function current(): { name: string; params: URLSearchParams } {
  const raw = location.hash.replace(/^#\/?/, "");
  const [name, query = ""] = raw.split("?", 2);
  return { name, params: new URLSearchParams(query) };
}

/** Go to a page of the app. */
export function go(name: string, params?: Record<string, string>): void {
  const query = params ? "?" + new URLSearchParams(params).toString() : "";
  const target = `#/${name}${query}`;
  if (location.hash === target) rerender();
  else location.hash = target;
}

const RETURN = "irondrive-return";
// Pages worth coming back to after unlocking; nothing else is stored.
const RETURNABLE = /^#\/(files|versions|trash)(\?[\w=&%.-]*)?$/;

/** Come back to this page after unlocking (a reload or a link while locked). */
export function returnLater(): void {
  if (RETURNABLE.test(location.hash)) sessionStorage.setItem(RETURN, location.hash);
}

/** After unlocking: back to the page `returnLater` kept, or home. */
export function goBack(): void {
  const to = sessionStorage.getItem(RETURN);
  sessionStorage.removeItem(RETURN);
  if (!to || !RETURNABLE.test(to)) return go("home");
  if (location.hash === to) rerender();
  else location.hash = to;
}
