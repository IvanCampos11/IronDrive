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
