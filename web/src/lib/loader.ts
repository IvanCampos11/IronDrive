// Loads the Workers and the WASM modules of this build with Subresource
// Integrity (e2ee.md §12.2.6). A `Worker` URL can't carry an `integrity`
// attribute, so the page fetches each worker script with its SHA-384 (from
// index.html → app.js, the root of trust) and starts it from a `blob:` URL
// of exactly those bytes. The WASM is fetched the same way, compiled once
// and handed to the Workers as a module.
//
// The CSP requires Trusted Types for scripts. The only script URLs this app
// ever makes are those blob URLs and the Service Worker's own URL, so the
// `irondrive` policy accepts nothing else, and nobody else can create a
// policy with that name.
//
// A Service Worker can't start from a blob: URL, and the browser fetches
// its script itself, so SRI can't pin it (§12.2.8 says the same). The page
// still fetches `sw.js` with its hash first, so a broken or half-updated
// server is caught before it's registered.
import { CodedError } from "./rpc";

export interface Build {
  version: string;
  crypto: string;
  assets: Record<string, string>;
}

declare const __BUILD__: Build;
export const BUILD: Build = __BUILD__;

export type WorkerScript = "crypto-worker.js" | "argon2-worker.js" | "upload-worker.js";
export type WasmModule = "crypto.wasm" | "strength.wasm";

interface TrustedTypePolicy {
  createScriptURL(url: string): unknown;
}
interface TrustedTypes {
  createPolicy(name: string, rules: { createScriptURL(url: string): string }): TrustedTypePolicy;
}

const allowed = new Set<string>();
const tt = (globalThis as { trustedTypes?: TrustedTypes }).trustedTypes;
const policy = tt?.createPolicy("irondrive", {
  createScriptURL(url: string): string {
    if (!allowed.has(url)) throw new TypeError("This script URL isn't part of the app.");
    return url;
  },
});

async function verified(name: string): Promise<ArrayBuffer> {
  const integrity = BUILD.assets[name];
  if (!integrity) throw new CodedError("unknown_asset", name);
  let res: Response;
  try {
    res = await fetch(`./${name}`, { integrity, credentials: "same-origin" });
  } catch {
    // A hash mismatch is a network error by design.
    throw new CodedError("integrity", `${name} didn't match this build.`);
  }
  if (!res.ok) throw new CodedError("integrity", `${name}: HTTP ${res.status}`);
  return res.arrayBuffer();
}

const scripts = new Map<WorkerScript, Promise<unknown>>();

async function scriptUrl(name: WorkerScript): Promise<unknown> {
  const bytes = await verified(name);
  const url = URL.createObjectURL(new Blob([bytes], { type: "text/javascript" }));
  allowed.add(url);
  return policy ? policy.createScriptURL(url) : url;
}

/** A new Worker running `name`, checked against this build. */
export async function startWorker(name: WorkerScript): Promise<Worker> {
  let url = scripts.get(name);
  if (!url) {
    url = scriptUrl(name);
    scripts.set(name, url);
    url.catch(() => scripts.delete(name));
  }
  return new Worker((await url) as string, { name });
}

/** The Service Worker of this build, scoped to the build's folder. */
export async function registerServiceWorker(): Promise<ServiceWorkerRegistration> {
  await verified("sw.js");
  const url = new URL("./sw.js", location.href).href;
  allowed.add(url);
  const scriptUrl = (policy ? policy.createScriptURL(url) : url) as string;
  return navigator.serviceWorker.register(scriptUrl, { scope: "./", updateViaCache: "none" });
}

const modules = new Map<WasmModule, Promise<WebAssembly.Module>>();

/** A WASM module of this build, compiled once. */
export function wasmModule(name: WasmModule): Promise<WebAssembly.Module> {
  let m = modules.get(name);
  if (!m) {
    m = verified(name).then((bytes) => WebAssembly.compile(bytes));
    modules.set(name, m);
    m.catch(() => modules.delete(name));
  }
  return m;
}
