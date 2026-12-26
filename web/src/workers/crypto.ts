// The crypto Worker (e2ee.md §12.2.1). It will hold the account root key,
// the account keys and a remembered browser's device keys; its message API
// never returns them. This build only reports the crate version, for the
// "Check this app" page.
import init, { version } from "wasm-crypto";
import { reportViolations, serve } from "../lib/rpc";

const scope = self as unknown as DedicatedWorkerGlobalScope;
reportViolations(scope);

serve(scope, {
  async init(module: WebAssembly.Module) {
    await init({ module_or_path: module });
  },

  version() {
    return version();
  },
});
