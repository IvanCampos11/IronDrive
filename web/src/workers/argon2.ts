// The Argon2id Worker (e2ee.md §12.2.1): holds a password for one KDF run.
// The page terminates it afterwards, which gives its 64 MiB back (WASM
// memory can't shrink). The auth key goes back to the page, which sends it
// to the server; the password-slot key goes to the crypto Worker through
// the port it was given, and never to the page.
import init, { passwordKeys } from "wasm-crypto";
import { CodedError, reportViolations, serve } from "../lib/rpc";

const scope = self as unknown as DedicatedWorkerGlobalScope;
reportViolations(scope);

serve(scope, {
  async init(module: WebAssembly.Module) {
    await init({ module_or_path: module });
  },

  derive(version: number, password: string, salt: Uint8Array, port?: MessagePort) {
    if (!port) throw new CodedError("no_port");
    const keys = passwordKeys(version, password, salt);
    try {
      const slotKey = keys.slotKey;
      port.postMessage({ slotKey }, [slotKey.buffer]);
      port.close();
      return keys.authKey;
    } finally {
      keys.free();
    }
  },
});
