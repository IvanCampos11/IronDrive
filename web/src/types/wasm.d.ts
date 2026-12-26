// Types of the wasm-bindgen glue the build bundles (build.mjs aliases these
// names to build/wasm/*/glue.js). Only what the app uses; the bindings are
// in crates/irondrive-crypto-wasm.

declare module "wasm-crypto" {
  export default function init(options: { module_or_path: WebAssembly.Module }): Promise<unknown>;
  export function version(): string;

  export class PasswordKeys {
    free(): void;
    readonly authKey: Uint8Array;
    readonly slotKey: Uint8Array;
  }
  export function passwordKeys(kdfVersion: number, password: string, salt: Uint8Array): PasswordKeys;
}

declare module "wasm-strength" {
  export default function init(options: { module_or_path: WebAssembly.Module }): Promise<unknown>;
  export class PasswordStrength {
    free(): void;
    readonly chars: number;
    readonly score: number;
    readonly acceptable: boolean;
  }
  export function checkPassword(password: string, userInputs: string[]): PasswordStrength;
  export function minPasswordChars(): number;
  export function minPasswordScore(): number;
}
