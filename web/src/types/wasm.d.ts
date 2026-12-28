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

  /** crates/irondrive-crypto-wasm/src/vault: JSON in and out as strings. */
  export class Vault {
    constructor();
    free(): void;
    isUnlocked(): boolean;
    lock(): void;
    addSlotKey(key: Uint8Array): number;
    dropSlotKey(handle: number): void;
    create(userId: string): void;
    setupParts(createdAt: number): string;
    passwordSlot(handle: number): string;
    newRecoveryKey(): string;
    recoveryKeyRequest(): string;
    isPendingRecoveryKey(typed: string): boolean;
    newDevice(): string;
    deviceSeeds(): Uint8Array;
    loadDevice(seeds: Uint8Array): string;
    selfApproval(deviceId: string, name: string, createdAt: number): string;
    approval(deviceId: string, name: string, keys: string, createdAt: number): string;
    pairingCommitment(): string;
    pairingReveal(): string;
    pairingDigits(nonce: string): string;
    pairingQr(pairingId: string): Uint8Array;
    checkPairing(pairing: string, nonce: string, qr?: Uint8Array): string;
    openWithPassword(handle: number, state: string): string;
    openWithDevice(deviceId: string, state: string): string;
    startRecovery(typed: string, start: string): void;
    signRecoveryChallenge(challenge: string): string;
    openWithRecovery(opened: string): string;
    // The E2EE library (vault/drive).
    newLibrary(): string;
    openLibrary(library: string): string;
    openEntries(entries: string): string;
    sealName(entryId: string, parentId: string, name: string): string;
    newFolder(parentId: string, name: string): string;
    moveKey(entryId: string, parentId: string): string;
    prepareUpload(req: string): string;
    resumeUpload(session: string): string;
    signVersion(req: string): string;
    openVersion(entry: string, version: string, header: Uint8Array): string;
    copyVersion(req: string): string;
    freshPath(entries: string): string;
  }

  /** A running SHA-256 (files.rs). */
  export class Sha256Hasher {
    constructor();
    free(): void;
    update(data: Uint8Array): void;
    digest(): Uint8Array;
  }
  export function headerLength(prefix: Uint8Array): number;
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
