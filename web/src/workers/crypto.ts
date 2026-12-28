// The crypto Worker (e2ee.md §12.2.1). It holds the account's keys inside a
// WASM `Vault` and a remembered browser's device keys. Its message API
// returns public records, signatures and summaries, never the account root
// key, the account keys or the device seeds. Terminating it (Lock, Sign
// out, reload) forgets everything.
import init, { Vault, version } from "wasm-crypto";
import { b64, equal, unb64 } from "../lib/bytes";
import { CodedError, reportViolations, serve } from "../lib/rpc";
import * as remembered from "./remembered";

const scope = self as unknown as DedicatedWorkerGlobalScope;
reportViolations(scope);

let vault: Vault | null = null;
const v = (): Vault => {
  if (!vault) throw new CodedError("not_ready");
  return vault;
};

// Password-slot keys arrive from the Argon2id Worker over a port; each is
// put into the vault and known by a handle.
let nextPending = 0;
const pending = new Map<number, Promise<number>>();

async function slotKey(id: number): Promise<number> {
  const p = pending.get(id);
  if (!p) throw new CodedError("no_slot_key");
  pending.delete(id);
  return p;
}

/** The unlock summary from the vault, checked against the key a
 * remembered browser pinned. */
function checkPinned(summaryJson: string, pinned?: string): unknown {
  const summary = JSON.parse(summaryJson) as { sig_pub: string };
  if (pinned && !equal(unb64(summary.sig_pub), unb64(pinned))) {
    v().lock();
    throw new CodedError("account_key_changed");
  }
  return summary;
}

serve(scope, {
  async init(module: WebAssembly.Module) {
    await init({ module_or_path: module });
    vault = new Vault();
  },

  version: () => version(),
  isUnlocked: () => v().isUnlocked(),
  lock: () => v().lock(),

  receiveSlotKey(port: MessagePort) {
    const id = ++nextPending;
    pending.set(
      id,
      new Promise<number>((ok, fail) => {
        const timer = setTimeout(() => fail(new CodedError("no_slot_key")), 120_000);
        port.onmessage = (e: MessageEvent) => {
          clearTimeout(timer);
          const key = (e.data as { slotKey: Uint8Array }).slotKey;
          try {
            ok(v().addSlotKey(key));
          } catch (err) {
            fail(err);
          } finally {
            key.fill(0);
            port.close();
          }
        };
      }),
    );
    pending.get(id)?.catch(() => pending.delete(id));
    return id;
  },
  async dropSlotKey(id: number) {
    v().dropSlotKey(await slotKey(id));
  },

  // Setup.
  create: (userId: string) => v().create(userId),
  setupParts: (now: number) => JSON.parse(v().setupParts(now)),
  passwordSlot: async (id: number) => JSON.parse(v().passwordSlot(await slotKey(id))),
  newRecoveryKey: () => v().newRecoveryKey(),
  recoveryKeyRequest: () => JSON.parse(v().recoveryKeyRequest()),
  isPendingRecoveryKey: (typed: string) => v().isPendingRecoveryKey(typed),

  // This browser as a device.
  newDevice: () => JSON.parse(v().newDevice()),
  selfApproval: (deviceId: string, name: string, now: number) => JSON.parse(v().selfApproval(deviceId, name, now)),
  approval: (deviceId: string, name: string, keys: unknown, now: number) =>
    JSON.parse(v().approval(deviceId, name, JSON.stringify(keys), now)),

  // Unlocking.
  openWithPassword: async (id: number, state: unknown) =>
    JSON.parse(v().openWithPassword(await slotKey(id), JSON.stringify(state))),
  openWithDevice: (deviceId: string, state: unknown, pinned?: string) =>
    checkPinned(v().openWithDevice(deviceId, JSON.stringify(state)), pinned),

  // Remember this browser.
  async remember(info: remembered.DeviceInfo, token: string) {
    await remembered.remember(info, v().deviceSeeds(), token);
  },
  rememberedInfo: () => remembered.info(),
  /** Load the stored device keys; returns its info and token. */
  async loadRemembered() {
    const stored = await remembered.load();
    if (!stored) return null;
    try {
      v().loadDevice(stored.seeds);
    } finally {
      stored.seeds.fill(0);
    }
    return { info: stored.info, token: stored.token };
  },
  forgetRemembered: () => remembered.forget(),

  // Pairing, as the new device or the approving one.
  pairingCommitment: () => v().pairingCommitment(),
  pairingReveal: () => JSON.parse(v().pairingReveal()),
  pairingDigits: (nonce: string) => v().pairingDigits(nonce),
  pairingQr: (pairingId: string) => v().pairingQr(pairingId),
  checkPairing: (pairing: unknown, nonce: string, qr?: Uint8Array) => v().checkPairing(JSON.stringify(pairing), nonce, qr),

  // Signing in with the recovery key.
  startRecovery: (typed: string, start: unknown) => v().startRecovery(typed, JSON.stringify(start)),
  signRecoveryChallenge: (challenge: string) => v().signRecoveryChallenge(challenge),
  openWithRecovery: (opened: unknown) => JSON.parse(v().openWithRecovery(JSON.stringify(opened))),

  /** 32 random bytes, base64 (a pairing nonce). */
  nonce: () => b64(crypto.getRandomValues(new Uint8Array(32))),

  // The E2EE library (e2ee.md §4.3, §7). Only a version's content key ever
  // leaves the vault, for one upload or download.
  newLibrary: () => JSON.parse(v().newLibrary()),
  openLibrary: (library: unknown) => JSON.parse(v().openLibrary(JSON.stringify(library))),
  openEntries: (entries: unknown[]) => JSON.parse(v().openEntries(JSON.stringify(entries))),
  sealName: (entryId: string, parentId: string, name: string) => JSON.parse(v().sealName(entryId, parentId, name)),
  newFolder: (parentId: string, name: string) => JSON.parse(v().newFolder(parentId, name)),
  moveKey: (entryId: string, parentId: string) => v().moveKey(entryId, parentId),
  prepareUpload: (req: unknown) => JSON.parse(v().prepareUpload(JSON.stringify(req))),
  resumeUpload: (session: unknown) => JSON.parse(v().resumeUpload(JSON.stringify(session))),
  signVersion: (req: unknown) => v().signVersion(JSON.stringify(req)),
  openVersion: (entry: unknown, version: unknown, header: Uint8Array) =>
    JSON.parse(v().openVersion(JSON.stringify(entry), JSON.stringify(version), header)),
  copyVersion: (req: unknown) => JSON.parse(v().copyVersion(JSON.stringify(req))),
  freshPath: (entries: unknown[]) => JSON.parse(v().freshPath(JSON.stringify(entries))),
});
