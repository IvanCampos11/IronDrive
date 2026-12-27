// Adding a device (e2ee.md §11.2), both sides, over the pairing routes of
// docs/API.md. The new device commits to its keys and a secret R, the
// approving client sends a nonce N, the new device reveals its keys and R,
// and both show six digits from all three. The QR code on the new device's
// screen is a link to the approving side's page; a phone's camera opens it,
// and the revealed keys are checked against it.
import { api, now, type AccountState, type Session } from "./api";
import { b64url, unb64url } from "./bytes";
import { cryptoWorker } from "./client";
import { CodedError } from "./rpc";

export interface Pairing {
  pairing_id: string;
  device_id: string;
  device_name: string;
  kind: string;
  state: "committed" | "nonce" | "revealed";
  commitment: string;
  nonce: string | null;
  sig_alg: number | null;
  sig_pub: string | null;
  kem_id: number | null;
  kem_pub: string | null;
  r: string | null;
  expires_at: string;
}

const POLL_MS = 1500;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Poll `GET /devices/<id>/pairing` until `done` says so. */
const devicePath = (deviceId: string, step: string) => `/devices/${encodeURIComponent(deviceId)}/${step}`;

async function waitFor(deviceId: string, token: string | undefined, done: (p: Pairing) => boolean, signal: AbortSignal): Promise<Pairing> {
  for (;;) {
    if (signal.aborted) throw new CodedError("cancelled");
    const p = await api<Pairing>("GET", devicePath(deviceId, "pairing"), undefined, token);
    if (p.device_id !== deviceId) throw new CodedError("pairing_mismatch");
    if (done(p)) return p;
    if (Date.parse(p.expires_at) < Date.now()) throw new CodedError("pairing_expired");
    await sleep(POLL_MS);
  }
}

// --- The new device ---

export interface NewDeviceSteps {
  /** The pairing started: show the QR code for `qrUrl`. */
  started(qrUrl: string): void;
  /** The approving side sent its nonce: show these digits. */
  digits(digits: string): void;
}

/**
 * Pair this browser as `session` (a pending device token): make device
 * keys, commit, wait for a nonce, reveal, then wait for the approval.
 * Resolves with the account state once the token works fully; the crypto
 * Worker then opens the new device slot.
 */
export async function pairThisDevice(session: Session, steps: NewDeviceSteps, signal: AbortSignal): Promise<AccountState> {
  const id = session.deviceId;
  if (!id) throw new CodedError("not_a_device");
  const crypto = await cryptoWorker();
  await crypto.call("newDevice");
  const commitment = await crypto.call<string>("pairingCommitment");
  const started = await api<{ pairing_id: string }>("POST", devicePath(id, "commit"), { commitment, kind: "browser" }, session.token);
  const qr = await crypto.call<Uint8Array>("pairingQr", [started.pairing_id]);
  steps.started(`${location.origin}/app/#/approve?d=${encodeURIComponent(id)}&p=${b64url(qr)}`);

  const withNonce = await waitFor(id, session.token, (p) => p.state !== "committed", signal);
  const reveal = await crypto.call<{ keys: unknown; r: string }>("pairingReveal");
  await api("POST", devicePath(id, "reveal"), { pairing_id: started.pairing_id, ...reveal }, session.token);
  steps.digits(await crypto.call<string>("pairingDigits", [withNonce.nonce]));

  // Approved once the token is a full one.
  for (;;) {
    if (signal.aborted) throw new CodedError("cancelled");
    try {
      const state = await api<AccountState>("GET", "/e2ee/account", undefined, session.token);
      await crypto.call("openWithDevice", [id, state]);
      return state;
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (code !== "unauthorized") throw e;
    }
    await sleep(POLL_MS);
  }
}

// --- The approving side (an unlocked client) ---

export interface Approving {
  pairing: Pairing;
  digits: string;
  qrChecked: boolean;
  approve(): Promise<void>;
}

/**
 * Approve device `deviceId`: send a nonce, wait for the reveal, check it
 * against the commitment (and the scanned QR payload, if any), and return
 * the digits to compare. `approve()` then seals the ARK to the device and
 * signs its certificate. `found` runs once the server showed a pairing of
 * that device, i.e. it's a sign-in waiting for approval.
 */
export async function approveDevice(deviceId: string, qr: string | null, signal: AbortSignal, found: () => void = () => {}): Promise<Approving> {
  const crypto = await cryptoWorker();
  // The new device may not have committed yet.
  let pairing: Pairing | null = null;
  for (let tries = 0; !pairing; tries++) {
    if (signal.aborted) throw new CodedError("cancelled");
    pairing = await api<Pairing>("GET", devicePath(deviceId, "pairing")).catch((e: { status?: number }) => {
      if (e.status !== 404 || tries > 40) throw e;
      return null;
    });
    if (!pairing) await sleep(POLL_MS);
  }
  if (pairing.device_id !== deviceId) throw new CodedError("pairing_mismatch");
  found();
  if (pairing.state !== "committed") throw new CodedError("pairing_taken");
  const nonce = await crypto.call<string>("nonce");
  await api("POST", devicePath(deviceId, "nonce"), { pairing_id: pairing.pairing_id, nonce });
  const revealed = await waitFor(deviceId, undefined, (p) => p.state === "revealed", signal);
  const scanned = qr ? unb64url(qr) : undefined;
  const digits = await crypto.call<string>("checkPairing", [revealed, nonce, scanned]);
  return {
    pairing: revealed,
    digits,
    qrChecked: scanned !== undefined,
    async approve() {
      const keys = { sig_alg: revealed.sig_alg, sig_pub: revealed.sig_pub, kem_id: revealed.kem_id, kem_pub: revealed.kem_pub };
      const body = await crypto.call<Record<string, unknown>>("approval", [deviceId, revealed.device_name, keys, now()]);
      await api("POST", devicePath(deviceId, "approve"), { pairing_id: revealed.pairing_id, ...body });
    },
  };
}
