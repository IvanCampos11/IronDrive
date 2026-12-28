// Signing in and unlocking (e2ee.md §11.3, §12.2.3).
//
// Session (the default): the keys live only in the crypto Worker; a reload
// or closing the tab forgets them, and so does Lock or 30 minutes idle.
// Remember this browser: the browser becomes a device; its seeds and device
// token are stored encrypted (src/workers/remembered.ts) and open the
// device slot on the next load. Anyone who can read the browser's files on
// disk can do the same (see remembered.ts), so it's never offered on a
// shared computer.
import { api, current, now, setSession, SLOT_PASSWORD, whenUnauthorized, type AccountState, type LoginAnswer, type Session } from "./api";
import { b64, random, unb64, wipe } from "./bytes";
import { cryptoWorker, derivePassword, stopCryptoWorker } from "./client";
import { CodedError } from "./rpc";

export const IDLE_LOCK_MS = 30 * 60 * 1000;

interface Summary {
  user_id: string;
  sig_pub: string;
}

export interface Remembered {
  deviceId: string;
  userId: string;
  username: string;
  name: string;
  sigPub: string;
}

let unlocked = false;
let remembered: Remembered | null = null;

export function isUnlocked(): boolean {
  return unlocked;
}

export function rememberedDevice(): Remembered | null {
  return remembered;
}

/** "Firefox on Linux": how this browser shows up in the device list. */
export function browserName(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua)
    ? "Edge"
    : /Firefox\//.test(ua)
      ? "Firefox"
      : /Chrome\//.test(ua)
        ? "Chrome"
        : /Safari\//.test(ua)
          ? "Safari"
          : "Browser";
  const os = /Android/.test(ua)
    ? "Android"
    : /iPhone|iPad/.test(ua)
      ? "iOS"
      : /Mac OS X/.test(ua)
        ? "macOS"
        : /Windows/.test(ua)
          ? "Windows"
          : /Linux/.test(ua)
            ? "Linux"
            : "";
  return os ? `${browser} on ${os}` : browser;
}

export function account(): Promise<AccountState> {
  return api<AccountState>("GET", "/e2ee/account");
}

function start(login: LoginAnswer): Session {
  const s: Session = { token: login.token, userId: login.user.id, username: login.user.username, deviceId: login.device?.id };
  setSession(s);
  return s;
}

/**
 * Sign in to an E2EE account and open it with the password.
 *
 * With `encryptionPassword`, the account is in two-password mode: the login
 * password is sent as usual and only the encryption password goes through
 * the KDF. Otherwise the login password goes through the KDF and only the
 * auth key is sent; the password itself never leaves the browser.
 */
export async function signIn(opts: {
  username: string;
  password: string;
  encryptionPassword?: string;
  remember: boolean;
}): Promise<"unlocked" | "pairing"> {
  await lock();
  const deviceName = opts.remember ? browserName() : undefined;
  // What proves the password to the server: the auth key, or for
  // two-password accounts the login password itself.
  let credential: Record<string, string>;
  let slotKey: number | null = null;
  if (opts.encryptionPassword === undefined) {
    const pre = await api<{ kdf_version: number; salt: string }>("POST", "/auth/prelogin", { username: opts.username }, null);
    const derived = await derivePassword(pre.kdf_version, opts.password, unb64(pre.salt));
    slotKey = derived.slotKey;
    credential = { auth_key: b64(derived.authKey) };
    wipe(derived.authKey);
  } else {
    credential = { password: opts.password };
  }
  const login = await api<LoginAnswer>("POST", "/auth/login", { username: opts.username, ...credential, device_name: deviceName }, null);
  start(login);
  try {
    const state = await account();
    if (!state.slots.some((x) => x.kind === SLOT_PASSWORD)) {
      // The password doesn't open files here: sign in again as a pending
      // device, to be approved from another device (§11.2).
      await api("POST", "/auth/logout").catch(() => {});
      const pending = await api<LoginAnswer>(
        "POST",
        "/auth/login",
        { username: opts.username, ...credential, device_name: browserName(), pending: true },
        null,
      );
      start(pending);
      pairingRemembers = opts.remember;
      return "pairing";
    }
    if (opts.encryptionPassword !== undefined) {
      slotKey = (await derivePassword(state.kdf.kdf_version, opts.encryptionPassword, unb64(state.kdf.salt))).slotKey;
    }
    const crypto = await cryptoWorker();
    await crypto.call<Summary>("openWithPassword", [slotKey, state]);
    unlocked = true;
    if (opts.remember) await rememberThisBrowser(state.user_id);
    return "unlocked";
  } catch (e) {
    // Don't leave a half-signed-in device behind.
    await api("POST", "/auth/logout").catch(() => {});
    setSession(null);
    await lock();
    throw e;
  }
}

/** Whether the pending sign-in in this tab should be remembered once it's
 * approved. */
export let pairingRemembers = false;

/** After pairing: the device slot is open in the crypto Worker. */
export async function finishPairing(state: AccountState): Promise<void> {
  const s = current();
  if (!s?.deviceId) throw new CodedError("signed_out");
  unlocked = true;
  if (pairingRemembers) {
    await keepDevice({ deviceId: s.deviceId, userId: state.user_id, username: s.username, name: browserName() }, s.token);
  } else {
    // Not remembered: this device goes again when the tab does.
    const token = s.token;
    window.addEventListener("pagehide", () => {
      void fetch("/api/v1/auth/logout", { method: "POST", keepalive: true, headers: { authorization: `Bearer ${token}` } });
    });
  }
}

/** The body that confirms removing another device (`reauth_required`):
 * the auth key for client-login accounts, the login password otherwise. */
export async function reauthBody(password: string): Promise<{ password: string }> {
  const state = await account();
  if (state.login !== "client") return { password };
  const d = await derivePassword(state.kdf.kdf_version, password, unb64(state.kdf.salt));
  try {
    await (await cryptoWorker()).call("dropSlotKey", [d.slotKey]);
    return { password: b64(d.authKey) };
  } finally {
    wipe(d.authKey);
  }
}

/** Signing in with the recovery key (§11.1): open the account with it. */
export async function openWithRecoveryKey(username: string, typed: string): Promise<{ challengeId: string; login: string; userId: string }> {
  await lock();
  const crypto = await cryptoWorker();
  const start = await api<{ challenge_id: string; challenge: string; user_id: string; recovery_id: string; salt: string }>(
    "POST",
    "/e2ee/recover/start",
    { username },
    null,
  );
  await crypto.call("startRecovery", [typed, start]);
  const signature = await crypto.call<string>("signRecoveryChallenge", [start.challenge]);
  const opened = await api<{ login: string; user_id: string }>("POST", "/e2ee/recover/open", { challenge_id: start.challenge_id, signature }, null);
  await crypto.call("openWithRecovery", [opened]);
  return { challengeId: start.challenge_id, login: opened.login, userId: opened.user_id };
}

/** Finish a recovery: a new password (and its slot) replaces the old one,
 * and every session and device is signed out. */
export async function finishRecovery(challengeId: string, login: string, newPassword: string, newLoginPassword?: string): Promise<void> {
  const crypto = await cryptoWorker();
  const salt = random(16);
  const derived = await derivePassword(1, newPassword, salt);
  const body: Record<string, unknown> = {
    challenge_id: challengeId,
    kdf_salt: b64(salt),
    password_slot: await crypto.call("passwordSlot", [derived.slotKey]),
  };
  if (login === "client") body.auth_key = b64(derived.authKey);
  else if (newLoginPassword) body.new_login_password = newLoginPassword;
  wipe(derived.authKey);
  await api("POST", "/e2ee/recover/finish", body, null);
  await lock();
}

/**
 * Make this browser a device: keys made in the crypto Worker, a slot and a
 * certificate signed by the account key, then the seeds and the device
 * token stored encrypted. Needs the account unlocked and a device token
 * (`login` with a device name, or `POST /devices`).
 */
export async function rememberThisBrowser(userId: string, deviceToken?: string, deviceId?: string): Promise<void> {
  const s = current();
  if (!s) throw new CodedError("signed_out");
  const token = deviceToken ?? s.token;
  const id = deviceId ?? s.deviceId;
  if (!id) throw new CodedError("not_a_device");
  const crypto = await cryptoWorker();
  await crypto.call("newDevice");
  const name = browserName();
  const body = await crypto.call("selfApproval", [id, name, now()]);
  await api("POST", `/devices/${encodeURIComponent(id)}/approve`, body, token);
  await keepDevice({ deviceId: id, userId, username: s.username, name }, token);
}

/**
 * Store this browser's device (already approved, with a slot): its seeds
 * and token, encrypted, and the account key to expect on the next load.
 * From now on the tab uses the device token.
 */
export async function keepDevice(device: Omit<Remembered, "sigPub">, token: string): Promise<void> {
  const crypto = await cryptoWorker();
  const state = await api<AccountState>("GET", "/e2ee/account", undefined, token);
  const sigPub = state.bundles.find((b) => b.key_version === state.key_version)?.sig_pub ?? "";
  const info: Remembered = { ...device, sigPub };
  await crypto.call("remember", [info, token]);
  remembered = info;
  setSession({ token, userId: device.userId, username: device.username, deviceId: device.deviceId });
  // Ask the browser not to clear the device's storage (Safari can after a
  // week without a visit; then the browser needs approving again). Not
  // awaited: some browsers ask the user first.
  void navigator.storage?.persist?.().catch(() => false);
}

/** On load: open a remembered browser's device slot, if there is one. */
export async function unlockRemembered(): Promise<boolean> {
  const crypto = await cryptoWorker();
  const stored = await crypto.call<{ info: Remembered; token: string } | null>("loadRemembered");
  if (!stored) return false;
  remembered = stored.info;
  setSession({ token: stored.token, userId: stored.info.userId, username: stored.info.username, deviceId: stored.info.deviceId });
  const state = await account();
  await crypto.call<Summary>("openWithDevice", [stored.info.deviceId, state, stored.info.sigPub]);
  unlocked = true;
  return true;
}

/** Whether this browser has a stored device, without opening it. */
export async function hasRemembered(): Promise<Remembered | null> {
  const crypto = await cryptoWorker();
  remembered = await crypto.call<Remembered | null>("rememberedInfo");
  return remembered;
}

/** Forget this browser's stored device and sign-in here, without asking
 * the server (the device is already gone there). */
export async function forgetLocally(): Promise<void> {
  const crypto = await cryptoWorker();
  await crypto.call("forgetRemembered").catch(() => {});
  remembered = null;
  setSession(null);
  await lock();
}

const lockHooks: (() => Promise<void> | void)[] = [];

/** Run `f` whenever the app locks: Workers that hold a file's key (uploads,
 * the Service Worker's downloads) stop too. */
export function onLock(f: () => Promise<void> | void): void {
  lockHooks.push(f);
}

/** Forget every key in memory. The sign-in (or the stored device) stays. */
export async function lock(): Promise<void> {
  unlocked = false;
  for (const f of lockHooks) await Promise.resolve(f()).catch(() => {});
  await stopCryptoWorker();
}

/**
 * Sign out. A remembered browser also stops being a device: its token,
 * slot and stored keys go (`409 last_slot` if it's the account's only way
 * left to open files; then nothing changes).
 */
export async function signOut(): Promise<void> {
  if (current()) await api("POST", "/auth/logout");
  if (remembered) {
    const crypto = await cryptoWorker();
    await crypto.call("forgetRemembered");
    remembered = null;
  }
  setSession(null);
  await lock();
}

/** Open the account again after Lock, with the password. */
export async function unlockWithPassword(password: string): Promise<void> {
  const state = await account();
  const { slotKey } = await derivePassword(state.kdf.kdf_version, password, unb64(state.kdf.salt));
  const crypto = await cryptoWorker();
  await crypto.call<Summary>("openWithPassword", [slotKey, state]);
  unlocked = true;
}

let lastInput = Date.now();
let idleCheck: ReturnType<typeof setInterval> | undefined;

/**
 * Lock after `IDLE_LOCK_MS` without input; `onLock` shows the lock screen.
 * Idle time is measured on the wall clock and checked every few seconds,
 * whenever the tab comes back and before any input counts: a timer alone
 * doesn't run while a laptop sleeps, and browsers slow timers down in
 * background tabs, so an unlocked tab could outlive its 30 minutes.
 */
export function watchIdle(onLock: () => void): void {
  const check = () => {
    if (unlocked && Date.now() - lastInput >= IDLE_LOCK_MS) void lock().then(onLock);
  };
  const input = () => {
    check();
    lastInput = Date.now();
  };
  for (const type of ["pointerdown", "keydown", "wheel", "touchstart"]) {
    window.addEventListener(type, input, { passive: true, capture: true });
  }
  document.addEventListener("visibilitychange", check);
  window.addEventListener("focus", check);
  window.addEventListener("pageshow", check);
  clearInterval(idleCheck);
  idleCheck = setInterval(check, 10_000);
}

/**
 * When the server ends this tab's sign-in while it's unlocked (signed out
 * from elsewhere, this browser removed as a device, a recovery), the keys
 * go at once instead of at the idle lock; then `onSignedOut` shows the
 * sign-in page with a notice. A removed remembered browser forgets its
 * stored device too.
 */
export function watchSignOut(onSignedOut: (notice: string) => void): void {
  whenUnauthorized((code) => {
    if (!unlocked) return;
    unlocked = false;
    void (async () => {
      if (remembered && code === "token_revoked") {
        await forgetLocally();
      } else {
        setSession(null);
        await lock();
      }
      onSignedOut(code === "token_revoked" ? "token_revoked" : "signed_out");
    })();
  });
}

/** After setup in this tab: the keys are already open. */
export function markUnlocked(): void {
  unlocked = true;
}
