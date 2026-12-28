// The server's JSON API (docs/API.md), with a bearer token. The app never
// uses the session cookie of the server-rendered pages.
import { CodedError } from "./rpc";

export class ApiError extends CodedError {
  constructor(public status: number, code: string, message: string, public details?: unknown) {
    super(code, message);
  }
}

/** Who's signed in in this tab. Kept in memory only (a remembered
 * browser's device token is stored encrypted by the crypto Worker). */
export interface Session {
  token: string;
  userId: string;
  username: string;
  /** Set when the token is a device token. */
  deviceId?: string;
}

let session: Session | null = null;
let unauthorized: ((code: string) => void) | null = null;

/** Called when the server answers 401 to this tab's own token: the
 * sign-in is over (lib/session.ts drops the keys). */
export function whenUnauthorized(f: (code: string) => void): void {
  unauthorized = f;
}

export function current(): Session | null {
  return session;
}

export function setSession(s: Session | null): void {
  session = s;
}

export interface Extra {
  /** More request headers (`If-Match`, `Content-Digest`). */
  headers?: Record<string, string>;
  /** A raw body instead of JSON (upload chunks). */
  raw?: BodyInit;
}

export async function api<T = unknown>(
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
  path: string,
  body?: unknown,
  token: string | null | undefined = session?.token,
  extra: Extra = {},
): Promise<T> {
  const headers: Record<string, string> = { ...extra.headers };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      headers,
      body: extra.raw ?? (body === undefined ? undefined : JSON.stringify(body)),
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "offline", "Can't reach the server. Check your connection and try again.");
  }
  const text = await res.text();
  let json: unknown = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    // Not JSON: handled below.
  }
  if (!res.ok) {
    const err = (json as { error?: { code?: string; message?: string; details?: unknown } } | null)?.error;
    const code = err?.code ?? "http_" + res.status;
    if (res.status === 401 && token && token === session?.token) unauthorized?.(code);
    throw new ApiError(res.status, code, err?.message ?? `The server answered ${res.status}.`, err?.details);
  }
  return json as T;
}

export interface LoginAnswer {
  token: string;
  setup_complete: boolean;
  user: { id: string; username: string; email: string; role: string };
  device?: { id: string; name: string; state: string };
}

export interface Bundle {
  key_version: number;
  sig_pub: string;
  kem_pub: string;
}

export interface Slot {
  slot_id: string;
  kind: number;
  recipient_id: string | null;
  created_at?: string;
}

export interface AccountState {
  user_id: string;
  login: "client" | "server";
  kdf: { kdf_version: number; salt: string };
  ark_version: number;
  key_version: number;
  bundles: Bundle[];
  slots: Slot[];
  devices: { device_id: string; kind: string; cert_name: string; created_at: string }[];
  recovery_key: { recovery_id: string; created_at: string; last_used_at: string | null } | null;
  no_recovery_at: string | null;
  recovery_needed: boolean;
  has_recovery_path: boolean;
}

export interface Device {
  id: string;
  name: string;
  state: "active" | "pending";
  created_via: string;
  created_at: string;
  last_used_at: string | null;
  current: boolean;
}

export const SLOT_DEVICE = 1;
export const SLOT_PASSWORD = 2;
export const SLOT_RECOVERY = 3;

/** Unix seconds, for signed records. */
export function now(): number {
  return Math.floor(Date.now() / 1000);
}
