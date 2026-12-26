// Calls between the page and its Workers. A call is `{id, op, args}`; the
// answer `{id, ok: true, value}` or `{id, ok: false, error}`, where `error`
// is a short code (the crate's codes, or the app's own like `locked`).
// Messages without an `id` are events from the Worker (`{event, ...}`).
// Shared by the page and the Workers, so only types both have.

export interface Call {
  id: number;
  op: string;
  args: unknown[];
}

export type Answer =
  | { id: number; ok: true; value: unknown }
  | { id: number; ok: false; error: string };

export interface WorkerEvent {
  event: string;
  detail?: unknown;
}

/** An error with a code the UI can match on. */
export class CodedError extends Error {
  constructor(public code: string, message?: string) {
    super(message ?? code);
  }
}

/** The code of anything thrown: our codes, the crate's (`JsError`
 * messages), or `internal`. */
export function codeOf(e: unknown): string {
  if (e instanceof CodedError) return e.code;
  // The crate's errors are its code, sometimes with `: <field>` after it.
  const m = e instanceof Error ? /^([a-z0-9_]{2,40})(?::|$)/.exec(e.message) : null;
  if (m) return m[1];
  return "internal";
}

interface Port {
  postMessage(message: unknown, transfer: Transferable[]): void;
  addEventListener(type: "message", listener: (e: MessageEvent) => void): void;
}

/** Worker side: answer calls with `handlers`. Ports sent with a call come
 * after its arguments. */
export function serve(scope: Port, handlers: Record<string, (...args: never[]) => unknown>): void {
  scope.addEventListener("message", async (e: MessageEvent) => {
    const call = e.data as Call;
    if (typeof call?.id !== "number") return;
    const handler = handlers[call.op] as ((...args: unknown[]) => unknown) | undefined;
    try {
      if (!handler) throw new CodedError("unknown_op");
      const value = await handler(...call.args, ...e.ports);
      scope.postMessage({ id: call.id, ok: true, value } satisfies Answer, []);
    } catch (err) {
      scope.postMessage({ id: call.id, ok: false, error: codeOf(err) } satisfies Answer, []);
    }
  });
}

/** Worker side: tell the page something happened. */
export function emit(scope: Port, event: string, detail?: unknown): void {
  scope.postMessage({ event, detail } satisfies WorkerEvent, []);
}

/** Worker side: pass CSP and Trusted Types violations on to the page,
 * which logs them (and the browser tests fail on them). */
export function reportViolations(scope: Port & { addEventListener(type: string, l: (e: Event) => void): void }): void {
  scope.addEventListener("securitypolicyviolation", (e: Event) => {
    const v = e as Event & { violatedDirective?: string; blockedURI?: string };
    emit(scope, "csp_violation", `${v.violatedDirective} ${v.blockedURI || "inline"}`);
  });
}
