// The page's side of the Workers (e2ee.md §12.2.1): the crypto Worker holds
// the keys and never hands them out; an Argon2id Worker runs one password
// derivation and is terminated, so its 64 MiB are given back.
import { startWorker, wasmModule, type WorkerScript } from "./loader";
import { CodedError, type Answer, type WorkerEvent } from "./rpc";

type Listener = (detail: unknown) => void;

export class WorkerClient {
  #worker: Worker;
  #next = 1;
  #pending = new Map<number, { resolve(v: unknown): void; reject(e: unknown): void }>();
  #listeners = new Map<string, Set<Listener>>();

  constructor(worker: Worker) {
    this.#worker = worker;
    worker.addEventListener("message", (e: MessageEvent) => {
      const data = e.data as Answer | WorkerEvent;
      if ("event" in data) {
        if (data.event === "csp_violation") console.error("Content-Security-Policy violation in a Worker:", data.detail);
        for (const l of this.#listeners.get(data.event) ?? []) l(data.detail);
        return;
      }
      const p = this.#pending.get(data.id);
      if (!p) return;
      this.#pending.delete(data.id);
      if (data.ok) p.resolve(data.value);
      else p.reject(new CodedError(data.error));
    });
    worker.addEventListener("error", (e) => {
      console.error("Worker failed:", e.message);
      this.#fail(new CodedError("worker_failed"));
    });
  }

  call<T>(op: string, args: unknown[] = [], transfer: Transferable[] = []): Promise<T> {
    const id = this.#next++;
    return new Promise<T>((resolve, reject) => {
      this.#pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.#worker.postMessage({ id, op, args }, transfer);
    });
  }

  on(event: string, listener: Listener): () => void {
    let set = this.#listeners.get(event);
    if (!set) this.#listeners.set(event, (set = new Set()));
    set.add(listener);
    return () => set.delete(listener);
  }

  terminate(): void {
    this.#worker.terminate();
    this.#fail(new CodedError("worker_stopped"));
  }

  #fail(e: CodedError): void {
    for (const p of this.#pending.values()) p.reject(e);
    this.#pending.clear();
  }
}

async function started(script: WorkerScript): Promise<WorkerClient> {
  const [worker, module] = await Promise.all([startWorker(script), wasmModule("crypto.wasm")]);
  const client = new WorkerClient(worker);
  await client.call("init", [module]);
  return client;
}

let crypto: Promise<WorkerClient> | null = null;

/** The crypto Worker, started on first use. */
export function cryptoWorker(): Promise<WorkerClient> {
  if (!crypto) {
    crypto = started("crypto-worker.js");
    crypto.catch(() => (crypto = null));
  }
  return crypto;
}

/** Stop the crypto Worker: every key in it is gone. */
export async function stopCryptoWorker(): Promise<void> {
  const c = crypto;
  crypto = null;
  if (c) (await c.catch(() => null))?.terminate();
}

/**
 * Run KDF `version` over `password` and `salt` in a fresh Argon2id Worker.
 * Returns the auth key (sent to the server). The password-slot key goes
 * straight to the crypto Worker over a MessageChannel and never reaches
 * the page; the crypto Worker files it under the returned handle.
 */
export async function derivePassword(
  version: number,
  password: string,
  salt: Uint8Array,
): Promise<{ authKey: Uint8Array; slotKey: number }> {
  const [argon2, keys] = await Promise.all([started("argon2-worker.js"), cryptoWorker()]);
  const channel = new MessageChannel();
  try {
    const slotKey = keys.call<number>("receiveSlotKey", [], [channel.port1]);
    const authKey = await argon2.call<Uint8Array>("derive", [version, password, salt], [channel.port2]);
    return { authKey, slotKey: await slotKey };
  } finally {
    argon2.terminate();
  }
}
