import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

export type SecretData = Record<string, unknown>;

export interface StagedVersion {
  operationId: string;
  path: string;
  version: number;
  data: SecretData;
}

interface Env {
  BRIDGE: DurableObjectNamespace<PasswordBridge>;
  OP_SERVICE_ACCOUNT_TOKEN: string;
  OP_VAULT_ID: string;
  // An explicitly provisioned retired/quarantined bridge may observe items,
  // but must never forward another write. Any nonempty value enables it.
  OP_BRIDGE_READ_ONLY?: string;
}
type BridgeStartupOptions = { enableInternet: true; env: Record<string, string>; image?: string; instance?: "lite" };

function capacityUnavailable(cause: unknown): boolean {
  return cause instanceof Error && cause.message.includes("There is no container instance that can be provided to this Durable Object, try again later");
}

// Kept at module scope: startup options contain the service-account secret and
// must never be exposed as a Durable Object RPC method.
function containerOptions(container: Container, env: Env, durable: boolean): BridgeStartupOptions {
  const options: BridgeStartupOptions = {
    enableInternet: true,
    env: { OP_SERVICE_ACCOUNT_TOKEN: env.OP_SERVICE_ACCOUNT_TOKEN, OP_VAULT_ID: env.OP_VAULT_ID },
  };
  if (durable) {
    const image = container.images.base;
    if (!image) throw new Error("1Password container image is unavailable");
    options.image = image;
    options.instance = "lite";
  }
  return options;
}

// The container is accessible only through this Durable Object and its binding.
export class PasswordBridge extends DurableObject<Env> {
  private starting?: Promise<void>;
  #durable: boolean;

  constructor(ctx: DurableObjectState, env: Env, durable = false) {
    super(ctx, env);
    this.#durable = durable;
  }

  async fetch(request: Request): Promise<Response> {
    if (this.env.OP_BRIDGE_READ_ONLY) {
      const url = new URL(request.url);
      const readOnly = url.search === "" && (
        (request.method === "GET" && url.pathname === "/health") ||
        (request.method === "POST" && ["/find", "/find-after-local-stage", "/read", "/read-staged"].includes(url.pathname))
      );
      // Deny before starting the container or forwarding a request. In
      // particular, callers holding the raw DO binding cannot stage directly.
      if (!readOnly) return new Response("bridge writes unavailable", { status: 503, headers: { "Cache-Control": "no-store" } });
    }
    this.starting ??= this.start().finally(() => { this.starting = undefined; });
    await this.starting;
    const container = this.ctx.container;
    if (!container) throw new Error("1Password container is unavailable");
    const url = new URL(request.url);
    url.protocol = "http:";
    url.host = "container";
    const forwarded = new Request(url, request);
    forwarded.headers.delete("host");
    return container.getTcpPort(8080).fetch(forwarded);
  }

  private async start(): Promise<void> {
    const container = this.ctx.container;
    if (!container) throw new Error("1Password container is unavailable");
    if (!container.running) {
      if (!this.env.OP_SERVICE_ACCOUNT_TOKEN || !this.env.OP_VAULT_ID) {
        throw new Error("1Password adapter is not configured");
      }
      container.start(containerOptions(container, this.env, this.#durable));
    }
    await container.setInactivityTimeout(120_000);
    const port = container.getTcpPort(8080);
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        const response = await port.fetch("http://container/health", { signal: AbortSignal.timeout(1000) });
        await response.body?.cancel();
        if (response.ok) return;
      } catch (cause) {
        // Let the caller retry this known pre-dispatch capacity failure; do not
        // hide it among ordinary health checks while the container starts.
        if (capacityUnavailable(cause)) throw cause;
        // The container may still be starting.
      }
      await scheduler.wait(200);
    }
    throw new Error("1Password container did not become ready");
  }
}

// This is a separate DO class and Container application. Never run both
// bridges as writers for the same vault during an uncoordinated cutover.
export class DurablePasswordBridge extends PasswordBridge {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env, true);
  }
}

export default class PasswordAdapter extends WorkerEntrypoint<Env> {
  // This request contains no secret and is never forwarded to a mutating
  // endpoint. Retry only the platform's explicit pre-dispatch capacity error.
  async ensureReady(): Promise<void> {
    const delays = [250, 500, 1000, 2000, 4000, 4000];
    for (let attempt = 0; ; attempt++) {
      try {
        // Obtain a fresh stub after each failed call: a Durable Object stub can
        // become unusable when its previous request throws.
        const response = await this.env.BRIDGE.getByName("vault").fetch("http://container/health");
        await response.body?.cancel();
        if (!response.ok) throw new Error("1Password bridge readiness failed");
        return;
      } catch (cause) {
        if (!capacityUnavailable(cause) || attempt >= delays.length) {
          throw new Error("1Password bridge readiness unavailable");
        }
        await scheduler.wait(delays[attempt]);
      }
    }
  }

  private async call<T>(method: string, data: unknown): Promise<T> {
    // Keep capacity retries separate from the secret-bearing request. If that
    // POST fails, its outcome is uncertain and must not be repeated here.
    await this.ensureReady();
    const response = await this.env.BRIDGE.getByName("vault").fetch("http://container/" + method, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(data),
    });
    if (!response.ok) {
      const body: { error?: string } = await response.json<{ error?: string }>().catch(() => ({}));
      throw new Error(body.error || "1Password adapter request failed");
    }
    return response.json<T>();
  }

  stageVersion(input: StagedVersion): Promise<{ itemId: string }> {
    return this.call("stage", input);
  }

  findStagedVersion(input: { operationId: string }): Promise<{ itemId: string } | null> {
    return this.call("find", input);
  }

  // Orders only against stage calls already received by the current container.
  // It is observation, never proof of remote request absence or quiescence.
  findAfterLocalStage(input: { operationId: string }): Promise<{ itemId: string } | null> {
    return this.call("find-after-local-stage", input);
  }

  readVersion(input: { itemId: string }): Promise<{ data: SecretData }> {
    return this.call("read", input);
  }
}

/** Read-only v2 binding: no public create or mutation RPCs. */
export class PasswordReadAdapter extends WorkerEntrypoint<Env> {
  #adapter() { return new PasswordAdapter(this.ctx, this.env); }
  ensureReady() { return this.#adapter().ensureReady(); }
  findStagedVersion(input: {operationId:string}) { return this.#adapter().findStagedVersion(input); }
  findAfterLocalStage(input: {operationId:string}) { return this.#adapter().findAfterLocalStage(input); }
  readVersion(input: {itemId:string}) { return this.#adapter().readVersion(input); }
}
