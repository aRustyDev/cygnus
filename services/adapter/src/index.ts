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
}

// The container is accessible only through this Durable Object and its binding.
export class PasswordBridge extends DurableObject<Env> {
  private starting?: Promise<void>;

  async fetch(request: Request): Promise<Response> {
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
      container.start({
        image: container.images.base,
        instance: "lite",
        enableInternet: true,
        env: {
          OP_SERVICE_ACCOUNT_TOKEN: this.env.OP_SERVICE_ACCOUNT_TOKEN,
          OP_VAULT_ID: this.env.OP_VAULT_ID,
        },
      });
    }
    await container.setInactivityTimeout(120_000);
    const port = container.getTcpPort(8080);
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        const response = await port.fetch("http://container/health", { signal: AbortSignal.timeout(1000) });
        await response.body?.cancel();
        if (response.ok) return;
      } catch {
        // The container may still be starting.
      }
      await scheduler.wait(200);
    }
    throw new Error("1Password container did not become ready");
  }
}

export default class PasswordAdapter extends WorkerEntrypoint<Env> {
  private async call<T>(method: string, data: unknown): Promise<T> {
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

  readVersion(input: { itemId: string }): Promise<{ data: SecretData }> {
    return this.call("read", input);
  }
}
