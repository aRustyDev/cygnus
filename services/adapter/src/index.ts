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
  GENERATION_STAGE_ENABLED?: string;
  GENERATION_COMPLETION_ENABLED?: string;
  GENERATION_BRIDGE_RECEIPT_PRIVATE_KEY?: string;
  GENERATION_COMPLETION?: { complete(input: { proof:GenerationStageProof;itemId:string;signature:string }):Promise<GenerationCompletionReceipt> };
  GENERATION_AUTHORITY_ID?: string;
  GENERATION?: string;
  GENERATION_PAYLOAD_KEY?: string;
  GENERATION_CONTAINER_KEY?: string;
  GENERATION_AUTHORITY?: { claim(proof: GenerationStageProof): Promise<{ claimed: boolean; dispatchAuthorized: boolean; bridgeReceiptPublicKey?:string }> };
}
type BridgeStartupOptions = { enableInternet: true; env: Record<string, string>; image?: string; instance?: "lite" };

function capacityUnavailable(cause: unknown): boolean {
  return cause instanceof Error && cause.message.includes("There is no container instance that can be provided to this Durable Object, try again later");
}

// Kept at module scope: startup options contain the service-account secret and
// must never be exposed as a Durable Object RPC method.
function containerOptions(container: Container, env: Env, durable: boolean, generationProtected = false): BridgeStartupOptions {
  const options: BridgeStartupOptions = {
    enableInternet: true,
    env: { OP_SERVICE_ACCOUNT_TOKEN: env.OP_SERVICE_ACCOUNT_TOKEN, OP_VAULT_ID: env.OP_VAULT_ID },
  };
  if (generationProtected) {
    const key = env.GENERATION_CONTAINER_KEY;
    if (!key || !/^[A-Za-z0-9+/]{43}=$/.test(key) || btoa(atob(key)) !== key || atob(key).length !== 32 || key === env.GENERATION_PAYLOAD_KEY) throw new Error("generation container key unavailable");
    options.env.OP_GENERATION_PROTECTED = "true";
    options.env.OP_GENERATION_CONTAINER_KEY = key;
  }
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
  #generationProtected: boolean;

  constructor(ctx: DurableObjectState, env: Env, durable = false, generationProtected = false) {
    super(ctx, env);
    this.#durable = durable;
    this.#generationProtected = generationProtected;
  }

  // This DO RPC is distinct from the container's HTTP health response. It
  // checks the local stop both before and after the asynchronous health call.
  // It is a readiness observation, not a fence on later provider requests.
  async writeReadiness(): Promise<{writable:true}> {
    if (this.env.OP_BRIDGE_READ_ONLY) throw new Error("bridge writes unavailable");
    const response = await this.fetch(new Request("http://container/health"));
    const healthy = response.ok;
    await response.body?.cancel();
    if (!healthy || this.env.OP_BRIDGE_READ_ONLY) throw new Error("bridge writes unavailable");
    return {writable:true};
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (this.env.OP_BRIDGE_READ_ONLY) {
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
      container.start(containerOptions(container, this.env, this.#durable, this.#generationProtected));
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

// A new namespace and a dedicated provider vault are required for this class.
// The authority pins the actual DO ID and runtime vault ID. Neither this class
// nor a successful claim proves older provider requests have drained.
type GenerationStageProof = {
  authorityId: string; generation: number; bridgeObjectId: string; vaultObjectId: string; vaultId: string;
  operationId: string; path: string; version: number; commitment: string;
  admission: { id: string; kind: string; epoch: number }; signature: string;
};
type GenerationCompletionReceipt = {authorityId:string;sourceRoot:string;generation:number;bridgeObjectId:string;vaultObjectId:string;vaultId:string;operationId:string;path:string;version:number;itemId:string;commitment:string;admission:{id:string;kind:'vault-v2-mutation';epoch:number};sequence:number;head:string;signature:string;publicationAuthorized:false};
const observationFields=(p:GenerationStageProof,itemId:string)=>['cygnus.generation.stage-observation.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,p.commitment,p.admission.id,p.admission.kind,p.admission.epoch,p.signature,itemId];
async function bridgeReceiptKey(privateText:string, publicText:string):Promise<CryptoKey> {
  const decode=(x:string)=>{if(typeof x!=='string'||!x||x.length>2048)throw Error('invalid bridge key');const b=atob(x);if(btoa(b)!==x)throw Error('invalid bridge key');return Uint8Array.from(b,c=>c.charCodeAt(0));};
  const priv=await crypto.subtle.importKey('pkcs8',decode(privateText),{name:'ECDSA',namedCurve:'P-256'},true,['sign']),pub=await crypto.subtle.importKey('spki',decode(publicText),{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
  const [a,b]=await Promise.all([crypto.subtle.exportKey('jwk',priv),crypto.subtle.exportKey('jwk',pub)]);if(!a.x||!a.y||a.x!==b.x||a.y!==b.y)throw Error('bridge key differs');return priv;
}
const generationEncoder = new TextEncoder();
const unavailable = () => new Response("bridge stage unavailable", { status: 503, headers: { "Cache-Control": "no-store" } });
async function readBoundedJson(request: Request | Response, limit = 1_048_576): Promise<unknown> {
  if (!request.body) throw new Error("body unavailable");
  const reader = request.body.getReader(), chunks: Uint8Array[] = []; let length = 0;
  try { for (;;) { const { done, value } = await reader.read(); if (done) break; length += value.byteLength; if (length > limit) { await reader.cancel(); throw new Error("body too large"); } chunks.push(value); } }
  finally { reader.releaseLock(); }
  const bytes = new Uint8Array(length); let offset = 0; for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}
function exactKeys(value: unknown, keys: string[]): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}
async function payloadMatches(keyText: string, proof: GenerationStageProof, data: Record<string, unknown>): Promise<boolean> {
  try {
    if (!/^[A-Za-z0-9+/]{43}=$/.test(keyText) || btoa(atob(keyText)) !== keyText || atob(keyText).length !== 32 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof.commitment)) return false;
    const key = await crypto.subtle.importKey("raw", Uint8Array.from(atob(keyText), c => c.charCodeAt(0)), {name:"HMAC",hash:"SHA-256"}, false, ["verify"]);
    const tag = Uint8Array.from(proof.commitment.slice(15).match(/../g)!, x => parseInt(x, 16));
    const payload = JSON.stringify(["cygnus.generation.payload.v1", proof.authorityId, proof.generation, proof.bridgeObjectId, proof.vaultObjectId, proof.vaultId, proof.operationId, proof.path, proof.version, JSON.stringify(data)]);
    return crypto.subtle.verify("HMAC", key, tag, generationEncoder.encode(payload));
  } catch { return false; }
}
/** Protected raw Durable Object boundary. Disabled until bound to a real authority. */
export class GenerationPasswordBridge extends PasswordBridge {
  constructor(ctx: DurableObjectState, env: Env) { super(ctx, env, false, true); }
  // This bridge accepts only the separate generation-stage contract; its
  // healthy container must never authorize the legacy issuer's /stage call.
  override async writeReadiness(): Promise<{writable:true}> { throw new Error("legacy stage unavailable"); }
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    // Read routes need an action-bound authorization protocol before exposure
    // to holders of this raw namespace. Only health is currently observable.
    const observe = url.search === "" && request.method === "GET" && url.pathname === "/health";
    if (observe) return super.fetch(request);
    if (request.method !== "POST" || url.pathname !== "/stage-generation-completed" || url.search !== "" || this.env.OP_BRIDGE_READ_ONLY || this.env.GENERATION_STAGE_ENABLED !== "true" || this.env.GENERATION_COMPLETION_ENABLED !== "true") return unavailable();
    try {
      const parsed = await readBoundedJson(request);
      if (!exactKeys(parsed, ["proof", "data"]) || !exactKeys(parsed.proof, ["authorityId", "generation", "bridgeObjectId", "vaultObjectId", "vaultId", "operationId", "path", "version", "commitment", "admission", "signature"]) || !exactKeys(parsed.proof.admission, ["id", "kind", "epoch"]) || !parsed.data || typeof parsed.data !== "object" || Array.isArray(parsed.data)) return unavailable();
      const proof = parsed.proof as unknown as GenerationStageProof, data = parsed.data as Record<string, unknown>;
      const generation = Number(this.env.GENERATION);
      if (!this.env.GENERATION_AUTHORITY || !this.env.GENERATION_COMPLETION || !this.env.GENERATION_BRIDGE_RECEIPT_PRIVATE_KEY || !this.env.GENERATION_PAYLOAD_KEY || !this.env.GENERATION_CONTAINER_KEY || !/^[A-Za-z0-9+/]{43}=$/.test(this.env.GENERATION_CONTAINER_KEY) || btoa(atob(this.env.GENERATION_CONTAINER_KEY)) !== this.env.GENERATION_CONTAINER_KEY || this.env.GENERATION_CONTAINER_KEY === this.env.GENERATION_PAYLOAD_KEY || proof.authorityId !== this.env.GENERATION_AUTHORITY_ID ||
          !Number.isSafeInteger(generation) || generation < 1 || String(generation) !== this.env.GENERATION || proof.generation !== generation ||
          proof.bridgeObjectId !== this.ctx.id.toString() || !/^[0-9a-f]{64}$/.test(proof.vaultObjectId) || proof.vaultId !== this.env.OP_VAULT_ID || !/^[a-z0-9]{26}$/.test(proof.vaultId) ||
          !/^[A-Za-z0-9-]{1,128}$/.test(proof.operationId) || typeof proof.path !== "string" || !proof.path || proof.path.length > 512 ||
          !Number.isSafeInteger(proof.version) || proof.version < 1 || typeof proof.admission.id !== "string" || !proof.admission.id || proof.admission.id.length > 512 ||
          proof.admission.kind !== "vault-v2-mutation" || !Number.isSafeInteger(proof.admission.epoch) || proof.admission.epoch < 1 ||
          !/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(proof.signature) || !await payloadMatches(this.env.GENERATION_PAYLOAD_KEY, proof, data)) return unavailable();
      // Known pre-dispatch capacity failures must not consume the one-shot claim.
      const health = await super.fetch(new Request("http://container/health"));
      await health.body?.cancel(); if (!health.ok) return unavailable();
      // A lost claim acknowledgement is uncertain. Never read back and dispatch
      // again; the authority retains and quarantines this one-shot outcome.
      const grant = await this.env.GENERATION_AUTHORITY.claim(proof);
      if (!grant || grant.claimed !== true || grant.dispatchAuthorized !== true) return unavailable();
      if(!grant.bridgeReceiptPublicKey||!this.env.GENERATION_BRIDGE_RECEIPT_PRIVATE_KEY||!this.env.GENERATION_COMPLETION)return unavailable();
      const completionKey=await bridgeReceiptKey(this.env.GENERATION_BRIDGE_RECEIPT_PRIVATE_KEY,grant.bridgeReceiptPublicKey);
      // The container compares expectedVaultId with its own startup environment
      // before any SDK access, including when a stale container remains alive.
      const headers={"content-type":"application/json", "x-cygnus-container-key":this.env.GENERATION_CONTAINER_KEY};
      const staged=await super.fetch(new Request("http://container/stage-bound", {method:"POST",headers,
        body:JSON.stringify({expectedVaultId:proof.vaultId,operationId:proof.operationId,path:proof.path,version:proof.version,data})}));
      if(!staged.ok) {await staged.body?.cancel();return unavailable();}
      const receipt=await readBoundedJson(staged,4096);
      if(!exactKeys(receipt,["itemId"]) || typeof receipt.itemId!=="string" || !receipt.itemId || receipt.itemId.length>512)return unavailable();
      // This readback is scoped to the exact just-claimed action. It cannot be
      // invoked as a public read, retried after ambiguity, or authorize release.
      const readback=await super.fetch(new Request("http://container/read-staged-bound", {method:"POST",headers,
        body:JSON.stringify({expectedVaultId:proof.vaultId,itemId:receipt.itemId})}));
      if(!readback.ok) {await readback.body?.cancel();return unavailable();}
      const found=await readBoundedJson(readback);
      if(!exactKeys(found,["operationId","path","version","data"]) || found.operationId!==proof.operationId || found.path!==proof.path || found.version!==proof.version ||
         !found.data || typeof found.data!=="object" || Array.isArray(found.data) || JSON.stringify(found.data)!==JSON.stringify(data) || !await payloadMatches(this.env.GENERATION_PAYLOAD_KEY,proof,found.data as Record<string,unknown>)) return unavailable();
      const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},completionKey,generationEncoder.encode(JSON.stringify(observationFields(proof,receipt.itemId))));
      const signature='ecdsa-p256-sha256:'+Array.from(new Uint8Array(sig),v=>v.toString(16).padStart(2,'0')).join('');
      const completion=await this.env.GENERATION_COMPLETION.complete({proof,itemId:receipt.itemId,signature});
      if(!completion || completion.publicationAuthorized!==false || completion.authorityId!==proof.authorityId || completion.generation!==proof.generation || completion.bridgeObjectId!==proof.bridgeObjectId || completion.vaultObjectId!==proof.vaultObjectId || completion.vaultId!==proof.vaultId || !completion.admission || completion.admission.id!==proof.admission.id || completion.admission.kind!==proof.admission.kind || completion.admission.epoch!==proof.admission.epoch || completion.operationId!==proof.operationId || completion.path!==proof.path || completion.version!==proof.version || completion.commitment!==proof.commitment || completion.itemId!==receipt.itemId || !Number.isSafeInteger(completion.sequence) || completion.sequence<1 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(completion.head) || !/^sha256:[0-9a-f]{64}$/.test(completion.sourceRoot) || !/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(completion.signature))return unavailable();
      return Response.json({itemId:receipt.itemId,completion},{headers:{"Cache-Control":"no-store"}});
    } catch { return unavailable(); }
  }
}

// This is a separate DO class and Container application. Never run both
// bridges as writers for the same vault during an uncoordinated cutover.
export class DurablePasswordBridge extends PasswordBridge {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env, true);
  }
}

// The bridge DO, not the calling Worker's configuration, decides whether a
// write-readiness probe is allowed. This is only a point-in-time check.
async function ensureBridgeReady(env: Env, writable: boolean): Promise<void> {
    const delays = [250, 500, 1000, 2000, 4000, 4000];
    for (let attempt = 0; ; attempt++) {
      try {
        // Obtain a fresh stub after each failed call: a Durable Object stub can
        // become unusable when its previous request throws.
        const bridge = env.BRIDGE.getByName("vault");
        if (writable) {
          const result = await bridge.writeReadiness();
          if (!result || result.writable !== true || Object.keys(result).join(",") !== "writable") throw new Error("1Password bridge readiness failed");
        } else {
          const response = await bridge.fetch("http://container/health");
          await response.body?.cancel();
          if (!response.ok) throw new Error("1Password bridge readiness failed");
        }
        return;
      } catch (cause) {
        if (!capacityUnavailable(cause) || attempt >= delays.length) {
          throw new Error("1Password bridge readiness unavailable");
        }
        await scheduler.wait(delays[attempt]);
      }
    }
}

export default class PasswordAdapter extends WorkerEntrypoint<Env> {
  // Issuer preflight must check write readiness before contacting the provider.
  ensureReady(): Promise<void> { return ensureBridgeReady(this.env, true); }

  private async call<T>(method: string, data: unknown): Promise<T> {
    // Keep capacity retries separate from the secret-bearing request. If that
    // POST fails, its outcome is uncertain and must not be repeated here.
    await ensureBridgeReady(this.env, method === "stage");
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
  ensureReady() { return ensureBridgeReady(this.env, false); }
  findStagedVersion(input: {operationId:string}) { return this.#adapter().findStagedVersion(input); }
  findAfterLocalStage(input: {operationId:string}) { return this.#adapter().findAfterLocalStage(input); }
  readVersion(input: {itemId:string}) { return this.#adapter().readVersion(input); }
}
