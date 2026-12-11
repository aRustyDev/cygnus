import { WorkerEntrypoint } from 'cloudflare:workers';
import { signSecret, verifySecret } from '../../shared/integrity';

interface Adapter {
  ensureReady(): Promise<void>;
  stageVersion(input: { operationId: string; path: string; version: number; data: Record<string, string> }): Promise<{ itemId: string }>;
  readVersion(input: { itemId: string }): Promise<{ data: Record<string, unknown> }>;
}
interface Env {
  OPERATIONS: {
    begin(input: { id: string; kind: string }): Promise<{ id: string; epoch: number }>;
    finish(input: { id: string }): Promise<void>;
    assertEpoch(input: { id: string; epoch: number }): Promise<void>;
    claimIssue(input: { jobId: string; path: string; version: number; accountId: string; serviceTokenId: string; epoch: number; admissionId: string }): Promise<boolean>;
    recordReceipt(input: { jobId: string; digest: string }): Promise<void>;
    completeIssue(input: { jobId: string; admissionId: string }): Promise<void>;
    publicationHighWater(input: { path: string }): Promise<number>;
  };
  ADAPTER: Adapter;
  RECEIPTS: {
    recordReceipt(input: { path: string; jobId: string; version: number; digest: string }): Promise<void>;
    getReceipt(input: { path: string; jobId: string; version: number }): Promise<string | null>;
  };
  CLOUDFLARE_API_TOKEN: string;
  ISSUER_CREDENTIAL_IDENTITY_ENABLED?: string;
  ISSUER_CREDENTIAL_IDENTITY_ACCOUNT?: string;
  INTEGRITY_KEY: string;
  ALLOWED_PROBE_HOSTS: string;
}
export interface Issuance {
  jobId: string;
  path: string;
  version: number;
  accountId: string;
  serviceTokenId: string;
  probeUrl: string;
  previousExpiresAt: number;
  refreshSeconds: number;
}

function probeAllowed(url: string, allowedHosts: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' && !parsed.username && !parsed.password && !parsed.port &&
      allowedHosts.split(',').map((host) => host.trim().toLowerCase()).includes(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

/** Private cutover aid for the credential actually bound to this Worker.
 * This does not prove deployment topology, revocation, or request drain. */
export class IssuerCredentialIdentity extends WorkerEntrypoint<Env> {
  async credentialIdentity(): Promise<{ id:string; status:'active'|'disabled'|'expired' }> {
    const account=this.env.ISSUER_CREDENTIAL_IDENTITY_ACCOUNT, token=this.env.CLOUDFLARE_API_TOKEN;
    if(this.env.ISSUER_CREDENTIAL_IDENTITY_ENABLED!=='true' || typeof account!=='string' || !/^[0-9a-f]{32}$/.test(account) || typeof token!=='string' || !token || token.length>512 || /[\r\n]/.test(token)) throw new Error('issuer credential identity unavailable');
    try {
      const response=await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/tokens/verify`,{
        method:'GET',headers:{Authorization:`Bearer ${token}`},redirect:'manual',signal:AbortSignal.timeout(15000),
      });
      if(response.status!==200 || !response.body) throw new Error('unavailable');
      const reader=response.body.getReader(),parts:Uint8Array[]=[]; let size=0;
      for(;;) {
        const chunk=await reader.read(); if(chunk.done) break;
        size+=chunk.value.byteLength; if(size>16_384){await reader.cancel();throw new Error('unavailable');} parts.push(chunk.value);
      }
      const bytes=new Uint8Array(size);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.byteLength;}
      const body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)) as {success?:unknown;result?:{id?:unknown;status?:unknown}};
      const id=body?.result?.id,status=body?.result?.status;
      if(body?.success!==true || typeof id!=='string' || !/^[0-9a-f]{32}$/.test(id) || (status!=='active' && status!=='disabled' && status!=='expired')) throw new Error('unavailable');
      // Never return a provider field that repeats the bound credential. Use
      // Web Crypto verification rather than a timing-sensitive secret compare.
      const enc=new TextEncoder(),key=await crypto.subtle.importKey('raw',enc.encode(token),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
      const check=await crypto.subtle.sign('HMAC',key,enc.encode(token));
      if(await crypto.subtle.verify('HMAC',key,check,enc.encode(id))) throw new Error('unavailable');
      return {id,status};
    } catch {throw new Error('issuer credential identity unavailable');}
  }
}

export default class IssuerWorker extends WorkerEntrypoint<Env> {
  fetch(): Response { return new Response(null, { status: 404 }); }

  // Read only provider metadata; never return the management credential or secret.
  async inspectToken(input: { accountId: string; serviceTokenId: string }): Promise<{ createdAt: string; expiresAt: string | null }> {
    if (!/^[0-9a-f]{32}$/i.test(input.accountId) || !/^[0-9a-f-]{36}$/i.test(input.serviceTokenId)) throw new Error('invalid issuer target');
    const response = await fetch(`https://api.cloudflare.com/client/v4/accounts/${input.accountId}/access/service_tokens/${input.serviceTokenId}`, {
      method: 'GET', headers: { Authorization: `Bearer ${this.env.CLOUDFLARE_API_TOKEN}` }, redirect: 'manual', signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error('issuer call failed: cannot inspect service token');
    const body = await response.json() as { success?: boolean; result?: { id?: string; created_at?: string; enabled?: boolean; expires_at?: string; duration?: string; leak_reported_at?: string } };
    const token = body.result;
    const created = Date.parse(token?.created_at ?? '');
    const expires = Date.parse(token?.expires_at ?? '');
    if (!body.success || !token || token.id?.toLowerCase() !== input.serviceTokenId.toLowerCase() || token.enabled !== true || token.leak_reported_at ||
        !Number.isFinite(created) || created > Date.now() || (!Number.isFinite(expires) && token.duration !== 'forever') || (Number.isFinite(expires) && expires <= Date.now())) {
      throw new Error('issuer call failed: invalid service token metadata');
    }
    return { createdAt: token.created_at!, expiresAt: Number.isFinite(expires) ? token.expires_at! : null };
  }

  async issue(input: Issuance): Promise<{ itemId: string; digest: string }> {
    if (!/^[0-9a-f]{32}$/i.test(input.accountId) || !/^[0-9a-f-]{36}$/i.test(input.serviceTokenId) ||
        !probeAllowed(input.probeUrl, this.env.ALLOWED_PROBE_HOSTS) || input.previousExpiresAt <= Date.now()) {
      throw new Error('invalid issuer configuration');
    }
    // Validate the key before the provider performs the irreversible rotation.
    await signSecret(this.env.INTEGRITY_KEY, input.path, {}, input.version, input.jobId);
    const endpoint = `https://api.cloudflare.com/client/v4/accounts/${input.accountId}/access/service_tokens/${input.serviceTokenId}/rotate`;
    if (!Number.isSafeInteger(input.refreshSeconds) || input.refreshSeconds <= 0 ||
        input.previousExpiresAt <= Date.now() + (input.refreshSeconds + 30) * 1000) {
      throw new Error('issuer grace period does not cover consumer refresh interval');
    }
    // Start the private bridge before contacting the provider. This is a
    // point-in-time readiness observation, not a guarantee that staging will
    // succeed or a reason to repeat an issuance after an uncertain result.
    try { await this.env.ADAPTER.ensureReady(); }
    catch { throw new Error('issuer bridge unavailable before rotation'); }
    if (input.previousExpiresAt <= Date.now() + (input.refreshSeconds + 30) * 1000) {
      throw new Error('issuer grace period does not cover consumer refresh interval');
    }
    const tokenResponse = await fetch(endpoint.slice(0, -'/rotate'.length), {
      method: 'GET',
      headers: { Authorization: `Bearer ${this.env.CLOUDFLARE_API_TOKEN}` },
      redirect: 'manual',
      signal: AbortSignal.timeout(15000),
    });
    if (!tokenResponse.ok) throw new Error('issuer call failed: cannot inspect service token');
    const token = await tokenResponse.json() as { success?: boolean; result?: { id?: string; enabled?: boolean; expires_at?: string; duration?: string; leak_reported_at?: string } };
    const details = token.result;
    const expiresAt = details?.expires_at ? Date.parse(details.expires_at) : NaN;
    if (!token.success || !details || (details.id && details.id.toLowerCase() !== input.serviceTokenId.toLowerCase()) ||
        details.enabled === false || details.leak_reported_at ||
        (!Number.isFinite(expiresAt) && details.duration !== 'forever') ||
        (Number.isFinite(expiresAt) && expiresAt <= input.previousExpiresAt)) {
      throw new Error('issuer call failed: service token unavailable or expires before the grace period');
    }
    if (input.previousExpiresAt <= Date.now() + (input.refreshSeconds + 30) * 1000) {
      throw new Error('issuer grace period does not cover consumer refresh interval');
    }
    // A Workflow can replay an old reservation after a storage rollback.
    if (input.version <= await this.env.OPERATIONS.publicationHighWater({ path: input.path })) {
      throw new Error('conflict: issuer version is at or below the independent publication high-water mark');
    }
    const admissionId = `issuer:${input.jobId}`;
    const admission = await this.env.OPERATIONS.begin({ id: admissionId, kind: 'issuer' });
    const claimed = await this.env.OPERATIONS.claimIssue({ jobId: input.jobId, path: input.path, version: input.version, accountId: input.accountId,
      serviceTokenId: input.serviceTokenId, epoch: admission.epoch, admissionId });
    if (!claimed) {
      await this.env.OPERATIONS.finish({ id: admissionId });
      throw new Error('conflict: issuer operation already claimed');
    }
    // A pause may have happened while the independent attempt was archived.
    // Keep the claim if this check fails: the archived attempt needs explicit
    // reconciliation, and a timeout cannot prove any provider request stopped.
    await this.env.OPERATIONS.assertEpoch(admission);
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { Authorization: `Bearer ${this.env.CLOUDFLARE_API_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ previous_client_secret_expires_at: new Date(input.previousExpiresAt).toISOString() }),
      redirect: 'manual',
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error('issuer call failed or its outcome is unknown');
    const result = await response.json() as { success?: boolean; result?: { client_id?: string; client_secret?: string } };
    if (!result.success || typeof result.result?.client_id !== 'string' || typeof result.result.client_secret !== 'string') {
      throw new Error('issuer response did not contain a credential');
    }
    const data = { client_id: result.result.client_id, client_secret: result.result.client_secret };
    // Persist a keyed commitment before any external staging call. It binds
    // the provider response to this exact reservation even if the RPC reply is lost.
    const digest = await signSecret(this.env.INTEGRITY_KEY, input.path, data, input.version, `rotation-receipt:${input.jobId}`);
    await this.env.RECEIPTS.recordReceipt({ path: input.path, jobId: input.jobId, version: input.version, digest });
    await this.env.OPERATIONS.recordReceipt({ jobId: input.jobId, digest });
    const staged = await this.env.ADAPTER.stageVersion({ operationId: input.jobId, path: input.path, version: input.version, data });
    await this.env.OPERATIONS.completeIssue({ jobId: input.jobId, admissionId });
    return { itemId: staged.itemId, digest: await signSecret(this.env.INTEGRITY_KEY, input.path, data, input.version, staged.itemId) };
  }

  async verify(input: Issuance, itemId: string): Promise<{ digest: string }> {
    if (!probeAllowed(input.probeUrl, this.env.ALLOWED_PROBE_HOSTS)) throw new Error('invalid probe URL');
    const { data } = await this.env.ADAPTER.readVersion({ itemId });
    if (typeof data.client_id !== 'string' || typeof data.client_secret !== 'string') {
      throw new Error('staged credential is invalid');
    }
    const receipt = await this.env.RECEIPTS.getReceipt({ path: input.path, jobId: input.jobId, version: input.version });
    if (!receipt || !await verifySecret(this.env.INTEGRITY_KEY, input.path, data, receipt, input.version, `rotation-receipt:${input.jobId}`)) {
      throw new Error('integrity: rotation receipt missing or staged credential differs');
    }
    // An open or bypassed endpoint cannot prove that this credential works.
    // Reject transient upstream failures as well: they are not evidence of access enforcement.
    const unauthenticated = await fetch(input.probeUrl, {
      method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(15000),
    });
    if (![301, 302, 303, 307, 308, 401, 403].includes(unauthenticated.status)) {
      throw new Error('probe does not enforce authentication');
    }
    const invalidCredential = await fetch(input.probeUrl, {
      method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(15000),
      headers: { 'CF-Access-Client-Id': data.client_id, 'CF-Access-Client-Secret': crypto.randomUUID() },
    });
    if (![301, 302, 303, 307, 308, 401, 403].includes(invalidCredential.status)) {
      throw new Error('probe accepts invalid credentials');
    }
    const response = await fetch(input.probeUrl, {
      method: 'GET', redirect: 'manual',
      signal: AbortSignal.timeout(15000),
      headers: { 'CF-Access-Client-Id': data.client_id, 'CF-Access-Client-Secret': data.client_secret },
    });
    if (!response.ok) throw new Error('credential probe failed');
    return { digest: await signSecret(this.env.INTEGRITY_KEY, input.path, data, input.version, itemId) };
  }
}
