import { WorkerEntrypoint } from 'cloudflare:workers';
import { signSecret } from '../../shared/integrity';

interface Adapter {
  stageVersion(input: { operationId: string; path: string; version: number; data: Record<string, string> }): Promise<{ itemId: string }>;
  readVersion(input: { itemId: string }): Promise<{ data: Record<string, unknown> }>;
}
interface Env {
  ADAPTER: Adapter;
  CLOUDFLARE_API_TOKEN: string;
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

export default class IssuerWorker extends WorkerEntrypoint<Env> {
  fetch(): Response { return new Response(null, { status: 404 }); }

  async issue(input: Issuance): Promise<{ itemId: string; digest: string }> {
    if (!/^[0-9a-f]{32}$/i.test(input.accountId) || !/^[0-9a-f-]{36}$/i.test(input.serviceTokenId) ||
        !probeAllowed(input.probeUrl, this.env.ALLOWED_PROBE_HOSTS) || input.previousExpiresAt <= Date.now()) {
      throw new Error('invalid issuer configuration');
    }
    // Validate the key before the provider performs the irreversible rotation.
    await signSecret(this.env.INTEGRITY_KEY, input.path, {});
    const endpoint = `https://api.cloudflare.com/client/v4/accounts/${input.accountId}/access/service_tokens/${input.serviceTokenId}/rotate`;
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
    const staged = await this.env.ADAPTER.stageVersion({ operationId: input.jobId, path: input.path, version: input.version, data });
    return { itemId: staged.itemId, digest: await signSecret(this.env.INTEGRITY_KEY, input.path, data) };
  }

  async verify(input: Issuance, itemId: string): Promise<{ digest: string }> {
    if (!probeAllowed(input.probeUrl, this.env.ALLOWED_PROBE_HOSTS)) throw new Error('invalid probe URL');
    const { data } = await this.env.ADAPTER.readVersion({ itemId });
    if (typeof data.client_id !== 'string' || typeof data.client_secret !== 'string') {
      throw new Error('staged credential is invalid');
    }
    const response = await fetch(input.probeUrl, {
      method: 'GET', redirect: 'manual',
      signal: AbortSignal.timeout(15000),
      headers: { 'CF-Access-Client-Id': data.client_id, 'CF-Access-Client-Secret': data.client_secret },
    });
    if (!response.ok) throw new Error('credential probe failed');
    return { digest: await signSecret(this.env.INTEGRITY_KEY, input.path, data) };
  }
}
