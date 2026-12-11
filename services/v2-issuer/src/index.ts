import { WorkerEntrypoint } from 'cloudflare:workers';
import { signSecret, verifySecret } from '../../shared/integrity';
import { issuerLedgerIntentDigest } from '../../shared/v2-issuer-ledger-intent';

interface Adapter {
  ensureReady(): Promise<void>;
  readVersion(input: { itemId: string }): Promise<{ data: Record<string, unknown> }>;
}
type LedgerStep = 'capacity' | 'claim' | 'receipt' | 'complete';
type GateProof = { gate:{jobId:string;generation:number;epoch:number};signature:string };
type IssuerAdmission = { id: string; kind: 'issuer-v2-dispatch'; epoch: number; capability: string };
interface Env {
  ISSUER_GATE_PROOF: { assert(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof}):Promise<void>; consume(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof}):Promise<void> };
  V2_ISSUER_PROOF: { assertEpoch(input: IssuerAdmission): Promise<void> };
  SCHEDULER_PROOF: { assertIssuance(input:{admission:IssuerAdmission;issuance:Issuance}):Promise<void> };
  ISSUER_ENABLED: string;
  V2_STAGE:{stage(input:{admission:IssuerAdmission;operationId:string;path:string;version:number;data:Record<string,string>}):Promise<{itemId:string}>};
  RECEIPT_INTENTS: { prepare(input:{admission:IssuerAdmission;path:string;jobId:string;version:number;digest:string}):Promise<void>; acknowledge(input:{admission:IssuerAdmission;path:string;jobId:string;version:number;digest:string}):Promise<void> };
  LEDGER_INTENTS: { prepare(input: { jobId: string; admission: IssuerAdmission; step: LedgerStep; revision: number; intentDigest: string }): Promise<void>; acknowledge(input: { jobId: string; admission: IssuerAdmission; step: LedgerStep; revision: number; intentDigest: string }): Promise<void> };
  V2_LEDGER: {
    nextRevision(input: { admission: IssuerAdmission }): Promise<number>;
    reserveIssuerCapacity(input: { admission: IssuerAdmission; jobId: string; path: string; version: number; expectedRevision: number; intentDigest: string }): Promise<void>;
    publicationHighWater(input: { admission: IssuerAdmission; path: string }): Promise<number>;
    claimIssue(input: { admission: IssuerAdmission; jobId: string; path: string; version: number; accountId: string; serviceTokenId: string; expectedRevision: number; intentDigest: string }): Promise<boolean>;
    recordReceipt(input: { admission: IssuerAdmission; jobId: string; digest: string; expectedRevision: number; intentDigest: string }): Promise<void>;
    completeIssue(input: { admission: IssuerAdmission; jobId: string; expectedRevision: number; intentDigest: string }): Promise<void>;
  };
  ADAPTER: Adapter;
  RECEIPTS: {
    recordIssuerReceipt(input: { admission: IssuerAdmission; path: string; jobId: string; version: number; digest: string }): Promise<void>;
    getReceipt(input: { path: string; jobId: string; version: number }): Promise<string | null>;
  };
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

export class V2Issuer extends WorkerEntrypoint<Env> {
  fetch(): Response { return new Response(null, { status: 404 }); }

  // The composed issuer graph exceeds Cloudflare's request invocation limit.
  // This is deliberately not an environment flag: never rotate until a
  // separately staged and independently verified dispatch path exists.
  #dispatchGraphVerified():boolean{return false;}

  async #ledgerMutation<T>(admission: IssuerAdmission, jobId: string, step: LedgerStep, fields: Array<string | number>, mutate: (expectedRevision: number, intentDigest: string) => Promise<T>): Promise<T> {
    const revision = await this.env.V2_LEDGER.nextRevision({ admission });
    if (!Number.isSafeInteger(revision) || revision < 1) throw new Error('conflict: issuer ledger revision unavailable');
    const intentDigest = await issuerLedgerIntentDigest(step, jobId, fields);
    const intent = { jobId, admission, step, revision, intentDigest };
    await this.env.LEDGER_INTENTS.prepare(intent);
    const result = await mutate(revision, intentDigest);
    await this.env.LEDGER_INTENTS.acknowledge(intent);
    return result;
  }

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

  async issue(request: { issuance: Issuance; admission: IssuerAdmission; gateProof: GateProof }): Promise<{ itemId: string; digest: string; receiptDigest:string }> {
    if (this.env.ISSUER_ENABLED !== 'true') throw new Error('conflict: v2 issuer disabled');
    if (!this.#dispatchGraphVerified()) throw new Error('conflict: issuer request graph not verified');
    if (!request || !request.issuance || typeof request.issuance.jobId !== 'string' || !/^[A-Za-z0-9-]{1,121}$/.test(request.issuance.jobId) || !request.admission || request.admission.kind !== 'issuer-v2-dispatch' || request.admission.id !== `issuer:${request.issuance.jobId}`) throw new Error('invalid issuer admission');
    const input=structuredClone(request.issuance),issuerAdmission={...request.admission},gateProof=request.gateProof && {gate:{...request.gateProof.gate},signature:request.gateProof.signature};
    if(!gateProof || !gateProof.gate || typeof gateProof.signature!=='string') throw new Error('invalid issuer gate proof');
    const gated={issuance:input,admission:issuerAdmission,gateProof};
    await this.env.ISSUER_GATE_PROOF.assert(gated);
    await this.env.V2_ISSUER_PROOF.assertEpoch(issuerAdmission);
    await this.env.SCHEDULER_PROOF.assertIssuance({admission:issuerAdmission,issuance:input});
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
    if (input.version <= await this.env.V2_LEDGER.publicationHighWater({ admission: issuerAdmission, path: input.path })) {
      throw new Error('conflict: issuer version is at or below the independent publication high-water mark');
    }
    await this.#ledgerMutation(issuerAdmission, input.jobId, 'capacity', [input.path, input.version], (expectedRevision, intentDigest) => this.env.V2_LEDGER.reserveIssuerCapacity({ admission: issuerAdmission, jobId: input.jobId, path: input.path, version: input.version, expectedRevision, intentDigest }));
    const claimed = await this.#ledgerMutation(issuerAdmission, input.jobId, 'claim', [input.path, input.version, input.accountId.toLowerCase(), input.serviceTokenId.toLowerCase()], (expectedRevision, intentDigest) => this.env.V2_LEDGER.claimIssue({ admission: issuerAdmission, jobId: input.jobId, path: input.path, version: input.version,
      accountId: input.accountId, serviceTokenId: input.serviceTokenId, expectedRevision, intentDigest }));
    if (!claimed) throw new Error('conflict: issuer operation already claimed');
    // A pause may have happened while the independent attempt was archived.
    // Keep both admissions if this check fails: the claim needs reconciliation.
    await this.env.V2_ISSUER_PROOF.assertEpoch(issuerAdmission);
    // Capacity reservation and claim journaling can take longer than the
    // remaining grace period. The claim stays fenced on this failure.
    if (input.previousExpiresAt <= Date.now() + (input.refreshSeconds + 30) * 1000) throw new Error('issuer grace period does not cover consumer refresh interval');
    await this.env.SCHEDULER_PROOF.assertIssuance({admission:issuerAdmission,issuance:input});
    await this.env.V2_ISSUER_PROOF.assertEpoch(issuerAdmission);
    if (input.previousExpiresAt <= Date.now() + (input.refreshSeconds + 30) * 1000) throw new Error('issuer grace period does not cover consumer refresh interval');
    await this.env.ISSUER_GATE_PROOF.consume(gated);
    await this.env.V2_ISSUER_PROOF.assertEpoch(issuerAdmission);
    if (input.previousExpiresAt <= Date.now() + (input.refreshSeconds + 30) * 1000) throw new Error('issuer grace period does not cover consumer refresh interval');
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
    await this.env.V2_ISSUER_PROOF.assertEpoch(issuerAdmission);
    const receiptIntent={admission:issuerAdmission,path:input.path,jobId:input.jobId,version:input.version,digest};
    await this.env.RECEIPT_INTENTS.prepare(receiptIntent);
    await this.env.RECEIPTS.recordIssuerReceipt(receiptIntent);
    await this.env.RECEIPT_INTENTS.acknowledge(receiptIntent);
    await this.#ledgerMutation(issuerAdmission, input.jobId, 'receipt', [digest], (expectedRevision, intentDigest) => this.env.V2_LEDGER.recordReceipt({ admission: issuerAdmission, jobId: input.jobId, digest, expectedRevision, intentDigest }));
    const staged = await this.env.V2_STAGE.stage({ admission:issuerAdmission, operationId: input.jobId, path: input.path, version: input.version, data });
    await this.#ledgerMutation(issuerAdmission, input.jobId, 'complete', [], (expectedRevision, intentDigest) => this.env.V2_LEDGER.completeIssue({ admission: issuerAdmission, jobId: input.jobId, expectedRevision, intentDigest }));
    return { itemId: staged.itemId, digest: await signSecret(this.env.INTEGRITY_KEY, input.path, data, input.version, staged.itemId), receiptDigest:digest };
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

export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
