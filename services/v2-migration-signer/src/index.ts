import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2MigrationSigner, type MigrationOperations, type MigrationVault, type MigrationTargetLease, type SignerConfig } from '../../ledger-v2/src/migration-signer';

type Lease = SignerConfig['targetLease'];
type Env = {
  SIGNER: DurableObjectNamespace<SignerState>;
  SOURCE_OPS: MigrationOperations; SOURCE_VAULT: MigrationVault; TARGET_PROOF: MigrationTargetLease & { assertSignerKey(input: {lease:Lease;names:SignerConfig['names'];publicKey:string}):Promise<void> };
  SIGNER_ARCHIVE: R2Bucket; MIGRATION_NAMES: string; SOURCE_LEASE_ID: string; SOURCE_LEASE_EPOCH: string;
  SIGNER_PUBLIC_KEY: string; SIGNER_PRIVATE_KEY: string; SIGNER_STATE_KEY: string;
};
const table = 'CREATE TABLE signer_context (singleton INTEGER PRIMARY KEY CHECK(singleton=1), tag TEXT NOT NULL)';
function fail(): never { throw new Error('v2 migration signer service unavailable'); }
function config(env: Env, lease: Lease): SignerConfig {
  if (!lease || Object.keys(lease).sort().join(',') !== 'capability,epoch,id' || typeof env.MIGRATION_NAMES !== 'string' ||
      typeof env.SOURCE_LEASE_EPOCH !== 'string' || !/^[1-9][0-9]{0,15}$/.test(env.SOURCE_LEASE_EPOCH) || !Number.isSafeInteger(Number(env.SOURCE_LEASE_EPOCH))) fail();
  let names: SignerConfig['names']; try { names = JSON.parse(env.MIGRATION_NAMES); } catch { return fail(); }
  // The signer validates all identity, lease, and key encodings before use.
  return { names, sourceLease: { id: env.SOURCE_LEASE_ID, epoch: Number(env.SOURCE_LEASE_EPOCH) }, targetLease: { id: lease.id, epoch: lease.epoch, capability: lease.capability }, privateKey: env.SIGNER_PRIVATE_KEY, publicKey: env.SIGNER_PUBLIC_KEY };
}
async function contextTag(key: string, value: SignerConfig): Promise<string> {
  if (typeof key !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(key)) fail();
  const binary = atob(key); if (binary.length !== 32 || btoa(binary) !== key) fail();
  const secret = await crypto.subtle.importKey('raw', Uint8Array.from(binary, c => c.charCodeAt(0)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const data = ['cygnus.v2-migration-signer-context.v1', value.names.migrationId, value.names.sourceOpsNamespace, value.names.sourceVaultNamespace, value.names.targetLedgerNamespace, value.names.targetVaultNamespace, value.sourceLease.id, value.sourceLease.epoch, value.targetLease.id, value.targetLease.epoch, value.targetLease.capability, value.privateKey, value.publicKey];
  const digest = await crypto.subtle.sign('HMAC', secret, new TextEncoder().encode(JSON.stringify(data)));
  return 'hmac-sha256:v2:' + Array.from(new Uint8Array(digest), x => x.toString(16).padStart(2, '0')).join('');
}
async function assertKeyPair(value: SignerConfig): Promise<void> {
  try {
    const decode = (key:string) => Uint8Array.from(atob(key), c => c.charCodeAt(0));
    const privateKey = await crypto.subtle.importKey('pkcs8', decode(value.privateKey), {name:'ECDSA',namedCurve:'P-256'}, false, ['sign']);
    const publicKey = await crypto.subtle.importKey('spki', decode(value.publicKey), {name:'ECDSA',namedCurve:'P-256'}, false, ['verify']);
    const challenge = new TextEncoder().encode('cygnus.v2-migration-signer-key-preflight.v1');
    const signature = await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'}, privateKey, challenge);
    if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'}, publicKey, signature, challenge)) fail();
  } catch { fail(); }
}
/** A dedicated namespace serializes captures and pins one authenticated migration context. */
export class SignerState extends DurableObject<Env> {
  #busy = false;
  async capture(lease: Lease) {
    if (this.#busy) fail();
    this.#busy = true;
    try {
      const value = config(this.env, lease);
      // Recheck key identity at every signer fence, including immediately before anchoring.
      const target:MigrationTargetLease = {assertMigration: async input => {
        await this.env.TARGET_PROOF.assertSignerKey({lease:{id:input.id,epoch:input.epoch,capability:input.capability},names:input.names,publicKey:value.publicKey});
      }};
      const signer = new V2MigrationSigner(this.env.SOURCE_OPS, this.env.SOURCE_VAULT, target, this.env.SIGNER_ARCHIVE, value);
      const tag = await contextTag(this.env.SIGNER_STATE_KEY, value);
      // Do not let a caller pin a fabricated or expired lease in a fresh namespace.
      await this.env.TARGET_PROOF.assertSignerKey({lease:value.targetLease,names:value.names,publicKey:value.publicKey});
      await assertKeyPair(value);
      const sql = this.ctx.storage.sql;
      const objects = sql.exec<{name:string;type:string;sql:string|null}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name <> '_cf_METADATA' ORDER BY name").toArray();
      if ((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm() !== null) fail();
      if (!objects.length) {
        this.ctx.storage.transactionSync(() => { sql.exec(table); sql.exec('INSERT INTO signer_context VALUES (1, ?)', tag); });
      } else {
        if (objects.length !== 1 || objects[0].type !== 'table' || objects[0].name !== 'signer_context' || objects[0].sql !== table) fail();
        const rows = sql.exec<{singleton:number;tag:string}>('SELECT singleton,tag FROM signer_context').toArray();
        if (rows.length !== 1 || rows[0].singleton !== 1 || rows[0].tag !== tag) fail();
      }
      return await signer.capture();
    } finally { this.#busy = false; }
  }
}
/** Restricted to the migration orchestrator; it cannot import, activate, or release. */
export class V2SignerCapture extends WorkerEntrypoint<Env> {
  capture(lease: Lease) { return this.env.SIGNER.getByName('default').capture(lease); }
}
/** Read only the configured migration anchor; no bucket mutation methods. */
export class V2SignerAnchorRead extends WorkerEntrypoint<Env> {
  async readAnchor(input:{migrationId:string}):Promise<string> {
    let names:SignerConfig['names'];try{names=JSON.parse(this.env.MIGRATION_NAMES);}catch{return fail();}
    if (!input || typeof input.migrationId!=='string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.migrationId) || names?.migrationId!==input.migrationId) fail();
    const object=await this.env.SIGNER_ARCHIVE.get(`v2-migration-anchors/${encodeURIComponent(input.migrationId)}.json`);
    if (!object || !Number.isSafeInteger(object.size) || object.size<1 || object.size>8192) fail();
    const value=await object.text();if(new TextEncoder().encode(value).byteLength!==object.size)fail();return value;
  }
}
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
