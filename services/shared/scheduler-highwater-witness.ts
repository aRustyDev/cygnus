import type { MigrationFence, MigrationSource } from './scheduler-history-migration';
import type { ExpectedMigrationEvidence } from './scheduler-history-receipt';

const DOMAIN = 'cygnus.scheduler-migration.high-water-anchor.v2';
const KEY_DOMAIN = 'cygnus.scheduler-migration.history-key-commitment.v1';
const encoder = new TextEncoder();
const hex = (value: ArrayBuffer): string => Array.from(new Uint8Array(value), b => b.toString(16).padStart(2, '0')).join('');
const topology = (value: unknown): value is string => typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);
const ident = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
function fail(message: string): never { throw new Error(`scheduler high-water witness: ${message}`); }

type Sql = { exec(query: string, ...bindings: (string | number | null)[]): { toArray(): unknown[] } };
export interface WitnessStorage { sql: Sql; transactionSync<T>(operation: () => T): T }
export interface SourceArchive {
  list(options: { prefix: string; limit: number; cursor?: string }): Promise<{ objects: Array<{ key: string }>; truncated: boolean; cursor?: string }>;
  get(key: string): Promise<{ size: number; text(): Promise<string> } | null>;
}
export interface WitnessArchive {
  head(key: string): Promise<unknown | null>;
  get(key: string): Promise<{ size: number; text(): Promise<string> } | null>;
  put(key: string, body: string, options: { onlyIf: Headers }): Promise<unknown | null>;
}
export interface WitnessConfig extends ExpectedMigrationEvidence { anchorPrivateKey: string }
type State = { phase: 'scan' | 'verify' | 'signed_pending' | 'issued'; fence: MigrationFence; seen: number; lastKey: string; cursor: string | null; pages: number; revision: number; anchor: string | null };

function decode(value: string, max: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length > max * 2 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) fail('invalid key');
  let raw: string;
  try { raw = atob(value); } catch { return fail('invalid key'); }
  if (!raw.length || raw.length > max || btoa(raw) !== value) fail('invalid key');
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function hmac(secret: string, fields: unknown[]): Promise<string> {
  const data = decode(secret, 32);
  if (data.length !== 32) fail('invalid history key');
  const key = await crypto.subtle.importKey('raw', data, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return 'hmac-sha256:v2:' + hex(await crypto.subtle.sign('HMAC', key, encoder.encode(JSON.stringify(fields))));
}
async function keys(config: WitnessConfig): Promise<{ privateKey: CryptoKey; publicKey: CryptoKey }> {
  const anchorBytes = decode(config.anchorPublicKey, 91), receiptBytes = decode(config.receiptPublicKey, 91);
  const prefix = Uint8Array.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004'.match(/../g)!, part => parseInt(part, 16));
  if (anchorBytes.length !== 91 || receiptBytes.length !== 91 || !prefix.every((b, i) => b === anchorBytes[i] && b === receiptBytes[i])) fail('invalid public key');
  const anchor = await crypto.subtle.importKey('spki', anchorBytes, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  const receipt = await crypto.subtle.importKey('spki', receiptBytes, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  const a = await crypto.subtle.exportKey('jwk', anchor), r = await crypto.subtle.exportKey('jwk', receipt);
  if (!a.x || !a.y || !r.x || !r.y || (a.x === r.x && a.y === r.y)) fail('signing authorities not distinct');
  const privateKey = await crypto.subtle.importKey('pkcs8', decode(config.anchorPrivateKey, 256), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return { privateKey, publicKey: anchor };
}

/**
 * One-anchor witness for an independently retained v1 archive. Caller must
 * verify actual source binding identities and enforce exclusive R2 retention;
 * a Worker cannot prove Cloudflare administrators have not changed those.
 */
export class SchedulerHighWaterWitness {
  constructor(private storage: WitnessStorage, private source: MigrationSource, private sourceArchive: SourceArchive,
      private witnessArchive: WitnessArchive, private config: WitnessConfig) {
    storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_highwater_witness (id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL)');
  }
  private marker(): string { return `scheduler-highwater-witness/${this.config.sourceNamespace}.json`; }
  private validateConfig(): void {
    const c = this.config;
    if (!topology(c.sourceNamespace) || !topology(c.targetNamespace) || c.sourceNamespace === c.targetNamespace || !ident(c.migrationId) || !ident(c.keyId) ||
        !ident(c.anchorId) || !ident(c.anchorKeyId) || !ident(c.receiptKeyId) || c.anchorKeyId === c.receiptKeyId || !Number.isSafeInteger(c.epoch) || c.epoch < 1) fail('invalid configuration');
  }
  private fence(value: MigrationFence): MigrationFence {
    const c = this.config;
    if (!value || !/^sha256:[0-9a-f]{64}$/.test(value.sourceOperationsIdentity) || value.sourceNamespace !== c.sourceNamespace || value.targetNamespace !== c.targetNamespace || value.epoch !== c.epoch ||
        !ident(value.admissionId) || !Number.isSafeInteger(value.end) || value.end < 1 || value.end > 1_000_000 ||
        typeof value.operationsBookmark !== 'string' || !value.operationsBookmark || value.operationsBookmark.length > 1024 ||
        typeof value.schedulerBookmark !== 'string' || !value.schedulerBookmark || value.schedulerBookmark.length > 1024 ||
        value.maintenance !== true || value.outstanding !== 1 || value.schedulerPending !== 0 || value.schedulerAuditPending !== 0 ||
        value.schedulerRebased !== false || value.schedulerMatchesLedger !== true) fail('source not fenced');
    return { sourceOperationsIdentity:value.sourceOperationsIdentity, sourceNamespace: value.sourceNamespace, targetNamespace: value.targetNamespace, admissionId: value.admissionId, epoch: value.epoch,
      operationsBookmark: value.operationsBookmark, schedulerBookmark: value.schedulerBookmark, end: value.end, maintenance: true, outstanding: 1,
      schedulerPending: 0, schedulerAuditPending: 0, schedulerRebased: false, schedulerMatchesLedger: true };
  }
  private async sameFence(expected: MigrationFence): Promise<void> {
    if (JSON.stringify(this.fence(await this.source.observe())) !== JSON.stringify(expected)) fail('source changed');
  }
  private state(): State | null {
    const row = this.storage.sql.exec('SELECT state FROM scheduler_highwater_witness WHERE id=1').toArray()[0] as { state: string } | undefined;
    if (!row) return null;
    if (typeof row.state !== 'string' || row.state.length > 16384) fail('invalid state');
    let state: State;
    try { state = JSON.parse(row.state) as State; } catch { return fail('invalid state'); }
    if (!state || !['scan', 'verify', 'signed_pending', 'issued'].includes(state.phase) || !Number.isSafeInteger(state.seen) || state.seen < 0 ||
        typeof state.lastKey !== 'string' || state.lastKey.length > 1024 || (state.cursor !== null && (typeof state.cursor !== 'string' || !state.cursor || state.cursor.length > 4096)) ||
        !Number.isSafeInteger(state.pages) || state.pages < 0 || state.pages > 1_000_100 || !Number.isSafeInteger(state.revision) || state.revision < 0 ||
        (state.anchor !== null && (typeof state.anchor !== 'string' || state.anchor.length > 8192))) fail('invalid state');
    this.fence(state.fence);
    return state;
  }
  private compareAndSet(before: State, after: State): void {
    this.storage.transactionSync(() => {
      if (JSON.stringify(this.state()) !== JSON.stringify(before)) fail('witness cursor changed');
      this.storage.sql.exec('UPDATE scheduler_highwater_witness SET state=? WHERE id=1', JSON.stringify(after));
    });
  }
  private async guard(state: State): Promise<void> {
    if (await this.witnessArchive.head(this.marker())) fail('immutable anchor already exists');
    await this.sameFence(state.fence);
    if (JSON.stringify(this.state()) !== JSON.stringify(state)) fail('witness cursor changed');
  }
  async begin(): Promise<void> {
    this.validateConfig();
    await keys(this.config);
    const fence = this.fence(await this.source.observe());
    if (await this.witnessArchive.head(this.marker())) fail('immutable anchor already exists');
    await this.sameFence(fence);
    this.storage.transactionSync(() => {
      const old = this.state();
      if (old) { if (JSON.stringify(old.fence) !== JSON.stringify(fence)) fail('witness already initialized'); return; }
      const state: State = { phase: 'scan', fence, seen: 0, lastKey: '', cursor: null, pages: 0, revision: 0, anchor: null };
      this.storage.sql.exec('INSERT INTO scheduler_highwater_witness VALUES (1, ?)', JSON.stringify(state));
    });
  }
  async scanNext(): Promise<void> {
    const state = this.state();
    if (!state || state.phase !== 'scan' || state.pages >= 1_000_100) fail('scan unavailable');
    await this.guard(state);
    const result = await this.sourceArchive.list({ prefix: 'scheduler-history/', limit: 64, ...(state.cursor ? { cursor: state.cursor } : {}) });
    if (!result || !Array.isArray(result.objects) || result.objects.length > 64 || typeof result.truncated !== 'boolean' ||
        (result.truncated && (typeof result.cursor !== 'string' || !result.cursor || result.cursor.length > 4096 || result.cursor === state.cursor)) ||
        (!result.truncated && result.cursor !== undefined)) fail('invalid archive listing');
    let seen = state.seen, last = state.lastKey;
    for (const object of result.objects) {
      const key = object?.key;
      const match = typeof key === 'string' ? /^scheduler-history\/([1-9][0-9]*)\.json$/.exec(key) : null;
      const revision = match ? Number(match[1]) : NaN;
      if (!match || !Number.isSafeInteger(revision) || revision < 1 || revision > state.fence.end || key <= last || ++seen > state.fence.end) fail('archive listing differs');
      last = key;
    }
    if (!result.truncated && seen !== state.fence.end) fail('archive history incomplete');
    await this.guard(state);
    this.compareAndSet(state, { ...state, phase: result.truncated ? 'scan' : 'verify', seen, lastKey: last,
      cursor: result.truncated ? result.cursor! : null, pages: state.pages + 1 });
  }
  async verifyNext(): Promise<void> {
    const state = this.state();
    if (!state || state.phase !== 'verify' || state.revision >= state.fence.end) fail('verification unavailable');
    await this.guard(state);
    const revision = state.revision + 1;
    const page = await this.source.historyPage({ id: state.fence.admissionId, epoch: state.fence.epoch, after: revision - 1, limit: 1,
      bookmark: state.fence.operationsBookmark, end: state.fence.end });
    if (!page || page.sourceOperationsIdentity!==state.fence.sourceOperationsIdentity || page.epoch !== state.fence.epoch || page.bookmark !== state.fence.operationsBookmark || page.end !== state.fence.end ||
        !Array.isArray(page.records) || page.records.length !== 1 || page.records[0]?.revision !== revision || typeof page.records[0].snapshot !== 'string' ||
        page.nextAfter !== (revision < state.fence.end ? revision : null)) fail('source page differs');
    const object = await this.sourceArchive.get(`scheduler-history/${revision}.json`);
    if (!object || !Number.isSafeInteger(object.size) || object.size < 1 || object.size > 4 * 1024 * 1024) fail('archive unavailable or oversized');
    const body = await object.text();
    if (encoder.encode(body).byteLength !== object.size || body !== JSON.stringify({ revision, snapshot: page.records[0].snapshot })) fail('archive differs');
    await this.guard(state);
    this.compareAndSet(state, { ...state, revision });
  }
  async issue(): Promise<{ anchor: string; end: number; activationAuthorized: false; restoreAuthorized: false }> {
    let state = this.state();
    if (!state || !['verify', 'signed_pending', 'issued'].includes(state.phase) || state.revision !== state.fence.end) fail('anchor unavailable');
    await this.sameFence(state.fence);
    if (state.phase === 'verify') {
      await this.guard(state);
      const commitment = await hmac(this.config.historyKey, [KEY_DOMAIN, this.config.sourceNamespace, this.config.targetNamespace, this.config.migrationId, this.config.keyId]);
      const fields = [DOMAIN, this.config.anchorId, this.config.anchorKeyId, this.config.sourceNamespace, this.config.targetNamespace, this.config.migrationId,
        this.config.epoch, this.config.keyId, commitment, state.fence.end, state.fence.operationsBookmark, state.fence.schedulerBookmark, state.fence.admissionId, state.fence.sourceOperationsIdentity];
      const signing = await keys(this.config), data = encoder.encode(JSON.stringify(fields));
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signing.privateKey, data);
      if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, signing.publicKey, signature, data)) fail('signing key differs');
      const anchor = JSON.stringify([...fields, 'ecdsa-p256-sha256:' + hex(signature)]);
      await this.guard(state);
      const pending: State = { ...state, phase: 'signed_pending', anchor };
      this.compareAndSet(state, pending); state = pending;
    }
    if (!state.anchor) fail('anchor unavailable');
    const expectedCommitment = await hmac(this.config.historyKey, [KEY_DOMAIN, this.config.sourceNamespace, this.config.targetNamespace, this.config.migrationId, this.config.keyId]);
    const expectedFields = [DOMAIN, this.config.anchorId, this.config.anchorKeyId, this.config.sourceNamespace, this.config.targetNamespace, this.config.migrationId,
      this.config.epoch, this.config.keyId, expectedCommitment, state.fence.end, state.fence.operationsBookmark, state.fence.schedulerBookmark, state.fence.admissionId, state.fence.sourceOperationsIdentity];
    let decoded: unknown;
    try { decoded = JSON.parse(state.anchor); } catch { return fail('invalid signed anchor'); }
    if (!Array.isArray(decoded) || decoded.length !== 15 || JSON.stringify(decoded) !== state.anchor || JSON.stringify(decoded.slice(0, 14)) !== JSON.stringify(expectedFields) ||
        typeof decoded[14] !== 'string' || !/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(decoded[14])) fail('invalid signed anchor');
    const signing = await keys(this.config);
    const rawSignature = Uint8Array.from(decoded[14].slice('ecdsa-p256-sha256:'.length).match(/../g)!, part => parseInt(part, 16));
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, signing.publicKey, rawSignature, encoder.encode(JSON.stringify(expectedFields)))) fail('invalid signed anchor');
    if (state.phase === 'signed_pending') {
      try { await this.witnessArchive.put(this.marker(), state.anchor, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { /* Reconcile uncertain write by readback. */ }
    }
    const archived = await this.witnessArchive.get(this.marker());
    if (!archived || !Number.isSafeInteger(archived.size) || archived.size < 1 || archived.size > 8192 || archived.size !== encoder.encode(state.anchor).byteLength || await archived.text() !== state.anchor) fail('witness archive unavailable or differs');
    await this.sameFence(state.fence);
    if (state.phase === 'signed_pending') { const before = state; this.compareAndSet(before, { ...before, phase: 'issued' }); state = { ...before, phase: 'issued' }; }
    if (JSON.stringify(this.state()) !== JSON.stringify(state)) fail('witness state changed');
    return { anchor: state.anchor!, end: state.fence.end, activationAuthorized: false, restoreAuthorized: false };
  }
  async currentAnchor(): Promise<{ anchor: string; end: number; activationAuthorized: false; restoreAuthorized: false }> {
    if (this.state()?.phase !== 'issued') fail('anchor not issued');
    return this.issue();
  }
}
