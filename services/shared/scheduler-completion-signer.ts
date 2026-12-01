import type { MigrationFence, MigrationSource } from './scheduler-history-migration';
import { verifySchedulerHistorySegment } from './scheduler-history-v2';
import { verifyMigrationEvidence, type ExpectedMigrationEvidence } from './scheduler-history-receipt';
import type { WitnessArchive, WitnessStorage } from './scheduler-highwater-witness';

const DOMAIN = 'cygnus.scheduler-migration.completion-receipt.v1';
const encoder = new TextEncoder();
function fail(message: string): never { throw new Error(`scheduler completion signer: ${message}`); }
const hex = (value: ArrayBuffer): string => Array.from(new Uint8Array(value), b => b.toString(16).padStart(2, '0')).join('');
const validTag = (value: unknown): value is string => typeof value === 'string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(value);
export interface CompletionWitness { currentAnchor(): Promise<{ anchor: string; end: number; activationAuthorized: false; restoreAuthorized: false }> }
export interface CompletionArchive { get(key: string): Promise<{ size: number; text(): Promise<string> } | null> }
export interface CompletionConfig extends ExpectedMigrationEvidence { receiptPrivateKey: string }
type State = { phase: 'verify' | 'signed_pending' | 'issued'; fence: MigrationFence; anchor: string; revision: number; previous: string | null; receipt: string | null };

function decode(value: string, max: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length > max * 2 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) fail('invalid key');
  let raw: string;
  try { raw = atob(value); } catch { return fail('invalid key'); }
  if (!raw.length || raw.length > max || btoa(raw) !== value) fail('invalid key');
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

/** Independent verifier and receipt signer; never authorizes activation or restore. */
export class SchedulerCompletionSigner {
  constructor(private storage: WitnessStorage, private source: MigrationSource, private witness: CompletionWitness,
      private destination: CompletionArchive, private receipts: WitnessArchive, private config: CompletionConfig) {
    storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_completion_signer (id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL)');
  }
  private marker(): string { return `scheduler-completion-signer/${this.config.sourceNamespace}.json`; }
  private fence(value: MigrationFence): MigrationFence {
    if (!value || !/^sha256:[0-9a-f]{64}$/.test(value.sourceOperationsIdentity) || value.sourceNamespace !== this.config.sourceNamespace || value.targetNamespace !== this.config.targetNamespace || value.epoch !== this.config.epoch ||
        typeof value.admissionId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value.admissionId) || !Number.isSafeInteger(value.end) || value.end < 1 || value.end > 1_000_000 ||
        typeof value.operationsBookmark !== 'string' || !value.operationsBookmark || value.operationsBookmark.length > 1024 ||
        typeof value.schedulerBookmark !== 'string' || !value.schedulerBookmark || value.schedulerBookmark.length > 1024 ||
        value.maintenance !== true || value.outstanding !== 1 || value.schedulerPending !== 0 || value.schedulerAuditPending !== 0 ||
        value.schedulerRebased !== false || value.schedulerMatchesLedger !== true) fail('source not fenced');
    return { sourceOperationsIdentity:value.sourceOperationsIdentity, sourceNamespace: value.sourceNamespace, targetNamespace: value.targetNamespace, admissionId: value.admissionId, epoch: value.epoch,
      operationsBookmark: value.operationsBookmark, schedulerBookmark: value.schedulerBookmark, end: value.end, maintenance: true, outstanding: 1,
      schedulerPending: 0, schedulerAuditPending: 0, schedulerRebased: false, schedulerMatchesLedger: true };
  }
  private anchorFields(anchor: string, fence: MigrationFence): unknown[] {
    if (typeof anchor !== 'string' || anchor.length > 8192) fail('invalid anchor');
    let fields: unknown;
    try { fields = JSON.parse(anchor); } catch { return fail('invalid anchor'); }
    if (!Array.isArray(fields) || fields.length !== 15 || JSON.stringify(fields) !== anchor || fields[0] !== 'cygnus.scheduler-migration.high-water-anchor.v2' ||
        fields[1] !== this.config.anchorId || fields[2] !== this.config.anchorKeyId || fields[3] !== this.config.sourceNamespace || fields[4] !== this.config.targetNamespace ||
        fields[5] !== this.config.migrationId || fields[6] !== this.config.epoch || fields[7] !== this.config.keyId || !validTag(fields[8]) || fields[9] !== fence.end ||
        fields[10] !== fence.operationsBookmark || fields[11] !== fence.schedulerBookmark || fields[12] !== fence.admissionId || fields[13] !== fence.sourceOperationsIdentity ||
        typeof fields[14] !== 'string' || !/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(fields[14])) fail('anchor differs');
    return fields;
  }
  private state(): State | null {
    const row = this.storage.sql.exec('SELECT state FROM scheduler_completion_signer WHERE id=1').toArray()[0] as { state: string } | undefined;
    if (!row) return null;
    if (typeof row.state !== 'string' || row.state.length > 32768) fail('invalid state');
    let state: State;
    try { state = JSON.parse(row.state) as State; } catch { return fail('invalid state'); }
    if (!state || !['verify', 'signed_pending', 'issued'].includes(state.phase) || !Number.isSafeInteger(state.revision) || state.revision < 0 ||
        state.revision > state.fence?.end || (state.revision === 0 ? state.previous !== null : !validTag(state.previous)) ||
        (state.receipt !== null && (typeof state.receipt !== 'string' || state.receipt.length > 8192))) fail('invalid state');
    this.fence(state.fence); this.anchorFields(state.anchor, state.fence);
    return state;
  }
  private same(before: State): void { if (JSON.stringify(this.state()) !== JSON.stringify(before)) fail('state changed'); }
  private compareAndSet(before: State, after: State): void {
    this.storage.transactionSync(() => { this.same(before); this.storage.sql.exec('UPDATE scheduler_completion_signer SET state=? WHERE id=1', JSON.stringify(after)); });
  }
  private async guard(state: State, markerMustBeAbsent: boolean): Promise<void> {
    if (JSON.stringify(this.fence(await this.source.observe())) !== JSON.stringify(state.fence)) fail('source changed');
    const witness = await this.witness.currentAnchor();
    if (!witness || witness.anchor !== state.anchor || witness.end !== state.fence.end || witness.activationAuthorized !== false || witness.restoreAuthorized !== false) fail('witness changed');
    if (markerMustBeAbsent && await this.receipts.head(this.marker())) fail('completion receipt already exists');
    this.same(state);
  }
  async begin(): Promise<void> {
    const fence = this.fence(await this.source.observe()), witness = await this.witness.currentAnchor();
    if (!witness || witness.end !== fence.end || witness.activationAuthorized !== false || witness.restoreAuthorized !== false) fail('witness unavailable');
    this.anchorFields(witness.anchor, fence);
    if (await this.receipts.head(this.marker())) fail('completion receipt already exists');
    if (JSON.stringify(this.fence(await this.source.observe())) !== JSON.stringify(fence)) fail('source changed');
    this.storage.transactionSync(() => {
      const previous = this.state();
      if (previous) { if (JSON.stringify(previous.fence) !== JSON.stringify(fence) || previous.anchor !== witness.anchor) fail('signer already initialized'); return; }
      this.storage.sql.exec('INSERT INTO scheduler_completion_signer VALUES (1, ?)', JSON.stringify({ phase: 'verify', fence, anchor: witness.anchor, revision: 0, previous: null, receipt: null } satisfies State));
    });
  }
  async verifyNext(): Promise<void> {
    const state = this.state();
    if (!state || state.phase !== 'verify' || state.revision >= state.fence.end) fail('verification unavailable');
    await this.guard(state, true);
    const revision = state.revision + 1;
    const page = await this.source.historyPage({ id: state.fence.admissionId, epoch: state.fence.epoch, after: revision - 1, limit: 1,
      bookmark: state.fence.operationsBookmark, end: state.fence.end });
    if (!page || page.sourceOperationsIdentity!==state.fence.sourceOperationsIdentity || page.epoch !== state.fence.epoch || page.bookmark !== state.fence.operationsBookmark || page.end !== state.fence.end ||
        !Array.isArray(page.records) || page.records.length !== 1 || page.records[0]?.revision !== revision || typeof page.records[0].snapshot !== 'string' ||
        page.nextAfter !== (revision < state.fence.end ? revision : null)) fail('source page differs');
    const key = `scheduler-history-v2/${this.config.targetNamespace}/${this.config.migrationId}/${revision}.json`;
    const object = await this.destination.get(key);
    if (!object || !Number.isSafeInteger(object.size) || object.size < 1 || object.size > 8 * 1024 * 1024) fail('segment unavailable or oversized');
    const body = await object.text();
    if (encoder.encode(body).byteLength !== object.size) fail('segment size differs');
    const segment = await verifySchedulerHistorySegment(body, { sourceNamespace: this.config.sourceNamespace, targetNamespace: this.config.targetNamespace,
      migrationId: this.config.migrationId, epoch: this.config.epoch, keyId: this.config.keyId, firstRevision: revision, previousCommitment: state.previous }, this.config.historyKey);
    if (segment.records.length !== 1 || segment.records[0].revision !== revision || segment.records[0].snapshot !== page.records[0].snapshot) fail('segment differs from source');
    await this.guard(state, true);
    this.compareAndSet(state, { ...state, revision, previous: segment.commitment });
  }
  async issue(): Promise<{ receipt: string; end: number; finalCommitment: string; activationAuthorized: false; restoreAuthorized: false }> {
    let state = this.state();
    if (!state || state.revision !== state.fence.end || !state.previous) fail('receipt unavailable');
    await this.guard(state, state.phase === 'verify');
    if (state.phase === 'verify') {
      const anchor = this.anchorFields(state.anchor, state.fence);
      const fields = [DOMAIN, this.config.anchorId, this.config.sourceNamespace, this.config.targetNamespace, this.config.migrationId,
        this.config.epoch, this.config.keyId, state.fence.end, state.previous, anchor[14], this.config.receiptKeyId];
      const privateKey = await crypto.subtle.importKey('pkcs8', decode(this.config.receiptPrivateKey, 256), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, encoder.encode(JSON.stringify(fields)));
      const receipt = JSON.stringify([...fields, 'ecdsa-p256-sha256:' + hex(signature)]);
      // The shared verifier checks both signatures, distinct canonical keys,
      // pinned identity and the keyed history-key commitment.
      await verifyMigrationEvidence(state.anchor, receipt, this.config);
      await this.guard(state, true);
      const before = state; state = { ...state, phase: 'signed_pending', receipt }; this.compareAndSet(before, state);
    }
    if (!state.receipt) fail('receipt unavailable');
    await verifyMigrationEvidence(state.anchor, state.receipt, this.config);
    if (state.phase === 'signed_pending') {
      try { await this.receipts.put(this.marker(), state.receipt, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { /* Reconcile exact bytes below. */ }
    }
    const archived = await this.receipts.get(this.marker());
    if (!archived || !Number.isSafeInteger(archived.size) || archived.size < 1 || archived.size > 8192 || archived.size !== encoder.encode(state.receipt).byteLength || await archived.text() !== state.receipt) fail('receipt archive unavailable or differs');
    await this.guard(state, false);
    if (state.phase === 'signed_pending') { const before = state; state = { ...state, phase: 'issued' }; this.compareAndSet(before, state); }
    this.same(state);
    return { receipt: state.receipt!, end: state.fence.end, finalCommitment: state.previous!, activationAuthorized: false, restoreAuthorized: false };
  }
}
