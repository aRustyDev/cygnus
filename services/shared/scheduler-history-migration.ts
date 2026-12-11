import { createSchedulerHistorySegment, verifySchedulerHistorySegment, type SchedulerHistorySegmentIdentity } from './scheduler-history-v2';

// Experimental library, deliberately not exposed through a Worker or binding.
// The caller must provide a trusted, independently fenced source adapter. This
// coordinator cannot prove Cloudflare routing, bucket locks or provider state.
export interface MigrationFence {
  sourceOperationsIdentity: string;
  sourceNamespace: string;
  targetNamespace: string;
  admissionId: string;
  epoch: number;
  operationsBookmark: string;
  schedulerBookmark: string;
  end: number;
  maintenance: boolean;
  outstanding: number;
  schedulerPending: number;
  schedulerAuditPending: number;
  schedulerRebased: boolean;
  schedulerMatchesLedger: boolean;
}
export interface MigrationSource {
  // Must verify the reserved recovery admission and independently read both
  // source objects; caller-supplied claims alone are not a fence.
  observe(): Promise<MigrationFence>;
  historyPage(input: { id: string; epoch: number; after: number; limit: number; bookmark: string; end: number }): Promise<{
    sourceOperationsIdentity:string; records: Array<{ revision: number; snapshot: string }>;
    nextAfter: number | null; end: number; bookmark: string; epoch: number;
  }>;
}
interface MigrationStorage {
  sql: { exec(query: string, ...bindings: (string | number | null)[]): { toArray(): unknown[] } };
  transactionSync<T>(operation: () => T): T;
}
interface MigrationArchive {
  put(key: string, value: string, options: { onlyIf: Headers }): Promise<unknown | null>;
  get(key: string): Promise<{ size: number; text(): Promise<string> } | null>;
}
interface MigrationConfig { sourceNamespace: string; targetNamespace: string; migrationId: string; keyId: string; key: string }
interface State {
  config: Omit<MigrationConfig, 'key'>;
  fence: MigrationFence;
  phase: 'copying' | 'verifying' | 'verified';
  nextRevision: number;
  previousCommitment: string | null;
  copyCommitment: string | null;
}

/** A resumable copy-and-verify primitive, not a migration activation protocol. */
export class SchedulerHistoryMigration {
  constructor(private storage: MigrationStorage, private source: MigrationSource, private archive: MigrationArchive, private config: MigrationConfig) {
    storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_migration (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)');
  }

  private state(): State | null {
    const row = this.storage.sql.exec('SELECT state FROM scheduler_migration WHERE id = 1').toArray()[0] as { state: string } | undefined;
    return row ? JSON.parse(row.state) as State : null;
  }

  private trustedConfig(): Omit<MigrationConfig, 'key'> {
    const { sourceNamespace, targetNamespace, migrationId, keyId } = this.config;
    const identifier = (value: unknown) => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
    if (![sourceNamespace, targetNamespace, migrationId, keyId].every(identifier) || sourceNamespace === targetNamespace) throw new Error('invalid migration configuration');
    return { sourceNamespace, targetNamespace, migrationId, keyId };
  }

  private validateFence(fence: MigrationFence): MigrationFence {
    const config = this.trustedConfig();
    if (!fence || !/^sha256:[0-9a-f]{64}$/.test(fence.sourceOperationsIdentity) || fence.sourceNamespace !== config.sourceNamespace || fence.targetNamespace !== config.targetNamespace ||
        typeof fence.admissionId !== 'string' || !fence.admissionId || fence.admissionId.length > 128 ||
        !Number.isSafeInteger(fence.epoch) || fence.epoch < 1 || !Number.isSafeInteger(fence.end) || fence.end < 1 ||
        typeof fence.operationsBookmark !== 'string' || !fence.operationsBookmark || fence.operationsBookmark.length > 1024 ||
        typeof fence.schedulerBookmark !== 'string' || !fence.schedulerBookmark || fence.schedulerBookmark.length > 1024 ||
        fence.maintenance !== true || fence.outstanding !== 1 || fence.schedulerPending !== 0 || fence.schedulerAuditPending !== 0 ||
        fence.schedulerRebased !== false || fence.schedulerMatchesLedger !== true) {
      throw new Error('migration source is not fenced');
    }
    return { sourceOperationsIdentity:fence.sourceOperationsIdentity, sourceNamespace: fence.sourceNamespace, targetNamespace: fence.targetNamespace, admissionId: fence.admissionId,
      epoch: fence.epoch, operationsBookmark: fence.operationsBookmark, schedulerBookmark: fence.schedulerBookmark,
      end: fence.end, maintenance: true, outstanding: 1, schedulerPending: 0, schedulerAuditPending: 0,
      schedulerRebased: false, schedulerMatchesLedger: true };
  }

  private async assertFence(expected: MigrationFence): Promise<void> {
    const current = this.validateFence(await this.source.observe());
    // Compare every field by value, not object property order.
    for (const key of Object.keys(expected) as (keyof MigrationFence)[]) {
      if (current[key] !== expected[key]) throw new Error('migration source changed');
    }
  }

  private compareAndSet(before: State, after: State): void {
    this.storage.transactionSync(() => {
      const current = this.state();
      if (JSON.stringify(current) !== JSON.stringify(before)) throw new Error('migration cursor changed');
      this.storage.sql.exec('UPDATE scheduler_migration SET state = ? WHERE id = 1', JSON.stringify(after));
    });
  }

  private identity(state: State): SchedulerHistorySegmentIdentity {
    return { ...state.config, epoch: state.fence.epoch, firstRevision: state.nextRevision, previousCommitment: state.previousCommitment };
  }

  private key(state: State): string {
    return `scheduler-history-v2/${state.config.targetNamespace}/${state.config.migrationId}/${state.nextRevision}.json`;
  }

  private async readArchive(key: string): Promise<string> {
    const archived = await this.archive.get(key);
    if (!archived || !Number.isSafeInteger(archived.size) || archived.size < 1 || archived.size > 8 * 1024 * 1024) throw new Error('migration archive unavailable or oversized');
    const content = await archived.text();
    if (new TextEncoder().encode(content).byteLength !== archived.size) throw new Error('migration archive size differs');
    return content;
  }

  private async record(state: State): Promise<{ revision: number; snapshot: string }> {
    const page = await this.source.historyPage({ id: state.fence.admissionId, epoch: state.fence.epoch,
      after: state.nextRevision - 1, limit: 1, bookmark: state.fence.operationsBookmark, end: state.fence.end });
    if (!page || page.sourceOperationsIdentity!==state.fence.sourceOperationsIdentity || page.epoch !== state.fence.epoch || page.bookmark !== state.fence.operationsBookmark || page.end !== state.fence.end ||
        !Array.isArray(page.records) || page.records.length !== 1 || page.records[0]?.revision !== state.nextRevision ||
        typeof page.records[0].snapshot !== 'string' ||
        page.nextAfter !== (state.nextRevision < state.fence.end ? state.nextRevision : null)) throw new Error('migration source page differs');
    return page.records[0];
  }

  async begin(): Promise<void> {
    const config = this.trustedConfig();
    const fence = this.validateFence(await this.source.observe());
    // Validate key and identity before writing any durable state.
    await createSchedulerHistorySegment({ ...config, epoch: fence.epoch, firstRevision: 1, previousCommitment: null }, [{ revision: 1, snapshot: '' }], this.config.key);
    await this.assertFence(fence);
    this.storage.transactionSync(() => {
      const old = this.state();
      if (old) {
        if (JSON.stringify(old.config) !== JSON.stringify(config) || JSON.stringify(old.fence) !== JSON.stringify(fence)) throw new Error('migration already exists');
        return;
      }
      const initial: State = { config, fence, phase: 'copying', nextRevision: 1, previousCommitment: null, copyCommitment: null };
      this.storage.sql.exec('INSERT INTO scheduler_migration (id, state) VALUES (1, ?)', JSON.stringify(initial));
    });
  }

  async copyNext(): Promise<void> {
    const state = this.state();
    if (!state || state.phase !== 'copying' || JSON.stringify(state.config) !== JSON.stringify(this.trustedConfig())) throw new Error('migration copy unavailable');
    await this.assertFence(state.fence);
    const record = await this.record(state);
    const identity = this.identity(state);
    const content = await createSchedulerHistorySegment(identity, [record], this.config.key);
    const key = this.key(state);
    // A dispatch error is ambiguous. A matching immutable object resolves both
    // lost acknowledgements and duplicate calls; absence or mismatch stops.
    try { await this.archive.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { /* reconcile below */ }
    if (await this.readArchive(key) !== content) throw new Error('migration archive unavailable or differs');
    const verified = await verifySchedulerHistorySegment(content, identity, this.config.key);
    await this.assertFence(state.fence);
    const last = state.nextRevision === state.fence.end;
    this.compareAndSet(state, { ...state, phase: last ? 'verifying' : 'copying', nextRevision: last ? 1 : state.nextRevision + 1,
      previousCommitment: last ? null : verified.commitment, copyCommitment: last ? verified.commitment : null });
  }

  async verifyNext(): Promise<void> {
    const state = this.state();
    if (!state || state.phase !== 'verifying' || JSON.stringify(state.config) !== JSON.stringify(this.trustedConfig())) throw new Error('migration verification unavailable');
    await this.assertFence(state.fence);
    const record = await this.record(state);
    const verified = await verifySchedulerHistorySegment(await this.readArchive(this.key(state)), this.identity(state), this.config.key);
    if (verified.records.length !== 1 || verified.records[0].revision !== record.revision || verified.records[0].snapshot !== record.snapshot) throw new Error('migration archive differs from source');
    await this.assertFence(state.fence);
    const last = state.nextRevision === state.fence.end;
    if (last && verified.commitment !== state.copyCommitment) throw new Error('migration chain differs');
    this.compareAndSet(state, { ...state, phase: last ? 'verified' : 'verifying', nextRevision: last ? state.nextRevision : state.nextRevision + 1,
      previousCommitment: verified.commitment });
  }

  // Recheck all retained segments against the same fenced source. This is an
  // observation, not permission to restore or activate a target namespace.
  async reverifyBegin(): Promise<void> {
    const state = this.state();
    if (!state || state.phase !== 'verified' || JSON.stringify(state.config) !== JSON.stringify(this.trustedConfig())) throw new Error('migration reverification unavailable');
    await this.assertFence(state.fence);
    this.compareAndSet(state, { ...state, phase: 'verifying', nextRevision: 1, previousCommitment: null });
  }

  async status(): Promise<{ phase: State['phase']; nextRevision: number; end: number; evidenceScope: 'historical'; currentArchiveVerified: false; activationAuthorized: false; restoreAuthorized: false }> {
    const state = this.state();
    if (!state || JSON.stringify(state.config) !== JSON.stringify(this.trustedConfig())) throw new Error('migration unavailable');
    await this.assertFence(state.fence);
    return { phase: state.phase, nextRevision: state.nextRevision, end: state.fence.end, evidenceScope: 'historical', currentArchiveVerified: false,
      activationAuthorized: false, restoreAuthorized: false };
  }
}
