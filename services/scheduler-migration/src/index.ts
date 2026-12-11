import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { SchedulerHistoryMigration, type MigrationFence, type MigrationSource } from '../../shared/scheduler-history-migration';

type SourceState = { epoch: number; bookmark: string; end: number; maintenance: boolean; outstanding: number };
type SourcePage = { sourceOperationsIdentity:string; records: Array<{ revision: number; snapshot: string }>; nextAfter: number | null; end: number; bookmark: string; epoch: number };
type SchedulerState = { revision: number; snapshot: string; pending: number; rebased: boolean; auditPending: number };
interface Env {
  MIGRATION: DurableObjectNamespace<MigrationState>;
  DESTINATION: R2Bucket;
  SOURCE_OPERATIONS: {
    sourceState(input: { id: string; epoch: number }): Promise<SourceState>;
    sourceStateWithLatest(input: { id: string; epoch: number }): Promise<{state:SourceState;latest:Omit<SourcePage,'sourceOperationsIdentity'>;sourceOperationsIdentity:string}>;
    historyPage(input: { id: string; epoch: number; after: number; limit: number; bookmark: string; end: number }): Promise<SourcePage>;
  };
  SOURCE_SCHEDULER: { currentBookmark(): Promise<string>; migrationCutoverObservation(): Promise<{bookmark:string;state:SchedulerState}> };
  SOURCE_OPERATIONS_NAMESPACE_ID: string; SOURCE_SCHEDULER_NAMESPACE_ID: string; SOURCE_ARCHIVE_BUCKET: string;
  TARGET_OPERATIONS_NAMESPACE_ID: string; TARGET_SCHEDULER_NAMESPACE_ID: string; TARGET_COORDINATOR_NAMESPACE_ID: string; DESTINATION_BUCKET: string;
  MIGRATION_ID: string; MIGRATION_KEY_ID: string; MIGRATION_KEY: string;
  SOURCE_ADMISSION_ID: string; SOURCE_EPOCH: string;
}

async function topology(env: Env): Promise<{ source: string; target: string }> {
  const namespaces = [env.SOURCE_OPERATIONS_NAMESPACE_ID, env.SOURCE_SCHEDULER_NAMESPACE_ID, env.TARGET_OPERATIONS_NAMESPACE_ID,
    env.TARGET_SCHEDULER_NAMESPACE_ID, env.TARGET_COORDINATOR_NAMESPACE_ID];
  if (namespaces.some(value => typeof value !== 'string' || !/^[a-f0-9]{32}$/.test(value)) || new Set(namespaces).size !== namespaces.length) throw new Error('invalid migration namespace topology');
  const buckets = [env.SOURCE_ARCHIVE_BUCKET, env.DESTINATION_BUCKET];
  if (buckets.some(value => typeof value !== 'string' || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(value)) || buckets[0] === buckets[1]) throw new Error('invalid migration archive topology');
  const digest = async (parts: string[]): Promise<string> => {
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(parts)));
    return `sha256:${Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('')}`;
  };
  return { source: await digest(['cygnus.scheduler-migration.source-topology.v1', namespaces[0], namespaces[1], buckets[0]]),
    target: await digest(['cygnus.scheduler-migration.target-topology.v1', namespaces[2], namespaces[3], namespaces[4], buckets[1]]) };
}

function epoch(env: Env): number {
  if (!/^[1-9][0-9]{0,15}$/.test(env.SOURCE_EPOCH)) throw new Error('invalid migration source epoch');
  const value = Number(env.SOURCE_EPOCH);
  if (!Number.isSafeInteger(value)) throw new Error('invalid migration source epoch');
  return value;
}

// These are private service bindings. Configuration identity is a deployment
// assertion; neither an RPC response nor this Worker proves the real Cloudflare
// namespace IDs or prevents a privileged rollback of the source deployment.
class SourceObserver implements MigrationSource {
  constructor(private env: Env, private namespaces: { source: string; target: string }) {}
  historyPage(input: { id: string; epoch: number; after: number; limit: number; bookmark: string; end: number }): Promise<SourcePage> {
    return this.env.SOURCE_OPERATIONS.historyPage(input);
  }
  async observe(): Promise<MigrationFence> {
    const id = this.env.SOURCE_ADMISSION_ID, sourceEpoch = epoch(this.env);
    if (typeof id !== 'string' || !id || id.length > 128) throw new Error('invalid source admission');
    const {state:ops,latest,sourceOperationsIdentity} = await this.env.SOURCE_OPERATIONS.sourceStateWithLatest({ id, epoch: sourceEpoch });
    if (!/^sha256:[0-9a-f]{64}$/.test(sourceOperationsIdentity) || !ops || ops.epoch !== sourceEpoch || ops.maintenance !== true || ops.outstanding !== 1 ||
        !Number.isSafeInteger(ops.end) || ops.end < 1 || typeof ops.bookmark !== 'string' || !ops.bookmark) throw new Error('source maintenance unavailable');
    const observed=await this.env.SOURCE_SCHEDULER.migrationCutoverObservation(), beforeBookmark=observed?.bookmark, scheduler=observed?.state;
    if (!beforeBookmark || !scheduler || scheduler.revision !== ops.end || scheduler.pending !== 0 ||
        scheduler.auditPending !== 0 || scheduler.rebased !== false || typeof scheduler.snapshot !== 'string' || scheduler.snapshot.length > 8 * 1024 * 1024 ||
        new TextEncoder().encode(scheduler.snapshot).byteLength > 4 * 1024 * 1024) throw new Error('source scheduler changed or is not drained');
    if (!latest || latest.epoch !== ops.epoch || latest.bookmark !== ops.bookmark || latest.end !== ops.end || latest.nextAfter !== null ||
        latest.records?.length !== 1 || latest.records[0].revision !== ops.end || latest.records[0].snapshot !== scheduler.snapshot) throw new Error('source scheduler and ledger differ');
    const [opsAfter, schedulerAfter] = await Promise.all([
      this.env.SOURCE_OPERATIONS.sourceState({ id, epoch: sourceEpoch }), this.env.SOURCE_SCHEDULER.currentBookmark(),
    ]);
    if (!opsAfter || opsAfter.epoch !== ops.epoch || opsAfter.bookmark !== ops.bookmark || opsAfter.end !== ops.end ||
        opsAfter.maintenance !== true || opsAfter.outstanding !== 1 || schedulerAfter !== beforeBookmark) throw new Error('source fence changed');
    return { sourceOperationsIdentity, sourceNamespace: this.namespaces.source, targetNamespace: this.namespaces.target, admissionId: id,
      epoch: sourceEpoch, operationsBookmark: ops.bookmark, schedulerBookmark: beforeBookmark, end: ops.end,
      maintenance: true, outstanding: 1, schedulerPending: 0, schedulerAuditPending: 0, schedulerRebased: false, schedulerMatchesLedger: true };
  }
}

export class MigrationState extends DurableObject<Env> {
  private migration!: SchedulerHistoryMigration;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const namespaces = await topology(env);
      this.migration = new SchedulerHistoryMigration(ctx.storage, new SourceObserver(env, namespaces), env.DESTINATION,
        { sourceNamespace: namespaces.source, targetNamespace: namespaces.target, migrationId: env.MIGRATION_ID, keyId: env.MIGRATION_KEY_ID, key: env.MIGRATION_KEY });
    });
  }
  begin() { return this.migration.begin(); }
  copyNext() { return this.migration.copyNext(); }
  verifyNext() { return this.migration.verifyNext(); }
  reverifyBegin() { return this.migration.reverifyBegin(); }
  status() { return this.migration.status(); }
}

// Only this named entrypoint is exposed, over an explicitly configured private
// service binding. It cannot initiate source admissions, activate or restore.
export class MigrationAdmin extends WorkerEntrypoint<Env> {
  #state() { return this.env.MIGRATION.getByName('migration'); }
  begin() { return this.#state().begin(); }
  copyNext() { return this.#state().copyNext(); }
  verifyNext() { return this.#state().verifyNext(); }
  reverifyBegin() { return this.#state().reverifyBegin(); }
  status() { return this.#state().status(); }
}

/** Read-only source evidence, bound only to the private migration witness. */
export class MigrationSourceEvidence extends WorkerEntrypoint<Env> {
  async observe() { return new SourceObserver(this.env, await topology(this.env)).observe(); }
  historyPage(input: { id: string; epoch: number; after: number; limit: number; bookmark: string; end: number }) {
    if (!input || input.id !== this.env.SOURCE_ADMISSION_ID || input.epoch !== epoch(this.env)) throw new Error('migration source admission differs');
    return this.env.SOURCE_OPERATIONS.historyPage(input);
  }
}

export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
