import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from 'cloudflare:workers';
import type { Issuance } from '../../issuer/src/index';

type Consumer = { role: string; subject: string };
type Adoption = { version: number; jobId: string; deadline: number; consumers: Consumer[]; acknowledgements: Consumer[] };
interface Configuration {
  path: string;
  accountId: string;
  serviceTokenId: string;
  probeUrl: string;
  intervalSeconds: number;
  graceSeconds: number;
  refreshSeconds: number;
  consumers: Array<{ role: string; subject: string }>;
}
interface Job extends Configuration {
  jobId: string;
  state: 'reserved' | 'issuing' | 'needs_recovery' | 'recovering' | 'quarantining' | 'complete' | 'superseded';
  createdAt: number;
  previousExpiresAt: number;
  issuerEpoch?: number;
}
type SchedulerCapacity = { jobsLowerBound: number; scanCapped: boolean; estimatedSnapshotBytes: number; maxJobs: number; maxSnapshotBytes: number };
type StartBlocked = 'configuration_pending' | 'target_changed' | 'schedule_missing' | 'schedule_not_due' | 'legacy_enrollment' |
  'configuration_requires_reconciliation' | 'waiting_for_adoption' | 'duplicate_target' | 'target_busy' | 'history_capacity' | 'history_config_invalid';
type StartResult = { job: Job } | { blocked: StartBlocked };
interface KV {
  markManaged(input: { path: string; requestId?: string }): Promise<void>;
  quarantineRotation(input: { path: string; jobId: string; requestId: string }): Promise<void>;
  reserveRotation(input: { path: string; jobId: string }): Promise<{ version: number }>;
  getReceipt(input: { path: string; jobId: string; version: number }): Promise<string | null>;
  promoteRotation(input: { path: string; jobId: string; itemId: string; digest: string }): Promise<unknown>;
  cancelRotation(input: { path: string; jobId: string }): Promise<void>;
}
interface Adapter {
  ensureReady(): Promise<void>;
  findStagedVersion(input: { operationId: string }): Promise<{ itemId: string } | null>;
}
interface Issuer {
  issue(input: Issuance): Promise<{ itemId: string; digest: string }>;
  verify(input: Issuance, itemId: string): Promise<{ digest: string }>;
  inspectToken(input: { accountId: string; serviceTokenId: string }): Promise<{ createdAt: string; expiresAt: string | null }>;
}
type SourceManifest = { id: string; epoch: number; createdAt: string; path: string; accountId: string; serviceTokenId: string; probeUrl: string; consumers: Consumer[]; schedulerRevision: number; schedulerBookmark: string };
interface Env {
  OPERATIONS: {
    begin(input: { id: string; kind: string }): Promise<{ id: string; epoch: number }>;
    beginWorkflowLaunch(input: { id: string; jobId: string }): Promise<{ id: string; epoch: number }>;
    tryBeginWorkflowLaunch(input: { id: string; jobId: string }): Promise<{ status: 'busy' } | { status: 'admitted'; admission: { id: string; epoch: number } }>;
    assertEpoch(input: { id: string; epoch: number }): Promise<void>;
    finish(input: { id: string }): Promise<void>;
    publicationHighWater(input: { path: string }): Promise<number>;
    publicationRecord(input: { operationId: string }): Promise<{ operation_id: string; path: string; version: number; item_id: string; digest: string; completed: number } | null>;
    deletionStatus(input: { path: string; version: number }): Promise<unknown | null>;
    retirementTargetClear(input: { path: string; accountId: string; serviceTokenId: string }): Promise<boolean>;
    verifyRetirementPublication(input: { operationId: string; path: string; version: number; itemId: string; digest: string }): Promise<boolean>;
    quarantineTarget(input: { path: string; jobId: string; accountId: string; serviceTokenId: string }): Promise<void>;
    recordSchedulerHistory(input: { revision: number; snapshot: string }): Promise<void>;
    recordRetirementReadiness(input: { path: string; jobId: string; accountId: string; serviceTokenId: string; replacementJobId: string; requestId: string; checkedAt: string; version: number; acknowledged: Consumer[] }): Promise<void>;
  };
  RECOVERY_OPERATIONS: {
    finish(input: { id: string }): Promise<void>;
    beginQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string }): Promise<{ id: string; epoch: number }>;
    authorizeQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string; epoch: number }): Promise<{ schedulerRevision: number }>;
    beginSchedulerHistoryRecovery(input: { id: string }): Promise<{ id: string; epoch: number }>;
    recordSchedulerHistoryRecovery(input: { id: string; epoch: number; revision: number; snapshot: string }): Promise<void>;
    verifySchedulerRebase(input: { id: string; epoch: number; baseRevision: number; snapshot: string }): Promise<boolean>;
    consumeRestore(input: { id: string; target: 'vault' | 'scheduler' }): Promise<{ bookmark: string }>;
    recordRestoreBaseline(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }): Promise<void>;
    recordRestoreUndo(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }): Promise<void>;
    authorizeRestoreVerification(input: { id: string; target: 'vault' | 'scheduler' }): Promise<void>;
    recordRestoreVerified(input: { id: string; target: 'vault' | 'scheduler'; operator: string; requestId: string }): Promise<void>;
  };
  SCHEDULER: DurableObjectNamespace<RotationScheduler>;
  ROTATION_WORKFLOW: Workflow<{ jobId: string }>;
  KV: KV;
  ADAPTER: Adapter;
  ISSUER: Issuer;
  SOURCE_MANIFEST: { recoveryManifest(input: { id: string }): Promise<SourceManifest> };
  EVIDENCE_OPERATIONS: { recordReplacementEvidence(input: { id: string; epoch: number; evidence: { manifestId: string; replacementJobId: string; version: number; sourceEpoch: number; schedulerBookmark: string; schedulerRevision: number; vaultBookmark: string; checkedAt: string; acknowledged: Consumer[] } }): Promise<void> };
  VAULT_RECOVERY: { currentBookmark(): Promise<string>; verifyActive(input: { path: string }): Promise<{ version: number; itemId: string; digest: string }>; retirementTargetClear(input: { path: string }): Promise<boolean> };
  AUDIT: { record(input: Record<string, unknown>): Promise<void>; recordScheduler(input: Record<string, unknown>): Promise<void> };
  SCHEDULER_AUDIT_KEY?: string;
  ALLOWED_PROBE_HOSTS: string;
  SCHEDULER_HISTORY_MAX_JOBS?: string;
  SCHEDULER_HISTORY_MAX_BYTES?: string;
}

// This limits new rotations, not the size of existing snapshots or archives.
// In-flight work and recovery remain available after the limit is reached.
function schedulerHistoryJobLimit(value: string | undefined): number {
  if (value === undefined) return 10_000;
  if (!/^[1-9][0-9]{0,5}$/.test(value)) throw new Error('conflict: invalid scheduler history job limit');
  const limit = Number(value);
  if (limit > 100_000) throw new Error('conflict: invalid scheduler history job limit');
  return limit;
}

function schedulerHistoryByteLimit(value: string | undefined): number {
  if (value === undefined) return 2 * 1024 * 1024;
  if (!/^[1-9][0-9]{0,7}$/.test(value)) throw new Error('conflict: invalid scheduler history byte limit');
  const limit = Number(value);
  if (limit < 1024 || limit > 16 * 1024 * 1024) throw new Error('conflict: invalid scheduler history byte limit');
  return limit;
}

function validConsumers(consumers: Consumer[]): boolean {
  return Array.isArray(consumers) && consumers.length > 0 && consumers.length <= 100 &&
    consumers.every(c => c && typeof c.role === 'string' && c.role.length > 0 && typeof c.subject === 'string' && c.subject.length > 0) &&
    new Set(consumers.map(c => JSON.stringify([c.role, c.subject]))).size === consumers.length;
}

// Only these fields may cross the configuration persistence boundary. Legacy
// records are preserved for operator reconciliation rather than rewritten.
function strictConsumers(consumers: Consumer[]): boolean {
  return validConsumers(consumers) && consumers.every(c =>
    typeof c === 'object' && !Array.isArray(c) && Object.keys(c).sort().join(',') === 'role,subject');
}

function strictConfigShape(config: Configuration): boolean {
  return !!config && typeof config === 'object' && !Array.isArray(config) &&
    Object.keys(config).sort().join(',') === 'accountId,consumers,graceSeconds,intervalSeconds,path,probeUrl,refreshSeconds,serviceTokenId' &&
    [config.path, config.accountId, config.serviceTokenId, config.probeUrl].every(value => typeof value === 'string') &&
    [config.intervalSeconds, config.graceSeconds, config.refreshSeconds].every(Number.isSafeInteger) && strictConsumers(config.consumers);
}

// Preserve unexpected fields while permitting enrollment of pre-consumer schedules.
function reconfigurableOldConfig(old: Configuration, next: Configuration): boolean {
  if (!old || typeof old !== 'object' || Array.isArray(old)) return false;
  const noRoster = !Object.hasOwn(old, 'consumers') || (Array.isArray(old.consumers) && old.consumers.length === 0);
  return strictConfigShape(old) || (noRoster && strictConfigShape({ ...old, consumers: next.consumers }));
}

function snapshotConfig(config: Configuration): Configuration {
  let snapshot: Configuration;
  try { snapshot = structuredClone(config); } catch { throw new Error('invalid rotation configuration'); }
  if (!strictConfigShape(snapshot)) throw new Error('invalid rotation configuration');
  return snapshot;
}

function validConfig(config: Configuration, allowedHosts: string): boolean {
  try {
    const url = new URL(config.probeUrl);
    return strictConfigShape(config) && typeof config.path === 'string' && Boolean(config.path) && /^[0-9a-f]{32}$/i.test(config.accountId) &&
      /^[0-9a-f-]{36}$/i.test(config.serviceTokenId) && url.protocol === 'https:' &&
      !url.username && !url.password && !url.port &&
      allowedHosts.split(',').map((host) => host.trim().toLowerCase()).includes(url.hostname.toLowerCase()) &&
      Number.isSafeInteger(config.intervalSeconds) && Number.isSafeInteger(config.graceSeconds) &&
      Number.isSafeInteger(config.refreshSeconds) && config.refreshSeconds > 0 &&
      validConsumers(config.consumers) &&
      config.graceSeconds >= 3600 && config.graceSeconds <= 30 * 86400 &&
      config.graceSeconds > config.refreshSeconds + 30 && config.intervalSeconds > config.graceSeconds;
  } catch { return false; }
}

// These errors are created only at local, pre-commit policy checks. Their
// identity survives the synchronous SQLite rollback; external RPC errors and
// storage failures cannot impersonate them by matching an error message.
const schedulerRejections = new WeakSet<object>();
function rejected(message: string): Error { const error = new Error(message); schedulerRejections.add(error); return error; }
export function isSchedulerRejection(error: unknown): boolean { return typeof error === 'object' && error !== null && schedulerRejections.has(error); }

async function deliverSchedulerAudit(audit:Env['AUDIT'],event:Record<string,unknown>):Promise<void> {
  if (event.schedulerAuditV2 === true) await audit.recordScheduler(event);
  else await audit.record(event); // Pre-upgrade outbox events retain their original journal IDs.
}

export class RotationScheduler extends DurableObject<Env> {
  #v2Schema: boolean;
  constructor(ctx: DurableObjectState, env: Env, deferSchema = false) {
    super(ctx, env);
    this.#v2Schema = deferSchema;
    if (deferSchema) return;
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL, next_due INTEGER NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS pending_schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, path TEXT NOT NULL, state TEXT NOT NULL, job TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS adoption (path TEXT PRIMARY KEY, version INTEGER NOT NULL, job_id TEXT NOT NULL, deadline INTEGER NOT NULL, consumers TEXT NOT NULL, acknowledgements TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS history_revision (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL)`);
    const historyColumns = this.ctx.storage.sql.exec<{ name: string }>('PRAGMA table_info(history_revision)').toArray();
    if (!historyColumns.some(column => column.name === 'rebased')) this.ctx.storage.sql.exec('ALTER TABLE history_revision ADD COLUMN rebased INTEGER NOT NULL DEFAULT 0');
    if (!historyColumns.some(column => column.name === 'base_revision')) this.ctx.storage.sql.exec('ALTER TABLE history_revision ADD COLUMN base_revision INTEGER NOT NULL DEFAULT 0');
    this.ctx.storage.sql.exec(`INSERT OR IGNORE INTO history_revision (id, revision) VALUES (1, 0)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS history_outbox (revision INTEGER PRIMARY KEY, snapshot TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')`);
  }

  async currentBookmark(): Promise<string> { return this.ctx.storage.getCurrentBookmark(); }

  /** One private RPC preserves the two bookmark reads around the Scheduler snapshot. */
  async migrationCutoverObservation() {
    const before=await this.currentBookmark(),state=this.bridgeCutoverState(),after=await this.currentBookmark();
    if(!before || before!==after) throw new Error('conflict: scheduler migration bookmark changed');
    return {bookmark:before,state};
  }

  async reapplyQuarantine(input: { path: string; jobId: string; requestId: string; admissionId: string; epoch: number }): Promise<void> {
    input={...input};
    const { schedulerRevision } = await this.env.RECOVERY_OPERATIONS.authorizeQuarantineReapply({ id: input.admissionId, target: 'scheduler', path: input.path, jobId: input.jobId, epoch: input.epoch });
    const before=this.#snapshot(),history=JSON.stringify(this.ctx.storage.sql.exec('SELECT * FROM history_revision').toArray()),intent=await this.#auditIntent(['reapplyQuarantine',input,schedulerRevision,before,history],{requestId:input.requestId,path:input.path,phase:'rotation-quarantine-reapplied',jobId:input.jobId});
    this.ctx.storage.transactionSync(() => {
      if(this.#snapshot()!==before || JSON.stringify(this.ctx.storage.sql.exec('SELECT * FROM history_revision').toArray())!==history) throw new Error('conflict: scheduler changed');
      const sql = this.ctx.storage.sql;
      const schedules = sql.exec('SELECT path FROM schedules WHERE path = ? UNION SELECT path FROM pending_schedules WHERE path = ?', input.path, input.path).toArray();
      const jobs = sql.exec<{ id: string; job: string }>("SELECT id, job FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded')", input.path).toArray();
      for (const row of jobs) {
        const job = JSON.parse(row.job) as Job;
        job.state = 'superseded';
        sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', job.state, JSON.stringify(job), row.id);
      }
      sql.exec('DELETE FROM schedules WHERE path = ?', input.path);
      sql.exec('DELETE FROM pending_schedules WHERE path = ?', input.path);
      if (jobs.length || schedules.length) {
        sql.exec('UPDATE history_revision SET base_revision = CASE WHEN rebased = 0 AND revision < ? THEN ? ELSE base_revision END, rebased = CASE WHEN revision < ? THEN 1 ELSE rebased END, revision = MAX(revision, ?) WHERE id = 1', schedulerRevision, schedulerRevision, schedulerRevision, schedulerRevision);
        this.audit(input.requestId, input.path, 'rotation-quarantine-reapplied', input.jobId,true,intent);
      }
    });
  }

  async applyRestore(input: { id: string }): Promise<void> {
    const permit = await this.env.RECOVERY_OPERATIONS.consumeRestore({ id: input.id, target: 'scheduler' });
    // Persist a unique marker after the selected bookmark. Its absence after
    // restart proves the SQLite state crossed this point in the restore.
    this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS cygnus_restore_markers (id TEXT PRIMARY KEY)');
    this.ctx.storage.sql.exec('INSERT INTO cygnus_restore_markers (id) VALUES (?)', input.id);
    await this.ctx.storage.sync();
    const baseline = await this.ctx.storage.getCurrentBookmark();
    if (permit.bookmark >= baseline) throw new Error('conflict: restore bookmark does not precede marker');
    if (!this.ctx.storage.sql.exec('SELECT id FROM cygnus_restore_markers WHERE id = ?', input.id).toArray().length) throw new Error('conflict: restore marker missing');
    await this.env.RECOVERY_OPERATIONS.recordRestoreBaseline({ id: input.id, target: 'scheduler', bookmark: baseline });
    const undo = await this.ctx.storage.onNextSessionRestoreBookmark(permit.bookmark);
    try { await this.env.RECOVERY_OPERATIONS.recordRestoreUndo({ id: input.id, target: 'scheduler', bookmark: undo }); }
    finally { this.ctx.abort('Restore scheduled; maintenance remains active'); }
  }

  async verifyRestore(input: { id: string; operator: string; requestId: string }): Promise<void> {
    await this.env.RECOVERY_OPERATIONS.authorizeRestoreVerification({ id: input.id, target: 'scheduler' });
    const table = this.ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'cygnus_restore_markers'").toArray();
    if (table.length && this.ctx.storage.sql.exec('SELECT id FROM cygnus_restore_markers WHERE id = ?', input.id).toArray().length) {
      throw new Error('conflict: target has not crossed the restore marker');
    }
    await this.env.RECOVERY_OPERATIONS.recordRestoreVerified({ ...input, target: 'scheduler' });
  }

  async bookmarkForTime(timestamp: number): Promise<string> {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error('invalid bookmark time');
    return this.ctx.storage.getBookmarkForTime(timestamp);
  }

  protected admitMutation = async <T>(kind: string, operation: () => Promise<T>): Promise<T> => {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind });
    try {
      const result = await operation();
      await this.env.OPERATIONS.finish({ id });
      return result;
    } catch (cause) {
      // These errors are raised by local validation before an external mutation.
      if (cause instanceof Error && /^(invalid|conflict|forbidden|rotation schedule not found)/.test(cause.message)) {
        await this.env.OPERATIONS.finish({ id });
      }
      throw cause;
    }
  };

  async #auditIntent(value: unknown, envelope:{requestId:string;path:string;phase:string;jobId?:string}): Promise<{intent:string;keyId:string;auth:string} | undefined> {
    if (this.#v2Schema) return undefined;
    const encoded = JSON.stringify(value);
    if (typeof encoded !== 'string') throw new Error('invalid scheduler audit intent');
    // Canonicalize object keys; array ordering is part of the request.
    const canonical = (input: unknown): unknown => Array.isArray(input) ? input.map(canonical) : input && typeof input === 'object'
      ? Object.fromEntries(Object.entries(input).sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0).map(([k,v]) => [k,canonical(v)])) : input;
    const raw=this.env.SCHEDULER_AUDIT_KEY;
    if (typeof raw !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(raw) || atob(raw).length !== 32 || btoa(atob(raw)) !== raw) throw rejected('conflict: scheduler audit key unavailable');
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(raw),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const mac=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler-audit.intent.v1',canonical(JSON.parse(encoded))])));
    const keyId=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode('cygnus.scheduler-audit.key-id.v1'));
    const tag=(data:ArrayBuffer)=>'hmac-sha256:v2:'+Array.from(new Uint8Array(data),x=>x.toString(16).padStart(2,'0')).join('');
    const intent=tag(mac),id=tag(keyId);
    const auth=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler-audit.envelope.v1',envelope.requestId,envelope.path,envelope.phase,envelope.jobId ?? null,intent,id])));
    return {intent,keyId:id,auth:tag(auth)};
  }

  #pathAuditState(path:string):string {
    if(this.#v2Schema) return '';
    const sql=this.ctx.storage.sql;
    // The unique active-job index bounds this query independently of retained
    // historical jobs. Completed/superseded jobs touched explicitly by ID are
    // separately committed by their caller.
    const active=sql.exec("SELECT id,path,state,job FROM jobs WHERE path=? AND state NOT IN ('complete','superseded') ORDER BY id LIMIT 2",path).toArray();
    if(active.length>1) throw new Error('conflict: duplicate active scheduler jobs');
    return JSON.stringify({schedule:sql.exec('SELECT path,config,next_due FROM schedules WHERE path=?',path).toArray(),
      pending:sql.exec('SELECT path,config FROM pending_schedules WHERE path=?',path).toArray(),
      jobs:active,
      history:sql.exec('SELECT revision,rebased,base_revision FROM history_revision WHERE id=1').toArray(),
      adoption:sql.exec('SELECT path,version,job_id,deadline,consumers,acknowledgements FROM adoption WHERE path=?',path).toArray()});
  }

  // V2 binds a claim to the held Operations epoch; V1 stores no epoch.
  // Called synchronously inside each admitted mutation's SQLite transaction.
  protected assertMutationCommit = (): void => {};

  protected issuerClaimEpoch = (): number | undefined => undefined;

  protected audit = (requestId: string, path: string, phase: string, jobId?: string, historyChanged = true, proof?: {intent:string;keyId:string;auth:string}): void => {
    if (!proof || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof.intent) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof.keyId) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof.auth)) throw new Error('scheduler audit intent unavailable');
    const event = { requestId, path, phase, ...(jobId ? { jobId } : {}), intent:proof.intent, keyId:proof.keyId, auth:proof.auth, schedulerAuditV2: true };
    const payload=JSON.stringify(event),id=`scheduler:v2:${JSON.stringify([requestId,path,phase,jobId ?? null,proof.intent,proof.keyId])}`;
    const existing=this.ctx.storage.sql.exec<{event:string}>('SELECT event FROM audit_outbox WHERE id=?',id).toArray()[0];
    if (existing && existing.event!==payload) throw rejected('conflict: scheduler audit event ID collision');
    if (!existing) this.ctx.storage.sql.exec('INSERT INTO audit_outbox(id, event) VALUES(?, ?)',id,payload);
    if (!historyChanged) return;
    const sql = this.ctx.storage.sql;
    const revision = sql.exec<{ revision: number }>('UPDATE history_revision SET revision = revision + 1 WHERE id = 1 RETURNING revision').toArray()[0].revision;
    sql.exec('INSERT INTO history_outbox VALUES (?, ?)', revision, this.#snapshot());
  };

  #snapshot(): string {
    const sql = this.ctx.storage.sql;
    return JSON.stringify({ schedules: sql.exec('SELECT path, config, next_due FROM schedules ORDER BY path').toArray(),
      pendingSchedules: sql.exec('SELECT path, config FROM pending_schedules ORDER BY path').toArray(),
      jobs: sql.exec('SELECT id, path, state, job FROM jobs ORDER BY id').toArray(),
      adoption: sql.exec('SELECT path, version, job_id, deadline, consumers, acknowledgements FROM adoption ORDER BY path').toArray() });
  }

  // SQLite aggregates avoid materializing the entire snapshot merely to
  // enforce admission limits. Six bytes per input byte conservatively covers
  // JSON escaping; row overhead also covers property names and numbers.
  // This is an estimate of the present snapshot, not an archive-size bound.
  #historySizeEstimate(): number {
    const sql = this.ctx.storage.sql;
    const queries = [
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(id AS BLOB)) + LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(state AS BLOB)) + LENGTH(CAST(job AS BLOB))), 0) AS bytes FROM jobs',
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(config AS BLOB))), 0) AS bytes FROM schedules',
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(config AS BLOB))), 0) AS bytes FROM pending_schedules',
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(job_id AS BLOB)) + LENGTH(CAST(consumers AS BLOB)) + LENGTH(CAST(acknowledgements AS BLOB))), 0) AS bytes FROM adoption',
    ];
    let size = 256;
    for (const query of queries) {
      const row = sql.exec<{ count: number; bytes: number }>(query).toArray()[0];
      if (!row || !Number.isSafeInteger(row.count) || !Number.isSafeInteger(row.bytes) || row.count < 0 || row.bytes < 0) throw new Error('conflict: invalid scheduler history size');
      size += 6 * row.bytes + 256 * row.count;
    }
    if (!Number.isSafeInteger(size)) throw new Error('conflict: invalid scheduler history size');
    return size;
  }

  // This read-only estimate scans at most 100001 rows per table and returns no
  // identities or payloads. A capped scan is an unknown total, never a healthy
  // measurement. It measures the current snapshot, not total archive storage.
  historyCapacity(): SchedulerCapacity {
    const maxJobs = schedulerHistoryJobLimit(this.env.SCHEDULER_HISTORY_MAX_JOBS);
    const maxSnapshotBytes = schedulerHistoryByteLimit(this.env.SCHEDULER_HISTORY_MAX_BYTES);
    const queries = [
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(id AS BLOB)) + LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(state AS BLOB)) + LENGTH(CAST(job AS BLOB))), 0) AS bytes FROM (SELECT id, path, state, job FROM jobs LIMIT 100001)',
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(config AS BLOB))), 0) AS bytes FROM (SELECT path, config FROM schedules LIMIT 100001)',
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(config AS BLOB))), 0) AS bytes FROM (SELECT path, config FROM pending_schedules LIMIT 100001)',
      'SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(path AS BLOB)) + LENGTH(CAST(job_id AS BLOB)) + LENGTH(CAST(consumers AS BLOB)) + LENGTH(CAST(acknowledgements AS BLOB))), 0) AS bytes FROM (SELECT path, job_id, consumers, acknowledgements FROM adoption LIMIT 100001)',
    ];
    let size = 256, jobs = 0, capped = false;
    for (const [index, query] of queries.entries()) {
      const row = this.ctx.storage.sql.exec<{ count: number; bytes: number }>(query).toArray()[0];
      if (!row || !Number.isSafeInteger(row.count) || row.count < 0 || row.count > 100001 || !Number.isSafeInteger(row.bytes) || row.bytes < 0) throw new Error('invalid scheduler capacity');
      if (index === 0) jobs = row.count;
      capped ||= row.count === 100001;
      size += 6 * row.bytes + 256 * row.count;
    }
    if (!Number.isSafeInteger(size)) throw new Error('invalid scheduler capacity');
    return { jobsLowerBound: jobs, scanCapped: capped, estimatedSnapshotBytes: size, maxJobs, maxSnapshotBytes };
  }

  historyState(): { revision: number; snapshot: string; pending: number; rebased: boolean } {
    const sql = this.ctx.storage.sql;
    const revision = sql.exec<{ revision: number; rebased: number }>('SELECT revision, rebased FROM history_revision WHERE id = 1').toArray()[0];
    return { revision: revision.revision, rebased: !!revision.rebased,
      snapshot: this.#snapshot(), pending: sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM history_outbox').toArray()[0].count };
  }

  bridgeCutoverState(): { revision: number; snapshot: string; pending: number; rebased: boolean; auditPending: number } {
    return { ...this.historyState(), auditPending: this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM audit_outbox').toArray()[0].count };
  }

  async drainHistory(): Promise<void> {
    return this.admitMutation('scheduler-history-drain', async () => {
      const rows = this.ctx.storage.sql.exec<{ revision: number; snapshot: string }>('SELECT revision, snapshot FROM history_outbox ORDER BY revision LIMIT 100').toArray();
      for (const row of rows) {
        await this.env.OPERATIONS.recordSchedulerHistory(row);
        this.ctx.storage.sql.exec('DELETE FROM history_outbox WHERE revision = ? AND snapshot = ?', row.revision, row.snapshot);
      }
      if (rows.length === 100) await this.scheduleAudit(1000);
    });
  }

  async drainHistoryRecovery(input: { id: string; epoch: number }): Promise<{ pending: number }> {
    const rows = this.ctx.storage.sql.exec<{ revision: number; snapshot: string }>('SELECT revision, snapshot FROM history_outbox ORDER BY revision LIMIT 100').toArray();
    for (const row of rows) {
      await this.env.RECOVERY_OPERATIONS.recordSchedulerHistoryRecovery({ ...input, ...row });
      this.ctx.storage.sql.exec('DELETE FROM history_outbox WHERE revision = ? AND snapshot = ?', row.revision, row.snapshot);
    }
    return { pending: this.historyState().pending };
  }

  async resolveHistoryRebase(input: { id: string; epoch: number; requestId: string }): Promise<{ resolved: boolean; reason?: string }> {
    input={...input};
    const sql = this.ctx.storage.sql;
    const before = sql.exec<{ revision: number; rebased: number; base_revision: number }>('SELECT revision, rebased, base_revision FROM history_revision WHERE id = 1').toArray()[0];
    if (!before.rebased || !before.base_revision || this.historyState().pending) return { resolved: false, reason: 'scheduler rebase or history backlog requires reconciliation' };
    const snapshot = this.#snapshot();
    if (!await this.env.RECOVERY_OPERATIONS.verifySchedulerRebase({ id: input.id, epoch: input.epoch, baseRevision: before.base_revision, snapshot })) return { resolved: false, reason: 'scheduler differs from the independently archived baseline' };
    const intent=await this.#auditIntent(['resolveHistoryRebase',input,before,snapshot],{requestId:input.requestId,path:'scheduler',phase:'scheduler-rebase-reconciled'});
    return this.ctx.storage.transactionSync(() => {
      const current = sql.exec<{ revision: number; rebased: number; base_revision: number }>('SELECT revision, rebased, base_revision FROM history_revision WHERE id = 1').toArray()[0];
      if (current.revision !== before.revision || current.rebased !== 1 || current.base_revision !== before.base_revision || this.#snapshot() !== snapshot || this.historyState().pending) return { resolved: false, reason: 'scheduler changed during reconciliation' };
      sql.exec('UPDATE history_revision SET rebased = 0, base_revision = 0 WHERE id = 1');
      this.audit(input.requestId, 'scheduler', 'scheduler-rebase-reconciled',undefined,true,intent);
      return { resolved: true };
    });
  }

  async auditEvents(): Promise<Array<{ id: string; event: string }>> {
    return this.ctx.storage.sql.exec<{ id: string; event: string }>('SELECT id, event FROM audit_outbox ORDER BY rowid LIMIT 100').toArray();
  }

  async ackAudit(ids: string[]): Promise<void> {
    return this.admitMutation('scheduler-ackAudit', () => this.#ackAuditAdmitted(ids));
  }

  async #ackAuditAdmitted(ids: string[]): Promise<void> {
    this.ctx.storage.transactionSync(() => { for (const id of ids) this.ctx.storage.sql.exec('DELETE FROM audit_outbox WHERE id = ?', id); });
  }

  async ensureAuditDrain(): Promise<void> {
    return this.admitMutation('scheduler-ensureAuditDrain', () => this.#ensureAuditDrainAdmitted());
  }

  async #ensureAuditDrainAdmitted(): Promise<void> {
    if ((await this.auditEvents()).length) await this.scheduleAudit(1000);
  }

  protected scheduleAudit = async (delay: number): Promise<void> => {
    const deadline = Date.now() + delay;
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null || existing > deadline) await this.ctx.storage.setAlarm(deadline);
  };

  async alarm(): Promise<void> {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'rotation-alarm' });
    // Nested scheduler mutations and external audit/history writes carry their
    // own admissions. Once this invocation stops, release its outer fence even
    // if a pause rejected a nested admission or a nested result is uncertain.
    try { await this.#drainAlarm(); }
    finally { await this.env.OPERATIONS.finish({ id }); }
  }

  async #drainAlarm(): Promise<void> {
    await this.drainHistory();
    const events = await this.auditEvents();
    for (const entry of events) {
      try {
        await deliverSchedulerAudit(this.env.AUDIT,JSON.parse(entry.event) as Record<string, unknown>);
        await this.ackAudit([entry.id]);
      } catch {
        console.error(JSON.stringify({ event: 'rotation_audit_drain_failed' }));
        await this.scheduleAudit(60_000);
        throw new Error('audit delivery outcome uncertain');
      }
    }
    if ((await this.auditEvents()).length) await this.scheduleAudit(1000);
  }

  async configure(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    const snapshot = snapshotConfig(config);
    return this.admitMutation('scheduler-configure', () => this.#configureAdmitted(snapshot, requestId));
  }

  async #configureAdmitted(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    config=JSON.parse(JSON.stringify(config)) as Configuration;
    const previous=this.#pathAuditState(config.path),nextDue=this.#v2Schema?0:Date.now()+config.intervalSeconds*1000,intent=await this.#auditIntent(['configure',config,nextDue,previous],{requestId,path:config.path,phase:'rotation-configure-pending'});
    await this.scheduleAudit(1000);
    this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
      const sql = this.ctx.storage.sql;
      if(this.#pathAuditState(config.path)!==previous) throw rejected('conflict: scheduler changed');
      if (sql.exec("SELECT id FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded')", config.path).toArray().length)
        throw rejected('conflict: rotation job is active');
      const existing = sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', config.path).toArray()[0];
      if (existing) {
        const old = JSON.parse(existing.config) as Configuration;
        if (!reconfigurableOldConfig(old, config)) throw rejected('conflict: legacy configuration requires reconciliation');
        if (old.accountId.toLowerCase() !== config.accountId.toLowerCase() || old.serviceTokenId.toLowerCase() !== config.serviceTokenId.toLowerCase())
          throw rejected('conflict: disable the schedule before changing its service token');
      }
      const duplicate = sql.exec<{ path: string }>(`SELECT path FROM schedules WHERE path != ?
        AND lower(json_extract(config, '$.accountId')) = lower(?)
        AND lower(json_extract(config, '$.serviceTokenId')) = lower(?)`, config.path, config.accountId, config.serviceTokenId).toArray();
      if (duplicate.length) throw rejected('conflict: service token already has a rotation schedule');
      const current=sql.exec<{config:string;next_due:number}>('SELECT config,next_due FROM schedules WHERE path=?',config.path).toArray()[0];
      const pending=sql.exec<{config:string}>('SELECT config FROM pending_schedules WHERE path=?',config.path).toArray()[0];
      if (pending && !reconfigurableOldConfig(JSON.parse(pending.config) as Configuration, config))
        throw rejected('conflict: legacy pending configuration requires reconciliation');
      if(!this.#v2Schema && current?.config===JSON.stringify(config) && current.next_due===nextDue && pending?.config===current.config) return;
      sql.exec(`INSERT INTO schedules(path, config, next_due) VALUES(?, ?, ?)
        ON CONFLICT(path) DO UPDATE SET config=excluded.config, next_due=excluded.next_due`,
      config.path, JSON.stringify(config), this.#v2Schema?Date.now()+config.intervalSeconds*1000:nextDue);
      sql.exec(`INSERT INTO pending_schedules(path, config) VALUES(?, ?)
        ON CONFLICT(path) DO UPDATE SET config=excluded.config`, config.path, JSON.stringify(config));
      this.audit(requestId, config.path, 'rotation-configure-pending',undefined,true,intent);
    });
  }

  async activate(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    const snapshot = snapshotConfig(config);
    return this.admitMutation('scheduler-activate', () => this.#activateAdmitted(snapshot, requestId));
  }

  async #activateAdmitted(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    config=JSON.parse(JSON.stringify(config)) as Configuration;
    const previous=this.#pathAuditState(config.path),intent=await this.#auditIntent(['activate',config,previous],{requestId,path:config.path,phase:'rotation-configured'});
    await this.scheduleAudit(1000);
    this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
      const sql = this.ctx.storage.sql;
      if(this.#pathAuditState(config.path)!==previous) throw rejected('conflict: scheduler changed');
      const row = sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', config.path).toArray()[0];
      if (!row || row.config !== JSON.stringify(config)) throw rejected('conflict: rotation configuration changed');
      const pending = sql.exec<{ config: string }>('SELECT config FROM pending_schedules WHERE path = ?', config.path).toArray()[0];
      if (pending && pending.config !== row.config) throw rejected('conflict: rotation configuration changed');
      sql.exec('DELETE FROM pending_schedules WHERE path = ?', config.path);
      this.audit(requestId, config.path, 'rotation-configured',undefined,true,intent);
    });
  }

  async getSchedule(path: string): Promise<{ config: Configuration; nextDue: number; adoption: Adoption | null } | null> {
    const row = this.ctx.storage.sql.exec<{ config: string; next_due: number }>(
      'SELECT config, next_due FROM schedules WHERE path = ?', path,
    ).toArray()[0];
    return row ? { config: JSON.parse(row.config) as Configuration, nextDue: row.next_due, adoption: this.#adoptionValue(path) } : null;
  }

  adoption(path: string): Adoption | null { return this.#adoptionValue(path); }

  #adoptionValue(path: string): Adoption | null {
    const row = this.ctx.storage.sql.exec<{ version: number; job_id: string; deadline: number; consumers: string; acknowledgements: string }>(
      'SELECT version, job_id, deadline, consumers, acknowledgements FROM adoption WHERE path = ?', path).toArray()[0];
    return row ? { version: row.version, jobId: row.job_id, deadline: row.deadline,
      consumers: JSON.parse(row.consumers), acknowledgements: JSON.parse(row.acknowledgements) } : null;
  }

  async acknowledge(input: { path: string; version: number; role: string; subject: string; requestId: string }): Promise<Adoption> {
    return this.admitMutation('scheduler-acknowledge', () => this.#acknowledgeAdmitted(input));
  }

  async #acknowledgeAdmitted(input: { path: string; version: number; role: string; subject: string; requestId: string }): Promise<Adoption> {
    input={...input};
    const previous=this.#pathAuditState(input.path),jobId=this.#adoptionValue(input.path)?.jobId,intent=await this.#auditIntent(['acknowledge',input.path,input.version,input.role,input.subject,previous],{requestId:input.requestId,path:input.path,phase:'rotation-consumer-acknowledged',jobId});
    await this.scheduleAudit(1000);
    return this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
      if(this.#pathAuditState(input.path)!==previous) throw rejected('conflict: scheduler changed');
      const adoption = this.#adoptionValue(input.path);
      if (!adoption || adoption.version !== input.version) throw rejected('conflict: version is not the published rotation');
      const matches = (c: Consumer) => c.role === input.role && c.subject === input.subject;
      if (!adoption.consumers.some(matches)) throw rejected('forbidden: consumer is not registered');
      if (!adoption.acknowledgements.some(matches)) {
        adoption.acknowledgements.push({ role: input.role, subject: input.subject });
        this.ctx.storage.sql.exec('UPDATE adoption SET acknowledgements = ? WHERE path = ? AND version = ?', JSON.stringify(adoption.acknowledgements), input.path, input.version);
        this.audit(input.requestId, input.path, 'rotation-consumer-acknowledged', adoption.jobId,true,intent);
      }
      return adoption;
    });
  }

  async disable(path: string, expected: { accountId: string; serviceTokenId: string } | undefined = undefined, requestId: string = crypto.randomUUID()): Promise<void> {
    return this.admitMutation('scheduler-disable', () => this.#disableAdmitted(path, expected, requestId));
  }

  async #disableAdmitted(path: string, expected: { accountId: string; serviceTokenId: string } | undefined = undefined, requestId: string = crypto.randomUUID()): Promise<void> {
    if(expected) expected={...expected};
    const previous=this.#pathAuditState(path);
    const intent=await this.#auditIntent(['disable',path,expected ?? null,previous],{requestId,path,phase:'rotation-disabled'});
    await this.scheduleAudit(1000);
    this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
      const sql = this.ctx.storage.sql;
      if(this.#pathAuditState(path)!==previous) throw rejected('conflict: scheduler changed');
      const active = sql.exec<{ id: string }>(
        "SELECT id FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded') LIMIT 1", path,
      ).toArray()[0];
      if (active) throw rejected('conflict: rotation job is active');
      const adoption = this.#adoptionValue(path);
      if (adoption && adoption.acknowledgements.length !== adoption.consumers.length) throw rejected('conflict: waiting for consumer acknowledgements');
      const row = sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', path).toArray()[0];
      if (expected && (!row || !sameTarget(JSON.parse(row.config) as Configuration, expected))) throw rejected('conflict: rotation target changed');
      sql.exec('DELETE FROM schedules WHERE path = ?', path);
      sql.exec('DELETE FROM pending_schedules WHERE path = ?', path);
      this.audit(requestId, path, 'rotation-disabled',undefined,true,intent);
    });
  }

  async due(): Promise<string[]> {
    return this.ctx.storage.sql.exec<{ path: string }>('SELECT path FROM schedules WHERE next_due <= ? AND path NOT IN (SELECT path FROM pending_schedules)', Date.now()).toArray().map((row) => row.path);
  }

  async active(): Promise<Job[]> {
    return this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE state NOT IN ('complete', 'superseded')").toArray().map((row) => JSON.parse(row.job) as Job);
  }

  async adoptionDeadlines(): Promise<string[]> {
    return this.ctx.storage.sql.exec<{ path: string }>(`SELECT path FROM adoption WHERE deadline <= ?
      AND json_array_length(acknowledgements) < json_array_length(consumers)`, Date.now()).toArray().map(row => row.path);
  }

  async start(path: string, expected: { accountId: string; serviceTokenId: string } | undefined = undefined, requestId: string = crypto.randomUUID()): Promise<Job> {
    const result = await this.admitMutation('scheduler-start', () => this.#startAdmitted(path, expected, requestId, false));
    if ('blocked' in result) throw new Error('rotation job unexpectedly blocked');
    return result.job;
  }

  async startDue(path: string): Promise<StartResult> {
    return this.admitMutation('scheduler-start', () => this.#startAdmitted(path, undefined, crypto.randomUUID(), true));
  }

  async #startAdmitted(path: string, expected: { accountId: string; serviceTokenId: string } | undefined, requestId: string, reportBlocked: boolean): Promise<StartResult> {
    if(expected) expected={...expected};
    const previous=this.#pathAuditState(path),activeBefore=this.ctx.storage.sql.exec<{job:string}>("SELECT job FROM jobs WHERE path=? AND state NOT IN ('complete','superseded') LIMIT 1",path).toArray()[0];
    const createdAt=Date.now(),newJobId=crypto.randomUUID(),auditJobId=activeBefore?(JSON.parse(activeBefore.job) as Job).jobId:newJobId;
    const intent=await this.#auditIntent(['start',path,expected ?? null,reportBlocked,previous,activeBefore?null:createdAt],{requestId,path,phase:'rotation-started',jobId:auditJobId});
    await this.scheduleAudit(1000);
    return this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
    if(this.#pathAuditState(path)!==previous) throw rejected('conflict: scheduler changed');
    const blocked = (reason: StartBlocked, message: string): StartResult => {
      if (reportBlocked) return { blocked: reason };
      throw new Error(message);
    };
    if (reportBlocked) {
      const schedule = this.ctx.storage.sql.exec<{ next_due: number }>('SELECT next_due FROM schedules WHERE path = ?', path).toArray()[0];
      if (!schedule) return blocked('schedule_missing', 'rotation schedule not found');
      if (schedule.next_due > Date.now()) return blocked('schedule_not_due', 'conflict: rotation schedule is not due');
    }
    if (this.ctx.storage.sql.exec('SELECT path FROM pending_schedules WHERE path = ?', path).toArray().length)
      return blocked('configuration_pending', 'conflict: rotation configuration is not activated');
    const existing = this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded')", path).toArray()[0];
    if (existing) {
      const job = JSON.parse(existing.job) as Job;
      if (expected && !sameTarget(job, expected)) return blocked('target_changed', 'conflict: rotation target changed');
      // Rediscovery is an auditable request but does not change the logical
      // scheduler state, so it must not produce another full history copy.
      this.audit(requestId, path, 'rotation-started', job.jobId, false,intent);
      return { job };
    }
    const row = this.ctx.storage.sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', path).toArray()[0];
    if (!row) return blocked('schedule_missing', 'rotation schedule not found');
    const config = JSON.parse(row.config) as Configuration;
    if (!Array.isArray(config.consumers) || config.consumers.length === 0) return blocked('legacy_enrollment', 'conflict: legacy schedule requires consumer enrollment');
    if (!strictConfigShape(config)) return blocked('configuration_requires_reconciliation', 'conflict: legacy configuration requires reconciliation');
    const adoption = this.#adoptionValue(path);
    if (adoption && adoption.acknowledgements.length !== adoption.consumers.length) {
      return blocked('waiting_for_adoption', 'conflict: waiting for consumer acknowledgements');
    }
    if (expected && !sameTarget(config, expected)) return blocked('target_changed', 'conflict: rotation target changed');
    // Fail closed for duplicate schedules created by an older deployment.
    const owners = this.ctx.storage.sql.exec<{ path: string }>(`SELECT path FROM schedules
      WHERE lower(json_extract(config, '$.accountId')) = lower(?) AND lower(json_extract(config, '$.serviceTokenId')) = lower(?)`,
    config.accountId, config.serviceTokenId).toArray();
    if (owners.length !== 1) return blocked('duplicate_target', 'conflict: service token has multiple rotation schedules');
    const otherJobs = this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE state NOT IN ('complete', 'superseded')").toArray();
    if (otherJobs.some(({ job }) => {
      const active = JSON.parse(job) as Job;
      return active.accountId.toLowerCase() === config.accountId.toLowerCase() && active.serviceTokenId.toLowerCase() === config.serviceTokenId.toLowerCase();
    })) return blocked('target_busy', 'conflict: service token has an active rotation');
    // Check atomically before reserving an issuer job. Never reject an
    // already-reserved job: it may need to finish an external side effect.
    let limit: number;
    let bytes: number;
    try {
      limit = schedulerHistoryJobLimit(this.env.SCHEDULER_HISTORY_MAX_JOBS);
      bytes = schedulerHistoryByteLimit(this.env.SCHEDULER_HISTORY_MAX_BYTES);
    } catch {
      // A malformed local setting is a known pre-issuance no-op. Returning it
      // explicitly prevents Cron from mistaking it for a lost RPC reply.
      return blocked('history_config_invalid', 'conflict: invalid scheduler history limits');
    }
    const count = this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM (SELECT 1 FROM jobs LIMIT ?)', limit).toArray()[0].count;
    const job: Job = { ...config, jobId: newJobId, state: 'reserved', createdAt,
      previousExpiresAt: 0 };
    const encoder = new TextEncoder();
    // Reserve room for the job, its possible adoption roster/acks, and the
    // eventual completion of already-active jobs. This deliberately
    // overestimates ordinary JSON escaping; recovery is never truncated.
    const futureAdoption = (candidate: Job) => 6 * (
      encoder.encode(JSON.stringify(candidate.consumers ?? [])).byteLength * 2 +
      encoder.encode(candidate.path).byteLength + encoder.encode(candidate.jobId).byteLength
    ) + 1024;
    const newJobBytes = 6 * encoder.encode(JSON.stringify(job)).byteLength + 6 * encoder.encode(job.path).byteLength + 1024;
    const estimated = this.#historySizeEstimate() + newJobBytes + futureAdoption(job) +
      otherJobs.reduce((sum, row) => sum + futureAdoption(JSON.parse(row.job) as Job), 0);
    if (count >= limit || !Number.isSafeInteger(estimated) || estimated >= bytes) return blocked('history_capacity', 'conflict: scheduler retained history capacity reached');
    if (count + 1 >= Math.ceil(limit * 0.8) || estimated >= Math.floor(bytes * 0.8)) {
      console.warn(JSON.stringify({ event: 'rotation_scheduler_history_capacity_warning', path }));
    }
    this.ctx.storage.sql.exec('INSERT INTO jobs(id, path, state, job) VALUES(?, ?, ?, ?)', job.jobId, path, job.state, JSON.stringify(job));
    this.audit(requestId, path, 'rotation-started', job.jobId,true,intent);
    return { job };
    });
  }

  async get(jobId: string): Promise<Job | null> {
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    return row ? JSON.parse(row.job) as Job : null;
  }

  async quarantine(jobId: string, requestId: string): Promise<Job> {
    return this.admitMutation('scheduler-quarantine', async () => {
      const before=this.ctx.storage.sql.exec<{job:string}>('SELECT job FROM jobs WHERE id=?',jobId).toArray()[0]?.job ?? null;
      const path=before ? (JSON.parse(before) as Job).path : '';
      const pathState=this.#pathAuditState(path);
      const schedule=this.ctx.storage.sql.exec<{config:string}>('SELECT config FROM schedules WHERE path=?',path).toArray()[0]?.config ?? null;
      const pending=this.ctx.storage.sql.exec<{config:string}>('SELECT config FROM pending_schedules WHERE path=?',path).toArray()[0]?.config ?? null;
      const intent=await this.#auditIntent(['quarantine',jobId,before,schedule,pending,pathState],{requestId,path,phase:'rotation-quarantined',jobId});
      await this.scheduleAudit(1000);
      return this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
        const sql = this.ctx.storage.sql;
        const row = sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
        if (!row) throw new Error('job not found');
        if(row.job!==before || this.#pathAuditState(path)!==pathState || (sql.exec<{config:string}>('SELECT config FROM schedules WHERE path=?',path).toArray()[0]?.config ?? null)!==schedule || (sql.exec<{config:string}>('SELECT config FROM pending_schedules WHERE path=?',path).toArray()[0]?.config ?? null)!==pending) throw new Error('conflict: scheduler changed');
        const job = JSON.parse(row.job) as Job;
        if (job.state !== 'quarantining' && job.state !== 'superseded') throw new Error('conflict: quarantine has not started');
        job.state = 'superseded';
        sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', job.state, JSON.stringify(job), jobId);
        sql.exec('DELETE FROM schedules WHERE path = ?', job.path);
        sql.exec('DELETE FROM pending_schedules WHERE path = ?', job.path);
        this.audit(requestId, job.path, 'rotation-quarantined', jobId,true,intent);
        return job;
      });
    });
  }

  async beginQuarantine(jobId: string, requestId: string): Promise<Job> {
    return this.admitMutation('scheduler-beginQuarantine', async () => {
      const before=this.ctx.storage.sql.exec<{job:string}>('SELECT job FROM jobs WHERE id=?',jobId).toArray()[0]?.job ?? null;
      const path=before ? (JSON.parse(before) as Job).path : '',pathState=this.#pathAuditState(path);
      const intent=await this.#auditIntent(['beginQuarantine',jobId,before,pathState],{requestId,path,phase:'rotation-quarantining',jobId});
      await this.scheduleAudit(1000);
      return this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
        const sql = this.ctx.storage.sql;
        const row = sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
        if (!row) throw new Error('job not found');
        if(row.job!==before || this.#pathAuditState(path)!==pathState) throw new Error('conflict: scheduler changed');
        const job = JSON.parse(row.job) as Job;
        if (job.state === 'complete') throw new Error('conflict: completed rotation cannot be quarantined');
        if (job.state !== 'superseded') {
          job.state = 'quarantining';
          sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', job.state, JSON.stringify(job), jobId);
          this.audit(requestId, job.path, 'rotation-quarantining', jobId,true,intent);
        }
        return job;
      });
    });
  }

  async enrollLegacy(input: { jobId: string; consumers: Consumer[]; requestId: string }): Promise<Job> {
    let snapshot: typeof input;
    try { snapshot = structuredClone(input); } catch { throw new Error('invalid consumers'); }
    if (!snapshot || !strictConsumers(snapshot.consumers)) throw new Error('invalid consumers');
    return this.admitMutation('scheduler-enrollLegacy', () => this.#enrollLegacyAdmitted(snapshot));
  }

  async #enrollLegacyAdmitted(input: { jobId: string; consumers: Consumer[]; requestId: string }): Promise<Job> {
    input=JSON.parse(JSON.stringify(input)) as typeof input;
    if (!validConsumers(input.consumers)) throw new Error('invalid consumers');
    const before=this.ctx.storage.sql.exec<{job:string}>('SELECT job FROM jobs WHERE id=?',input.jobId).toArray()[0]?.job ?? null;
    const path=before ? (JSON.parse(before) as Job).path : '',pathState=this.#pathAuditState(path);
    const intent=await this.#auditIntent(['enrollLegacy',input.jobId,input.consumers,before,pathState],{requestId:input.requestId,path,phase:'rotation-consumers-enrolled',jobId:input.jobId});
    await this.scheduleAudit(1000);
    return this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
      const sql = this.ctx.storage.sql;
      const row = sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', input.jobId).toArray()[0];
      if (!row) throw new Error('job not found');
      if(row.job!==before || this.#pathAuditState(path)!==pathState) throw new Error('conflict: scheduler changed');
      const job = JSON.parse(row.job) as Job;
      if (job.state === 'complete' || job.state === 'superseded' || validConsumers(job.consumers)) throw new Error('conflict: job does not require enrollment');
      const schedule = sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', job.path).toArray()[0];
      if (!schedule) throw new Error('conflict: rotation schedule missing');
      const config = JSON.parse(schedule.config) as Configuration;
      if (!sameTarget(config, job)) throw rejected('conflict: rotation target changed');
      // Legacy enrollment must not erase unrecognized fields from either row.
      const jobFields = new Set(['path', 'accountId', 'serviceTokenId', 'probeUrl', 'intervalSeconds', 'graceSeconds', 'refreshSeconds', 'consumers', 'jobId', 'state', 'createdAt', 'previousExpiresAt', 'issuerEpoch']);
      const missingOrEmpty = (value: unknown) => value === undefined || (Array.isArray(value) && value.length === 0);
      const identity = (consumer: Consumer) => JSON.stringify([consumer.role, consumer.subject]);
      const sameRoster = (a: Consumer[], b: Consumer[]) => {
        const left = a.map(identity).sort(), right = b.map(identity).sort();
        return left.length === right.length && left.every((value, index) => value === right[index]);
      };
      if (Object.keys(job).some(key => !jobFields.has(key)) || !missingOrEmpty(job.consumers) ||
          !reconfigurableOldConfig(config, { ...config, consumers: input.consumers }) ||
          (!missingOrEmpty(config.consumers) && !sameRoster(config.consumers, input.consumers)))
        throw rejected('conflict: legacy configuration requires reconciliation');
      const consumers = missingOrEmpty(config.consumers) ? input.consumers : config.consumers;
      job.consumers = consumers;
      config.consumers = consumers;
      sql.exec('UPDATE jobs SET job = ? WHERE id = ?', JSON.stringify(job), job.jobId);
      sql.exec('UPDATE schedules SET config = ? WHERE path = ?', JSON.stringify(config), job.path);
      this.audit(input.requestId, job.path, 'rotation-consumers-enrolled', job.jobId,true,intent);
      return job;
    });
  }

  async claimIssuer(jobId: string): Promise<Job | null> {
    return this.admitMutation('scheduler-claimIssuer', () => this.#claimIssuerAdmitted(jobId));
  }

  async #claimIssuerAdmitted(jobId: string): Promise<Job | null> {
    const before=this.ctx.storage.sql.exec<{job:string}>('SELECT job FROM jobs WHERE id=?',jobId).toArray()[0]?.job ?? null;
    const path=before ? (JSON.parse(before) as Job).path : '',pathState=this.#pathAuditState(path);
    const claimedAt=Date.now(),intent=await this.#auditIntent(['claimIssuer',jobId,claimedAt,before,pathState],{requestId:jobId,path,phase:'rotation-issuing',jobId});
    await this.scheduleAudit(1000);
    return this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    if((row?.job ?? null)!==before || this.#pathAuditState(path)!==pathState) throw new Error('conflict: scheduler changed');
    const job = row ? JSON.parse(row.job) as Job : null;
    if (!job || job.state !== 'reserved') return null;
    if (!validConsumers(job.consumers)) throw new Error('conflict: job requires consumer enrollment');
    const others = this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE id != ? AND state NOT IN ('complete', 'superseded')", jobId).toArray();
    if (others.some(({ job: value }) => sameTarget(job, JSON.parse(value) as Job)))
      throw new Error('conflict: service token has another active rotation');
    job.state = 'issuing';
    job.previousExpiresAt = claimedAt + job.graceSeconds * 1000;
    const epoch=this.issuerClaimEpoch();
    if(epoch!==undefined) job.issuerEpoch=epoch;
    this.ctx.storage.sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', job.state, JSON.stringify(job), jobId);
    this.audit(jobId, job.path, 'rotation-issuing', jobId,true,intent);
    return job;
    });
  }

  async setState(jobId: string, state: 'needs_recovery' | 'recovering' | 'complete' | 'superseded', requestId = jobId, version?: number): Promise<void> {
    return this.admitMutation('scheduler-setState', () => this.#setStateAdmitted(jobId, state, requestId, version));
  }

  async #setStateAdmitted(jobId: string, state: 'needs_recovery' | 'recovering' | 'complete' | 'superseded', requestId = jobId, version?: number): Promise<void> {
    await this.scheduleAudit(1000);
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    const job = row ? JSON.parse(row.job) as Job : null;
    if (!job || job.state === 'complete' || job.state === 'superseded' || job.state === 'quarantining') return;
    if (state === 'complete' && (!Number.isSafeInteger(version) || !version || !Array.isArray(job.consumers) || !job.consumers.length)) throw new Error('conflict: published version or consumers missing');
    const pathState=this.#pathAuditState(job.path),completedAt=state==='complete' && !this.#v2Schema?Date.now():null,intent=await this.#auditIntent(['setState',jobId,state,version ?? null,row!.job,completedAt,pathState],{requestId,path:job.path,phase:`rotation-${state}`,jobId});
    job.state = state;
    this.ctx.storage.transactionSync(() => {
      this.assertMutationCommit();
      if(this.ctx.storage.sql.exec<{job:string}>('SELECT job FROM jobs WHERE id=?',jobId).toArray()[0]?.job!==row!.job || this.#pathAuditState(job.path)!==pathState) throw new Error('conflict: scheduler changed');
      this.ctx.storage.sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', state, JSON.stringify(job), jobId);
      if (state === 'complete') {
        this.ctx.storage.sql.exec('UPDATE schedules SET next_due = ? WHERE path = ?', (this.#v2Schema?Date.now():completedAt!) + job.intervalSeconds * 1000, job.path);
        this.ctx.storage.sql.exec(`INSERT INTO adoption(path, version, job_id, deadline, consumers, acknowledgements) VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(path) DO UPDATE SET version=excluded.version, job_id=excluded.job_id, deadline=excluded.deadline, consumers=excluded.consumers, acknowledgements=excluded.acknowledgements`,
          job.path, version!, job.jobId, job.previousExpiresAt - job.refreshSeconds * 1000, JSON.stringify(job.consumers), '[]');
      }
      this.audit(requestId, job.path, `rotation-${state}`, jobId,true,intent);
    });
  }
}

// Bind only to the trusted monitor; this entrypoint is not public HTTP.
export class SchedulerMetrics extends WorkerEntrypoint<Env> {
  async historyCapacity(): Promise<SchedulerCapacity> { return scheduler(this.env).historyCapacity(); }
}

export class SchedulerRecovery extends WorkerEntrypoint<Env> {
  async bridgeCutoverState() { return scheduler(this.env).bridgeCutoverState(); }
  async migrationCutoverObservation() { return scheduler(this.env).migrationCutoverObservation(); }
  async historyState() { return scheduler(this.env).historyState(); }
  async currentBookmark(): Promise<string> { return scheduler(this.env).currentBookmark(); }
  async drainHistory(): Promise<{ pending: number }> {
    const id = crypto.randomUUID();
    const admission = await this.env.RECOVERY_OPERATIONS.beginSchedulerHistoryRecovery({ id });
    const result = await scheduler(this.env).drainHistoryRecovery({ id, epoch: admission.epoch });
    await this.env.RECOVERY_OPERATIONS.finish({ id });
    return result;
  }
  async resolveRebase(input: { requestId: string }): Promise<{ resolved: boolean; reason?: string }> {
    const id = crypto.randomUUID();
    const admission = await this.env.RECOVERY_OPERATIONS.beginSchedulerHistoryRecovery({ id });
    const result = await scheduler(this.env).resolveHistoryRebase({ id, epoch: admission.epoch, requestId: input.requestId });
    await this.env.RECOVERY_OPERATIONS.finish({ id });
    return result;
  }
  async reapplyQuarantine(input: { path: string; jobId: string; requestId: string }): Promise<void> {
    const id = crypto.randomUUID();
    const admission = await this.env.RECOVERY_OPERATIONS.beginQuarantineReapply({ id, target: 'scheduler', path: input.path, jobId: input.jobId });
    await scheduler(this.env).reapplyQuarantine({ ...input, admissionId: id, epoch: admission.epoch });
    await this.env.RECOVERY_OPERATIONS.finish({ id });
  }
  async applyRestore(input: { id: string }): Promise<void> { return scheduler(this.env).applyRestore(input); }
  async verifyRestore(input: { id: string; operator: string; requestId: string }): Promise<void> { return scheduler(this.env).verifyRestore(input); }
  async bookmarkForTime(input: { timestamp: number }): Promise<string> { return scheduler(this.env).bookmarkForTime(input.timestamp); }
}

/** Read-only cutover evidence for a fresh namespace, bound only to its operator gateway. */
export class RecoveryTarget extends WorkerEntrypoint<Env> {
  async verifyReplacement(input: { manifestId: string; replacementJobId: string }) {
    if (!input.manifestId || !input.replacementJobId) throw new Error('invalid recovery verification');
    const admissionId = crypto.randomUUID();
    // The target must be operational: if source and target refer to the same
    // sealed Operations object this fails before any evidence can be returned.
    const admission = await this.env.OPERATIONS.begin({ id: admissionId, kind: 'recovery-replacement-verification' });
    try {
      const manifest = await this.env.SOURCE_MANIFEST.recoveryManifest({ id: input.manifestId });
      if (!manifest || manifest.id !== input.manifestId || !validConsumers(manifest.consumers) || !Number.isFinite(Date.parse(manifest.createdAt))) throw new Error('conflict: source manifest invalid');
      const schedulerBookmark = await scheduler(this.env).currentBookmark();
      const [vaultBookmark, initialHistory] = await Promise.all([
        this.env.VAULT_RECOVERY.currentBookmark(), scheduler(this.env).historyState(),
      ]);
      const schedulerEvidence = recoverySchedulerEvidence(initialHistory, input.replacementJobId);
      const job = schedulerEvidence.job;
      if (!job || job.state !== 'complete' || job.path === manifest.path ||
          job.accountId.toLowerCase() !== manifest.accountId.toLowerCase() ||
          job.serviceTokenId.toLowerCase() === manifest.serviceTokenId.toLowerCase() || job.probeUrl !== manifest.probeUrl ||
          !validConsumers(job.consumers)) throw new Error('conflict: replacement target differs from source requirements');
      const key = (c: Consumer) => JSON.stringify([c.role, c.subject]);
      const required = new Set(manifest.consumers.map(key));
      if (job.consumers.length !== required.size || job.consumers.some(c => !required.has(key(c)))) throw new Error('conflict: replacement consumer roster differs');
      const adoption = schedulerEvidence.adoption;
      if (!adoption || adoption.jobId !== job.jobId || !validConsumers(adoption.consumers) ||
          adoption.consumers.length !== required.size || adoption.consumers.some(c => !required.has(key(c))) ||
          !Array.isArray(adoption.acknowledgements) || adoption.acknowledgements.some(c => !c || typeof c.role !== 'string' || typeof c.subject !== 'string' || !required.has(key(c))) ||
          new Set(adoption.acknowledgements.map(key)).size !== adoption.acknowledgements.length) throw new Error('conflict: replacement adoption state is invalid');
      if (adoption.acknowledgements.length !== required.size) {
        return { ready: false as const, reason: 'consumer_adoption_incomplete' as const, sourceResumeAuthorized: false as const };
      }
      const provider = await this.env.ISSUER.inspectToken(job);
      const providerCreated = Date.parse(provider.createdAt);
      if (!Number.isFinite(providerCreated) || providerCreated <= Date.parse(manifest.createdAt)) throw new Error('conflict: replacement token was not created after source manifest');
      const requiredLifetime = Date.now() + (job.intervalSeconds + job.graceSeconds) * 1000;
      const expires = provider.expiresAt === null ? Infinity : Date.parse(provider.expiresAt);
      if (!Number.isSafeInteger(requiredLifetime) || (provider.expiresAt !== null && !Number.isFinite(expires)) || expires <= requiredLifetime) throw new Error('conflict: replacement token expires before its next rotation and grace period');
      const active = await this.env.VAULT_RECOVERY.verifyActive({ path: job.path });
      if (active.version !== adoption.version) throw new Error('conflict: replacement is not the active credential');
      await this.env.ISSUER.verify({ ...job, version: active.version }, active.itemId);
      const [sourceAfter, historyAfter, vaultAfter] = await Promise.all([
        this.env.SOURCE_MANIFEST.recoveryManifest({ id: input.manifestId }), scheduler(this.env).historyState(), this.env.VAULT_RECOVERY.currentBookmark(),
      ]);
      const schedulerAfter = recoverySchedulerEvidence(historyAfter, input.replacementJobId);
      if (JSON.stringify(sourceAfter) !== JSON.stringify(manifest) || JSON.stringify(schedulerAfter) !== JSON.stringify(schedulerEvidence) || vaultAfter !== vaultBookmark) throw new Error('conflict: recovery state changed during verification');
      await this.env.OPERATIONS.assertEpoch(admission);
      const checkedAt = new Date().toISOString();
      await this.env.EVIDENCE_OPERATIONS.recordReplacementEvidence({ id: admissionId, epoch: admission.epoch, evidence: {
        manifestId: manifest.id, replacementJobId: job.jobId, version: active.version, sourceEpoch: manifest.epoch,
        schedulerBookmark, schedulerRevision: schedulerEvidence.revision, vaultBookmark, checkedAt, acknowledged: adoption.acknowledgements,
      } });
      const [sourceFinal, historyFinal, vaultFinal] = await Promise.all([
        this.env.SOURCE_MANIFEST.recoveryManifest({ id: input.manifestId }), scheduler(this.env).historyState(), this.env.VAULT_RECOVERY.currentBookmark(),
      ]);
      const schedulerFinal = recoverySchedulerEvidence(historyFinal, input.replacementJobId);
      if (JSON.stringify(sourceFinal) !== JSON.stringify(manifest) || JSON.stringify(schedulerFinal) !== JSON.stringify(schedulerEvidence) || vaultFinal !== vaultBookmark) throw new Error('conflict: recovery state changed during archival');
      await this.env.OPERATIONS.assertEpoch(admission);
      return { ready: true as const, evidenceId: admissionId, manifestId: manifest.id, sourceEpoch: manifest.epoch, sourcePath: manifest.path, replacementJobId: job.jobId,
        replacementPath: job.path, version: active.version, acknowledged: adoption.acknowledgements,
        checkedAt, providerRevocationRequired: true, sourceResumeAuthorized: false };
    } finally {
      await this.env.OPERATIONS.finish({ id: admissionId });
    }
  }
}

// `historyState` is available on previously deployed Scheduler instances.
// Parsing the snapshot avoids requiring a new RPC while an existing DO may
// still be running an older Worker version. Its logical revision excludes
// routine outbox drainage and catches business-state changes, including ABA.
function recoverySchedulerEvidence(history: { revision: number; snapshot: string }, jobId: string): { revision: number; job: Job | null; adoption: Adoption | null } {
  if (!Number.isSafeInteger(history.revision) || history.revision < 0 || typeof history.snapshot !== 'string') throw new Error('conflict: invalid scheduler history');
  const state = JSON.parse(history.snapshot) as { jobs?: Array<{ id: string; path: string; state: string; job: string }>; adoption?: Array<{ path: string; version: number; job_id: string; deadline: number; consumers: string; acknowledgements: string }> };
  if (!state || !Array.isArray(state.jobs) || !Array.isArray(state.adoption)) throw new Error('conflict: invalid scheduler snapshot');
  const rows = state.jobs.filter(row => row && row.id === jobId);
  if (rows.length > 1) throw new Error('conflict: duplicate scheduler job');
  if (!rows.length) return { revision: history.revision, job: null, adoption: null };
  const row = rows[0];
  const job = JSON.parse(row.job) as Job;
  if (!job || job.jobId !== jobId || job.path !== row.path || job.state !== row.state) throw new Error('conflict: invalid scheduler job');
  const adoptions = state.adoption.filter(item => item && item.path === job.path);
  if (adoptions.length > 1) throw new Error('conflict: duplicate scheduler adoption');
  const source = adoptions[0];
  const adoption = source ? { version: source.version, jobId: source.job_id, deadline: source.deadline,
    consumers: JSON.parse(source.consumers), acknowledgements: JSON.parse(source.acknowledgements) } as Adoption : null;
  return { revision: history.revision, job, adoption };
}

function scheduler(env: Env) { return env.SCHEDULER.getByName('rotation-scheduler'); }
function sameTarget(a: { accountId: string; serviceTokenId: string }, b: { accountId: string; serviceTokenId: string }): boolean {
  return a.accountId.toLowerCase() === b.accountId.toLowerCase() && a.serviceTokenId.toLowerCase() === b.serviceTokenId.toLowerCase();
}
function expectedTarget(input: { accountId?: string; serviceTokenId?: string }): { accountId: string; serviceTokenId: string } | undefined {
  if (input.accountId === undefined && input.serviceTokenId === undefined) return undefined;
  if (typeof input.accountId !== 'string' || typeof input.serviceTokenId !== 'string') throw new Error('invalid rotation target');
  return { accountId: input.accountId, serviceTokenId: input.serviceTokenId };
}
function alertIfRefreshDeadlineMissed(job: Job): void {
  if (job.previousExpiresAt > 0 && Date.now() >= job.previousExpiresAt - job.refreshSeconds * 1000) {
    console.error(JSON.stringify({ event: 'rotation_grace_deadline', jobId: job.jobId,
      path: job.path, state: job.state, previousExpiresAt: job.previousExpiresAt }));
  }
}

// This marker is constructed only around the read-only step that precedes the
// scheduler's issuer claim. Never derive it from an RPC error's message.
class BridgeReadinessFailure extends Error {}

export class RotationWorkflow extends WorkflowEntrypoint<Env, { jobId: string }> {
  async run(event: WorkflowEvent<{ jobId: string }>, step: WorkflowStep) {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'rotation-workflow' });
    try {
      const result = await this.#runAdmitted(event, step);
      await this.env.OPERATIONS.finish({ id });
      return result;
    } catch (cause) {
      // The only operation that can produce this local marker is the
      // pre-claim readiness check. Any earlier in-flight Workflow or issuer
      // has its own independent admission and remains fenced.
      if (cause instanceof BridgeReadinessFailure) await this.env.OPERATIONS.finish({ id });
      throw cause;
    }
  }

  async #runAdmitted(event: WorkflowEvent<{ jobId: string }>, step: WorkflowStep) {
    const jobId = event.payload.jobId;
    const job = await step.do('load job', async () => {
      const found = await scheduler(this.env).get(jobId);
      if (!found) throw new Error('rotation job not found');
      return found;
    });
    const reservation = await step.do('reserve version', () => this.env.KV.reserveRotation({ path: job.path, jobId }));
    // This step can be retried independently because it only checks the bridge;
    // no provider request or issuer claim is performed until it succeeds.
    try { await step.do('bridge readiness', () => this.env.ADAPTER.ensureReady()); }
    catch { throw new BridgeReadinessFailure('rotation bridge readiness unavailable'); }
    const staged = await step.do('issue or reconcile', async () => {
      const current = await scheduler(this.env).get(jobId);
      if (!current || !validConsumers(current.consumers)) throw new Error('conflict: job requires consumer enrollment');
      const claimed = await scheduler(this.env).claimIssuer(jobId);
      let item: { itemId: string } | null = null;
      if (claimed) {
        try { item = await this.env.ISSUER.issue({ ...claimed, version: reservation.version }); } catch { /* Reconcile an unknown outcome below. */ }
      }
      // A failed lookup does not establish whether the provider rotated the
      // credential. Enter operator recovery rather than exhausting Workflow
      // retries while leaving the job indistinguishable from active issuance.
      try {
        if (!item) item = await this.env.ADAPTER.findStagedVersion({ operationId: jobId });
        const receipt = await this.env.KV.getReceipt({ path: job.path, jobId, version: reservation.version });
        if (item && receipt) return { itemId: item.itemId };
      } catch { /* The staged item or its trusted receipt could not be confirmed. */ }
      console.error(JSON.stringify({ event: 'rotation_reconciliation_unconfirmed', jobId, path: job.path,
        previousExpiresAt: claimed?.previousExpiresAt ?? current.previousExpiresAt }));
      await scheduler(this.env).setState(jobId, 'needs_recovery');
      // A concurrent recovery or quarantine may have completed first; report
      // the scheduler's state rather than claiming our attempted update won.
      const after = await scheduler(this.env).get(jobId);
      if (!after) throw new Error('rotation job not found');
      if (after.state === 'needs_recovery') console.error(JSON.stringify({ event: 'rotation_needs_recovery', jobId, path: job.path, previousExpiresAt: after.previousExpiresAt }));
      return { state: after.state };
    });
    if ('state' in staged) return { state: staged.state };
    const current = await scheduler(this.env).get(jobId);
    if (!current) throw new Error('rotation job not found');
    if (!validConsumers(current.consumers)) throw new Error('conflict: job requires consumer enrollment');
    const input: Issuance = { ...current, version: reservation.version };
    const verification = await step.do('verify replacement', () => this.env.ISSUER.verify(input, staged.itemId));
    await step.do('promote replacement', async () => {
      const latest = await scheduler(this.env).get(jobId);
      if (!latest || !validConsumers(latest.consumers)) throw new Error('conflict: job requires consumer enrollment');
      await this.env.KV.promoteRotation({ path: job.path, jobId, itemId: staged.itemId, digest: verification.digest });
      alertIfRefreshDeadlineMissed(current);
    });
    await step.do('complete job', () => scheduler(this.env).setState(jobId, 'complete', jobId, reservation.version));
    return { state: 'complete' };
  }
}

export default class RotationWorker extends WorkerEntrypoint<Env> {
  async configure(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    config = snapshotConfig(config);
    if (!validConfig(config, this.env.ALLOWED_PROBE_HOSTS)) throw new Error('invalid rotation configuration');
    await scheduler(this.env).configure(config, requestId);
    await this.env.KV.markManaged({ path: config.path, requestId });
    await scheduler(this.env).activate(config, requestId);
  }

  async getSchedule(input: { path: string }): Promise<{ config: Configuration; nextDue: number; adoption: Adoption | null } | null> {
    if (!input || typeof input.path !== 'string' || !input.path) throw new Error('invalid rotation path');
    return scheduler(this.env).getSchedule(input.path);
  }

  async disable(input: { path: string; accountId?: string; serviceTokenId?: string; requestId?: string }): Promise<void> {
    if (!input || typeof input.path !== 'string' || !input.path) throw new Error('invalid rotation path');
    const expected = expectedTarget(input);
    await scheduler(this.env).disable(input.path, expected, input.requestId ?? crypto.randomUUID());
  }

  async start(input: { path: string; accountId?: string; serviceTokenId?: string; requestId?: string }): Promise<Job> {
    const job = await scheduler(this.env).start(input.path, expectedTarget(input), input.requestId ?? crypto.randomUUID());
    await this.#launch(job);
    return job;
  }

  async #launch(job: Job, skipBusy = false): Promise<void> {
    if (job.state === 'reserved' && !await this.#ensureWorkflow(job, false) && !skipBusy) throw new Error('conflict: workflow launch outcome is unresolved');
  }

  async #ensureWorkflow(job: Job, restartErrored: boolean): Promise<boolean> {
    const id = crypto.randomUUID();
    // An acknowledged busy result is a known no-op. A rejected RPC may have
    // committed its admission, so it must propagate as an uncertain outcome.
    // Older Operations versions lack this RPC and therefore fail closed.
    const result = await this.env.OPERATIONS.tryBeginWorkflowLaunch({ id, jobId: job.jobId });
    if (result?.status === 'busy') return false;
    if (result?.status !== 'admitted' || result.admission?.id !== id || !Number.isSafeInteger(result.admission.epoch)) throw new Error('invalid workflow launch admission');
    const admission = result.admission;
    let mutationStarted = false;
    try {
      // A successful lookup converges on an existing Workflow without another
      // create. A failed lookup cannot establish absence: if the subsequent
      // create fails for any reason, including a duplicate ID, retain the fence.
      let instance: Awaited<ReturnType<Env['ROTATION_WORKFLOW']['get']>> | undefined;
      let status: Awaited<ReturnType<NonNullable<typeof instance>['status']>> | undefined;
      try { instance = await this.env.ROTATION_WORKFLOW.get(job.jobId); status = await instance.status(); }
      catch { /* The attempted create below remains independently fenced. */ }
      if (!status?.status || (restartErrored && status.status === 'errored')) {
        await this.env.OPERATIONS.assertEpoch(admission);
        mutationStarted = true;
        if (status?.status === 'errored' && instance) await instance.restart();
        else await this.env.ROTATION_WORKFLOW.create({ id: job.jobId, params: { jobId: job.jobId } });
      }
      await this.env.OPERATIONS.finish({ id });
      return true;
    } catch (error) {
      // Once create/restart has been dispatched, a failed reply cannot prove
      // the remote side stopped. Its admission remains until reconciliation.
      if (!mutationStarted) await this.env.OPERATIONS.finish({ id });
      throw error;
    }
  }

  async status(input: { jobId: string }): Promise<(Job & { adoption: Adoption | null }) | null> {
    const job = await scheduler(this.env).get(input.jobId);
    if (!job) return null;
    const adoption = await scheduler(this.env).adoption(job.path);
    return { ...job, adoption: adoption?.jobId === job.jobId ? adoption : null };
  }

  async acknowledge(input: { path: string; version: number; role: string; subject: string; requestId: string }): Promise<Adoption> {
    if (!input.path || !Number.isSafeInteger(input.version) || input.version < 1 || !input.role || !input.subject) throw new Error('invalid acknowledgement');
    return scheduler(this.env).acknowledge(input);
  }

  async enrollLegacy(input: { jobId: string; consumers: Consumer[]; requestId: string }): Promise<Job> {
    return scheduler(this.env).enrollLegacy(input);
  }

  async recover(input: { jobId: string; requestId?: string }): Promise<Job> {
    const old = await scheduler(this.env).get(input.jobId);
    if (!old || (old.state !== 'needs_recovery' && old.state !== 'recovering')) throw new Error('job is not awaiting recovery');
    if (!validConsumers(old.consumers)) throw new Error('conflict: job requires consumer enrollment');
    // A finished Workflow does not prove that an earlier issuer RPC has stopped.
    // Never issue again: a late first request could invalidate the replacement.
    const staged = await this.env.ADAPTER.findStagedVersion({ operationId: old.jobId });
    if (!staged) throw new Error('needs_recovery: no staged item confirmed; reconcile with the provider before proceeding');
    const reservation = await this.env.KV.reserveRotation({ path: old.path, jobId: old.jobId });
    const verification = await this.env.ISSUER.verify({ ...old, version: reservation.version }, staged.itemId);
    await this.env.KV.promoteRotation({ path: old.path, jobId: old.jobId, itemId: staged.itemId, digest: verification.digest });
    alertIfRefreshDeadlineMissed(old);
    await scheduler(this.env).setState(old.jobId, 'complete', input.requestId ?? old.jobId, reservation.version);
    return (await scheduler(this.env).get(old.jobId))!;
  }

  async quarantine(input: { jobId: string; requestId: string }): Promise<Job> {
    const job = await scheduler(this.env).beginQuarantine(input.jobId, input.requestId);
    await this.env.OPERATIONS.quarantineTarget({ path: job.path, accountId: job.accountId, serviceTokenId: job.serviceTokenId, jobId: job.jobId });
    await this.env.KV.quarantineRotation({ path: job.path, jobId: job.jobId, requestId: input.requestId });
    return scheduler(this.env).quarantine(job.jobId, input.requestId);
  }

  async retirementReadiness(input: { jobId: string; replacementJobId: string; requestId: string }): Promise<{ checkedAt: string; providerRevocationRequired: true; revocationAuthorized: false; currentStateVerified: false }> {
    const initialHistory = await scheduler(this.env).historyState();
    if (initialHistory.rebased) throw new Error('conflict: scheduler history requires reconciliation');
    const vaultBookmark = await this.env.VAULT_RECOVERY.currentBookmark();
    const old = await scheduler(this.env).get(input.jobId);
    const replacement = await scheduler(this.env).get(input.replacementJobId);
    if (!old || old.state !== 'superseded' || !replacement || replacement.state !== 'complete' ||
        old.path === replacement.path || sameTarget(old, replacement) ||
        old.accountId.toLowerCase() !== replacement.accountId.toLowerCase() || old.probeUrl !== replacement.probeUrl) {
      throw new Error('conflict: replacement must be a completed rotation for the same application and a different target');
    }
    const adoption = await scheduler(this.env).adoption(replacement.path);
    if (!adoption || adoption.jobId !== replacement.jobId || !validConsumers(old.consumers) || !validConsumers(adoption.consumers) ||
        !validConsumers(adoption.acknowledgements) || adoption.acknowledgements.length !== adoption.consumers.length ||
        adoption.acknowledgements.some(ack => !adoption.consumers.some(consumer => consumer.role === ack.role && consumer.subject === ack.subject)) ||
        old.consumers.some(oldConsumer => !adoption.acknowledgements.some(ack => ack.role === oldConsumer.role && ack.subject === oldConsumer.subject))) {
      throw new Error('conflict: replacement consumer adoption is incomplete');
    }
    const schedule = await scheduler(this.env).getSchedule(replacement.path);
    const consumerKey = (consumer: Consumer) => JSON.stringify([consumer.role, consumer.subject]);
    const enrolled = new Set(adoption.consumers.map(consumerKey));
    if (!schedule || !validConfig(schedule.config, this.env.ALLOWED_PROBE_HOSTS) || schedule.config.path !== replacement.path ||
        !sameTarget(schedule.config, replacement) || schedule.config.probeUrl !== replacement.probeUrl ||
        schedule.config.consumers.length !== enrolled.size || schedule.config.consumers.some(consumer => !enrolled.has(consumerKey(consumer))) ||
        !Number.isSafeInteger(schedule.nextDue) || schedule.nextDue < 0) {
      throw new Error('conflict: replacement schedule differs or is disabled');
    }
    // A reserved or issuing job can change the provider while the published
    // pointer remains stable. Do not report readiness during that window.
    const snapshot = JSON.parse(initialHistory.snapshot) as { pendingSchedules?: Array<{ path: string; config: string }>; jobs?: Array<{ id: string; path: string; state: string; job: string }> };
    if (!Array.isArray(snapshot.pendingSchedules) || !Array.isArray(snapshot.jobs)) throw new Error('conflict: invalid scheduler history');
    for (const pending of snapshot.pendingSchedules) {
      const config = JSON.parse(pending.config) as Configuration;
      if (!config || typeof pending.path !== 'string' || config.path !== pending.path || typeof config.accountId !== 'string' || typeof config.serviceTokenId !== 'string' ||
          pending.path === replacement.path || sameTarget(config, replacement)) throw new Error('conflict: replacement configuration is pending');
    }
    for (const row of snapshot.jobs) {
      const job = JSON.parse(row.job) as Job;
      if (!job || typeof row.id !== 'string' || job.jobId !== row.id || typeof row.path !== 'string' || job.path !== row.path || job.state !== row.state ||
          !['reserved', 'issuing', 'needs_recovery', 'recovering', 'quarantining', 'complete', 'superseded'].includes(row.state) ||
          typeof job.accountId !== 'string' || typeof job.serviceTokenId !== 'string' ||
          (!['complete', 'superseded'].includes(row.state) && (row.path === replacement.path || sameTarget(job, replacement)))) {
        throw new Error('conflict: replacement rotation is in progress');
      }
    }
    // Adoption is historical: confirm the current published item is intact,
    // still usable at the intended application, and backed by a live token.
    const provider = await this.env.ISSUER.inspectToken(replacement);
    const expires = provider.expiresAt === null ? Infinity : Date.parse(provider.expiresAt);
    const requiredLifetime = Math.max(Date.now(), schedule.nextDue) + schedule.config.graceSeconds * 1000;
    if (!Number.isSafeInteger(requiredLifetime) || (provider.expiresAt !== null && !Number.isFinite(expires)) || expires <= requiredLifetime) {
      throw new Error('conflict: replacement token expires before next rotation and grace period');
    }
    const active = await this.env.VAULT_RECOVERY.verifyActive({ path: replacement.path });
    if (active.version !== adoption.version) throw new Error('conflict: replacement is not the active credential');
    await this.env.ISSUER.verify({ ...replacement, version: active.version }, active.itemId);
    const assertUnchanged = async () => {
      const [history, bookmark, publication, highWater, deletion, targetClear, vaultClear, archived] = await Promise.all([
        scheduler(this.env).historyState(), this.env.VAULT_RECOVERY.currentBookmark(),
        this.env.OPERATIONS.publicationRecord({ operationId: replacement.jobId }),
        this.env.OPERATIONS.publicationHighWater({ path: replacement.path }),
        this.env.OPERATIONS.deletionStatus({ path: replacement.path, version: active.version }),
        this.env.OPERATIONS.retirementTargetClear(replacement),
        this.env.VAULT_RECOVERY.retirementTargetClear({ path: replacement.path }),
        this.env.OPERATIONS.verifyRetirementPublication({ operationId: replacement.jobId, path: replacement.path, version: active.version, itemId: active.itemId, digest: active.digest }),
      ]);
      if (history.rebased || history.revision !== initialHistory.revision || history.snapshot !== initialHistory.snapshot || bookmark !== vaultBookmark ||
          !publication || publication.operation_id !== replacement.jobId || publication.path !== replacement.path || publication.version !== active.version ||
          publication.item_id !== active.itemId || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(active.digest) || publication.digest !== active.digest || publication.completed !== 1 ||
          highWater !== active.version || deletion !== null || targetClear !== true || vaultClear !== true || archived !== true) {
        throw new Error('conflict: retirement readiness state changed');
      }
    };
    await assertUnchanged();
    const checkedAt = new Date().toISOString();
    await this.env.OPERATIONS.recordRetirementReadiness({ path: old.path, jobId: old.jobId, accountId: old.accountId, serviceTokenId: old.serviceTokenId, replacementJobId: replacement.jobId, requestId: input.requestId, checkedAt, version: adoption.version, acknowledged: adoption.acknowledgements });
    await assertUnchanged();
    return { checkedAt, providerRevocationRequired: true, revocationAuthorized: false, currentStateVerified: false };
  }

  async scheduled(): Promise<void> {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'rotation-cron' });
    await this.#runScheduled();
    await this.env.OPERATIONS.finish({ id });
  }

  async #runScheduled(): Promise<void> {
    let uncertain = false;
    try {
    for (const path of await scheduler(this.env).due()) {
      try {
        // The scheduler returns known pre-issuance conflicts as typed outcomes.
        // RPC and Workflow failures remain uncertain and retain the admission.
        const result = await scheduler(this.env).startDue(path);
        if ('job' in result) await this.#launch(result.job, true);
        else if (result.blocked === 'history_capacity') {
          console.error(JSON.stringify({ event: 'rotation_scheduler_history_capacity', path }));
        } else if (result.blocked === 'history_config_invalid') {
          console.error(JSON.stringify({ event: 'rotation_scheduler_history_config_invalid', path }));
        } else if (result.blocked !== 'waiting_for_adoption' && result.blocked !== 'schedule_missing' && result.blocked !== 'schedule_not_due') {
          console.error(JSON.stringify({ event: 'rotation_schedule_failed', path, reason: result.blocked }));
        }
      }
      catch { uncertain = true; console.error(JSON.stringify({ event: 'rotation_schedule_failed', path })); }
    }
    for (const path of await scheduler(this.env).adoptionDeadlines()) {
      console.error(JSON.stringify({ event: 'rotation_adoption_deadline', path }));
    }
    for (const job of await scheduler(this.env).active()) {
      if (job.state === 'issuing' || job.state === 'reserved') {
        try { await this.#ensureWorkflow(job, true); }
        catch { uncertain = true; console.error(JSON.stringify({ event: 'rotation_restart_failed', jobId: job.jobId, path: job.path })); }
      }
      if (job.state === 'issuing' || job.state === 'needs_recovery' || job.state === 'recovering') alertIfRefreshDeadlineMissed(job);
    }
    } finally {
      if (await this.drainAudit()) uncertain = true;
    }
    if (uncertain) throw new Error('rotation cron outcome uncertain');
  }

  async drainAudit(): Promise<boolean> {
    await scheduler(this.env).drainHistory();
    const events = await scheduler(this.env).auditEvents();
    let uncertain = false;
    for (const entry of events) {
      try {
        await deliverSchedulerAudit(this.env.AUDIT,JSON.parse(entry.event) as Record<string, unknown>);
        await scheduler(this.env).ackAudit([entry.id]);
      } catch {
        uncertain = true;
        console.error(JSON.stringify({ event: 'rotation_audit_drain_failed' }));
        break;
      }
    }
    await scheduler(this.env).ensureAuditDrain();
    return uncertain;
  }
}
