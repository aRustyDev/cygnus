import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

type OperationsMetrics = { registryCountLowerBound: number; registryCountCapped: boolean; tokenWritersLowerBound: number; tokenWritersCapped: boolean; admissionsCountLowerBound: number; admissionsCountCapped: boolean; admissionsOutstandingLowerBound: number; admissionsOutstandingCapped: boolean; databaseBytes: number };
type AuditMetrics = { eventCountLowerBound: number; eventCountCapped: boolean; compactedCountLowerBound?: number; compactedCountCapped?: boolean; pendingCountLowerBound: number; pendingCountCapped: boolean; oldestPendingAt: string | null; oldestExportedAt?: string | null; databaseBytes: number };
type SchedulerCapacity = { jobsLowerBound: number; scanCapped: boolean; estimatedSnapshotBytes: number; maxJobs: number; maxSnapshotBytes: number };
interface Env {
  WATCHDOG: DurableObjectNamespace<Watchdog>;
  OPERATIONS_METRICS: { retentionMetrics(): Promise<OperationsMetrics> };
  AUDIT_METRICS: { retentionMetrics(): Promise<AuditMetrics> };
  SCHEDULER_METRICS: { historyCapacity(): Promise<SchedulerCapacity> };
  EXPECTED_RELEASE_ID: string; EXPECTED_SECRET_PATH: string;
  HEARTBEAT_MAX_AGE_SECONDS: string; BOOTSTRAP_GRACE_SECONDS: string;
  ACCESS_TOKEN_EXPIRES_AT: string; ACCESS_TOKEN_WARN_SECONDS: string;
  REGISTRY_WARN_COUNT: string; OPERATIONS_WARN_BYTES: string;
  UNSETTLED_WARN_SECONDS: string; UNSETTLED_MAX_GAP_SECONDS: string;
  AUDIT_WARN_BYTES: string; AUDIT_PENDING_WARN_SECONDS: string; AUDIT_COMPACTION_WARN_SECONDS?: string;
}

type Heartbeat = { releaseId: string; path: string; version: number };
function validHeartbeat(input: Heartbeat): boolean {
  return !!input && /^[A-Za-z0-9_-]{1,128}$/.test(input.releaseId) &&
    /^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(input.path) && input.path.length <= 512 &&
    Number.isSafeInteger(input.version) && input.version > 0;
}
function seconds(value: string): number {
  if (!/^[1-9][0-9]{0,8}$/.test(value)) throw new Error('invalid monitor threshold');
  return Number(value);
}
function limit(value: string): number { return seconds(value); }
function countLimit(value: string): number {
  const result = limit(value);
  // Counts are lower bounds capped at 1001; a larger threshold cannot be evaluated.
  if (result > 1001) throw new Error('count threshold exceeds scan cap');
  return result;
}
function validCount(count: unknown, capped: unknown): boolean {
  return typeof count === 'number' && Number.isSafeInteger(count) && count >= 0 && count <= 1001 &&
    typeof capped === 'boolean' && capped === (count === 1001);
}
function validBytes(value: unknown): boolean { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0; }

// Only the private consumer entrypoint records success. Timestamps are server-generated.
export class Watchdog extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS heartbeat (
        release_id TEXT NOT NULL, path TEXT NOT NULL, started_at INTEGER NOT NULL,
        last_success_at INTEGER, version INTEGER, PRIMARY KEY (release_id, path)
      )`);
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS unsettled (id INTEGER PRIMARY KEY, since_at INTEGER NOT NULL, last_at INTEGER NOT NULL)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_signal (id INTEGER PRIMARY KEY, status TEXT NOT NULL, emitted_at INTEGER NOT NULL)');
    });
  }
  async record(input: Heartbeat): Promise<void> {
    if (!validHeartbeat(input)) throw new Error('invalid heartbeat');
    const now = Date.now();
    this.ctx.storage.sql.exec(`INSERT INTO heartbeat (release_id, path, started_at, last_success_at, version)
      VALUES (?, ?, ?, ?, ?) ON CONFLICT(release_id, path) DO UPDATE SET last_success_at=excluded.last_success_at, version=excluded.version
      WHERE heartbeat.version IS NULL OR excluded.version >= heartbeat.version`,
      input.releaseId, input.path, now, now, input.version);
  }
  async latest(input: { releaseId: string; path: string }): Promise<{ observedAt: number; version: number } | null> {
    if (!validHeartbeat({ ...input, version: 1 })) throw new Error('invalid heartbeat identity');
    const row = this.ctx.storage.sql.exec<{ last_success_at: number | null; version: number | null }>(
      'SELECT last_success_at, version FROM heartbeat WHERE release_id=? AND path=?', input.releaseId, input.path).toArray()[0];
    return row?.last_success_at != null && row.version != null ? { observedAt: row.last_success_at, version: row.version } : null;
  }
  async observeUnsettled(input: { nonzero: boolean; warnAfterMs: number; maxGapMs: number }): Promise<boolean> {
    if (typeof input.nonzero !== 'boolean' || !Number.isSafeInteger(input.warnAfterMs) || input.warnAfterMs < 1 ||
        !Number.isSafeInteger(input.maxGapMs) || input.maxGapMs < 1) throw new Error('invalid unsettled settings');
    const sql = this.ctx.storage.sql, now = Date.now();
    if (!input.nonzero) { sql.exec('DELETE FROM unsettled WHERE id=1'); return false; }
    const row = sql.exec<{ since_at: number; last_at: number }>('SELECT since_at, last_at FROM unsettled WHERE id=1').toArray()[0];
    const since = !row || now < row.last_at || now - row.last_at > input.maxGapMs ? now : row.since_at;
    sql.exec('INSERT INTO unsettled(id,since_at,last_at) VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET since_at=excluded.since_at,last_at=excluded.last_at', since, now);
    return now - since >= input.warnAfterMs;
  }
  async schedulerSignal(status: 'healthy' | 'threshold' | 'failed'): Promise<boolean> {
    if (!['healthy', 'threshold', 'failed'].includes(status)) throw new Error('invalid scheduler signal');
    const sql = this.ctx.storage.sql, now = Date.now();
    const row = sql.exec<{ status: string; emitted_at: number }>('SELECT status, emitted_at FROM scheduler_signal WHERE id=1').toArray()[0];
    // Emit transitions and hourly reminders only. Clock rollback also permits a reminder.
    const emit = status !== 'healthy' && (!row || row.status !== status || now < row.emitted_at || now - row.emitted_at >= 3600000);
    if (!row || row.status !== status || emit) sql.exec('INSERT INTO scheduler_signal(id,status,emitted_at) VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,emitted_at=excluded.emitted_at', status, now);
    return emit;
  }
  async inspect(input: { releaseId: string; path: string; maxAgeMs: number; bootstrapMs: number }): Promise<{ stale: boolean; lastSuccessAt: number | null; version: number | null }> {
    if (!validHeartbeat({ releaseId: input.releaseId, path: input.path, version: 1 }) ||
        !Number.isSafeInteger(input.maxAgeMs) || input.maxAgeMs < 1 || !Number.isSafeInteger(input.bootstrapMs) || input.bootstrapMs < 1) throw new Error('invalid watchdog settings');
    const now = Date.now();
    const sql = this.ctx.storage.sql;
    sql.exec('INSERT OR IGNORE INTO heartbeat(release_id, path, started_at) VALUES (?, ?, ?)', input.releaseId, input.path, now);
    const row = sql.exec<{ started_at: number; last_success_at: number | null; version: number | null }>(
      'SELECT started_at, last_success_at, version FROM heartbeat WHERE release_id=? AND path=?', input.releaseId, input.path).toArray()[0];
    return { stale: row.last_success_at === null ? now - row.started_at >= input.bootstrapMs : now - row.last_success_at >= input.maxAgeMs,
      lastSuccessAt: row.last_success_at, version: row.version };
  }
}

export class ConsumerHeartbeat extends WorkerEntrypoint<Env> {
  async record(input: Heartbeat): Promise<void> {
    await this.env.WATCHDOG.getByName('staging-consumer').record(input);
  }
}

// Bind only to a trusted operator service; this entrypoint is not public HTTP.
export class MonitorOperator extends WorkerEntrypoint<Env> {
  async latest(input: { releaseId: string; path: string }): Promise<{ observedAt: number; version: number } | null> {
    return this.env.WATCHDOG.getByName('staging-consumer').latest(input);
  }
}

function log(event: string, data: Record<string, unknown> = {}): void { console.error(JSON.stringify({ event, ...data })); }

export async function check(env: Env, now = Date.now()): Promise<void> {
  // Independent checks: an unavailable metrics RPC must not suppress the consumer watchdog.
  try {
    const result = await env.WATCHDOG.getByName('staging-consumer').inspect({ releaseId: env.EXPECTED_RELEASE_ID, path: env.EXPECTED_SECRET_PATH,
      maxAgeMs: seconds(env.HEARTBEAT_MAX_AGE_SECONDS) * 1000, bootstrapMs: seconds(env.BOOTSTRAP_GRACE_SECONDS) * 1000 });
    if (result.stale) log('staging_consumer_heartbeat_stale', { lastSuccessAt: result.lastSuccessAt });
  } catch { log('staging_consumer_watchdog_failed'); }
  try {
    const expiry = Date.parse(env.ACCESS_TOKEN_EXPIRES_AT);
    if (!Number.isFinite(expiry)) throw new Error('invalid expiry');
    if (expiry - now <= seconds(env.ACCESS_TOKEN_WARN_SECONDS) * 1000) log('staging_access_token_expiry', { expiresAt: new Date(expiry).toISOString(), expired: expiry <= now });
  } catch { log('staging_access_token_expiry_check_failed'); }
  try {
    const m = await env.OPERATIONS_METRICS.retentionMetrics();
    if (!m || !validCount(m.registryCountLowerBound, m.registryCountCapped) || !validCount(m.tokenWritersLowerBound, m.tokenWritersCapped) ||
        !validCount(m.admissionsCountLowerBound, m.admissionsCountCapped) || !validCount(m.admissionsOutstandingLowerBound, m.admissionsOutstandingCapped) || !validBytes(m.databaseBytes)) throw new Error('invalid operations metrics');
    console.log(JSON.stringify({ event: 'staging_operations_retention_metrics', registryCountLowerBound: m.registryCountLowerBound,
      registryCountCapped: m.registryCountCapped, tokenWritersLowerBound: m.tokenWritersLowerBound, tokenWritersCapped: m.tokenWritersCapped,
      admissionsCountLowerBound: m.admissionsCountLowerBound, admissionsCountCapped: m.admissionsCountCapped,
      admissionsOutstandingLowerBound: m.admissionsOutstandingLowerBound, admissionsOutstandingCapped: m.admissionsOutstandingCapped, databaseBytes: m.databaseBytes }));
    // Completed admission history is expected to exceed the count cap. Track its
    // database bytes instead of permanently alerting on normal count saturation.
    if (m.registryCountLowerBound >= countLimit(env.REGISTRY_WARN_COUNT) || m.databaseBytes >= limit(env.OPERATIONS_WARN_BYTES)) log('staging_operations_retention_threshold');
    const sustained = await env.WATCHDOG.getByName('staging-consumer').observeUnsettled({
      nonzero: m.admissionsOutstandingLowerBound > 0 || m.tokenWritersLowerBound > 0,
      warnAfterMs: seconds(env.UNSETTLED_WARN_SECONDS) * 1000, maxGapMs: seconds(env.UNSETTLED_MAX_GAP_SECONDS) * 1000 });
    if (sustained) log('staging_operations_unsettled', { admissions: m.admissionsOutstandingLowerBound, tokenWriters: m.tokenWritersLowerBound });
  } catch { log('staging_operations_retention_check_failed'); }
  try {
    const m = await env.AUDIT_METRICS.retentionMetrics();
    if (!m || !validCount(m.eventCountLowerBound, m.eventCountCapped) || !validCount(m.pendingCountLowerBound, m.pendingCountCapped) ||
        !validBytes(m.databaseBytes) || (m.pendingCountLowerBound === 0) !== (m.oldestPendingAt === null) ||
        (m.oldestPendingAt !== null && typeof m.oldestPendingAt !== 'string')) throw new Error('invalid audit metrics');
    const oldest = m.oldestPendingAt === null ? null : Date.parse(m.oldestPendingAt);
    if (oldest !== null && !Number.isFinite(oldest)) throw new Error('invalid pending timestamp');
    if ((m.compactedCountLowerBound !== undefined || m.compactedCountCapped !== undefined) && !validCount(m.compactedCountLowerBound, m.compactedCountCapped)) throw new Error('invalid compacted count');
    const validExported = m.oldestExportedAt === null || (typeof m.oldestExportedAt === 'string' && Number.isFinite(Date.parse(m.oldestExportedAt)));
    console.log(JSON.stringify({ event: 'staging_audit_retention_metrics', eventCountLowerBound: m.eventCountLowerBound,
      eventCountCapped: m.eventCountCapped, pendingCountLowerBound: m.pendingCountLowerBound, pendingCountCapped: m.pendingCountCapped,
      compactedCountLowerBound: m.compactedCountLowerBound, compactedCountCapped: m.compactedCountCapped,
      oldestPendingAt: oldest === null ? null : new Date(oldest).toISOString(),
      oldestExportedAt: validExported ? (m.oldestExportedAt === null ? null : new Date(Date.parse(m.oldestExportedAt as string)).toISOString()) : undefined, databaseBytes: m.databaseBytes }));
    if (m.databaseBytes >= limit(env.AUDIT_WARN_BYTES) || (oldest !== null && now - oldest >= seconds(env.AUDIT_PENDING_WARN_SECONDS) * 1000)) log('staging_audit_retention_threshold');
    if (env.AUDIT_COMPACTION_WARN_SECONDS !== undefined) {
      try {
        const threshold = seconds(env.AUDIT_COMPACTION_WARN_SECONDS) * 1000;
        if (!validExported) throw new Error('invalid oldest exported timestamp');
        // A non-capped pending count is exact. A larger lower bound on all
        // events proves at least one exported row even if the total is capped.
        const hasExported = !m.pendingCountCapped && m.eventCountLowerBound > m.pendingCountLowerBound;
        const hasNoExported = !m.eventCountCapped && m.eventCountLowerBound === m.pendingCountLowerBound;
        if (m.pendingCountLowerBound > m.eventCountLowerBound || (hasExported && m.oldestExportedAt === null) ||
            (hasNoExported && m.oldestExportedAt !== null)) throw new Error('inconsistent oldest exported timestamp');
        const exported = m.oldestExportedAt === null ? null : Date.parse(m.oldestExportedAt as string);
        if (exported !== null && (!Number.isFinite(exported) || exported > now)) throw new Error('invalid oldest exported timestamp');
        if (exported !== null && now - exported >= threshold) log('staging_audit_compaction_backlog');
      } catch { log('staging_audit_compaction_check_failed'); }
    }
  } catch { log('staging_audit_retention_check_failed'); }
  try {
    const m = await env.SCHEDULER_METRICS.historyCapacity();
    if (!m || !validBytes(m.jobsLowerBound) || m.jobsLowerBound > 100001 || typeof m.scanCapped !== 'boolean' ||
        (m.jobsLowerBound === 100001 && !m.scanCapped) || !validBytes(m.estimatedSnapshotBytes) || m.estimatedSnapshotBytes < 256 + 256 * m.jobsLowerBound ||
        !Number.isSafeInteger(m.maxJobs) || m.maxJobs < 1 || m.maxJobs > 100000 ||
        !Number.isSafeInteger(m.maxSnapshotBytes) || m.maxSnapshotBytes < 1024 || m.maxSnapshotBytes > 16777216) throw new Error('invalid scheduler metrics');
    // Whitelist fields; RPC error strings and unexpected fields can contain sensitive data.
    console.log(JSON.stringify({ event: 'staging_scheduler_capacity_metrics', jobsLowerBound: m.jobsLowerBound, scanCapped: m.scanCapped,
      estimatedSnapshotBytes: m.estimatedSnapshotBytes, maxJobs: m.maxJobs, maxSnapshotBytes: m.maxSnapshotBytes }));
    const threshold = m.scanCapped || m.jobsLowerBound >= Math.ceil(m.maxJobs * 0.8) || m.estimatedSnapshotBytes >= Math.ceil(m.maxSnapshotBytes * 0.8);
    if (await env.WATCHDOG.getByName('staging-consumer').schedulerSignal(threshold ? 'threshold' : 'healthy')) log('staging_scheduler_capacity_threshold');
  } catch {
    try { if (await env.WATCHDOG.getByName('staging-consumer').schedulerSignal('failed')) log('staging_scheduler_capacity_check_failed'); }
    catch { log('staging_scheduler_capacity_check_failed'); }
  }
  console.log(JSON.stringify({ event: 'staging_monitor_heartbeat' }));
}

export default { async scheduled(_controller: ScheduledController, env: Env): Promise<void> { await check(env); } };
