import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from 'cloudflare:workers';
import type { Issuance } from '../../issuer/src/index';

interface Configuration {
  path: string;
  accountId: string;
  serviceTokenId: string;
  probeUrl: string;
  intervalSeconds: number;
  graceSeconds: number;
  refreshSeconds: number;
}
interface Job extends Configuration {
  jobId: string;
  state: 'reserved' | 'issuing' | 'needs_recovery' | 'recovering' | 'complete' | 'superseded';
  createdAt: number;
  previousExpiresAt: number;
}
interface KV {
  markManaged(input: { path: string; requestId?: string }): Promise<void>;
  reserveRotation(input: { path: string; jobId: string }): Promise<{ version: number }>;
  getReceipt(input: { path: string; jobId: string; version: number }): Promise<string | null>;
  promoteRotation(input: { path: string; jobId: string; itemId: string; digest: string }): Promise<unknown>;
  cancelRotation(input: { path: string; jobId: string }): Promise<void>;
}
interface Adapter { findStagedVersion(input: { operationId: string }): Promise<{ itemId: string } | null> }
interface Issuer {
  issue(input: Issuance): Promise<{ itemId: string; digest: string }>;
  verify(input: Issuance, itemId: string): Promise<{ digest: string }>;
}
interface Env {
  SCHEDULER: DurableObjectNamespace<RotationScheduler>;
  ROTATION_WORKFLOW: Workflow<{ jobId: string }>;
  KV: KV;
  ADAPTER: Adapter;
  ISSUER: Issuer;
  AUDIT: { record(input: Record<string, unknown>): Promise<void> };
  ALLOWED_PROBE_HOSTS: string;
}

function validConfig(config: Configuration, allowedHosts: string): boolean {
  try {
    const url = new URL(config.probeUrl);
    return Boolean(config.path) && /^[0-9a-f]{32}$/i.test(config.accountId) &&
      /^[0-9a-f-]{36}$/i.test(config.serviceTokenId) && url.protocol === 'https:' &&
      !url.username && !url.password && !url.port &&
      allowedHosts.split(',').map((host) => host.trim().toLowerCase()).includes(url.hostname.toLowerCase()) &&
      Number.isSafeInteger(config.intervalSeconds) && Number.isSafeInteger(config.graceSeconds) &&
      Number.isSafeInteger(config.refreshSeconds) && config.refreshSeconds > 0 &&
      config.graceSeconds >= 3600 && config.graceSeconds <= 30 * 86400 &&
      config.graceSeconds > config.refreshSeconds + 30 && config.intervalSeconds > config.graceSeconds;
  } catch { return false; }
}

export class RotationScheduler extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL, next_due INTEGER NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS pending_schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, path TEXT NOT NULL, state TEXT NOT NULL, job TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')`);
  }

  private audit(requestId: string, path: string, phase: string, jobId?: string): void {
    const event = { requestId, path, phase, ...(jobId ? { jobId } : {}) };
    this.ctx.storage.sql.exec('INSERT OR IGNORE INTO audit_outbox(id, event) VALUES(?, ?)', `${requestId}:${phase}`, JSON.stringify(event));
  }

  async auditEvents(): Promise<Array<{ id: string; event: string }>> {
    return this.ctx.storage.sql.exec<{ id: string; event: string }>('SELECT id, event FROM audit_outbox ORDER BY rowid LIMIT 100').toArray();
  }

  async ackAudit(ids: string[]): Promise<void> {
    this.ctx.storage.transactionSync(() => { for (const id of ids) this.ctx.storage.sql.exec('DELETE FROM audit_outbox WHERE id = ?', id); });
  }

  async ensureAuditDrain(): Promise<void> {
    if ((await this.auditEvents()).length) await this.scheduleAudit(1000);
  }

  private async scheduleAudit(delay: number): Promise<void> {
    const deadline = Date.now() + delay;
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null || existing > deadline) await this.ctx.storage.setAlarm(deadline);
  }

  async alarm(): Promise<void> {
    const events = await this.auditEvents();
    for (const entry of events) {
      try {
        await this.env.AUDIT.record(JSON.parse(entry.event) as Record<string, unknown>);
        await this.ackAudit([entry.id]);
      } catch {
        console.error(JSON.stringify({ event: 'rotation_audit_drain_failed' }));
        await this.scheduleAudit(60_000);
        return;
      }
    }
    if ((await this.auditEvents()).length) await this.scheduleAudit(1000);
  }

  async configure(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    await this.scheduleAudit(1000);
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      if (sql.exec("SELECT id FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded')", config.path).toArray().length)
        throw new Error('conflict: rotation job is active');
      const existing = sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', config.path).toArray()[0];
      if (existing) {
        const old = JSON.parse(existing.config) as Configuration;
        if (old.accountId.toLowerCase() !== config.accountId.toLowerCase() || old.serviceTokenId.toLowerCase() !== config.serviceTokenId.toLowerCase())
          throw new Error('conflict: disable the schedule before changing its service token');
      }
      const duplicate = sql.exec<{ path: string }>(`SELECT path FROM schedules WHERE path != ?
        AND lower(json_extract(config, '$.accountId')) = lower(?)
        AND lower(json_extract(config, '$.serviceTokenId')) = lower(?)`, config.path, config.accountId, config.serviceTokenId).toArray();
      if (duplicate.length) throw new Error('conflict: service token already has a rotation schedule');
      sql.exec(`INSERT INTO schedules(path, config, next_due) VALUES(?, ?, ?)
        ON CONFLICT(path) DO UPDATE SET config=excluded.config, next_due=excluded.next_due`,
      config.path, JSON.stringify(config), Date.now() + config.intervalSeconds * 1000);
      sql.exec(`INSERT INTO pending_schedules(path, config) VALUES(?, ?)
        ON CONFLICT(path) DO UPDATE SET config=excluded.config`, config.path, JSON.stringify(config));
      this.audit(requestId, config.path, 'rotation-configure-pending');
    });
  }

  async activate(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    await this.scheduleAudit(1000);
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const row = sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', config.path).toArray()[0];
      if (!row || row.config !== JSON.stringify(config)) throw new Error('conflict: rotation configuration changed');
      const pending = sql.exec<{ config: string }>('SELECT config FROM pending_schedules WHERE path = ?', config.path).toArray()[0];
      if (pending && pending.config !== row.config) throw new Error('conflict: rotation configuration changed');
      sql.exec('DELETE FROM pending_schedules WHERE path = ?', config.path);
      this.audit(requestId, config.path, 'rotation-configured');
    });
  }

  async getSchedule(path: string): Promise<{ config: Configuration; nextDue: number } | null> {
    const row = this.ctx.storage.sql.exec<{ config: string; next_due: number }>(
      'SELECT config, next_due FROM schedules WHERE path = ?', path,
    ).toArray()[0];
    return row ? { config: JSON.parse(row.config) as Configuration, nextDue: row.next_due } : null;
  }

  async disable(path: string, expected: { accountId: string; serviceTokenId: string } | undefined = undefined, requestId: string = crypto.randomUUID()): Promise<void> {
    await this.scheduleAudit(1000);
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const active = sql.exec<{ id: string }>(
        "SELECT id FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded') LIMIT 1", path,
      ).toArray()[0];
      if (active) throw new Error('conflict: rotation job is active');
      const row = sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', path).toArray()[0];
      if (expected && (!row || !sameTarget(JSON.parse(row.config) as Configuration, expected))) throw new Error('conflict: rotation target changed');
      sql.exec('DELETE FROM schedules WHERE path = ?', path);
      sql.exec('DELETE FROM pending_schedules WHERE path = ?', path);
      this.audit(requestId, path, 'rotation-disabled');
    });
  }

  async due(): Promise<string[]> {
    return this.ctx.storage.sql.exec<{ path: string }>('SELECT path FROM schedules WHERE next_due <= ? AND path NOT IN (SELECT path FROM pending_schedules)', Date.now()).toArray().map((row) => row.path);
  }

  async active(): Promise<Job[]> {
    return this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE state NOT IN ('complete', 'superseded')").toArray().map((row) => JSON.parse(row.job) as Job);
  }

  async start(path: string, expected: { accountId: string; serviceTokenId: string } | undefined = undefined, requestId: string = crypto.randomUUID()): Promise<Job> {
    await this.scheduleAudit(1000);
    return this.ctx.storage.transactionSync(() => {
    if (this.ctx.storage.sql.exec('SELECT path FROM pending_schedules WHERE path = ?', path).toArray().length)
      throw new Error('conflict: rotation configuration is not activated');
    const existing = this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded')", path).toArray()[0];
    if (existing) {
      const job = JSON.parse(existing.job) as Job;
      if (expected && !sameTarget(job, expected)) throw new Error('conflict: rotation target changed');
      this.audit(requestId, path, 'rotation-started', job.jobId);
      return job;
    }
    const row = this.ctx.storage.sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', path).toArray()[0];
    if (!row) throw new Error('rotation schedule not found');
    const config = JSON.parse(row.config) as Configuration;
    if (expected && !sameTarget(config, expected)) throw new Error('conflict: rotation target changed');
    // Fail closed for duplicate schedules created by an older deployment.
    const owners = this.ctx.storage.sql.exec<{ path: string }>(`SELECT path FROM schedules
      WHERE lower(json_extract(config, '$.accountId')) = lower(?) AND lower(json_extract(config, '$.serviceTokenId')) = lower(?)`,
    config.accountId, config.serviceTokenId).toArray();
    if (owners.length !== 1) throw new Error('conflict: service token has multiple rotation schedules');
    const otherJobs = this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE state NOT IN ('complete', 'superseded')").toArray();
    if (otherJobs.some(({ job }) => {
      const active = JSON.parse(job) as Job;
      return active.accountId.toLowerCase() === config.accountId.toLowerCase() && active.serviceTokenId.toLowerCase() === config.serviceTokenId.toLowerCase();
    })) throw new Error('conflict: service token has an active rotation');
    const createdAt = Date.now();
    const job: Job = { ...config, jobId: crypto.randomUUID(), state: 'reserved', createdAt,
      previousExpiresAt: 0 };
    this.ctx.storage.sql.exec('INSERT INTO jobs(id, path, state, job) VALUES(?, ?, ?, ?)', job.jobId, path, job.state, JSON.stringify(job));
    this.audit(requestId, path, 'rotation-started', job.jobId);
    return job;
    });
  }

  async get(jobId: string): Promise<Job | null> {
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    return row ? JSON.parse(row.job) as Job : null;
  }

  async claimIssuer(jobId: string): Promise<Job | null> {
    await this.scheduleAudit(1000);
    return this.ctx.storage.transactionSync(() => {
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    const job = row ? JSON.parse(row.job) as Job : null;
    if (!job || job.state !== 'reserved') return null;
    const others = this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE id != ? AND state NOT IN ('complete', 'superseded')", jobId).toArray();
    if (others.some(({ job: value }) => sameTarget(job, JSON.parse(value) as Job)))
      throw new Error('conflict: service token has another active rotation');
    job.state = 'issuing';
    job.previousExpiresAt = Date.now() + job.graceSeconds * 1000;
    this.ctx.storage.sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', job.state, JSON.stringify(job), jobId);
    this.audit(jobId, job.path, 'rotation-issuing', jobId);
    return job;
    });
  }

  async setState(jobId: string, state: 'needs_recovery' | 'recovering' | 'complete' | 'superseded', requestId = jobId): Promise<void> {
    await this.scheduleAudit(1000);
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    const job = row ? JSON.parse(row.job) as Job : null;
    if (!job || job.state === 'complete' || job.state === 'superseded') return;
    job.state = state;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', state, JSON.stringify(job), jobId);
      this.audit(requestId, job.path, `rotation-${state}`, jobId);
      if (state === 'complete') this.ctx.storage.sql.exec('UPDATE schedules SET next_due = ? WHERE path = ?', Date.now() + job.intervalSeconds * 1000, job.path);
    });
  }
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

export class RotationWorkflow extends WorkflowEntrypoint<Env, { jobId: string }> {
  async run(event: WorkflowEvent<{ jobId: string }>, step: WorkflowStep) {
    const jobId = event.payload.jobId;
    const job = await step.do('load job', async () => {
      const found = await scheduler(this.env).get(jobId);
      if (!found) throw new Error('rotation job not found');
      return found;
    });
    const reservation = await step.do('reserve version', () => this.env.KV.reserveRotation({ path: job.path, jobId }));
    const staged = await step.do('issue or reconcile', async () => {
      const claimed = await scheduler(this.env).claimIssuer(jobId);
      let item: { itemId: string } | null = null;
      if (claimed) {
        try { item = await this.env.ISSUER.issue({ ...claimed, version: reservation.version }); } catch { /* Reconcile an unknown outcome below. */ }
      }
      if (!item) item = await this.env.ADAPTER.findStagedVersion({ operationId: jobId });
      const receipt = await this.env.KV.getReceipt({ path: job.path, jobId, version: reservation.version });
      if (item && receipt) return { itemId: item.itemId };
      await scheduler(this.env).setState(jobId, 'needs_recovery');
      const current = await scheduler(this.env).get(jobId);
      console.error(JSON.stringify({ event: 'rotation_needs_recovery', jobId, path: job.path, previousExpiresAt: current?.previousExpiresAt }));
      return null;
    });
    if (!staged) return { state: 'needs_recovery' };
    const current = await scheduler(this.env).get(jobId);
    if (!current) throw new Error('rotation job not found');
    const input: Issuance = { ...current, version: reservation.version };
    const verification = await step.do('verify replacement', () => this.env.ISSUER.verify(input, staged.itemId));
    await step.do('promote replacement', async () => {
      await this.env.KV.promoteRotation({ path: job.path, jobId, itemId: staged.itemId, digest: verification.digest });
      alertIfRefreshDeadlineMissed(current);
    });
    await step.do('complete job', () => scheduler(this.env).setState(jobId, 'complete'));
    return { state: 'complete' };
  }
}

export default class RotationWorker extends WorkerEntrypoint<Env> {
  async configure(config: Configuration, requestId: string = crypto.randomUUID()): Promise<void> {
    if (!validConfig(config, this.env.ALLOWED_PROBE_HOSTS)) throw new Error('invalid rotation configuration');
    await scheduler(this.env).configure(config, requestId);
    await this.env.KV.markManaged({ path: config.path, requestId });
    await scheduler(this.env).activate(config, requestId);
  }

  async getSchedule(input: { path: string }): Promise<{ config: Configuration; nextDue: number } | null> {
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
    if (job.state === 'reserved') {
      try { await this.env.ROTATION_WORKFLOW.create({ id: job.jobId, params: { jobId: job.jobId } }); }
      catch (error) {
        // A repeated trigger can race the creation of the same workflow ID.
        const instance = await this.env.ROTATION_WORKFLOW.get(job.jobId);
        const status = await instance.status();
        if (!status?.status) throw error;
      }
    }
    return job;
  }

  async status(input: { jobId: string }): Promise<Job | null> { return scheduler(this.env).get(input.jobId); }

  async recover(input: { jobId: string; requestId?: string }): Promise<Job> {
    const old = await scheduler(this.env).get(input.jobId);
    if (!old || (old.state !== 'needs_recovery' && old.state !== 'recovering')) throw new Error('job is not awaiting recovery');
    // A finished Workflow does not prove that an earlier issuer RPC has stopped.
    // Never issue again: a late first request could invalidate the replacement.
    const staged = await this.env.ADAPTER.findStagedVersion({ operationId: old.jobId });
    if (!staged) throw new Error('needs_recovery: no staged item confirmed; reconcile with the provider before proceeding');
    const reservation = await this.env.KV.reserveRotation({ path: old.path, jobId: old.jobId });
    const verification = await this.env.ISSUER.verify({ ...old, version: reservation.version }, staged.itemId);
    await this.env.KV.promoteRotation({ path: old.path, jobId: old.jobId, itemId: staged.itemId, digest: verification.digest });
    alertIfRefreshDeadlineMissed(old);
    await scheduler(this.env).setState(old.jobId, 'complete', input.requestId ?? old.jobId);
    return (await scheduler(this.env).get(old.jobId))!;
  }

  async scheduled(): Promise<void> {
    try {
    for (const path of await scheduler(this.env).due()) {
      try { await this.start({ path }); }
      catch { console.error(JSON.stringify({ event: 'rotation_schedule_failed', path })); }
    }
    for (const job of await scheduler(this.env).active()) {
      if (job.state === 'issuing' || job.state === 'reserved') {
        try {
          const instance = await this.env.ROTATION_WORKFLOW.get(job.jobId);
          const status = await instance.status();
          if (!status?.status) throw new Error('workflow instance missing');
          if (status.status === 'errored') await instance.restart();
        } catch {
          try { await this.env.ROTATION_WORKFLOW.create({ id: job.jobId, params: { jobId: job.jobId } }); }
          catch { console.error(JSON.stringify({ event: 'rotation_restart_failed', jobId: job.jobId, path: job.path })); }
        }
      }
      if (job.state === 'issuing' || job.state === 'needs_recovery' || job.state === 'recovering') alertIfRefreshDeadlineMissed(job);
    }
    } finally {
      await this.drainAudit();
    }
  }

  async drainAudit(): Promise<void> {
    const events = await scheduler(this.env).auditEvents();
    for (const entry of events) {
      try {
        await this.env.AUDIT.record(JSON.parse(entry.event) as Record<string, unknown>);
        await scheduler(this.env).ackAudit([entry.id]);
      } catch {
        console.error(JSON.stringify({ event: 'rotation_audit_drain_failed' }));
        break;
      }
    }
    await scheduler(this.env).ensureAuditDrain();
  }
}
