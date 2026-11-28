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
      config.graceSeconds > config.refreshSeconds && config.intervalSeconds > config.graceSeconds;
  } catch { return false; }
}

export class RotationScheduler extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL, next_due INTEGER NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, path TEXT NOT NULL, state TEXT NOT NULL, job TEXT NOT NULL)`);
    this.ctx.storage.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')`);
  }

  async configure(config: Configuration): Promise<void> {
    this.ctx.storage.sql.exec(`INSERT INTO schedules(path, config, next_due) VALUES(?, ?, ?)
      ON CONFLICT(path) DO UPDATE SET config=excluded.config, next_due=excluded.next_due`,
    config.path, JSON.stringify(config), Date.now() + config.intervalSeconds * 1000);
  }

  async getSchedule(path: string): Promise<{ config: Configuration; nextDue: number } | null> {
    const row = this.ctx.storage.sql.exec<{ config: string; next_due: number }>(
      'SELECT config, next_due FROM schedules WHERE path = ?', path,
    ).toArray()[0];
    return row ? { config: JSON.parse(row.config) as Configuration, nextDue: row.next_due } : null;
  }

  async disable(path: string): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const active = sql.exec<{ id: string }>(
        "SELECT id FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded') LIMIT 1", path,
      ).toArray()[0];
      if (active) throw new Error('conflict: rotation job is active');
      sql.exec('DELETE FROM schedules WHERE path = ?', path);
    });
  }

  async due(): Promise<string[]> {
    return this.ctx.storage.sql.exec<{ path: string }>('SELECT path FROM schedules WHERE next_due <= ?', Date.now()).toArray().map((row) => row.path);
  }

  async active(): Promise<Job[]> {
    return this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE state NOT IN ('complete', 'superseded')").toArray().map((row) => JSON.parse(row.job) as Job);
  }

  async start(path: string): Promise<Job> {
    const existing = this.ctx.storage.sql.exec<{ job: string }>("SELECT job FROM jobs WHERE path = ? AND state NOT IN ('complete', 'superseded')", path).toArray()[0];
    if (existing) return JSON.parse(existing.job) as Job;
    const row = this.ctx.storage.sql.exec<{ config: string }>('SELECT config FROM schedules WHERE path = ?', path).toArray()[0];
    if (!row) throw new Error('rotation schedule not found');
    const config = JSON.parse(row.config) as Configuration;
    const createdAt = Date.now();
    const job: Job = { ...config, jobId: crypto.randomUUID(), state: 'reserved', createdAt,
      previousExpiresAt: createdAt + config.graceSeconds * 1000 };
    this.ctx.storage.sql.exec('INSERT INTO jobs(id, path, state, job) VALUES(?, ?, ?, ?)', job.jobId, path, job.state, JSON.stringify(job));
    return job;
  }

  async get(jobId: string): Promise<Job | null> {
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    return row ? JSON.parse(row.job) as Job : null;
  }

  async claimIssuer(jobId: string): Promise<boolean> {
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    const job = row ? JSON.parse(row.job) as Job : null;
    if (!job || job.state !== 'reserved') return false;
    job.state = 'issuing';
    this.ctx.storage.sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', job.state, JSON.stringify(job), jobId);
    return true;
  }

  async setState(jobId: string, state: 'needs_recovery' | 'recovering' | 'complete' | 'superseded'): Promise<void> {
    const row = this.ctx.storage.sql.exec<{ job: string }>('SELECT job FROM jobs WHERE id = ?', jobId).toArray()[0];
    const job = row ? JSON.parse(row.job) as Job : null;
    if (!job || job.state === 'complete' || job.state === 'superseded') return;
    job.state = state;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec('UPDATE jobs SET state = ?, job = ? WHERE id = ?', state, JSON.stringify(job), jobId);
      if (state === 'complete') this.ctx.storage.sql.exec('UPDATE schedules SET next_due = ? WHERE path = ?', Date.now() + job.intervalSeconds * 1000, job.path);
    });
  }
}

function scheduler(env: Env) { return env.SCHEDULER.getByName('rotation-scheduler'); }

export class RotationWorkflow extends WorkflowEntrypoint<Env, { jobId: string }> {
  async run(event: WorkflowEvent<{ jobId: string }>, step: WorkflowStep) {
    const jobId = event.payload.jobId;
    const job = await step.do('load job', async () => {
      const found = await scheduler(this.env).get(jobId);
      if (!found) throw new Error('rotation job not found');
      return found;
    });
    const reservation = await step.do('reserve version', () => this.env.KV.reserveRotation({ path: job.path, jobId }));
    const input: Issuance = { ...job, version: reservation.version };
    const staged = await step.do('issue or reconcile', async () => {
      const claimed = await scheduler(this.env).claimIssuer(jobId);
      if (claimed) {
        try { return await this.env.ISSUER.issue(input); } catch { /* Reconcile an unknown outcome below. */ }
      }
      const item = await this.env.ADAPTER.findStagedVersion({ operationId: jobId });
      if (item) return { itemId: item.itemId };
      await scheduler(this.env).setState(jobId, 'needs_recovery');
      console.error(JSON.stringify({ event: 'rotation_needs_recovery', jobId, path: job.path, previousExpiresAt: job.previousExpiresAt }));
      return null;
    });
    if (!staged) return { state: 'needs_recovery' };
    const verification = await step.do('verify replacement', () => this.env.ISSUER.verify(input, staged.itemId));
    await step.do('promote replacement', async () => {
      await this.env.KV.promoteRotation({ path: job.path, jobId, itemId: staged.itemId, digest: verification.digest });
    });
    await step.do('complete job', () => scheduler(this.env).setState(jobId, 'complete'));
    return { state: 'complete' };
  }
}

export default class RotationWorker extends WorkerEntrypoint<Env> {
  async configure(config: Configuration): Promise<void> {
    if (!validConfig(config, this.env.ALLOWED_PROBE_HOSTS)) throw new Error('invalid rotation configuration');
    await this.env.KV.markManaged({ path: config.path });
    await scheduler(this.env).configure(config);
  }

  async getSchedule(input: { path: string }): Promise<{ config: Configuration; nextDue: number } | null> {
    if (!input || typeof input.path !== 'string' || !input.path) throw new Error('invalid rotation path');
    return scheduler(this.env).getSchedule(input.path);
  }

  async disable(input: { path: string }): Promise<void> {
    if (!input || typeof input.path !== 'string' || !input.path) throw new Error('invalid rotation path');
    await scheduler(this.env).disable(input.path);
  }

  async start(input: { path: string }): Promise<Job> {
    const job = await scheduler(this.env).start(input.path);
    if (job.state === 'reserved') {
      try { await this.env.ROTATION_WORKFLOW.create({ id: job.jobId, params: { jobId: job.jobId } }); }
      catch (error) {
        // A repeated trigger can race the creation of the same workflow ID.
        const instance = await this.env.ROTATION_WORKFLOW.get(job.jobId);
        const status = await instance.status();
        if (!status) throw error;
      }
    }
    return job;
  }

  async status(input: { jobId: string }): Promise<Job | null> { return scheduler(this.env).get(input.jobId); }

  async recover(input: { jobId: string }): Promise<Job> {
    const old = await scheduler(this.env).get(input.jobId);
    if (!old || (old.state !== 'needs_recovery' && old.state !== 'recovering')) throw new Error('job is not awaiting recovery');
    const instance = await this.env.ROTATION_WORKFLOW.get(old.jobId);
    const status = await instance.status();
    if (status.status !== 'complete') throw new Error('original workflow has not finished');
    await scheduler(this.env).setState(old.jobId, 'recovering');
    await this.env.KV.cancelRotation({ path: old.path, jobId: old.jobId });
    await scheduler(this.env).setState(old.jobId, 'superseded');
    return this.start({ path: old.path });
  }

  async scheduled(): Promise<void> {
    for (const path of await scheduler(this.env).due()) {
      try { await this.start({ path }); }
      catch { console.error(JSON.stringify({ event: 'rotation_schedule_failed', path })); }
    }
    for (const job of await scheduler(this.env).active()) {
      if (job.state === 'issuing' || job.state === 'reserved') {
        try {
          const instance = await this.env.ROTATION_WORKFLOW.get(job.jobId);
          const status = await instance.status();
          if (status.status === 'errored') await instance.restart();
        } catch {
          console.error(JSON.stringify({ event: 'rotation_restart_failed', jobId: job.jobId, path: job.path }));
        }
      }
      if ((job.state === 'issuing' || job.state === 'needs_recovery' || job.state === 'recovering') &&
          Date.now() >= job.previousExpiresAt - job.refreshSeconds * 1000) {
        console.error(JSON.stringify({ event: 'rotation_grace_deadline', jobId: job.jobId,
          path: job.path, state: job.state, previousExpiresAt: job.previousExpiresAt }));
      }
    }
  }
}
