import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.RotationBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = await readFile(new URL('../services/rotation/src/index.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source.replace(
  "import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from 'cloudflare:workers';",
  'const DurableObject = globalThis.RotationBase, WorkerEntrypoint = globalThis.RotationBase, WorkflowEntrypoint = globalThis.RotationBase;',
), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { RotationScheduler, RotationWorkflow, default: Rotation } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = {
    sql: { exec(query, ...params) {
      const statement = db.prepare(query);
      if (statement.columns().length) return { toArray: () => statement.all(...params) };
      statement.run(...params);
      return { toArray: () => [] };
    } },
    transactionSync(callback) {
      db.exec('BEGIN');
      try { const result = callback(); db.exec('COMMIT'); return result; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
  };
  const sched = new RotationScheduler({ storage }, {});
  const jobs = new Map();
  let issueCount = 0;
  let item = null;
  let failVerify = false;
  const env = {
    ALLOWED_PROBE_HOSTS: 'probe.example.com',
    SCHEDULER: { getByName: () => sched },
    ROTATION_WORKFLOW: {
      async create({ id }) { jobs.set(id, 'running'); },
      async get(id) { return { async status() { return { status: jobs.get(id) }; }, async restart() {} }; },
    },
    KV: {
      async markManaged() {}, async reserveRotation() { return { version: 1 }; },
      async promoteRotation() {}, async cancelRotation() {},
    },
    ADAPTER: { async findStagedVersion() { return item; } },
    ISSUER: {
      async issue() { issueCount++; item = { itemId: 'item' }; return item; },
      async verify() { if (failVerify) throw Error('probe unavailable'); return { digest: 'digest' }; },
    },
  };
  const config = { path: 'access/test', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36),
    probeUrl: 'https://probe.example.com/check', intervalSeconds: 8000, graceSeconds: 4000, refreshSeconds: 600 };
  const worker = new Rotation({}, env);
  const workflow = new RotationWorkflow({}, env);
  const step = { async do(_name, options, callback) { return (callback ?? options)(); } };
  return { worker, workflow, sched, env, config, step, jobs,
    setFailVerify(value) { failVerify = value; }, get issueCount() { return issueCount; } };
}

test('verification retry reconciles the staged item without issuing twice', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  f.setFailVerify(true);
  await assert.rejects(f.workflow.run({ payload: { jobId: job.jobId } }, f.step), /probe unavailable/);
  f.setFailVerify(false);
  const result = await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  assert.equal(result.state, 'complete');
  assert.equal(f.issueCount, 1);
});

test('unknown issuance outcome requires explicit recovery before another job can issue', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  f.env.ISSUER.issue = async () => { throw Error('response lost'); };
  const job = await f.worker.start({ path: f.config.path });
  const result = await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  assert.equal(result.state, 'needs_recovery');
  assert.equal((await f.worker.start({ path: f.config.path })).jobId, job.jobId);
  await assert.rejects(f.worker.recover({ jobId: job.jobId }), /not finished/);
  f.jobs.set(job.jobId, 'complete');
  const replacement = await f.worker.recover({ jobId: job.jobId });
  assert.notEqual(replacement.jobId, job.jobId);
  assert.equal((await f.worker.status({ jobId: job.jobId })).state, 'superseded');
});

test('schedule disable is idempotent and rejects an active rotation', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  assert.equal((await f.worker.getSchedule({ path: f.config.path })).config.intervalSeconds, f.config.intervalSeconds);
  const job = await f.worker.start({ path: f.config.path });
  await assert.rejects(f.worker.disable({ path: f.config.path }), /conflict: rotation job is active/);
  assert.equal((await f.worker.start({ path: f.config.path })).jobId, job.jobId);
  await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  await f.worker.disable({ path: f.config.path });
  assert.equal(await f.worker.getSchedule({ path: f.config.path }), null);
  await f.worker.disable({ path: f.config.path });
  assert.equal((await f.worker.status({ jobId: job.jobId })).state, 'complete');
  await assert.rejects(f.worker.start({ path: f.config.path }), /schedule not found/);
});
