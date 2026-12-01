import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import gateway from '../services/gateway/src/index.ts';

globalThis.RotationBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = await readFile(new URL('../services/rotation/src/index.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source.replace(
  "import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from 'cloudflare:workers';",
  'const DurableObject = globalThis.RotationBase, WorkerEntrypoint = globalThis.RotationBase, WorkflowEntrypoint = globalThis.RotationBase;',
), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { RotationScheduler, RotationWorkflow, SchedulerMetrics, SchedulerRecovery, RecoveryTarget, default: Rotation } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
globalThis.OperationsIntegrationBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const opsSource = (await readFile(new URL('../services/operations/src/index.ts', import.meta.url), 'utf8')).replace(
  "import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.OperationsIntegrationBase, WorkerEntrypoint = globalThis.OperationsIntegrationBase;',
);
const opsJs = ts.transpileModule(opsSource.replace("'../../shared/migration-inventory-schema'", JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts', import.meta.url).href)), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { OperationsState } = await import(`data:text/javascript;base64,${Buffer.from(opsJs).toString('base64')}`);

function integrationOperations() {
  const db = new DatabaseSync(':memory:');
  const objects = new Map();
  const storage = {
    sql: { exec(query, ...params) {
      const statement = db.prepare(query);
      const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []);
      return { toArray: () => rows, one: () => { if (rows.length !== 1) throw Error('expected one row'); return rows[0]; } };
    } },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
  };
  const OPERATIONS_ARCHIVE = {
    async put(key, value) { if (objects.has(key)) return null; objects.set(key,value); return {}; },
    async get(key) { return objects.has(key) ? { text: async () => objects.get(key) } : null; },
    async head(key) { return objects.has(key) ? {} : null; },
  };
  return { state:new OperationsState({storage,blockConcurrencyWhile: fn => fn()},{OPERATIONS_ARCHIVE}), objects };
}

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = {
    async getAlarm() { return this.alarmTime ?? null; },
    async setAlarm(value) { this.alarmTime = value; },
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
  const auditEvents = new Map();
  const env = {
    SCHEDULER_AUDIT_KEY:Buffer.alloc(32,55).toString('base64'),
    OPERATIONS: { async begin({ id }) { return { id, epoch: 1 }; }, async assertEpoch() {}, async finish() {}, async recordSchedulerHistory() {} },
    ALLOWED_PROBE_HOSTS: 'probe.example.com',
    SCHEDULER: { getByName: () => sched },
    ROTATION_WORKFLOW: {
      async create({ id }) { jobs.set(id, 'running'); },
      async get(id) { return { async status() { return { status: jobs.get(id) }; }, async restart() {} }; },
    },
    KV: {
      async markManaged() {}, async reserveRotation() { return { version: 1 }; },
      async getReceipt() { return item ? 'receipt' : null; },
      async promoteRotation() {}, async cancelRotation() {},
    },
    ADAPTER: { async ensureReady() {}, async findStagedVersion() { return item; } },
    ISSUER: {
      async issue() { issueCount++; item = { itemId: 'item' }; return item; },
      async verify() { if (failVerify) throw Error('probe unavailable'); return { digest: 'digest' }; },
    },
    AUDIT: { async recordScheduler(event) { return this.record(event); }, async record(event) {
      const key = `${event.requestId}:${event.phase}`;
      if (auditEvents.has(key)) assert.deepEqual(auditEvents.get(key), event);
      auditEvents.set(key, event);
    } },
  };
  env.OPERATIONS.tryBeginWorkflowLaunch = async ({ id, jobId }) => ({ status: 'admitted', admission: await env.OPERATIONS.begin({ id, kind: `rotation-workflow-launch:${jobId}` }) });
  env.RECOVERY_OPERATIONS = env.OPERATIONS;
  const config = { path: 'access/test', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36),
    probeUrl: 'https://probe.example.com/check', intervalSeconds: 8000, graceSeconds: 4000, refreshSeconds: 600,
    consumers: [{ role: 'reader', subject: 'workload' }] };
  const worker = new Rotation({}, env);
  sched.env = env;
  const workflow = new RotationWorkflow({}, env);
  const step = { async do(_name, options, callback) { return (callback ?? options)(); } };
  return { worker, workflow, sched, env, config, step, jobs, db, auditEvents,
    setFailVerify(value) { failVerify = value; }, setItem(value) { item = value; }, get issueCount() { return issueCount; } };
}

test('rotation configuration rejects unknown top-level and consumer fields before persistence', async () => {
  const f = fixture();
  try {
    const badInputs = [
      { ...f.config, accessSecret: 'must-not-persist' },
      { ...f.config, consumers: [{ ...f.config.consumers[0], credential: 'must-not-persist' }] },
    ];
    for (const input of badInputs) {
      await assert.rejects(f.worker.configure(input), /invalid rotation configuration/);
      await assert.rejects(f.sched.configure(input), /invalid rotation configuration/);
      await assert.rejects(f.sched.activate(input), /invalid rotation configuration/);
    }
    await assert.rejects(f.sched.enrollLegacy({ jobId: 'legacy', consumers: badInputs[1].consumers, requestId: 'r' }), /invalid consumers/);
    for (const table of ['schedules', 'pending_schedules', 'jobs', 'history_outbox', 'audit_outbox'])
      assert.equal(f.db.prepare(`SELECT count(*) AS count FROM ${table}`).get().count, 0);
    await f.worker.configure(f.config);
    const job = await f.sched.start(f.config.path);
    assert.deepEqual(job.consumers, f.config.consumers);
    assert.deepEqual(Object.keys(job).filter(k => k in f.config).sort(), Object.keys(f.config).sort());
  } finally { f.db.close(); }
});

test('scheduler snapshots configuration before asynchronous admission', async () => {
  const f = fixture();
  try {
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    const original = f.sched.admitMutation.bind(f.sched);
    f.sched.admitMutation = async (kind, operation) => { await gate; return original(kind, operation); };
    const input = structuredClone(f.config);
    const pending = f.sched.configure(input);
    input.consumers[0].credential = 'must-not-persist';
    input.extra = 'must-not-persist';
    release();
    await pending;
    const saved = f.db.prepare('SELECT config FROM schedules WHERE path=?').get(f.config.path).config;
    assert.deepEqual(JSON.parse(saved), f.config);
  } finally { f.db.close(); }
});

test('legacy unexpected configuration is preserved but cannot start a new job', async () => {
  const f = fixture();
  try {
    await f.worker.configure(f.config);
    const legacy = { ...f.config, unexpected: 'legacy-data' };
    f.db.prepare('UPDATE schedules SET config=?, next_due=0 WHERE path=?').run(JSON.stringify(legacy), f.config.path);
    const result = await f.sched.startDue(f.config.path);
    assert.equal(result.blocked, 'configuration_requires_reconciliation');
    assert.equal(f.db.prepare('SELECT config FROM schedules WHERE path=?').get(f.config.path).config, JSON.stringify(legacy));
    assert.equal(f.db.prepare('SELECT count(*) AS count FROM jobs').get().count, 0);
  } finally { f.db.close(); }
});

test('batched migration Scheduler observation rejects bookmark drift',async()=>{
  const f=fixture();let bookmark='one';f.sched.currentBookmark=async()=>bookmark;
  const observed=await f.sched.migrationCutoverObservation();assert.equal(observed.bookmark,'one');assert.equal(observed.state.auditPending,0);
  const read=f.sched.bridgeCutoverState.bind(f.sched);f.sched.bridgeCutoverState=()=>{const value=read();bookmark='two';return value;};
  await assert.rejects(f.sched.migrationCutoverObservation(),/bookmark changed/);f.db.close();
});

test('scheduler cutover inspection includes undrained audit records', () => {
  const f = fixture();
  assert.equal(f.sched.bridgeCutoverState().auditPending, 0);
  f.db.prepare('INSERT INTO audit_outbox(id, event) VALUES (?, ?)').run('event','{}');
  assert.equal(f.sched.bridgeCutoverState().auditPending, 1);
});

test('reused request IDs retain different paths, configurations and effective due times',async()=>{
 const f=fixture(),original=Date.now;
 try {
  let now=1_800_000_000_000;Date.now=()=>now;
  await f.sched.configure(f.config,'same-request');
  const first=(await f.sched.auditEvents()).find(row=>JSON.parse(row.event).phase==='rotation-configure-pending');
  await f.sched.configure({...f.config},'same-request');
  assert.equal((await f.sched.auditEvents()).length,1);
  now+=100;
  await f.sched.configure({...f.config,intervalSeconds:f.config.intervalSeconds+100},'same-request');
  const events=await f.sched.auditEvents();assert.equal(events.length,2);
  const payloads=events.map(row=>JSON.parse(row.event));assert.notEqual(payloads[0].intent,payloads[1].intent);
  assert.equal(JSON.stringify(payloads).includes(f.config.probeUrl),false);
  await f.sched.ackAudit(events.map(row=>row.id));assert.deepEqual(await f.sched.auditEvents(),[]);
  // Simulate a Scheduler restore to the earlier configuration; the same request
  // can be recorded again, and an Audit journal deduplicates its exact identity.
  f.db.exec('DELETE FROM schedules; DELETE FROM pending_schedules; UPDATE history_revision SET revision=0,rebased=0,base_revision=0; DELETE FROM history_outbox');
  now-=100;await f.sched.configure(f.config,'same-request');
  const retry=(await f.sched.auditEvents())[0];assert.equal(retry.id,first.id);assert.equal(retry.event,first.event);
  await f.sched.configure({...f.config,path:'access/other',serviceTokenId:'c'.repeat(36)},'same-request');
  assert.equal((await f.sched.auditEvents()).length,2);
 } finally {Date.now=original;f.db.close();}
});

test('changed prior Scheduler state changes a reused request event; concurrent changes roll back',async()=>{
 const f=fixture(),original=Date.now;
 try {
  Date.now=()=>1_800_000_000_000;
  await f.sched.configure(f.config,'first');await f.sched.activate(f.config,'activate');
  const row=f.db.prepare('SELECT config,next_due FROM schedules WHERE path=?').get(f.config.path);
  await f.sched.disable(f.config.path,undefined,'disable-reused');
  const initial=(await f.sched.auditEvents()).find(x=>JSON.parse(x.event).phase==='rotation-disabled');
  f.db.prepare('INSERT INTO schedules VALUES (?,?,?)').run(f.config.path,row.config,row.next_due+1);
  await f.sched.disable(f.config.path,undefined,'disable-reused');
  const disables=(await f.sched.auditEvents()).filter(x=>JSON.parse(x.event).phase==='rotation-disabled');
  assert.equal(disables.length,2);assert.notEqual(disables[1].id,initial.id);
  f.db.prepare('INSERT INTO schedules VALUES (?,?,?)').run(f.config.path,row.config,row.next_due);
  f.sched.ctx.storage.alarmTime=null;
  const originalAlarm=f.sched.ctx.storage.setAlarm;
  f.sched.ctx.storage.setAlarm=async value=>{f.db.prepare('UPDATE schedules SET next_due=next_due+1 WHERE path=?').run(f.config.path);await originalAlarm.call(f.sched.ctx.storage,value);};
  await assert.rejects(f.sched.disable(f.config.path,undefined,'concurrent'),/scheduler changed/);
  assert.ok(f.db.prepare('SELECT path FROM schedules WHERE path=?').get(f.config.path));
 } finally {Date.now=original;f.db.close();}
});

test('new scheduler events remain queued when an old or mismatched Audit Worker rejects them',async()=>{
 const f=fixture();
 try {
  await f.sched.configure(f.config,'request');
  delete f.env.AUDIT.recordScheduler;
  assert.equal(await f.worker.drainAudit(),true);
  assert.equal((await f.sched.auditEvents()).length,1);
  f.env.AUDIT.recordScheduler=async()=>{throw Error('scheduler audit key differs');};
  assert.equal(await f.worker.drainAudit(),true);
  assert.equal((await f.sched.auditEvents()).length,1);
 } finally {f.db.close();}
});

test('missing Scheduler audit key rejects before mutation and releases the admission',async()=>{
 const f=fixture();let began=0,finished=0;
 try {
  f.env.SCHEDULER_AUDIT_KEY=undefined;
  f.env.OPERATIONS.begin=async({id})=>{began++;return {id,epoch:1};};
  f.env.OPERATIONS.finish=async()=>{finished++;};
  await assert.rejects(f.sched.configure(f.config,'request'),/scheduler audit key unavailable/);
  assert.equal(began,1);assert.equal(finished,1);
  assert.equal(f.db.prepare('SELECT count(*) n FROM schedules').get().n,0);
  assert.equal((await f.sched.auditEvents()).length,0);
 } finally {f.db.close();}
});

test('a legacy outbox ID collision never silently suppresses a new scheduler event',async()=>{
 const f=fixture();
 try {
  const old={requestId:'same',path:f.config.path,phase:'rotation-configure-pending'};
  f.db.prepare('INSERT INTO audit_outbox VALUES (?,?)').run('same:rotation-configure-pending',JSON.stringify(old));
  await f.sched.configure(f.config,'same');
  const events=await f.sched.auditEvents();assert.equal(events.length,2);
  assert.equal(JSON.parse(events[0].event).schedulerAuditV2,undefined);
  assert.equal(JSON.parse(events[1].event).schedulerAuditV2,true);
 } finally {f.db.close();}
});

test('private scheduler capacity metrics measure history without exposing or changing state', async () => {
  const f = fixture();
  f.env.SCHEDULER_HISTORY_MAX_JOBS = '10';
  await f.worker.configure(f.config);
  const before = f.sched.historyState();
  const metrics = await new SchedulerMetrics({}, f.env).historyCapacity();
  assert.equal(metrics.jobsLowerBound, 0);
  assert.equal(metrics.scanCapped, false);
  assert.equal(metrics.maxJobs, 10);
  assert.ok(metrics.estimatedSnapshotBytes >= 256);
  assert.equal(JSON.stringify(metrics).includes(f.config.path), false);
  assert.deepEqual(f.sched.historyState(), before);
  f.env.SCHEDULER_HISTORY_MAX_BYTES = 'broken';
  await assert.rejects(new SchedulerMetrics({}, f.env).historyCapacity(), /invalid scheduler history byte limit/);
  assert.deepEqual(f.sched.historyState(), before);
});

test('scheduler capacity scan reports a capped lower bound on large history', async () => {
  const f = fixture();
  f.db.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 100002)
    INSERT INTO jobs(id,path,state,job) SELECT printf('job-%d',i), 'path', 'complete', '{}' FROM n`);
  const metrics = await new SchedulerMetrics({}, f.env).historyCapacity();
  assert.equal(metrics.jobsLowerBound, 100001);
  assert.equal(metrics.scanCapped, true);
  assert.ok(metrics.estimatedSnapshotBytes > metrics.maxSnapshotBytes);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM jobs').get().n, 100002);
  f.db.close();
});

test('scheduler history job cap blocks new issuer jobs without blocking active completion or deleting history', async () => {
  const f = fixture();
  f.env.SCHEDULER_HISTORY_MAX_JOBS = '1';
  await f.worker.configure(f.config);
  const warnings = [];
  const previousWarn = console.warn;
  let job;
  console.warn = (...args) => { warnings.push(args.join(' ')); };
  try { job = await f.sched.start(f.config.path, undefined, 'first'); } finally { console.warn = previousWarn; }
  assert.ok(warnings.some(value => JSON.parse(value).event === 'rotation_scheduler_history_capacity_warning'));
  // A lower byte budget must also leave in-flight work recoverable.
  f.env.SCHEDULER_HISTORY_MAX_BYTES = '1024';
  const history = f.sched.historyState();
  const same = await f.sched.start(f.config.path, undefined, 'rediscovered');
  assert.equal(same.jobId, job.jobId);
  assert.equal(f.sched.historyState().revision, history.revision, 'rediscovery has no logical history change');
  assert.ok((await f.sched.auditEvents()).some(row => JSON.parse(row.event).requestId === 'rediscovered'));
  assert.equal((await f.sched.claimIssuer(job.jobId)).state, 'issuing');
  await f.sched.setState(job.jobId, 'complete', 'completed', 1);
  await f.sched.acknowledge({ path: f.config.path, version: 1, role: 'reader', subject: 'workload', requestId: 'ack' });
  const before = f.sched.historyState();
  await assert.rejects(f.sched.start(f.config.path, undefined, 'blocked'), /scheduler retained history capacity reached/);
  assert.deepEqual(f.sched.historyState(), before, 'capacity check does not mutate history');
  assert.equal((await f.sched.get(job.jobId)).state, 'complete');
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM jobs').get().n, 1);
  assert.equal(f.issueCount, 0);
});

test('scheduler history byte estimate blocks a new job before dispatch and reports scheduled capacity', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  f.env.SCHEDULER_HISTORY_MAX_BYTES = '1024';
  f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
  const before = f.sched.historyState();
  const messages = [];
  const previous = console.error;
  console.error = (...args) => { messages.push(args.join(' ')); };
  try { await f.worker.scheduled(); } finally { console.error = previous; }
  assert.ok(messages.some(value => JSON.parse(value).event === 'rotation_scheduler_history_capacity'));
  const after = f.sched.historyState();
  assert.equal(after.revision, before.revision);
  assert.equal(after.snapshot, before.snapshot, 'capacity refusal does not alter logical scheduler state');
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM jobs').get().n, 0);
  assert.equal(f.jobs.size, 0);
  assert.equal(f.issueCount, 0);
});

test('invalid scheduler history limits fail closed before a new job is reserved', async () => {
  for (const [key, value] of [['SCHEDULER_HISTORY_MAX_JOBS', '0'], ['SCHEDULER_HISTORY_MAX_BYTES', 'NaN'], ['SCHEDULER_HISTORY_MAX_BYTES', '999999999']]) {
    const f = fixture();
    await f.worker.configure(f.config);
    f.env[key] = value;
    await assert.rejects(f.sched.start(f.config.path), /invalid scheduler history/);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM jobs').get().n, 0);
    assert.equal(f.issueCount, 0);
  }
});

test('invalid scheduler history limits do not strand cron admissions across retries', async () => {
  for (const [key, value] of [['SCHEDULER_HISTORY_MAX_JOBS', '0'], ['SCHEDULER_HISTORY_MAX_BYTES', 'NaN']]) {
    const f = fixture(), operations = integrationOperations();
    f.env.OPERATIONS = {
      async begin(input) { return operations.state.begin(input); },
      async finish(input) { return operations.state.finish(input); },
      async recordSchedulerHistory() {},
    };
    await f.worker.configure(f.config);
    f.env[key] = value;
    f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
    const messages = [], original = console.error;
    console.error = (...args) => { messages.push(args.join(' ')); };
    try {
      await f.worker.scheduled();
      await f.worker.scheduled();
    } finally { console.error = original; }
    assert.equal(messages.filter(value => JSON.parse(value).event === 'rotation_scheduler_history_config_invalid').length, 2);
    assert.equal(operations.state.outstandingAdmissions({ limit: 100 }).length, 0);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM jobs').get().n, 0);
    assert.equal(f.issueCount, 0);
  }
});

test('Workflow retries read-only bridge readiness before claiming issuer', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({path:f.config.path});
  let attempts = 0;
  f.env.ADAPTER.ensureReady = async () => {
    attempts++;
    assert.equal((await f.sched.get(job.jobId)).state, 'reserved');
    assert.equal(f.issueCount, 0);
    if (attempts === 1) throw Error('bridge temporarily unavailable');
  };
  const step = { async do(name, options, callback) {
    const action = callback ?? options;
    if (name !== 'bridge readiness') return action();
    await assert.rejects(action(), /bridge temporarily unavailable/);
    return action(); // Model Workflow retrying the read-only step.
  } };
  assert.deepEqual(await f.workflow.run({payload:{jobId:job.jobId}},step), {state:'complete'});
  assert.equal(attempts, 2);
  assert.equal(f.issueCount, 1);
});

test('exhausted bridge readiness releases only its pre-claim Workflow admission', async () => {
  const f = fixture();
  const active = new Map();
  f.env.OPERATIONS.begin = async ({id,kind}) => { active.set(id,kind); return {id,epoch:1}; };
  f.env.OPERATIONS.finish = async ({id}) => { active.delete(id); };
  await f.worker.configure(f.config);
  const job = await f.worker.start({path:f.config.path});
  // Another invocation's uncertain issuer must stay fenced independently.
  active.set('issuer:prior', 'issuer');
  f.env.ADAPTER.ensureReady = async () => { throw Error('bridge unavailable'); };
  await assert.rejects(f.workflow.run({payload:{jobId:job.jobId}},f.step), /rotation bridge readiness unavailable/);
  assert.equal((await f.sched.get(job.jobId)).state, 'reserved');
  assert.equal(f.issueCount, 0);
  assert.deepEqual([...active], [['issuer:prior', 'issuer']]);
});

test('an error after issuer claim cannot masquerade as pre-claim readiness failure', async () => {
  const f = fixture();
  const active = new Map();
  f.env.OPERATIONS.begin = async ({id,kind}) => { active.set(id,kind); return {id,epoch:1}; };
  f.env.OPERATIONS.finish = async ({id}) => { active.delete(id); };
  await f.worker.configure(f.config);
  const job = await f.worker.start({path:f.config.path});
  f.env.ISSUER.verify = async () => { throw Error('rotation bridge readiness unavailable'); };
  await assert.rejects(f.workflow.run({payload:{jobId:job.jobId}},f.step), /rotation bridge readiness unavailable/);
  assert.equal(f.issueCount, 1);
  assert.deepEqual([...active.values()], ['rotation-workflow']);
});

test('an uncertain reservation failure retains the Workflow admission', async () => {
  const f = fixture();
  const active = new Map();
  let reservationStarted = false, readinessCalls = 0;
  f.env.OPERATIONS.begin = async ({id,kind}) => { active.set(id,kind); return {id,epoch:1}; };
  f.env.OPERATIONS.finish = async ({id}) => { active.delete(id); };
  await f.worker.configure(f.config);
  const job = await f.worker.start({path:f.config.path});
  f.env.KV.reserveRotation = async () => {
    reservationStarted = true;
    throw Error('rotation bridge readiness unavailable');
  };
  f.env.ADAPTER.ensureReady = async () => { readinessCalls++; };
  await assert.rejects(f.workflow.run({payload:{jobId:job.jobId}},f.step), /rotation bridge readiness unavailable/);
  assert.equal(reservationStarted, true);
  assert.equal(readinessCalls, 0);
  assert.equal(f.issueCount, 0);
  assert.equal((await f.sched.get(job.jobId)).state, 'reserved');
  assert.deepEqual([...active.values()], ['rotation-workflow']);
});

test('pause during failed readiness releases only the current Workflow fence', async () => {
  const f = fixture();
  const active = new Map();
  let paused = false, entered, release;
  const started = new Promise(resolve => { entered = resolve; });
  const blocked = new Promise(resolve => { release = resolve; });
  f.env.OPERATIONS.begin = async ({id,kind}) => {
    if (paused) throw Error('maintenance');
    active.set(id,kind); return {id,epoch:1};
  };
  f.env.OPERATIONS.finish = async ({id}) => { active.delete(id); };
  await f.worker.configure(f.config);
  const job = await f.worker.start({path:f.config.path});
  active.set('issuer:prior','issuer');
  f.env.ADAPTER.ensureReady = async () => { entered(); await blocked; throw Error('bridge unavailable'); };
  const running = f.workflow.run({payload:{jobId:job.jobId}},f.step);
  await started;
  paused = true;
  release();
  await assert.rejects(running, /rotation bridge readiness unavailable/);
  assert.equal((await f.sched.get(job.jobId)).state, 'reserved');
  assert.equal(f.issueCount, 0);
  assert.deepEqual([...active], [['issuer:prior','issuer']]);
});

test('clean namespace validates authenticated adoption after a simulated source rollback', async () => {
  const source = fixture(), target = fixture();
  const sourceOps = integrationOperations(), targetOps = integrationOperations();
  source.env.OPERATIONS = sourceOps.state;
  source.sched.env = source.env;
  source.sched.ctx.storage.getCurrentBookmark = async () => 'source-bookmark';
  source.env.ISSUER.issue = async () => { source.setItem({itemId:'source-item'}); return {itemId:'source-item',digest:'source-digest'}; };
  source.env.KV.promoteRotation = async ({path,jobId,itemId,digest}) => {
    const publication = {operationId:jobId,path,version:1,itemId,digest};
    await sourceOps.state.preparePublication(publication);
    await sourceOps.state.completePublication(publication);
  };
  await source.worker.configure(source.config);
  const old = await source.worker.start({path:source.config.path});
  await source.workflow.run({payload:{jobId:old.jobId}},source.step);
  await source.worker.acknowledge({path:source.config.path,version:1,role:'reader',subject:'workload',requestId:'source-ack'});
  await source.sched.drainHistory();
  assert.equal(source.sched.historyState().pending,0);
  sourceOps.state.pause();
  const manifestId = crypto.randomUUID();
  sourceOps.state.beginRecoveryManifest({id:manifestId,path:source.config.path,evidence:'verified test roster',operator:'operator:test',requestId:'capture',attested:true});
  const manifest = await sourceOps.state.completeRecoveryManifest({id:manifestId,scheduler:source.sched.historyState(),bookmark:'source-bookmark'});
  // Model an older Scheduler snapshot in local SQLite. This is not Cloudflare PITR.
  source.db.prepare('DELETE FROM adoption WHERE path = ?').run(source.config.path);
  assert.equal(source.sched.adoption(source.config.path),null);
  assert.deepEqual(await sourceOps.state.recoveryManifest({id:manifestId}),manifest);

  target.env.OPERATIONS = targetOps.state;
  target.env.EVIDENCE_OPERATIONS = targetOps.state;
  target.env.SOURCE_MANIFEST = sourceOps.state;
  target.sched.env = target.env;
  target.sched.ctx.storage.getCurrentBookmark = async () => 'target-scheduler';
  target.env.VAULT_RECOVERY = { async currentBookmark() { return 'target-vault'; }, async verifyActive() { return {version:1,itemId:'target-item'}; } };
  target.env.ISSUER.issue = async () => { target.setItem({itemId:'target-item'}); return {itemId:'target-item',digest:'target-digest'}; };
  target.env.ISSUER.verify = async () => ({digest:'target-digest'});
  // Provider creation time and credential verification are simulated in this local test.
  target.env.ISSUER.inspectToken = async () => ({createdAt:new Date(Date.parse(manifest.createdAt)+1000).toISOString(),expiresAt:null});
  const config = {...target.config,path:'access/replacement',serviceTokenId:'c'.repeat(36)};
  await target.worker.configure(config);
  const job = await target.worker.start({path:config.path});
  await target.workflow.run({payload:{jobId:job.jobId}},target.step);
  const verifier = new RecoveryTarget({},target.env);
  const input = {manifestId,replacementJobId:job.jobId};
  assert.deepEqual(await verifier.verifyReplacement(input), {ready:false,reason:'consumer_adoption_incomplete',sourceResumeAuthorized:false});

  const gatewayEnv = { OPERATIONS:targetOps.state, ROTATION:target.worker, AUDIT:{async record(){}},
    IDENTITY:{async lookup(token) { return token === 'consumer-token' ? {role:'reader',subject:'workload',expiresAt:Date.now()+60000} : null; }},
    POLICY:{async authorize(role,path,capability) { return role === 'reader' && path === `secret/data/${config.path}` && capability === 'read'; }} };
  const acknowledge = token => gateway.fetch(new Request('https://example.test/v1/rotation/ack', {method:'POST',headers:{'x-vault-token':token},body:JSON.stringify({path:config.path,version:1,subject:'untrusted-input'})}), gatewayEnv);
  assert.equal((await acknowledge('wrong-token')).status,403);
  assert.equal((await acknowledge('consumer-token')).status,200);
  const report = await verifier.verifyReplacement(input);
  assert.equal(report.ready,true);
  assert.deepEqual(report.acknowledged,[{role:'reader',subject:'workload'}]);
  assert.equal(report.sourceResumeAuthorized,false);
  assert.equal(sourceOps.state.status().maintenance,true);
  assert.equal(targetOps.state.status().outstanding,0);
  const archived = targetOps.objects.get(`replacement-evidence/${manifestId}/${job.jobId}/${report.evidenceId}.json`);
  assert.ok(archived);
  assert.equal(JSON.parse(archived).schedulerRevision, target.sched.historyState().revision);
});

test('replacement verification binds fresh provider token and authenticated adoption to sealed source manifest', async () => {
  const f = fixture();
  const manifest = { id:'manifest', epoch:2, createdAt:'2026-01-01T00:00:00Z', path:'old/path', accountId:f.config.accountId,
    serviceTokenId:'c'.repeat(36), probeUrl:f.config.probeUrl, consumers:f.config.consumers, schedulerRevision:4, schedulerBookmark:'source' };
  f.env.SOURCE_MANIFEST = { async recoveryManifest() { return structuredClone(manifest); } };
  f.env.EVIDENCE_OPERATIONS = { async recordReplacementEvidence() {} };
  f.env.OPERATIONS.assertEpoch = async () => {};
  f.env.VAULT_RECOVERY = { async currentBookmark() { return 'vault'; }, async verifyActive() { return { version:1, itemId:'item' }; } };
  f.sched.ctx.storage.getCurrentBookmark = async () => 'scheduler';
  f.env.ISSUER.inspectToken = async () => ({ createdAt:'2026-01-02T00:00:00Z', expiresAt:null });
  f.env.ISSUER.verify = async () => ({ digest:'ok' });
  await f.worker.configure(f.config);
  const job = await f.worker.start({path:f.config.path});
  await f.workflow.run({payload:{jobId:job.jobId}},f.step);
  const verifier = new RecoveryTarget({},f.env);
  const input = {manifestId:'manifest',replacementJobId:job.jobId};
  assert.deepEqual(await verifier.verifyReplacement(input), {ready:false,reason:'consumer_adoption_incomplete',sourceResumeAuthorized:false});
  f.db.prepare('UPDATE adoption SET acknowledgements = ? WHERE path = ?').run(JSON.stringify([{role:'reader',subject:'unknown'}]),f.config.path);
  await assert.rejects(verifier.verifyReplacement(input), /adoption state is invalid/);
  f.db.prepare('UPDATE adoption SET acknowledgements = ? WHERE path = ?').run('[]',f.config.path);
  await f.worker.acknowledge({path:f.config.path,version:1,role:'reader',subject:'workload',requestId:'ack'});
  const result = await verifier.verifyReplacement(input);
  assert.equal(result.ready,true);
  assert.equal(result.version,1);
  assert.equal(result.sourceResumeAuthorized,false);
  assert.equal(result.providerRevocationRequired,true);
  manifest.serviceTokenId = f.config.serviceTokenId;
  await assert.rejects(verifier.verifyReplacement(input), /replacement target differs/);
  manifest.serviceTokenId = 'c'.repeat(36);
  manifest.consumers = [{role:'reader',subject:'another'}];
  await assert.rejects(verifier.verifyReplacement(input), /roster differs/);
  manifest.consumers = f.config.consumers;
  f.env.ISSUER.inspectToken = async () => ({createdAt:'2026-01-01T00:00:00Z',expiresAt:null});
  await assert.rejects(verifier.verifyReplacement(input), /not created after/);
  f.env.ISSUER.inspectToken = async () => ({createdAt:'2026-01-02T00:00:00Z',expiresAt:new Date(Date.now()+60000).toISOString()});
  await assert.rejects(verifier.verifyReplacement(input), /expires before its next rotation/);
  f.env.ISSUER.inspectToken = async () => ({createdAt:'2026-01-02T00:00:00Z',expiresAt:new Date(Date.now()+100000000).toISOString()});
  assert.equal((await verifier.verifyReplacement(input)).sourceResumeAuthorized,false);
  f.env.VAULT_RECOVERY.verifyActive = async () => ({version:2,itemId:'item'});
  await assert.rejects(verifier.verifyReplacement(input), /not the active credential/);
  f.env.VAULT_RECOVERY.verifyActive = async () => ({version:1,itemId:'item'});
  let reads = 0;
  f.env.SOURCE_MANIFEST.recoveryManifest = async () => { if (++reads === 2) throw Error('source no longer sealed'); return structuredClone(manifest); };
  await assert.rejects(verifier.verifyReplacement(input), /source no longer sealed/);
  f.env.SOURCE_MANIFEST.recoveryManifest = async () => structuredClone(manifest);
  f.env.EVIDENCE_OPERATIONS.recordReplacementEvidence = async () => { throw Error('archive unavailable'); };
  await assert.rejects(verifier.verifyReplacement(input), /archive unavailable/);
  f.env.EVIDENCE_OPERATIONS.recordReplacementEvidence = async () => {};
  f.env.OPERATIONS.assertEpoch = async () => { throw Error('target epoch changed'); };
  await assert.rejects(verifier.verifyReplacement(input), /target epoch changed/);
  f.env.OPERATIONS.begin = async () => { throw Error('maintenance'); };
  await assert.rejects(verifier.verifyReplacement(input), /maintenance/);
});

test('replacement verification tolerates outbox drainage but rejects changed scheduler evidence', async () => {
  const f = fixture();
  const manifest = { id:'manifest', epoch:2, createdAt:'2026-01-01T00:00:00Z', path:'old/path', accountId:f.config.accountId,
    serviceTokenId:'c'.repeat(36), probeUrl:f.config.probeUrl, consumers:f.config.consumers, schedulerRevision:4, schedulerBookmark:'source' };
  f.env.SOURCE_MANIFEST = { async recoveryManifest() { return structuredClone(manifest); } };
  f.env.EVIDENCE_OPERATIONS = { async recordReplacementEvidence() {} };
  f.env.OPERATIONS.assertEpoch = async () => {};
  f.env.VAULT_RECOVERY = { async currentBookmark() { return 'vault'; }, async verifyActive() { return { version:1, itemId:'item' }; } };
  f.env.ISSUER.inspectToken = async () => ({ createdAt:'2026-01-02T00:00:00Z', expiresAt:null });
  let bookmark = 0;
  f.sched.ctx.storage.getCurrentBookmark = async () => String(bookmark);
  await f.worker.configure(f.config);
  const job = await f.worker.start({path:f.config.path});
  await f.workflow.run({payload:{jobId:job.jobId}}, f.step);
  await f.worker.acknowledge({path:f.config.path,version:1,role:'reader',subject:'workload',requestId:'ack'});
  const verifier = new RecoveryTarget({}, f.env);
  const input = {manifestId:'manifest',replacementJobId:job.jobId};
  // The durable object may still run a prior deployment that has historyState
  // but has never implemented the newer verificationState RPC.
  f.sched.verificationState = undefined;
  const before = f.sched.historyState();
  f.env.ISSUER.verify = async () => {
    const events = await f.sched.auditEvents();
    await f.sched.ackAudit([events[0].id]);
    bookmark++; // Durable Object bookmarks also reflect these outbox deletes.
    return {digest:'ok'};
  };
  assert.equal((await verifier.verifyReplacement(input)).ready, true);
  const afterDrain = f.sched.historyState();
  assert.equal(afterDrain.revision, before.revision);
  assert.equal(afterDrain.snapshot, before.snapshot);
  f.env.ISSUER.verify = async () => {
    const changed = { ...f.config, intervalSeconds: f.config.intervalSeconds + 60 };
    await f.worker.configure(changed);
    await f.worker.configure(f.config); // Returning to the original configuration must still be detected.
    return {digest:'ok'};
  };
  await assert.rejects(verifier.verifyReplacement(input), /recovery state changed during verification/);
  f.env.ISSUER.verify = async () => {
    f.db.prepare('UPDATE adoption SET acknowledgements = ? WHERE path = ?').run('[]', f.config.path);
    return {digest:'ok'};
  };
  await assert.rejects(verifier.verifyReplacement(input), /recovery state changed during verification/);
  const actualHistory = f.sched.historyState.bind(f.sched);
  f.sched.historyState = () => ({ ...actualHistory(), snapshot: JSON.stringify({jobs: {}, adoption: []}) });
  await assert.rejects(verifier.verifyReplacement(input), /invalid scheduler snapshot/);
  f.sched.historyState = () => {
    const history = actualHistory();
    const snapshot = JSON.parse(history.snapshot);
    snapshot.jobs.find(row => row.id === job.jobId).path = 'another/path';
    return { ...history, snapshot: JSON.stringify(snapshot) };
  };
  await assert.rejects(verifier.verifyReplacement(input), /invalid scheduler job/);
});

test('scheduler restore archives baseline before scheduling and aborts on undo archival failure', async () => {
  const f = fixture();
  const events = [];
  f.env.OPERATIONS.consumeRestore = async () => { events.push('consume'); return { bookmark: 'aaa-target' }; };
  f.env.OPERATIONS.recordRestoreBaseline = async ({ bookmark }) => { events.push(`baseline:${bookmark}`); };
  f.env.OPERATIONS.recordRestoreUndo = async () => { events.push('undo'); throw Error('archive unavailable'); };
  f.sched.ctx.storage.getCurrentBookmark = async () => 'baseline';
  f.sched.ctx.storage.onNextSessionRestoreBookmark = async bookmark => { events.push(`schedule:${bookmark}`); return 'exact-undo'; };
  f.sched.ctx.abort = () => { events.push('abort'); };
  f.sched.ctx.storage.sync = async () => { events.push('sync'); };
  await assert.rejects(f.sched.applyRestore({ id: 'preview' }), /archive unavailable/);
  assert.deepEqual(events, ['consume', 'sync', 'baseline:baseline', 'schedule:aaa-target', 'undo', 'abort']);
  events.length = 0;
  f.sched.ctx.storage.sql.exec('DELETE FROM cygnus_restore_markers');
  f.env.OPERATIONS.recordRestoreBaseline = async () => { events.push('baseline-failed'); throw Error('baseline unavailable'); };
  await assert.rejects(f.sched.applyRestore({ id: 'preview' }), /baseline unavailable/);
  assert.deepEqual(events, ['consume', 'sync', 'baseline-failed']);
});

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

test('workflow and cron finish normal admissions through the normal binding', async () => {
  const f = fixture();
  const active = new Map(), finished = [];
  f.env.OPERATIONS.begin = async ({ id, kind }) => { active.set(id, kind); return { id, epoch: 1 }; };
  f.env.OPERATIONS.finish = async ({ id }) => {
    assert.ok(active.has(id), 'normal binding only finishes active normal admissions');
    finished.push(active.get(id));
    active.delete(id);
  };
  f.env.RECOVERY_OPERATIONS = { async finish() { throw Error('recovery binding cannot finish normal admissions'); } };
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  assert.equal((await f.workflow.run({ payload: { jobId: job.jobId } }, f.step)).state, 'complete');
  await f.worker.scheduled();
  assert.ok(finished.includes('rotation-workflow'));
  assert.ok(finished.includes('rotation-cron'));
  assert.equal(active.size, 0);
});

test('a known existing Workflow converges without a second create', async () => {
  const f = fixture();
  let creates = 0;
  const create = f.env.ROTATION_WORKFLOW.create;
  f.env.ROTATION_WORKFLOW.create = async input => { creates++; return create(input); };
  await f.worker.configure(f.config);
  const first = await f.worker.start({ path: f.config.path });
  const again = await f.worker.start({ path: f.config.path });
  assert.equal(again.jobId, first.jobId);
  assert.equal(creates, 1);
});

test('an older Operations binding fails closed before Workflow creation', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  delete f.env.OPERATIONS.tryBeginWorkflowLaunch;
  await assert.rejects(f.worker.start({ path: f.config.path }), /tryBeginWorkflowLaunch/);
  assert.equal(f.jobs.size, 0);
});

test('pause before Workflow create releases only the unused launch admission', async () => {
  const f = fixture(), operations = integrationOperations();
  f.env.OPERATIONS = {
    async begin(input) { return operations.state.begin(input); },
    async tryBeginWorkflowLaunch(input) { return operations.state.tryBeginWorkflowLaunch(input); },
    async assertEpoch(input) { return operations.state.assertEpoch(input); },
    async finish(input) { return operations.state.finish(input); },
    async recordSchedulerHistory() {},
  };
  await f.worker.configure(f.config);
  f.env.ROTATION_WORKFLOW.get = async () => {
    operations.state.pause();
    return { async status() { return { status: undefined }; }, async restart() {} };
  };
  await assert.rejects(f.worker.start({ path: f.config.path }), /no longer valid/);
  assert.equal(f.jobs.size, 0);
  assert.deepEqual(operations.state.status(), { epoch: 2, maintenance: true, outstanding: 0 });
});

test('uncertain Workflow create fences retries for that job without retrying create', async () => {
  const f = fixture(), operations = integrationOperations();
  f.env.OPERATIONS = {
    async begin(input) { return operations.state.begin(input); },
    async tryBeginWorkflowLaunch(input) { return operations.state.tryBeginWorkflowLaunch(input); },
    async assertEpoch(input) { return operations.state.assertEpoch(input); },
    async finish(input) { return operations.state.finish(input); },
    async recordSchedulerHistory() {},
  };
  await f.worker.configure(f.config);
  let creates = 0;
  f.env.ROTATION_WORKFLOW.create = async () => { creates++; throw Error('create acknowledgement lost'); };
  await assert.rejects(f.worker.start({ path: f.config.path }), /acknowledgement lost/);
  await assert.rejects(f.worker.start({ path: f.config.path }), /launch outcome is unresolved/);
  assert.equal(creates, 1);
  const admissions = operations.state.outstandingAdmissions({ limit: 100 });
  assert.equal(admissions.length, 1);
  assert.match(admissions[0].kind, /^rotation-workflow-launch:/);
  operations.state.pause();
  assert.throws(() => operations.state.resume(), /not drained/);
});

test('an unconfirmed lookup followed by duplicate create retains the launch fence', async () => {
  const f = fixture(), operations = integrationOperations();
  f.env.OPERATIONS = {
    async begin(input) { return operations.state.begin(input); },
    async tryBeginWorkflowLaunch(input) { return operations.state.tryBeginWorkflowLaunch(input); },
    async assertEpoch(input) { return operations.state.assertEpoch(input); },
    async finish(input) { return operations.state.finish(input); },
    async recordSchedulerHistory() {},
  };
  await f.worker.configure(f.config);
  let creates = 0;
  f.env.ROTATION_WORKFLOW.get = async () => { throw Error('transient lookup failure'); };
  f.env.ROTATION_WORKFLOW.create = async () => { creates++; throw Error('duplicate workflow id'); };
  await assert.rejects(f.worker.start({ path: f.config.path }), /duplicate workflow id/);
  await assert.rejects(f.worker.start({ path: f.config.path }), /launch outcome is unresolved/);
  assert.equal(creates, 1);
  const admissions = operations.state.outstandingAdmissions({ limit: 100 });
  assert.equal(admissions.length, 1);
  assert.match(admissions[0].kind, /^rotation-workflow-launch:/);
});

test('pause while Workflow create is in flight retains the launch admission until acknowledgement', async () => {
  const f = fixture(), operations = integrationOperations();
  f.env.OPERATIONS = {
    async begin(input) { return operations.state.begin(input); },
    async tryBeginWorkflowLaunch(input) { return operations.state.tryBeginWorkflowLaunch(input); },
    async assertEpoch(input) { return operations.state.assertEpoch(input); },
    async finish(input) { return operations.state.finish(input); },
    async recordSchedulerHistory() {},
  };
  await f.worker.configure(f.config);
  let started, release;
  const startedPromise = new Promise(resolve => { started = resolve; });
  const blocked = new Promise(resolve => { release = resolve; });
  f.env.ROTATION_WORKFLOW.create = async ({id}) => { started(); await blocked; f.jobs.set(id, 'running'); };
  const result = f.worker.start({ path: f.config.path });
  await startedPromise;
  assert.deepEqual(operations.state.pause(), { epoch: 2, maintenance: true, outstanding: 1 });
  assert.throws(() => operations.state.resume(), /not drained/);
  release();
  await result;
  assert.deepEqual(operations.state.status(), { epoch: 2, maintenance: true, outstanding: 0 });
});

test('an uncertain scheduled Workflow restart does not issue a second mutation', async () => {
  const f = fixture(), operations = integrationOperations();
  f.env.OPERATIONS = {
    async begin(input) { return operations.state.begin(input); },
    async tryBeginWorkflowLaunch(input) { return operations.state.tryBeginWorkflowLaunch(input); },
    async assertEpoch(input) { return operations.state.assertEpoch(input); },
    async finish(input) { return operations.state.finish(input); },
    async recordSchedulerHistory() {},
  };
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  f.jobs.set(job.jobId, 'errored');
  let restarts = 0, creates = 0;
  f.env.ROTATION_WORKFLOW.get = async () => ({ async status() { return { status: 'errored' }; },
    async restart() { restarts++; throw Error('restart outcome unknown'); } });
  f.env.ROTATION_WORKFLOW.create = async () => { creates++; };
  await assert.rejects(f.worker.scheduled(), /outcome uncertain/);
  assert.equal(restarts, 1);
  assert.equal(creates, 0);
  const admissions = operations.state.outstandingAdmissions({ limit: 100 });
  assert.ok(admissions.some(row => row.kind === `rotation-workflow-launch:${job.jobId}`));
  await f.worker.scheduled();
  assert.equal(restarts, 1);
  assert.equal(creates, 0);
});

test('cron skips an unacknowledged rotation without leaving an admission open', async () => {
  const f = fixture();
  const active = new Map();
  f.env.OPERATIONS.begin = async ({ id, kind }) => { active.set(id, kind); return { id, epoch: 1 }; };
  f.env.OPERATIONS.finish = async ({ id }) => { assert.ok(active.delete(id)); };
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
  const priorJobs = f.jobs.size;
  await f.worker.scheduled();
  assert.equal(f.jobs.size, priorJobs);
  assert.equal(active.size, 0);
  await f.worker.acknowledge({ path: f.config.path, version: 1, role: 'reader', subject: 'workload', requestId: 'ack' });
  await f.worker.scheduled();
  assert.equal(f.jobs.size, priorJobs + 1);
  assert.equal(active.size, 0);
});

test('cron retains its admission when workflow creation has an uncertain outcome', async () => {
  const f = fixture();
  const active = new Map();
  f.env.OPERATIONS.begin = async ({ id, kind }) => {
    if (kind.startsWith('rotation-workflow-launch:') && [...active.values()].includes(kind)) throw Error('conflict: workflow launch outcome is unresolved');
    active.set(id, kind); return { id, epoch: 1 };
  };
  f.env.OPERATIONS.finish = async ({ id }) => { assert.ok(active.delete(id)); };
  await f.worker.configure(f.config);
  f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
  let calls = 0;
  f.env.ROTATION_WORKFLOW.create = async () => { calls++; throw Error('creation outcome unknown'); };
  await assert.rejects(f.worker.scheduled(), /outcome uncertain/);
  assert.equal(calls, 1);
  assert.equal([...active.values()].filter(kind => kind === 'rotation-cron').length, 1);
  assert.equal([...active.values()].filter(kind => kind.startsWith('rotation-workflow-launch:')).length, 1);
});

test('overlapping cron launches release only the known-busy cron admission', async () => {
  const f = fixture(), operations = integrationOperations();
  f.env.OPERATIONS = {
    async begin(input) { return operations.state.begin(input); },
    async tryBeginWorkflowLaunch(input) { return operations.state.tryBeginWorkflowLaunch(input); },
    async assertEpoch(input) { return operations.state.assertEpoch(input); },
    async finish(input) { return operations.state.finish(input); },
    async recordSchedulerHistory() {},
  };
  await f.worker.configure(f.config);
  f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
  let started, release, creates = 0;
  const startedPromise = new Promise(resolve => { started = resolve; });
  const blocked = new Promise(resolve => { release = resolve; });
  f.env.ROTATION_WORKFLOW.create = async ({ id }) => { creates++; started(); await blocked; f.jobs.set(id, 'running'); };
  const first = f.worker.scheduled();
  await startedPromise;
  await f.worker.scheduled();
  const held = operations.state.outstandingAdmissions({ limit: 100 });
  assert.equal(held.filter(row => row.kind === 'rotation-cron').length, 1);
  assert.equal(held.filter(row => row.kind.startsWith('rotation-workflow-launch:')).length, 1);
  assert.equal(creates, 1);
  release();
  await first;
  assert.equal(operations.state.outstandingAdmissions({ limit: 100 }).length, 0);
  assert.equal(creates, 1);
});

test('a lost launch-acquisition reply retains the cron and launch admissions', async () => {
  const f = fixture(), operations = integrationOperations();
  f.env.OPERATIONS = {
    async begin(input) { return operations.state.begin(input); },
    async tryBeginWorkflowLaunch(input) { operations.state.tryBeginWorkflowLaunch(input); throw Error('reply lost'); },
    async assertEpoch(input) { return operations.state.assertEpoch(input); },
    async finish(input) { return operations.state.finish(input); },
    async recordSchedulerHistory() {},
  };
  await f.worker.configure(f.config);
  f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
  await assert.rejects(f.worker.scheduled(), /outcome uncertain/);
  const held = operations.state.outstandingAdmissions({ limit: 100 });
  assert.equal(held.filter(row => row.kind === 'rotation-cron').length, 1);
  assert.equal(held.filter(row => row.kind.startsWith('rotation-workflow-launch:')).length, 1);
  assert.equal(f.jobs.size, 0);
});

test('cron treats a schedule disabled after due discovery as a known no-op', async () => {
  const f = fixture();
  const active = new Map();
  f.env.OPERATIONS.begin = async ({ id, kind }) => { active.set(id, kind); return { id, epoch: 1 }; };
  f.env.OPERATIONS.finish = async ({ id }) => { assert.ok(active.delete(id)); };
  await f.worker.configure(f.config);
  f.sched.due = async () => {
    await f.worker.disable({ path: f.config.path });
    return [f.config.path];
  };
  await f.worker.scheduled();
  assert.equal(f.jobs.size, 0);
  assert.equal(active.size, 0);
});

test('cron does not start a schedule postponed after due discovery', async () => {
  const f = fixture();
  const active = new Map();
  f.env.OPERATIONS.begin = async ({ id, kind }) => { active.set(id, kind); return { id, epoch: 1 }; };
  f.env.OPERATIONS.finish = async ({ id }) => { assert.ok(active.delete(id)); };
  await f.worker.configure(f.config);
  f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
  f.sched.due = async () => {
    await f.worker.configure({ ...f.config, intervalSeconds: 9000 });
    return [f.config.path];
  };
  await f.worker.scheduled();
  assert.equal(f.jobs.size, 0);
  assert.equal(active.size, 0);
  assert.equal((await f.worker.start({ path: f.config.path })).state, 'reserved');
});

test('cron reports legacy enrollment as blocked without stranding its admission', async () => {
  const f = fixture();
  const active = new Map(), events = [];
  f.env.OPERATIONS.begin = async ({ id, kind }) => { active.set(id, kind); return { id, epoch: 1 }; };
  f.env.OPERATIONS.finish = async ({ id }) => { assert.ok(active.delete(id)); };
  await f.worker.configure(f.config);
  const legacy = { ...f.config }; delete legacy.consumers;
  f.db.prepare('UPDATE schedules SET config = ?, next_due = 0 WHERE path = ?').run(JSON.stringify(legacy), legacy.path);
  const originalError = console.error;
  try {
    console.error = message => events.push(JSON.parse(message));
    await f.worker.scheduled();
  } finally { console.error = originalError; }
  assert.ok(events.some(event => event.event === 'rotation_schedule_failed' && event.reason === 'legacy_enrollment'));
  assert.equal(f.jobs.size, 0);
  assert.equal(active.size, 0);
});

test('unknown issuance never starts a second call, even if the original workflow has finished', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  f.env.ISSUER.issue = async () => { throw Error('response lost'); };
  const job = await f.worker.start({ path: f.config.path });
  const result = await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  assert.equal(result.state, 'needs_recovery');
  assert.equal((await f.worker.start({ path: f.config.path })).jobId, job.jobId);
  f.jobs.set(job.jobId, 'complete');
  await assert.rejects(f.worker.recover({ jobId: job.jobId }), /no staged item confirmed/);
  assert.equal((await f.worker.start({ path: f.config.path })).jobId, job.jobId);
  f.setItem({ itemId: 'late-item' });
  assert.equal((await f.worker.recover({ jobId: job.jobId })).state, 'complete');
  assert.equal(f.issueCount, 0);
});

for (const failingLookup of ['adapter', 'receipt']) {
  test(`uncertain issuance with unavailable ${failingLookup} enters recovery without a second issuer call`, async () => {
    const f = fixture();
    await f.worker.configure(f.config);
    let attempts = 0, promotions = 0, unavailable = true;
    f.env.ISSUER.issue = async () => {
      attempts++;
      f.setItem({ itemId: 'staged-after-response-loss' });
      throw Error('provider response lost');
    };
    f.env.ADAPTER.findStagedVersion = async () => {
      if (unavailable && failingLookup === 'adapter') throw Error('sensitive upstream details');
      return { itemId: 'staged-after-response-loss' };
    };
    f.env.KV.getReceipt = async () => {
      if (unavailable && failingLookup === 'receipt') throw Error('sensitive upstream details');
      return 'receipt';
    };
    f.env.KV.promoteRotation = async () => { promotions++; };
    const job = await f.worker.start({ path: f.config.path });
    const errors = [], originalError = console.error;
    try {
      console.error = value => errors.push(value);
      assert.equal((await f.workflow.run({ payload: { jobId: job.jobId } }, f.step)).state, 'needs_recovery');
    } finally { console.error = originalError; }
    assert.equal((await f.worker.status({ jobId: job.jobId })).state, 'needs_recovery');
    assert.equal(attempts, 1);
    assert.equal(promotions, 0);
    const alert = errors.map(value => JSON.parse(value)).find(value => value.event === 'rotation_needs_recovery');
    assert.equal(alert.jobId, job.jobId);
    assert.ok(alert.previousExpiresAt > Date.now());
    assert.doesNotMatch(JSON.stringify(errors), /sensitive upstream details/);
    unavailable = false;
    assert.equal((await f.worker.recover({ jobId: job.jobId })).state, 'complete');
    assert.equal(attempts, 1);
    assert.equal(promotions, 1);
  });
}

for (const concurrentState of ['complete', 'quarantining', 'superseded']) {
  test(`reconciliation reports concurrent ${concurrentState} instead of a stale recovery state`, async () => {
    const f = fixture();
    await f.worker.configure(f.config);
    f.env.ISSUER.issue = async () => { throw Error('provider response lost'); };
    f.env.ADAPTER.findStagedVersion = async () => { throw Error('adapter unavailable'); };
    const job = await f.worker.start({ path: f.config.path });
    const setState = f.sched.setState.bind(f.sched);
    f.sched.setState = async (...args) => {
      const row = f.db.prepare('SELECT job FROM jobs WHERE id = ?').get(job.jobId);
      const actual = { ...JSON.parse(row.job), state: concurrentState };
      f.db.prepare('UPDATE jobs SET state = ?, job = ? WHERE id = ?').run(concurrentState, JSON.stringify(actual), job.jobId);
      return setState(...args);
    };
    const errors = [], originalError = console.error;
    try {
      console.error = value => errors.push(value);
      assert.equal((await f.workflow.run({ payload: { jobId: job.jobId } }, f.step)).state, concurrentState);
    } finally { console.error = originalError; }
    assert.equal((await f.worker.status({ jobId: job.jobId })).state, concurrentState);
    assert.equal(errors.map(value => JSON.parse(value)).some(value => value.event === 'rotation_needs_recovery'), false);
  });
}

test('quarantine converges through retries and fences stale scheduler completion', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  let records = 0, fences = 0;
  f.env.OPERATIONS.quarantineTarget = async () => { records++; };
  f.env.KV.quarantineRotation = async () => { fences++; if (fences === 1) throw Error('temporary vault failure'); };
  await assert.rejects(f.worker.quarantine({ jobId: job.jobId, requestId: 'request' }), /temporary vault failure/);
  assert.equal((await f.worker.status({ jobId: job.jobId })).state, 'quarantining');
  await f.sched.setState(job.jobId, 'complete', job.jobId, 1);
  assert.equal((await f.worker.status({ jobId: job.jobId })).state, 'quarantining');
  assert.equal((await f.worker.quarantine({ jobId: job.jobId, requestId: 'request' })).state, 'superseded');
  assert.equal((await f.worker.quarantine({ jobId: job.jobId, requestId: 'request' })).state, 'superseded');
  assert.equal(await f.worker.getSchedule({ path: f.config.path }), null);
  assert.equal(records, 3);
});

test('retirement readiness requires the replacement credential to be adopted by old consumers', async () => {
  const f = fixture();
  const digest = `hmac-sha256:v2:${'a'.repeat(64)}`;
  f.env.VAULT_RECOVERY = { async currentBookmark() { return 'vault'; }, async verifyActive() { return { version: 1, itemId: 'item', digest }; }, async retirementTargetClear() { return true; } };
  f.env.ISSUER.inspectToken = async () => ({ createdAt: '2026-01-01T00:00:00Z', expiresAt: null });
  await f.worker.configure(f.config);
  const old = await f.worker.start({ path: f.config.path });
  f.env.OPERATIONS.quarantineTarget = async () => {};
  f.env.KV.quarantineRotation = async () => {};
  await f.worker.quarantine({ jobId: old.jobId, requestId: 'quarantine' });
  const config = { ...f.config, path: 'access/replacement', serviceTokenId: 'c'.repeat(36) };
  await f.worker.configure(config);
  const replacement = await f.worker.start({ path: config.path });
  f.env.OPERATIONS.publicationRecord = async () => ({ operation_id: replacement.jobId, path: config.path, version: 1, item_id: 'item', digest, completed: 1 });
  f.env.OPERATIONS.publicationHighWater = async () => 1;
  f.env.OPERATIONS.deletionStatus = async () => null;
  f.env.OPERATIONS.retirementTargetClear = async () => true;
  f.env.OPERATIONS.verifyRetirementPublication = async () => true;
  let archived = 0;
  f.env.OPERATIONS.recordRetirementReadiness = async input => { assert.equal(input.replacementJobId, replacement.jobId); archived++; };
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /replacement must be/);
  await f.workflow.run({ payload: { jobId: replacement.jobId } }, f.step);
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /adoption is incomplete/);
  await f.worker.acknowledge({ path: config.path, version: 1, role: 'reader', subject: 'workload', requestId: 'ack' });
  const modified = { ...old, state: 'superseded', consumers: [...old.consumers, { role: 'reader', subject: 'missing' }] };
  f.db.prepare('UPDATE jobs SET job = ? WHERE id = ?').run(JSON.stringify(modified), old.jobId);
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /adoption is incomplete/);
  f.db.prepare('UPDATE jobs SET job = ? WHERE id = ?').run(JSON.stringify({ ...old, state: 'superseded' }), old.jobId);
  const savedSchedule = f.db.prepare('SELECT config, next_due FROM schedules WHERE path = ?').get(config.path);
  f.db.prepare('DELETE FROM schedules WHERE path = ?').run(config.path);
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /schedule differs or is disabled/);
  f.db.prepare('INSERT INTO schedules(path, config, next_due) VALUES (?, ?, ?)').run(config.path, JSON.stringify({ ...config, serviceTokenId: 'd'.repeat(36) }), savedSchedule.next_due);
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /schedule differs or is disabled/);
  f.db.prepare('UPDATE schedules SET config = ? WHERE path = ?').run(savedSchedule.config, config.path);
  f.db.prepare('INSERT INTO pending_schedules(path, config) VALUES (?, ?)').run(config.path, savedSchedule.config);
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /configuration is pending/);
  f.db.prepare('DELETE FROM pending_schedules WHERE path = ?').run(config.path);
  const inFlight = { ...replacement, jobId: crypto.randomUUID(), state: 'issuing' };
  f.db.prepare('INSERT INTO jobs(id, path, state, job) VALUES (?, ?, ?, ?)').run(inFlight.jobId, inFlight.path, inFlight.state, JSON.stringify(inFlight));
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /rotation is in progress/);
  f.db.prepare('DELETE FROM jobs WHERE id = ?').run(inFlight.jobId);
  f.db.prepare('UPDATE history_revision SET rebased = 1').run();
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /history requires reconciliation/);
  f.db.prepare('UPDATE history_revision SET rebased = 0').run();
  f.env.VAULT_RECOVERY.verifyActive = async () => { throw Error('not_found: secret'); };
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /not_found/);
  f.env.VAULT_RECOVERY.verifyActive = async () => ({ version: 2, itemId: 'item' });
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /not the active credential/);
  f.env.VAULT_RECOVERY.verifyActive = async () => ({ version: 1, itemId: 'item', digest });
  f.env.ISSUER.inspectToken = async () => { throw Error('provider token disabled'); };
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /provider token disabled/);
  // The token outlives one consumer refresh, but not the next rotation and grace.
  f.env.ISSUER.inspectToken = async () => ({ createdAt: '2026-01-01T00:00:00Z', expiresAt: new Date(Date.now() + (config.refreshSeconds + 300) * 1000).toISOString() });
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /expires before next rotation/);
  f.env.ISSUER.inspectToken = async () => ({ createdAt: '2026-01-01T00:00:00Z', expiresAt: null });
  f.env.OPERATIONS.publicationHighWater = async () => 2;
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  f.env.OPERATIONS.publicationHighWater = async () => 1;
  f.env.OPERATIONS.deletionStatus = async () => ({ completed: false });
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  f.env.OPERATIONS.deletionStatus = async () => null;
  f.env.OPERATIONS.publicationRecord = async () => ({ operation_id: replacement.jobId, path: config.path, version: 1, item_id: 'item', digest: `hmac-sha256:v2:${'b'.repeat(64)}`, completed: 1 });
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  f.env.OPERATIONS.publicationRecord = async () => ({ operation_id: replacement.jobId, path: config.path, version: 1, item_id: 'item', digest, completed: 1 });
  f.env.OPERATIONS.retirementTargetClear = async () => false;
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  f.env.OPERATIONS.retirementTargetClear = async () => true;
  f.env.VAULT_RECOVERY.retirementTargetClear = async () => false;
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  f.env.VAULT_RECOVERY.retirementTargetClear = async () => true;
  f.env.OPERATIONS.verifyRetirementPublication = async () => false;
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  f.env.OPERATIONS.verifyRetirementPublication = async () => true;
  f.setFailVerify(true);
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /probe unavailable/);
  f.setFailVerify(false);
  f.env.ISSUER.verify = async () => {
    f.db.prepare('UPDATE history_revision SET revision = revision + 1').run();
    return { digest: 'digest' };
  };
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  f.env.ISSUER.verify = async () => ({ digest: 'digest' });
  let bookmark = 'vault';
  f.env.VAULT_RECOVERY.currentBookmark = async () => bookmark;
  f.env.OPERATIONS.recordRetirementReadiness = async () => { bookmark = 'vault-changed'; };
  await assert.rejects(f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' }), /readiness state changed/);
  bookmark = 'vault';
  f.env.OPERATIONS.recordRetirementReadiness = async input => { assert.equal(input.replacementJobId, replacement.jobId); archived++; };
  const readiness = await f.worker.retirementReadiness({ jobId: old.jobId, replacementJobId: replacement.jobId, requestId: 'retire' });
  assert.equal(readiness.providerRevocationRequired, true);
  assert.equal(readiness.revocationAuthorized, false);
  assert.equal(readiness.currentStateVerified, false);
  assert.equal(archived, 1);
});

test('staged item without trusted receipt remains blocked and is never verified', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  f.env.ISSUER.issue = async () => { throw Error('response lost before receipt'); };
  f.env.KV.getReceipt = async () => null;
  f.env.ISSUER.verify = async () => { throw Error('unexpected verification'); };
  f.setItem({itemId:'untrusted-item'});
  const job = await f.worker.start({path:f.config.path});
  assert.equal((await f.workflow.run({payload:{jobId:job.jobId}},f.step)).state,'needs_recovery');
  assert.equal((await f.worker.status({jobId:job.jobId})).state,'needs_recovery');
});

test('workflow reconciles a staged item with a durable receipt after the issuer acknowledgement is lost', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  let attempts=0, promotions=0;
  f.env.ISSUER.issue = async () => { attempts++; f.setItem({itemId:'staged-item'}); throw Error('acknowledgement lost'); };
  f.env.KV.promoteRotation = async input => { assert.equal(input.itemId,'staged-item'); promotions++; };
  const job=await f.worker.start({path:f.config.path});
  assert.equal((await f.workflow.run({payload:{jobId:job.jobId}},f.step)).state,'complete');
  assert.equal(attempts,1); assert.equal(promotions,1);
});

test('one provider token cannot be configured for two paths or changed while active', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  await assert.rejects(f.worker.configure({ ...f.config, path: 'other', accountId: f.config.accountId.toUpperCase() }), /already has a rotation schedule/);
  await assert.rejects(f.worker.configure({ ...f.config, serviceTokenId: 'c'.repeat(36) }), /disable the schedule/);
  await f.worker.start({ path: f.config.path });
  await assert.rejects(f.worker.configure(f.config), /job is active/);
});

test('legacy duplicate schedules and active jobs fail closed', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const other = { ...f.config, path: 'other' };
  f.db.prepare('INSERT INTO schedules(path, config, next_due) VALUES (?, ?, ?)').run(other.path, JSON.stringify(other), 0);
  await assert.rejects(f.worker.start({ path: f.config.path }), /multiple rotation schedules/);
  const makeJob = (id, config) => ({ ...config, jobId: id, state: 'reserved', createdAt: Date.now(), previousExpiresAt: 0 });
  for (const [id, config] of [['a', f.config], ['b', other]]) {
    const job = makeJob(id, config);
    f.db.prepare('INSERT INTO jobs(id, path, state, job) VALUES (?, ?, ?, ?)').run(id, config.path, job.state, JSON.stringify(job));
  }
  await assert.rejects(f.sched.claimIssuer('a'), /another active rotation/);
  await assert.rejects(f.sched.claimIssuer('b'), /another active rotation/);
});

test('provider target preconditions reject a changed schedule', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const stale = { path: f.config.path, accountId: f.config.accountId, serviceTokenId: 'c'.repeat(36) };
  await assert.rejects(f.worker.start(stale), /target changed/);
  await assert.rejects(f.worker.disable(stale), /target changed/);
  assert.ok(await f.worker.getSchedule({ path: f.config.path }));
});

test('a schedule cannot run until marking its path managed succeeds', async () => {
  const f = fixture();
  f.env.KV.markManaged = async () => { throw Error('KV unavailable'); };
  await assert.rejects(f.worker.configure(f.config), /KV unavailable/);
  await assert.rejects(f.worker.start({ path: f.config.path }), /not activated/);
  f.db.prepare('UPDATE schedules SET next_due = 0 WHERE path = ?').run(f.config.path);
  assert.deepEqual(await f.sched.due(), []);
  await f.worker.scheduled();
  assert.equal(f.jobs.size, 0);
  f.env.KV.markManaged = async () => {};
  await f.worker.configure(f.config);
  assert.equal((await f.worker.start({ path: f.config.path })).state, 'reserved');
});

test('a superseded configure cannot activate a different pending configuration', async () => {
  const f = fixture();
  await f.sched.configure(f.config);
  const changed = { ...f.config, intervalSeconds: 9000 };
  await f.sched.configure(changed);
  await assert.rejects(f.sched.activate(f.config), /configuration changed/);
  await assert.rejects(f.worker.start({ path: f.config.path }), /not activated/);
  await f.sched.activate(changed);
  assert.equal((await f.worker.start({ path: f.config.path })).state, 'reserved');
});

test('grace begins at issuance rather than job creation', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  assert.equal(job.previousExpiresAt, 0);
  const originalNow = Date.now;
  try {
    Date.now = () => job.createdAt + 3500_000;
    const claimed = await f.sched.claimIssuer(job.jobId);
    assert.equal(claimed.previousExpiresAt, Date.now() + f.config.graceSeconds * 1000);
    assert.equal((await f.sched.get(job.jobId)).previousExpiresAt, claimed.previousExpiresAt);
  } finally { Date.now = originalNow; }
});

test('late promotion succeeds and alerts when the refresh deadline has passed', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  const originalNow = Date.now;
  const originalError = console.error;
  const events = [];
  try {
    let now = job.createdAt;
    Date.now = () => now;
    console.error = value => events.push(JSON.parse(value));
    f.env.KV.promoteRotation = async () => { now += (f.config.graceSeconds - f.config.refreshSeconds + 1) * 1000; };
    assert.equal((await f.workflow.run({ payload: { jobId: job.jobId } }, f.step)).state, 'complete');
    assert.equal(events.some(event => event.event === 'rotation_grace_deadline'), true);
  } finally { Date.now = originalNow; console.error = originalError; }
});

test('scheduler creates a missing workflow for a reserved job', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.sched.start(f.config.path);
  assert.equal(f.jobs.has(job.jobId), false);
  await f.worker.scheduled();
  assert.equal(f.jobs.get(job.jobId), 'running');
});

test('scheduler audit outcomes survive audit outages and lost acknowledgements', async () => {
  const f = fixture();
  await f.worker.configure(f.config, 'configure-request');
  const job = await f.worker.start({ path: f.config.path, requestId: 'start-request' });
  await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  const originalRecord = f.env.AUDIT.record;
  let fail = true;
  f.env.AUDIT.record = async event => {
    await originalRecord(event);
    if (fail) { fail = false; throw Error('ack lost'); }
  };
  await f.worker.drainAudit();
  assert.ok((await f.sched.auditEvents()).length > 0);
  await f.worker.drainAudit();
  assert.deepEqual(await f.sched.auditEvents(), []);
  assert.ok(f.auditEvents.has('configure-request:rotation-configured'));
  assert.ok(f.auditEvents.has('start-request:rotation-started'));
  assert.ok(f.auditEvents.has(`${job.jobId}:rotation-issuing`));
  assert.ok(f.auditEvents.has(`${job.jobId}:rotation-complete`));
});

test('scheduler alarm drains a large audit backlog in bounded batches', async () => {
  const f = fixture();
  const insert = f.db.prepare('INSERT INTO audit_outbox(id, event) VALUES (?, ?)');
  for (let i = 0; i < 250; i++) {
    const event = { requestId: `batch-${i}`, path: 'access/test', phase: 'rotation-started' };
    insert.run(`${event.requestId}:${event.phase}`, JSON.stringify(event));
  }
  await f.sched.alarm();
  assert.equal(f.auditEvents.size, 100);
  assert.ok(f.sched.ctx.storage.alarmTime > Date.now());
  await f.sched.alarm();
  assert.equal(f.auditEvents.size, 200);
  await f.sched.alarm();
  assert.equal(f.auditEvents.size, 250);
  assert.deepEqual(await f.sched.auditEvents(), []);
});

test('new audit events do not postpone an already scheduled alarm', async () => {
  const f = fixture();
  const originalNow = Date.now;
  try {
    let now = originalNow();
    Date.now = () => now;
    await f.worker.configure(f.config);
    const first = f.sched.ctx.storage.alarmTime;
    now += 500;
    await f.worker.start({ path: f.config.path });
    assert.equal(f.sched.ctx.storage.alarmTime, first);
  } finally { Date.now = originalNow; }
});

test('cron attempts to drain audit events even when schedule lookup fails', async () => {
  const f = fixture();
  await f.worker.configure(f.config, 'request');
  f.sched.due = async () => { throw Error('scheduler unavailable'); };
  await assert.rejects(f.worker.scheduled(), /scheduler unavailable/);
  assert.ok(f.auditEvents.has('request:rotation-configured'));
  assert.deepEqual(await f.sched.auditEvents(), []);
});

test('maintenance admission fences cron, workflow, and scheduler alarms', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  f.env.OPERATIONS.begin = async () => { throw Error('maintenance'); };
  await assert.rejects(f.worker.scheduled(), /maintenance/);
  await assert.rejects(f.workflow.run({ payload: { jobId: job.jobId } }, f.step), /maintenance/);
  await assert.rejects(f.sched.alarm(), /maintenance/);
  assert.equal(f.issueCount, 0);
  assert.ok((await f.sched.auditEvents()).length);
});

test('scheduler alarm leaves storage unchanged during maintenance and cron drains later', async () => {
  const f = fixture();
  await f.worker.configure(f.config, 'maintenance-test');
  const before = f.sched.ctx.storage.alarmTime;
  const entries = await f.sched.auditEvents();
  const begin = f.env.OPERATIONS.begin;
  f.env.OPERATIONS.begin = async () => { throw Error('maintenance'); };
  await assert.rejects(f.sched.alarm(), /maintenance/);
  assert.equal(f.sched.ctx.storage.alarmTime, before);
  assert.deepEqual(await f.sched.auditEvents(), entries);
  f.env.OPERATIONS.begin = begin;
  await f.worker.scheduled();
  assert.deepEqual(await f.sched.auditEvents(), []);
  assert.ok(f.auditEvents.has('maintenance-test:rotation-configured'));
});

test('alarm releases its outer admission if maintenance rejects a nested history drain', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const open = new Map();
  f.env.OPERATIONS.begin = async ({id,kind}) => {
    if (kind === 'scheduler-history-drain') throw Error('maintenance');
    open.set(id,kind); return {id,epoch:1};
  };
  f.env.OPERATIONS.finish = async ({id}) => { assert.ok(open.delete(id)); };
  await assert.rejects(f.sched.alarm(), /maintenance/);
  assert.equal(open.size,0);
  assert.ok(f.sched.historyState().pending > 0);
});

test('alarm releases its outer admission while uncertain nested history remains fenced', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const open = new Map();
  f.env.OPERATIONS.begin = async ({id,kind}) => { open.set(id,kind); return {id,epoch:1}; };
  f.env.OPERATIONS.finish = async ({id}) => { assert.ok(open.delete(id)); };
  f.env.OPERATIONS.recordSchedulerHistory = async () => { throw Error('history archive outcome unknown'); };
  await assert.rejects(f.sched.alarm(), /outcome unknown/);
  assert.deepEqual([...open.values()], ['scheduler-history-drain']);
  assert.ok(f.sched.historyState().pending > 0);
});

test('scheduler history captures post-transaction state and retries failed archive', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  const before = f.sched.historyState();
  assert.ok(before.pending > 0);
  const snapshot = JSON.parse(before.snapshot);
  assert.equal(snapshot.adoption[0].job_id, job.jobId);
  assert.equal(snapshot.schedules[0].path, f.config.path);
  f.env.OPERATIONS.recordSchedulerHistory = async () => { throw Error('archive down'); };
  await assert.rejects(f.sched.drainHistory(), /archive down/);
  assert.equal(f.sched.historyState().pending, before.pending);
  const stored = [];
  f.env.OPERATIONS.recordSchedulerHistory = async row => stored.push(row);
  await f.sched.drainHistory();
  assert.equal(f.sched.historyState().pending, 0);
  assert.equal(stored.at(-1).revision, before.revision);
  assert.equal(stored.at(-1).snapshot, before.snapshot);
});

test('maintenance recovery reapplies quarantines and drains scheduler history with a separate admission', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  const open = new Set(), revisions = [];
  f.env.OPERATIONS.beginQuarantineReapply = async ({ id }) => { open.add(id); return { id, epoch: 3 }; };
  f.env.OPERATIONS.beginSchedulerHistoryRecovery = async ({ id }) => { open.add(id); return { id, epoch: 3 }; };
  f.env.OPERATIONS.authorizeQuarantineReapply = async input => { assert.equal(input.epoch, 3); return { schedulerRevision: 10 }; };
  f.env.OPERATIONS.recordSchedulerHistoryRecovery = async input => { assert.equal(input.epoch, 3); revisions.push(input.revision); };
  f.env.OPERATIONS.finish = async ({ id }) => { open.delete(id); };
  const recovery = new SchedulerRecovery({}, f.env);
  // A restore may roll the scheduler back to revision 5 while Operations has archived through 10.
  f.db.prepare('UPDATE history_revision SET revision = 5').run();
  await recovery.reapplyQuarantine({ path: f.config.path, jobId: job.jobId, requestId: 'reapply' });
  await recovery.reapplyQuarantine({ path: f.config.path, jobId: job.jobId, requestId: 'retry' });
  assert.equal((await f.sched.get(job.jobId)).state, 'superseded');
  assert.equal(await f.sched.getSchedule(f.config.path), null);
  assert.equal(f.sched.historyState().revision, 11);
  assert.equal(f.sched.historyState().rebased, true);
  assert.ok(f.sched.historyState().pending > 0);
  assert.equal((await recovery.drainHistory()).pending, 0);
  assert.deepEqual(revisions, [...revisions].sort((a, b) => a - b));
  assert.equal(open.size, 0);
});

test('scheduler rebase stays blocked on missing proof or concurrent scheduler change', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  f.env.OPERATIONS.beginQuarantineReapply = async ({ id }) => ({ id, epoch: 3 });
  f.env.OPERATIONS.beginSchedulerHistoryRecovery = async ({ id }) => ({ id, epoch: 3 });
  f.env.OPERATIONS.authorizeQuarantineReapply = async () => ({ schedulerRevision: 10 });
  f.env.OPERATIONS.recordSchedulerHistoryRecovery = async () => {};
  const recovery = new SchedulerRecovery({}, f.env);
  f.db.prepare('UPDATE history_revision SET revision = 5').run();
  await recovery.reapplyQuarantine({ path: f.config.path, jobId: job.jobId, requestId: 'reapply' });
  await recovery.drainHistory();
  f.env.OPERATIONS.verifySchedulerRebase = async () => false;
  assert.equal((await recovery.resolveRebase({ requestId: 'no-proof' })).resolved, false);
  assert.equal(f.sched.historyState().rebased, true);
  let release, entered;
  const gate = new Promise(resolve => { release = resolve; });
  const started = new Promise(resolve => { entered = resolve; });
  f.env.OPERATIONS.verifySchedulerRebase = async () => { entered(); await gate; return true; };
  const result = recovery.resolveRebase({ requestId: 'raced' });
  await started;
  f.db.prepare('UPDATE history_revision SET revision = revision + 1').run();
  release();
  assert.equal((await result).resolved, false);
  assert.equal(f.sched.historyState().rebased, true);
  f.env.OPERATIONS.verifySchedulerRebase = async () => true;
  assert.equal((await recovery.resolveRebase({ requestId: 'confirmed' })).resolved, true);
  assert.equal(f.sched.historyState().rebased, false);
  assert.ok(f.sched.historyState().pending > 0);
});

test('scheduler mutations have independent admissions and retain uncertain failures', async () => {
  const f = fixture();
  const open = new Set();
  f.env.OPERATIONS = {
    async begin({ id }) { open.add(id); return { id, epoch: 1 }; },
    async finish({ id }) { open.delete(id); },
  };
  await f.worker.configure(f.config);
  assert.equal(open.size, 0);
  await assert.rejects(f.sched.start('missing'), /schedule not found/);
  assert.equal(open.size, 0);
  f.sched.ctx.storage.getAlarm = async () => { throw Error('storage outcome unknown'); };
  await assert.rejects(f.sched.start(f.config.path), /storage outcome unknown/);
  assert.equal(open.size, 1);
  f.env.OPERATIONS.begin = async () => { throw Error('maintenance'); };
  await assert.rejects(f.sched.start(f.config.path), /maintenance/);
});

test('schedule disable is idempotent and rejects an active rotation', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  assert.equal((await f.worker.getSchedule({ path: f.config.path })).config.intervalSeconds, f.config.intervalSeconds);
  const job = await f.worker.start({ path: f.config.path });
  await assert.rejects(f.worker.disable({ path: f.config.path }), /conflict: rotation job is active/);
  assert.equal((await f.worker.start({ path: f.config.path })).jobId, job.jobId);
  await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  await f.worker.acknowledge({ path: f.config.path, version: 1, role: 'reader', subject: 'workload', requestId: 'ack' });
  await f.worker.disable({ path: f.config.path });
  assert.equal(await f.worker.getSchedule({ path: f.config.path }), null);
  await f.worker.disable({ path: f.config.path });
  assert.equal((await f.worker.status({ jobId: job.jobId })).state, 'complete');
  await assert.rejects(f.worker.start({ path: f.config.path }), /schedule not found/);
});

test('every registered consumer must acknowledge the published version before the next rotation', async () => {
  const f = fixture();
  const config = { ...f.config, consumers: [...f.config.consumers, { role: 'reader', subject: 'second' }] };
  await f.worker.configure(config);
  const job = await f.worker.start({ path: config.path });
  await f.workflow.run({ payload: { jobId: job.jobId } }, f.step);
  assert.equal((await f.worker.getSchedule({ path: config.path })).adoption.version, 1);
  await assert.rejects(f.worker.start({ path: config.path }), /waiting for consumer/);
  await assert.rejects(f.worker.disable({ path: config.path }), /waiting for consumer/);
  await assert.rejects(f.worker.configure({ ...config, path: 'other' }), /already has a rotation schedule/);
  await assert.rejects(f.worker.acknowledge({ path: config.path, version: 1, role: 'reader', subject: 'unknown', requestId: 'bad' }), /forbidden/);
  await assert.rejects(f.worker.acknowledge({ path: config.path, version: 2, role: 'reader', subject: 'workload', requestId: 'bad' }), /published rotation/);
  const ack = { path: config.path, version: 1, role: 'reader', subject: 'workload', requestId: 'one' };
  await f.worker.acknowledge(ack);
  await f.worker.acknowledge(ack);
  await assert.rejects(f.worker.start({ path: config.path }), /waiting for consumer/);
  await f.worker.acknowledge({ ...ack, subject: 'second', requestId: 'two' });
  assert.equal((await f.worker.start({ path: config.path })).state, 'reserved');
});

test('pre-consumer schedules can be reconfigured without an active job', async () => {
  for (const emptyRoster of [false, true]) {
    const f = fixture();
    try {
      await f.worker.configure(f.config);
      const legacy = { ...f.config };
      if (emptyRoster) legacy.consumers = []; else delete legacy.consumers;
      f.db.prepare('UPDATE schedules SET config = ? WHERE path = ?').run(JSON.stringify(legacy), legacy.path);
      await assert.rejects(f.worker.start({ path: legacy.path }), /consumer enrollment/);
      await f.worker.configure(f.config);
      assert.deepEqual((await f.worker.getSchedule({ path: legacy.path })).config, f.config);
      assert.deepEqual((await f.worker.start({ path: legacy.path })).consumers, f.config.consumers);
    } finally { f.db.close(); }
  }
});

test('unknown fields in an existing or pending configuration are not overwritten', async () => {
  for (const table of ['schedules', 'pending_schedules']) {
    const f = fixture();
    try {
      await f.worker.configure(f.config);
      const legacy = { ...f.config, secret: 'must-be-reconciled' }; delete legacy.consumers;
      const original = JSON.stringify(legacy);
      if (table === 'schedules') f.db.prepare('UPDATE schedules SET config=? WHERE path=?').run(original, legacy.path);
      else f.db.prepare('INSERT INTO pending_schedules(path,config) VALUES (?,?)').run(legacy.path, original);
      await assert.rejects(f.worker.configure(f.config), /requires reconciliation/);
      assert.equal(f.db.prepare(`SELECT config FROM ${table} WHERE path=?`).get(legacy.path).config, original);
    } finally { f.db.close(); }
  }
});

test('legacy enrollment preserves unexpected job and schedule roster fields', async () => {
  for (const invalid of ['job-field', 'job-roster', 'schedule-roster']) {
    const f = fixture();
    try {
      await f.worker.configure(f.config);
      const job = await f.worker.start({ path: f.config.path });
      const legacyJob = { ...job }; delete legacyJob.consumers;
      const legacyConfig = { ...f.config }; delete legacyConfig.consumers;
      if (invalid === 'job-field') legacyJob.secret = 'preserve';
      if (invalid === 'job-roster') legacyJob.consumers = [{ role: 'reader', secret: 'preserve' }];
      if (invalid === 'schedule-roster') legacyConfig.consumers = [{ ...f.config.consumers[0], secret: 'preserve' }];
      const originalJob = JSON.stringify(legacyJob), originalConfig = JSON.stringify(legacyConfig);
      f.db.prepare('UPDATE jobs SET job=? WHERE id=?').run(originalJob, job.jobId);
      f.db.prepare('UPDATE schedules SET config=? WHERE path=?').run(originalConfig, f.config.path);
      await assert.rejects(f.worker.enrollLegacy({ jobId: job.jobId, consumers: f.config.consumers, requestId: 'enroll' }), /reconciliation/);
      assert.equal(f.db.prepare('SELECT job FROM jobs WHERE id=?').get(job.jobId).job, originalJob);
      assert.equal(f.db.prepare('SELECT config FROM schedules WHERE path=?').get(f.config.path).config, originalConfig);
    } finally { f.db.close(); }
  }
});

test('legacy enrollment matches equivalent consumer identities and preserves the existing roster', async () => {
  const f = fixture();
  try {
    f.config.consumers.push({ role: 'other', subject: 'second' });
    await f.worker.configure(f.config);
    const job = await f.worker.start({ path: f.config.path });
    const legacyJob = { ...job }; delete legacyJob.consumers;
    f.db.prepare('UPDATE jobs SET job=? WHERE id=?').run(JSON.stringify(legacyJob), job.jobId);
    const supplied = [...f.config.consumers].reverse().map(({ role, subject }) => ({ subject, role }));
    const enrolled = await f.worker.enrollLegacy({ jobId: job.jobId, consumers: supplied, requestId: 'enroll' });
    assert.deepEqual(enrolled.consumers, f.config.consumers);
    assert.deepEqual((await f.worker.getSchedule({ path: f.config.path })).config.consumers, f.config.consumers);
  } finally { f.db.close(); }
});

test('legacy schedules cannot issue before consumers are enrolled', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const old = { ...f.config }; delete old.consumers;
  f.db.prepare('UPDATE schedules SET config = ? WHERE path = ?').run(JSON.stringify(old), old.path);
  await assert.rejects(f.worker.start({ path: old.path }), /consumer enrollment/);
});

test('legacy in-flight rotation requires enrollment before issuance and resumes after enrollment', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  const old = { ...job }; delete old.consumers;
  const oldConfig = { ...f.config }; delete oldConfig.consumers;
  f.db.prepare('UPDATE jobs SET job = ? WHERE id = ?').run(JSON.stringify(old), job.jobId);
  f.db.prepare('UPDATE schedules SET config = ? WHERE path = ?').run(JSON.stringify(oldConfig), old.path);
  await assert.rejects(f.workflow.run({ payload: { jobId: job.jobId } }, f.step), /consumer enrollment/);
  assert.equal(f.issueCount, 0);
  await f.worker.enrollLegacy({ jobId: job.jobId, consumers: f.config.consumers, requestId: 'enroll' });
  assert.equal((await f.workflow.run({ payload: { jobId: job.jobId } }, f.step)).state, 'complete');
  assert.equal(f.issueCount, 1);
  assert.equal((await f.worker.status({ jobId: job.jobId })).adoption.version, 1);
});

test('legacy recovery enrollment permits replay of an already-promoted reservation', async () => {
  const f = fixture();
  await f.worker.configure(f.config);
  const job = await f.worker.start({ path: f.config.path });
  const legacy = { ...job, state: 'needs_recovery', previousExpiresAt: Date.now() + 3600000 }; delete legacy.consumers;
  const oldConfig = { ...f.config }; delete oldConfig.consumers;
  f.db.prepare('UPDATE jobs SET state = ?, job = ? WHERE id = ?').run(legacy.state, JSON.stringify(legacy), job.jobId);
  f.db.prepare('UPDATE schedules SET config = ? WHERE path = ?').run(JSON.stringify(oldConfig), legacy.path);
  f.setItem({ itemId: 'confirmed' });
  await assert.rejects(f.worker.recover({ jobId: job.jobId }), /consumer enrollment/);
  await f.worker.enrollLegacy({ jobId: job.jobId, consumers: f.config.consumers, requestId: 'enroll' });
  assert.equal((await f.worker.recover({ jobId: job.jobId })).state, 'complete');
  assert.equal(f.issueCount, 0);
});

test('scheduler restore verification requires a scheduled marker to disappear', async () => {
  const f = fixture();
  let scheduled = false;
  let verified = 0;
  f.env.OPERATIONS.consumeRestore = async () => ({ bookmark: 'a-target' });
  f.env.OPERATIONS.recordRestoreBaseline = async () => {};
  f.env.OPERATIONS.recordRestoreUndo = async () => { scheduled = true; };
  f.env.OPERATIONS.authorizeRestoreVerification = async () => { if (!scheduled) throw Error('scheduling not confirmed'); };
  f.env.OPERATIONS.recordRestoreVerified = async () => { verified++; };
  f.sched.ctx.storage.sync = async () => {};
  f.sched.ctx.storage.getCurrentBookmark = async () => 'z-baseline';
  f.sched.ctx.storage.onNextSessionRestoreBookmark = async () => 'undo';
  f.sched.ctx.abort = () => {};
  const input = { id: 'marker', operator: 'admin:operator', requestId: 'verify' };
  await assert.rejects(f.sched.verifyRestore(input), /scheduling not confirmed/);
  await f.sched.applyRestore({ id: input.id });
  await assert.rejects(f.sched.verifyRestore(input), /has not crossed/);
  f.db.exec('DELETE FROM cygnus_restore_markers');
  await f.sched.verifyRestore(input);
  assert.equal(verified, 1);
});
