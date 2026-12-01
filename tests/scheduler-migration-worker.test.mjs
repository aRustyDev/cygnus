import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const data = value => `data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
const codec = data(ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-v2.ts', import.meta.url), 'utf8'), options).outputText);
const coordinator = data(ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-migration.ts', import.meta.url), 'utf8'), options).outputText.replace("'./scheduler-history-v2'", `'${codec}'`));
globalThis.MigrationBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/scheduler-migration/src/index.ts', import.meta.url), 'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.MigrationBase, WorkerEntrypoint = globalThis.MigrationBase;');
const js = ts.transpileModule(source, options).outputText.replace("'../../shared/scheduler-history-migration'", `'${coordinator}'`);
const { MigrationState, MigrationAdmin, MigrationSourceEvidence } = await import(data(js));

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...params) { const s = db.prepare(query); const rows = s.columns().length ? s.all(...params) : (s.run(...params), []); return { toArray: () => rows }; } },
    transactionSync(fn) { db.exec('BEGIN'); try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } } };
  const sourceState = { epoch: 1, bookmark: 'ops-one', end: 1, maintenance: true, outstanding: 1 };
  const scheduler = { revision: 1, snapshot: '{"jobs":[]}', pending: 0, rebased: false, auditPending: 0 };
  const objects = new Map();
  const env = { SOURCE_OPERATIONS_NAMESPACE_ID: '1'.repeat(32), SOURCE_SCHEDULER_NAMESPACE_ID: '2'.repeat(32), SOURCE_ARCHIVE_BUCKET: 'source-bucket',
    TARGET_OPERATIONS_NAMESPACE_ID: '3'.repeat(32), TARGET_SCHEDULER_NAMESPACE_ID: '4'.repeat(32), TARGET_COORDINATOR_NAMESPACE_ID: '5'.repeat(32), DESTINATION_BUCKET: 'destination-bucket',
    MIGRATION_ID: 'migration', MIGRATION_KEY_ID: 'key', MIGRATION_KEY: Buffer.alloc(32, 4).toString('base64'), SOURCE_ADMISSION_ID: 'admission', SOURCE_EPOCH: '1',
    SOURCE_OPERATIONS: { async sourceState() { return { ...sourceState }; }, async sourceStateWithLatest(){const state={...sourceState};return {state,sourceOperationsIdentity:'sha256:'+'f'.repeat(64),latest:await this.historyPage({epoch:state.epoch,bookmark:state.bookmark,end:state.end,after:state.end-1})};}, async historyPage({ epoch, bookmark, end, after }) { return { sourceOperationsIdentity:'sha256:'+'f'.repeat(64), records: [{ revision: after + 1, snapshot: '{"jobs":[]}' }], nextAfter: null, epoch, bookmark, end }; } },
    SOURCE_SCHEDULER: { async currentBookmark() { return 'scheduler-one'; }, async migrationCutoverObservation() { return {bookmark:'scheduler-one',state:{...scheduler}}; } },
    DESTINATION: { async put(key, value) { if (objects.has(key)) return null; objects.set(key, value); return {}; }, async get(key) { const value = objects.get(key); return value === undefined ? null : { size: Buffer.byteLength(value), text: async () => value }; } } };
  const ctx = { storage, blockConcurrencyWhile(fn) { ctx.ready = fn(); return ctx.ready; } };
  return { db, ctx, env, sourceState, scheduler, objects };
}

test('private migration Worker observes fenced source and never authorizes activation or restore', async () => {
  const f = fixture(); const worker = new MigrationState(f.ctx, f.env); await f.ctx.ready;
  await worker.begin(); await worker.copyNext(); await worker.verifyNext();
  const status = await worker.status();
  assert.equal(status.phase, 'verified'); assert.equal(status.activationAuthorized, false); assert.equal(status.restoreAuthorized, false);
  f.sourceState.bookmark = 'restored'; await assert.rejects(worker.status(), /source changed/);
  f.db.close();
});

test('private migration Worker fails closed on invalid topology and scheduler divergence', async () => {
  const a = fixture(); a.env.TARGET_COORDINATOR_NAMESPACE_ID = a.env.SOURCE_OPERATIONS_NAMESPACE_ID;
  new MigrationState(a.ctx, a.env); await assert.rejects(a.ctx.ready, /namespace topology/); a.db.close();
  const b = fixture(); const worker = new MigrationState(b.ctx, b.env); await b.ctx.ready;
  b.scheduler.snapshot = '{"jobs":["changed"]}'; await assert.rejects(worker.begin(), /ledger differ/);
  b.scheduler.snapshot = '{"jobs":[]}'; b.scheduler.auditPending = 1; await assert.rejects(worker.begin(), /not drained/);
  b.db.close();
});

test('private migration source evidence binds the configured admission and rechecks the real source observer', async () => {
  const f = fixture(); const entrypoint = new MigrationSourceEvidence({}, f.env);
  const observed = await entrypoint.observe();
  assert.equal(observed.admissionId, 'admission'); assert.equal(observed.epoch, 1); assert.equal(observed.end, 1);
  const request = { id: 'admission', epoch: 1, after: 0, limit: 1, bookmark: 'ops-one', end: 1 };
  assert.equal((await entrypoint.historyPage(request)).records[0].revision, 1);
  assert.throws(() => entrypoint.historyPage({ ...request, id: 'other' }), /admission differs/);
  assert.throws(() => entrypoint.historyPage({ ...request, epoch: 2 }), /admission differs/);
  f.scheduler.auditPending = 1; await assert.rejects(entrypoint.observe(), /not drained/);
  f.db.close();
});

test('batched witness still rechecks both independently held source states',async()=>{
  const f=fixture(), entry=new MigrationSourceEvidence({},f.env);
  const scheduler=f.env.SOURCE_SCHEDULER.currentBookmark;
  f.env.SOURCE_SCHEDULER.currentBookmark=async()=> 'changed';await assert.rejects(entry.observe(),/source fence changed/);
  f.env.SOURCE_SCHEDULER.currentBookmark=scheduler;
  const ops=f.env.SOURCE_OPERATIONS.sourceState;
  f.env.SOURCE_OPERATIONS.sourceState=async()=>({...await ops(),bookmark:'changed'});await assert.rejects(entry.observe(),/source fence changed/);
  f.db.close();
});

test('migration admin does not expose its coordinator capability', () => {
  const worker = new MigrationAdmin({}, { MIGRATION: { getByName: () => ({}) } });
  assert.equal(worker.state, undefined);
  assert.equal(Object.getOwnPropertyDescriptor(MigrationAdmin.prototype, 'state'), undefined);
});
