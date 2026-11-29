import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.OperationsBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/operations/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.OperationsBase, WorkerEntrypoint = globalThis.OperationsBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { OperationsState } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = {
    sql: { exec(query, ...params) {
      const statement = db.prepare(query);
      const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []);
      return { toArray: () => rows, one: () => {
        if (rows.length !== 1) throw new Error('expected one row');
        return rows[0];
      } };
    } },
    transactionSync(fn) {
      db.exec('BEGIN');
      try { const result = fn(); db.exec('COMMIT'); return result; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
  };
  const archived = new Map();
  const OPERATIONS_ARCHIVE = {
    async put(key, value) { if (archived.has(key)) return null; archived.set(key, value); return {}; },
    async get(key) { const value = archived.get(key); return value === undefined ? null : { text: async () => value }; },
  };
  return new OperationsState({ storage, blockConcurrencyWhile: (fn) => fn() }, { OPERATIONS_ARCHIVE });
}

test('maintenance blocks new admissions and cannot resume while admitted work remains', () => {
  const state = fixture();
  const first = state.begin({ id: 'request-1', kind: 'read' });
  state.assertEpoch(first);
  assert.deepEqual(state.pause(), { epoch: 2, maintenance: true, outstanding: 1 });
  assert.throws(() => state.assertEpoch(first), /no longer valid/);
  assert.throws(() => state.begin({ id: 'request-2', kind: 'write' }), /maintenance/);
  assert.throws(() => state.resume(), /not drained/);
  state.finish(first);
  assert.deepEqual(state.resume(), { epoch: 2, maintenance: false, outstanding: 0 });
  assert.throws(() => state.begin({ id: 'request-1', kind: 'read' }), /already used/);
});

test('issuer claims are durable and cannot be reused after an epoch changes', async () => {
  const state = fixture();
  const first = state.begin({ id: 'request-1', kind: 'issue' });
  const issue = { jobId: 'job', path: 'key', accountId: 'ACCOUNT', serviceTokenId: 'TOKEN', epoch: first.epoch, admissionId: first.id };
  assert.equal(await state.claimIssue(issue), true);
  assert.equal(await state.claimIssue(issue), false);
  await assert.rejects(state.claimIssue({ ...issue, jobId: 'different', accountId: 'account', serviceTokenId: 'token' }), /previous attempt/);
  state.pause();
  await assert.rejects(state.claimIssue({ ...issue, jobId: 'other' }), /no longer valid/);
  state.finish(first);
  state.resume();
  const next = state.begin({ id: 'request-2', kind: 'issue' });
  assert.equal(await state.claimIssue({ ...issue, epoch: next.epoch, admissionId: next.id }), false);
});

test('a confirmed staged issuer call settles its admission and permits the next job', async () => {
  const state = fixture();
  const first = state.begin({ id: 'issuer-1', kind: 'issuer' });
  const input = { jobId: 'job-1', path: 'key', accountId: 'ACCOUNT', serviceTokenId: 'TOKEN', epoch: first.epoch, admissionId: first.id };
  assert.equal(await state.claimIssue(input), true);
  assert.throws(() => state.completeIssue({ jobId: 'job-1', admissionId: 'other' }), /does not match/);
  state.completeIssue({ jobId: 'job-1', admissionId: first.id });
  assert.equal(state.status().outstanding, 0);
  const second = state.begin({ id: 'issuer-2', kind: 'issuer' });
  assert.equal(await state.claimIssue({ ...input, jobId: 'job-2', epoch: second.epoch, admissionId: second.id }), true);
  assert.equal(await state.claimIssue({ ...input, epoch: second.epoch, admissionId: second.id }), false);
});

test('issuer receipt archive is immutable and requires an existing attempt', async () => {
  const state = fixture();
  const digest = `hmac-sha256:v2:${'a'.repeat(64)}`;
  await assert.rejects(state.recordReceipt({ jobId: 'missing', digest }), /attempt missing/);
  const admission = state.begin({ id: 'issuer-archive', kind: 'issuer' });
  await state.claimIssue({ jobId: 'archive-job', path: 'key', accountId: 'account', serviceTokenId: 'token', epoch: admission.epoch, admissionId: admission.id });
  await state.recordReceipt({ jobId: 'archive-job', digest });
  await state.recordReceipt({ jobId: 'archive-job', digest });
  await assert.rejects(state.recordReceipt({ jobId: 'archive-job', digest: `hmac-sha256:v2:${'b'.repeat(64)}` }), /differs/);
});

test('token outbox registry pages without skipping and cycles after the last page', () => {
  const state = fixture();
  const ids = Array.from({ length: 102 }, (_, n) => n.toString(16).padStart(64, '0'));
  for (const id of ids) state.registerToken({ id });
  state.registerToken({ id: ids[0] });
  assert.deepEqual(state.nextTokenBatch(), ids.slice(0, 100));
  assert.deepEqual(state.nextTokenBatch(), ids.slice(100));
  assert.deepEqual(state.nextTokenBatch(), ids.slice(0, 100));
  assert.throws(() => state.registerToken({ id: 'invalid' }), /invalid token/);
});
