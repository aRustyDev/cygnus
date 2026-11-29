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
  return new OperationsState({ storage, blockConcurrencyWhile: (fn) => fn() }, {});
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

test('issuer claims are durable and cannot be reused after an epoch changes', () => {
  const state = fixture();
  const first = state.begin({ id: 'request-1', kind: 'issue' });
  const issue = { jobId: 'job', path: 'key', accountId: 'ACCOUNT', serviceTokenId: 'TOKEN', epoch: first.epoch, admissionId: first.id };
  assert.equal(state.claimIssue(issue), true);
  assert.equal(state.claimIssue(issue), false);
  assert.throws(() => state.claimIssue({ ...issue, jobId: 'different', accountId: 'account', serviceTokenId: 'token' }), /previous attempt/);
  state.pause();
  assert.throws(() => state.claimIssue({ ...issue, jobId: 'other' }), /no longer valid/);
  state.finish(first);
  state.resume();
  const next = state.begin({ id: 'request-2', kind: 'issue' });
  assert.equal(state.claimIssue({ ...issue, epoch: next.epoch, admissionId: next.id }), false);
});
