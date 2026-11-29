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

function fixture(db = new DatabaseSync(':memory:')) {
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
  const issue = { jobId: 'job', path: 'key', version: 1, accountId: 'ACCOUNT', serviceTokenId: 'TOKEN', epoch: first.epoch, admissionId: first.id };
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
  const input = { jobId: 'job-1', path: 'key', version: 1, accountId: 'ACCOUNT', serviceTokenId: 'TOKEN', epoch: first.epoch, admissionId: first.id };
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
  await state.claimIssue({ jobId: 'archive-job', path: 'key', version: 1, accountId: 'account', serviceTokenId: 'token', epoch: admission.epoch, admissionId: admission.id });
  await state.recordReceipt({ jobId: 'archive-job', digest });
  await state.recordReceipt({ jobId: 'archive-job', digest });
  await assert.rejects(state.recordReceipt({ jobId: 'archive-job', digest: `hmac-sha256:v2:${'b'.repeat(64)}` }), /differs/);
});

test('publication archive is idempotent and blocks reuse or concurrent unresolved publication', async () => {
  const state = fixture();
  const first = { operationId: 'op-1', path: 'path', version: 4, itemId: 'item-1', digest: 'digest-1' };
  await state.preparePublication(first);
  await state.preparePublication(first);
  assert.equal(state.publicationHighWater({ path: 'path' }), 4);
  assert.equal(state.publicationRecords({ limit: 10 })[0].completed, 0);
  await assert.rejects(state.preparePublication({ ...first, digest: 'changed' }), /differs/);
  await assert.rejects(state.preparePublication({ ...first, operationId: 'op-2', version: 5 }), /pending/);
  await state.completePublication(first);
  await state.completePublication(first);
  assert.equal(state.publicationRecords({ limit: 10 })[0].completed, 1);
  await assert.rejects(state.preparePublication({ ...first, operationId: 'op-2', version: 3 }), /high-water/);
  await state.preparePublication({ ...first, operationId: 'op-2', version: 5 });
});

test('issuer claim checks the publication floor atomically after a stale preflight', async () => {
  const state = fixture();
  const admission = state.begin({ id: 'stale-issuer', kind: 'issuer' });
  assert.equal(state.publicationHighWater({ path: 'key' }), 0);
  await state.preparePublication({ operationId: 'newer', path: 'key', version: 3, itemId: 'item', digest: 'digest' });
  const issue = { jobId: 'stale', path: 'key', version: 3, accountId: 'account', serviceTokenId: 'token', epoch: admission.epoch, admissionId: admission.id };
  await assert.rejects(state.claimIssue(issue), /high-water/);
  assert.equal(state.status().outstanding, 1);
  assert.equal(await state.env.OPERATIONS_ARCHIVE.get('issuance/stale/attempt.json'), null);
});

test('a competing publication cannot advance the floor during an unresolved issuer claim', async () => {
  const state = fixture();
  const admission = state.begin({ id: 'issuer', kind: 'issuer' });
  const issue = { jobId: 'rotation', path: 'key', version: 2, accountId: 'account', serviceTokenId: 'token', epoch: admission.epoch, admissionId: admission.id };
  await state.claimIssue(issue);
  await assert.rejects(state.preparePublication({ operationId: 'other', path: 'key', version: 3, itemId: 'item', digest: 'digest' }), /issuer attempt/);
  await state.preparePublication({ operationId: 'rotation', path: 'key', version: 2, itemId: 'item', digest: 'digest' });
});

test('publication retry reconciles a lost archive acknowledgement', async () => {
  const state = fixture();
  const archive = state.env.OPERATIONS_ARCHIVE;
  const put = archive.put;
  const first = { operationId: 'op', path: 'path', version: 1, itemId: 'item', digest: 'digest' };
  let failed = false;
  archive.put = async (key, value, options) => {
    const result = await put(key, value, options);
    if (!failed) { failed = true; throw new Error('lost acknowledgement'); }
    return result;
  };
  archive.head = async key => await archive.get(key);
  await state.preparePublication(first);
  await state.completePublication(first);
  assert.equal(state.publicationRecords({ limit: 10 })[0].completed, 1);
});

test('uncertain publication archive keeps an admission outstanding', async () => {
  const state = fixture();
  const archive = state.env.OPERATIONS_ARCHIVE;
  archive.put = async () => { throw new Error('outcome unknown'); };
  archive.head = async () => null;
  const input = { operationId: 'uncertain', path: 'path', version: 1, itemId: 'item', digest: 'digest' };
  await assert.rejects(state.preparePublication(input), /outcome unknown/);
  assert.equal(state.status().outstanding, 1);
  state.pause();
  assert.throws(() => state.resume(), /not drained/);
  assert.equal(state.publicationHighWater({ path: 'path' }), 1);
});

test('token registry pages without skipping and idle cleanup is fenced by writers and generation', () => {
  const state = fixture();
  const ids = Array.from({ length: 102 }, (_, n) => n.toString(16).padStart(64, '0'));
  const writer = state.begin({ id: 'writer', kind: 'identity-issue' });
  for (const id of ids) state.registerToken({ id, admissionId: writer.id });
  state.registerToken({ id: ids[0], admissionId: writer.id });
  assert.deepEqual(state.nextTokenBatch().map(row => ({ ...row })), ids.slice(0, 100).map((id, n) => ({ id, generation: n + 1 })));
  assert.deepEqual(state.nextTokenBatch().map(row => ({ ...row })), ids.slice(100).map((id, n) => ({ id, generation: n + 101 })));
  assert.deepEqual(state.nextTokenBatch().map(row => ({ ...row })), ids.slice(0, 100).map((id, n) => ({ id, generation: n + 1 })));
  assert.equal(state.removeTokenIfIdle({ id: ids[0], generation: 1 }), false);
  state.endTokenWrite({ id: ids[0], admissionId: writer.id });
  const newer = state.begin({ id: 'new-writer', kind: 'identity-revoke' });
  state.registerToken({ id: ids[0], admissionId: newer.id });
  state.endTokenWrite({ id: ids[0], admissionId: newer.id });
  assert.equal(state.removeTokenIfIdle({ id: ids[0], generation: 1 }), false);
  assert.equal(state.removeTokenIfIdle({ id: ids[0], generation: 103 }), true);
  const replacement = state.begin({ id: 'replacement-writer', kind: 'identity-issue' });
  state.registerToken({ id: ids[0], admissionId: replacement.id });
  state.endTokenWrite({ id: ids[0], admissionId: replacement.id });
  assert.equal(state.removeTokenIfIdle({ id: ids[0], generation: 103 }), false);
  assert.equal(state.removeTokenIfIdle({ id: ids[0], generation: 104 }), true);
  assert.throws(() => state.registerToken({ id: 'invalid', admissionId: writer.id }), /invalid token/);
});

test('token replay cursor survives restart and revisits a failed batch after wrapping', () => {
  const db = new DatabaseSync(':memory:');
  const first = fixture(db);
  const writer = first.begin({ id: 'writer-before-restart', kind: 'identity-issue' });
  const ids = Array.from({ length: 102 }, (_, n) => n.toString(16).padStart(64, '0'));
  for (const id of ids) first.registerToken({ id, admissionId: writer.id });
  const initial = first.nextTokenBatch().map(row => row.id);
  assert.deepEqual(initial, ids.slice(0, 100));
  // A crash can happen after cursor advancement and before the first batch is processed.
  const restarted = fixture(db);
  assert.deepEqual(restarted.nextTokenBatch().map(row => row.id), ids.slice(100));
  assert.deepEqual(restarted.nextTokenBatch().map(row => row.id), initial);
});
