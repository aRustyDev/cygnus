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
    async head(key) { return archived.has(key) ? {} : null; },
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

test('restore preview and one-time apply require drained maintenance and archive both undo bookmarks', async () => {
  const state = fixture();
  const input = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'preview-undo', reason: 'drill', operator: 'admin:operator', requestId: 'preview-request' };
  await assert.rejects(state.createRestorePreview(input), /maintenance/);
  const admission = state.begin({ id: 'inflight', kind: 'request' });
  state.pause();
  await assert.rejects(state.createRestorePreview(input), /drained/);
  state.finish(admission);
  await state.createRestorePreview(input);
  assert.equal(state.restoreStatus({ id: input.id }).state, 'preview');
  assert.equal((await state.claimRestore({ id: input.id, operator: 'admin:operator', requestId: 'apply-request' })).target, 'vault');
  assert.throws(() => state.consumeRestore({ id: input.id, target: 'scheduler' }), /permit/);
  assert.equal(state.consumeRestore({ id: input.id, target: 'vault' }).bookmark, 'target');
  assert.throws(() => state.consumeRestore({ id: input.id, target: 'vault' }), /permit/);
  await state.recordRestoreBaseline({ id: input.id, target: 'vault', bookmark: 'baseline-undo' });
  await state.recordRestoreUndo({ id: input.id, target: 'vault', bookmark: 'exact-undo' });
  const status = state.restoreStatus({ id: input.id });
  assert.equal(status.undo_bookmark, 'baseline-undo');
  assert.equal(status.actual_undo_bookmark, 'exact-undo');
  assert.equal(status.state, 'undo_recorded');
  assert.equal(state.status().maintenance, true);
  const archived = await state.env.OPERATIONS_ARCHIVE.get(`restores/${input.id}/baseline.json`);
  assert.equal(JSON.parse(await archived.text()).bookmark, 'baseline-undo');
});

test('restore preview may be cancelled before claim but cannot be cancelled after apply starts', async () => {
  const state = fixture();
  state.pause();
  const first = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'operator', requestId: 'preview-request' };
  await state.createRestorePreview(first);
  await state.cancelRestorePreview({ id: first.id, operator: 'admin:operator', requestId: 'cancel-request' });
  assert.equal(state.restoreStatus({ id: first.id }).state, 'cancelled');
  await assert.rejects(state.claimRestore({ id: first.id, operator: 'admin:operator', requestId: 'apply-request' }), /unavailable/);
  const second = { ...first, id: '22222222-2222-4222-8222-222222222222' };
  await state.createRestorePreview(second);
  await state.claimRestore({ id: second.id, operator: 'admin:operator', requestId: 'apply-request' });
  await assert.rejects(state.cancelRestorePreview({ id: second.id, operator: 'admin:operator', requestId: 'cancel-request' }), /cannot be cancelled/);
});

test('a failed preview archive cannot grant a restore permit', async () => {
  const state = fixture();
  state.pause();
  state.env.OPERATIONS_ARCHIVE.put = async () => { throw Error('archive unavailable'); };
  state.env.OPERATIONS_ARCHIVE.head = async () => null;
  const preview = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'operator', requestId: 'preview-request' };
  await assert.rejects(state.createRestorePreview(preview), /archive unavailable/);
  assert.equal(state.restoreStatus({ id: preview.id }).state, 'preparing');
  await assert.rejects(state.claimRestore({ id: preview.id, operator: 'admin:operator', requestId: 'apply-request' }), /unavailable/);
});

test('preparing preview retries after an archive outage and preserves original attribution', async () => {
  const state = fixture();
  state.pause();
  const archive = state.env.OPERATIONS_ARCHIVE;
  const put = archive.put;
  archive.put = async () => { throw Error('archive unavailable'); };
  const input = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'admin:first', requestId: 'request-first' };
  await assert.rejects(state.createRestorePreview(input), /archive unavailable/);
  assert.equal(state.restoreStatus({ id: input.id }).state, 'preparing');
  archive.put = put;
  await state.retryRestorePreview({ id: input.id, operator: 'admin:second', requestId: 'retry-request' });
  assert.equal(state.restoreStatus({ id: input.id }).state, 'preview');
  const original = JSON.parse(await (await archive.get(`restores/${input.id}/preview.json`)).text());
  const retry = JSON.parse(await (await archive.get(`restores/${input.id}/preview-attempt-retry-request.json`)).text());
  assert.equal(original.operator, 'admin:first');
  assert.equal(original.requestId, 'request-first');
  assert.equal(retry.operator, 'admin:second');
  assert.equal(retry.requestId, 'retry-request');
});

test('cancelling a claim awaiting archive prevents any late permit from being consumed', async () => {
  const state = fixture();
  state.pause();
  const archive = state.env.OPERATIONS_ARCHIVE;
  const input = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'admin:first', requestId: 'preview-request' };
  await state.createRestorePreview(input);
  let release;
  let started;
  const writing = new Promise(resolve => { started = resolve; });
  const hold = new Promise(resolve => { release = resolve; });
  const put = archive.put;
  archive.put = async (key, value, options) => {
    if (key.endsWith('/apply.json')) { started(); await hold; }
    return put(key, value, options);
  };
  const claim = state.claimRestore({ id: input.id, operator: 'admin:apply', requestId: 'apply-request' });
  await writing;
  await state.cancelRestorePreview({ id: input.id, operator: 'admin:cancel', requestId: 'cancel-request' });
  release();
  await assert.rejects(claim, /claim changed/);
  assert.equal(state.restoreStatus({ id: input.id }).state, 'cancelled');
  assert.throws(() => state.consumeRestore({ id: input.id, target: 'vault' }), /permit/);
  const cancel = JSON.parse(await (await archive.get(`restores/${input.id}/cancel.json`)).text());
  assert.equal(cancel.operator, 'admin:cancel');
  assert.equal(cancel.requestId, 'cancel-request');
});

test('cancelling an in-flight preview cannot later make it claimable', async () => {
  const state = fixture();
  state.pause();
  const archive = state.env.OPERATIONS_ARCHIVE;
  const input = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'admin:first', requestId: 'preview-request' };
  let release;
  let started;
  const writing = new Promise(resolve => { started = resolve; });
  const hold = new Promise(resolve => { release = resolve; });
  const put = archive.put;
  archive.put = async (key, value, options) => {
    if (key.endsWith('/preview.json')) {
      await put(key, value, options);
      started();
      await hold;
      throw Error('preview acknowledgement lost');
    }
    return put(key, value, options);
  };
  const preview = state.createRestorePreview(input);
  await writing;
  await state.cancelRestorePreview({ id: input.id, operator: 'admin:cancel', requestId: 'cancel-request' });
  release();
  await assert.rejects(preview, /preview changed/);
  assert.equal(state.restoreStatus({ id: input.id }).state, 'cancelled');
  await assert.rejects(state.claimRestore({ id: input.id, operator: 'admin:apply', requestId: 'apply-request' }), /unavailable/);
});

test('a claimed permit can be retried after an acknowledgement loss and records each operator', async () => {
  const state = fixture();
  state.pause();
  const input = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'admin:preview', requestId: 'preview-request' };
  await state.createRestorePreview(input);
  await state.claimRestore({ id: input.id, operator: 'admin:first', requestId: 'first-apply' });
  await state.claimRestore({ id: input.id, operator: 'admin:second', requestId: 'second-apply' });
  const archive = state.env.OPERATIONS_ARCHIVE;
  const claim = JSON.parse(await (await archive.get(`restores/${input.id}/apply.json`)).text());
  const retry = JSON.parse(await (await archive.get(`restores/${input.id}/apply-attempt-second-apply.json`)).text());
  assert.equal(claim.operator, 'admin:first');
  assert.equal(claim.requestId, 'first-apply');
  assert.equal(retry.operator, 'admin:second');
  assert.equal(retry.requestId, 'second-apply');
  assert.equal(state.consumeRestore({ id: input.id, target: 'vault' }).bookmark, 'target');
  await assert.rejects(state.claimRestore({ id: input.id, operator: 'admin:second', requestId: 'third-apply' }), /unavailable/);
});

test('claiming restore retries a failed archive using the original claimant', async () => {
  const state = fixture();
  state.pause();
  const input = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'admin:preview', requestId: 'preview-request' };
  await state.createRestorePreview(input);
  const archive = state.env.OPERATIONS_ARCHIVE;
  const put = archive.put;
  archive.put = async (key, value, options) => {
    if (key.endsWith('/apply.json')) throw Error('archive unavailable');
    return put(key, value, options);
  };
  await assert.rejects(state.claimRestore({ id: input.id, operator: 'admin:first', requestId: 'first-apply' }), /archive unavailable/);
  assert.equal(state.restoreStatus({ id: input.id }).state, 'claiming');
  archive.put = put;
  assert.equal((await state.claimRestore({ id: input.id, operator: 'admin:second', requestId: 'retry-apply' })).target, 'vault');
  const initial = JSON.parse(await (await archive.get(`restores/${input.id}/apply.json`)).text());
  const retry = JSON.parse(await (await archive.get(`restores/${input.id}/apply-attempt-retry-apply.json`)).text());
  assert.equal(initial.operator, 'admin:first');
  assert.equal(initial.requestId, 'first-apply');
  assert.equal(retry.operator, 'admin:second');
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

test('quarantine permanently blocks the old token and path while leaving other targets available', async () => {
  const state = fixture();
  const target = { path: 'old/path', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), jobId: 'old-job' };
  const oldAdmission = state.begin({ id: 'old-issue', kind: 'issuer' });
  await state.claimIssue({ ...target, version: 1, epoch: oldAdmission.epoch, admissionId: oldAdmission.id });
  await state.quarantineTarget(target);
  await state.quarantineTarget(target);
  const fresh = state.begin({ id: 'new-issue', kind: 'issuer' });
  await assert.rejects(state.claimIssue({ ...target, jobId: 'next', version: 2, epoch: fresh.epoch, admissionId: fresh.id }), /quarantined/);
  await assert.rejects(state.preparePublication({ operationId: 'old-job', path: target.path, version: 1, itemId: 'item', digest: 'digest' }), /quarantined/);
  const replacement = { ...target, jobId: 'replacement', path: 'new/path', serviceTokenId: 'c'.repeat(36) };
  assert.equal(await state.claimIssue({ ...replacement, version: 1, epoch: fresh.epoch, admissionId: fresh.id }), true);
  assert.equal(state.status().outstanding, 2);
  await state.recordRetirementReadiness({ ...target, replacementJobId: 'replacement', requestId: 'r', checkedAt: '2026-01-01T00:00:00Z', version: 1, acknowledged: [{ role: 'reader', subject: 'workload' }] });
  await state.recordRetirementReadiness({ ...target, replacementJobId: 'replacement', requestId: 'r', checkedAt: '2026-01-01T00:00:00Z', version: 1, acknowledged: [{ role: 'reader', subject: 'workload' }] });
  await assert.rejects(state.recordRetirementReadiness({ ...target, replacementJobId: 'different', requestId: 'r', checkedAt: '2026-01-01T00:00:00Z', version: 1, acknowledged: [{ role: 'reader', subject: 'workload' }] }), /archive differs/);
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

test('reconciliation evidence reports latest publication and unresolved issuance', async () => {
  const state = fixture();
  const input = { operationId: 'op', path: 'path', version: 2, itemId: 'item', digest: 'digest' };
  await state.preparePublication(input);
  await state.completePublication(input);
  const admission = state.begin({ id: 'issuer-evidence', kind: 'issuer' });
  await state.claimIssue({ jobId: 'job', path: 'path', version: 3, accountId: 'account', serviceTokenId: 'token', epoch: admission.epoch, admissionId: admission.id });
  const report = state.publicationPath({ path: 'path' });
  assert.equal(report.latest.version, 2);
  assert.equal(report.latest.item_id, 'item');
  assert.equal(report.latest.completed, 1);
  assert.equal(report.unresolvedIssuance, 1);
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

test('outstanding admission inspection is bounded, ordered, and excludes finished work', () => {
  const state = fixture();
  for (const id of ['operation-c', 'operation-a', 'operation-b']) state.begin({ id, kind: 'gateway' });
  state.finish({ id: 'operation-b' });
  assert.deepEqual(state.outstandingAdmissions({ limit: 1 }).map(row => row.id), ['operation-a']);
  assert.deepEqual(state.outstandingAdmissions({ after: 'operation-a', limit: 10 }).map(row => row.id), ['operation-c']);
  assert.throws(() => state.outstandingAdmissions({ limit: 101 }), /invalid admissions/);
});
