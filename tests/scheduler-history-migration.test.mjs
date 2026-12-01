import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const codec = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-v2.ts', import.meta.url), 'utf8'), options).outputText;
const codecUrl = `data:text/javascript;base64,${Buffer.from(codec).toString('base64')}`;
const coordinator = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-migration.ts', import.meta.url), 'utf8'), options).outputText.replace("'./scheduler-history-v2'", `'${codecUrl}'`);
const { SchedulerHistoryMigration } = await import(`data:text/javascript;base64,${Buffer.from(coordinator).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...params) {
    const statement = db.prepare(query);
    const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []);
    return { toArray: () => rows };
  } }, transactionSync(fn) { db.exec('BEGIN'); try { const value = fn(); db.exec('COMMIT'); return value; } catch (e) { db.exec('ROLLBACK'); throw e; } } };
  const fence = { sourceOperationsIdentity:'sha256:'+'f'.repeat(64), sourceNamespace: 'source', targetNamespace: 'target', admissionId: 'recovery-one', epoch: 7,
    operationsBookmark: 'ops-one', schedulerBookmark: 'sched-one', end: 2, maintenance: true, outstanding: 1,
    schedulerPending: 0, schedulerAuditPending: 0, schedulerRebased: false, schedulerMatchesLedger: true };
  const records = ['first snapshot', 'second snapshot'];
  const source = { observe: async () => ({ ...fence }), async historyPage({ after, end, bookmark, epoch }) {
    return { sourceOperationsIdentity:fence.sourceOperationsIdentity, records: [{ revision: after + 1, snapshot: records[after] }], nextAfter: after + 1 < end ? after + 1 : null, end, bookmark, epoch };
  } };
  const objects = new Map();
  const archive = { async put(key, value, options) { assert.equal(options.onlyIf.get('If-None-Match'), '*'); if (objects.has(key)) return null; objects.set(key, value); return {}; },
    async get(key) { const value = objects.get(key); return value === undefined ? null : { size: Buffer.byteLength(value), text: async () => value }; } };
  const config = { sourceNamespace: 'source', targetNamespace: 'target', migrationId: 'migration-one', keyId: 'key-one', key: Buffer.alloc(32, 2).toString('base64') };
  return { db, storage, fence, source, records, archive, objects, config,
    coordinator: new SchedulerHistoryMigration(storage, source, archive, config) };
}

test('copy and independent verification are resumable, bounded and never authorize activation or restore', async () => {
  const f = fixture();
  await f.coordinator.begin(); await f.coordinator.begin();
  await f.coordinator.copyNext();
  let resumed = new SchedulerHistoryMigration(f.storage, f.source, f.archive, f.config);
  assert.equal((await resumed.status()).nextRevision, 2);
  await resumed.copyNext();
  assert.equal((await resumed.status()).phase, 'verifying');
  await resumed.verifyNext(); await resumed.verifyNext();
  assert.deepEqual(await resumed.status(), { phase: 'verified', nextRevision: 2, end: 2, evidenceScope: 'historical', currentArchiveVerified: false, activationAuthorized: false, restoreAuthorized: false });
  f.db.close();
});

test('lost archive acknowledgement reconciles exact bytes and rejects a conflicting object', async () => {
  const f = fixture(); await f.coordinator.begin();
  const put = f.archive.put;
  f.archive.put = async (key, value, options) => { await put(key, value, options); throw new Error('lost reply'); };
  const get = f.archive.get; let failRead = true;
  f.archive.get = async key => { if (failRead) { failRead = false; throw new Error('read outage'); } return get(key); };
  await assert.rejects(f.coordinator.copyNext(), /read outage/);
  assert.equal((await f.coordinator.status()).nextRevision, 1);
  await f.coordinator.copyNext();
  assert.equal((await f.coordinator.status()).nextRevision, 2);
  f.objects.set('scheduler-history-v2/target/migration-one/2.json', 'wrong content');
  await assert.rejects(f.coordinator.copyNext(), /unavailable or differs/);
  assert.equal((await f.coordinator.status()).nextRevision, 2);
  f.db.close();
});

test('missing or changed archive and restored source never become verified', async () => {
  const f = fixture(); await f.coordinator.begin(); await f.coordinator.copyNext(); await f.coordinator.copyNext();
  f.objects.delete('scheduler-history-v2/target/migration-one/1.json');
  await assert.rejects(f.coordinator.verifyNext(), /archive unavailable/);
  assert.equal((await f.coordinator.status()).phase, 'verifying');
  f.fence.schedulerBookmark = 'restored-earlier';
  await assert.rejects(f.coordinator.status(), /source changed/);
  await assert.rejects(f.coordinator.verifyNext(), /source changed/);
  f.db.close();
});

test('source changes during archive I/O cannot advance the durable cursor', async () => {
  const f = fixture(); await f.coordinator.begin();
  const put = f.archive.put;
  f.archive.put = async (...args) => { const result = await put(...args); f.fence.operationsBookmark = 'restored'; return result; };
  await assert.rejects(f.coordinator.copyNext(), /source changed/);
  f.fence.operationsBookmark = 'ops-one';
  assert.equal((await f.coordinator.status()).nextRevision, 1);
  f.archive.put = put; await f.coordinator.copyNext();
  assert.equal((await f.coordinator.status()).nextRevision, 2);
  f.db.close();
});

test('unfenced source, inconsistent page and wrong key fail closed', async () => {
  const f = fixture(); f.fence.outstanding = 2;
  await assert.rejects(f.coordinator.begin(), /not fenced/);
  f.fence.outstanding = 1; await f.coordinator.begin();
  const page = f.source.historyPage;
  f.source.historyPage = async input => ({ ...await page(input), end: 3 });
  await assert.rejects(f.coordinator.copyNext(), /page differs/);
  f.source.historyPage = page; await f.coordinator.copyNext(); await f.coordinator.copyNext();
  const wrongKey = new SchedulerHistoryMigration(f.storage, f.source, f.archive, { ...f.config, key: Buffer.alloc(32, 3).toString('base64') });
  await assert.rejects(wrongKey.verifyNext(), /invalid or unverifiable/);
  assert.equal((await f.coordinator.status()).phase, 'verifying');
  f.db.close();
});

test('concurrent copy and verification never skip a cursor', async () => {
  const f = fixture(); await f.coordinator.begin();
  const copies = await Promise.allSettled([f.coordinator.copyNext(), f.coordinator.copyNext()]);
  assert.equal(copies.filter(r => r.status === 'fulfilled').length, 1);
  assert.equal((await f.coordinator.status()).nextRevision, 2);
  await f.coordinator.copyNext();
  const verifications = await Promise.allSettled([f.coordinator.verifyNext(), f.coordinator.verifyNext()]);
  assert.equal(verifications.filter(r => r.status === 'fulfilled').length, 1);
  assert.equal((await f.coordinator.status()).nextRevision, 2);
  await f.coordinator.verifyNext(); assert.equal((await f.coordinator.status()).phase, 'verified');
  f.db.close();
});

test('archive tampering between copy and verification fails closed', async () => {
  const f = fixture(); await f.coordinator.begin(); await f.coordinator.copyNext(); await f.coordinator.copyNext();
  const key = 'scheduler-history-v2/target/migration-one/1.json';
  f.objects.set(key, f.objects.get(key).replace('first snapshot', 'modified value'));
  await assert.rejects(f.coordinator.verifyNext(), /invalid or unverifiable/);
  assert.equal((await f.coordinator.status()).phase, 'verifying');
  f.db.close();
});

test('a later archive change is historical evidence only and reverification fails closed', async () => {
  const f = fixture(); await f.coordinator.begin(); await f.coordinator.copyNext(); await f.coordinator.copyNext();
  await f.coordinator.verifyNext(); await f.coordinator.verifyNext();
  const key = 'scheduler-history-v2/target/migration-one/1.json';
  f.objects.delete(key);
  const historical = await f.coordinator.status();
  assert.equal(historical.phase, 'verified'); assert.equal(historical.evidenceScope, 'historical');
  assert.equal(historical.currentArchiveVerified, false); assert.equal(historical.restoreAuthorized, false); assert.equal(historical.activationAuthorized, false);
  const attempts = await Promise.allSettled([f.coordinator.reverifyBegin(), f.coordinator.reverifyBegin()]);
  assert.equal(attempts.filter(r => r.status === 'fulfilled').length, 1);
  await assert.rejects(f.coordinator.verifyNext(), /archive unavailable/);
  assert.equal((await f.coordinator.status()).phase, 'verifying');
  f.db.close();
});

test('reverification refuses a source restored to another bookmark', async () => {
  const f = fixture(); await f.coordinator.begin(); await f.coordinator.copyNext(); await f.coordinator.copyNext();
  await f.coordinator.verifyNext(); await f.coordinator.verifyNext();
  f.fence.schedulerBookmark = 'older-bookmark';
  await assert.rejects(f.coordinator.reverifyBegin(), /source changed/);
  f.db.close();
});
