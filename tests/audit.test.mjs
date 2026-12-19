import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.AuditBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/audit/src/index.ts', import.meta.url), 'utf8'))
  .replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";', 'const DurableObject = globalThis.AuditBase, WorkerEntrypoint = globalThis.AuditBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { AuditJournal, AuditOperator, AuditMetrics } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = {
    async getCurrentBookmark() { return 'audit-bookmark'; },
    alarmTime: null,
    async getAlarm() { return this.alarmTime; },
    async setAlarm(value) { this.alarmTime = value; },
    sql: { databaseSize: 16384, exec(query, ...args) {
      const statement = db.prepare(query);
      if (statement.columns().length) return { toArray: () => statement.all(...args) };
      statement.run(...args);
      return { toArray: () => [] };
    } },
  };
  const objects = new Map();
  let fail = false;
  let maintenance = false;
  let acknowledgements = 0;
  const admissions = new Set();
  const env = {
    OPERATIONS: { async begin({ id }) { if (maintenance) throw Error('maintenance'); admissions.add(id); }, async finish({ id }) { admissions.delete(id); } },
    AUDIT_BUCKET: {
      async put(key, value, options) {
        assert.equal(options.onlyIf.get('If-None-Match'), '*');
        if (fail) throw Error('R2 unavailable');
        if (objects.has(key)) return null;
        objects.set(key, value);
        return { key };
      },
      async head(key) { return objects.has(key) ? {} : null; },
      async get(key) { const value = objects.get(key); return value ? { async json() { return JSON.parse(value); }, async text() { return value; } } : null; },
    },
    KV: {
      async auditEvents() { return acknowledgements ? [] : [{ id: 'event', operation: 'write' }]; },
      async ackAudit() { acknowledgements++; },
    },
  };
  const journal = new AuditJournal({ storage, blockConcurrencyWhile(fn) { return fn(); } }, env);
  return { journal, env, db, objects, storage, admissions, setFailure(value) { fail = value; }, setMaintenance(value) { maintenance = value; }, get acknowledgements() { return acknowledgements; } };
}

test('retention metrics are bounded, preserve evidence and identify the oldest unexported event', () => {
  const f = fixture();
  assert.deepEqual(f.journal.retentionMetrics(), { eventCountLowerBound: 0, eventCountCapped: false,
    pendingCountLowerBound: 0, pendingCountCapped: false, oldestPendingAt: null, databaseBytes: 16384 });
  const insert = f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)');
  insert.run('pending-early', '{"value":"private"}', '2026-01-01T00:00:00.000Z', 0);
  insert.run('pending-late', '{}', '2026-02-01T00:00:00.000Z', 0);
  for (let i = 0; i < 1000; i++) insert.run(`exported-${i}`, '{}', '2025-01-01T00:00:00.000Z', 1);
  const result = f.journal.retentionMetrics();
  assert.deepEqual(result, { eventCountLowerBound: 1001, eventCountCapped: true,
    pendingCountLowerBound: 2, pendingCountCapped: false, oldestPendingAt: '2026-01-01T00:00:00.000Z', databaseBytes: 16384 });
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM events').get().n, 1002);
  assert.equal(JSON.stringify(result).includes('private'), false);
  for (let i = 0; i < 1000; i++) insert.run(`pending-${i}`, '{}', '2026-03-01T00:00:00.000Z', 0);
  assert.equal(f.journal.retentionMetrics().pendingCountLowerBound, 1001);
  assert.equal(f.journal.retentionMetrics().pendingCountCapped, true);
});

test('audit metrics entrypoint exposes only the journal aggregate snapshot', async () => {
  const f = fixture();
  const metrics = new AuditMetrics({}, { JOURNAL: { getByName(name) { assert.equal(name, 'journal'); return f.journal; } } });
  assert.deepEqual(await metrics.retentionMetrics(), f.journal.retentionMetrics());
  assert.equal(metrics.record, undefined);
  assert.equal(metrics.drain, undefined);
});

test('bridge cutover observes unexported audit journal records', async () => {
  const f = fixture();
  assert.deepEqual(await f.journal.bridgeCutoverState(), {bookmark:'audit-bookmark',pending:0});
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run('event','{}','now',0);
  assert.deepEqual(await f.journal.bridgeCutoverState(), {bookmark:'audit-bookmark',pending:1});
});

test('operator audit remains available during maintenance and rejects conflicting replay', async () => {
  const f = fixture();
  f.setMaintenance(true);
  const audit = new AuditOperator({}, f.env);
  const event = { requestId: 'r', role: 'operator', subject: 's', path: 'operations/pause', phase: 'success' };
  await audit.record(event);
  await audit.record(event);
  await assert.rejects(audit.record({ ...event, subject: 'other' }), /conflict/);
});

test('operator audit preserves operation correlation and status without arbitrary request fields', async () => {
  const f = fixture();
  const audit = new AuditOperator({}, f.env);
  await audit.record({ requestId: 'request', role: 'admin', subject: 'operator', path: 'operations/bootstrap-cancel',
    phase: 'success', jobId: 'bootstrap-id', status: 200, unrelated: 'secret-value' });
  const event = JSON.parse(f.objects.get('operator/request-success.json'));
  assert.equal(event.jobId, 'bootstrap-id');
  assert.equal(event.status, 200);
  assert.equal(event.subject, 'operator');
  assert.equal(JSON.stringify(event).includes('secret-value'), false);
});

test('audit alarm waits for maintenance to end before draining the outbox', async () => {
  const f = fixture();
  f.setMaintenance(true);
  await assert.rejects(f.journal.alarm(), /maintenance/);
  assert.equal(f.acknowledgements, 0);
  assert.equal(f.storage.alarmTime, null);
  f.setMaintenance(false);
  await f.journal.alarm();
  assert.equal(f.acknowledgements, 1);
});

test('audit outbox remains pending until immutable R2 archival succeeds', async () => {
  const f = fixture();
  f.setFailure(true);
  await assert.rejects(f.journal.drain(), /R2 unavailable/);
  assert.equal(f.acknowledgements, 0);
  assert.equal(f.admissions.size, 0);
  assert.ok(f.storage.alarmTime);
  f.setFailure(false);
  await f.journal.drain();
  assert.equal(f.acknowledgements, 1);
  assert.equal(f.objects.size, 1);
  await f.journal.drain();
  assert.equal(f.objects.size, 1);
});

test('restored journal accepts matching archived events but rejects conflicting ones', async () => {
  const f = fixture();
  const event = { id: 'event', payload: JSON.stringify({ phase: 'issued' }) };
  await f.journal.append(event);
  f.db.exec('DELETE FROM events');
  await f.journal.append(event);
  f.db.exec('DELETE FROM events');
  await assert.rejects(f.journal.append({ id: 'event', payload: JSON.stringify({ phase: 'revoked' }) }), /archive event ID conflict/);
});

test('audit timeout releases local admission while a separately fenced KV acknowledgement remains tracked', async () => {
  const f = fixture();
  f.env.KV.ackAudit = async () => {
    await f.env.OPERATIONS.begin({ id: 'late-kv-write', kind: 'vault-ackAudit' });
    throw Error('acknowledgement timed out');
  };
  await assert.rejects(f.journal.drain(), /timed out/);
  assert.deepEqual([...f.admissions], ['late-kv-write']);
  f.setMaintenance(true);
  await assert.rejects(f.journal.append({ id: 'later', payload: '{}' }), /maintenance/);
  assert.deepEqual([...f.admissions], ['late-kv-write']);
  await f.env.OPERATIONS.finish({ id: 'late-kv-write' });
  assert.equal(f.admissions.size, 0);
});

test('operator audit reconciles a lost R2 write acknowledgement', async () => {
  const f = fixture();
  const original = f.env.AUDIT_BUCKET.put;
  let lost = true;
  f.env.AUDIT_BUCKET.put = async (...args) => {
    const result = await original(...args);
    if (lost) { lost = false; throw Error('acknowledgement lost'); }
    return result;
  };
  const audit = new AuditOperator({}, f.env);
  const event = { requestId: 'lost', role: 'operator', subject: 's', path: 'operations/status', phase: 'success' };
  await audit.record(event);
  assert.equal(f.objects.size, 1);
  await audit.record(event);
  assert.equal(f.objects.size, 1);
});


test('audit drain observes failed export and recovery without event identifiers', async () => {
  const f = fixture(), events = [], original = console.log;
  console.log = line => events.push(JSON.parse(line));
  try {
    f.setFailure(true);
    await assert.rejects(f.journal.drain(), /R2 unavailable/);
    assert.equal(f.acknowledgements, 0);
    f.setFailure(false);
    await f.journal.drain();
    await f.journal.drain();
    assert.equal(f.objects.size, 1);
    assert.deepEqual(events.map(event => event.outcome), ['error', 'drained', 'drained']);
    assert.ok(events.every(event => Object.keys(event).sort().join(',') === 'duration_ms,event,operation,outcome,role'));
    assert.doesNotMatch(JSON.stringify(events), /mutation:|unavailable|event-id|payload/);
    console.log = () => { throw Error('sink failure'); };
    await f.journal.drain();
    assert.equal(f.objects.size, 1);
  } finally { console.log = original; f.db.close(); }
});

test('admitted audit helpers are not externally callable', async () => {
  const f = fixture();
  f.setMaintenance(true);
  for (const method of ['appendAdmitted', 'exportEvent', 'drainAdmitted']) {
    assert.equal(f.journal[method], undefined);
    assert.equal(Object.getOwnPropertyNames(Object.getPrototypeOf(f.journal)).includes(method), false);
  }
  await assert.rejects(f.journal.append({ id: 'guarded', payload: '{}' }), /maintenance/);
  await assert.rejects(f.journal.drain(), /maintenance/);
  assert.equal(f.objects.size, 0);
  f.db.close();
});
