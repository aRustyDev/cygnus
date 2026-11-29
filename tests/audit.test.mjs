import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.AuditBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/audit/src/index.ts', import.meta.url), 'utf8'))
  .replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";', 'const DurableObject = globalThis.AuditBase, WorkerEntrypoint = globalThis.AuditBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { AuditJournal, AuditOperator } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = {
    alarmTime: null,
    async getAlarm() { return this.alarmTime; },
    async setAlarm(value) { this.alarmTime = value; },
    sql: { exec(query, ...args) {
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
  const env = {
    OPERATIONS: { async begin() { if (maintenance) throw Error('maintenance'); }, async finish() {} },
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
  return { journal, env, db, objects, storage, setFailure(value) { fail = value; }, setMaintenance(value) { maintenance = value; }, get acknowledgements() { return acknowledgements; } };
}

test('operator audit remains available during maintenance and rejects conflicting replay', async () => {
  const f = fixture();
  f.setMaintenance(true);
  const audit = new AuditOperator({}, f.env);
  const event = { requestId: 'r', role: 'operator', subject: 's', path: 'operations/pause', phase: 'success' };
  await audit.record(event);
  await audit.record(event);
  await assert.rejects(audit.record({ ...event, subject: 'other' }), /conflict/);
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
