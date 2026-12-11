import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.AuditBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/audit/src/index.ts', import.meta.url), 'utf8'))
  .replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";', 'const DurableObject = globalThis.AuditBase, WorkerEntrypoint = globalThis.AuditBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { AuditJournal, AuditOperator, AuditMetrics, default: Audit } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = {
    transactionSync(fn) {
      db.exec('BEGIN');
      try { const result = fn(); db.exec('COMMIT'); return result; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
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
  let starts = 0;
  const admissions = new Set();
  const env = {
    OPERATIONS: { async begin({ id }) { if (maintenance) throw Error('maintenance'); starts++; admissions.add(id); }, async finish({ id }) { admissions.delete(id); } },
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
  return { journal, env, db, objects, storage, admissions, setFailure(value) { fail = value; }, setMaintenance(value) { maintenance = value; }, get acknowledgements() { return acknowledgements; }, get starts() { return starts; } };
}

test('scheduler audit identities preserve distinct mutations and deduplicate exact retries after export',async()=>{
 const f=fixture();f.env.SCHEDULER_AUDIT_KEY=Buffer.alloc(32,55).toString('base64');f.env.JOURNAL={getByName:()=>f.journal};
 const k=await crypto.subtle.importKey('raw',Buffer.alloc(32,55),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const keyId='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode('cygnus.scheduler-audit.key-id.v1'))).toString('hex');
 const seal=async value=>({...value,auth:'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler-audit.envelope.v1',value.requestId,value.path,value.phase,value.jobId ?? null,value.intent,value.keyId])))).toString('hex')});
 const audit=new Audit({},f.env),base=await seal({requestId:'reused',path:'app/a',phase:'rotation-configured',intent:'hmac-sha256:v2:'+'1'.repeat(64),keyId,schedulerAuditV2:true});
 await audit.record({requestId:base.requestId,path:base.path,phase:base.phase});
 await audit.recordScheduler(base);await audit.recordScheduler({...base});
 await audit.recordScheduler(await seal({...base,path:'app/b'}));
 await audit.recordScheduler(await seal({...base,intent:'hmac-sha256:v2:'+'2'.repeat(64)}));
 assert.equal(f.db.prepare('SELECT COUNT(*) n FROM events').get().n,4);
 assert.equal(f.objects.size,4);
 assert.ok([...f.objects.keys()].some(key=>key.includes('request%3Areused%3Arotation-configured')));
 assert.equal([...f.objects.keys()].filter(key=>key.includes('scheduler%3Av2%3A')).length,3);
 const before=f.db.prepare('SELECT COUNT(*) n FROM events').get().n;
 await assert.rejects(audit.recordScheduler({...base,schedulerAuditV2:false}),/invalid scheduler/);
 for(const forged of [{...base,path:'forged'}, {...base,intent:'hmac-sha256:v2:'+'f'.repeat(64)}, {...base,requestId:'forged'}, {...base,jobId:'other'}]) await assert.rejects(audit.recordScheduler(forged),/authentication failed/);
 await assert.rejects(audit.record(base),/requires scoped delivery/);
 f.env.SCHEDULER_AUDIT_KEY=Buffer.alloc(32,56).toString('base64');await assert.rejects(audit.recordScheduler(base),/key differs/);
 f.env.SCHEDULER_AUDIT_KEY='invalid';await assert.rejects(audit.recordScheduler(base),/key unavailable/);
 assert.equal(f.db.prepare('SELECT COUNT(*) n FROM events').get().n,before);
 f.db.close();
});

test('real Scheduler and Audit journal preserve changed configuration and replay after a Scheduler restore',async()=>{
 const schedulerSource=(await readFile(new URL('../services/rotation/src/index.ts',import.meta.url),'utf8')).replace(
  "import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from 'cloudflare:workers';",
  'const DurableObject = globalThis.AuditBase, WorkerEntrypoint = globalThis.AuditBase, WorkflowEntrypoint = globalThis.AuditBase;');
 const schedulerJs=ts.transpileModule(schedulerSource,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const {RotationScheduler}=await import(`data:text/javascript;base64,${Buffer.from(schedulerJs).toString('base64')}`);
 const f=fixture();f.env.SCHEDULER_AUDIT_KEY=Buffer.alloc(32,55).toString('base64');f.env.JOURNAL={getByName:()=>f.journal};
 const audit=new Audit({},f.env),db=new DatabaseSync(':memory:'),ops={async begin({id}){return {id,epoch:1}},async finish(){},async recordSchedulerHistory(){}};
 const storage={async getAlarm(){return this.alarm??null},async setAlarm(x){this.alarm=x},sql:{exec(q,...p){const stmt=db.prepare(q),rows=stmt.columns().length?stmt.all(...p):(stmt.run(...p),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const x=fn();db.exec('COMMIT');return x}catch(e){db.exec('ROLLBACK');throw e}}};
 const scheduler=new RotationScheduler({storage},{OPERATIONS:ops,AUDIT:audit,SCHEDULER_AUDIT_KEY:f.env.SCHEDULER_AUDIT_KEY});
 const config={path:'app/test',accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example/private',intervalSeconds:8000,graceSeconds:4000,refreshSeconds:600,consumers:[{role:'reader',subject:'workload'}]},now=Date.now;
 try {
  Date.now=()=>1_800_000_000_000;
  await scheduler.configure(config,'same');await scheduler.configure({...config,intervalSeconds:9000},'same');
  assert.equal((await scheduler.auditEvents()).length,2);
  await scheduler.alarm();assert.equal((await scheduler.auditEvents()).length,0);assert.equal(f.db.prepare('SELECT COUNT(*) n FROM events').get().n,2);
  for(const body of f.objects.values()) assert.equal(body.includes(config.probeUrl),false);
  // Restore the Scheduler's pre-write rows, retaining the independent Audit journal.
  db.exec('DELETE FROM schedules; DELETE FROM pending_schedules; UPDATE history_revision SET revision=0,rebased=0,base_revision=0; DELETE FROM history_outbox');
  await scheduler.configure(config,'same');await scheduler.alarm();
  assert.equal(f.db.prepare('SELECT COUNT(*) n FROM events').get().n,2);assert.equal(f.objects.size,2);
  await scheduler.activate(config,'activate');
  const job=await scheduler.start(config.path,undefined,'start');
  await scheduler.setState(job.jobId,'complete','complete',1);
  await scheduler.acknowledge({path:config.path,version:1,role:'reader',subject:'workload',requestId:'ack'});
  await scheduler.alarm();assert.equal((await scheduler.auditEvents()).length,0);
  assert.equal(f.db.prepare('SELECT COUNT(*) n FROM events').get().n,6);
 } finally {Date.now=now;db.close();f.db.close();}
});

test('retention metrics are bounded, preserve evidence and identify the oldest unexported event', () => {
  const f = fixture();
  assert.deepEqual(f.journal.retentionMetrics(), { eventCountLowerBound: 0, eventCountCapped: false, compactedCountLowerBound: 0, compactedCountCapped: false,
    pendingCountLowerBound: 0, pendingCountCapped: false, oldestPendingAt: null, oldestExportedAt: null, databaseBytes: 16384 });
  const insert = f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)');
  insert.run('pending-early', '{"value":"private"}', '2026-01-01T00:00:00.000Z', 0);
  insert.run('pending-late', '{}', '2026-02-01T00:00:00.000Z', 0);
  for (let i = 0; i < 1000; i++) insert.run(`exported-${i}`, '{}', '2025-01-01T00:00:00.000Z', 1);
  const result = f.journal.retentionMetrics();
  assert.deepEqual(result, { eventCountLowerBound: 1001, eventCountCapped: true, compactedCountLowerBound: 0, compactedCountCapped: false,
    pendingCountLowerBound: 2, pendingCountCapped: false, oldestPendingAt: '2026-01-01T00:00:00.000Z', oldestExportedAt: '2025-01-01T00:00:00.000Z', databaseBytes: 16384 });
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

test('audit compaction is opt-in and requires a conservative local retention window', async () => {
  const f = fixture();
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run('old', '{}', '2020-01-01T00:00:00.000Z', 1);
  assert.equal(await f.journal.compact(), 0);
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true';
  f.env.AUDIT_LOCAL_RETENTION_DAYS = '29';
  await assert.rejects(f.journal.compact(), /invalid audit retention policy/);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 1);
});

test('compaction verifies the archive and keeps a replay tombstone', async () => {
  const f = fixture();
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true';
  f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
  const event = { id: 'old', payload: JSON.stringify({ phase: 'issued' }) };
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run(event.id, event.payload, '2020-01-01T00:00:00.000Z', 1);
  f.objects.set('audit/old.json', JSON.stringify({ phase: 'issued', recorded_at: '2020-01-01T00:00:00.000Z' }));
  assert.equal(await f.journal.compact(), 1);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 0);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM compacted_events').get().n, 1);
  assert.equal(f.journal.retentionMetrics().eventCountLowerBound, 0);
  assert.equal(f.journal.retentionMetrics().compactedCountLowerBound, 1);
  assert.equal(f.journal.retentionMetrics().oldestExportedAt, null);
  await f.journal.append(event);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 0);
  await assert.rejects(f.journal.append({ ...event, payload: JSON.stringify({ phase: 'revoked' }) }), /archive event ID conflict/);
  f.objects.delete('audit/old.json');
  await assert.rejects(f.journal.append(event), /audit archive missing/);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 0);
});

test('compaction does not delete pending, recent, missing, or mismatched evidence', async () => {
  for (const mode of ['missing', 'mismatch', 'archive-recent', 'archive-invalid-time']) {
    const f = fixture();
    f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true'; f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
    f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run('old', '{"phase":"issued"}', '2020-01-01T00:00:00.000Z', 1);
    if (mode === 'mismatch') f.objects.set('audit/old.json', JSON.stringify({ phase: 'wrong', recorded_at: '2020-01-01T00:00:00.000Z' }));
    if (mode === 'archive-recent') f.objects.set('audit/old.json', JSON.stringify({ phase: 'issued', recorded_at: new Date().toISOString() }));
    if (mode === 'archive-invalid-time') f.objects.set('audit/old.json', JSON.stringify({ phase: 'issued', recorded_at: '2020' }));
    await assert.rejects(f.journal.compact());
    assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 1);
    assert.equal(f.db.prepare('SELECT count(*) AS n FROM compacted_events').get().n, 0);
  }
  const f = fixture();
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true'; f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run('pending', '{}', '2020-01-01T00:00:00.000Z', 0);
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run('recent', '{}', new Date().toISOString(), 1);
  assert.equal(await f.journal.compact(), 0);
  assert.equal(f.starts, 0);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 2);
});

test('compaction rechecks the local row after archive IO and keeps a changed row', async () => {
  const f = fixture();
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true'; f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run('old', '{}', '2020-01-01T00:00:00.000Z', 1);
  const originalGet = f.env.AUDIT_BUCKET.get;
  f.objects.set('audit/old.json', JSON.stringify({ recorded_at: '2020-01-01T00:00:00.000Z' }));
  f.env.AUDIT_BUCKET.get = async key => {
    const value = await originalGet(key);
    f.db.prepare('UPDATE events SET exported = 0 WHERE id = ?').run('old');
    return value;
  };
  assert.equal(await f.journal.compact(), 0);
  assert.equal(f.db.prepare('SELECT exported FROM events WHERE id = ?').get('old').exported, 0);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM compacted_events').get().n, 0);
});

test('a crash during compaction transaction leaves the payload and replay semantics intact', async () => {
  const f = fixture();
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true'; f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run('old', '{}', '2020-01-01T00:00:00.000Z', 1);
  f.objects.set('audit/old.json', JSON.stringify({ recorded_at: '2020-01-01T00:00:00.000Z' }));
  const originalExec = f.storage.sql.exec;
  f.storage.sql.exec = (query, ...args) => {
    if (query.startsWith('DELETE FROM events WHERE id = ? AND exported = 1')) throw Error('interrupted');
    return originalExec(query, ...args);
  };
  await assert.rejects(f.journal.compact(), /interrupted/);
  f.storage.sql.exec = originalExec;
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM compacted_events').get().n, 0);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 1);
  await f.journal.append({ id: 'old', payload: '{}' });
  await assert.rejects(f.journal.append({ id: 'old', payload: '{"different":true}' }), /conflict/);
});

test('restoring pre-compaction rows retains archive replay protection', async () => {
  const f = fixture();
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true'; f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
  const old = { id: 'old', payload: JSON.stringify({ phase: 'issued' }) };
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run(old.id, old.payload, '2020-01-01T00:00:00.000Z', 1);
  f.objects.set('audit/old.json', JSON.stringify({ phase: 'issued', recorded_at: '2020-01-01T00:00:00.000Z' }));
  assert.equal(await f.journal.compact(), 1);
  // Simulate a consistent database restore to before compaction.
  f.db.exec('DELETE FROM compacted_events');
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run(old.id, old.payload, '2020-01-01T00:00:00.000Z', 1);
  await f.journal.append(old);
  await assert.rejects(f.journal.append({ ...old, payload: JSON.stringify({ phase: 'other' }) }), /audit event ID conflict/);
  assert.equal(await f.journal.compact(), 1);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM compacted_events').get().n, 1);
});

test('concurrent replay while compaction reads R2 remains idempotent', async () => {
  const f = fixture();
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true'; f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
  const old = { id: 'old', payload: '{}' };
  f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run(old.id, old.payload, '2020-01-01T00:00:00.000Z', 1);
  f.objects.set('audit/old.json', JSON.stringify({ recorded_at: '2020-01-01T00:00:00.000Z' }));
  const originalGet = f.env.AUDIT_BUCKET.get;
  let wait;
  const stalled = new Promise(resolve => { wait = resolve; });
  let reached;
  const reachedArchive = new Promise(resolve => { reached = resolve; });
  let first = true;
  f.env.AUDIT_BUCKET.get = async key => {
    if (first) { first = false; reached(); await stalled; }
    return originalGet(key);
  };
  const compact = f.journal.compact();
  await reachedArchive;
  await f.journal.append(old);
  wait();
  assert.equal(await compact, 1);
  await f.journal.append(old);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 0);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM compacted_events').get().n, 1);
});

test('audit compaction respects maintenance and bounded batch size', async () => {
  const f = fixture();
  f.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED = 'true'; f.env.AUDIT_LOCAL_RETENTION_DAYS = '30';
  for (let i = 0; i < 21; i++) {
    const id = `old-${i}`;
    f.db.prepare('INSERT INTO events VALUES (?, ?, ?, ?)').run(id, '{}', '2020-01-01T00:00:00.000Z', 1);
    f.objects.set(`audit/${id}.json`, JSON.stringify({ recorded_at: '2020-01-01T00:00:00.000Z' }));
  }
  f.setMaintenance(true);
  await assert.rejects(f.journal.compact(), /maintenance/);
  f.setMaintenance(false);
  assert.equal(await f.journal.compact(), 20);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM events').get().n, 1);
  assert.equal(f.admissions.size, 0);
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
