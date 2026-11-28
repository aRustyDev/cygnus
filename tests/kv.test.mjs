import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.TestDurableObject = class {
  constructor(ctx, env) { this.ctx = ctx; this.env = env; }
};
globalThis.TestWorkerEntrypoint = class {
  constructor(ctx, env) { this.ctx = ctx; this.env = env; }
};

const integritySource = await readFile(new URL('../services/shared/integrity.ts', import.meta.url), 'utf8');
const integrityJs = ts.transpileModule(integritySource, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const integrityUrl = `data:text/javascript;base64,${Buffer.from(integrityJs).toString('base64')}`;
const source = (await readFile(new URL('../services/kv/src/index.ts', import.meta.url), 'utf8')).replace("'../../shared/integrity'", JSON.stringify(integrityUrl));
const js = ts.transpileModule(source.replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.TestDurableObject; const WorkerEntrypoint = globalThis.TestWorkerEntrypoint;'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { Vault, default: KV } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  let alarmAt = null;
  const storage = {
    sql: { exec(query, ...params) {
      const statement = db.prepare(query);
      if (statement.columns().length) return { toArray: () => statement.all(...params) };
      statement.run(...params);
      return { toArray: () => [] };
    } },
    transactionSync(callback) {
      db.exec('BEGIN');
      try { const value = callback(); db.exec('COMMIT'); return value; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
    async getAlarm() { return alarmAt; },
    async setAlarm(value) { alarmAt = value; },
  };
  const context = { storage, blockConcurrencyWhile(callback) { return callback(); } };
  const items = new Map();
  let attempts = 0;
  const adapter = {
    async stageVersion({ operationId, data }) { attempts++; items.set(operationId, structuredClone(data)); return { itemId: operationId }; },
    async findStagedVersion({ operationId }) { return items.has(operationId) ? { itemId: operationId } : null; },
    async readVersion({ itemId }) { return { data: structuredClone(items.get(itemId)) }; },
  };
  const INTEGRITY_KEY = Buffer.alloc(32, 7).toString('base64');
  const vault = new Vault(context, { ADAPTER: adapter, INTEGRITY_KEY });
  const worker = new KV({}, { VAULT: { getByName: () => vault }, ADAPTER: adapter, INTEGRITY_KEY });
  return { worker, vault, adapter, items, db, INTEGRITY_KEY, get attempts() { return attempts; } };
}

test('CAS, version reads and deletion preserve metadata and reject conflicts', async () => {
  const { worker } = fixture();
  const first = await worker.write({ path: 'app/key', data: { key: 'one' }, cas: 0, requestId: 'one' });
  assert.equal(first.version, 1);
  assert.equal((await worker.write({ path: 'app/key', data: { key: 'one' }, cas: 0, requestId: 'one' })).version, 1);
  await assert.rejects(worker.write({ path: 'app/key', data: { key: 'other' }, cas: 0, requestId: 'two' }), /check-and-set/);
  assert.equal((await worker.write({ path: 'app/key', data: { key: 'two' }, cas: 1, requestId: 'three' })).version, 2);
  assert.deepEqual((await worker.read({ path: 'app/key', version: 1 })).data, { key: 'one' });
  assert.deepEqual(await worker.list({ path: 'app' }), { keys: ['key'] });
  await worker.delete({ path: 'app/key', requestId: 'delete' });
  await assert.rejects(worker.read({ path: 'app/key' }), /not_found/);
  assert.deepEqual((await worker.read({ path: 'app/key', version: 1 })).data, { key: 'one' });
});

test('uncertain stage is not retried and confirmed staged content can be recovered', async () => {
  const f = fixture();
  f.adapter.stageVersion = async () => { throw new Error('unknown outcome'); };
  await assert.rejects(f.worker.write({ path: 'a', data: { key: 'value' }, requestId: 'op' }), /unknown outcome/);
  await assert.rejects(f.worker.write({ path: 'a', data: { key: 'value' }, requestId: 'op' }), /needs_recovery/);
  f.items.set('op', { key: 'value' });
  await f.vault.alarm();
  assert.deepEqual((await f.worker.read({ path: 'a' })).data, { key: 'value' });
});

test('concurrent CAS reservations choose exactly one writer', async () => {
  const { worker } = fixture();
  const results = await Promise.allSettled([
    worker.write({ path: 'race', data: { value: 1 }, cas: 0, requestId: 'a' }),
    worker.write({ path: 'race', data: { value: 2 }, cas: 0, requestId: 'b' }),
  ]);
  assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1);
});

test('rotation reservations replay after commit and cancellation targets only the matching job', async () => {
  const { worker, vault } = fixture();
  vault.markManaged({ path: 'managed', requestId: 'manage' });
  await assert.rejects(worker.write({ path: 'managed', data: {}, requestId: 'writer' }), /managed credential/);
  const first = await vault.reserve({ path: 'managed', operationId: 'job', digest: null, kind: 'rotation' });
  assert.equal(first.version, 1);
  assert.throws(() => vault.cancelRotation({ path: 'managed', jobId: 'wrong' }), /another operation/);
  vault.commit({ path: 'managed', operationId: 'job', itemId: 'item', digest: 'hash' });
  const replay = await vault.reserve({ path: 'managed', operationId: 'job', digest: null, kind: 'rotation' });
  assert.equal(replay.version, 1);
  assert.equal(vault.pending({ path: 'managed' }), null);
  assert.throws(() => vault.cancelRotation({ path: 'managed', jobId: 'job' }), /already committed/);
});

test('integrity tags are keyed, path-bound, and fail closed for missing or wrong keys', async () => {
  const f = fixture();
  await f.worker.write({ path: 'key', data: { password: '1234' }, requestId: 'first' });
  const row = f.db.prepare('SELECT digest FROM versions WHERE path = ?').get('key');
  assert.match(row.digest, /^hmac-sha256:v1:[0-9a-f]{64}$/);
  const legacy = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({password:'1234'})))).toString('hex');
  assert.notEqual(row.digest, legacy);
  f.items.set('first', { password: '5678' });
  await assert.rejects(f.worker.read({ path: 'key' }), /integrity/);
  f.items.set('first', { password: '1234' });
  f.worker.env.INTEGRITY_KEY = Buffer.alloc(32, 8).toString('base64');
  await assert.rejects(f.worker.read({ path: 'key' }), /integrity/);
  f.worker.env.INTEGRITY_KEY = '';
  await assert.rejects(f.worker.write({ path:'other', data:{}, requestId:'missing' }), /integrity/);
  assert.equal(f.items.has('missing'), false);
});

test('legacy versions and pending writes migrate to keyed tags after verification', async () => {
  const f = fixture();
  const payload = { password: 'old-value' };
  const legacy = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(payload)))).toString('hex');
  f.items.set('legacy-item', payload);
  f.db.prepare('INSERT INTO paths(path,current_version) VALUES (?,?)').run('old', 1);
  f.db.prepare('INSERT INTO versions VALUES (?,?,?,?,?,NULL)').run('old',1,'legacy-item',legacy,new Date().toISOString());
  f.db.prepare('INSERT INTO operations VALUES (?,?,?,?)').run('old-op','old',1,legacy);
  assert.deepEqual((await f.worker.read({ path:'old' })).data, payload);
  const row = f.db.prepare('SELECT digest FROM versions WHERE path = ?').get('old');
  assert.match(row.digest, /^hmac-sha256:v1:/);
  assert.equal(f.db.prepare('SELECT digest FROM operations WHERE operation_id = ?').get('old-op').digest, row.digest);
  f.db.prepare('INSERT INTO paths(path) VALUES (?)').run('pending');
  f.db.prepare('INSERT INTO pending VALUES (?,?,?,?,?,?)').run('pending',1,'pending-op',legacy,'write',new Date().toISOString());
  f.items.set('pending-op', payload);
  await f.vault.alarm();
  assert.match(f.db.prepare('SELECT digest FROM versions WHERE path = ?').get('pending').digest, /^hmac-sha256:v1:/);
});

test('legacy migration progresses past inaccessible items and revisits them', async () => {
  const f = fixture();
  const payload = {password:'old'};
  const legacy = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(payload)))).toString('hex');
  for (let index = 0; index < 101; index++) {
    const path = `key-${String(index).padStart(3, '0')}`;
    const id = `item-${index}`;
    f.db.prepare('INSERT INTO paths(path,current_version) VALUES (?,1)').run(path);
    f.db.prepare('INSERT INTO versions VALUES (?,?,?,?,?,NULL)').run(path,1,id,legacy,new Date().toISOString());
    if (index !== 0) f.items.set(id, payload);
  }
  await f.vault.alarm();
  await f.vault.alarm();
  assert.match(f.db.prepare('SELECT digest FROM versions WHERE path = ?').get('key-100').digest, /^hmac-sha256:v1:/);
  assert.equal(f.db.prepare('SELECT digest FROM versions WHERE path = ?').get('key-000').digest, legacy);
  f.items.set('item-0', payload);
  await f.vault.alarm();
  await f.vault.alarm();
  assert.match(f.db.prepare('SELECT digest FROM versions WHERE path = ?').get('key-000').digest, /^hmac-sha256:v1:/);
});
