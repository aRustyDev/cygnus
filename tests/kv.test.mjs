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
const source = (await readFile(new URL('../services/kv/src/index.ts', import.meta.url), 'utf8')).replace("'../../shared/integrity'", JSON.stringify(integrityUrl)).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'", JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts', import.meta.url).href));
const js = ts.transpileModule(source.replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.TestDurableObject; const WorkerEntrypoint = globalThis.TestWorkerEntrypoint;'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { Vault, default: KV, RotationKV, IssuerKV, AuditKV, VaultRecovery, VaultMigrationSource } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const issuerSource = (await readFile(new URL('../services/issuer/src/index.ts', import.meta.url), 'utf8')).replace("'../../shared/integrity'", JSON.stringify(integrityUrl));
const issuerJs = ts.transpileModule(issuerSource.replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.TestWorkerEntrypoint;'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { default: Issuer } = await import(`data:text/javascript;base64,${Buffer.from(issuerJs).toString('base64')}`);
const { signSecret } = await import(integrityUrl);

test('KV entrypoints do not expose their underlying vault capability', () => {
  for (const Entrypoint of [KV, RotationKV, IssuerKV, AuditKV, VaultRecovery]) {
    const worker = new Entrypoint({}, { VAULT: { getByName: () => ({}) } });
    assert.equal(worker.vault, undefined);
    assert.equal(Object.getOwnPropertyDescriptor(Entrypoint.prototype, 'vault'), undefined);
  }
});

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
    async getCurrentBookmark() { return 'current-bookmark'; },
    async getBookmarkForTime(timestamp) { return `bookmark-${timestamp}`; },
  };
  const context = { storage, blockConcurrencyWhile(callback) { return callback(); } };
  const items = new Map();
  let attempts = 0;
  const adapter = {
    async ensureReady() {},
    async stageVersion({ operationId, data }) { attempts++; items.set(operationId, structuredClone(data)); return { itemId: operationId }; },
    async findStagedVersion({ operationId }) { return items.has(operationId) ? { itemId: operationId } : null; },
    async readVersion({ itemId }) { return { data: structuredClone(items.get(itemId)) }; },
  };
  const INTEGRITY_KEY = Buffer.alloc(32, 7).toString('base64');
  const tombstones = new Map();
  const operations = { status: async () => ({ maintenance: false }), begin: async ({ id }) => ({ id, epoch: 1 }), finish: async () => {}, preparePublication: async () => {}, completePublication: async () => {}, publicationRecord: async () => ({}), publicationHighWater: async () => 0,
    deletionStatus: async ({ path, version }) => tombstones.get(`${path}:${version}`) ?? null,
    deletionStatuses: async ({ path, versions }) => versions.map(version => tombstones.get(`${path}:${version}`)).filter(Boolean),
    prepareDeletion: async input => { tombstones.set(`${input.path}:${input.version}`, input); }, completeDeletion: async () => {} };
  const vault = new Vault(context, { ADAPTER: adapter, INTEGRITY_KEY, OPERATIONS: operations, RECOVERY_OPERATIONS: operations });
  const worker = new KV({}, { VAULT: { getByName: () => vault }, ADAPTER: adapter, INTEGRITY_KEY, OPERATIONS: operations });
  const rotation = new RotationKV({}, { VAULT: { getByName: () => vault }, ADAPTER: adapter, INTEGRITY_KEY });
  const receipts = new IssuerKV({}, { VAULT: { getByName: () => vault }, ADAPTER: adapter, INTEGRITY_KEY });
  return { worker, vault, rotation, receipts, adapter, items, db, operations, tombstones, INTEGRITY_KEY, get alarmAt() { return alarmAt; }, get attempts() { return attempts; } };
}

test('vault reconciliation alarm stays fenced for its complete lifetime and retries during maintenance', async () => {
  const f = fixture();
  await f.vault.reserve({ path: 'key', operationId: 'pending', digest: 'pending', kind: 'write' });
  const alarmBefore = f.alarmAt;
  f.operations.begin = async () => { throw new Error('maintenance'); };
  await assert.rejects(f.vault.alarm(), /admission unavailable/);
  assert.equal(f.vault.pending({ path: 'key' }).operation_id, 'pending');
  assert.equal(f.alarmAt, alarmBefore);

  let release;
  const waiting = new Promise(resolve => { release = resolve; });
  let finished = false;
  let alarmId;
  f.operations.begin = async ({ id, kind }) => { if (kind === 'vault-alarm') alarmId = id; return { id, epoch: 1 }; };
  f.operations.finish = async ({ id }) => { if (id === alarmId) finished = true; };
  await f.vault.beginStage({ path: 'key', operationId: 'pending' });
  f.adapter.findStagedVersion = async () => { await waiting; return null; };
  const run = f.vault.alarm();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(finished, false);
  release();
  await run;
  assert.equal(finished, true);
  assert.equal(f.vault.pending({ path: 'key' }).operation_id, 'pending');
});

test('bridge cutover snapshot preserves item versions and rejects unresolved or managed state', async () => {
  const f = fixture();
  await f.worker.write({path:'migrate/key',data:{value:'one'},requestId:'operation-one'});
  assert.throws(() => f.vault.bridgeCutoverSnapshot(), /unresolved work/); // audit outbox must drain first
  f.db.prepare('DELETE FROM audit_outbox').run();
  f.db.prepare('DELETE FROM publication_outbox').run();
  const snapshot = f.vault.bridgeCutoverSnapshot();
  assert.equal(snapshot.length,1);
  assert.equal(snapshot[0].path,'migrate/key');
  assert.equal(snapshot[0].currentVersion,1);
  assert.equal(snapshot[0].versions[0].operationId,'operation-one');
  assert.equal(snapshot[0].versions[0].itemId,'operation-one');
  f.db.prepare('UPDATE paths SET managed = 1').run();
  assert.throws(() => f.vault.bridgeCutoverSnapshot(), /unsupported/);
});

test('bridge cutover verifies each original item through its bound adapter', async () => {
  const f = fixture();
  await f.worker.write({path:'migrate/key',data:{value:'one'},requestId:'operation-one'});
  f.db.prepare('DELETE FROM audit_outbox').run();
  f.db.prepare('DELETE FROM publication_outbox').run();
  f.operations.authorizeBridgeCutover = async () => {};
  const recovery = new VaultRecovery({}, { VAULT:{getByName:() => f.vault}, ADAPTER:f.adapter,
    INTEGRITY_KEY:f.INTEGRITY_KEY, RECOVERY_OPERATIONS:f.operations });
  const result = await recovery.captureBridgeCutover({id:'cutover'});
  assert.equal(result[0].versions[0].version,1);
  f.items.set('operation-one',{value:'altered'});
  await assert.rejects(recovery.captureBridgeCutover({id:'cutover'}), /integrity/);
});

test('retirement readiness observes local pending work and quarantine on the target path', () => {
  const f = fixture();
  const recovery = new VaultRecovery({}, { VAULT: { getByName: () => f.vault } });
  assert.equal(recovery.retirementTargetClear({ path: 'target' }), true);
  const rows = [
    ['pending', "INSERT INTO pending VALUES ('target',1,'op',NULL,'rotation','now')"],
    ['publication_outbox', "INSERT INTO publication_outbox VALUES ('op','target',1,'item','digest')"],
    ['deletion_outbox', "INSERT INTO deletion_outbox(operation_id,path,version,deleted_at) VALUES ('op','target',1,'now')"],
    ['quarantined_paths', "INSERT INTO quarantined_paths VALUES ('target','job')"],
  ];
  for (const [table, statement] of rows) {
    f.db.exec(statement);
    assert.equal(recovery.retirementTargetClear({ path: 'target' }), false, table);
    assert.equal(recovery.retirementTargetClear({ path: 'different' }), true, table);
    f.db.exec(`DELETE FROM ${table}`);
  }
  assert.throws(() => recovery.retirementTargetClear({ path: '' }), /invalid recovery path/);
});

test('a delayed Durable Object mutation cannot commit after maintenance starts', async () => {
  const f = fixture();
  await f.vault.reserve({ path: 'key', operationId: 'pending', digest: 'pending', kind: 'write' });
  f.operations.begin = async () => { throw new Error('maintenance'); };
  await assert.rejects(f.vault.commit({ path: 'key', operationId: 'pending', itemId: 'item', digest: 'tag', pendingDigest: 'pending' }), /maintenance/);
  assert.equal(f.vault.pending({ path: 'key' }).operation_id, 'pending');
  assert.throws(() => f.vault.get({ path: 'key' }), /not_found/);
});

test('an uncertain 1Password create keeps its own admission outstanding', async () => {
  const f = fixture();
  const active = new Set();
  f.operations.begin = async ({ id }) => { active.add(id); return { id, epoch: 1 }; };
  f.operations.finish = async ({ id }) => { active.delete(id); };
  f.adapter.stageVersion = async () => { throw new Error('create response lost'); };
  await assert.rejects(f.worker.write({ path: 'key', data: { secret: 'value' }, requestId: 'job-1' }), /create response lost/);
  assert.deepEqual([...active], ['1password-stage:job-1']);
  assert.equal(f.vault.pending({ path: 'key' }).operation_id, 'job-1');
});

test('a confirmed 1Password create releases its stage admission', async () => {
  const f = fixture();
  const active = new Set();
  f.operations.begin = async ({ id }) => { active.add(id); return { id, epoch: 1 }; };
  f.operations.finish = async ({ id }) => { active.delete(id); };
  await f.worker.write({ path: 'key', data: { secret: 'value' }, requestId: 'job-2' });
  assert.equal(active.size, 0);
});

test('publication failures leave a retryable reservation or committed version', async () => {
  const f = fixture();
  const input = { path: 'key', data: { secret: 'value' }, requestId: 'publication' };
  f.operations.preparePublication = async () => { throw new Error('prepare unavailable'); };
  await assert.rejects(f.worker.write(input), /prepare unavailable/);
  assert.throws(() => f.vault.get({ path: 'key' }), /not_found/);
  assert.equal(f.vault.pending({ path: 'key' }).operation_id, input.requestId);
  f.operations.preparePublication = async () => {};
  f.operations.completePublication = async () => { throw new Error('completion unavailable'); };
  await assert.rejects(f.worker.write(input), /completion unavailable/);
  assert.equal(f.vault.get({ path: 'key' }).version, 1);
  assert.equal(f.attempts, 1);
  let completionCalls = 0;
  f.operations.completePublication = async () => { completionCalls++; };
  assert.equal((await f.worker.write(input)).version, 1);
  assert.equal(completionCalls, 1);
  assert.equal(f.attempts, 1);
});

test('publication outbox retries a committed version without the original request id', async () => {
  const f = fixture();
  let failCompletion = true;
  const archived = [];
  f.operations.completePublication = async input => {
    if (failCompletion) throw new Error('archive unavailable');
    archived.push(input.operationId);
  };
  await assert.rejects(f.worker.write({ path: 'key', data: { secret: 'first' }, requestId: 'first' }), /archive unavailable/);
  assert.equal(f.vault.get({ path: 'key' }).version, 1);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS count FROM publication_outbox').get().count, 1);
  failCompletion = false;
  await f.vault.alarm();
  assert.deepEqual(archived, ['first']);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS count FROM publication_outbox').get().count, 0);
  assert.equal((await f.worker.write({ path: 'key', data: { secret: 'second' }, requestId: 'new', cas: 1 })).version, 2);
});

test('quarantining a path blocks a late publication already awaiting the ledger', async () => {
  const f = fixture();
  let ready, release;
  const started = new Promise(resolve => { ready = resolve; });
  const blocked = new Promise(resolve => { release = resolve; });
  f.operations.preparePublication = async () => { ready(); await blocked; };
  const write = f.worker.write({ path: 'key', data: { secret: 'value' }, requestId: 'late' });
  await started;
  await f.vault.quarantineRotation({ path: 'key', jobId: 'job', requestId: 'quarantine' });
  release();
  await assert.rejects(write, /quarantined/);
  await assert.rejects(f.worker.read({ path: 'key' }), /quarantined/);
  await assert.rejects(f.worker.write({ path: 'key', data: { secret: 'next' }, requestId: 'new' }), /quarantined/);
});

test('maintenance quarantine reapplication is idempotent and retains uncertain admissions', async () => {
  const f = fixture();
  const open = new Set();
  f.operations.beginQuarantineReapply = async ({ id }) => { open.add(id); return { id, epoch: 3 }; };
  f.operations.authorizeQuarantineReapply = async ({ epoch, path }) => { if (epoch !== 3 || path !== 'key') throw Error('not authorized'); };
  f.operations.finish = async ({ id }) => { open.delete(id); };
  const recovery = new VaultRecovery({}, { VAULT: { getByName: () => f.vault }, OPERATIONS: f.operations, RECOVERY_OPERATIONS: f.operations });
  await recovery.reapplyQuarantine({ path: 'key', jobId: 'job', requestId: 'first' });
  await recovery.reapplyQuarantine({ path: 'key', jobId: 'job', requestId: 'second' });
  assert.equal(f.db.prepare('SELECT COUNT(*) AS count FROM quarantined_paths').get().count, 1);
  assert.equal(open.size, 0);
  await assert.rejects(recovery.reapplyQuarantine({ path: 'other', jobId: 'job', requestId: 'bad' }), /not authorized/);
  assert.equal(open.size, 1);
});

test('restored version below independent high-water fails before staging or issuer reservation', async () => {
  const f = fixture();
  f.operations.publicationHighWater = async () => 4;
  f.operations.publicationRecord = async () => null;
  await assert.rejects(f.worker.write({ path: 'key', data: { secret: 'value' }, requestId: 'write' }), /high-water/);
  assert.equal(f.attempts, 0);
  await f.vault.markManaged({ path: 'managed', requestId: 'manage' });
  await assert.rejects(f.rotation.reserveRotation({ path: 'managed', jobId: 'job' }), /high-water/);
  assert.equal(f.vault.pending({ path: 'managed' }), null);
});

test('replay of a pre-ledger version remains compatible with later versions', async () => {
  const f = fixture();
  const first = { path: 'key', data: { secret: 'first' }, requestId: 'legacy' };
  await f.worker.write(first);
  await f.worker.write({ path: 'key', data: { secret: 'second' }, requestId: 'current' });
  f.operations.publicationRecord = async () => null;
  f.operations.preparePublication = async () => { throw new Error('must not bootstrap on replay'); };
  assert.equal((await f.worker.write(first)).version, 1);
});

test('recovery entrypoint exposes read-only bookmarks and validates time', async () => {
  const { vault } = fixture();
  assert.equal(await vault.currentBookmark(), 'current-bookmark');
  assert.equal(await vault.bookmarkForTime({ timestamp: 1234 }), 'bookmark-1234');
  await assert.rejects(vault.bookmarkForTime({ timestamp: -1 }), /invalid bookmark time/);
  await assert.rejects(vault.bookmarkForTime({ timestamp: NaN }), /invalid bookmark time/);
});

test('vault restore records a baseline before scheduling and aborts even if exact undo archival fails', async () => {
  const f = fixture();
  const events = [];
  f.operations.consumeRestore = async () => { events.push('consume'); return { bookmark: 'aaa-target' }; };
  f.operations.recordRestoreBaseline = async ({ bookmark }) => { events.push(`baseline:${bookmark}`); };
  f.operations.recordRestoreUndo = async () => { events.push('undo'); throw Error('archive unavailable'); };
  f.vault.ctx.storage.onNextSessionRestoreBookmark = async bookmark => { events.push(`schedule:${bookmark}`); return 'exact-undo'; };
  f.vault.ctx.abort = () => { events.push('abort'); };
  f.vault.ctx.storage.sync = async () => { events.push('sync'); };
  await assert.rejects(f.vault.applyRestore({ id: 'preview' }), /archive unavailable/);
  assert.deepEqual(events, ['consume', 'sync', 'baseline:current-bookmark', 'schedule:aaa-target', 'undo', 'abort']);

  events.length = 0;
  f.vault.ctx.storage.sql.exec('DELETE FROM cygnus_restore_markers');
  f.operations.recordRestoreBaseline = async () => { events.push('baseline-failed'); throw Error('baseline unavailable'); };
  await assert.rejects(f.vault.applyRestore({ id: 'preview' }), /baseline unavailable/);
  assert.deepEqual(events, ['consume', 'sync', 'baseline-failed']);
});

test('recovery inventory pages metadata and detects altered active item contents', async () => {
  const f = fixture();
  const recovery = new VaultRecovery({}, { VAULT: { getByName: () => f.vault }, ADAPTER: f.adapter, INTEGRITY_KEY: f.INTEGRITY_KEY, OPERATIONS: f.operations, RECOVERY_OPERATIONS: f.operations });
  await f.worker.write({ path: 'alpha', data: { secret: 'first' }, requestId: 'request-1' });
  await f.worker.write({ path: 'alpha', data: { secret: 'second' }, requestId: 'request-2' });
  await f.worker.write({ path: 'beta', data: { secret: 'third' }, requestId: 'request-3' });
  const page = await recovery.paths({ limit: 1 });
  assert.equal(page[0].path, 'alpha');
  assert.equal((await recovery.paths({ after: 'alpha', limit: 1 }))[0].path, 'beta');
  assert.equal((await recovery.inspect({ path: 'alpha' })).currentVersion, 2);
  assert.equal((await recovery.versions({ path: 'alpha', afterVersion: 1, limit: 1 }))[0].version, 2);
  const active = await recovery.verifyActive({ path: 'alpha' });
  assert.equal(active.version, 2);
  assert.match(active.digest, /^hmac-sha256:v2:[0-9a-f]{64}$/);
  f.items.set(active.itemId, { secret: 'modified' });
  await assert.rejects(recovery.verifyActive({ path: 'alpha' }), /integrity/);
  assert.throws(() => recovery.paths({ limit: 101 }), /invalid recovery page/);
});

test('bootstrap capture authenticates every historical and deleted item without returning credential payloads', async () => {
  const f = fixture();
  f.operations.authorizeBootstrap = async () => {};
  await f.worker.write({ path: 'key', data: { secret: 'first-value' }, requestId: 'write-1' });
  await f.worker.write({ path: 'key', data: { secret: 'second-value' }, requestId: 'write-2' });
  await f.worker.delete({ path: 'key', requestId: 'delete' });
  const recovery = new VaultRecovery({}, { VAULT: { getByName: () => f.vault }, ADAPTER: f.adapter, INTEGRITY_KEY: f.INTEGRITY_KEY, OPERATIONS: f.operations, RECOVERY_OPERATIONS: f.operations });
  const snapshot = await recovery.captureBootstrap({ id: 'session', path: 'key' });
  assert.equal(snapshot.versions.length, 2);
  assert.ok(snapshot.versions[1].deletedAt);
  assert.doesNotMatch(JSON.stringify(snapshot), /first-value|second-value/);
  const originalRead = f.adapter.readVersion;
  f.adapter.readVersion = async input => {
    const result = await originalRead(input);
    f.db.prepare('UPDATE paths SET managed = 1 WHERE path = ?').run('key');
    return result;
  };
  await assert.rejects(recovery.captureBootstrap({ id: 'session', path: 'key' }), /snapshot changed/);
  f.db.prepare('UPDATE paths SET managed = 0 WHERE path = ?').run('key');
  f.adapter.readVersion = originalRead;
  const oldDigest = f.db.prepare('SELECT digest FROM operations WHERE operation_id = ?').get('write-1').digest;
  f.db.prepare('UPDATE operations SET digest = ? WHERE operation_id = ?').run('changed', 'write-1');
  await assert.rejects(recovery.captureBootstrap({ id: 'session', path: 'key' }), /incomplete version metadata/);
  f.db.prepare('UPDATE operations SET digest = ? WHERE operation_id = ?').run(oldDigest, 'write-1');
  f.items.set('write-2', { secret: 'changed' });
  await assert.rejects(recovery.captureBootstrap({ id: 'session', path: 'key' }), /integrity/);
  f.operations.authorizeBootstrap = async () => { throw Error('bootstrap unavailable'); };
  await assert.rejects(recovery.captureBootstrap({ id: 'session', path: 'key' }), /bootstrap unavailable/);
});

test('rotation receipt authenticates staged data through verification, promotion and lost acknowledgement recovery', async () => {
  const f = fixture();
  const issuer = new Issuer({}, { ADAPTER:f.adapter, RECEIPTS:f.receipts, INTEGRITY_KEY:f.INTEGRITY_KEY, CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example', OPERATIONS: { async publicationHighWater() { return 0; }, async begin({id}) { return {id, epoch:1}; }, async claimIssue() { return true; }, async assertEpoch() {}, async recordReceipt() {}, async completeIssue() {} } });
  const input = { path:'managed', jobId:'job', version:1, accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300 };
  await f.rotation.markManaged({path:input.path});
  await f.rotation.reserveRotation({path:input.path,jobId:input.jobId});
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => String(url).startsWith('https://api.cloudflare.com/')
    ? Response.json({success:true,result:options.method === 'GET' ? {enabled:true,expires_at:new Date(Date.now()+7200000).toISOString()} : {client_id:'original',client_secret:'original-secret'}})
    : options.headers?.['CF-Access-Client-Secret'] === 'original-secret' ? new Response('ok') : new Response(null,{status:403});
  const stage = f.adapter.stageVersion;
  try {
    f.adapter.stageVersion = async input => { await stage(input); throw Error('acknowledgement lost'); };
    await assert.rejects(issuer.issue(input), /acknowledgement lost/);
    assert.ok(await f.receipts.getReceipt(input));
    const item = await f.adapter.findStagedVersion({operationId:input.jobId});
    const verified = await issuer.verify(input,item.itemId);
    f.items.set(item.itemId,{client_id:'replacement',client_secret:'replacement-secret'});
    await assert.rejects(issuer.verify(input,item.itemId), /staged credential differs/);
    await assert.rejects(f.rotation.promoteRotation({path:input.path,jobId:input.jobId,itemId:item.itemId,digest:verified.digest}), /integrity/);
    const substitutedDigest=await signSecret(f.INTEGRITY_KEY,input.path,f.items.get(item.itemId),input.version,item.itemId);
    await assert.rejects(f.rotation.promoteRotation({path:input.path,jobId:input.jobId,itemId:item.itemId,digest:substitutedDigest}), /rotation receipt missing or content differs/);
    f.items.set(item.itemId,{client_id:'original',client_secret:'original-secret'});
    await f.rotation.promoteRotation({path:input.path,jobId:input.jobId,itemId:item.itemId,digest:verified.digest});
    await f.rotation.promoteRotation({path:input.path,jobId:input.jobId,itemId:item.itemId,digest:verified.digest});
    assert.equal((await f.worker.read({path:input.path})).data.client_id,'original');
  } finally { globalThis.fetch = originalFetch; }
});

test('rotation without a trusted issuer receipt cannot verify or promote a staged item', async () => {
  const f = fixture();
  const input={path:'managed',jobId:'unknown',version:1,probeUrl:'https://probe.example/'};
  await f.rotation.markManaged({path:input.path});
  await f.rotation.reserveRotation({path:input.path,jobId:input.jobId});
  const data={client_id:'other',client_secret:'other-secret'}; f.items.set(input.jobId,data);
  const issuer=new Issuer({}, {ADAPTER:f.adapter,RECEIPTS:f.receipts,INTEGRITY_KEY:f.INTEGRITY_KEY,ALLOWED_PROBE_HOSTS:'probe.example'});
  await assert.rejects(issuer.verify(input,input.jobId), /receipt missing/);
  const digest=await signSecret(f.INTEGRITY_KEY,input.path,data,input.version,input.jobId);
  await assert.rejects(f.rotation.promoteRotation({path:input.path,jobId:input.jobId,itemId:input.jobId,digest}), /receipt missing/);
});

test('issuer receipt belongs to one live rotation reservation and cannot be replaced', async () => {
  const f=fixture();
  await f.rotation.markManaged({path:'managed'});
  await f.rotation.reserveRotation({path:'managed',jobId:'job'});
  const digest='hmac-sha256:v2:'+'a'.repeat(64);
  const input={path:'managed',jobId:'job',version:1,digest};
  await f.receipts.recordReceipt(input);
  await f.receipts.recordReceipt(input);
  await assert.rejects(f.receipts.recordReceipt({...input,digest:'hmac-sha256:v2:'+'b'.repeat(64)}), /receipt differs/);
  await assert.rejects(f.receipts.recordReceipt({...input,version:2}), /reservation not found/);
  await assert.rejects(f.receipts.recordReceipt({...input,jobId:'other'}), /reservation not found/);
  assert.equal(await f.receipts.getReceipt(input),digest);
});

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

test('independent tombstone prevents a restored deleted version from becoming readable', async () => {
  const f = fixture();
  await f.worker.write({ path: 'key', data: { secret: 'old' }, requestId: 'write-1' });
  await f.worker.write({ path: 'key', data: { secret: 'latest' }, requestId: 'write-2' });
  await f.worker.delete({ path: 'key', requestId: 'delete' });
  f.db.prepare('UPDATE versions SET deleted_at = NULL WHERE path = ? AND version = ?').run('key', 2);
  assert.equal((await f.worker.read({ path: 'key', version: 1 })).data.secret, 'old');
  await assert.rejects(f.worker.read({ path: 'key' }), /not_found/);
  await assert.rejects(f.worker.read({ path: 'key', version: 2 }), /not_found/);
  const recovery = new VaultRecovery({}, { VAULT: { getByName: () => f.vault }, ADAPTER: f.adapter, INTEGRITY_KEY: f.INTEGRITY_KEY, OPERATIONS: f.operations, RECOVERY_OPERATIONS: f.operations });
  const report = await recovery.inspect({ path: 'key' });
  assert.equal(report.tombstone.operationId, 'delete');
  const versions = await recovery.versions({ path: 'key', limit: 10 });
  assert.equal(versions[0].tombstone, null);
  assert.equal(versions[1].tombstone.operationId, 'delete');
  await assert.rejects(recovery.verifyActive({ path: 'key' }), /not_found/);
});

test('a lost deletion acknowledgement leaves a durable outbox that retries without the original caller', async () => {
  const f = fixture();
  await f.worker.write({ path: 'key', data: { secret: 'value' }, requestId: 'write' });
  let failed = false;
  f.operations.prepareDeletion = async input => {
    f.tombstones.set(`${input.path}:${input.version}`, input);
    if (!failed) { failed = true; throw Error('archive acknowledgement lost'); }
  };
  await assert.rejects(f.worker.delete({ path: 'key', requestId: 'delete' }), /acknowledgement lost/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS count FROM deletion_outbox').get().count, 1);
  await assert.rejects(f.worker.read({ path: 'key' }), /not_found/);
  await assert.rejects(f.worker.write({ path: 'key', data: { secret: 'next' }, requestId: 'next' }), /deletion is pending/);
  await f.vault.alarm();
  assert.equal(f.db.prepare('SELECT COUNT(*) AS count FROM deletion_outbox').get().count, 0);
  await assert.rejects(f.worker.read({ path: 'key' }), /not_found/);
  assert.equal((await f.worker.write({ path: 'key', data: { secret: 'next' }, requestId: 'next' })).version, 2);
});

test('concurrent delete retries converge on one durable tombstone', async () => {
  const f = fixture();
  await f.worker.write({ path: 'key', data: { secret: 'value' }, requestId: 'write' });
  let release;
  let started;
  let calls = 0;
  const gate = new Promise(resolve => { release = resolve; });
  const bothStarted = new Promise(resolve => { started = resolve; });
  f.operations.prepareDeletion = async input => {
    calls++;
    if (calls === 2) started();
    await gate;
    f.tombstones.set(`${input.path}:${input.version}`, input);
  };
  const first = f.worker.delete({ path: 'key', requestId: 'delete-1' });
  const second = f.worker.delete({ path: 'key', requestId: 'delete-2' });
  await bothStarted;
  release();
  await Promise.all([first, second]);
  assert.equal(f.tombstones.size, 1);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS count FROM deletion_outbox').get().count, 0);
  await assert.rejects(f.worker.read({ path: 'key' }), /not_found/);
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
  await vault.markManaged({ path: 'managed', requestId: 'manage' });
  await assert.rejects(worker.write({ path: 'managed', data: {}, requestId: 'writer' }), /managed credential/);
  const first = await vault.reserve({ path: 'managed', operationId: 'job', digest: null, kind: 'rotation' });
  assert.equal(first.version, 1);
  await assert.rejects(vault.cancelRotation({ path: 'managed', jobId: 'wrong' }), /another operation/);
  const receipt = 'hmac-sha256:v2:' + 'a'.repeat(64);
  await vault.recordRotationReceipt({ path: 'managed', jobId: 'job', version: 1, digest: receipt });
  await vault.commit({ path: 'managed', operationId: 'job', itemId: 'item', digest: 'hash', rotationReceipt: receipt });
  const replay = await vault.reserve({ path: 'managed', operationId: 'job', digest: null, kind: 'rotation' });
  assert.equal(replay.version, 1);
  assert.equal(vault.pending({ path: 'managed' }), null);
  await assert.rejects(vault.cancelRotation({ path: 'managed', jobId: 'job' }), /already committed/);
});

test('integrity tags are keyed, path-bound, and fail closed for missing or wrong keys', async () => {
  const f = fixture();
  await f.worker.write({ path: 'key', data: { password: '1234' }, requestId: 'first' });
  const row = f.db.prepare('SELECT digest FROM versions WHERE path = ?').get('key');
  assert.match(row.digest, /^hmac-sha256:v2:[0-9a-f]{64}$/);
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

test('legacy digest downgrade and substitution of earlier versions fail closed', async () => {
  const f = fixture();
  await f.worker.write({ path: 'key', data: { value: 'one' }, requestId: 'one' });
  const old = f.db.prepare('SELECT item_id,digest FROM versions WHERE path = ? AND version = 1').get('key');
  await f.worker.write({ path: 'key', data: { value: 'two' }, requestId: 'two' });
  const legacy = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({value:'one'})))).toString('hex');
  f.db.prepare('UPDATE versions SET item_id = ?, digest = ? WHERE path = ? AND version = 2').run('one', legacy, 'key');
  await assert.rejects(f.worker.read({ path:'key' }), /integrity/);
  f.db.prepare('UPDATE versions SET item_id = ?, digest = ? WHERE path = ? AND version = 2').run(old.item_id, old.digest, 'key');
  await assert.rejects(f.worker.read({ path:'key' }), /integrity/);
});

test('failed lookup before stage releases reservation, while ambiguous staging remains reserved', async () => {
  const f = fixture();
  const find = f.adapter.findStagedVersion;
  f.adapter.findStagedVersion = async () => { throw new Error('lookup unavailable'); };
  await assert.rejects(f.worker.write({ path:'key', data:{a:1}, requestId:'first' }), /lookup unavailable/);
  assert.equal(f.vault.pending({path:'key'}), null);
  f.adapter.findStagedVersion = find;
  assert.equal((await f.worker.write({ path:'key', data:{a:2}, requestId:'second' })).version, 1);

  const data = {a:3};
  await f.vault.reserve({path:'abandoned', operationId:'abandoned-op', digest:'pending', kind:'write'});
  assert.equal((await f.worker.write({path:'abandoned', data, requestId:'replacement'})).version, 1);
});

test('vault restore verification requires a durable scheduled marker to disappear', async () => {
  const f = fixture();
  let scheduled = false;
  let verified = 0;
  f.operations.consumeRestore = async () => ({ bookmark: 'a-target' });
  f.operations.recordRestoreBaseline = async () => {};
  f.operations.recordRestoreUndo = async () => { scheduled = true; };
  f.operations.authorizeRestoreVerification = async () => { if (!scheduled) throw Error('scheduling not confirmed'); };
  f.operations.recordRestoreVerified = async () => { verified++; };
  f.vault.ctx.storage.sync = async () => {};
  f.vault.ctx.storage.onNextSessionRestoreBookmark = async () => 'undo';
  f.vault.ctx.abort = () => {};
  const input = { id: 'marker', operator: 'admin:operator', requestId: 'verify' };
  await assert.rejects(f.vault.verifyRestore(input), /scheduling not confirmed/);
  await f.vault.applyRestore({ id: input.id });
  await assert.rejects(f.vault.verifyRestore(input), /has not crossed/);
  assert.equal(verified, 0);
  // Simulate the post-restart SQLite state after PITR crossed the marker.
  f.db.exec('DELETE FROM cygnus_restore_markers');
  await f.vault.verifyRestore(input);
  assert.equal(verified, 1);
});

test('vault refuses a target bookmark at or after the persisted marker', async () => {
  const f = fixture();
  let scheduled = false;
  f.operations.consumeRestore = async () => ({ bookmark: 'zzz-target' });
  f.vault.ctx.storage.sync = async () => {};
  f.vault.ctx.storage.onNextSessionRestoreBookmark = async () => { scheduled = true; return 'undo'; };
  await assert.rejects(f.vault.applyRestore({ id: 'marker' }), /does not precede marker/);
  assert.equal(scheduled, false);
});

test('vault cron rearms pending recovery after maintenance without postponing an earlier alarm', async () => {
  const f = fixture();
  await f.vault.reserve({ path: 'key', operationId: 'pending', digest: 'digest', kind: 'write' });
  await f.vault.ctx.storage.setAlarm(null);
  f.operations.begin = async () => { throw Error('maintenance'); };
  f.operations.status = async () => ({ maintenance: true });
  await assert.rejects(f.vault.ensureRecoveryAlarm(), /maintenance/);
  await f.worker.scheduled();
  assert.equal(f.alarmAt, null);
  f.operations.status = async () => ({ maintenance: false });
  f.operations.begin = async ({ id }) => ({ id, epoch: 1 });
  await f.worker.scheduled();
  assert.ok(f.alarmAt >= Date.now());
  const earlier = Date.now() + 10;
  await f.vault.ctx.storage.setAlarm(earlier);
  await f.worker.scheduled();
  assert.equal(f.alarmAt, earlier);
});

test('vault rearm detects publication and deletion outboxes and ignores an empty vault', async () => {
  const empty = fixture();
  await empty.worker.scheduled();
  assert.equal(empty.alarmAt, null);
  const publication = fixture();
  publication.db.prepare('INSERT INTO publication_outbox VALUES (?, ?, ?, ?, ?)').run('op', 'path', 1, 'item', 'digest');
  await publication.worker.scheduled();
  assert.ok(publication.alarmAt);
  const deletion = fixture();
  deletion.db.prepare('INSERT INTO deletion_outbox (operation_id, path, version, deleted_at) VALUES (?, ?, ?, ?)').run('op', 'path', 1, 'now');
  await deletion.worker.scheduled();
  assert.ok(deletion.alarmAt);
});

test('a rearm already admitted remains tracked until its alarm write finishes', async () => {
  const f = fixture();
  await f.vault.reserve({ path: 'key', operationId: 'pending', digest: 'digest', kind: 'write' });
  let release;
  let entered;
  const blocked = new Promise(resolve => { release = resolve; });
  const started = new Promise(resolve => { entered = resolve; });
  let active = 0;
  let paused = false;
  f.operations.begin = async ({ id }) => { if (paused) throw Error('maintenance'); active++; return { id, epoch: 1 }; };
  f.operations.finish = async () => { active--; };
  f.vault.ctx.storage.getAlarm = async () => { entered(); await blocked; return null; };
  const rearm = f.vault.ensureRecoveryAlarm();
  await started;
  paused = true;
  assert.equal(active, 1);
  release();
  await rearm;
  assert.equal(active, 0);
  assert.ok(f.alarmAt);
  await assert.rejects(f.vault.ensureRecoveryAlarm(), /maintenance/);
});

test('recovery path inventory retains a local quarantine even when its path was rolled back', () => {
  const f = fixture();
  f.db.prepare('INSERT INTO quarantined_paths (path, job_id) VALUES (?, ?)').run('orphan', 'job');
  assert.deepEqual(f.vault.recoveryPaths({ limit: 10 }).map(row => ({ ...row })), [{ path: 'orphan', current_version: null, managed: null }]);
  assert.equal(f.vault.recoveryQuarantine({ path: 'orphan' }), 'job');
});

test('fenced Vault migration captures every metadata table and checks committed and staged item integrity', async () => {
  const f=fixture();
  await f.worker.write({path:'migrate/key',data:{value:'one'},requestId:'migrated'});
  f.vault.env.MIGRATION_OPERATIONS={async sourceState(){return {epoch:2,bookmark:'ops-bookmark',end:1,maintenance:true,outstanding:1};}};
  const source=new VaultMigrationSource({}, {VAULT:{getByName:()=>f.vault},ADAPTER:f.adapter,INTEGRITY_KEY:f.INTEGRITY_KEY});
  const request={id:'lease',epoch:2,operationsBookmark:'ops-bookmark'};
  const inventory=await source.capture(request);
  const tables=Object.fromEntries(JSON.parse(inventory.snapshot)[1]);
  assert.equal(tables.paths.length,1);assert.equal(tables.versions.length,1);assert.ok(tables.audit_outbox.length);
  f.items.set('migrated',{value:'changed'});
  await assert.rejects(source.capture(request),/migration item mismatch/);
  f.items.set('migrated',{value:'one'});
  const pendingDigest=await signSecret(f.INTEGRITY_KEY,'pending',{value:'pending'},0,'pending-op');
  await f.vault.reserve({path:'pending',operationId:'pending-op',digest:pendingDigest,kind:'write'});
  f.items.set('pending-op',{value:'changed'});
  await assert.rejects(source.capture(request),/staged item mismatch/);
  f.items.set('pending-op',{value:'pending'});
  assert.equal(Object.fromEntries(JSON.parse((await source.capture(request)).snapshot)[1]).pending.length,1);
  f.vault.env.MIGRATION_OPERATIONS.sourceState=async()=>({epoch:3,bookmark:'changed',end:1,maintenance:true,outstanding:1});
  await assert.rejects(source.capture(request),/bookmark changed/);
});

test('migration capture checks committed receipt against item and leaves absent staged receipts unresolved', async () => {
  const f=fixture();
  await f.worker.write({path:'rotated',data:{value:'credential'},requestId:'job'});
  f.vault.env.MIGRATION_OPERATIONS={async sourceState(){return {epoch:2,bookmark:'ops-bookmark',end:1,maintenance:true,outstanding:1};}};
  const source=new VaultMigrationSource({}, {VAULT:{getByName:()=>f.vault},ADAPTER:f.adapter,INTEGRITY_KEY:f.INTEGRITY_KEY});
  const request={id:'lease',epoch:2,operationsBookmark:'ops-bookmark'};
  const receipt=await signSecret(f.INTEGRITY_KEY,'rotated',{value:'credential'},1,'rotation-receipt:job');
  f.db.prepare('INSERT INTO rotation_receipts VALUES (?,?,?,?)').run('job','rotated',1,receipt);
  await source.capture(request);
  const fake='hmac-sha256:v2:'+'a'.repeat(64);
  f.db.prepare('UPDATE rotation_receipts SET digest=? WHERE operation_id=?').run(fake,'job');
  await assert.rejects(source.capture(request),/rotation receipt mismatch/);
  f.db.prepare('DELETE FROM rotation_receipts').run();
  f.db.prepare("INSERT INTO paths VALUES ('pending-rotation',0,1)").run();
  f.db.prepare("INSERT INTO pending VALUES ('pending-rotation',1,'pending-job',NULL,'rotation','2026-01-01')").run();
  const future=await signSecret(f.INTEGRITY_KEY,'pending-rotation',{value:'credential'},1,'rotation-receipt:pending-job');
  f.db.prepare('INSERT INTO rotation_receipts VALUES (?,?,?,?)').run('pending-job','pending-rotation',1,future);
  await assert.rejects(source.capture(request),/receipt unresolved/);
  f.items.set('pending-job',{value:'credential'});
  await source.capture(request);
  f.items.set('pending-job',{value:'changed'});
  await assert.rejects(source.capture(request),/staged item mismatch/);
});

test('Vault migration capture rejects an extra plaintext column before producing an inventory',async()=>{
  const f=fixture();await f.worker.write({path:'schema-test',data:{value:'credential'},requestId:'operation'});
  f.vault.env.MIGRATION_OPERATIONS={async sourceState(){return {epoch:2,bookmark:'ops-bookmark',end:1,maintenance:true,outstanding:1};}};
  const source=new VaultMigrationSource({}, {VAULT:{getByName:()=>f.vault},ADAPTER:f.adapter,INTEGRITY_KEY:f.INTEGRITY_KEY});
  f.db.exec('ALTER TABLE versions ADD COLUMN exposed_secret TEXT');
  f.db.prepare('UPDATE versions SET exposed_secret=?').run('private-should-not-escape');
  await assert.rejects(source.capture({id:'lease',epoch:2,operationsBookmark:'ops-bookmark'}),error=>/schema differs/.test(String(error)) && !String(error).includes('private-should-not-escape'));
});


test('diagnostic rejects a source admission released during its final state observation',async()=>{
 const f=fixture(),objectId='1'.repeat(64);let listCount=0,active=true;
 f.vault.ctx.id={toString:()=>objectId};
 f.vault.ctx.storage.list=async()=>{if(++listCount===9)active=false;return new Map();};
 f.vault.env.V2_SOURCE_MANIFEST_KEY=Buffer.alloc(32,9).toString('base64');
 f.vault.env.MIGRATION_OPERATIONS={async sourceState(){if(!active)throw Error('source fence released');return {epoch:1,bookmark:'ops-bookmark',end:0,maintenance:true,outstanding:1};}};
 const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v1-migration-source.v1','vault',objectId])));
 const identity='sha256:'+Buffer.from(digest).toString('hex');
 await assert.rejects(f.vault.observeMigrationState({id:'lease',epoch:1,operationsBookmark:'ops-bookmark',expectedSourceIdentity:identity}),/source fence released/);
 assert.equal(listCount,9);
});
