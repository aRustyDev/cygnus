import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.OperationsBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/operations/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.OperationsBase, WorkerEntrypoint = globalThis.OperationsBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { OperationsState, OperationsRecovery, OperationsAdmin, OperationsMetrics, default: Operations } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture(db = new DatabaseSync(':memory:')) {
  const storage = {
    sql: { databaseSize: 32768, exec(query, ...params) {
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

test('retention metrics bound observations and do not remove token or admission history', () => {
  const state = fixture(), sql = state.ctx.storage.sql;
  assert.deepEqual(state.retentionMetrics(), { registryCountLowerBound: 0, registryCountCapped: false,
    tokenWritersLowerBound: 0, tokenWritersCapped: false, admissionsCountLowerBound: 0,
    admissionsCountCapped: false, admissionsOutstandingLowerBound: 0, admissionsOutstandingCapped: false, databaseBytes: 32768 });
  for (let i = 0; i < 1002; i++) sql.exec('INSERT INTO token_registry(id, generation) VALUES (?, ?)', `id-${i}`, i);
  state.begin({ id: 'open', kind: 'read' });
  state.begin({ id: 'done', kind: 'read' });
  state.finish({ id: 'done' });
  const result = state.retentionMetrics();
  assert.equal(result.registryCountLowerBound, 1001);
  assert.equal(result.registryCountCapped, true);
  assert.equal(result.admissionsCountLowerBound, 2);
  assert.equal(result.admissionsOutstandingLowerBound, 1);
  assert.equal(sql.exec('SELECT count(*) AS n FROM token_registry').one().n, 1002);
  assert.equal(state.status().outstanding, 1);
  state.pause();
  assert.equal(state.retentionMetrics().admissionsOutstandingLowerBound, 1);
  assert.equal(state.status().maintenance, true);
});

test('operations metrics entrypoint exposes only the aggregate snapshot', async () => {
  const state = fixture();
  const metrics = new OperationsMetrics({}, { OPERATIONS: { getByName(name) { assert.equal(name, 'control'); return state; } } });
  assert.deepEqual(await metrics.retentionMetrics(), state.retentionMetrics());
  assert.equal(metrics.begin, undefined);
  assert.equal(metrics.pause, undefined);
});

test('retirement target observation fails closed for independent pending or quarantined work', () => {
  const target = { path: 'replacement', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36) };
  const cases = [
    ["INSERT INTO issuer_attempts (job_id,path,account_id,token_id,admission_id,created_at,settled) VALUES ('issue','another',?,?,'a','2026-01-01',0)", target.accountId, target.serviceTokenId],
    ["INSERT INTO quarantined_targets (path,account_id,token_id,job_id) VALUES ('another',?,?,'job')", target.accountId, target.serviceTokenId],
    ["INSERT INTO vault_publications (operation_id,path,version,item_id,digest,completed) VALUES ('p',?,1,'i','d',0)", target.path],
    ["INSERT INTO vault_deletions (operation_id,path,version,deleted_at,completed) VALUES ('d',?,1,'2026-01-01',0)", target.path],
    ["INSERT INTO bootstrap_sessions (id,path,evidence,reason,operator,request_id,epoch,state) VALUES ('b',?,'e','r','o','q',1,'preparing')", target.path],
  ];
  for (const [query, ...values] of cases) {
    const state = fixture();
    assert.equal(state.retirementTargetClear(target), true);
    state.ctx.storage.sql.exec(query, ...values);
    assert.equal(state.retirementTargetClear(target), false);
  }
  const state = fixture();
  state.pause();
  assert.equal(state.retirementTargetClear(target), false);
  assert.throws(() => state.retirementTargetClear({ ...target, accountId: 'invalid' }), /invalid/);
});

test('maintenance blocks new admissions and cannot resume while admitted work remains', () => {
  const state = fixture();
  assert.throws(() => state.begin({ id: 'forged', kind: 'scheduler-history-recovery' }), /reserved/);
  assert.throws(() => state.begin({ id: 'forged', kind: 'quarantine-reapply:vault:job' }), /reserved/);
  assert.throws(() => state.begin({ id: 'forged', kind: 'QUARANTINE-REAPPLY:vault:job' }), /reserved/);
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

test('retirement atomically freezes the exact unresolved admissions and prevents resume or restore', async () => {
  const state = fixture();
  for (let i = 0; i < 13; i++) state.begin({ id: `gateway-${i}`, kind: 'gateway' });
  const expectedAdmissionIds = Array.from({ length: 13 }, (_, i) => `gateway-${i}`);
  const input = { id: crypto.randomUUID(), expectedAdmissionIds, reason: 'retire isolated staging', operator: 'admin:operator', requestId: 'request', confirm: true };
  await assert.rejects(state.retire({ ...input, expectedAdmissionIds: expectedAdmissionIds.slice(1) }), /admissions changed/);
  assert.equal(state.status().maintenance, false);
  const retired = await state.retire(input);
  assert.equal(retired.state, 'archived');
  assert.equal(retired.preserved, 13);
  assert.equal(retired.outstanding, 13);
  const archive = await state.env.OPERATIONS_ARCHIVE.get(`retirements/${input.id}.json`);
  const record = JSON.parse(await archive.text());
  assert.equal(record.disposition, 'unresolved');
  assert.equal(record.resumeAuthorized, false);
  assert.deepEqual(record.admissions.map(row => row.id).sort(), [...expectedAdmissionIds].sort());
  assert.deepEqual(state.status(), { epoch: 2, maintenance: true, outstanding: 13 });
  assert.equal(state.outstandingAdmissions({ limit: 100 }).length, 13);
  assert.throws(() => state.finish({ id: expectedAdmissionIds[0] }), /preserved/);
  assert.throws(() => state.begin({ id: 'new', kind: 'gateway' }), /retired/);
  assert.throws(() => state.resume(), /retired/);
  assert.throws(() => state.beginSchedulerHistoryRecovery({ id: 'recovery' }), /retired/);
  assert.throws(() => state.beginQuarantineReapply({ id: 'recovery', target: 'vault', path: 'p', jobId: 'job' }), /retired/);
  await assert.rejects(state.createRestorePreview({ id: crypto.randomUUID(), target: 'vault', bookmark: 'b', undoBookmark: 'u', reason: 'x', operator: 'op', requestId: 'r' }), /retired/);
  assert.equal((await state.retire({ ...input, requestId: 'retry' })).state, 'archived');
  await assert.rejects(state.retire({ ...input, id: crypto.randomUUID() }), /already retired/);
});

test('pre-restore bridge cutover is a fenced, archived, one-time maintenance release', async () => {
  const state = fixture(), id = crypto.randomUUID();
  state.pause();
  const input = { id, operator:'admin:operator', requestId:'prepare', evidence:'all service bindings checked', attested:true,registryComplete:true,noOutOfBandRestore:true };
  assert.throws(() => state.beginBridgeCutover({...input,registryComplete:false}), /invalid/);
  assert.throws(() => state.beginBridgeCutover({...input,noOutOfBandRestore:false}), /invalid/);
  state.beginBridgeCutover(input);
  assert.throws(() => state.beginBridgeCutover({...input,operator:'admin:other'}), /differs/);
  assert.deepEqual(state.status(), {epoch:2, maintenance:true, outstanding:1});
  assert.throws(() => state.begin({id:'new',kind:'gateway'}), /maintenance/);
  assert.throws(() => state.finish({id}), /recovery entrypoint/);
  await assert.rejects(state.createRestorePreview({id:crypto.randomUUID(),target:'vault',bookmark:'a',undoBookmark:'b',reason:'x',operator:'op',requestId:'r'}), /drained/);
  const proof = JSON.stringify({epoch:2,vaultBookmark:'vault',schedulerBookmark:'scheduler',paths:[]});
  await assert.rejects(state.prepareBridgeCutover({id,proof,operator:'admin:other'}), /operator changed/);
  await state.prepareBridgeCutover({id,proof,operator:'admin:operator'});
  const prepared = JSON.parse(await (await state.env.OPERATIONS_ARCHIVE.get(`bridge-cutovers/${id}/prepared.json`)).text());
  assert.equal(prepared.operator,'admin:operator'); assert.equal(prepared.requestId,'prepare'); assert.equal(prepared.attested,true);
  assert.equal(prepared.registryComplete,true); assert.equal(prepared.noOutOfBandRestore,true);
  await assert.rejects(state.commitBridgeCutover({id,proof,operator:'op',requestId:'commit',attested:true,registryComplete:false,noOutOfBandRestore:true}), /invalid/);
  await assert.rejects(state.commitBridgeCutover({id,proof,operator:'admin:other',requestId:'commit',attested:true,registryComplete:true,noOutOfBandRestore:true}), /operator differs/);
  await assert.rejects(state.commitBridgeCutover({id,proof:JSON.stringify({changed:true}),operator:'admin:operator',requestId:'commit',attested:true,registryComplete:true,noOutOfBandRestore:true}), /proof or operator differs/);
  assert.equal(state.status().maintenance,true);
  await state.commitBridgeCutover({id,proof,operator:'admin:operator',requestId:'commit',attested:true,registryComplete:true,noOutOfBandRestore:true});
  assert.deepEqual(state.status(), {epoch:2,maintenance:false,outstanding:0});
  assert.equal(state.bridgeCutoverStatus({id}).state,'completed');
  assert.throws(() => state.authorizeBridgeCutover({id}), /unavailable/);
});

test('bridge cutover remains fenced after archive failure and retries lost acknowledgements', async () => {
  const state = fixture(), id = crypto.randomUUID();
  state.pause();
  state.beginBridgeCutover({id,operator:'op',requestId:'prepare',evidence:'bindings',attested:true,registryComplete:true,noOutOfBandRestore:true});
  const proof = JSON.stringify({epoch:2,paths:[]});
  await state.prepareBridgeCutover({id,proof,operator:'op'});
  const archive = state.env.OPERATIONS_ARCHIVE, put = archive.put;
  archive.put = async () => { throw Error('unavailable'); };
  await assert.rejects(state.commitBridgeCutover({id,proof,operator:'op',requestId:'first',attested:true,registryComplete:true,noOutOfBandRestore:true}), /unavailable/);
  assert.equal(state.bridgeCutoverStatus({id}).state,'committing');
  assert.equal(state.status().maintenance,true);
  await assert.rejects(state.commitBridgeCutover({id,proof,operator:'other',requestId:'retry',attested:true,registryComplete:true,noOutOfBandRestore:true}), /operator differs/);
  assert.equal(state.status().maintenance,true);
  assert.throws(() => state.cancelBridgeCutover({id}), /cannot be cancelled/);
  archive.put = async (...args) => { await put(...args); throw Error('lost acknowledgement'); };
  await state.commitBridgeCutover({id,proof,operator:'op',requestId:'retry',attested:true,registryComplete:true,noOutOfBandRestore:true});
  assert.equal(state.status().maintenance,false);
});

test('bridge cutover rejects restore history, outstanding work, and retired namespaces', async () => {
  const state = fixture(), id = crypto.randomUUID();
  state.begin({id:'work',kind:'gateway'});
  state.pause();
  const request = {id,operator:'op',requestId:'r',evidence:'bindings',attested:true,registryComplete:true,noOutOfBandRestore:true};
  assert.throws(() => state.beginBridgeCutover(request), /drained/);
  state.finish({id:'work'});
  await state.createRestorePreview({id:crypto.randomUUID(),target:'vault',bookmark:'a',undoBookmark:'b',reason:'x',operator:'op',requestId:'r'});
  assert.throws(() => state.beginBridgeCutover(request), /pre-restore/);
});

test('bridge cutover token inventory rejects pending writers and incomplete coverage', () => {
  const db = new DatabaseSync(':memory:');
  const state = fixture(db), id = crypto.randomUUID();
  state.pause();
  state.beginBridgeCutover({id,operator:'op',requestId:'prepare',evidence:'bindings',attested:true,registryComplete:true,noOutOfBandRestore:true});
  db.prepare('INSERT INTO token_registry VALUES (?, ?)').run('token',1);
  assert.deepEqual(state.bridgeCutoverTokens({id}).map(row => ({...row})),[{id:'token',generation:1}]);
  db.prepare('INSERT INTO token_writers VALUES (?, ?)').run('token','unknown');
  assert.throws(()=>state.bridgeCutoverTokens({id}),/writers remain/);
  db.exec('DELETE FROM token_writers');
  for(let i=0;i<8;i++) db.prepare('INSERT INTO token_registry VALUES (?, ?)').run(`token-${i}`,i+2);
  assert.throws(()=>state.bridgeCutoverTokens({id}),/exceeds cutover bound/);
});

test('retirement remains irreversible when archival fails, and can retry a lost acknowledgement', async () => {
  const state = fixture();
  const first = state.begin({ id: 'outstanding', kind: 'gateway' });
  const input = { id: crypto.randomUUID(), expectedAdmissionIds: [first.id], reason: 'test', operator: 'admin:operator', requestId: 'r', confirm: true };
  const archive = state.env.OPERATIONS_ARCHIVE;
  const put = archive.put;
  archive.put = async () => { throw Error('storage unavailable'); };
  await assert.rejects(state.retire(input), /storage unavailable/);
  assert.equal(state.retirementStatus().state, 'archive_pending');
  assert.equal(state.status().maintenance, true);
  assert.throws(() => state.finish(first), /preserved/);
  assert.throws(() => state.resume(), /retired/);
  archive.put = async (...args) => { await put(...args); throw Error('acknowledgement lost'); };
  assert.equal((await state.retire({ ...input, requestId: 'retry' })).state, 'archived');
  assert.equal(state.status().outstanding, 1);
});

test('retirement fences late work while the independent archive call is pending', async () => {
  const state = fixture();
  const first = state.begin({ id: 'late', kind: 'gateway' });
  let release, started;
  const pending = new Promise(resolve => { release = resolve; });
  const entered = new Promise(resolve => { started = resolve; });
  const put = state.env.OPERATIONS_ARCHIVE.put;
  state.env.OPERATIONS_ARCHIVE.put = async (...args) => { started(); await pending; return put(...args); };
  const retiring = state.retire({ id: crypto.randomUUID(), expectedAdmissionIds: [first.id], reason: 'test', operator: 'op', requestId: 'r', confirm: true });
  await entered;
  assert.equal(state.retirementStatus().state, 'archive_pending');
  assert.throws(() => state.finish(first), /preserved/);
  assert.throws(() => state.begin({ id: 'new', kind: 'gateway' }), /retired/);
  release();
  assert.equal((await retiring).state, 'archived');
  assert.equal(state.status().outstanding, 1);
});

test('retirement advances an already-paused epoch and preserves in-flight recovery admissions', async () => {
  const state = fixture();
  state.pause();
  const admitted = state.beginSchedulerHistoryRecovery({ id: 'recovery' });
  const result = await state.retire({ id: crypto.randomUUID(), expectedAdmissionIds: ['recovery'], reason: 'test', operator: 'op', requestId: 'r', confirm: true });
  assert.equal(result.epoch, admitted.epoch + 1);
  assert.throws(() => state.finishRecovery({ id: 'recovery' }), /preserved/);
  await assert.rejects(state.recordSchedulerHistoryRecovery({ ...admitted, revision: 1, snapshot: '{}' }), /unavailable/);
});

test('retirement blocks late issuer and manifest completion paths from clearing captured admissions', async () => {
  const issuer = fixture();
  const admitted = issuer.begin({ id: 'issuer:job', kind: 'issuer' });
  await issuer.claimIssue({ jobId: 'job', path: 'p', version: 1, accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), epoch: admitted.epoch, admissionId: admitted.id });
  await issuer.retire({ id: crypto.randomUUID(), expectedAdmissionIds: [admitted.id], reason: 'test', operator: 'op', requestId: 'r', confirm: true });
  assert.throws(() => issuer.completeIssue({ jobId: 'job', admissionId: admitted.id }), /retired/);
  assert.equal(issuer.status().outstanding, 1);
  assert.equal(issuer.recoveryPathState({ path: 'p' }).unresolvedIssuance, 1);

  const manifest = fixture();
  manifest.pause();
  const id = crypto.randomUUID();
  manifest.beginRecoveryManifest({ id, path: 'p', evidence: 'proof', operator: 'op', requestId: 'r', attested: true });
  await manifest.retire({ id: crypto.randomUUID(), expectedAdmissionIds: [id], reason: 'test', operator: 'op', requestId: 'r', confirm: true });
  assert.throws(() => manifest.cancelRecoveryManifest({ id }), /retired/);
  await assert.rejects(manifest.completeRecoveryManifest({ id, scheduler: { revision: 0, snapshot: '{}', pending: 0, rebased: false }, bookmark: 'b' }), /retired/);
  assert.equal(manifest.status().outstanding, 1);
});

test('retirement fails closed if an older Operations object lacks the retirement RPC', () => {
  let pauses = 0;
  const admin = new OperationsAdmin({}, { OPERATIONS: { getByName() { return { pause() { pauses++; } }; } } });
  assert.throws(() => admin.retire({ id: crypto.randomUUID(), expectedAdmissionIds: ['one'], reason: 'test', operator: 'op', requestId: 'r', confirm: true }), /retire/);
  assert.equal(pauses, 0);
});

test('an unresolved Workflow launch exclusively fences further launches for that job', () => {
  const state = fixture();
  const job = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const other = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const first = state.begin({ id: 'launch-1', kind: `rotation-workflow-launch:${job}` });
  assert.throws(() => state.begin({ id: 'launch-2', kind: `ROTATION-WORKFLOW-LAUNCH:${job.toUpperCase()}` }), /unresolved/);
  const independent = state.begin({ id: 'launch-other', kind: `rotation-workflow-launch:${other}` });
  state.finish(first);
  const retry = state.begin({ id: 'launch-3', kind: `rotation-workflow-launch:${job}` });
  assert.equal(retry.kind, `rotation-workflow-launch:${job}`);
  state.finish(independent);
  state.finish(retry);
  assert.throws(() => state.begin({ id: 'bad-launch', kind: 'rotation-workflow-launch:not-a-uuid' }), /invalid/);
});

test('typed launch acquisition reports busy without mutating and interoperates with legacy launches', () => {
  const state = fixture();
  const job = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const first = state.beginWorkflowLaunch({ id: 'legacy', jobId: job });
  assert.deepEqual(state.tryBeginWorkflowLaunch({ id: 'new', jobId: job.toUpperCase() }), { status: 'busy' });
  assert.deepEqual(state.outstandingAdmissions({ limit: 100 }).map(row => row.id), ['legacy']);
  state.finish(first);
  const next = state.tryBeginWorkflowLaunch({ id: 'new', jobId: job });
  assert.equal(next.status, 'admitted');
  assert.equal(next.admission.id, 'new');
  assert.throws(() => state.beginWorkflowLaunch({ id: 'legacy-2', jobId: job }), /unresolved/);
  state.finish(next.admission);
  state.pause();
  assert.throws(() => state.tryBeginWorkflowLaunch({ id: 'paused', jobId: job }), /maintenance/);
});

test('launch acquisition fails closed if a deferred Operations object lacks the new RPC', () => {
  let genericBegins = 0;
  const ordinary = new Operations({}, { OPERATIONS: { getByName() { return { begin() { genericBegins++; } }; } } });
  assert.throws(() => ordinary.beginWorkflowLaunch({ id: 'one', jobId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' }), /beginWorkflowLaunch/);
  assert.equal(genericBegins, 0);
});

test('maintenance capabilities are exposed only by the recovery service entrypoint', () => {
  const ordinary = new Operations({}, {});
  const recovery = new OperationsRecovery({}, {});
  for (const name of ['beginQuarantineReapply', 'authorizeQuarantineReapply', 'beginSchedulerHistoryRecovery', 'recordSchedulerHistoryRecovery', 'consumeRestore', 'recordRestoreUndo', 'authorizeBootstrap']) {
    assert.equal(ordinary[name], undefined);
    assert.equal(typeof recovery[name], 'function');
  }
});

test('source recovery manifest anchors the pre-restore roster and is unavailable across epoch changes', async () => {
  const state = fixture();
  const id = '11111111-1111-4111-8111-111111111111';
  const config = { path: 'access/old', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example/', consumers: [{ role: 'reader', subject: 'workload' }] };
  const job = { ...config, jobId: 'old-job', state: 'complete' };
  const snapshot = JSON.stringify({ schedules: [{ path: config.path, config: JSON.stringify(config) }], pendingSchedules: [], jobs: [{ id: job.jobId, path: config.path, state: job.state, job: JSON.stringify(job) }], adoption: [{ path: config.path, job_id: job.jobId, version: 2, consumers: JSON.stringify(config.consumers) }] });
  const scheduler = { revision: 1, snapshot, pending: 0, rebased: false };
  await state.recordSchedulerHistory({ revision: 1, snapshot });
  const publication = { operationId: job.jobId, path: config.path, version: 2, itemId: 'item', digest: 'digest' };
  await state.preparePublication(publication); await state.completePublication(publication);
  state.pause();
  assert.throws(() => state.beginRecoveryManifest({ id, path: config.path, evidence: 'reviewed', operator: 'admin:op', requestId: 'r', attested: false }), /invalid/);
  state.beginRecoveryManifest({ id, path: config.path, evidence: 'reviewed consumer inventory', operator: 'admin:op', requestId: 'r', attested: true });
  assert.throws(() => state.finish({ id }), /recovery admission/);
  await assert.rejects(state.completeRecoveryManifest({ id, scheduler: { ...scheduler, pending: 1 }, bookmark: 'bookmark' }), /anchored/);
  assert.equal(state.status().outstanding, 1);
  const manifest = await state.completeRecoveryManifest({ id, scheduler, bookmark: 'bookmark' });
  assert.deepEqual(manifest.consumers, config.consumers);
  assert.equal(manifest.oldJobId, 'old-job');
  assert.equal(manifest.oldVersion, 2);
  assert.equal(manifest.attested, true);
  assert.deepEqual(await state.recoveryManifest({ id }), manifest);
  const readArchive = state.env.OPERATIONS_ARCHIVE.get;
  state.env.OPERATIONS_ARCHIVE.get = async key => key.startsWith('recovery-manifests/') ? { text: async () => 'corrupted' } : readArchive(key);
  await assert.rejects(state.recoveryManifest({ id }), /archive differs/);
  state.env.OPERATIONS_ARCHIVE.get = readArchive;
  const restore = { id: '22222222-2222-4222-8222-222222222222', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'admin:op', requestId: 'r2' };
  await state.createRestorePreview(restore);
  await assert.rejects(state.recoveryManifest({ id }), /unavailable/);
  await state.cancelRestorePreview({ id: restore.id, operator: 'admin:op', requestId: 'r3' });
  assert.deepEqual(await state.recoveryManifest({ id }), manifest);
  state.resume();
  state.pause();
  await assert.rejects(state.recoveryManifest({ id }), /unavailable/);
});

test('manifest capture rejects removed old consumers and unresolved active jobs', async () => {
  for (const activeJob of [false, true]) {
    const state = fixture();
    const id = crypto.randomUUID();
    const config = { path: 'access/old', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example/', consumers: [{ role: 'reader', subject: 'current' }] };
    const snapshot = JSON.stringify({ schedules: [{ path: config.path, config: JSON.stringify(config) }], pendingSchedules: [], jobs: activeJob ? [{ path: config.path, state: 'issuing' }] : [], adoption: [{ path: config.path, job_id: 'old-job', version: 1, consumers: JSON.stringify([{ role: 'reader', subject: 'removed' }]) }] });
    await state.recordSchedulerHistory({ revision: 1, snapshot });
    state.pause();
    state.beginRecoveryManifest({ id, path: config.path, evidence: 'reviewed', operator: 'admin:op', requestId: 'r', attested: true });
    await assert.rejects(state.completeRecoveryManifest({ id, scheduler: { revision: 1, snapshot, pending: 0, rebased: false }, bookmark: 'bookmark' }), activeJob ? /active job/ : /rosters differ/);
    state.cancelRecoveryManifest({ id });
  }
});

test('manifest capture rejects a schedule retargeted after the previous job was adopted', async () => {
  const state = fixture();
  const id = crypto.randomUUID();
  const config = { path: 'access/old', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example/', consumers: [{ role: 'reader', subject: 'workload' }] };
  const oldJob = { ...config, serviceTokenId: 'c'.repeat(36), jobId: 'old-job', state: 'complete' };
  const snapshot = JSON.stringify({ schedules: [{ path: config.path, config: JSON.stringify(config) }], pendingSchedules: [], jobs: [{ id: oldJob.jobId, path: config.path, state: oldJob.state, job: JSON.stringify(oldJob) }], adoption: [{ path: config.path, job_id: oldJob.jobId, version: 1, consumers: JSON.stringify(config.consumers) }] });
  await state.recordSchedulerHistory({ revision: 1, snapshot });
  state.pause();
  state.beginRecoveryManifest({ id, path: config.path, evidence: 'reviewed', operator: 'admin:op', requestId: 'r', attested: true });
  await assert.rejects(state.completeRecoveryManifest({ id, scheduler: { revision: 1, snapshot, pending: 0, rebased: false }, bookmark: 'bookmark' }), /adopted source target differs/);
  state.cancelRecoveryManifest({ id });
});

test('manifest capture rejects a schedule without an adopted source credential', async () => {
  const state = fixture();
  const id = crypto.randomUUID();
  const config = { path: 'access/old', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example/', consumers: [{ role: 'reader', subject: 'workload' }] };
  const snapshot = JSON.stringify({ schedules: [{ path: config.path, config: JSON.stringify(config) }], pendingSchedules: [], jobs: [], adoption: [] });
  await state.recordSchedulerHistory({ revision: 1, snapshot });
  state.pause();
  state.beginRecoveryManifest({ id, path: config.path, evidence: 'reviewed', operator: 'admin:op', requestId: 'r', attested: true });
  await assert.rejects(state.completeRecoveryManifest({ id, scheduler: { revision: 1, snapshot, pending: 0, rebased: false }, bookmark: 'bookmark' }), /adoption invalid/);
  state.cancelRecoveryManifest({ id });
});

test('replacement evidence only accepts its fenced verification admission and is immutable', async () => {
  const state = fixture();
  const evidence = { manifestId: crypto.randomUUID(), replacementJobId: crypto.randomUUID(), version: 1, sourceEpoch: 2, schedulerBookmark: 'scheduler', vaultBookmark: 'vault', checkedAt: new Date().toISOString(), acknowledged: [{ role: 'reader', subject: 'workload' }] };
  const wrong = state.begin({ id: crypto.randomUUID(), kind: 'request' });
  await assert.rejects(state.recordReplacementEvidence({ ...wrong, evidence }), /verification admission/);
  state.finish(wrong);
  const admission = state.begin({ id: crypto.randomUUID(), kind: 'recovery-replacement-verification' });
  await state.recordReplacementEvidence({ ...admission, evidence });
  await state.recordReplacementEvidence({ ...admission, evidence });
  await assert.rejects(state.recordReplacementEvidence({ ...admission, evidence: { ...evidence, schedulerRevision: -1 } }), /invalid replacement scheduler revision/);
  await assert.rejects(state.recordReplacementEvidence({ ...admission, evidence: { ...evidence, version: 2 } }), /archive differs/);
  state.pause();
  await assert.rejects(state.recordReplacementEvidence({ ...admission, evidence }), /no longer valid/);
});

test('cancelled manifest capture cannot become exportable after a delayed archive write', async () => {
  const state = fixture();
  const id = '11111111-1111-4111-8111-111111111111';
  const config = { path: 'access/old', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example/', consumers: [{ role: 'reader', subject: 'workload' }] };
  const job = { ...config, jobId: 'old-job', state: 'complete' };
  const snapshot = JSON.stringify({ schedules: [{ path: config.path, config: JSON.stringify(config) }], pendingSchedules: [], jobs: [{ id: job.jobId, path: config.path, state: job.state, job: JSON.stringify(job) }], adoption: [{ path: config.path, job_id: job.jobId, version: 1, consumers: JSON.stringify(config.consumers) }] });
  await state.recordSchedulerHistory({ revision: 1, snapshot });
  const publication = { operationId: job.jobId, path: config.path, version: 1, itemId: 'item', digest: 'digest' };
  await state.preparePublication(publication); await state.completePublication(publication);
  state.pause();
  state.beginRecoveryManifest({ id, path: config.path, evidence: 'reviewed', operator: 'admin:op', requestId: 'r', attested: true });
  let release, entered;
  const blocked = new Promise(resolve => { release = resolve; });
  const started = new Promise(resolve => { entered = resolve; });
  const original = state.env.OPERATIONS_ARCHIVE.put;
  state.env.OPERATIONS_ARCHIVE.put = async (key, ...args) => { if (key.startsWith('recovery-manifests/')) { entered(); await blocked; } return original(key, ...args); };
  const capture = state.completeRecoveryManifest({ id, scheduler: { revision: 1, snapshot, pending: 0, rebased: false }, bookmark: 'bookmark' });
  await started;
  state.cancelRecoveryManifest({ id });
  release();
  await assert.rejects(capture, /unavailable/);
  await assert.rejects(state.recoveryManifest({ id }), /unavailable/);
  assert.equal(state.status().outstanding, 0);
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
  await state.recordRestoreBaseline({ id: input.id, target: 'vault', bookmark: 'zzz-baseline-undo' });
  await state.recordRestoreUndo({ id: input.id, target: 'vault', bookmark: 'exact-undo' });
  const status = state.restoreStatus({ id: input.id });
  assert.equal(status.undo_bookmark, 'zzz-baseline-undo');
  assert.equal(status.actual_undo_bookmark, 'exact-undo');
  assert.equal(status.state, 'undo_recorded');
  assert.equal(state.status().maintenance, true);
  const archived = await state.env.OPERATIONS_ARCHIVE.get(`restores/${input.id}/baseline.json`);
  assert.equal(JSON.parse(await archived.text()).bookmark, 'zzz-baseline-undo');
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

test('pre-restore bootstrap requires explicit attestation and imports verified publication and deletion evidence', async () => {
  const state = fixture();
  state.pause();
  const id = '33333333-3333-4333-8333-333333333333';
  state.beginBootstrap({ id, path: 'key', evidence: 'incident/123', reason: 'legacy baseline', operator: 'admin:first', requestId: 'preview-request' });
  const snapshot = { path: 'key', currentVersion: 2, managed: false, versions: [
    { operationId: 'write-1', version: 1, itemId: 'item-1', digest: `hmac-sha256:v2:${'a'.repeat(64)}`, createdAt: '2026-01-01T00:00:00.000Z', deletedAt: '2026-01-02T00:00:00.000Z' },
    { operationId: 'write-2', version: 2, itemId: 'item-2', digest: `hmac-sha256:v2:${'b'.repeat(64)}`, createdAt: '2026-01-03T00:00:00.000Z', deletedAt: null },
  ] };
  await state.saveBootstrapPreview({ id, snapshot });
  await assert.rejects(state.commitBootstrap({ id, snapshot, attested: false, operator: 'admin:second', requestId: 'commit-request' }), /attestation/);
  assert.equal(state.publicationHighWater({ path: 'key' }), 0);
  await state.commitBootstrap({ id, snapshot, attested: true, operator: 'admin:second', requestId: 'commit-request' });
  assert.equal(state.publicationHighWater({ path: 'key' }), 2);
  assert.equal(state.deletionStatus({ path: 'key', version: 1 }).deletedAt, snapshot.versions[0].deletedAt);
  assert.equal(state.deletionStatus({ path: 'key', version: 2 }), null);
  assert.equal(state.bootstrapStatus({ id }).state, 'committed');
  assert.equal(state.status().maintenance, true);
  const commit = JSON.parse(await (await state.env.OPERATIONS_ARCHIVE.get(`bootstraps/${id}/commit.json`)).text());
  assert.equal(commit.operator, 'admin:second');
  assert.equal(commit.requestId, 'commit-request');
  assert.equal(commit.evidence, 'incident/123');
});

test('bootstrap refuses ledger divergence, gaps, and any prior applied restore', async () => {
  const state = fixture();
  const publication = { operationId: 'newer', path: 'key', version: 2, itemId: 'item', digest: `hmac-sha256:v2:${'a'.repeat(64)}` };
  await state.preparePublication(publication);
  await state.completePublication(publication);
  state.pause();
  const id = '33333333-3333-4333-8333-333333333333';
  state.beginBootstrap({ id, path: 'key', evidence: 'incident/123', reason: 'baseline', operator: 'admin', requestId: 'request' });
  const snapshot = { path: 'key', currentVersion: 1, managed: false, versions: [
    { operationId: 'old', version: 1, itemId: 'old-item', digest: `hmac-sha256:v2:${'b'.repeat(64)}`, createdAt: '2026-01-01T00:00:00.000Z', deletedAt: null },
  ] };
  await assert.rejects(state.saveBootstrapPreview({ id, snapshot }), /publication history differs/);
  await assert.rejects(state.saveBootstrapPreview({ id, snapshot: { ...snapshot, currentVersion: 3, versions: [{ ...snapshot.versions[0], version: 3 }] } }), /gaps/);
  state.cancelBootstrap({ id });
  const restore = { id: '44444444-4444-4444-8444-444444444444', target: 'vault', bookmark: 'target', undoBookmark: 'undo', reason: 'drill', operator: 'admin', requestId: 'request' };
  await state.createRestorePreview(restore);
  assert.throws(() => state.beginBootstrap({ id, path: 'key', evidence: 'external', reason: 'baseline', operator: 'admin', requestId: 'request' }), /precede any restore/);
});

test('bootstrap commit retries archived intent after an outage without importing a partial baseline', async () => {
  const state = fixture();
  state.pause();
  const id = '33333333-3333-4333-8333-333333333333';
  state.beginBootstrap({ id, path: 'key', evidence: 'ticket/42', reason: 'baseline', operator: 'admin:preview', requestId: 'preview' });
  const snapshot = { path: 'key', currentVersion: 1, managed: false, versions: [
    { operationId: 'write', version: 1, itemId: 'item', digest: `hmac-sha256:v2:${'a'.repeat(64)}`, createdAt: '2026-01-01T00:00:00.000Z', deletedAt: null },
  ] };
  await state.saveBootstrapPreview({ id, snapshot });
  const archive = state.env.OPERATIONS_ARCHIVE;
  const put = archive.put;
  archive.put = async (key, value, options) => {
    if (key.endsWith('/commit.json')) throw Error('archive unavailable');
    return put(key, value, options);
  };
  await assert.rejects(state.commitBootstrap({ id, snapshot, attested: true, operator: 'admin:first', requestId: 'first' }), /archive unavailable/);
  assert.equal(state.publicationHighWater({ path: 'key' }), 0);
  assert.equal(state.bootstrapStatus({ id }).state, 'committing');
  assert.throws(() => state.cancelBootstrap({ id }), /cannot be cancelled/);
  archive.put = put;
  await state.commitBootstrap({ id, snapshot, attested: true, operator: 'admin:retry', requestId: 'retry' });
  assert.equal(state.publicationHighWater({ path: 'key' }), 1);
  const record = JSON.parse(await (await archive.get(`bootstraps/${id}/commit.json`)).text());
  assert.equal(record.operator, 'admin:first');
  assert.equal(record.requestId, 'first');
});

test('bootstrap and maintenance mutations are mutually exclusive until cancellation or commit', () => {
  const state = fixture();
  state.pause();
  const id = '33333333-3333-4333-8333-333333333333';
  state.beginBootstrap({ id, path: 'key', evidence: 'ticket/42', reason: 'baseline', operator: 'admin', requestId: 'request' });
  state.authorizeBootstrap({ id, path: 'key' });
  assert.throws(() => state.beginQuarantineReapply({ id: 'reapply', target: 'vault', path: 'key', jobId: 'job' }), /bootstrap is pending/);
  assert.throws(() => state.beginSchedulerHistoryRecovery({ id: 'history' }), /bootstrap is pending/);
  state.cancelBootstrap({ id });
  assert.throws(() => state.authorizeBootstrap({ id, path: 'key' }), /bootstrap unavailable/);
  const admission = state.beginSchedulerHistoryRecovery({ id: 'history' });
  assert.equal(admission.kind, 'scheduler-history-recovery');
});

test('a delayed bootstrap archive keeps recovery mutations fenced through the commit', async () => {
  const state = fixture();
  state.pause();
  const id = '33333333-3333-4333-8333-333333333333';
  state.beginBootstrap({ id, path: 'key', evidence: 'ticket/42', reason: 'baseline', operator: 'admin', requestId: 'preview' });
  const snapshot = { path: 'key', currentVersion: 1, managed: false, versions: [
    { operationId: 'write', version: 1, itemId: 'item', digest: `hmac-sha256:v2:${'a'.repeat(64)}`, createdAt: '2026-01-01T00:00:00.000Z', deletedAt: null },
  ] };
  await state.saveBootstrapPreview({ id, snapshot });
  const archive = state.env.OPERATIONS_ARCHIVE;
  const put = archive.put;
  let started, release;
  const writing = new Promise(resolve => { started = resolve; });
  const hold = new Promise(resolve => { release = resolve; });
  archive.put = async (key, value, options) => {
    if (key.endsWith('/commit.json')) { started(); await hold; }
    return put(key, value, options);
  };
  const commit = state.commitBootstrap({ id, snapshot, attested: true, operator: 'admin', requestId: 'commit' });
  await writing;
  assert.throws(() => state.beginQuarantineReapply({ id: 'reapply', target: 'vault', path: 'key', jobId: 'job' }), /bootstrap is pending/);
  assert.throws(() => state.beginSchedulerHistoryRecovery({ id: 'history' }), /bootstrap is pending/);
  release();
  await commit;
  assert.equal(state.bootstrapStatus({ id }).state, 'committed');
  assert.equal(state.beginSchedulerHistoryRecovery({ id: 'history' }).kind, 'scheduler-history-recovery');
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

test('maintenance reapplication holds an admission and excludes concurrent restore', async () => {
  const state = fixture();
  const target = { path: 'old/path', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), jobId: 'old-job' };
  await state.quarantineTarget(target);
  assert.equal(state.quarantinePage({ limit: 1 })[0].path, target.path);
  assert.throws(() => state.beginQuarantineReapply({ id: 'reapply', target: 'vault', path: target.path, jobId: target.jobId }), /maintenance/);
  state.pause();
  const admission = state.beginQuarantineReapply({ id: 'reapply', target: 'vault', path: target.path, jobId: target.jobId });
  assert.throws(() => state.finish({ id: admission.id }), /recovery entrypoint/);
  state.authorizeQuarantineReapply({ ...admission, target: 'vault', path: target.path, jobId: target.jobId });
  assert.throws(() => state.authorizeQuarantineReapply({ ...admission, target: 'scheduler', path: target.path, jobId: target.jobId }), /unavailable/);
  await assert.rejects(state.createRestorePreview({ id: 'a'.repeat(36), target: 'vault', bookmark: 'old', undoBookmark: 'new', reason: 'test', operator: 'admin', requestId: 'r' }), /drained/);
  state.finishRecovery({ id: admission.id });
  assert.equal(state.status().outstanding, 0);
});

test('maintenance history drain validates admission and archives the same format', async () => {
  const state = fixture();
  await state.recordSchedulerHistory({ revision: 1, snapshot: '{}' });
  state.pause();
  const admission = state.beginSchedulerHistoryRecovery({ id: 'history' });
  await state.recordSchedulerHistoryRecovery({ id: admission.id, epoch: admission.epoch, revision: 1, snapshot: '{}' });
  await assert.rejects(state.recordSchedulerHistoryRecovery({ id: admission.id, epoch: admission.epoch + 1, revision: 2, snapshot: '{}' }), /unavailable/);
  state.finishRecovery({ id: admission.id });
  assert.equal(state.schedulerHistoryStatus().complete, true);
});

test('scheduler rebase proof accepts only the archived baseline with attested quarantines applied', async () => {
  const state = fixture();
  const target = { path: 'old', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), jobId: 'old-job' };
  await state.quarantineTarget(target);
  const job = { jobId: 'old-job', state: 'issuing' };
  const baseline = { schedules: [{ path: 'old', config: '{}' }, { path: 'keep', config: '{}' }], pendingSchedules: [],
    jobs: [{ id: 'old-job', path: 'old', state: 'issuing', job: JSON.stringify(job) }, { id: 'keep', path: 'keep', state: 'complete', job: '{}' }], adoption: [] };
  await state.recordSchedulerHistory({ revision: 1, snapshot: JSON.stringify(baseline) });
  state.pause();
  const admission = state.beginSchedulerHistoryRecovery({ id: 'proof' });
  const expected = { ...baseline, schedules: [baseline.schedules[1]], jobs: [
    { ...baseline.jobs[0], state: 'superseded', job: JSON.stringify({ ...job, state: 'superseded' }) }, baseline.jobs[1] ] };
  const input = { id: admission.id, epoch: admission.epoch, baseRevision: 1, snapshot: JSON.stringify(expected) };
  assert.equal(await state.verifySchedulerRebase(input), true);
  assert.equal(await state.verifySchedulerRebase({ ...input, snapshot: JSON.stringify({ ...expected, jobs: [expected.jobs[0]] }) }), false);
  const get = state.env.OPERATIONS_ARCHIVE.get;
  state.env.OPERATIONS_ARCHIVE.get = async key => key.startsWith('scheduler-history/') ? { text: async () => '{}' } : get(key);
  assert.equal(await state.verifySchedulerRebase(input), false);
  state.env.OPERATIONS_ARCHIVE.get = async key => key.startsWith('quarantines/') ? null : get(key);
  assert.equal(await state.verifySchedulerRebase(input), false);
  await assert.rejects(state.verifySchedulerRebase({ ...input, epoch: input.epoch + 1 }), /admission unavailable/);
  state.finishRecovery({ id: admission.id });
});

test('quarantine and readiness archives recover lost acknowledgements with locked objects', async () => {
  const state = fixture();
  const archive = state.env.OPERATIONS_ARCHIVE;
  const originalPut = archive.put;
  const attempted = new Set();
  const visible = new Set();
  archive.head = async key => visible.has(key) ? archive.get(key) : null;
  archive.put = async (key, value, options) => {
    if (!attempted.has(key)) {
      attempted.add(key);
      await originalPut(key, value, options);
      throw Error('lost acknowledgement');
    }
    throw Error('ObjectLockedByBucketPolicy');
  };
  const target = { path: 'old/path', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), jobId: 'old-job' };
  await assert.rejects(state.quarantineTarget(target), /lost acknowledgement/);
  visible.add('quarantines/old-job.json');
  await state.quarantineTarget(target);
  const readiness = { ...target, replacementJobId: 'new-job', requestId: 'request', checkedAt: '2026-01-01T00:00:00Z', version: 1, acknowledged: [{ role: 'reader', subject: 'workload' }] };
  await assert.rejects(state.recordRetirementReadiness(readiness), /lost acknowledgement/);
  visible.add('retirement-readiness/old-job/request.json');
  await state.recordRetirementReadiness(readiness);
  await assert.rejects(state.recordRetirementReadiness({ ...readiness, version: 2 }), /archive differs/);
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

test('retirement publication verification checks both immutable archives and exact active record', async () => {
  const state = fixture();
  const p = { operationId: 'job', path: 'replacement', version: 1, itemId: 'item', digest: 'digest' };
  await state.preparePublication(p);
  assert.equal(await state.verifyRetirementPublication(p), false);
  await state.completePublication(p);
  assert.equal(await state.verifyRetirementPublication(p), true);
  assert.equal(await state.verifyRetirementPublication({ ...p, digest: 'other' }), false);
  const get = state.env.OPERATIONS_ARCHIVE.get;
  state.env.OPERATIONS_ARCHIVE.get = async key => key.endsWith('/completed.json') ? null : get(key);
  assert.equal(await state.verifyRetirementPublication(p), false);
  state.env.OPERATIONS_ARCHIVE.get = async key => key.endsWith('/completed.json') ? { text: async () => '{}' } : get(key);
  assert.equal(await state.verifyRetirementPublication(p), false);
  state.env.OPERATIONS_ARCHIVE.get = async key => {
    const item = await get(key);
    if (key.endsWith('/completed.json')) state.ctx.storage.sql.exec('UPDATE vault_publications SET completed = 0 WHERE operation_id = ?', p.operationId);
    return item;
  };
  assert.equal(await state.verifyRetirementPublication(p), false);
});

test('scheduler history is immutable and reports gaps before reconciliation', async () => {
  const state = fixture();
  await state.recordSchedulerHistory({ revision: 2, snapshot: '{"jobs":[]}' });
  assert.equal(state.schedulerHistoryStatus().complete, false);
  await state.recordSchedulerHistory({ revision: 1, snapshot: '{}' });
  await state.recordSchedulerHistory({ revision: 2, snapshot: '{"jobs":[]}' });
  assert.deepEqual(state.schedulerHistoryStatus(), { revision: 2, snapshot: '{"jobs":[]}', complete: true });
  await assert.rejects(state.recordSchedulerHistory({ revision: 2, snapshot: '{"jobs":[1]}' }), /history differs/);
});

test('scheduler history reconciles lost acknowledgements when the archive locks existing objects', async () => {
  const state = fixture();
  const archive = state.env.OPERATIONS_ARCHIVE;
  const originalPut = archive.put;
  let first = true, visible = false;
  archive.head = async key => visible ? archive.get(key) : null;
  archive.put = async (key, value, options) => {
    if (first) {
      first = false;
      await originalPut(key, value, options);
      throw Error('lost acknowledgement');
    }
    throw Error('ObjectLockedByBucketPolicy');
  };
  const snapshot = { revision: 1, snapshot: '{"jobs":[]}' };
  await assert.rejects(state.recordSchedulerHistory(snapshot), /lost acknowledgement/);
  visible = true;
  await state.recordSchedulerHistory(snapshot);
  assert.deepEqual(state.schedulerHistoryStatus(), { revision: 1, snapshot: snapshot.snapshot, complete: true });
  await assert.rejects(state.recordSchedulerHistory({ ...snapshot, snapshot: '{}' }), /history differs/);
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

test('independent deletion tombstones are immutable and survive completion retries', async () => {
  const state = fixture();
  const deletion = { operationId: 'delete-1', path: 'key', version: 2, deletedAt: '2026-01-01T00:00:00.000Z' };
  await state.prepareDeletion(deletion);
  await state.prepareDeletion(deletion);
  assert.equal(state.deletionStatus({ path: 'key', version: 2 }).completed, false);
  assert.equal(state.deletionStatus({ path: 'key', version: 1 }), null);
  await assert.rejects(state.prepareDeletion({ ...deletion, operationId: 'other' }), /differs/);
  await state.completeDeletion(deletion);
  await state.completeDeletion(deletion);
  assert.equal(state.deletionStatus({ path: 'key', version: 2 }).completed, true);
  assert.deepEqual(state.deletionStatuses({ path: 'key', versions: [1, 2] }).map(item => item.version), [2]);
  const archive = await state.env.OPERATIONS_ARCHIVE.get('deletions/delete-1/completed.json');
  assert.equal(JSON.parse(await archive.text()).deletedAt, deletion.deletedAt);
});

test('a failed deletion archive still records the conservative tombstone and fences maintenance', async () => {
  const state = fixture();
  const archive = state.env.OPERATIONS_ARCHIVE;
  archive.put = async () => { throw Error('outcome unknown'); };
  const deletion = { operationId: 'delete-1', path: 'key', version: 1, deletedAt: '2026-01-01T00:00:00.000Z' };
  await assert.rejects(state.prepareDeletion(deletion), /outcome unknown/);
  assert.equal(state.deletionStatus({ path: 'key', version: 1 }).operationId, 'delete-1');
  assert.equal(state.status().outstanding, 1);
  state.pause();
  assert.throws(() => state.resume(), /not drained/);
});

test('deletion completion accepts a lost R2 acknowledgement only after content confirmation', async () => {
  const state = fixture();
  const deletion = { operationId: 'delete-1', path: 'key', version: 1, deletedAt: '2026-01-01T00:00:00.000Z' };
  await state.prepareDeletion(deletion);
  const archive = state.env.OPERATIONS_ARCHIVE;
  const put = archive.put;
  archive.put = async (key, value, options) => {
    const result = await put(key, value, options);
    if (key.endsWith('/completed.json')) throw Error('acknowledgement lost');
    return result;
  };
  await state.completeDeletion(deletion);
  assert.equal(state.deletionStatus({ path: 'key', version: 1 }).completed, true);
  assert.equal(state.status().outstanding, 0);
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

test('restore verification requires confirmed scheduling, archives attribution, and enables a second preview', async () => {
  const state = fixture();
  state.pause();
  const preview = { id: '11111111-1111-4111-8111-111111111111', target: 'vault', bookmark: 'a-target', undoBookmark: 'z-before', reason: 'drill', operator: 'admin:one', requestId: 'preview' };
  const verify = { id: preview.id, target: preview.target, operator: 'admin:two', requestId: 'verify-first' };
  await state.createRestorePreview(preview);
  await assert.rejects(state.recordRestoreVerified(verify), /scheduling is not confirmed/);
  await state.claimRestore({ id: preview.id, operator: 'admin:one', requestId: 'apply' });
  state.consumeRestore({ id: preview.id, target: 'vault' });
  await assert.rejects(state.recordRestoreBaseline({ id: preview.id, target: 'vault', bookmark: 'a-target' }), /permit/);
  await state.recordRestoreBaseline({ id: preview.id, target: 'vault', bookmark: 'z-after-marker' });
  await assert.rejects(state.recordRestoreVerified(verify), /scheduling is not confirmed/);
  await state.recordRestoreUndo({ id: preview.id, target: 'vault', bookmark: 'undo' });
  const put = state.env.OPERATIONS_ARCHIVE.put;
  state.env.OPERATIONS_ARCHIVE.put = async () => { throw Error('archive offline'); };
  await assert.rejects(state.recordRestoreVerified(verify), /archive offline/);
  assert.equal(state.restoreStatus({ id: preview.id }).state, 'verifying');
  const second = { ...preview, id: '22222222-2222-4222-8222-222222222222', target: 'scheduler' };
  await assert.rejects(state.createRestorePreview(second), /already pending/);
  state.env.OPERATIONS_ARCHIVE.put = put;
  await state.recordRestoreVerified({ ...verify, operator: 'admin:three', requestId: 'verify-retry' });
  assert.equal(state.restoreStatus({ id: preview.id }).state, 'verified');
  const evidence = JSON.parse(await (await state.env.OPERATIONS_ARCHIVE.get(`restores/${preview.id}/verified.json`)).text());
  assert.equal(evidence.operator, 'admin:two');
  assert.equal(evidence.requestId, 'verify-first');
  assert.equal(evidence.marker, 'absent');
  await state.verifiedRestoreEvidence({ id: preview.id, target: 'vault' });
  const get = state.env.OPERATIONS_ARCHIVE.get;
  state.env.OPERATIONS_ARCHIVE.get = async () => null;
  await assert.rejects(state.verifiedRestoreEvidence({ id: preview.id, target: 'vault' }), /evidence unavailable/);
  state.env.OPERATIONS_ARCHIVE.get = async () => ({ text: async () => '{"marker":"forged"}' });
  await assert.rejects(state.verifiedRestoreEvidence({ id: preview.id, target: 'vault' }), /evidence unavailable/);
  state.env.OPERATIONS_ARCHIVE.get = get;
  await state.createRestorePreview(second);
  assert.equal(state.restoreStatus({ id: second.id }).state, 'preview');
  assert.equal(state.status().maintenance, true);
});

test('undo preview is atomically restricted to the latest verified restore and its exact undo bookmark', async () => {
  const state = fixture();
  state.pause();
  const make = async (id, undo) => {
    await state.createRestorePreview({ id, target: 'vault', bookmark: 'a-target', undoBookmark: 'z-preview', reason: 'drill', operator: 'admin:one', requestId: `preview-${id}` });
    await state.claimRestore({ id, operator: 'admin:one', requestId: `claim-${id}` });
    state.consumeRestore({ id, target: 'vault' });
    await state.recordRestoreBaseline({ id, target: 'vault', bookmark: 'z-baseline' });
    await state.recordRestoreUndo({ id, target: 'vault', bookmark: undo });
    await state.recordRestoreVerified({ id, target: 'vault', operator: 'admin:one', requestId: `verify-${id}` });
  };
  const first = '11111111-1111-4111-8111-111111111111';
  const second = '22222222-2222-4222-8222-222222222222';
  const undoId = '33333333-3333-4333-8333-333333333333';
  await make(first, 'm-undo-first');
  await make(second, 'm-undo-second');
  const candidate = { id: undoId, target: 'vault', bookmark: 'm-undo-first', undoBookmark: 'z-current', reason: 'undo', operator: 'admin:one', requestId: 'undo', undoOf: first };
  await assert.rejects(state.createRestorePreview(candidate), /no longer the latest/);
  await assert.rejects(state.createRestorePreview({ ...candidate, undoOf: second }), /no longer the latest/);
  await state.createRestorePreview({ ...candidate, undoOf: second, bookmark: 'm-undo-second' });
  const archived = JSON.parse(await (await state.env.OPERATIONS_ARCHIVE.get(`restores/${undoId}/preview.json`)).text());
  assert.equal(archived.undoOf, second);
  assert.equal(archived.bookmark, 'm-undo-second');
});

test('recovery ledger inventories missing paths and verifies immutable version archives', async () => {
  const state = fixture();
  const pub = { operationId: 'inventory-pub', path: 'ledger-only', version: 1, itemId: 'item', digest: 'hmac' };
  const del = { operationId: 'inventory-del', path: pub.path, version: 1, deletedAt: '2026-01-01T00:00:00.000Z' };
  await state.preparePublication(pub); await state.completePublication(pub);
  await state.prepareDeletion(del); await state.completeDeletion(del);
  state.pause();
  assert.deepEqual(state.recoveryPaths({ limit: 1 }), ['ledger-only']);
  const [result] = await state.recoveryVersions({ path: pub.path, limit: 1 });
  assert.equal(result.publicationArchiveVerified, true); assert.equal(result.deletionArchiveVerified, true);
  assert.equal(result.publication.item_id, 'item'); assert.equal(result.deletion.deletedAt, del.deletedAt);
  const archivedGet = state.env.OPERATIONS_ARCHIVE.get;
  state.env.OPERATIONS_ARCHIVE.get = async key => key.includes('completed') ? null : archivedGet(key);
  const [missing] = await state.recoveryVersions({ path: pub.path, limit: 1 });
  assert.equal(missing.publicationArchiveVerified, false); assert.equal(missing.deletionArchiveVerified, false);
});

test('recovery inventory includes issuer, quarantine, and bootstrap-only paths after vault rollback', async () => {
  const state = fixture();
  const sql = state.ctx.storage.sql;
  sql.exec("INSERT INTO issuer_attempts (job_id,path,account_id,token_id,admission_id,created_at,settled) VALUES ('issue','issue-only','a','t','admission','2026-01-01',0)");
  sql.exec("INSERT INTO quarantined_targets (path,account_id,token_id,job_id) VALUES ('quarantine-only','b','u','job')");
  sql.exec("INSERT INTO bootstrap_sessions (id,path,evidence,reason,operator,request_id,epoch,state) VALUES ('bootstrap','bootstrap-only','e','r','o','request',1,'preparing')");
  assert.deepEqual(state.recoveryPaths({ limit: 10 }), ['bootstrap-only', 'issue-only', 'quarantine-only']);
  assert.deepEqual(state.recoveryPathState({ path: 'issue-only' }), { unresolvedIssuance: 1, quarantined: false, quarantineJobId: null, pendingBootstraps: 0 });
  assert.deepEqual(state.recoveryPathState({ path: 'quarantine-only' }), { unresolvedIssuance: 0, quarantined: true, quarantineJobId: 'job', pendingBootstraps: 0 });
  assert.deepEqual(state.recoveryPathState({ path: 'bootstrap-only' }), { unresolvedIssuance: 0, quarantined: false, quarantineJobId: null, pendingBootstraps: 1 });
  await assert.rejects(state.recoveryVersions({ path: 'issue-only', limit: 9 }), /invalid/);
});


test('admission telemetry records stale epoch and recovery without identifiers', () => {
  const state = fixture(), events = [], original = console.log;
  assert.equal(state.beginInternal, undefined);
  assert.equal(state.finishInternal, undefined);
  console.log = line => events.push(JSON.parse(line));
  try {
    const admission = state.begin({ id: 'id-sentinel', kind: 'kind-sentinel' });
    state.assertEpoch(admission);
    state.pause();
    assert.throws(() => state.assertEpoch(admission), /no longer valid/);
    state.finish(admission);
    state.resume();
    const next = state.begin({ id: 'next-sentinel', kind: 'kind-sentinel' });
    state.finish(next);
    assert.deepEqual(events.map(e => [e.operation, e.outcome]), [['begin', 'ok'], ['assert', 'ok'], ['assert', 'error'], ['finish', 'ok'], ['begin', 'ok'], ['finish', 'ok']]);
    assert.doesNotMatch(JSON.stringify(events), /sentinel|epoch/);
    assert.ok(events.every(e => Number.isFinite(e.duration_ms) && e.duration_ms >= 0));
    // Correlate one local fixture sequence without admitting any product ID.
    const trace = crypto.randomUUID();
    for (const [i, row] of events.entries()) {
      const { operation, outcome, duration_ms } = row;
      assert.deepEqual(row, { event: 'operations_admission', role: 'operations', operation, outcome, duration_ms });
      original(JSON.stringify({ event: 'cygnus.local.operations', trace, sequence: i + 1,
        step: operation, outcome, elapsedMs: duration_ms }));
    }
    console.log = () => { throw new Error('sink failure'); };
    const last = state.begin({ id: 'last-sentinel', kind: 'read' });
    state.finish(last);
  } finally { console.log = original; }
});

// ADR-09. The storage copy models isolated restoration. It is never wired to
// a Worker. Only the real Operations state may decide admission or restoration.
test('W-002 isolated rollback retains the original issuer fence across restarts', async t => {
  const { backup } = await import('node:sqlite');
  const { mkdtemp, rm, writeFile } = await import('node:fs/promises');
  const { join } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const dir = await mkdtemp(join(tmpdir(), 'cygnus-w002-'));
  const open = new Set();
  const database = (file, options = {}) => {
    const db = new DatabaseSync(join(dir, file), options);
    open.add(db);
    return db;
  };
  t.after(async () => {
    for (const db of open) if (db.isOpen) db.close();
    await rm(dir, { recursive: true, force: true });
  });
  const vault = database('vault');
  vault.exec("CREATE TABLE marker(value TEXT); INSERT INTO marker VALUES ('before')");
  vault.exec("CREATE TABLE source(id TEXT PRIMARY KEY); INSERT INTO source VALUES ('fixture-vault')");
  await backup(vault, join(dir, 'before'));
  vault.exec("UPDATE marker SET value = 'after'");
  await backup(vault, join(dir, 'undo'));
  const { createHash } = await import('node:crypto');
  const fingerprint = async file => createHash('sha256').update(await readFile(join(dir, file))).digest('hex');
  const images = { before: await fingerprint('before'), undo: await fingerprint('undo') };
  let ledger = database('operations');
  let state = fixture(ledger);
  const archive = state.env.OPERATIONS_ARCHIVE;
  const start = performance.now();
  const trace = crypto.randomUUID();
  const admission = state.begin({ id: 'issuer:w002', kind: 'issuer' });
  const issue = { jobId: 'w002', path: 'test/path', accountId: 'fixture', serviceTokenId: 'synthetic',
    version: 1, admissionId: admission.id, epoch: admission.epoch };
  // The provider double commits independently of the Operations ledger.
  // Do not deduplicate here. A second effect would have its own row.
  const journal = database('effects');
  journal.exec("CREATE TABLE effects (job TEXT, version INTEGER)");
  const countEffects = () => {
    const reader = database('effects', { readOnly:true });
    try {
      const rows = reader.prepare('SELECT job, version FROM effects').all();
      assert.ok(rows.every(row => row.job === issue.jobId && row.version === issue.version));
      return rows.length;
    } finally { reader.close(); }
  };
  async function send(input) {
    if (await state.claimIssue(input)) {
      state.assertEpoch(admission);
      journal.prepare('INSERT INTO effects VALUES (?, ?)').run(input.jobId, input.version);
      // The provider committed, but the reply was lost.
    }
  }
  await send(issue);
  await send(issue);
  assert.equal(countEffects(), 1);
  const sealed = state.pause();
  assert.equal(sealed.outstanding, 1);
  assert.ok(sealed.epoch > admission.epoch);
  const restore = { id: '11111111-1111-4111-8111-111111111117', target: 'vault',
    bookmark: 'before', undoBookmark: 'undo', reason: 'synthetic drill', operator: 'fixture', requestId: 'preview' };
  const marker = db => db.prepare('SELECT value FROM marker').get().value;
  // Reconcile independent evidence only. This path has no restore or
  // settlement callback and never hands a writable image to the inspector.
  const observe = async () => ({
    status: state.status(),
    admissions: ledger.prepare('SELECT id, kind, epoch FROM admissions WHERE completed=0').all().map(r => ({...r})),
    attempts: ledger.prepare(`SELECT job_id AS jobId, path, account_id AS accountId, token_id AS serviceTokenId,
      admission_id AS admissionId, version FROM issuer_attempts WHERE settled=0`).all().map(r => ({...r})),
    archived: JSON.parse(await (await archive.get('issuance/w002/attempt.json')).text()),
    source: vault.prepare('SELECT id FROM source').get().id,
    before: await fingerprint('before'), undo: await fingerprint('undo'),
  });
  const {epoch, ...expectedAttempt} = issue;
  const expected = {status: sealed, admissions:[{id:admission.id, kind:'issuer', epoch}],
    attempts:[expectedAttempt], archived:issue, source:'fixture-vault', ...images};
  const readImage = name => readFile(join(dir, name));
  const inspect = async (first, reread = observe, read = readImage) => {
    assert.deepEqual(first, expected);
    for (const [name, value] of [['before','before'], ['undo','after']]) {
      // Inspect only the exact authenticated bytes. A path may be replaced
      // between ledger reads or carry a sidecar from a different snapshot.
      const bytes = Buffer.from(await read(name));
      assert.equal(createHash('sha256').update(bytes).digest('hex'), first[name], 'image digest mismatch');
      const copy = 'sealed-' + crypto.randomUUID();
      await writeFile(join(dir, copy), bytes, { flag:'wx', mode:0o400 });
      try {
        const image = database(copy, {readOnly:true});
        try {
          assert.deepEqual(image.prepare('SELECT id FROM source').all().map(r => r.id), [first.source]);
          assert.deepEqual(image.prepare('SELECT value FROM marker').all().map(r => r.value), [value]);
          assert.throws(() => image.exec("UPDATE marker SET value = 'write'"), /readonly/);
        } finally { image.close(); }
      } finally { await rm(join(dir, copy)); }
    }
    assert.equal(marker(vault), 'after');
    assert.deepEqual(await reread(), expected);
    return { inspected:true, resumeAuthorized:false };
  };
  for (const drift of [
    row => row.status.epoch++, row => row.status.maintenance = false, row => row.admissions.pop(),
    row => row.admissions.push({...row.admissions[0], id:'other'}), row => row.attempts[0].admissionId = 'other',
    row => row.attempts[0].version++, row => row.archived = null, row => row.archived.jobId = 'other',
    row => row.source = 'other', row => row.undo = row.before, row => row.before = row.undo,
  ]) {
    const changed = await observe();
    drift(changed);
    await assert.rejects(inspect(changed), assert.AssertionError);
    await assert.rejects(inspect(await observe(), async () => changed), assert.AssertionError);
  }
  await assert.rejects(inspect(await observe(), async () => { throw Error('lost ledger'); }), /lost ledger/);
  // Preserve the same source and marker and restore the original path by
  // the final read. Only a digest check on the bytes actually used catches it.
  for (const name of ['before','undo']) {
    await assert.rejects(inspect(await observe(), observe, async key => {
      const bytes = await readImage(key);
      if (key === name) bytes[63] ^= 1; // SQLite user_version, unrelated to either marker
      return bytes;
    }), /image digest mismatch/);
    await assert.rejects(inspect(await observe(), observe, key => {
      if (key === name) throw Error('copy interrupted');
      return readImage(key);
    }), /copy interrupted/);
    assert.deepEqual(await observe(), expected);
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    // Discard the holder mid-reconciliation. Reopen the independent journal
    // from disk, keeping the same immutable archive across both recoveries.
    ledger.close();
    ledger = database('operations');
    state = fixture(ledger);
    state.env.OPERATIONS_ARCHIVE = archive;
    assert.deepEqual(state.status(), sealed);
    await assert.rejects(state.createRestorePreview(restore), /drained/);
    assert.equal(state.restoreStatus({ id: restore.id }), null);
    assert.deepEqual(await inspect(await observe()), {inspected:true, resumeAuthorized:false});
    assert.equal(state.publicationPath({ path: issue.path }).unresolvedIssuance, 1);
    assert.ok(await archive.head('issuance/w002/attempt.json'));
    assert.throws(() => state.resume(), /drained/);
    assert.throws(() => state.begin({ id: 'issuer:second', kind: 'issuer' }), /maintenance/);
    await assert.rejects(send(issue), /no longer valid/);
    await assert.rejects(send({ ...issue, jobId: 'second', epoch: sealed.epoch }), /no longer valid/);
    console.log(JSON.stringify({event:'cygnus.local.issuer', trace, reopen:attempt+1,
      outstanding:state.status().outstanding, effects:countEffects(), settlement:'held', ageMs:performance.now()-start}));
    assert.equal(countEffects(), 1);
    assert.deepEqual(state.status(), sealed);
  }
});

// Local reader has access to one synthetic snapshot at a time. Its
// commitment is captured before the writer schedules recovery. This can
// detect substitution but cannot establish external provider provenance.
async function readSealedImage(path) {
  const { execFileSync } = await import('node:child_process');
  const reader = `
    import { readFileSync } from 'node:fs';
    import { createHash } from 'node:crypto';
    import { DatabaseSync } from 'node:sqlite';
    const path = process.argv[1];
    if (!process.permission || process.permission.has('fs.write') ||
        process.permission.has('child') || process.permission.has('fs.read')) throw Error('unexpected access');
    const hash = () => createHash('sha256').update(readFileSync(path)).digest('hex');
    const digest = hash();
    const db = new DatabaseSync(path, { readOnly:true });
    try {
      const source = db.prepare('SELECT id FROM source').all();
      const markers = db.prepare('SELECT count(*) AS n FROM marker').get().n;
      if (source.length !== 1 || source[0].id !== 'drained' || digest !== hash()) throw Error('source drift');
      process.stdout.write(JSON.stringify({ digest, markers }));
    } finally { db.close(); }
  `;
  return JSON.parse(execFileSync(process.execPath, [
    '--permission', '--allow-fs-read=' + path, '--input-type=module', '-e', reader, path,
  ], { env:{}, timeout:5000, maxBuffer:4096, stdio:['ignore','pipe','pipe'] }));
}

// ADR-09 scenario A has its own drained journal. No outstanding issuer
// admission from scenario B may be settled to make this rehearsal possible.
test('W-002 sealed scheduling, cold marker rollback and exact undo stay distinct', async t => {
  const { backup } = await import('node:sqlite');
  const { mkdtemp, rm, copyFile } = await import('node:fs/promises');
  const { join } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const { createHash } = await import('node:crypto');
  const dir = await mkdtemp(join(tmpdir(), 'cygnus-drained-'));
  const file = name => join(dir, name);
  const digest = async name => createHash('sha256').update(await readFile(file(name))).digest('hex');
  const trace = crypto.randomUUID();
  let sequence = 0, last = performance.now();
  function observe(step, outcome) {
    const now = performance.now();
    console.log(JSON.stringify({event:'cygnus.local.restore', trace, sequence:++sequence,
      step, outcome, elapsedMs:now-last}));
    last = now;
  }
  let ledger = new DatabaseSync(file('operations'));
  let vault = new DatabaseSync(file('vault'));
  t.after(async () => {
    if (vault.isOpen) vault.close();
    if (ledger.isOpen) ledger.close();
    await rm(dir, {recursive:true, force:true});
  });
  let state = fixture(ledger);
  const archive = state.env.OPERATIONS_ARCHIVE;
  const sealed = state.pause();
  assert.equal(sealed.outstanding, 0);
  assert.equal(sealed.maintenance, true);
  vault.exec("CREATE TABLE source(id TEXT); INSERT INTO source VALUES ('drained'); CREATE TABLE marker(id TEXT)");
  await backup(vault, file('before'));
  let prior = await digest('before');
  vault.exec("INSERT INTO marker VALUES ('pending')");
  await backup(vault, file('undo'));
  let undo = await digest('undo');
  // An optional lab custodian commits separate images before this process
  // starts. Only copies inside this fixture are ever restored or modified.
  const custody = process.env.CYGNUS_LOCAL_CUSTODY;
  const reference = process.env.CYGNUS_LOCAL_MANIFEST_SHA256;
  assert.equal(Boolean(custody), Boolean(reference), 'incomplete local custody');
  if (custody) {
    const bytes = await readFile(join(custody, 'manifest.json'));
    assert.match(reference, /^[a-f0-9]{64}$/);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), reference);
    const manifest = JSON.parse(bytes);
    assert.equal(manifest.protocol, 'w1k-custody-v1');
    assert.equal(manifest.entries.length, 2);
    const used = new Set();
    async function copy(role, bookmark, name, markers, entries = manifest.entries) {
      const matches = entries.filter(e => e.role === role);
      assert.equal(matches.length, 1, 'ambiguous evidence');
      const [item] = matches;
      assert.equal(item.source, 'drained');
      assert.equal(item.bookmark, bookmark, 'stale bookmark');
      assert.equal(item.version, 1, 'stale version');
      assert.deepEqual(item.markers, markers);
      assert.match(item.synthetic_permit_id, /^[a-f0-9-]{36}$/);
      assert.ok(!used.has(item.synthetic_permit_id), 'spent permit');
      const image = await readFile(join(custody, role + '.sqlite'));
      assert.equal(createHash('sha256').update(image).digest('hex'), item.sha256, 'wrong image');
      used.add(item.synthetic_permit_id);
      const { writeFile } = await import('node:fs/promises');
      await writeFile(file(name), image);
      assert.deepEqual(await readSealedImage(file(name)), {digest:item.sha256, markers:markers.length});
      return item.sha256;
    }
    const check = entries => copy('restore', 'a-prior', 'before', [], entries);
    const a = manifest.entries.find(e => e.role === 'restore');
    const b = manifest.entries.find(e => e.role === 'undo');
    await assert.rejects(check([]), /ambiguous evidence/);
    await assert.rejects(check([a,a]), /ambiguous evidence/);
    await assert.rejects(check([{...a, version:0}]), /stale version/);
    await assert.rejects(check([{...a, bookmark:b.bookmark}]), /stale bookmark/);
    await assert.rejects(check([{...a, sha256:b.sha256}]), /wrong image/);
    prior = await check(manifest.entries);
    await assert.rejects(check(manifest.entries), /spent permit/);
    undo = await copy('undo','z-actual','undo',['pending']);
    assert.equal(used.size, 2);
    observe('custodian-images', 'verified');
  }
  assert.notEqual(prior, undo);
  const anchors = new Map([
    ['a-prior', Object.freeze(await readSealedImage(file('before')))],
    ['z-actual', Object.freeze(await readSealedImage(file('undo')))],
  ]);
  assert.deepEqual(anchors.get('a-prior'), {digest:prior, markers:0});
  assert.deepEqual(anchors.get('z-actual'), {digest:undo, markers:1});
  const verifyCopy = async (bookmark, image) => {
    const anchor = anchors.get(bookmark);
    assert.ok(anchor, 'uncommitted bookmark');
    assert.deepEqual(await readSealedImage(file(image)), anchor, 'mismatched snapshot');
  };
  await assert.rejects(verifyCopy('z-preview','undo'), /uncommitted bookmark/);
  await assert.rejects(verifyCopy('a-prior','undo'), /mismatched snapshot/);
  await assert.rejects(verifyCopy('z-actual','before'), /mismatched snapshot/);
  observe('reader-substitution', 'denied');
  const preview = { id:'11111111-1111-4111-8111-111111111182', target:'vault',
    bookmark:'a-prior', undoBookmark:'z-preview', operator:'fixture', requestId:'preview', reason:'local drill' };
  const subject = { id:preview.id, target:preview.target };
  await state.createRestorePreview(preview);
  await state.claimRestore({ id:preview.id, operator:'fixture', requestId:'claim' });
  assert.deepEqual(state.consumeRestore(subject), { bookmark:preview.bookmark });
  assert.throws(() => state.consumeRestore(subject), /permit/);
  await state.recordRestoreBaseline({ ...subject, bookmark:'z-marker' });
  await state.recordRestoreUndo({ ...subject, bookmark:'z-actual' });
  assert.equal(state.restoreStatus(subject).state, 'undo_recorded');
  observe('scheduled', 'ok');
  const readback = async () => {
    assert.deepEqual(state.status(), sealed);
    assert.equal(state.restoreStatus(subject).actual_undo_bookmark, 'z-actual');
    assert.equal(vault.prepare('SELECT id FROM source').get().id, 'drained');
    assert.equal(vault.prepare('SELECT count(*) AS n FROM marker').get().n, 0, 'marker still present');
    assert.equal(await digest('undo'), undo);
    await verifyCopy(preview.bookmark, 'vault');
    await verifyCopy(state.restoreStatus(subject).actual_undo_bookmark, 'undo');
    observe('reader-pair', 'matched');
    await state.recordRestoreVerified({ ...subject, operator:'reader', requestId:'verify' });
  };
  await assert.rejects(readback(), /marker still present/);
  assert.equal(await archive.head('restores/' + preview.id + '/verified.json'), null);
  observe('early-verification', 'denied');
  vault.close();
  ledger.close();
  // Model the delayed provider effect by replacing the stopped local DB.
  await copyFile(file('before'), file('vault'));
  assert.equal(await digest('vault'), prior);
  ledger = new DatabaseSync(file('operations'));
  state = fixture(ledger);
  state.env.OPERATIONS_ARCHIVE = archive;
  vault = new DatabaseSync(file('vault'), { readOnly:true });
  assert.throws(() => state.consumeRestore(subject), /permit/);
  await readback();
  await state.verifiedRestoreEvidence(subject);
  assert.deepEqual(state.status(), sealed);
  observe('cold-read', 'verified');
  const reversal = { ...preview, id:'11111111-1111-4111-8111-111111111183',
    undoOf:preview.id, requestId:'undo', undoBookmark:'z-current' };
  await assert.rejects(state.createRestorePreview({ ...reversal, bookmark:'z-preview' }), /undo/);
  await state.createRestorePreview({ ...reversal, bookmark:'z-actual' });
  assert.equal(state.restoreStatus(reversal).state, 'preview');
  assert.deepEqual(state.status(), sealed);
  assert.throws(() => state.begin({ id:'blocked', kind:'issuer' }), /maintenance/);
  observe('undo-preview', 'sealed');
  // Exercise the undo, rather than treating its preview as completion. The
  // extra marker represents this second scheduled restore, not the original
  // data marker that must return with the exact undo image.
  const undoSubject = { id:reversal.id, target:reversal.target };
  await state.claimRestore({ id:reversal.id, operator:'fixture', requestId:'undo-claim' });
  assert.deepEqual(state.consumeRestore(undoSubject), { bookmark:'z-actual' });
  assert.throws(() => state.consumeRestore(undoSubject), /permit/);
  await state.recordRestoreBaseline({ ...undoSubject, bookmark:'zz-baseline' });
  vault.close();
  vault = new DatabaseSync(file('vault'));
  vault.exec("INSERT INTO marker VALUES ('undo-scheduled')");
  await state.recordRestoreUndo({ ...undoSubject, bookmark:'zz-actual' });
  assert.equal(vault.prepare("SELECT count(*) AS n FROM marker WHERE id='undo-scheduled'").get().n, 1);
  vault.close();
  ledger.close();
  await copyFile(file('undo'), file('vault'));
  ledger = new DatabaseSync(file('operations'));
  state = fixture(ledger);
  state.env.OPERATIONS_ARCHIVE = archive;
  vault = new DatabaseSync(file('vault'), { readOnly:true });
  assert.deepEqual(state.status(), sealed);
  assert.throws(() => state.consumeRestore(undoSubject), /permit/);
  assert.equal(vault.prepare("SELECT count(*) AS n FROM marker WHERE id='undo-scheduled'").get().n, 0);
  assert.equal(vault.prepare("SELECT count(*) AS n FROM marker WHERE id='pending'").get().n, 1);
  await verifyCopy('z-actual', 'vault');
  await state.recordRestoreVerified({ ...undoSubject, operator:'reader', requestId:'undo-verify' });
  await state.verifiedRestoreEvidence(undoSubject);
  assert.deepEqual(state.status(), sealed);
  assert.throws(() => state.begin({ id:'still-blocked', kind:'issuer' }), /maintenance/);
  observe('undo-cold-read', 'verified');
});
