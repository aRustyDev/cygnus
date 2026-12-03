import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const load = async file => ts.transpileModule(await readFile(new URL(file, import.meta.url), 'utf8'), options).outputText;
const url = code => `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
const codecUrl = url(await load('../services/shared/scheduler-history-v2.ts'));
const receiptUrl = url(await load('../services/shared/scheduler-history-receipt.ts'));
const indexProofUrl=url(await load('../services/shared/scheduler-index-proof.ts'));
const finalIndexCode=(await load('../services/shared/scheduler-index-closure.ts')).replace("'./scheduler-index-proof'",`'${indexProofUrl}'`).replace("'./scheduler-history-receipt'",`'${receiptUrl}'`);
const {verifyFinalIndex}=await import(url(finalIndexCode));
const replayReceiptUrl=url((await load('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'",`'${codecUrl}'`));
const targetUrl = url((await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'", `'${codecUrl}'`).replace("'./scheduler-history-receipt'", `'${receiptUrl}'`));
globalThis.V2TestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const base = (await load('../services/rotation/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase, WorkflowEntrypoint = globalThis.V2TestBase;');
const baseUrl = url(base);
const rawCode = (await load('../services/rotation-v2/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.V2TestBase;')
  .replace("'../../rotation/src/index'", `'${baseUrl}'`).replace("'../../shared/scheduler-history-receipt'", `'${receiptUrl}'`)
  .replace("'../../shared/scheduler-history-v2'", `'${codecUrl}'`).replace("'../../shared/scheduler-history-target'", `'${targetUrl}'`).replace("'../../shared/scheduler-index-proof'",`'${indexProofUrl}'`).replace("'../../shared/v2-replay-receipt'",`'${replayReceiptUrl}'`);
// Synthetic legacy execution is test-only; production index mutation stays disabled.
const code=rawCode.replace('#legacyIndexMutationAllowed() { return false; }','#legacyIndexMutationAllowed() { return true; }').replace('#replayIndexClosureVerified() { return false; }','#replayIndexClosureVerified() { return true; }').replace('#legacyNestedRestoreAllowed() { return false; }','#legacyNestedRestoreAllowed() { return true; }');
const { RotationSchedulerV2, SchedulerV2ReplacementEvidence, SchedulerV2Issue, SchedulerV2RestoreSource, SchedulerV2IndexObservation } = await import(url(code));
const { RotationSchedulerV2:ClosedRotationSchedulerV2, SchedulerV2Bootstrap:ClosedBootstrap, SchedulerV2IndexApply } = await import(url(rawCode));
const restoreValidationCode=(await load('../services/shared/scheduler-restore-validation.ts')).replace("'./scheduler-history-receipt'",`'${receiptUrl}'`).replace("'./scheduler-history-v2'",`'${codecUrl}'`).replace("'./scheduler-history-target'",`'${targetUrl}'`);
const {verifyRestoreHistory}=await import(url(restoreValidationCode));
const successorHistoryCode=(await load('../services/v2-successor-history/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.V2TestBase;').replace("import {WorkerEntrypoint} from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.V2TestBase;').replace("'../../shared/scheduler-restore-validation'",`'${url(restoreValidationCode)}'`);
const {SuccessorHistoryProof}=await import(url(successorHistoryCode));
const readOnlyAdapter=reader=>({async get(key){const item=await reader.get(key);return item?{size:item.size,text:async()=>item.body}:null;},list:input=>reader.list(input)});
const restoreValidationUrl=url(restoreValidationCode);
const verifierCode=(await load('../services/v2-restore-verifier/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase;').replace("'../../shared/scheduler-restore-validation'",`'${restoreValidationUrl}'`).replace("'../../shared/scheduler-history-receipt'",`'${receiptUrl}'`);
const {RestoreVerifier}=await import(url(verifierCode));
const indexWitnessCode=(await load('../services/v2-index-witness/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase;');
const {IndexWitness}=await import(url(indexWitnessCode));
const archiveCode=(await load('../services/v2-index-archive/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase;').replace("import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';",'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase;').replace("'../../shared/scheduler-history-receipt'",`'${receiptUrl}'`).replace("'../../shared/scheduler-history-v2'",`'${codecUrl}'`).replace("'../../shared/scheduler-history-target'",`'${targetUrl}'`);
const {IndexArchive}=await import(url(archiveCode));
const successorCode=(await load('../services/v2-index-successor/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase;');
const {IndexSuccessor}=await import(url(successorCode));
const {SchedulerHistoryTarget}=await import(targetUrl);
const poststateCode=(await load('../services/shared/scheduler-index-poststate.ts')).replace("'./scheduler-history-v2'",`'${codecUrl}'`).replace("'./scheduler-history-target'",`'${targetUrl}'`);
const {expectedIndexPoststate}=await import(url(poststateCode));
const poststateUrl=url(poststateCode),postObserverCode=(await load('../services/v2-index-poststate/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase;').replace("import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';",'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase;').replace("'../../shared/scheduler-index-poststate'",`'${poststateUrl}'`);
const {IndexPoststate}=await import(url(postObserverCode));
const authorityCode=(await load('../services/shared/v2-history-authority.ts')).replaceAll("'./scheduler-history-receipt'",`'${receiptUrl}'`).replaceAll("'./scheduler-history-v2'",`'${codecUrl}'`);
const {V2HistoryAuthority}=await import(url(authorityCode));
const { createSchedulerHistorySegment } = await import(codecUrl);
const encoder = new TextEncoder(), hex = input => Buffer.from(input).toString('hex');
const key = Buffer.alloc(32, 71).toString('base64');
const baseId = { sourceNamespace: 'sha256:' + 'a'.repeat(64), targetNamespace: 'sha256:' + 'b'.repeat(64), migrationId: 'migration-one', epoch: 3, keyId: 'key-one' };

async function proof(end, finalCommitment) {
  const anchorPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const receiptPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const macKey = await crypto.subtle.importKey('raw', Buffer.from(key, 'base64'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = async fields => 'hmac-sha256:v2:' + hex(await crypto.subtle.sign('HMAC', macKey, encoder.encode(JSON.stringify(fields))));
  const keyCommitment = await mac(['cygnus.scheduler-migration.history-key-commitment.v1', baseId.sourceNamespace, baseId.targetNamespace, baseId.migrationId, baseId.keyId]);
  const fields = ['cygnus.scheduler-migration.high-water-anchor.v2', 'anchor-one', 'anchor-key', baseId.sourceNamespace, baseId.targetNamespace, baseId.migrationId, baseId.epoch, baseId.keyId, keyCommitment, end, 'ops-bookmark', 'scheduler-bookmark', 'admission', 'sha256:'+'f'.repeat(64)];
  const sign = async (pair, input) => 'ecdsa-p256-sha256:' + hex(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, encoder.encode(JSON.stringify(input))));
  const anchorSignature = await sign(anchorPair, fields);
  const receiptFields = ['cygnus.scheduler-migration.completion-receipt.v1', 'anchor-one', baseId.sourceNamespace, baseId.targetNamespace, baseId.migrationId, baseId.epoch, baseId.keyId, end, finalCommitment, anchorSignature, 'receipt-key'];
  const anchor = JSON.stringify([...fields, anchorSignature]), receipt = JSON.stringify([...receiptFields, await sign(receiptPair, receiptFields)]);
  const genesis = await mac(['cygnus.scheduler-history.authority-event.v1', 'genesis', baseId.sourceNamespace, baseId.targetNamespace, baseId.migrationId, 'anchor-one', end, finalCommitment, anchor, receipt]);
  return { anchor, receipt, genesis, finalCommitment,
    anchorPublic: Buffer.from(await crypto.subtle.exportKey('spki', anchorPair.publicKey)).toString('base64'), receiptPublic: Buffer.from(await crypto.subtle.exportKey('spki', receiptPair.publicKey)).toString('base64') };
}

async function sqlFixture() {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...bindings) { const statement = db.prepare(query); const rows = statement.columns().length ? statement.all(...bindings) : (statement.run(...bindings), []); return { toArray: () => rows }; } },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
    async list() { return new Map(); }, async getAlarm() { return null; }, async setAlarm() {}, async sync() {}, async getCurrentBookmark() { return 'z'; }, async onNextSessionRestoreBookmark() { return 'undo'; } };
  const calls = [], admissions = new Map(), env = { V2_OPERATIONS: { async runningEpoch(){return {epoch:1};},async fencedAbsent(){throw Error('not paused');}, async begin({ id, kind, capability }) { assert.match(capability, /^cap:v1:[0-9a-f]{64}$/); calls.push(['begin', id]); const value={id,kind,epoch:1,capability}; admissions.set(id,{...value,state:'active'}); return value; }, async assertEpoch(input) { assert.match(input.capability, /^cap:v1:[0-9a-f]{64}$/); calls.push(['assert', input.id]); }, async finish(input) { assert.match(input.capability, /^cap:v1:[0-9a-f]{64}$/); calls.push(['finish', input.id]); admissions.get(input.id).state='completed'; }, async reconcile(input) { const row=admissions.get(input.id); if (!row) return {state:'absent'}; assert.equal(input.capability,row.capability); return {state:row.state,epoch:row.epoch}; } },
    DELTA_AUTHORITY: { async recordSchedulerDelta(input) { calls.push(['record', input]); return { revision: input.revision, digest: 'hmac-sha256:v2:' + 'd'.repeat(64) }; } }, RESTORE_CONTROL: {} };
  Object.assign(env,{INDEX_OBSERVATION_KEY:Buffer.alloc(32,22).toString('base64'),RESTORE_OBSERVATION_KEY:Buffer.alloc(32,23).toString('base64')});
  let init; const ctx = { storage, id:{toString(){return 'c'.repeat(64);}}, blockConcurrencyWhile(fn) { init = fn(); }, abort(reason) { throw new Error(reason); } };
  const scheduler = new RotationSchedulerV2(ctx, env); await init;
  return { db, storage, env, calls, scheduler };
}

const config = { path: 'access/test', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example.com', intervalSeconds: 8000, graceSeconds: 4000, refreshSeconds: 600, consumers: [{ role: 'reader', subject: 'consumer' }] };

test('interrupted fresh initialization rolls back every schema change and can restart', async () => {
  // Each SQL statement in the atomic initialization can fail independently.
  for (let failAt = 1; failAt <= 35; failAt++) {
    const db = new DatabaseSync(':memory:');
    let count = 0, injecting = true, inTransaction = false;
    const storage = {
      sql: { exec(query, ...bindings) {
        if (injecting && inTransaction && ++count === failAt) throw new Error('injected initialization failure');
        const statement = db.prepare(query);
        const rows = statement.columns().length ? statement.all(...bindings) : (statement.run(...bindings), []);
        return { toArray: () => rows };
      } },
      async list() { return new Map(); }, async getAlarm() { return null; },
      transactionSync(fn) {
        db.exec('BEGIN'); inTransaction = true;
        try { const result = fn(); db.exec('COMMIT'); return result; }
        catch (error) { db.exec('ROLLBACK'); throw error; }
        finally { inTransaction = false; }
      },
    };
    const before = db.serialize();
    let init; const ctx = { storage, blockConcurrencyWhile(fn) { init = fn(); } };
    new RotationSchedulerV2(ctx, {}); await assert.rejects(init, /injected initialization failure/);
    assert.deepEqual(db.serialize(), before);
    injecting = false;
    const restarted = new RotationSchedulerV2(ctx, {}); await init;
    assert.throws(() => restarted.historyState(), /not bootstrapped/);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM sqlite_schema WHERE type = 'trigger' AND name LIKE 'v2_%'").get().n, 18);
    db.close();
  }
});

test('v2 starts closed and v1 state cannot be adopted as a v2 namespace', async () => {
  const f = await sqlFixture();
  await assert.rejects(f.scheduler.configure(config), /not bootstrapped/);
  assert.throws(() => f.scheduler.historyState(), /not bootstrapped/);
  assert.throws(() => f.scheduler.historyCapacity(), /not bootstrapped/);
  await assert.rejects(f.scheduler.auditEvents(), /not bootstrapped/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM schedules').get().n, 0);
  for (const { name } of f.db.prepare("SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name LIKE 'v2_%'").all()) f.db.exec(`DROP TRIGGER ${name}`);
  f.db.exec('DROP TABLE v2_scheduler_control; DROP TABLE v2_scheduler_dirty; DROP TABLE v2_scheduler_outbox; DROP TABLE v2_scheduler_bootstrap');
  f.db.prepare('INSERT INTO schedules(path, config, next_due) VALUES (?, ?, ?)').run(config.path, JSON.stringify(config), 1);
  const before = f.db.serialize();
  let init; new RotationSchedulerV2({ storage: f.storage, id:{toString(){return 'c'.repeat(64);}}, blockConcurrencyWhile(fn) { init = fn(); } }, f.env); await assert.rejects(init, /new empty namespace/);
  assert.deepEqual(f.db.serialize(), before);
  f.db.close();
});

test('a partially missing trigger schema is not repaired after reopening', async () => {
  const f = await sqlFixture();
  f.db.exec('DROP TRIGGER v2_jobs_update');
  const before = f.db.serialize();
  let init; new RotationSchedulerV2({ storage: f.storage, id:{toString(){return 'c'.repeat(64);}}, blockConcurrencyWhile(fn) { init = fn(); } }, f.env); await assert.rejects(init, /schema incomplete/);
  assert.deepEqual(f.db.serialize(), before);
  assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM sqlite_schema WHERE name = 'v2_jobs_update'").get().n, 0);
  f.db.close();
});

test('actual scheduler mutations atomically emit ordered bounded row deltas and authority receipts', async () => {
  const f = await readyFixture();
  // Only the fixture directly simulates a future independently verified activation.
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready = 1 WHERE id = 1');
  await f.scheduler.configure(config, 'configure');
  await f.scheduler.drainHistory();
  await f.scheduler.activate(config, 'activate');
  await f.scheduler.drainHistory();
  const records = f.calls.filter(call => call[0] === 'record');
  const deltas = records.map(([, item]) => JSON.parse(item.delta));
  assert.equal(deltas[0].format,'cygnus-scheduler-delta-v3');
  assert.deepEqual(deltas[0].changes.filter(row=>!row.table.startsWith('audit_')).map(row => [row.table, row.op, row.key]), [['schedules','upsert',config.path], ['pending_schedules','upsert',config.path]]);
  assert.deepEqual(deltas[1].changes.filter(row=>!row.table.startsWith('audit_')).map(row => [row.table, row.op]), [['pending_schedules','delete']]);
  for(const delta of deltas) assert.deepEqual(delta.changes.filter(row=>row.table.startsWith('audit_')).map(row=>row.table),['audit_identities','audit_outbox']);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM history_outbox').get().n, 0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_outbox').get().n, 0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_dispatch').get().n, 0);
  assert.equal(f.db.prepare('SELECT acknowledged_revision AS n FROM v2_scheduler_control').get().n, 4);
  assert.deepEqual(records.map(([, item]) => item.revision), [3,4]);
  assert.ok(records.every(([, item]) => item.admission.id && item.admission.epoch === 1 && item.admission.kind === 'scheduler-v2-history-drain' && /^cap:v1:[0-9a-f]{64}$/.test(item.admission.capability)));
  await assert.rejects(f.scheduler.start(config.path), /issuer dispatch unavailable/);
  await assert.rejects(f.scheduler.claimIssuer('job'), /issuer dispatch unavailable/);
  f.db.close();
});

test('a restored ready snapshot cannot mutate or dispatch against a newer authority', async () => {
  const f = await readyFixture();
  await f.scheduler.configure(config, 'configure'); await f.scheduler.drainHistory();
  f.db.prepare('UPDATE history_revision SET revision = 2').run();
  f.db.prepare('UPDATE v2_scheduler_control SET acknowledged_revision = 2, acknowledged_digest = ?').run(f.evidence.genesis);
  const before = f.db.prepare('SELECT config FROM schedules WHERE path = ?').get(config.path).config;
  await assert.rejects(f.scheduler.configure({ ...config, intervalSeconds: 9000 }, 'stale'), /authority diverged/);
  await assert.rejects(f.scheduler.start(config.path), /issuer dispatch unavailable/);
  await assert.rejects(f.scheduler.startDue(config.path), /issuer dispatch unavailable/);
  await assert.rejects(f.scheduler.claimIssuer('old-job'), /issuer dispatch unavailable/);
  assert.equal(f.db.prepare('SELECT config FROM schedules WHERE path = ?').get(config.path).config, before);
  f.db.close();
});

test('v2 acknowledgement mutation uses private adoption access without nested read admission', async () => {
  const f = await readyFixture();
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0');
  f.storage.sql.exec('INSERT INTO adoption VALUES (?,?,?,?,?,?)',config.path,5,'old-job',9000,JSON.stringify(config.consumers),'[]');
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1');
  const result = await f.scheduler.acknowledge({path:config.path,version:5,role:'reader',subject:'consumer',requestId:'ack'});
  assert.equal(result.acknowledgements.length,1);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_outbox').get().n,0);
  assert.equal(f.calls.filter(call => call[0] === 'begin').length,2);
  f.db.close();
});

test('local duplicate and denied acknowledgement release admissions after transaction rollback', async () => {
  const f = await readyFixture();
  await f.scheduler.configure(config, 'configure');
  await f.scheduler.activate(config, 'activate');
  await assert.rejects(f.scheduler.configure({...config,path:'access/duplicate'}, 'duplicate'), /service token already has/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_admission').get().n,0);
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0');
  f.storage.sql.exec('INSERT INTO adoption VALUES (?,?,?,?,?,?)',config.path,5,'old-job',9000,JSON.stringify(config.consumers),'[]');
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.acknowledge({path:config.path,version:5,role:'reader',subject:'wrong',requestId:'denied'}), /forbidden/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_admission').get().n,0);
  const adoption = await f.scheduler.acknowledge({path:config.path,version:5,role:'reader',subject:'consumer',requestId:'allowed'});
  assert.equal(adoption.acknowledgements.length,1);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_outbox').get().n,0);
  f.db.close();
});

test('reused audit IDs roll back the whole mutation, even when the visible event matches', async () => {
  const f=await readyFixture();
  try {
    await f.scheduler.configure(config,'reused-request');
    const before=f.db.prepare('SELECT revision FROM history_revision').get().revision;
    const other={...config,path:'access/other',serviceTokenId:'c'.repeat(36)};
    await assert.rejects(f.scheduler.configure(other,'reused-request'),/audit event ID already used/);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM schedules WHERE path=?').get(other.path).n,0);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM pending_schedules WHERE path=?').get(other.path).n,0);
    assert.equal(f.db.prepare('SELECT revision FROM history_revision').get().revision,before);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_dirty').get().n,0);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_admission').get().n,0);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM audit_outbox').get().n,1);
    // The audit envelope does not contain the configuration, so an identical
    // visible event cannot justify accepting a different same-path mutation.
    await assert.rejects(f.scheduler.configure({...config,intervalSeconds:9000},'reused-request'),/audit event ID already used/);
    assert.equal(JSON.parse(f.db.prepare('SELECT config FROM schedules WHERE path=?').get(config.path).config).intervalSeconds,config.intervalSeconds);
    assert.equal(f.db.prepare('SELECT revision FROM history_revision').get().revision,before);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_admission').get().n,0);
    await f.scheduler.configure(other,'unique-request');
    // Simulate a separately authorized future export. The retained identity
    // must still prevent ID reuse even if its outbox row has been removed.
    f.db.exec('UPDATE v2_scheduler_control SET ready=0');
    f.db.prepare('DELETE FROM audit_outbox WHERE id=?').run('reused-request:rotation-configure-pending');
    f.db.exec('UPDATE v2_scheduler_control SET ready=1');
    await assert.rejects(f.scheduler.configure({...config,intervalSeconds:9001},'reused-request'),/audit event ID already used/);
    assert.equal(JSON.parse(f.db.prepare('SELECT config FROM schedules WHERE path=?').get(config.path).config).intervalSeconds,config.intervalSeconds);
  } finally {f.db.close();}
});

test('stale ready snapshots cannot serve observations and routine read failures release the read admission', async () => {
  const f = await readyFixture();
  assert.ok(await f.scheduler.getSchedule('access/item-00'));
  await f.scheduler.configure(config, 'configure'); await f.scheduler.drainHistory();
  f.db.prepare('UPDATE history_revision SET revision = 2').run();
  f.db.prepare('UPDATE v2_scheduler_control SET acknowledged_revision = 2, acknowledged_digest = ?').run(f.evidence.genesis);
  for (const read of [() => f.scheduler.getSchedule(config.path), () => f.scheduler.get('job'), () => f.scheduler.due(), () => f.scheduler.active(), () => f.scheduler.adoptionDeadlines(), () => f.scheduler.auditEvents()]) {
    await assert.rejects(read(), /authority diverged/);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_admission').get().n, 0);
  }
  assert.throws(() => f.scheduler.adoption(config.path), /synchronous adoption unavailable/);
  assert.throws(() => f.scheduler.historyCapacity(), /synchronous capacity unavailable/);
  assert.throws(() => f.scheduler.historyState(), /synchronous history unavailable/);
  f.db.close();
});

test('external conflict-shaped mutation failures never release an uncertain admission', async () => {
  const f = await readyFixture();
  f.env.DELTA_AUTHORITY.current = async () => { throw new Error('conflict: externally uncertain'); };
  await assert.rejects(f.scheduler.configure(config, 'failure'), /externally uncertain/);
  assert.equal(f.calls.filter(call => call[0] === 'finish').length, 0);
  assert.equal(f.db.prepare('SELECT phase FROM v2_scheduler_admission').get().phase, 'active');
  f.db.close();
});

test('issuer proof checks held issuer admission and rejects rolled-back ready head', async () => {
  const f = await readyFixture(); let checks = 0;
  const admission = {id:'issuer:job-1', kind:'issuer-v2-dispatch', epoch:1, capability:'cap:v1:'+'1'.repeat(64)};
  f.env.V2_ISSUER_PROOF = { async assertEpoch(input) { assert.deepEqual(input, admission); checks++; } };
  await f.scheduler.assertIssuerHead(admission); assert.equal(checks,2);
  await assert.rejects(f.scheduler.assertIssuerHead({...admission,kind:'scheduler-start'}), /invalid v2 issuer/);
  await f.scheduler.configure(config, 'configure');
  f.storage.sql.exec("INSERT INTO v2_scheduler_outbox VALUES (4,'{}')");
  await assert.rejects(f.scheduler.assertIssuerHead(admission), /requires reconciliation/);
  f.storage.sql.exec('DELETE FROM v2_scheduler_outbox');
  f.db.prepare('UPDATE history_revision SET revision = 2').run();
  f.db.prepare('UPDATE v2_scheduler_control SET acknowledged_revision = 2, acknowledged_digest = ?').run(f.evidence.genesis);
  await assert.rejects(f.scheduler.assertIssuerHead(admission), /authority diverged/);
  f.db.close();
});

test('issuer request proof binds exact claimed job and versioned reservation', async () => {
  const f = await readyFixture(),jobId='11111111-1111-4111-8111-111111111111';
  const admission = {id:`issuer:${jobId}`, kind:'issuer-v2-dispatch', epoch:1, capability:'cap:v1:'+'1'.repeat(64)};
  f.env.V2_ISSUER_PROOF = { async assertEpoch(input) { assert.deepEqual(input, admission); } };
  let proofs = 0;
  f.env.ISSUER_RESERVATION_PROOF = { async assertReservation(input) { proofs++; assert.deepEqual(input, {admission,path:config.path,operationId:jobId,version:42}); } };
  const job = {...config, jobId, state:'issuing', issuerEpoch:1, createdAt:1, previousExpiresAt:5000};
  const issuance = {jobId:job.jobId,path:job.path,accountId:job.accountId,serviceTokenId:job.serviceTokenId,probeUrl:job.probeUrl,previousExpiresAt:job.previousExpiresAt,refreshSeconds:job.refreshSeconds,version:42};
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0');
  f.storage.sql.exec('INSERT INTO jobs VALUES (?, ?, ?, ?)', job.jobId, job.path, job.state, JSON.stringify(job));
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1');
  await f.scheduler.assertIssuance({admission,issuance}); assert.equal(proofs,1);
  for (const field of ['jobId','path','accountId','serviceTokenId','probeUrl','previousExpiresAt','refreshSeconds']) {
    await assert.rejects(f.scheduler.assertIssuance({admission,issuance:{...issuance,[field]: typeof issuance[field] === 'number' ? issuance[field]+1 : issuance[field]+'x'}}), /issuer (?:job|request)/);
  }
  f.env.ISSUER_RESERVATION_PROOF.assertReservation = async () => { throw new Error('reservation differs'); };
  await assert.rejects(f.scheduler.assertIssuance({admission,issuance:{...issuance,version:43}}), /reservation differs/);
  f.env.ISSUER_RESERVATION_PROOF.assertReservation = async () => { f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0'); f.storage.sql.exec('UPDATE jobs SET job=? WHERE id=?', JSON.stringify({...job, probeUrl:'https://changed.example'}),job.jobId); f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1'); };
  await assert.rejects(f.scheduler.assertIssuance({admission,issuance}), /issuer job differs/);
  f.db.close();
});

test('v2 claim pins the Operations epoch and rejects stale workflow issuance', async () => {
  const f=await readyFixture(),jobId='11111111-1111-4111-8111-111111111111';
  try {
    const reserved={...config,jobId,state:'reserved',createdAt:1,previousExpiresAt:0};
    f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0');
    f.storage.sql.exec('INSERT INTO jobs VALUES (?,?,?,?)',jobId,config.path,'reserved',JSON.stringify(reserved));
    f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1');
    await assert.rejects(f.scheduler.claimIssuer(jobId),/issuer dispatch unavailable/);
    await assert.rejects(f.scheduler.claimIssuerV2(jobId),/claim disabled/);
    f.env.V2_CLAIM_ENABLED='true';
    const claimed=await f.scheduler.claimIssuerV2(jobId);
    assert.equal(claimed.issuerEpoch,1);assert.equal(claimed.state,'issuing');
    const event=f.calls.filter(x=>x[0]==='record').at(-1)[1];
    const change=JSON.parse(event.delta).changes.find(x=>x.table==='jobs');
    assert.equal(JSON.parse(change.row.job).issuerEpoch,1);
    const current={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'1'.repeat(64)};
    const issuance={jobId,path:claimed.path,accountId:claimed.accountId,serviceTokenId:claimed.serviceTokenId,probeUrl:claimed.probeUrl,previousExpiresAt:claimed.previousExpiresAt,refreshSeconds:claimed.refreshSeconds,version:1};
    f.env.V2_ISSUER_PROOF={async assertEpoch(){}};
    f.env.ISSUER_RESERVATION_PROOF={async assertReservation(){}};
    await f.scheduler.assertIssuance({admission:current,issuance});
    // After a pause/restore, a late old Workflow cannot use the next epoch.
    await assert.rejects(f.scheduler.assertIssuance({admission:{...current,epoch:2},issuance}),/issuer job differs/);
    // A rolled-back Scheduler cannot make its old state match the retained
    // independent high-water, even if its job JSON still carries epoch 1.
    f.storage.sql.exec('UPDATE history_revision SET revision=2');
    f.storage.sql.exec('UPDATE v2_scheduler_control SET acknowledged_revision=2,acknowledged_digest=?',f.evidence.genesis);
    await assert.rejects(f.scheduler.assertIssuance({admission:current,issuance}),/authority diverged/);
  } finally {f.db.close();}
});

test('v2 issue coordinator claims once and hands the exact job to the fenced dispatcher',async()=>{
 for(const epoch of [1,2]) {
  const f=await readyFixture(),jobId='33333333-3333-4333-8333-333333333333';let calls=0,issued=0;
  try {
   const reserved={...config,jobId,state:'reserved',createdAt:1,previousExpiresAt:0};
   f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0');f.storage.sql.exec('INSERT INTO jobs VALUES (?,?,?,?)',jobId,config.path,'reserved',JSON.stringify(reserved));f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1');
   f.env.SCHEDULER_V2={getByName:()=>f.scheduler};f.env.V2_ISSUER_PROOF={async assertEpoch(){}};f.env.ISSUER_RESERVATION_PROOF={async assertReservation(){}};
   f.env.V2_ISSUER_DISPATCH={async issue(issuance){calls++;await f.scheduler.assertIssuance({admission:{id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch,capability:'cap:v1:'+'a'.repeat(64)},issuance});issued++;return {itemId:'synthetic-item',digest:'hmac-sha256:v2:'+'a'.repeat(64)};}};
   const coordinator=new SchedulerV2Issue({},f.env);
   await assert.rejects(coordinator.issue({jobId,version:1}),/workflow disabled/);assert.equal(calls,0);
   f.env.V2_CLAIM_ENABLED='true';f.env.V2_ISSUE_ENABLED='true';
   await assert.rejects(coordinator.issue({jobId:'ABCDEFAB-CDEF-4ABC-8ABC-ABCDEFABCDEF',version:1}),/invalid v2 issuer request/);
   if(epoch===1)assert.equal((await coordinator.issue({jobId,version:1})).itemId,'synthetic-item');
   else await assert.rejects(coordinator.issue({jobId,version:1}),/issuer job differs/);
   assert.equal(calls,1);assert.equal(issued,epoch===1?1:0);
   await assert.rejects(coordinator.issue({jobId,version:1}),/claim unavailable/);
   assert.equal(calls,1);
  } finally {f.db.close();}
 }
});

test('a changed admission response fails closed without finishing the unknown claim', async () => {
  const f = await readyFixture();
  f.env.V2_OPERATIONS.begin = async input => ({ ...input, epoch: 1, capability: 'cap:v1:' + '0'.repeat(64) });
  await assert.rejects(f.scheduler.configure(config, 'bad-admission'), /admission differs/);
  assert.equal(f.calls.filter(call => call[0] === 'finish').length, 0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM schedules WHERE path = ?').get(config.path).n, 0);
  f.db.close();
});

test('uncertain admissions preserve their intent unless absence is independently fenced', async () => {
  for (const stage of ['begin-before', 'begin', 'finish']) {
    const f = await readyFixture(); let pending, first, lost = false, operations = 0, done = false, recoveryReady = false;
    f.env.V2_OPERATIONS.runningEpoch=async()=>({epoch:7});
    f.env.V2_OPERATIONS.begin = async input => {
      if (!first) first = input; else assert.deepEqual(input, first);
      if (stage === 'begin-before' && !lost) { lost = true; throw new Error('lost begin acknowledgement'); }
      if (!pending) pending = {id:input.id,kind:input.kind,capability:input.capability,epoch:7};
      else assert.deepEqual(input, {id:pending.id, kind:pending.kind, capability:pending.capability,expectedEpoch:7});
      if (stage === 'begin' && !lost) { lost = true; throw new Error('lost begin acknowledgement'); }
      return pending;
    };
    f.env.V2_OPERATIONS.assertEpoch = async input => assert.deepEqual(input, pending);
    f.env.V2_OPERATIONS.finish = async input => {
      assert.deepEqual(input, pending);
      if (stage === 'finish' && !lost) { lost = true; done = true; throw new Error('lost finish acknowledgement'); }
      done = true;
    };
    f.env.V2_OPERATIONS.reconcile = async input => { if (!recoveryReady) throw new Error('control unavailable'); assert.deepEqual(input, {id:first.id,kind:first.kind,capability:first.capability}); return pending ? {state:done?'completed':'active',epoch:7} : {state:'absent'}; };
    f.env.V2_OPERATIONS.cancel = async input => { assert.deepEqual(input,{id:first.id,kind:first.kind,capability:first.capability}); return {state:'cancelled',epoch:8}; };
    await assert.rejects(f.scheduler.configure(config, 'uncertain'), /lost .* acknowledgement/);
    const intent = f.db.prepare('SELECT id,kind,capability,phase FROM v2_scheduler_admission').get();
    assert.equal(intent.id,first.id); assert.equal(intent.capability,first.capability);
    assert.equal(intent.phase, stage.startsWith('begin') ? 'beginning' : 'finishing');
    operations = f.db.prepare('SELECT COUNT(*) AS n FROM schedules WHERE path = ?').get(config.path).n;
    let init; f.scheduler = new RotationSchedulerV2({ storage: f.storage, id:{toString(){return 'c'.repeat(64);}}, blockConcurrencyWhile(fn) { init = fn(); } }, f.env); await init; recoveryReady = true;
    if(stage==='begin-before') {
      await f.scheduler.reconcileAdmission();
      assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_admission').get().n, 0);
    } else {
      await assert.rejects(f.scheduler.reconcileAdmission(), /independent quiescence/);
      assert.equal(f.db.prepare('SELECT phase FROM v2_scheduler_admission').get().phase, intent.phase);
    }
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM schedules WHERE path = ?').get(config.path).n, operations);
    assert.equal(operations, stage.startsWith('begin') ? 0 : 1);
    const events = JSON.stringify(f.db.prepare('SELECT * FROM v2_scheduler_outbox').all());
    assert.ok(!events.includes(first.capability));
    f.db.close();
  }
});


test('active and completed admissions never clear from a restored local phase', async () => {
 for(const phase of ['beginning','active','finishing']) for(const status of ['active','completed','cancelled']) {
  const f=await readyFixture(); const id='held',capability='cap:v1:'+'a'.repeat(64);
  try {
   f.storage.sql.exec('INSERT INTO v2_scheduler_admission VALUES (1,?,?,?,?,?)',id,'scheduler-configure',capability,1,phase);
   let finishes=0;f.env.V2_OPERATIONS.reconcile=async()=>({state:status,epoch:1});f.env.V2_OPERATIONS.finish=async()=>{finishes++;};
   if(status==='cancelled' && phase==='beginning') {await f.scheduler.reconcileAdmission();assert.equal(f.db.prepare('SELECT count(*) AS n FROM v2_scheduler_admission').get().n,0);}
   else {await assert.rejects(f.scheduler.reconcileAdmission(),/independent quiescence/);assert.equal(f.db.prepare('SELECT phase FROM v2_scheduler_admission').get().phase,phase);}
   assert.equal(finishes,0);
  } finally {f.db.close();}
 }
});

test('an older Scheduler binary can still release an active admission and must be externally fenced', async () => {
 const source=(await load('./fixtures/rotation-v2-before-active-fence.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.V2TestBase;')
  .replace("'../../rotation/src/index'",`'${baseUrl}'`).replace("'../../shared/scheduler-history-receipt'",`'${receiptUrl}'`)
  .replace("'../../shared/scheduler-history-v2'",`'${codecUrl}'`).replace("'../../shared/scheduler-history-target'",`'${targetUrl}'`).replace("'../../shared/scheduler-index-proof'",`'${indexProofUrl}'`).replace("'../../shared/v2-replay-receipt'",`'${replayReceiptUrl}'`);
 const {RotationSchedulerV2:Old}=await import(url(source));const f=await readyFixture();
 try {
  const id='legacy-active',capability='cap:v1:'+'a'.repeat(64);f.storage.sql.exec('INSERT INTO v2_scheduler_admission VALUES(1,?,?,?,?,?)',id,'scheduler-configure',capability,1,'active');
  let finished=0;f.env.V2_OPERATIONS.reconcile=async()=>({state:'active',epoch:1});f.env.V2_OPERATIONS.finish=async()=>{finished++;};
  let init;const old=new Old({storage:f.storage,id:{toString(){return 'c'.repeat(64);}},blockConcurrencyWhile(fn){init=fn();}},f.env);await init;
  await old.reconcileAdmission();assert.equal(finished,1);assert.equal(f.db.prepare('SELECT count(*) AS n FROM v2_scheduler_admission').get().n,0);
 } finally {f.db.close();}
});

test('late begin acknowledgement cannot continue after local intent changed', async () => {
 const f=await readyFixture();let release,entered,request;
 const started=new Promise(resolve=>entered=resolve),gate=new Promise(resolve=>release=resolve);
 try {
  f.env.V2_OPERATIONS.begin=async input=>{request=input;entered();await gate;return {...input,epoch:input.expectedEpoch};};
  const running=f.scheduler.configure(config,'late-begin');await started;
  f.storage.sql.exec('DELETE FROM v2_scheduler_admission WHERE singleton=1');
  release();await assert.rejects(running,/beginning intent changed/);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedules WHERE path = ?').get(config.path).n,0);
  assert.equal(f.calls.filter(call=>call[0]==='finish').length,0);assert.ok(request);
 } finally {release?.();f.db.close();}
});
async function configureLocalStop(f) {
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 Object.assign(f.env,{SCHEDULER_STOP_CONTROL_ID:'control-one',SCHEDULER_STOP_TARGET_NAMESPACE:'sha256:'+'a'.repeat(64),SCHEDULER_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64')});
}

test('stopped Scheduler refuses reconciliation before Operations side effects',async()=>{
 const f=await readyFixture();try{
  await configureLocalStop(f);
  f.storage.sql.exec("INSERT INTO v2_scheduler_admission VALUES(1,?,?,?,?,?)",'stopped','scheduler-configure','cap:v1:'+'a'.repeat(64),1,'beginning');
  let calls=0;f.env.V2_OPERATIONS.reconcile=async()=>{calls++;return {state:'absent'};};f.env.V2_OPERATIONS.cancel=async()=>{calls++;return {state:'cancelled',epoch:2};};
  await f.scheduler.stopLocalWrites({epoch:1});
  await assert.rejects(f.scheduler.reconcileAdmission(),/local stop held/);
  assert.throws(()=>f.scheduler.retiredBegin({exportId:'fixture',lease:{}}),/local stop held/);
  await assert.rejects(f.scheduler.prepareFencedRestore({id:'11111111-1111-4111-8111-111111111111'}),/local stop held/);
  await assert.rejects(f.scheduler.verifyFencedRestore({id:'11111111-1111-4111-8111-111111111111'}),/local stop held/);
  assert.equal(calls,0);assert.equal(f.db.prepare('SELECT phase FROM v2_scheduler_admission').get().phase,'beginning');
 }finally{f.db.close();}
});

test('Scheduler stop waits for an in-flight reconciliation before installing its marker',async()=>{
 const f=await readyFixture();let release;try{
  await configureLocalStop(f);
  f.storage.sql.exec("INSERT INTO v2_scheduler_admission VALUES(1,?,?,?,?,?)",'pending','scheduler-configure','cap:v1:'+'a'.repeat(64),1,'beginning');
  let entered;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.V2_OPERATIONS.reconcile=async()=>{entered();await held;return {state:'absent'};};
  f.env.V2_OPERATIONS.cancel=async()=>({state:'cancelled',epoch:2});
  const pending=f.scheduler.reconcileAdmission();await started;
  await assert.rejects(f.scheduler.stopLocalWrites({epoch:1}),/invocation in flight/);
  assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='v2_scheduler_local_stop'").get().n,0);
  release();await pending;await f.scheduler.stopLocalWrites({epoch:1});
  assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='v2_scheduler_local_stop'").get().n,1);
 }finally{release?.();f.db.close();}
});

test('Scheduler stop waits for a restore control request in flight',async()=>{
 const f=await readyFixture();let release;try{
  await configureLocalStop(f);let entered;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.RESTORE_CONTROL.consumeRestore=async()=>{entered();await held;throw Error('fixture restore refused');};
  const pending=f.scheduler.prepareFencedRestore({id:'11111111-1111-4111-8111-111111111111'});await started;
  await assert.rejects(f.scheduler.stopLocalWrites({epoch:1}),/invocation in flight/);
  await assert.rejects(f.scheduler.configure(config,'blocked-during-restore'),/admission in flight/);
  await assert.rejects(f.scheduler.reconcileAdmission(),/admission in flight/);
  await assert.rejects(f.scheduler.prepareIndexGuard({operation:'history-begin'}),/history page in flight/);
  assert.equal(f.calls.filter(call=>call[0]==='begin').length,0);
  release();await assert.rejects(pending,/fixture restore refused/);await f.scheduler.stopLocalWrites({epoch:1});
 }finally{release?.();f.db.close();}
});

test('restore control refuses while a Scheduler admission is in flight',async()=>{
 const f=await readyFixture();let release;try{
  let entered,restoreCalls=0;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.V2_OPERATIONS.begin=async input=>{entered();await held;throw Error('fixture begin refused');};
  f.env.V2_OPERATIONS.cancel=async()=>({state:'cancelled',epoch:1});
  f.env.RESTORE_CONTROL.consumeRestore=async()=>{restoreCalls++;throw Error('unexpected restore');};
  const pending=f.scheduler.configure(config,'held-admission');await started;
  await assert.rejects(f.scheduler.prepareFencedRestore({id:'11111111-1111-4111-8111-111111111111'}),/invocation in flight/);
  assert.equal(restoreCalls,0);release();await assert.rejects(pending,/fixture begin refused/);
 }finally{release?.();f.db.close();}
});

test('Scheduler stop and restore refuse while bootstrap evidence is in flight',async()=>{
 const f=await bootstrapFixture();let release;try{
  await configureLocalStop(f);let entered,restoreCalls=0;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r),observe=f.env.MIGRATION_SOURCE_EVIDENCE.observe;
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>{entered();await held;return observe();};
  f.env.RESTORE_CONTROL.consumeRestore=async()=>{restoreCalls++;throw Error('unexpected restore');};
  const pending=f.scheduler.bootstrapBegin(f.evidence);await started;
  await assert.rejects(f.scheduler.stopLocalWrites({epoch:1}),/invocation in flight/);
  await assert.rejects(f.scheduler.prepareFencedRestore({id:'11111111-1111-4111-8111-111111111111'}),/invocation in flight/);
  assert.equal(restoreCalls,0);release();await pending;await f.scheduler.stopLocalWrites({epoch:1});
 }finally{release?.();f.db.close();}
});

test('Scheduler stop refuses while a retired import source call is in flight',async()=>{
 const f=await sqlFixture();let release;try{
  await configureLocalStop(f);let entered;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  Object.assign(f.env,{RETIRED_IMPORT_ENABLED:'true',RETIRED_TARGET_OBJECT_ID:'c'.repeat(64),RETIRED_IMPORT_KEY:Buffer.alloc(32,42).toString('base64'),RETIRED_IMPORT_JOURNAL:{},RETIRED_EXPORT:{async readStart(){entered();await held;throw Error('fixture export refused');}},RETIRED_GATE:{}});
  const pending=f.scheduler.retiredBegin({exportId:'11111111-1111-4111-8111-111111111111',lease:{}});await started;
  await assert.rejects(f.scheduler.stopLocalWrites({epoch:1}),/invocation in flight/);
  await assert.rejects(f.scheduler.prepareFencedRestore({id:'22222222-2222-4222-8222-222222222222'}),/invocation in flight/);
  release();await assert.rejects(pending,/fixture export refused/);await f.scheduler.stopLocalWrites({epoch:1});
 }finally{release?.();f.db.close();}
});

test('Scheduler stop waits for in-flight restore verification before any remote record',async()=>{
 const f=await readyFixture();let release;try{
  await configureLocalStop(f);let entered,records=0;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.RESTORE_CONTROL.authorizeRestoreVerification=async()=>{entered();await held;throw Error('fixture verification refused');};
  f.env.RESTORE_CONTROL.recordRestoreVerified=async()=>{records++;};
  const pending=f.scheduler.verifyFencedRestore({id:'11111111-1111-4111-8111-111111111111'});await started;
  await assert.rejects(f.scheduler.stopLocalWrites({epoch:1}),/invocation in flight/);
  release();await assert.rejects(pending,/fixture verification refused/);assert.equal(records,0);await f.scheduler.stopLocalWrites({epoch:1});
 }finally{release?.();f.db.close();}
});

test('an admission finish acknowledgement cannot erase a changed local intent', async () => {
 const f=await readyFixture();
 try {
  f.env.V2_OPERATIONS.finish=async()=>{f.storage.sql.exec("UPDATE v2_scheduler_admission SET phase='active' WHERE singleton=1");};
  await assert.rejects(f.scheduler.configure(config,'finish-changed'),/admission differs/);
  assert.equal(f.db.prepare('SELECT phase FROM v2_scheduler_admission').get().phase,'active');
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedules WHERE path=?').get(config.path).n,1);
 } finally {f.db.close();}
});

test('a cancelled reply cannot clear a changed beginning intent', async () => {
 const f=await readyFixture();
 try {
  f.storage.sql.exec("INSERT INTO v2_scheduler_admission VALUES(1,?,?,?,?,?)",'cancelled','scheduler-configure','cap:v1:'+'a'.repeat(64),1,'beginning');
  f.env.V2_OPERATIONS.reconcile=async()=>{f.storage.sql.exec("UPDATE v2_scheduler_admission SET phase='active' WHERE singleton=1");return {state:'cancelled',epoch:1};};
  await assert.rejects(f.scheduler.reconcileAdmission(),/beginning intent changed/);
  assert.equal(f.db.prepare('SELECT phase FROM v2_scheduler_admission').get().phase,'active');
 } finally {f.db.close();}
});

test('an interrupted history recorder remains fenced without a quiescence proof', async () => {
  const f = await readyFixture();
  f.env.DELTA_AUTHORITY.recordSchedulerDelta = async () => { throw new Error('lost recorder acknowledgement'); };
  await assert.rejects(f.scheduler.configure(config, 'configure'), /lost recorder/);
  await assert.rejects(f.scheduler.reconcileAdmission(), /independent quiescence/);
  assert.equal(f.db.prepare('SELECT phase FROM v2_scheduler_admission').get().phase, 'active');
  const status = await f.scheduler.historyRecoveryStatus();
  assert.equal(status.state,'ambiguous'); assert.equal(status.dispatchRecorded,true); assert.equal(status.revision,3); assert.match(status.commitment,/^hmac-sha256:v2:[0-9a-f]{64}$/);
  assert.equal(status.recoveryAuthorized,false);
  const capability=f.db.prepare('SELECT capability FROM v2_scheduler_admission').get().capability;
  assert.ok(!JSON.stringify(status).includes(capability));
  let init; f.scheduler = new RotationSchedulerV2({ storage: f.storage, id:{toString(){return 'c'.repeat(64);}}, blockConcurrencyWhile(fn) { init = fn(); } }, f.env); await init;
  assert.deepEqual(await f.scheduler.historyRecoveryStatus(),status);
  const original=f.db.prepare('SELECT delta FROM v2_scheduler_dispatch').get().delta;
  f.db.prepare('UPDATE v2_scheduler_dispatch SET delta=?').run(original+' ');
  await assert.rejects(f.scheduler.historyRecoveryStatus(), /history recovery state invalid/);
  f.db.prepare('UPDATE v2_scheduler_dispatch SET delta=?').run(original+' ');
  f.db.prepare('UPDATE v2_scheduler_outbox SET delta=?').run(original+' ');
  await assert.rejects(f.scheduler.historyRecoveryStatus(), /dispatch commitment invalid/);
  f.db.prepare('UPDATE v2_scheduler_dispatch SET delta=?').run(original);
  f.db.prepare('UPDATE v2_scheduler_outbox SET delta=?').run(original);
  await assert.rejects(f.scheduler.reconcileAdmission(), /independent quiescence/);
  f.db.close();
});

test('uncertain authority calls preserve the durable outbox and admission', async () => {
  const f = await readyFixture();
  f.env.DELTA_AUTHORITY.recordSchedulerDelta = async () => { throw new Error('uncertain'); };
  await assert.rejects(f.scheduler.configure(config, 'configure'), /uncertain/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_outbox').get().n, 1);
  assert.equal(f.calls.filter(call => call[0] === 'finish').length, 1); // only configure finished
  f.db.close();
});

test('a valid-shaped or valid HMAC for different delta cannot acknowledge the outbox', async () => {
  const f = await readyFixture();
  const signing = await crypto.subtle.importKey('raw', Buffer.from(key, 'base64'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  f.env.DELTA_AUTHORITY.recordSchedulerDelta = async input => {
    const fields = ['cygnus.scheduler-history.authority-event.v1', baseId.sourceNamespace, baseId.targetNamespace, baseId.migrationId, 'anchor-one', 2, f.evidence.finalCommitment, input.revision, f.evidence.genesis, input.delta + ' '];
    return { revision: input.revision, digest: 'hmac-sha256:v2:' + hex(await crypto.subtle.sign('HMAC', signing, encoder.encode(JSON.stringify(fields)))) };
  };
  await assert.rejects(f.scheduler.configure(config, 'configure'), /receipt invalid/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_outbox').get().n, 1);
  assert.equal(f.db.prepare('SELECT acknowledged_revision AS n FROM v2_scheduler_control').get().n, 2);
  assert.equal(f.calls.filter(call => call[0] === 'finish').length, 1);
  f.db.close();
});

test('oversized mutations roll back state and trigger-captured rows atomically', async () => {
  const f = await readyFixture();
  await assert.rejects(f.scheduler.configure({ ...config, probeUrl: 'x'.repeat(600_000) }, 'oversized'), /change limit exceeded|delta oversized/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM schedules WHERE path = ?').get(config.path).n, 0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_dirty').get().n, 0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_outbox').get().n, 0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM audit_outbox').get().n, 0);
  f.db.close();
});

test('Scheduler stops before exceeding authenticated audit restore capacity',async()=>{
  const f=await readyFixture();
  try {
    for(let i=0;i<32;i++) await f.scheduler.configure({...config,intervalSeconds:8000+i},`capacity-${i}`);
    assert.equal(f.db.prepare('SELECT revision FROM history_revision').get().revision,34);
    const before=f.db.prepare('SELECT config FROM schedules WHERE path=?').get(config.path).config;
    await assert.rejects(f.scheduler.configure({...config,intervalSeconds:9999},'overflow'),/audit restore capacity/);
    assert.equal(f.db.prepare('SELECT config FROM schedules WHERE path=?').get(config.path).config,before);
    assert.equal(f.db.prepare('SELECT count(*) n FROM audit_identities').get().n,32);
    assert.equal(f.db.prepare('SELECT count(*) n FROM audit_outbox').get().n,32);
    assert.equal(f.db.prepare('SELECT count(*) n FROM v2_scheduler_admission').get().n,0);
  } finally {f.db.close();}
});

test('v2 restore consumes independent permit and records exact undo before aborting', async () => {
  const f = await sqlFixture(), events = [], id = '11111111-1111-4111-8111-111111111111';
  f.env.RESTORE_CONTROL = { async consumeRestore(input) { events.push(['consume', input.id]); return { bookmark: 'a' }; },
    async recordRestoreBaseline(input) { events.push(['baseline', input.bookmark]); }, async recordRestoreUndo(input) { events.push(['undo', input.bookmark]); } };
  await assert.rejects(f.scheduler.applyRestore({ id }), /requires fenced restore/);
  await assert.rejects(f.scheduler.applyFencedRestore({ id }), /independent fence remains held/);
  assert.deepEqual(events, [['consume', id], ['baseline', 'z'], ['undo', 'undo']]);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM cygnus_v2_restore_markers').get().n, 1);
  f.db.close();
});

test('lost undo acknowledgement still aborts and restore verification rejects a remaining marker', async () => {
  const f = await sqlFixture(), id = '22222222-2222-4222-8222-222222222222';
  let verified = false;
  f.env.RESTORE_CONTROL = { async consumeRestore() { return { bookmark: 'a' }; }, async recordRestoreBaseline() {}, async recordRestoreUndo() { throw new Error('uncertain undo'); },
    async authorizeRestoreVerification() {}, async recordRestoreVerified() { verified = true; } };
  await assert.rejects(f.scheduler.applyFencedRestore({ id }), /independent fence remains held/);
  await assert.rejects(f.scheduler.verifyFencedRestore({ id }), /marker remains/);
  assert.equal(verified, false);
  f.db.close();
});

async function bootstrapFixture(extraRevisions=0,twoJobs=false,extraPadding=0,jobPadding=0,lastSnapshot=null) {
  const f = await sqlFixture();
  const schedules = Array.from({ length: 20 }, (_, i) => {
    const item = { ...config, path: `access/item-${String(i).padStart(2, '0')}`, serviceTokenId: i.toString(16).padStart(36, '0'), ...(i===0 && extraPadding ? {probeUrl:'\\'.repeat(extraPadding)} : {}) };
    return { path: item.path, config: JSON.stringify(item), next_due: 1000 + i };
  });
  const historical = { id: 'job-old', path: 'access/old', state: 'complete', job: JSON.stringify({ ...config, path: 'access/old', jobId: 'job-old', state: 'complete', createdAt: 1, previousExpiresAt: 1, ...(jobPadding?{probeUrl:'\\'.repeat(jobPadding)}:{}) }) };
  const initialJobs=typeof twoJobs==='number'?Array.from({length:twoJobs},(_,i)=>{const id=`job-${String(i).padStart(3,'0')}`;return {...historical,id,job:JSON.stringify({...JSON.parse(historical.job),jobId:id})};}):twoJobs?[historical,{...historical,id:'job-old-two',job:JSON.stringify({...JSON.parse(historical.job),jobId:'job-old-two'})}]:[historical];
  const snapshots = [JSON.stringify({ schedules: [], pendingSchedules: [], jobs: initialJobs, adoption: [] }),
    lastSnapshot ?? JSON.stringify({ schedules, pendingSchedules: [{ path: schedules[0].path, config: schedules[0].config }], jobs: [], adoption: [] })];
  for(let i=0;i<extraRevisions;i++) snapshots.push(snapshots[1]);
  const objects = new Map(); let previous = null;
  for (let i = 0; i < snapshots.length; i++) {
    const value = await createSchedulerHistorySegment({ ...baseId, firstRevision: i + 1, previousCommitment: previous }, [{ revision: i + 1, snapshot: snapshots[i] }], key);
    previous = JSON.parse(value).at(-1);
    objects.set(`scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/${i + 1}.json`, value);
  }
  const evidence = await proof(snapshots.length, previous);
  Object.assign(f.env, { MIGRATION_SOURCE: baseId.sourceNamespace, MIGRATION_TARGET: baseId.targetNamespace, MIGRATION_ID: baseId.migrationId,
    MIGRATION_EPOCH: '3', MIGRATION_KEY_ID: baseId.keyId, MIGRATION_ANCHOR_ID: 'anchor-one', MIGRATION_ANCHOR_KEY_ID: 'anchor-key',
    MIGRATION_ANCHOR_PUBLIC_KEY: evidence.anchorPublic, MIGRATION_RECEIPT_KEY_ID: 'receipt-key', MIGRATION_RECEIPT_PUBLIC_KEY: evidence.receiptPublic,
    MIGRATION_HISTORY_KEY: key, MIGRATION_ARCHIVE: { async get(name) { const value = objects.get(name); return value === undefined ? null : { size: Buffer.byteLength(value), body: value }; }, async list({prefix,limit}) {const keys=[...objects.keys()].filter(x=>x.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};} } });
  f.env.MIGRATION_SOURCE_EVIDENCE = { async observe() { return {sourceOperationsIdentity:'sha256:'+'f'.repeat(64),sourceNamespace:baseId.sourceNamespace,targetNamespace:baseId.targetNamespace,admissionId:'admission',epoch:baseId.epoch,operationsBookmark:'ops-bookmark',schedulerBookmark:'scheduler-bookmark',end:snapshots.length,maintenance:true,outstanding:1,schedulerPending:0,schedulerAuditPending:0,schedulerRebased:false,schedulerMatchesLedger:true}; } };
  f.env.DELTA_AUTHORITY.current = async () => ({ revision: snapshots.length, digest: evidence.genesis, anchorId: 'anchor-one', restoreAuthorized: false });
  return { ...f, evidence, objects, snapshots };
}

async function readyFixture(withHistory=false,extraRevisions=0,twoJobs=false,lastSnapshot=null) {
  const f = await bootstrapFixture(extraRevisions,twoJobs,0,0,lastSnapshot);
  await f.scheduler.bootstrapBegin(f.evidence);
  for(let i=0;i<2+extraRevisions;i++) await f.scheduler.bootstrapVerifyNext();
  await f.scheduler.bootstrapImportBatch(); if(!lastSnapshot) await f.scheduler.bootstrapImportBatch();
  if(withHistory) {
    await f.scheduler.bootstrapHistoryBegin();
    for(let n=0;n<20 && (await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';n++) await f.scheduler.bootstrapHistoryNext();
    assert.equal((await f.scheduler.bootstrapHistoryStatus()).phase,'indexed');
  }
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready = 1 WHERE id = 1'); // Test-only simulation; no activation API exists.
  const signing = await crypto.subtle.importKey('raw', Buffer.from(key, 'base64'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const baseRevision=2+extraRevisions;let previous = f.evidence.genesis, revision = baseRevision;
  const history=new Map(),prefix=`v2-history-authority/${baseId.targetNamespace}/${baseId.migrationId}/`;
  history.set(prefix+'0000000000000000.json',JSON.stringify(['cygnus.scheduler-history.authority-event.v1','genesis',baseId.sourceNamespace,baseId.targetNamespace,baseId.migrationId,'anchor-one',baseRevision,f.evidence.finalCommitment,previous]));
  f.env.RESTORE_HISTORY_ARCHIVE={async get(name){const value=history.get(name);return value===undefined?null:{size:Buffer.byteLength(value),body:value};},async list({prefix,limit}){const keys=[...history.keys()].filter(x=>x.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
  f.env.DELTA_AUTHORITY.current = async () => ({ revision, digest: previous, anchorId: 'anchor-one', restoreAuthorized: false });
  f.env.DELTA_AUTHORITY.recordSchedulerDelta = async input => {
    f.calls.push(['record', input]);
    const fields = ['cygnus.scheduler-history.authority-event.v1', baseId.sourceNamespace, baseId.targetNamespace, baseId.migrationId, 'anchor-one', baseRevision, f.evidence.finalCommitment, input.revision, previous, input.delta];
    previous = 'hmac-sha256:v2:' + hex(await crypto.subtle.sign('HMAC', signing, encoder.encode(JSON.stringify(fields))));
    revision = input.revision;
    history.set(prefix+String(revision-baseRevision).padStart(16,'0')+'.json',JSON.stringify([...fields,previous]));
    return { revision: input.revision, digest: previous };
  };
  return {...f,history,prefix};
}

async function restoreHistoryFixture(extraRevisions=0,twoJobs=false) {
 const f=await readyFixture(true,extraRevisions,twoJobs),id='11111111-1111-4111-8111-111111111111';let authorized=true,recorded=0;
 f.env.RESTORE_CONTROL={async authorizeRestoreVerification(){if(!authorized)throw Error('restore fence changed');},async recordRestoreVerified(){recorded++;}};
 return {...f,id,setAuthorized(value){authorized=value;},recorded:()=>recorded};
}

test('real Scheduler and authority retain and verify authenticated audit rows',async()=>{
 const f=await restoreHistoryFixture(),db=new DatabaseSync(':memory:'),objects=new Map();
 const storage={sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}};
 const archive={async get(k){const body=objects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async head(k){return objects.has(k)?{}:null;},async put(k,body){if(objects.has(k))return null;objects.set(k,body);return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
 const expected={...baseId,anchorId:'anchor-one',anchorKeyId:'anchor-key',anchorPublicKey:f.evidence.anchorPublic,receiptKeyId:'receipt-key',receiptPublicKey:f.evidence.receiptPublic,historyKey:key};
 const gate={async assertHistory(a){if(a.kind!=='scheduler-v2-history-drain')throw Error('wrong admission');},async assertHistoryReconcile(){},async assertAuditRead(a){if(a.kind!=='scheduler-v2-read')throw Error('wrong admission');},async assertAuditDelivery(a){if(a.kind!=='scheduler-v2-audit-drain')throw Error('wrong admission');}};
 const authority=new V2HistoryAuthority(storage,archive,expected,gate);
 try {
  const boot=await authority.bootstrap(f.evidence);assert.equal(boot.digest,f.evidence.genesis);
  f.env.DELTA_AUTHORITY=authority;f.env.RESTORE_HISTORY_ARCHIVE={async get(k){const item=await archive.get(k);return item?{size:item.size,body:await item.text()}:null;},list:archive.list};
  await f.scheduler.configure({...config,path:'access/real-authority'},'real-authority');
  assert.equal((await authority.current()).revision,3);
  assert.equal(f.db.prepare('SELECT count(*) n FROM audit_identities').get().n,1);
  assert.equal(f.db.prepare('SELECT count(*) n FROM audit_outbox').get().n,1);
  assert.equal((await f.scheduler.auditEvents()).length,1);
  // SQLite BINARY and JS order supplementary and private-use Unicode differently.
  await f.scheduler.configure({...config,path:'access/unicode-one',serviceTokenId:'a'.repeat(36)},'\ue000');
  await f.scheduler.configure({...config,path:'access/unicode-two',serviceTokenId:'c'.repeat(36)},'\u{10000}');
  const audit=await f.scheduler.auditEvents();
  assert.equal(audit.length,3);
  assert.deepEqual(audit.map(row=>row.id),audit.map(row=>row.id).sort());
  await f.scheduler.verifyFencedRestore({id:f.id});assert.equal(f.recorded(),1);
  const entry=f.db.prepare('SELECT id,event FROM audit_outbox').get();
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE audit_outbox SET event=? WHERE id=?').run('{}',entry.id);f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/rows differ/);
  await assert.rejects(f.scheduler.auditEvents(),/audit state differs/);
  assert.equal(f.db.prepare('SELECT count(*) n FROM v2_scheduler_admission').get().n,0);
 } finally {db.close();f.db.close();}
});

test('fenced restore verifies the imported baseline against independent genesis and current authority',async()=>{
 const f=await restoreHistoryFixture();
 try {
  await f.scheduler.verifyFencedRestore({id:f.id});assert.equal(f.recorded(),1);
  assert.equal(f.db.prepare('SELECT count(*) n FROM scheduler_target_jobs').get().n,1);
  const indexRow=f.db.prepare('SELECT * FROM scheduler_target_jobs WHERE job_id=?').get('job-old');
  f.db.prepare('UPDATE scheduler_target_jobs SET payload_tag=? WHERE job_id=?').run('f'.repeat(64),'job-old');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/historical index differs/);
  f.db.prepare('UPDATE scheduler_target_jobs SET payload_tag=? WHERE job_id=?').run(indexRow.payload_tag,'job-old');
  const historical=`scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/1.json`,archived=f.objects.get(historical);
  f.objects.delete(historical);await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/archive unavailable/);f.objects.set(historical,archived);
  const extra=`scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/unexpected.json`;
  f.objects.set(extra,'{}');await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/inventory differs/);f.objects.delete(extra);
  f.history.set(f.prefix+'extra.json','{}');await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/inventory differs/);f.history.delete(f.prefix+'extra.json');
  const listing=f.env.MIGRATION_ARCHIVE.list;f.env.MIGRATION_ARCHIVE.list=async input=>({...await listing(input),truncated:undefined});
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/inventory differs/);
  let reads=0;f.env.MIGRATION_ARCHIVE.list=async input=>{if(++reads===2)f.objects.set(extra,'{}');return listing(input);};
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/inventory differs/);f.objects.delete(extra);f.env.MIGRATION_ARCHIVE.list=listing;
  assert.equal(f.db.prepare('SELECT ready FROM v2_scheduler_control').get().ready,1);
  f.history.delete(f.prefix+'0000000000000000.json');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/archive unavailable/);assert.equal(f.recorded(),1);
 }finally{f.db.close();}
});

test('restored Scheduler and audit rows must match the authenticated high-water chain',async()=>{
 const f=await restoreHistoryFixture();
 try {
  const next={...config,path:'access/new'};
  await f.scheduler.configure(next,'first');await f.scheduler.activate(next,'second');
  assert.equal((await f.env.DELTA_AUTHORITY.current()).revision,4);
  await f.scheduler.verifyFencedRestore({id:f.id});assert.equal(f.recorded(),1);
  const first=f.prefix+'0000000000000001.json',second=f.prefix+'0000000000000002.json',a=f.history.get(first),b=f.history.get(second);
  f.history.delete(first);await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/archive unavailable/);f.history.set(first,a);
  f.history.set(first,b);await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/chain differs/);f.history.set(first,a);
  const altered=JSON.parse(b);altered[10]='hmac-sha256:v2:'+'f'.repeat(64);f.history.set(second,JSON.stringify(altered));
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/authentication failed/);f.history.set(second,b);
  f.db.prepare('UPDATE v2_scheduler_control SET acknowledged_digest=?').run('hmac-sha256:v2:'+'f'.repeat(64));
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/high-water differs/);
  f.db.prepare('UPDATE v2_scheduler_control SET acknowledged_digest=?').run((await f.env.DELTA_AUTHORITY.current()).digest);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE schedules SET next_due=next_due+1 WHERE path=?').run('access/item-00');f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/rows differ/);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE schedules SET next_due=next_due-1 WHERE path=?').run('access/item-00');f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  const stored=f.db.prepare('SELECT id,event FROM audit_outbox ORDER BY id LIMIT 1').get();
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('DELETE FROM audit_outbox WHERE id=?').run(stored.id);f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/rows differ/);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('INSERT INTO audit_outbox VALUES (?,?)').run(stored.id,stored.event);f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE audit_identities SET event=? WHERE id=?').run('{}',stored.id);f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/rows differ/);
  // A restore to an older valid revision cannot silently lose later audits.
  f.db.prepare('UPDATE v2_scheduler_control SET acknowledged_revision=2,acknowledged_digest=?').run(f.evidence.genesis);
  f.db.exec('UPDATE history_revision SET revision=2');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/audit tail requires reconciliation/);
  assert.equal(f.recorded(),1);
 }finally{f.db.close();}
});

test('restored verification fails closed for advanced heads, untrusted state, and fence changes',async()=>{
 const f=await restoreHistoryFixture();
 try {
  f.db.exec('UPDATE history_revision SET revision=3; UPDATE v2_scheduler_control SET acknowledged_revision=3');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/authority unavailable/);
  f.db.exec('UPDATE history_revision SET revision=2; UPDATE v2_scheduler_control SET acknowledged_revision=2');
  f.db.exec('CREATE TABLE unexpected_restore_state (value TEXT)');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/unsupported schema/);f.db.exec('DROP TABLE unexpected_restore_state');
  f.db.exec('ALTER TABLE scheduler_target_import RENAME TO saved_import; CREATE TABLE scheduler_target_import (id INTEGER PRIMARY KEY, state TEXT NOT NULL); INSERT INTO scheduler_target_import SELECT * FROM saved_import; DROP TABLE saved_import');
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/schema differs/);
  f.db.exec('ALTER TABLE scheduler_target_import RENAME TO saved_import; CREATE TABLE scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL); INSERT INTO scheduler_target_import SELECT * FROM saved_import; DROP TABLE saved_import');
  f.db.exec('PRAGMA ignore_check_constraints=ON');
  f.db.prepare('INSERT INTO v2_scheduler_control VALUES (2,1,2,?)').run(f.evidence.genesis);
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/singleton state differs/);
  f.db.exec('DELETE FROM v2_scheduler_control WHERE id=2; PRAGMA ignore_check_constraints=OFF');
  f.db.exec("UPDATE v2_scheduler_control SET ready=0; INSERT INTO audit_outbox VALUES ('unsettled','{}'); UPDATE v2_scheduler_control SET ready=1");
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/rows differ/);f.db.exec("UPDATE v2_scheduler_control SET ready=0; DELETE FROM audit_outbox; UPDATE v2_scheduler_control SET ready=1");
  const current=f.env.DELTA_AUTHORITY.current;let count=0;
  f.env.DELTA_AUTHORITY.current=async()=>{const x=await current();return ++count===2?{...x,digest:'hmac-sha256:v2:'+'e'.repeat(64)}:x;};
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/verification changed/);
  assert.equal(f.recorded(),0);
 }finally{f.db.close();}
});

test('restore archive call limit includes all four inventory lists',async()=>{
 const f=await restoreHistoryFixture(2);
 try {
  const bounded=f.env.DELTA_AUTHORITY.current;
  f.env.DELTA_AUTHORITY.current=async()=>({...await bounded(),revision:36});
  await assert.rejects(f.scheduler.verifyFencedRestore({id:f.id}),/exceeds bound/);
  assert.equal(f.recorded(),0);
 }finally{f.db.close();}
});

test('signed bootstrap verifies ordered archives and imports final state in resumable bounded batches while closed', async () => {
  const f = await bootstrapFixture();
  await f.scheduler.bootstrapBegin(f.evidence);
  await f.scheduler.bootstrapVerifyNext();
  assert.equal((await f.scheduler.bootstrapStatus()).revision, 2);
  await f.scheduler.bootstrapVerifyNext();
  assert.equal((await f.scheduler.bootstrapStatus()).phase, 'importing');
  await f.scheduler.bootstrapImportBatch();
  assert.equal((await f.scheduler.bootstrapStatus()).cursor, 16);
  let init; f.scheduler = new RotationSchedulerV2({ storage: f.storage, id:{toString(){return 'c'.repeat(64);}}, blockConcurrencyWhile(fn) { init = fn(); }, abort(reason) { throw new Error(reason); } }, f.env); await init;
  await f.scheduler.bootstrapImportBatch();
  assert.deepEqual(await f.scheduler.bootstrapStatus(), { phase: 'imported', revision: 2, cursor: 21, activationAuthorized: false });
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM schedules').get().n, 20);
  assert.equal(f.db.prepare('SELECT revision AS n FROM history_revision').get().n, 2);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_scheduler_dirty').get().n, 0);
  await f.scheduler.bootstrapHistoryBegin();
  for (let i = 0; i < 10 && (await f.scheduler.bootstrapHistoryStatus()).phase !== 'indexed'; i++) await f.scheduler.bootstrapHistoryNext();
  assert.equal((await f.scheduler.bootstrapHistoryStatus()).phase, 'indexed');
  const observation = await f.scheduler.bootstrapHistoricalJob({ jobId: 'job-old' });
  assert.equal(observation.job.jobId, 'job-old');
  assert.equal(observation.absenceAuthoritative, false);
  assert.equal((await f.scheduler.bootstrapHistoricalJob({ jobId: 'missing' })).absenceAuthoritative, false);
  await assert.rejects(f.scheduler.configure(config), /not bootstrapped/);
  await assert.rejects(f.scheduler.getSchedule('access/item-00'), /not bootstrapped/);
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready = 1 WHERE id = 1'); // exercise the fail-closed live lookup only
  await assert.rejects(f.scheduler.get('unknown-job'), /historical job requires reconciliation/);
  f.db.close();
});

test('bootstrap rejects altered archive, authority drift and nonempty target before importing', async () => {
  const f = await bootstrapFixture();
  const current = f.env.DELTA_AUTHORITY.current;
  f.env.DELTA_AUTHORITY.current = async () => ({ revision: 2, digest: 'hmac-sha256:v2:' + 'd'.repeat(64), anchorId: 'anchor-one', restoreAuthorized: false });
  await assert.rejects(f.scheduler.bootstrapBegin(f.evidence), /genesis invalid/);
  f.env.DELTA_AUTHORITY.current = current;
  f.storage.sql.exec("INSERT INTO schedules(path,config,next_due) VALUES ('existing','{}',1)");
  await assert.rejects(f.scheduler.bootstrapBegin(f.evidence), /target is not empty/);
  f.storage.sql.exec('DELETE FROM schedules');
  await f.scheduler.bootstrapBegin(f.evidence);
  const name = `scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/1.json`;
  const original = f.objects.get(name); f.objects.set(name, original.replace('pendingSchedules', 'pendingScheduleX'));
  await assert.rejects(f.scheduler.bootstrapVerifyNext(), /invalid or unverifiable/);
  f.objects.set(name, original);
  f.env.DELTA_AUTHORITY.current = async () => ({ revision: 3, digest: 'hmac-sha256:v2:' + 'd'.repeat(64), anchorId: 'anchor-one', restoreAuthorized: false });
  await assert.rejects(f.scheduler.bootstrapVerifyNext(), /authority changed/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM schedules').get().n, 0);
  f.db.close();
});

test('replacement evidence reads job and adoption under a current v2 authority admission',async()=>{
 const f=await readyFixture();const id='11111111-1111-4111-8111-111111111111',job={...config,jobId:id,state:'complete',createdAt:1,previousExpiresAt:1};
 try{
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0');
  f.storage.sql.exec('INSERT INTO jobs VALUES (?,?,?,?)',id,config.path,'complete',JSON.stringify(job));
  f.storage.sql.exec('INSERT INTO adoption VALUES (?,?,?,?,?,?)',config.path,1,id,1000,JSON.stringify(config.consumers),JSON.stringify(config.consumers));
  f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1');
  const result=await f.scheduler.replacementEvidence({jobId:id});assert.equal(result.job.jobId,id);assert.equal(result.adoption.jobId,id);assert.equal(result.adoption.acknowledgements.length,1);assert.equal(result.revision,2);assert.equal(result.digest,f.evidence.genesis);
  f.env.DELTA_AUTHORITY.current=async()=>({revision:3,digest:f.evidence.genesis,anchorId:'anchor-one',restoreAuthorized:false});
  await assert.rejects(f.scheduler.replacementEvidence({jobId:id}),/authority diverged/);
 }finally{f.db.close();}
});

test('replacement observer binding is pinned to its configured job and exposes no mutations',async()=>{
 const id='11111111-1111-4111-8111-111111111111';let calls=0;
 const entry=new SchedulerV2ReplacementEvidence({}, {REPLACEMENT_EVIDENCE_JOB_ID:id,SCHEDULER_V2:{getByName(){return {replacementEvidence(input){calls++;return input;}}}}});
 assert.throws(()=>entry.observe({jobId:'22222222-2222-4222-8222-222222222222'}),/job differs/);
 assert.deepEqual(await entry.observe({jobId:id}),{jobId:id});assert.equal(calls,1);assert.equal(entry.applyRestore,undefined);
});

test('bootstrap refuses a stale or changed source fence without advancing its durable cursor',async()=>{
  const f=await bootstrapFixture();
  await f.scheduler.bootstrapBegin(f.evidence);
  const original=f.env.MIGRATION_SOURCE_EVIDENCE.observe;
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>({...await original(),operationsBookmark:'stale-bookmark'});
  await assert.rejects(f.scheduler.bootstrapVerifyNext(),/source fence changed/);
  assert.equal(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state.includes('"revision":1'),true);
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>({...await original(),maintenance:false});
  await assert.rejects(f.scheduler.bootstrapVerifyNext(),/source fence changed/);
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=original;
  await f.scheduler.bootstrapVerifyNext();
  f.db.close();
});

test('private bootstrap indexes and paginates historical lookup across 19 fenced revisions',async()=>{
  const f=await bootstrapFixture(17);
  await f.scheduler.bootstrapBegin(f.evidence);
  for(let revision=1;revision<=19;revision++) await f.scheduler.bootstrapVerifyNext();
  while((await f.scheduler.bootstrapStatus()).phase==='importing') await f.scheduler.bootstrapImportBatch();
  await f.scheduler.bootstrapHistoryBegin();
  for(let pages=0;pages<50 && (await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';pages++) await f.scheduler.bootstrapHistoryNext();
  assert.equal((await f.scheduler.bootstrapHistoryStatus()).phase,'indexed');
  await assert.rejects(f.scheduler.bootstrapHistoricalJob({jobId:'job-old'}),/use paged lookup/);
  const input={id:'history-one',jobId:'job-old'};
  await f.scheduler.bootstrapHistoricalLookupBegin(input);
  const originalObserve=f.env.MIGRATION_SOURCE_EVIDENCE.observe;
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>({...await originalObserve(),schedulerBookmark:'stale'});
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:1}),/source fence changed/);
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=originalObserve;
  assert.equal((await f.scheduler.bootstrapHistoricalLookupStatus(input)).nextRevision,1);
  for(let revision=1;revision<=19;revision++) await f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:revision});
  const result=await f.scheduler.bootstrapHistoricalLookupStatus(input);
  assert.equal(result.phase,'complete'); assert.equal(result.job.jobId,'job-old'); assert.equal(result.throughRevision,19);
  assert.equal(result.currentSourceVerified,false); assert.equal(result.activationAuthorized,false);
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>({maintenance:false});
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupStatus(input),/source fence changed/);
  f.db.close();
});

async function importedWithHistory() {
  const f=await bootstrapFixture();
  await f.scheduler.bootstrapBegin(f.evidence);
  await f.scheduler.bootstrapVerifyNext(); await f.scheduler.bootstrapVerifyNext();
  while((await f.scheduler.bootstrapStatus()).phase==='importing') await f.scheduler.bootstrapImportBatch();
  await f.scheduler.bootstrapHistoryBegin();
  return f;
}

test('source drift during index archive read durably fences any advanced cursor',async()=>{
  const f=await importedWithHistory(), observe=f.env.MIGRATION_SOURCE_EVIDENCE.observe, get=f.env.MIGRATION_ARCHIVE.get;
  const preBootstrap=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap WHERE id=1').get().state);
  const schema=f.db.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name LIMIT 129").all();
  const imports=f.db.prepare('SELECT id,state FROM scheduler_target_import LIMIT 2').all(),jobs=f.db.prepare('SELECT job_id,revision,ordinal,identity_tag,payload_tag,segment_commitment,previous_commitment FROM scheduler_target_jobs ORDER BY job_id LIMIT 513').all(),lookup=f.db.prepare('SELECT id,state,mac FROM scheduler_target_lookup LIMIT 2').all();
  f.env.MIGRATION_ARCHIVE.get=async name=>{const value=await get(name); f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>({...await observe(),operationsBookmark:'changed'}); return value;};
  await assert.rejects(f.scheduler.bootstrapHistoryNext(),/source fence changed/);
  assert.equal(JSON.parse(f.db.prepare('SELECT state FROM scheduler_target_import').get().state).phase,'indexing');
  const stored=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state,guard=JSON.parse(stored).historyGuard;
  assert.equal(guard.operation,'history-next');assert.equal(guard.version,'cygnus.scheduler.index-guard.v2');assert.deepEqual(guard.action,{kind:'segment',revision:1});
  assert.match(guard.preCommitment,/^hmac-sha256:v2:[0-9a-f]{64}$/);assert.match(guard.tag,/^hmac-sha256:v2:[0-9a-f]{64}$/);
  const before=JSON.stringify(['cygnus.scheduler.index-observation.v1','c'.repeat(64),guard.id,preBootstrap,schema,imports,jobs,lookup]);
  assert.equal(guard.preProjection,before);
  const proofKey=await crypto.subtle.importKey('raw',Buffer.alloc(32,22),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  assert.equal(await crypto.subtle.verify('HMAC',proofKey,Buffer.from(guard.preCommitment.slice('hmac-sha256:v2:'.length),'hex'),encoder.encode(JSON.stringify(['cygnus.scheduler.index-guard.pre-state.v2',before]))),true);
  assert.equal(await crypto.subtle.verify('HMAC',proofKey,Buffer.from(guard.tag.slice('hmac-sha256:v2:'.length),'hex'),encoder.encode(JSON.stringify(['cygnus.scheduler.index-guard.v2','c'.repeat(64),guard.id,guard.operation,guard.action,guard.preCommitment]))),true);
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=observe;
  for(const edit of [g=>{g.action.revision=2;},g=>{g.preCommitment='hmac-sha256:v2:'+'f'.repeat(64);},g=>{g.operation='lookup-next';},g=>{delete g.version;}]) {
    const forged=JSON.parse(stored);edit(forged.historyGuard);f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=?').run(JSON.stringify(forged));
    await assert.rejects(f.scheduler.observeIndexGuard(),/legacy or invalid|invalid history guard/);
  }
  const legacy=JSON.parse(stored);legacy.historyGuard={id:guard.id,operation:guard.operation};
  f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=?').run(JSON.stringify(legacy));
  await assert.rejects(f.scheduler.observeIndexGuard(),/legacy or invalid history guard/);
  await assert.rejects(f.scheduler.bootstrapHistoryStatus(),/history page requires reconciliation/);
  f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=?').run(stored);
  await assert.rejects(f.scheduler.bootstrapHistoryStatus(),/history page requires reconciliation/);
  await assert.rejects(f.scheduler.bootstrapHistoryNext(),/history page requires reconciliation/);
  let init; f.scheduler=new RotationSchedulerV2({storage:f.storage,id:{toString(){return 'c'.repeat(64);}},blockConcurrencyWhile(fn){init=fn();}},f.env); await init;
  assert.equal((await f.scheduler.observeIndexGuard()).id,guard.id);
  assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard.preProjection,guard.preProjection);
  await assert.rejects(f.scheduler.bootstrapStatus(),/history page requires reconciliation/);
  f.db.close();
});

test('history-begin retains exact pre-schema state before creating index tables',async()=>{
 const f=await bootstrapFixture();await f.scheduler.bootstrapBegin(f.evidence);await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapVerifyNext();
 while((await f.scheduler.bootstrapStatus()).phase==='importing') await f.scheduler.bootstrapImportBatch();
 assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name LIKE 'scheduler_target_%'").get().n,0);
 const before=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state),transaction=f.storage.transactionSync.bind(f.storage);let injected=false;
 f.storage.transactionSync=fn=>{if(!injected && fn.toString().includes('INSERT INTO scheduler_target_import')){injected=true;throw Error('injected post-schema crash');}return transaction(fn);};
 await assert.rejects(f.scheduler.bootstrapHistoryBegin(),/injected post-schema crash/);
 const guard=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard;
 assert.equal(guard.version,'cygnus.scheduler.index-guard.v2');assert.deepEqual(guard.action,{kind:'history-begin'});
 const pre=JSON.parse(guard.preProjection);assert.deepEqual(pre[3],before);assert.equal(pre[4].some(x=>x.name==='scheduler_target_import'),false);assert.deepEqual(pre.slice(5),[[],[],[]]);
 assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name IN ('scheduler_target_import','scheduler_target_jobs','scheduler_target_lookup')").get().n,3);
 assert.equal((await f.scheduler.observeIndexGuard()).id,guard.id);
 await assert.rejects(f.scheduler.bootstrapHistoryBegin(),/requires reconciliation/);f.db.close();
});

test('large signed bootstrap guard remains bounded and observable after interruption',async()=>{
 const f=await bootstrapFixture(0,false,20000);await f.scheduler.bootstrapBegin(f.evidence);await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapVerifyNext();
 while((await f.scheduler.bootstrapStatus()).phase==='importing')await f.scheduler.bootstrapImportBatch();
 const snapshot=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).snapshot;
 assert.ok(Buffer.byteLength(snapshot)>150000);assert.ok(Buffer.byteLength(snapshot)<=512*1024);
 const transaction=f.storage.transactionSync.bind(f.storage);let injected=false;
 f.storage.transactionSync=fn=>{if(!injected && fn.toString().includes('INSERT INTO scheduler_target_import')){injected=true;throw Error('injected post-schema crash');}return transaction(fn);};
 await assert.rejects(f.scheduler.bootstrapHistoryBegin(),/injected post-schema crash/);
 const row=f.db.prepare('SELECT state,length(CAST(state AS BLOB)) bytes FROM v2_scheduler_bootstrap').get(),guard=JSON.parse(row.state).historyGuard;
 assert.ok(row.bytes<7*1024*1024);assert.ok(Buffer.byteLength(guard.preProjection)<=2*1024*1024);
 const page=await f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null});assert.ok(page.total<=2*1024*1024);assert.ok(page.next!==null);f.db.close();
});

test('oversized signed bootstrap observation fails before guard and index mutation',async()=>{
 const f=await bootstrapFixture(0,false,55000);await f.scheduler.bootstrapBegin(f.evidence);await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapVerifyNext();
 while((await f.scheduler.bootstrapStatus()).phase==='importing')await f.scheduler.bootstrapImportBatch();
 const before=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state;
 await assert.rejects(f.scheduler.bootstrapHistoryBegin(),/index observation exceeds bound|lacks mutation headroom/);
 assert.equal(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state,before);
 assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name IN ('scheduler_target_import','scheduler_target_jobs','scheduler_target_lookup')").get().n,0);f.db.close();
});

test('index batch crossing observation row capacity rolls back and leaves observable guard',async()=>{
 const f=await importedWithHistory();await f.scheduler.bootstrapHistoryNext();
 const insert=f.db.prepare('INSERT INTO scheduler_target_jobs VALUES (?,?,?,?,?,?,?)');
 for(let i=0;i<512;i++)insert.run(`existing-${String(i).padStart(3,'0')}`,1,i,'a'.repeat(64),'b'.repeat(64),'hmac-sha256:v2:'+'c'.repeat(64),null);
 const before=f.db.prepare('SELECT state FROM scheduler_target_import').get().state;
 await assert.rejects(f.scheduler.bootstrapHistoryNext(),/index observation capacity exceeded/);
 assert.equal(f.db.prepare('SELECT count(*) n FROM scheduler_target_jobs').get().n,512);
 assert.equal(f.db.prepare('SELECT state FROM scheduler_target_import').get().state,before);
 const guard=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard;
 assert.deepEqual(guard.action,{kind:'index',revision:1,cursor:0,limit:50});
 assert.equal((await f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null})).activationAuthorized,false);f.db.close();
});

test('index batch crossing raw byte capacity rolls back and leaves observable guard',async()=>{
 const f=await importedWithHistory();await f.scheduler.bootstrapHistoryNext();
 f.db.prepare('INSERT INTO scheduler_target_jobs VALUES (?,?,?,?,?,?,?)').run('x'.repeat(523900),1,0,'a'.repeat(64),'b'.repeat(64),'hmac-sha256:v2:'+'c'.repeat(64),null);
 const before=f.db.prepare('SELECT state FROM scheduler_target_import').get().state;
 await assert.rejects(f.scheduler.bootstrapHistoryNext(),/index observation capacity exceeded/);
 assert.equal(f.db.prepare('SELECT count(*) n FROM scheduler_target_jobs').get().n,1);assert.equal(f.db.prepare('SELECT state FROM scheduler_target_import').get().state,before);
 const guard=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard;
 assert.equal((await f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null})).activationAuthorized,false);f.db.close();
});

test('index guard creation refuses a changed pre-state and does not commit a guard',async()=>{
 const f=await importedWithHistory(),transaction=f.storage.transactionSync.bind(f.storage);let injected=false;
 f.storage.transactionSync=fn=>{if(!injected && fn.toString().includes('v2_scheduler_bootstrap SET state')){injected=true;const row=JSON.parse(f.db.prepare('SELECT state FROM scheduler_target_import').get().state);row.cursor=1;f.db.prepare('UPDATE scheduler_target_import SET state=?').run(JSON.stringify(row));}return transaction(fn);};
 await assert.rejects(f.scheduler.bootstrapHistoryNext(),/index pre-state changed/);assert.equal(injected,true);
 assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard,undefined);f.db.close();
});

test('guarded index observation pages bind actual rows, operation, owner and keys',async()=>{
 const f=await importedWithHistory(), observe=f.env.MIGRATION_SOURCE_EVIDENCE.observe,get=f.env.MIGRATION_ARCHIVE.get;
 f.scheduler.ctx.id={toString(){return 'c'.repeat(64);}};
 f.env.INDEX_OBSERVATION_KEY=Buffer.alloc(32,22).toString('base64');f.env.RESTORE_OBSERVATION_KEY=Buffer.alloc(32,23).toString('base64');
 f.env.MIGRATION_ARCHIVE.get=async name=>{const value=await get(name);f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>({...await observe(),operationsBookmark:'changed'});return value;};
 await assert.rejects(f.scheduler.bootstrapHistoryNext(),/source fence changed/);f.env.MIGRATION_SOURCE_EVIDENCE.observe=observe;
 const state=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state),guard=state.historyGuard;
 assert.deepEqual(await f.scheduler.observeIndexGuard(),{id:guard.id,objectId:'c'.repeat(64),operation:'history-next',action:guard.action,preCommitment:guard.preCommitment,tag:guard.tag,revision:state.evidence.end,authorityDigest:state.authorityDigest,anchorId:state.evidence.anchorId,activationAuthorized:false});
 f.db.exec('CREATE TRIGGER sqliteXevil AFTER DELETE ON scheduler_target_jobs BEGIN SELECT 1; END');
 const insert=f.db.prepare('INSERT INTO scheduler_target_jobs VALUES (?,?,?,?,?,?,?)');
 for(let i=0;i<40;i++)insert.run(`job-${String(i).padStart(3,'0')}`,1,i,'a'.repeat(64),'b'.repeat(64),'hmac-sha256:v2:'+'c'.repeat(64),null);
 let offset=0,commitment=null,first;const chunks=[];
 do {const page=await f.scheduler.observeIndexPage({id:guard.id,offset,commitment});if(!first)first=page;else assert.equal(page.commitment,first.commitment);chunks.push(Buffer.from(page.data,'base64'));offset=page.next;commitment=page.commitment;} while(offset!==null);
 const body=Buffer.concat(chunks).toString('utf8'),parsed=JSON.parse(body);assert.equal(parsed[1],'c'.repeat(64));assert.equal(parsed[2],guard.id);assert.equal(parsed[3].historyGuard.operation,'history-next');assert.equal(parsed[6].length,40);assert.ok(parsed[4].some(x=>x.name==='sqliteXevil'));
 const key=await crypto.subtle.importKey('raw',Buffer.alloc(32,22),{name:'HMAC',hash:'SHA-256'},false,['verify']);
 assert.equal(await crypto.subtle.verify('HMAC',key,Buffer.from(first.commitment.slice('hmac-sha256:v2:'.length),'hex'),encoder.encode(JSON.stringify(['cygnus.scheduler.index-observation.commitment.v1',body]))),true);
 await assert.rejects(f.scheduler.observeIndexPage({id:'00000000-0000-4000-8000-000000000000',offset:0,commitment:null}),/guard unavailable/);
 await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:1,commitment:first.commitment}),/invalid/);
 for(let i=40;i<513;i++)insert.run(`job-${String(i).padStart(3,'0')}`,1,i,'a'.repeat(64),'b'.repeat(64),'hmac-sha256:v2:'+'c'.repeat(64),null);
 await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null}),/exceeds bound/);
 f.db.prepare('DELETE FROM scheduler_target_jobs WHERE ordinal>=40').run();
 const saved=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap WHERE id=1').get().state;
 const changed=JSON.parse(saved),snapshot=JSON.parse(changed.snapshot);snapshot.schedules[0].config=JSON.stringify({...JSON.parse(snapshot.schedules[0].config),intervalSeconds:9999});snapshot.pendingSchedules[0].config=snapshot.schedules[0].config;changed.snapshot=JSON.stringify(snapshot);
 f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(JSON.stringify(changed));
 await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:8192,commitment:first.commitment}),/observation changed|invalid history guard/);
 f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(saved);
 let observations=0;f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>{if(++observations===3)f.db.prepare('DELETE FROM scheduler_target_jobs WHERE job_id=?').run('job-002');return observe();};
 await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null}),/observation changed/);
 f.env.MIGRATION_SOURCE_EVIDENCE.observe=observe;
 f.db.prepare('DELETE FROM scheduler_target_jobs WHERE job_id=?').run('job-001');
 await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:8192,commitment:first.commitment}),/observation changed/);
 f.db.exec('PRAGMA ignore_check_constraints=ON; UPDATE scheduler_target_import SET id=2');
 await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null}),/exceeds bound/);
 f.db.exec('UPDATE scheduler_target_import SET id=1; PRAGMA ignore_check_constraints=OFF');
 f.db.exec('ALTER TABLE scheduler_target_jobs RENAME TO weakened_jobs; CREATE TABLE scheduler_target_jobs(job_id TEXT,revision INTEGER,ordinal INTEGER,identity_tag TEXT,payload_tag TEXT,segment_commitment TEXT,previous_commitment TEXT)');
 await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null}),/schema differs/);
 f.env.INDEX_OBSERVATION_KEY=f.env.MIGRATION_HISTORY_KEY;await assert.rejects(f.scheduler.observeIndexPage({id:guard.id,offset:0,commitment:null}),/not separated/);
 const entry=new SchedulerV2IndexObservation({}, {SCHEDULER_V2:{getByName:()=>f.scheduler}});assert.equal(entry.observeIndexPage,undefined);assert.equal(entry.page instanceof Function,true);
 f.db.close();
});

test('source drift during lookup archive read fences both status and replay after restart',async()=>{
  const f=await importedWithHistory();
  for(let n=0;n<10 && (await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';n++) await f.scheduler.bootstrapHistoryNext();
  const input={id:'lookup-race',jobId:'job-old'}; await f.scheduler.bootstrapHistoricalLookupBegin(input);
  const observe=f.env.MIGRATION_SOURCE_EVIDENCE.observe,get=f.env.MIGRATION_ARCHIVE.get;
  f.env.MIGRATION_ARCHIVE.get=async name=>{const value=await get(name);f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>({...await observe(),schedulerBookmark:'changed'});return value;};
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:1}),/source fence changed/);
  assert.equal(JSON.parse(f.db.prepare('SELECT state FROM scheduler_target_lookup').get().state).revision,2);
  const guarded=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard;
  assert.equal(guarded.operation,'lookup-next');assert.deepEqual(guarded.action,{kind:'lookup-next',id:'lookup-race',jobId:'job-old',expectedRevision:1});
  f.env.MIGRATION_SOURCE_EVIDENCE.observe=observe;
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupStatus(input),/history page requires reconciliation/);
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:1}),/history page requires reconciliation/);
  let init; f.scheduler=new RotationSchedulerV2({storage:f.storage,id:{toString(){return 'c'.repeat(64);}},blockConcurrencyWhile(fn){init=fn();}},f.env);await init;
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupStatus(input),/history page requires reconciliation/);
  f.db.close();
});

test('malformed, stale and duplicate lookup requests never write a migration guard',async()=>{
  const f=await importedWithHistory();
  for(let n=0;n<10 && (await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';n++) await f.scheduler.bootstrapHistoryNext();
  const bootstrap=()=>f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state;
  const lookup=()=>f.db.prepare('SELECT state,mac FROM scheduler_target_lookup').get();
  const before=bootstrap();
  for(const input of [undefined,null,{}, {id:'',jobId:'job-old'}, {id:'bad space',jobId:'job-old'}, {id:'one',jobId:{}}, {id:{toString(){return 'one';}},jobId:'job-old'}]) {
    await assert.rejects(f.scheduler.bootstrapHistoricalLookupBegin(input),/historical lookup unavailable/);
    assert.equal(bootstrap(),before);assert.equal(lookup(),undefined);
  }
  await f.scheduler.bootstrapHistoryBegin(); // exact existing import is a no-op
  await f.scheduler.bootstrapHistoryNext(); // indexed is a no-op
  assert.equal(bootstrap(),before);
  const input={id:'lookup-one',jobId:'job-old'};
  await f.scheduler.bootstrapHistoricalLookupBegin(input);
  const cursor=lookup(); const afterBegin=bootstrap();
  await f.scheduler.bootstrapHistoricalLookupBegin(input); // exact duplicate is a no-op
  assert.deepEqual(lookup(),cursor);assert.equal(bootstrap(),afterBegin);
  for(const wrong of [undefined,null,{}, {...input,id:'stale'}, {...input,jobId:'other'}, {...input,expectedRevision:2}, {...input,expectedRevision:'1'}]) {
    await assert.rejects(f.scheduler.bootstrapHistoricalLookupNext(wrong),/lookup cursor differs/);
    assert.equal(bootstrap(),afterBegin); assert.deepEqual(lookup(),cursor);
  }
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupBegin({...input,jobId:'other'}),/lookup id differs/);
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupBegin({id:'second',jobId:'other'}),/already in progress/);
  assert.equal(bootstrap(),afterBegin); assert.deepEqual(lookup(),cursor);
  await f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:1});
  assert.equal((await f.scheduler.bootstrapHistoricalLookupStatus(input)).nextRevision,2);
  f.db.close();
});

test('concurrent duplicate page attempts fail before altering the live guard',async()=>{
  const f=await importedWithHistory();
  for(let n=0;n<10 && (await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';n++) await f.scheduler.bootstrapHistoryNext();
  const input={id:'concurrent-lookup',jobId:'job-old'}; await f.scheduler.bootstrapHistoricalLookupBegin(input);
  const get=f.env.MIGRATION_ARCHIVE.get;
  let entered,release;const started=new Promise(resolve=>{entered=resolve;}), barrier=new Promise(resolve=>{release=resolve;});
  f.env.MIGRATION_ARCHIVE.get=async name=>{entered();await barrier;return get(name);};
  const first=f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:1});await started;
  const guard=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state;
  await assert.rejects(f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:1}),/history page in flight/);
  assert.equal(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state,guard);
  release(); await first;
  assert.equal((await f.scheduler.bootstrapHistoricalLookupStatus(input)).nextRevision,2);
  assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard,undefined);
  f.db.close();
});

test('restore source pages cover a stable operation-bound observation and reject changed or stale state',async()=>{
 const f=await restoreHistoryFixture();
 try {
  f.scheduler.ctx.id={toString(){return 'c'.repeat(64);}};f.env.RESTORE_OBSERVATION_KEY=key;
  f.env.RESTORE_CONTROL.authorizeRestoreVerification=async input=>{if(input.id!==f.id)throw Error('stale restore operation');};
  f.db.exec('CREATE TABLE cygnus_v2_restore_markers (id TEXT PRIMARY KEY)');
  f.db.prepare('INSERT INTO cygnus_v2_restore_markers VALUES (?)').run(f.id);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');
  f.db.prepare('INSERT INTO audit_identities(id,event) VALUES (?,?)').run('event-large',JSON.stringify({value:'x'.repeat(20000)}));
  f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  const pages=[];let offset=0,commitment=null;
  do {
   const page=await f.scheduler.observeRestorePage({id:f.id,offset,commitment});
   assert.equal(page.id,f.id);assert.equal(page.objectId,'c'.repeat(64));assert.equal(page.offset,offset);assert.equal(page.restoreAuthorized,false);
   if(commitment!==null)assert.equal(page.commitment,commitment);else commitment=page.commitment;
   pages.push(page);offset=page.next;
  } while(offset!==null);
  assert.ok(pages.length>1);
  const bytes=Buffer.concat(pages.map(page=>Buffer.from(page.data,'base64')));
  const macKey=await crypto.subtle.importKey('raw',Buffer.from(key,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const mac=async data=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',macKey,encoder.encode(JSON.stringify(['cygnus.scheduler.restore-observation.commitment.v1',data.toString()]))));
  assert.equal(bytes.length,pages[0].total);assert.equal(await mac(bytes),commitment);
  const observation=JSON.parse(bytes.toString());assert.equal(observation[1],f.id);assert.equal(observation[2],'c'.repeat(64));assert.equal(observation[3].audit.audit_identities[0].id,'event-large');assert.deepEqual(observation[3].markers,[{id:f.id}]);
  const omitted=Buffer.concat(pages.slice(1).map(page=>Buffer.from(page.data,'base64')));
  assert.notEqual(await mac(omitted),commitment);
  const tampered=Buffer.from(bytes);tampered[10]^=1;assert.notEqual(await mac(tampered),commitment);
  await assert.rejects(f.scheduler.observeRestorePage({id:f.id,offset:8192,commitment:'hmac-sha256:v2:'+'0'.repeat(64)}),/observation changed/);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE audit_identities SET event=? WHERE id=?').run(JSON.stringify({value:'y'.repeat(20000)}),'event-large');f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.observeRestorePage({id:f.id,offset:8192,commitment}),/observation changed/);
  await assert.rejects(f.scheduler.observeRestorePage({id:'22222222-2222-4222-8222-222222222222',offset:0,commitment:null}),/stale restore operation/);
  let checks=0;f.env.RESTORE_CONTROL.authorizeRestoreVerification=async()=>{if(++checks===2)throw Error('restore fence changed');};
  await assert.rejects(f.scheduler.observeRestorePage({id:f.id,offset:0,commitment:null}),/restore fence changed/);
  f.env.RESTORE_CONTROL.authorizeRestoreVerification=async()=>{};
  f.db.exec('CREATE TABLE unexpected_restore_state(id TEXT)');
  await assert.rejects(f.scheduler.observeRestorePage({id:f.id,offset:0,commitment:null}),/unsupported schema/);
 }finally{f.db.close();}
});

test('restore observation rejects an in-flight Scheduler admission',async()=>{
 const f=await restoreHistoryFixture();let release;
 try {
  f.scheduler.ctx.id={toString(){return 'c'.repeat(64);}};f.env.RESTORE_OBSERVATION_KEY=key;
  const begin=f.env.V2_OPERATIONS.begin;let entered;const started=new Promise(resolve=>{entered=resolve;}), barrier=new Promise(resolve=>{release=resolve;});
  f.env.V2_OPERATIONS.begin=async input=>{entered();await barrier;return begin(input);};
  const pending=f.scheduler.configure(config,'delayed-page-admission');await started;
  await assert.rejects(f.scheduler.observeRestorePage({id:f.id,offset:0,commitment:null}),/invocation in flight/);
  release();await pending;release=null;
 }finally{if(release)release();f.db.close();}
});

test('restore observation entrypoint exposes only read-only page RPC',()=>{
 assert.deepEqual(Object.getOwnPropertyNames(SchedulerV2RestoreSource.prototype).sort(),['constructor','observePage']);
});

test('independent restore comparison reconstructs observed history and rejects altered rows and archives',async()=>{
 const f=await restoreHistoryFixture();
 try {
  f.scheduler.ctx.id={toString(){return 'c'.repeat(64);}};f.env.RESTORE_OBSERVATION_KEY=key;
  const pages=[];let offset=0,commitment=null;
  do{const page=await f.scheduler.observeRestorePage({id:f.id,offset,commitment});pages.push(Buffer.from(page.data,'base64'));commitment=page.commitment;offset=page.next;}while(offset!==null);
  const local=JSON.parse(Buffer.concat(pages).toString())[3];
  const expected={...baseId,anchorId:'anchor-one',anchorKeyId:'anchor-key',anchorPublicKey:f.evidence.anchorPublic,receiptKeyId:'receipt-key',receiptPublicKey:f.evidence.receiptPublic,historyKey:key};
  const env={MIGRATION_HISTORY_KEY:key,MIGRATION_ARCHIVE:readOnlyAdapter(f.env.MIGRATION_ARCHIVE),RESTORE_HISTORY_ARCHIVE:readOnlyAdapter(f.env.RESTORE_HISTORY_ARCHIVE),DELTA_AUTHORITY:f.env.DELTA_AUTHORITY,checkFence:async()=>{}};
  const result=await verifyRestoreHistory(local,expected,env);assert.equal(result.restoreAuthorized,false);assert.equal(result.revision,2);
  const changed=structuredClone(local);changed.index[0].payload_tag='f'.repeat(64);await assert.rejects(verifyRestoreHistory(changed,expected,env),/historical index differs/);
  const duplicateIndex=structuredClone(local);duplicateIndex.index.push({...duplicateIndex.index[0]});await assert.rejects(verifyRestoreHistory(duplicateIndex,expected,env),/index invalid/);
  const extra=structuredClone(local);extra.markers=[{id:f.id}];await assert.rejects(verifyRestoreHistory(extra,expected,env),/observation invalid/);
  const duplicate=structuredClone(local);duplicate.audit.audit_identities=[{id:'duplicate',event:'{}'},{id:'duplicate',event:'{}'}];await assert.rejects(verifyRestoreHistory(duplicate,expected,env),/audit invalid/);
  const badHead=structuredClone(local);badHead.head.ready=0;await assert.rejects(verifyRestoreHistory(badHead,expected,env),/head differs/);
  const badSchema=structuredClone(local);badSchema.schema[0].sql='altered';await assert.rejects(verifyRestoreHistory(badSchema,expected,env),/schema differs/);
  const pending=structuredClone(local);pending.controls.pending.v2_scheduler_dispatch=1;await assert.rejects(verifyRestoreHistory(pending,expected,env),/control state differs/);
  const kv=structuredClone(local);kv.auxiliary.userKvEmpty=false;await assert.rejects(verifyRestoreHistory(kv,expected,env),/auxiliary state differs/);
  const tooMany=structuredClone(local);tooMany.audit.audit_identities=Array.from({length:2048},(_,i)=>({id:'row-'+i,event:'{}'}));await assert.rejects(verifyRestoreHistory(tooMany,expected,env),/observation exceeds bound/);
  const key0=f.prefix+'0000000000000000.json',original=f.history.get(key0);f.history.delete(key0);
  await assert.rejects(verifyRestoreHistory(local,expected,env),/archive unavailable/);f.history.set(key0,original);
  env.checkFence=async()=>{throw Error('independent fence changed')};await assert.rejects(verifyRestoreHistory(local,expected,env),/independent fence changed/);
 }finally{f.db.close();}
});

test('independent history comparison rejects duplicate index IDs even when row count is correct',async()=>{
 const f=await restoreHistoryFixture(0,true);
 try {
  f.scheduler.ctx.id={toString(){return 'c'.repeat(64);}};f.env.RESTORE_OBSERVATION_KEY=key;
  const chunks=[];let offset=0,commitment=null;do{const p=await f.scheduler.observeRestorePage({id:f.id,offset,commitment});chunks.push(Buffer.from(p.data,'base64'));offset=p.next;commitment=p.commitment;}while(offset!==null);
  const local=JSON.parse(Buffer.concat(chunks).toString())[3];assert.equal(local.index.length,2);
  const expected={...baseId,anchorId:'anchor-one',anchorKeyId:'anchor-key',anchorPublicKey:f.evidence.anchorPublic,receiptKeyId:'receipt-key',receiptPublicKey:f.evidence.receiptPublic,historyKey:key};
  const env={MIGRATION_HISTORY_KEY:key,MIGRATION_ARCHIVE:readOnlyAdapter(f.env.MIGRATION_ARCHIVE),RESTORE_HISTORY_ARCHIVE:readOnlyAdapter(f.env.RESTORE_HISTORY_ARCHIVE),DELTA_AUTHORITY:f.env.DELTA_AUTHORITY,checkFence:async()=>{}};
  await verifyRestoreHistory(local,expected,env);
  local.index[1]={...local.index[0]};await assert.rejects(verifyRestoreHistory(local,expected,env),/index invalid/);
 }finally{f.db.close();}
});

test('independent verifier journals pages across restarts and emits only a business diagnostic',async()=>{
 const f=await restoreHistoryFixture(),db=new DatabaseSync(':memory:'),objects=new Map();
 const storage={sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}}};
 let loseAck=true;const journal={async get(k){const value=objects.get(k);return value===undefined?null:{size:Buffer.byteLength(value),text:async()=>value};},async put(k,v){if(objects.has(k))return null;objects.set(k,v);if(loseAck){loseAck=false;throw Error('lost acknowledgement');}return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
 const capture={rootId:f.id,operationId:f.id,target:'a'.repeat(32),gateGeneration:1,gateEpoch:2,selected:'0001',before:'0010',operationsEpoch:1,operationsRevision:6,operationsDigest:'sha256:'+'d'.repeat(64),operationsAnchorId:'anchor-1',baseline:'0011',undo:'0012',undoOf:null,schedulerObjectId:'c'.repeat(64),restoreAuthorized:false,activationAuthorized:false};
 const observationKey=Buffer.alloc(32,45).toString('base64');f.scheduler.ctx.id={toString(){return capture.schedulerObjectId;}};f.env.RESTORE_OBSERVATION_KEY=observationKey;
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
 capture.verifierPublicKey=publicKey;
 let current=structuredClone(capture);const env={...f.env,VERIFIER_SIGNING_KEY:privateKey,VERIFIER_PUBLIC_KEY:publicKey,CAPTURE:{async capture(){return structuredClone(current);}},SOURCE:{observePage(input){return f.scheduler.observeRestorePage(input);}},VERIFIER_JOURNAL:journal,RESTORE_OBSERVATION_KEY:observationKey,VERIFIER_JOURNAL_KEY:Buffer.alloc(32,44).toString('base64')};
 env.VERIFIER={idFromName(id){return {toString(){return id;}}}};
 const instance=()=>new RestoreVerifier({storage,id:{toString(){return f.id;}}},env);
 try{
  const wrongPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);env.VERIFIER_PUBLIC_KEY=Buffer.from(await crypto.subtle.exportKey('spki',wrongPair.publicKey)).toString('base64');await assert.rejects(instance().begin({id:f.id}),/verifier pin differs/);assert.equal(objects.size,0);env.VERIFIER_PUBLIC_KEY=publicKey;
  await instance().begin({id:f.id});await instance().begin({id:f.id});
  assert.throws(()=>new RestoreVerifier({storage,id:{toString(){return '22222222-2222-4222-8222-222222222222';}}},env),/object identity differs/);
  const manifestPath=`v2-restore-verifier/${f.id}/manifest.json`,savedManifest=objects.get(manifestPath);objects.delete(manifestPath);await assert.rejects(instance().begin({id:f.id}),/journal unavailable/);objects.set(manifestPath,'tampered');await assert.rejects(instance().begin({id:f.id}),/journal unavailable/);objects.set(manifestPath,savedManifest);
  let result;do{result=await instance().next({id:f.id});}while(!result.complete);
  const firstPath=`v2-restore-verifier/${f.id}/page-00000000.json`,first=objects.get(firstPath);objects.delete(firstPath);
  await assert.rejects(instance().auditNext({id:f.id}),/journal unavailable/);objects.set(firstPath,first);
  const beforeAudit=db.prepare('SELECT state FROM v2_observation_state').get().state;
  result=await instance().auditNext({id:f.id});
  db.prepare('UPDATE v2_observation_state SET state=? WHERE id=1').run(beforeAudit);
  result=await instance().auditNext({id:f.id});
  while(!result.complete)result=await instance().auditNext({id:f.id});
  await instance().archiveBegin({id:f.id});do{result=await instance().archiveNext({id:f.id});}while(!result.complete);await instance().archiveInventory({id:f.id});
  const archivedPath=`v2-restore-verifier/${f.id}/archive-0000.json`,savedArchive=objects.get(archivedPath);objects.delete(archivedPath);
  await assert.rejects(instance().compare({id:f.id}),/journal inventory differs/);objects.set(archivedPath,savedArchive);
  objects.delete(firstPath);await assert.rejects(instance().compare({id:f.id}),/journal inventory differs/);objects.set(firstPath,first);
  assert.deepEqual(await instance().compare({id:f.id}),{candidate:true,restoreAuthorized:false});
  await instance().confirmInventory({id:f.id});await instance().confirmSource({id:f.id});
  const confirmPath=`v2-restore-verifier/${f.id}/source-confirmed.json`,savedConfirm=objects.get(confirmPath);objects.delete(confirmPath);
  await assert.rejects(instance().prepareDiagnostic({id:f.id}),/journal unavailable/);objects.set(confirmPath,savedConfirm);
  current={...current,gateEpoch:3};await assert.rejects(instance().prepareDiagnostic({id:f.id}),/capture changed/);current=structuredClone(capture);
  const otherPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);env.VERIFIER_SIGNING_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',otherPair.privateKey)).toString('base64');
  await assert.rejects(instance().prepareDiagnostic({id:f.id}),/signing key differs/);assert.equal(objects.has(`v2-restore-verifier/${f.id}/diagnostic.json`),false);env.VERIFIER_SIGNING_KEY=privateKey;
  const beforePrepare=db.prepare('SELECT state FROM v2_observation_state').get().state;
  assert.deepEqual(await instance().prepareDiagnostic({id:f.id}),{prepared:true,restoreAuthorized:false});
  const firstDiagnostic=objects.get(`v2-restore-verifier/${f.id}/diagnostic.json`);
  db.prepare('UPDATE v2_observation_state SET state=? WHERE id=1').run(beforePrepare);
  assert.deepEqual(await instance().prepareDiagnostic({id:f.id}),{prepared:true,restoreAuthorized:false});assert.equal(objects.get(`v2-restore-verifier/${f.id}/diagnostic.json`),firstDiagnostic);
  objects.delete(manifestPath);await assert.rejects(instance().finish({id:f.id}),/journal unavailable/);objects.set(manifestPath,savedManifest);
  const auditPath=`v2-restore-verifier/${f.id}/audit-00000000.json`,savedAudit=objects.get(auditPath);objects.delete(auditPath);await assert.rejects(instance().finish({id:f.id}),/journal inventory differs/);objects.set(auditPath,savedAudit);
  current={...current,gateEpoch:3};await assert.rejects(instance().finish({id:f.id}),/capture changed/);current=structuredClone(capture);
  const historyCurrent=env.DELTA_AUTHORITY.current;env.DELTA_AUTHORITY.current=async()=>{const value=await historyCurrent();current={...current,gateEpoch:3};return value;};
  await assert.rejects(instance().finish({id:f.id}),/capture changed/);env.DELTA_AUTHORITY.current=historyCurrent;current=structuredClone(capture);
  const done=await instance().finish({id:f.id});assert.equal(done.restoreAuthorized,false);assert.equal(done.activationAuthorized,false);
  const diagnostic=JSON.parse(done.diagnostic);assert.equal(diagnostic[0],'cygnus.restore-verifier.business-diagnostic.v1');assert.deepEqual(diagnostic[1],capture);
  assert.equal(instance().status({id:f.id}).phase,'compared');assert.ok(objects.has(`v2-restore-verifier/${f.id}/diagnostic.json`));
  assert.equal(await instance().diagnostic({id:f.id}),done.diagnostic);objects.delete(firstPath);await assert.rejects(instance().diagnostic({id:f.id}),/journal inventory differs/);objects.set(firstPath,first);
  await assert.rejects(instance().next({id:f.id}),/page unavailable/);
 }finally{db.close();f.db.close();}
});

test('source observation rejects a changed fence and a concurrent local change across awaited reads',async()=>{
 const f=await restoreHistoryFixture();
 try {
  f.scheduler.ctx.id={toString(){return 'c'.repeat(64);}};f.env.RESTORE_OBSERVATION_KEY=key;
  let checks=0;f.env.RESTORE_CONTROL.authorizeRestoreVerification=async()=>{if(++checks===2)throw Error('changed restore lease');};
  await assert.rejects(f.scheduler.observeRestorePage({id:f.id,offset:0,commitment:null}),/changed restore lease/);
  f.env.RESTORE_CONTROL.authorizeRestoreVerification=async()=>{};
  let lists=0;f.storage.list=async()=>{if(++lists===2){f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE schedules SET next_due=next_due+1 WHERE path=?').run('access/item-00');f.db.exec('UPDATE v2_scheduler_control SET ready=1');}return new Map();};
  await assert.rejects(f.scheduler.observeRestorePage({id:f.id,offset:0,commitment:null}),/observation changed/);
 }finally{f.db.close();}
});

test('workerd verifier consumes scoped RPC source and readers across persisted stages',async()=>{
 const {Miniflare,convertV4MiniflareOptions}=await import('miniflare');const {mkdtemp,rm}=await import('node:fs/promises');const {tmpdir}=await import('node:os');const {join}=await import('node:path');const persist=await mkdtemp(join(tmpdir(),'cygnus-verifier-'));const f=await restoreHistoryFixture();let mf;
 try{
  const objectId='c'.repeat(64),capture={rootId:f.id,operationId:f.id,target:'a'.repeat(32),gateGeneration:1,gateEpoch:2,selected:'0001',before:'0010',operationsEpoch:1,operationsRevision:6,operationsDigest:'sha256:'+'d'.repeat(64),operationsAnchorId:'anchor-1',baseline:'0011',undo:'0012',undoOf:null,schedulerObjectId:objectId,restoreAuthorized:false,activationAuthorized:false};
  const observationKey=Buffer.alloc(32,45).toString('base64');f.scheduler.ctx.id={toString(){return objectId;}};f.env.RESTORE_OBSERVATION_KEY=observationKey;
  const pages=[];let offset=0,commitment=null;do{const p=await f.scheduler.observeRestorePage({id:f.id,offset,commitment});pages.push(p);offset=p.next;commitment=p.commitment;}while(offset!==null);
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
  capture.verifierPublicKey=publicKey;
  const second='22222222-2222-4222-8222-222222222222',secondCapture={...capture,rootId:second,operationId:second},secondPages=[];offset=0;commitment=null;
  do{const p=await f.scheduler.observeRestorePage({id:second,offset,commitment});secondPages.push(p);offset=p.next;commitment=p.commitment;}while(offset!==null);
  const schedulerArchive=Object.fromEntries(f.objects),historyArchive=Object.fromEntries(f.history),high=await f.env.DELTA_AUTHORITY.current();
  const fixture=`import {WorkerEntrypoint} from 'cloudflare:workers';const pages=${JSON.stringify([...pages,...secondPages])},captures=${JSON.stringify([capture,secondCapture])},migration=${JSON.stringify(schedulerArchive)},history=${JSON.stringify(historyArchive)},high=${JSON.stringify(high)};export class Capture extends WorkerEntrypoint{capture(x){const c=captures.find(c=>c.operationId===x.id);if(!c)throw Error('stale');return c}}export class Source extends WorkerEntrypoint{observePage(x){const p=pages.find(p=>p.id===x.id&&p.offset===x.offset);if(!p||(x.offset&&x.commitment!==p.commitment))throw Error('changed');return p}}export class High extends WorkerEntrypoint{current(){return high}}function get(x,k){return x[k]===undefined?null:{size:new TextEncoder().encode(x[k]).length,body:x[k]}}function list(x,i){const keys=Object.keys(x).filter(k=>k.startsWith(i.prefix)).sort();return {objects:keys.slice(0,i.limit).map(key=>({key})),truncated:keys.length>i.limit}}export class Migration extends WorkerEntrypoint{get(k){return get(migration,k)}list(i){return list(migration,i)}}export class History extends WorkerEntrypoint{get(k){return get(history,k)}list(i){return list(history,i)}}export default {fetch(){return new Response(null,{status:404})}}`;
  const client=`export default {async fetch(req,env){try{const {method,input}=await req.json();return Response.json({value:(await env.VERIFIER[method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
  const main=(await load('../services/v2-restore-verifier/src/index.ts')).replace("'../../shared/scheduler-restore-validation'","'../../shared/scheduler-restore-validation.js'").replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'");
  const validation=(await load('../services/shared/scheduler-restore-validation.ts')).replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'").replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-target'","'./scheduler-history-target.js'");
  const target=(await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'");
  const options=convertV4MiniflareOptions({resourcePersistencePath:persist,workers:[
   {name:'fixture',modules:true,script:fixture,compatibilityDate:'2026-11-30'},
   {name:'verifier',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-restore-verifier/src/index.js',contents:main},{type:'ESModule',path:'services/shared/scheduler-restore-validation.js',contents:validation},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await load('../services/shared/scheduler-history-receipt.ts')},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{VERIFIER:{className:'RestoreVerifier',useSQLite:true}},r2Buckets:{VERIFIER_JOURNAL:'journal'},bindings:{...Object.fromEntries(Object.entries(f.env).filter(([k,v])=>k.startsWith('MIGRATION_')&&typeof v==='string')),RESTORE_OBSERVATION_KEY:observationKey,VERIFIER_JOURNAL_KEY:Buffer.alloc(32,44).toString('base64'),VERIFIER_SIGNING_KEY:privateKey,VERIFIER_PUBLIC_KEY:publicKey},serviceBindings:{CAPTURE:{name:'fixture',entrypoint:'Capture'},SOURCE:{name:'fixture',entrypoint:'Source'},DELTA_AUTHORITY:{name:'fixture',entrypoint:'High'},MIGRATION_ARCHIVE:{name:'fixture',entrypoint:'Migration'},RESTORE_HISTORY_ARCHIVE:{name:'fixture',entrypoint:'History'}}},
   {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{VERIFIER:{name:'verifier',entrypoint:'RestoreVerifierAdmin'}}},
  ]});mf=new Miniflare(options);
  const call=async(method,id=f.id)=>{const response=await (await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({method,input:{id}})});const body=await response.json();assert.equal(response.status,200,JSON.stringify(body));return body.value;};
  await call('begin');let result=await call('next');await mf.dispose();mf=new Miniflare(options);while(!result.complete)result=await call('next');
  do{result=await call('auditNext');}while(!result.complete);await call('archiveBegin');do{result=await call('archiveNext');}while(!result.complete);
  await call('archiveInventory');assert.equal((await call('compare')).restoreAuthorized,false);await call('confirmInventory');await call('confirmSource');await call('prepareDiagnostic');const done=await call('finish');
  assert.equal(done.restoreAuthorized,false);assert.equal(done.activationAuthorized,false);assert.equal((await call('status')).phase,'compared');
  await call('begin',second);assert.equal((await call('status',second)).phase,'collecting');assert.equal((await call('status')).phase,'compared');
  result=await call('next',second);await mf.dispose();mf=new Miniflare(options);while(!result.complete)result=await call('next',second);
  do{result=await call('auditNext',second);}while(!result.complete);await call('archiveBegin',second);do{result=await call('archiveNext',second);}while(!result.complete);
  await call('archiveInventory',second);await call('compare',second);await call('confirmInventory',second);await call('confirmSource',second);await call('prepareDiagnostic',second);const doneSecond=await call('finish',second);
  assert.equal(doneSecond.restoreAuthorized,false);assert.equal(JSON.parse(doneSecond.diagnostic)[1].operationId,second);assert.equal(JSON.parse(done.diagnostic)[1].operationId,f.id);assert.equal((await call('status')).phase,'compared');

 }finally{if(mf)await mf.dispose();await rm(persist,{recursive:true,force:true});f.db.close();}
});

test('verifier restart rejects unexpected schema objects',()=>{
 for(const ddl of ['CREATE TABLE surprise(id TEXT)',"CREATE TRIGGER __cf_kv AFTER INSERT ON v2_observation_pages BEGIN SELECT RAISE(ABORT,'unexpected'); END","CREATE TRIGGER _cf_METADATA AFTER INSERT ON v2_observation_pages BEGIN SELECT RAISE(ABORT,'unexpected'); END","CREATE TRIGGER sqliteXevil AFTER INSERT ON v2_observation_pages BEGIN SELECT RAISE(ABORT,'unexpected'); END","CREATE TRIGGER surprise AFTER INSERT ON v2_observation_pages BEGIN SELECT RAISE(ABORT,'unexpected'); END"]){
  const db=new DatabaseSync(':memory:');const storage={sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}};
  try{new RestoreVerifier({storage},{});db.exec(ddl);assert.throws(()=>new RestoreVerifier({storage},{}),/schema incompatible/);}finally{db.close();}
 }
});

test('production index staging preserves pre-state and disables all legacy mutation methods',async()=>{
 const f=await bootstrapFixture();
 try {
  await f.scheduler.bootstrapBegin(f.evidence);await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapImportBatch();
  const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env);
  for(const call of [()=>actual.bootstrapHistoryBegin(),()=>actual.bootstrapHistoryNext(),()=>actual.bootstrapHistoricalLookupBegin({id:'lookup',jobId:'job-old'}),()=>actual.bootstrapHistoricalLookupNext({id:'lookup',jobId:'job-old',expectedRevision:1})]) await assert.rejects(call(),/independent index guard required/);
  const facade=new ClosedBootstrap({}, {SCHEDULER_V2:{getByName(){return actual;}}});
  for(const call of [()=>facade.historyBegin(),()=>facade.historyNext(),()=>facade.historicalLookupBegin({id:'lookup',jobId:'job-old'}),()=>facade.historicalLookupNext({id:'lookup',jobId:'job-old',expectedRevision:1})]) await assert.rejects(call(),/independent index guard required/);
  assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='scheduler_target_import'").get().n,0);
  const staged=await actual.prepareIndexGuard({operation:'history-begin'});assert.match(staged.id,/^[0-9a-f-]{36}$/);assert.equal(staged.activationAuthorized,false);
  assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='scheduler_target_import'").get().n,0);
  const observed=await actual.observeIndexGuard();assert.equal(observed.id,staged.id);assert.equal(observed.operation,'history-begin');
  await assert.rejects(actual.prepareIndexGuard({operation:'history-begin'}),/requires reconciliation/);
  for(const call of [()=>actual.bootstrapHistoryBegin(),()=>actual.bootstrapHistoryNext()]) await assert.rejects(call(),/independent index guard required/);
 }finally{f.db.close();}
});

test('independent target lock survives lost acknowledgment and source rollback',async()=>{
 const f=await bootstrapFixture(),objects=new Map(),wdb=new DatabaseSync(':memory:');let lost=true;
 const storage={sql:{exec(query,...args){const stmt=wdb.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){wdb.exec('BEGIN');try{const value=fn();wdb.exec('COMMIT');return value;}catch(e){wdb.exec('ROLLBACK');throw e;}}};
 try{
  await f.scheduler.bootstrapBegin(f.evidence);await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapImportBatch();
  const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),before=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state;
  const first=await actual.prepareIndexGuard({operation:'history-begin'});
  const journal={async get(k){const body=objects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async list({prefix}){return {objects:[...objects.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};},async put(k,body){if(objects.has(k))return null;objects.set(k,body);if(lost){lost=false;throw Error('lost acknowledgment');}return {};}};
  const env={EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),WITNESS_KEY:Buffer.alloc(32,33).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY,SOURCE:{guard:()=>actual.observeIndexGuard(),page:input=>actual.observeIndexPage(input)},HISTORY:{current:()=>f.env.DELTA_AUTHORITY.current()},JOURNAL:journal};
  const witness=()=>new IndexWitness({storage},env),locked=await witness().lock();assert.equal(locked.id,first.id);assert.equal(locked.locked,true);assert.equal(locked.activationAuthorized,false);
  assert.equal((await witness().lock()).id,first.id);assert.equal(objects.size,1);
  await assert.rejects(witness().page({id:first.id,offset:0,commitment:null}),/independent index witness unavailable/);
  assert.equal((await witness().confirm()).id,first.id);
  const guard=await actual.observeIndexGuard(),source=env.SOURCE.guard;env.SOURCE.guard=async()=>({...guard,action:{kind:'history-next'}});await assert.rejects(witness().lock(),/independent index witness unavailable/);env.SOURCE.guard=source;
  let offset=0,commitment=null;const chunks=[];lost=true;
  do{const page=await witness().page({id:first.id,offset,commitment});const record=JSON.parse(objects.get(`v2-index-witness/${'c'.repeat(64)}/page-${String(offset).padStart(8,'0')}.json`));chunks.push(Buffer.from(record[4].data,'base64'));offset=page.next;commitment=page.commitment;}while(offset!==null);
  const observation=JSON.parse(Buffer.concat(chunks).toString());assert.equal(observation[2],first.id);const observedGuard=observation[3].historyGuard,pre=JSON.parse(observedGuard.preProjection),actualState={...observation[3]};delete actualState.historyGuard;
  assert.deepEqual([observation[0],observation[1],observation[2],actualState,...observation.slice(4)],pre);
  let audited;do{audited=await witness().auditNext({id:first.id});assert.equal((await witness().auditStatus({id:first.id})).offset,audited.offset);}while(!audited.complete);
  const auditRow=wdb.prepare('SELECT offset,page FROM index_audit_pages ORDER BY offset LIMIT 1').get();wdb.prepare('UPDATE index_audit_pages SET page=? WHERE offset=?').run(auditRow.page+' ',auditRow.offset);
  await assert.rejects(witness().compare({id:first.id}),/independent index witness unavailable/);wdb.prepare('UPDATE index_audit_pages SET page=? WHERE offset=?').run(auditRow.page,auditRow.offset);
  const missingKey=`v2-index-witness/${'c'.repeat(64)}/audit-00000000.json`,missingBody=objects.get(missingKey);objects.delete(missingKey);await assert.rejects(witness().compare({id:first.id}),/independent index witness unavailable/);objects.set(missingKey,missingBody);
  const compared=await witness().compare({id:first.id});assert.deepEqual(compared,{capturedProjectionMatchesGuard:true,currentSourceVerified:false,activationAuthorized:false});
  env.SOURCE.guard=async()=>({...guard,action:{kind:'history-next'}});await assert.rejects(witness().finish({id:first.id}),/independent index witness unavailable/);env.SOURCE.guard=source;objects.delete(missingKey);await assert.rejects(witness().finish({id:first.id}),/independent index witness unavailable/);objects.set(missingKey,missingBody);assert.deepEqual(await witness().finish({id:first.id}),compared);
  const adb=new DatabaseSync(':memory:'),archiveObjects=new Map();
  const astorage={sql:{exec(query,...args){const stmt=adb.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){adb.exec('BEGIN');try{const value=fn();adb.exec('COMMIT');return value;}catch(e){adb.exec('ROLLBACK');throw e;}}};
  let archiveLost=true;const archiveJournal={async get(k){const body=archiveObjects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async put(k,body){if(archiveObjects.has(k))return null;archiveObjects.set(k,body);if(archiveLost){archiveLost=false;throw Error('lost acknowledgement');}return {};}};
  const archiveEnv={...f.env,EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),WITNESS_KEY:Buffer.alloc(32,34).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY,CAPTURE:{capture:input=>witness().capture(input)},ARCHIVE:f.env.MIGRATION_ARCHIVE,JOURNAL:archiveJournal};
  try{const verifier=()=>new IndexArchive({storage:astorage},archiveEnv);await verifier().begin({id:first.id});const initial=adb.prepare('SELECT state FROM archive_state').get().state;
    await verifier().step({id:first.id,expectedRevision:1});assert.equal((await verifier().step({id:first.id,expectedRevision:1})).revision,1);adb.prepare('UPDATE archive_state SET state=?').run(initial);await verifier().step({id:first.id,expectedRevision:1});
    const current=JSON.parse(adb.prepare('SELECT state FROM archive_state').get().state),event=archiveObjects.get(current.proofPath);archiveObjects.delete(current.proofPath);await assert.rejects(verifier().step({id:first.id,expectedRevision:2}),/index archive verification unavailable/);archiveObjects.set(current.proofPath,event);
    let stepped;for(let revision=2;;revision++){stepped=await verifier().step({id:first.id,expectedRevision:revision});if(stepped.complete)break;}
    const list=archiveEnv.ARCHIVE.list;archiveEnv.ARCHIVE.list=async()=>({objects:[],truncated:true,cursor:'next'});await assert.rejects(verifier().inventory({id:first.id,expectedCount:0,cursor:null}),/index archive verification unavailable/);assert.equal([...archiveObjects.keys()].some(k=>k.includes('inventory-')),false);archiveEnv.ARCHIVE.list=list;
    f.objects.set(`scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/extra.json`,'bad');await assert.rejects(verifier().inventory({id:first.id,expectedCount:0,cursor:null}),/index archive verification unavailable/);f.objects.delete(`scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/extra.json`);
    assert.equal((await verifier().inventory({id:first.id,expectedCount:0,cursor:null})).complete,true);assert.equal((await verifier().inventory({id:first.id,expectedCount:0,cursor:null})).complete,true);assert.deepEqual(await verifier().compare({id:first.id}),{archiveIndexMatches:true,lookupCursorMatches:null,currentSourceVerified:false,activationAuthorized:false});
    const stored=adb.prepare('SELECT state FROM archive_state').get().state,altered=JSON.parse(stored);altered.rows.push({});adb.prepare('UPDATE archive_state SET state=?').run(JSON.stringify(altered));await assert.rejects(verifier().compare({id:first.id}),/index archive verification unavailable/);adb.prepare('UPDATE archive_state SET state=?').run(stored);
    const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),wrong=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);archiveEnv.ARCHIVE_EVIDENCE_PUBLIC_KEY=Buffer.from(await crypto.subtle.exportKey('spki',kp.publicKey)).toString('base64');archiveEnv.ARCHIVE_EVIDENCE_SIGNING_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',wrong.privateKey)).toString('base64');await assert.rejects(verifier().evidence({id:first.id}),/index archive verification unavailable/);assert.equal([...archiveObjects.keys()].some(k=>k.endsWith('/evidence.json')),false);
    archiveEnv.ARCHIVE_EVIDENCE_SIGNING_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',kp.privateKey)).toString('base64');const signed=await verifier().evidence({id:first.id});assert.equal(await verifier().evidence({id:first.id}),signed);
    const successorObjects=new Map();let lostSuccessor=true;const successorJournal={async get(k){const body=successorObjects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async put(k,body){if(successorObjects.has(k))return null;successorObjects.set(k,body);if(lostSuccessor){lostSuccessor=false;throw Error('lost acknowledgement');}return {};}};
    const successorEnv={EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),SUCCESSOR_KEY:Buffer.alloc(32,40).toString('base64'),ARCHIVE_EVIDENCE_PUBLIC_KEY:archiveEnv.ARCHIVE_EVIDENCE_PUBLIC_KEY,ARCHIVE_EVIDENCE:{evidence:input=>verifier().evidence(input)},JOURNAL:successorJournal},successor=()=>new IndexSuccessor({},successorEnv);
    assert.deepEqual(await successor().status({id:first.id}),{state:'absent',quiescenceProven:false,applyAuthorized:false,activationAuthorized:false});
    const reserved=await successor().reserve({id:first.id});assert.equal((await successor().status({id:first.id})).state,'selected');assert.equal((await successor().status({id:first.id})).quiescenceProven,false);assert.equal(reserved.applyAuthorized,false);assert.equal(reserved.poststateVerified,false);assert.equal((await successor().reserve({id:first.id})).receipt,reserved.receipt);
    const pendingObjects=new Map([...successorObjects].filter(([k])=>!k.includes('/successor-'))),pendingEnv={...successorEnv,JOURNAL:{async get(k){const body=pendingObjects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};}}};assert.deepEqual(await new IndexSuccessor({},pendingEnv).status({id:first.id}),{state:'pending',quiescenceProven:false,applyAuthorized:false,activationAuthorized:false});
    const otherId='00000000-0000-4000-8000-000000000001',other=JSON.parse(signed);other[2]=otherId;const fields=other.slice(0,-1);other[other.length-1]='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},kp.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');successorEnv.ARCHIVE_EVIDENCE={async evidence(){return JSON.stringify(other);}};await assert.rejects(successor().reserve({id:otherId}),/index successor unavailable/);assert.equal((await successor().status({id:otherId})).state,'orphaned');assert.equal((await successor().status({id:otherId})).quiescenceProven,false);
    const competition=new Map(),raceJournal={async get(k){const body=competition.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async put(k,body){if(competition.has(k))return null;competition.set(k,body);return {};}};
    const raceEnv={...successorEnv,JOURNAL:raceJournal,ARCHIVE_EVIDENCE:{async evidence(input){return input.id===first.id?signed:JSON.stringify(other);}}};const outcomes=await Promise.allSettled([new IndexSuccessor({},raceEnv).reserve({id:first.id}),new IndexSuccessor({},raceEnv).reserve({id:otherId})]);assert.equal(outcomes.filter(x=>x.status==='fulfilled').length,1);assert.equal(outcomes.filter(x=>x.status==='rejected').length,1);const state1=(await new IndexSuccessor({},raceEnv).status({id:first.id})).state,state2=(await new IndexSuccessor({},raceEnv).status({id:otherId})).state;assert.deepEqual([state1,state2].sort(),['orphaned','selected']);
    other[15]='ecdsa-p256-sha256:'+'0'.repeat(128);await assert.rejects(successor().reserve({id:otherId}),/index successor unavailable/);
    successorEnv.ARCHIVE_EVIDENCE={evidence:input=>verifier().evidence(input)};
    const pdb=new DatabaseSync(':memory:'),postObjects=new Map(),postStorage={sql:{exec(query,...args){const stmt=pdb.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){pdb.exec('BEGIN');try{const value=fn();pdb.exec('COMMIT');return value;}catch(e){pdb.exec('ROLLBACK');throw e;}}};let lostPost=true;
    const postJournal={async get(k){const body=postObjects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async list({prefix}){return {objects:[...postObjects.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};},async put(k,body){if(postObjects.has(k))return null;postObjects.set(k,body);if(lostPost){lostPost=false;throw Error('lost acknowledgement');}return {};}};
    const postKey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),postPublic=Buffer.from(await crypto.subtle.exportKey('spki',postKey.publicKey)).toString('base64'),postPrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',postKey.privateKey)).toString('base64');
    const postEnv={EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),POST_JOURNAL_KEY:Buffer.alloc(32,41).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY,MIGRATION_HISTORY_KEY:f.env.MIGRATION_HISTORY_KEY,ARCHIVE_EVIDENCE_PUBLIC_KEY:archiveEnv.ARCHIVE_EVIDENCE_PUBLIC_KEY,MIGRATION_ANCHOR_PUBLIC_KEY:f.env.MIGRATION_ANCHOR_PUBLIC_KEY,MIGRATION_RECEIPT_PUBLIC_KEY:f.env.MIGRATION_RECEIPT_PUBLIC_KEY,POST_PUBLIC_KEY:postPublic,POST_SIGNING_KEY:postPrivate,SUCCESSOR:{reserve:x=>successor().reserve(x),status:x=>successor().status(x)},ARCHIVE_EVIDENCE:{evidence:x=>verifier().evidence(x)},CAPTURE:{capture:x=>witness().capture(x)},SOURCE:env.SOURCE,ARCHIVE:f.env.MIGRATION_ARCHIVE,JOURNAL:postJournal},post=()=>new IndexPoststate({storage:postStorage},postEnv);
    try{await post().begin({id:first.id});await post().begin({id:first.id});await post().bind({id:first.id});await post().bind({id:first.id});const anchorPin=postEnv.MIGRATION_ANCHOR_PUBLIC_KEY;postEnv.MIGRATION_ANCHOR_PUBLIC_KEY=postPublic;await assert.rejects(post().pre({id:first.id}),/index poststate unavailable/);postEnv.MIGRATION_ANCHOR_PUBLIC_KEY=postEnv.ARCHIVE_EVIDENCE_PUBLIC_KEY;await assert.rejects(post().pre({id:first.id}),/index poststate unavailable/);postEnv.MIGRATION_ANCHOR_PUBLIC_KEY=anchorPin;const receiptPin=postEnv.MIGRATION_RECEIPT_PUBLIC_KEY;postEnv.MIGRATION_RECEIPT_PUBLIC_KEY=postPublic;await assert.rejects(post().pre({id:first.id}),/index poststate unavailable/);postEnv.MIGRATION_RECEIPT_PUBLIC_KEY=postEnv.ARCHIVE_EVIDENCE_PUBLIC_KEY;await assert.rejects(post().pre({id:first.id}),/index poststate unavailable/);postEnv.MIGRATION_RECEIPT_PUBLIC_KEY=receiptPin;assert.equal([...postObjects.keys()].some(k=>k.endsWith('/pre.json')),false);await post().pre({id:first.id});await post().pre({id:first.id});assert.equal((await post().status({id:first.id})).evidenceVerified,false);assert.equal((await post().status({id:first.id})).currentSourceVerified,false);
      const badDb=new DatabaseSync(':memory:'),badObjects=new Map(),badStorage={sql:{exec(query,...args){const stmt=badDb.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){badDb.exec('BEGIN');try{const value=fn();badDb.exec('COMMIT');return value;}catch(e){badDb.exec('ROLLBACK');throw e;}}},badJournal={async get(k){const body=badObjects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async list({prefix}){return {objects:[...badObjects.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};},async put(k,body){if(!badObjects.has(k))badObjects.set(k,body);return {};}};
      try{const bad=()=>new IndexPoststate({storage:badStorage},{...postEnv,JOURNAL:badJournal});await bad().begin({id:first.id});await bad().bind({id:first.id});await bad().pre({id:first.id});let p,offset=0,commitment=null;do{p=await bad().page({id:first.id,expectedOffset:offset,commitment});offset=p.next;commitment=p.commitment;}while(offset!==null);let a;offset=0;do{a=await bad().audit({id:first.id,expectedOffset:offset});offset=a.offset;}while(!a.complete);await assert.rejects(bad().compare({id:first.id}),/index poststate unavailable/);}finally{badDb.close();}
      const config={sourceNamespace:f.env.MIGRATION_SOURCE,targetNamespace:f.env.MIGRATION_TARGET,migrationId:f.env.MIGRATION_ID,keyId:f.env.MIGRATION_KEY_ID,epoch:Number(f.env.MIGRATION_EPOCH),anchorId:f.env.MIGRATION_ANCHOR_ID,anchorKeyId:f.env.MIGRATION_ANCHOR_KEY_ID,anchorPublicKey:f.env.MIGRATION_ANCHOR_PUBLIC_KEY,receiptKeyId:f.env.MIGRATION_RECEIPT_KEY_ID,receiptPublicKey:f.env.MIGRATION_RECEIPT_PUBLIC_KEY,anchor:f.evidence.anchor,receipt:f.evidence.receipt,key:f.env.MIGRATION_HISTORY_KEY},target=new SchedulerHistoryTarget(f.storage,{async get(k){const item=await f.env.MIGRATION_ARCHIVE.get(k);return item?{size:item.size,text:async()=>item.body}:null;}},config,false);
      // Exercise the actual guarded Scheduler apply and selected successor.
      let claims=0;successorEnv.INDEX_APPLY_ENABLED='true';successorEnv.INDEX_OBSERVATION_KEY=f.env.INDEX_OBSERVATION_KEY;successorEnv.LINK={async claim(){if(++claims!==1)throw Error('claim already consumed');return {claimed:true,activationAuthorized:false};}};
      f.env.INDEX_APPLY_ENABLED='true';f.env.INDEX_SUCCESSOR_CLAIM={claim:x=>successor().claim(x)};
      const apply={id:first.id,lease:{id:'lease',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},bundle:{}};
      await assert.rejects(successor().claim({id:first.id,objectId:'c'.repeat(64),operation:observedGuard.operation,action:observedGuard.action,preCommitment:observedGuard.preCommitment,guardTag:'hmac-sha256:v2:'+'0'.repeat(64),anchor:f.evidence.anchor,receipt:f.evidence.receipt,lease:apply.lease,bundle:{}}),/index successor unavailable/);assert.equal(claims,0);
      assert.deepEqual(await actual.applyPreparedIndex(apply),{applied:true,activationAuthorized:false});
      assert.equal(claims,1);assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard.id,first.id);
      await assert.rejects(actual.applyPreparedIndex(apply),/prestate changed/);
      await post().begin({id:first.id});await post().bind({id:first.id});await post().pre({id:first.id});
      let offset=0,commitment=null;do{const input={id:first.id,expectedOffset:offset,commitment},page=await post().page(input);assert.deepEqual(await post().page(input),page);offset=page.next;commitment=page.commitment;}while(offset!==null);
      let audited;offset=0;do{const input={id:first.id,expectedOffset:offset};audited=await post().audit(input);assert.deepEqual(await post().audit(input),audited);offset=audited.offset;}while(!audited.complete);
      const missing=`v2-index-poststate/${'c'.repeat(64)}/${first.id}/audit-00000000.json`,saved=postObjects.get(missing);postObjects.delete(missing);await assert.rejects(post().compare({id:first.id}),/index poststate unavailable/);postObjects.set(missing,saved);
      const savedState=pdb.prepare('SELECT state FROM post_state').get().state,altered=JSON.parse(savedState);altered.pre+=' ';pdb.prepare('UPDATE post_state SET state=?').run(JSON.stringify(altered));await assert.rejects(post().compare({id:first.id}),/index poststate unavailable/);pdb.prepare('UPDATE post_state SET state=?').run(savedState);const manifest=`v2-index-poststate/${'c'.repeat(64)}/${first.id}/evidence.json`,manifestBody=postObjects.get(manifest);postObjects.delete(manifest);await assert.rejects(post().compare({id:first.id}),/index poststate unavailable/);postObjects.set(manifest,manifestBody);
      const matched=await post().compare({id:first.id});assert.deepEqual(matched,{poststateMatches:true,currentSourceVerified:false,quiescenceProven:false,applyAuthorized:false,activationAuthorized:false});assert.deepEqual(await post().compare({id:first.id}),matched);
      const wrongPost=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);postEnv.POST_SIGNING_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',wrongPost.privateKey)).toString('base64');await assert.rejects(post().evidence({id:first.id}),/index poststate unavailable/);assert.equal([...postObjects.keys()].some(k=>k.endsWith('/diagnostic.json')),false);postEnv.POST_SIGNING_KEY=postPrivate;const diagnostic=await post().evidence({id:first.id});assert.equal(await post().evidence({id:first.id}),diagnostic);const proof=JSON.parse(diagnostic);assert.deepEqual(proof.slice(7,12),[true,false,false,false,false]);successorEnv.POST_PUBLIC_KEY=postPublic;successorEnv.POST_EVIDENCE={evidence:x=>post().evidence(x)};lostSuccessor=true;const postRecord=await successor().recordPoststate({id:first.id});assert.deepEqual(postRecord,{poststateRecorded:true,currentSourceVerified:false,quiescenceProven:false,applyAuthorized:false,activationAuthorized:false});assert.deepEqual(await successor().recordPoststate({id:first.id}),postRecord);const wrongProof=JSON.parse(diagnostic);wrongProof[3]='0'.repeat(64);wrongProof[12]='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},postKey.privateKey,new TextEncoder().encode(JSON.stringify(wrongProof.slice(0,-1))))).toString('hex');successorEnv.POST_EVIDENCE={async evidence(){return JSON.stringify(wrongProof);}};await assert.rejects(successor().recordPoststate({id:first.id}),/index successor unavailable/);wrongProof[12]='ecdsa-p256-sha256:'+'0'.repeat(128);await assert.rejects(successor().recordPoststate({id:first.id}),/index successor unavailable/);
      // Finish only after the independent poststate signer and retained successor agree.
      successorEnv.POST_EVIDENCE={evidence:x=>post().evidence(x)};successorEnv.INDEX_COMPLETION_ENABLED='true';successorEnv.LINK.complete=async ({postProof})=>{assert.equal(postProof,diagnostic);return {completed:true,postDigest:'hmac-sha256:v2:'+'9'.repeat(64),activationAuthorized:false};};
      f.env.INDEX_COMPLETION_ENABLED='true';f.env.INDEX_POST_PUBLIC_KEY=postPublic;f.env.INDEX_SUCCESSOR_CLAIM.complete=x=>successor().complete(x);
      const priorState=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state,priorIndex=f.db.prepare('SELECT state FROM scheduler_target_import').get().state;
      successorEnv.LINK.complete=async ({postProof})=>{assert.equal(postProof,diagnostic);f.db.prepare('UPDATE scheduler_target_import SET state=? WHERE id=1').run(priorIndex+' ');return {completed:true,postDigest:'hmac-sha256:v2:'+'9'.repeat(64),activationAuthorized:false};};
      await assert.rejects(actual.completePreparedIndex(apply),/index poststate changed/);assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard.id,first.id);
      f.db.prepare('UPDATE scheduler_target_import SET state=? WHERE id=1').run(priorIndex);
      successorEnv.LINK.complete=async ({postProof})=>{assert.equal(postProof,diagnostic);return {completed:true,postDigest:'hmac-sha256:v2:'+'9'.repeat(64),activationAuthorized:false};};
      assert.deepEqual(await actual.completePreparedIndex(apply),{completed:true,activationAuthorized:false});
      const completed=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state);assert.equal(completed.historyGuard,undefined);assert.deepEqual(completed.indexPredecessor,{id:first.id,postDigest:'hmac-sha256:v2:'+'9'.repeat(64)});
      // The historical capture remains readable only with the exact retained signed proof,
      // after the Scheduler guard has been cleared and the live observation is unavailable.
      let capturedOffset=0,capturedCommitment=null;const captured=[];
      do {const page=await post().capturedPage({id:first.id,offset:capturedOffset,commitment:capturedCommitment,proof:diagnostic});captured.push(Buffer.from(page.data,'base64'));capturedOffset=page.next;capturedCommitment=page.commitment;} while(capturedOffset!==null);
      const capturedBody=Buffer.concat(captured).toString('utf8'),observationKey=await crypto.subtle.importKey('raw',Buffer.from(postEnv.INDEX_OBSERVATION_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
      const actualCommitment='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',observationKey,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-observation.commitment.v1',capturedBody])))).toString('hex');
      assert.equal(actualCommitment,proof[5]);assert.equal(JSON.parse(capturedBody)[3].historyGuard.id,first.id);
      const captureInput={id:first.id,offset:0,commitment:null,proof:diagnostic};
      await assert.rejects(post().capturedPage({...captureInput,proof:diagnostic.replace(first.id,crypto.randomUUID())}),/index poststate unavailable/);
      await assert.rejects(post().capturedPage({...captureInput,offset:1}),/index poststate unavailable/);
      const pageKey=`v2-index-poststate/${'c'.repeat(64)}/${first.id}/page-00000000.json`,pageBody=postObjects.get(pageKey);postObjects.delete(pageKey);
      await assert.rejects(post().capturedPage(captureInput),/index poststate unavailable/);postObjects.set(pageKey,pageBody);
      const row=pdb.prepare('SELECT page FROM post_pages WHERE offset=0').get().page;pdb.prepare('UPDATE post_pages SET page=? WHERE offset=0').run(row+' ');
      await assert.rejects(post().capturedPage(captureInput),/index poststate unavailable/);pdb.prepare('UPDATE post_pages SET page=? WHERE offset=0').run(row);
      assert.ok(await post().capturedPage(captureInput));
      // Synthetic indexed state exercises the local closure fence only. It is
      // not a source, archive, retirement, or restore authorization proof.
      const incompleteIndex=f.db.prepare('SELECT state FROM scheduler_target_import').get().state,indexed=JSON.parse(incompleteIndex);
      const closeId=crypto.randomUUID();f.env.INDEX_CLOSURE_ENABLED='true';
      await assert.rejects(actual.prepareIndexClosure({id:closeId}),/closure incomplete/);
      Object.assign(indexed,{phase:'indexed',revision:indexed.config.end,pending:indexed.config.finalCommitment,previous:indexed.config.end===1?null:'hmac-sha256:v2:'+'7'.repeat(64),jobCount:0,cursor:0});
      f.db.prepare('UPDATE scheduler_target_import SET state=? WHERE id=1').run(JSON.stringify(indexed));
      const sourceBefore=f.env.MIGRATION_SOURCE_EVIDENCE.observe;let sourceChecks=0;
      f.env.MIGRATION_SOURCE_EVIDENCE.observe=async()=>{const result=await sourceBefore();if(++sourceChecks===3)f.db.prepare('UPDATE scheduler_target_import SET state=? WHERE id=1').run(JSON.stringify(indexed)+' ');return result;};
      await assert.rejects(actual.prepareIndexClosure({id:closeId}),/closure changed/);assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).indexClosure,undefined);
      f.env.MIGRATION_SOURCE_EVIDENCE.observe=sourceBefore;f.db.prepare('UPDATE scheduler_target_import SET state=? WHERE id=1').run(JSON.stringify(indexed));
      const finalState=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state,closed=await actual.prepareIndexClosure({id:closeId});
      assert.equal(closed.activationAuthorized,false);assert.equal(closed.restoreAuthorized,false);assert.deepEqual(await actual.prepareIndexClosure({id:closeId}),closed);
      await assert.rejects(actual.prepareIndexClosure({id:crypto.randomUUID()}),/closure differs/);
      await assert.rejects(actual.prepareIndexGuard({operation:'history-next'}),/closure held/);
      let off=0,commit=null;const finalPages=[];do{const page=await actual.observeIndexClosurePage({id:closeId,offset:off,commitment:commit});finalPages.push(Buffer.from(page.data,'base64'));off=page.next;commit=page.commitment;assert.equal(page.restoreAuthorized,false);}while(off!==null);
      const finalBody=Buffer.concat(finalPages).toString('utf8'),finalMac='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',observationKey,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-observation.commitment.v1',finalBody])))).toString('hex');assert.equal(finalMac,closed.commitment);
      // Independent verifier exercise with deliberately synthetic signed test
      // evidence. It cannot authorize a real migration or restore.
      const syntheticPost=JSON.parse(capturedBody);syntheticPost[5][0].state=JSON.stringify(indexed);
      const syntheticBody=JSON.stringify(syntheticPost),fakeFields=proof.slice(0,-1);
      fakeFields[5]='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',observationKey,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-observation.commitment.v1',syntheticBody])))).toString('hex');
      const fakeProof=JSON.stringify([...fakeFields,'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},postKey.privateKey,new TextEncoder().encode(JSON.stringify(fakeFields)))).toString('hex')]);
      const contextSecret=Buffer.alloc(32,44).toString('base64'),contextKey=await crypto.subtle.importKey('raw',Buffer.from(contextSecret,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
      const fakeDigest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',contextKey,new TextEncoder().encode(JSON.stringify(['cygnus.v2-migration.index-poststate.v1',fakeProof])))).toString('hex');
      const fakeFinal=JSON.parse(syntheticBody);delete fakeFinal[3].historyGuard;fakeFinal[3].indexPredecessor={id:first.id,postDigest:fakeDigest};const fakeFinalBody=JSON.stringify(fakeFinal);
      const fakeFinalCommitment='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',observationKey,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-observation.commitment.v1',fakeFinalBody])))).toString('hex');
      const expected={sourceNamespace:f.env.MIGRATION_SOURCE,targetNamespace:f.env.MIGRATION_TARGET,migrationId:f.env.MIGRATION_ID,epoch:Number(f.env.MIGRATION_EPOCH),keyId:f.env.MIGRATION_KEY_ID,anchorId:f.env.MIGRATION_ANCHOR_ID,anchorKeyId:f.env.MIGRATION_ANCHOR_KEY_ID,anchorPublicKey:f.env.MIGRATION_ANCHOR_PUBLIC_KEY,receiptKeyId:f.env.MIGRATION_RECEIPT_KEY_ID,receiptPublicKey:f.env.MIGRATION_RECEIPT_PUBLIC_KEY,historyKey:f.env.MIGRATION_HISTORY_KEY};
      const finalInput={objectId:'c'.repeat(64),predecessorId:first.id,postDigest:fakeDigest,postProof:fakeProof,capturedBody:syntheticBody,finalBody:fakeFinalBody,finalCommitment:fakeFinalCommitment,observationKey:postEnv.INDEX_OBSERVATION_KEY,contextKey:contextSecret,postPublicKey:postPublic,sourceOperationsIdentity:syntheticPost[3].evidence.sourceOperationsIdentity,expected};
      assert.deepEqual(await verifyFinalIndex(finalInput),{indexVerified:true,predecessor:{id:first.id,postDigest:fakeDigest},finalCommitment:fakeFinalCommitment,currentSourceVerified:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false});
      for(const changed of [{postDigest:'hmac-sha256:v2:'+'0'.repeat(64)},{objectId:'d'.repeat(64)},{sourceOperationsIdentity:'sha256:'+'0'.repeat(64)},{finalBody:fakeFinalBody+' '},{capturedBody:syntheticBody+' '},{postProof:fakeProof+' '},{contextKey:finalInput.observationKey}])await assert.rejects(verifyFinalIndex({...finalInput,...changed}));
      const notIndexed=JSON.parse(syntheticBody);notIndexed[5][0].state=incompleteIndex;const notIndexedBody=JSON.stringify(notIndexed),notIndexedFields=[...fakeFields];
      notIndexedFields[5]='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',observationKey,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-observation.commitment.v1',notIndexedBody])))).toString('hex');
      const notIndexedProof=JSON.stringify([...notIndexedFields,'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},postKey.privateKey,new TextEncoder().encode(JSON.stringify(notIndexedFields)))).toString('hex')]);
      const notIndexedDigest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',contextKey,new TextEncoder().encode(JSON.stringify(['cygnus.v2-migration.index-poststate.v1',notIndexedProof])))).toString('hex');
      const notIndexedFinal=JSON.parse(notIndexedBody);delete notIndexedFinal[3].historyGuard;notIndexedFinal[3].indexPredecessor={id:first.id,postDigest:notIndexedDigest};const notIndexedFinalBody=JSON.stringify(notIndexedFinal);
      const notIndexedFinalCommit='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',observationKey,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-observation.commitment.v1',notIndexedFinalBody])))).toString('hex');
      await assert.rejects(verifyFinalIndex({...finalInput,postProof:notIndexedProof,postDigest:notIndexedDigest,capturedBody:notIndexedBody,finalBody:notIndexedFinalBody,finalCommitment:notIndexedFinalCommit}),/final index evidence unavailable/);
      const alteredClosure=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state);alteredClosure.indexClosure.tag='hmac-sha256:v2:'+'0'.repeat(64);f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(JSON.stringify(alteredClosure));
      await assert.rejects(actual.observeIndexClosurePage({id:closeId,offset:0,commitment:null}),/closure changed/);
      delete alteredClosure.indexClosure.id;f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(JSON.stringify(alteredClosure));await assert.rejects(actual.prepareIndexGuard({operation:'history-next'}),/closure held/);
      f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(finalState);f.db.prepare('UPDATE scheduler_target_import SET state=? WHERE id=1').run(incompleteIndex);
      const nextGuard=await actual.prepareIndexGuard({operation:'history-next'});assert.notEqual(nextGuard.id,first.id);
      const nextWdb=new DatabaseSync(':memory:'),nextAdb=new DatabaseSync(':memory:'),nextWobjects=new Map(),nextAobjects=new Map();
      const nextStore=db=>({sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}});
      const nextJournal=map=>({async get(k){const value=map.get(k);return value===undefined?null:{size:Buffer.byteLength(value),text:async()=>value};},async list({prefix}){return {objects:[...map.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};},async put(k,value){if(map.has(k))return null;map.set(k,value);return {};}});
      try {
       const nenv={...env,INDEX_MULTI_STEP_ENABLED:'true',JOURNAL:nextJournal(nextWobjects)},nw=()=>new IndexWitness({storage:nextStore(nextWdb)},nenv);
       await nw().lock({id:nextGuard.id});await nw().confirm({id:nextGuard.id});let offset=0,commitment=null;do{const page=await nw().page({id:nextGuard.id,offset,commitment});offset=page.next;commitment=page.commitment;}while(offset!==null);let audited;do{audited=await nw().auditNext({id:nextGuard.id});}while(!audited.complete);await nw().compare({id:nextGuard.id});await nw().finish({id:nextGuard.id});
       const naenv={...archiveEnv,INDEX_MULTI_STEP_ENABLED:'true',CAPTURE:{capture:x=>nw().capture(x)},JOURNAL:nextJournal(nextAobjects)},na=()=>new IndexArchive({storage:nextStore(nextAdb)},naenv);
       await na().begin({id:nextGuard.id});let step;for(let revision=1;;revision++){step=await na().step({id:nextGuard.id,expectedRevision:revision});if(step.complete)break;}let page,count=0,cursor=null;do{page=await na().inventory({id:nextGuard.id,expectedCount:count,cursor});count=page.count;cursor=page.cursor;}while(!page.complete);await na().compare({id:nextGuard.id});
       successorEnv.INDEX_MULTI_STEP_ENABLED='true';successorEnv.CAPTURE={capture:x=>nw().capture(x)};successorEnv.ARCHIVE_EVIDENCE={evidence:x=>na().evidence(x)};
       const predecessor={id:first.id,postDigest:'hmac-sha256:v2:'+'9'.repeat(64)};
       await assert.rejects(successor().reserve({id:nextGuard.id,predecessor:{...predecessor,postDigest:'hmac-sha256:v2:'+'8'.repeat(64)},lease:apply.lease,bundle:{}}),/index successor unavailable/);
       await successor().reserve({id:nextGuard.id,predecessor,lease:apply.lease,bundle:{}});
       successorEnv.LINK.claim=async input=>{assert.equal(input.priorIndexClaimId,first.id);assert.equal(input.priorIndexPostDigest,predecessor.postDigest);return {claimed:true,activationAuthorized:false};};
       assert.deepEqual(await actual.applyPreparedIndex({...apply,id:nextGuard.id}),{applied:true,activationAuthorized:false});
       assert.equal(JSON.parse(f.db.prepare('SELECT state FROM scheduler_target_import').get().state).phase,'indexing');
      }finally{nextWdb.close();nextAdb.close();}
      // Restore the test fixture only; no production restore or release is performed.
      f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(priorState);

    }finally{pdb.close();f.db.exec('DROP TABLE scheduler_target_lookup; DROP TABLE scheduler_target_jobs; DROP TABLE scheduler_target_import');}


  }finally{adb.close();}

  // A near-limit capture with heavy JSON escaping must fail before journaling
  // if its nested state cannot be reopened under the persisted-state bound.
  const captured=await witness().capture({id:first.id}),large=JSON.parse(captured.body),guarded=large[3],g=guarded.historyGuard;
  g.operation='history-next';g.action={kind:'segment',revision:1};const ddl={scheduler_target_import:'CREATE TABLE scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)',scheduler_target_jobs:'CREATE TABLE scheduler_target_jobs (job_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, identity_tag TEXT NOT NULL, payload_tag TEXT NOT NULL, segment_commitment TEXT NOT NULL, previous_commitment TEXT)',scheduler_target_lookup:'CREATE TABLE scheduler_target_lookup (id INTEGER PRIMARY KEY CHECK (id=1), state TEXT NOT NULL, mac TEXT NOT NULL)'};for(const [name,sql] of Object.entries(ddl))large[4].push({type:'table',name,tbl_name:name,sql});large[5]=[{id:1,state:JSON.stringify({config:guarded.evidence,phase:'segments',revision:1,previous:null,pending:null,jobCount:0,cursor:0})}];large[6]=Array.from({length:512},(_,i)=>({job_id:`job-${String(i).padStart(4,'0')}`,revision:1,ordinal:i,identity_tag:'a'.repeat(64),payload_tag:'b'.repeat(64),segment_commitment:'hmac-sha256:v2:'+'c'.repeat(64),previous_commitment:null}));
  const setPadding=n=>{guarded.snapshot=JSON.stringify({schedules:[{x:'\\'.repeat(n)}],pendingSchedules:[],jobs:[],adoption:[]});guarded.cursor=1;const plain={...guarded};delete plain.historyGuard;g.preProjection=JSON.stringify([large[0],large[1],large[2],plain,...large.slice(4)]);return JSON.stringify(large);};
  let lo=0,hi=1000000;while(lo<hi){const mid=Math.ceil((lo+hi)/2);if(Buffer.byteLength(setPadding(mid))<=2*1024*1024)lo=mid;else hi=mid-1;}setPadding(lo);
  const ik=await crypto.subtle.importKey('raw',Buffer.from(f.env.INDEX_OBSERVATION_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),sign=async fields=>'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',ik,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  g.preCommitment=await sign(['cygnus.scheduler.index-guard.pre-state.v2',g.preProjection]);g.tag=await sign(['cygnus.scheduler.index-guard.v2','c'.repeat(64),g.id,g.operation,g.action,g.preCommitment]);const largeBody=JSON.stringify(large),largeCommitment=await sign(['cygnus.scheduler.index-observation.commitment.v1',largeBody]);
  assert.ok(Buffer.byteLength(largeBody)<=2*1024*1024);const largeDb=new DatabaseSync(':memory:'),largeObjects=new Map(),largeStorage={sql:{exec(query,...args){const stmt=largeDb.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){largeDb.exec('BEGIN');try{const value=fn();largeDb.exec('COMMIT');return value;}catch(e){largeDb.exec('ROLLBACK');throw e;}}},largeJournal={async get(k){const body=largeObjects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async put(k,body){largeObjects.set(k,body);return {};}};
  try{const largeEnv={...archiveEnv,CAPTURE:{async capture(){return {body:largeBody,commitment:largeCommitment,currentSourceVerified:false,activationAuthorized:false};}},JOURNAL:largeJournal};const archive=()=>new IndexArchive({storage:largeStorage},largeEnv);try{await archive().begin({id:first.id});const stored=largeDb.prepare('SELECT state FROM archive_state').get().state;assert.ok(Buffer.byteLength(stored)<=4*1024*1024);await archive().begin({id:first.id});}catch(e){assert.match(String(e),/index archive verification unavailable/);assert.equal(largeObjects.size,0);assert.equal(largeDb.prepare('SELECT count(*) n FROM archive_state').get().n,0);}}finally{largeDb.close();}
  const path=`v2-index-witness/${'c'.repeat(64)}/lock.json`,saved=objects.get(path);
  f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(before);
  const next=await actual.prepareIndexGuard({operation:'history-begin'});assert.notEqual(next.id,first.id);
  await assert.rejects(witness().lock(),/independent index witness unavailable/);await assert.rejects(witness().page({id:next.id,offset:0,commitment:null}),/independent index witness unavailable/);assert.equal(objects.get(path),saved);
  assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='scheduler_target_import'").get().n,0);
 }finally{wdb.close();f.db.close();}
});


test('archive-derived index verification checks a nonempty partial revision and rejects an altered row',async()=>{
 for(const tamper of [false,true,'cursor','action','pagination','empty-final']){
  const extra=tamper==='pagination'?40:0,f=await bootstrapFixture(extra,60),wdb=new DatabaseSync(':memory:'),adb=new DatabaseSync(':memory:'),objects=new Map(),archiveObjects=new Map();
  const storage=db=>({sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}});
  const journal=map=>({async get(k){const body=map.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async list({prefix}){return {objects:[...map.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};},async put(k,body){if(!map.has(k))map.set(k,body);return {};}});
  try{await f.scheduler.bootstrapBegin(f.evidence);for(let i=0;i<2+extra;i++)await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapHistoryBegin();await f.scheduler.bootstrapHistoryNext();await f.scheduler.bootstrapHistoryNext();
   const status=await f.scheduler.bootstrapHistoryStatus();assert.equal(status.phase,'indexing');assert.equal(status.cursor,50);
   if(tamper===true)f.db.prepare('UPDATE scheduler_target_jobs SET payload_tag=? WHERE job_id=?').run('0'.repeat(64),'job-000');
   if(tamper==='cursor'){const row=JSON.parse(f.db.prepare('SELECT state FROM scheduler_target_import').get().state);row.cursor=49;f.db.prepare('UPDATE scheduler_target_import SET state=?').run(JSON.stringify(row));}
   const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),guard=await actual.prepareIndexGuard({operation:'history-next'});
   if(tamper==='action'){const row=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state),g=row.historyGuard;g.action.cursor=0;const k=await crypto.subtle.importKey('raw',Buffer.from(f.env.INDEX_OBSERVATION_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);g.tag='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-guard.v2','c'.repeat(64),g.id,g.operation,g.action,g.preCommitment])))).toString('hex');f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=?').run(JSON.stringify(row));}
   const env={EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),WITNESS_KEY:Buffer.alloc(32,33).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY,SOURCE:{guard:()=>actual.observeIndexGuard(),page:x=>actual.observeIndexPage(x)},HISTORY:{current:()=>f.env.DELTA_AUTHORITY.current()},JOURNAL:journal(objects)};
   const witness=()=>new IndexWitness({storage:storage(wdb)},env);await witness().lock();await witness().confirm();let offset=0,commitment=null;do{const p=await witness().page({id:guard.id,offset,commitment});offset=p.next;commitment=p.commitment;}while(offset!==null);let a;do{a=await witness().auditNext({id:guard.id});}while(!a.complete);await witness().compare({id:guard.id});
   const ae={...f.env,EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),WITNESS_KEY:Buffer.alloc(32,34).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY,CAPTURE:{capture:x=>witness().capture(x)},ARCHIVE:{get:k=>f.env.MIGRATION_ARCHIVE.get(k),async list({prefix,limit,cursor}){const keys=[...f.objects.keys()].filter(k=>k.startsWith(prefix)).sort();if(tamper==='empty-final')return cursor===undefined?{objects:keys.map(key=>({key})),truncated:true,cursor:'end'}:{objects:[],truncated:false};const start=cursor===undefined?0:Number(cursor),end=Math.min(start+limit,keys.length);return {objects:keys.slice(start,end).map(key=>({key})),truncated:end<keys.length,...(end<keys.length?{cursor:String(end)}:{})};}},JOURNAL:journal(archiveObjects)};
   const archive=()=>new IndexArchive({storage:storage(adb)},ae);if(tamper==='cursor'||tamper==='action'){await assert.rejects(archive().begin({id:guard.id}),/index archive verification unavailable/);continue;}await archive().begin({id:guard.id});let step;for(let revision=1;;revision++){step=await archive().step({id:guard.id,expectedRevision:revision});if(step.complete)break;}let page,expectedCount=0,cursor=null;do{const request={id:guard.id,expectedCount,cursor};page=await archive().inventory(request);assert.deepEqual(await archive().inventory(request),page);await assert.rejects(archive().inventory({...request,cursor:'wrong'}),/index archive verification unavailable/);expectedCount=page.count;cursor=page.cursor;}while(!page.complete);if(tamper==='pagination')assert.equal(expectedCount,42);
   if(tamper===true)await assert.rejects(archive().compare({id:guard.id}),/index archive verification unavailable/);else assert.equal((await archive().compare({id:guard.id})).archiveIndexMatches,true);
  }finally{adb.close();wdb.close();f.db.close();}
 }
});


test('archive replay verifies historical lookup candidates and rejects forged lookup state',async()=>{
 for(const mode of ['begin','next','completed-begin','candidate','action','badtype']){
  const f=await readyFixture(true),wdb=new DatabaseSync(':memory:'),adb=new DatabaseSync(':memory:'),objects=new Map(),archiveObjects=new Map();
  const storage=db=>({sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}});
  const journal=map=>({async get(k){const body=map.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async list({prefix}){return {objects:[...map.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};},async put(k,body){if(!map.has(k))map.set(k,body);return {};}});
  try{f.db.prepare('UPDATE v2_scheduler_control SET ready=0 WHERE id=1').run();const input={id:'lookup-one',jobId:'job-old'};
   if(mode!=='begin'){await f.scheduler.bootstrapHistoricalLookupBegin(input);await f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:1});}
   if(mode==='completed-begin'||mode==='badtype')await f.scheduler.bootstrapHistoricalLookupNext({...input,expectedRevision:2});
   if(mode==='candidate'){const row=f.db.prepare('SELECT state FROM scheduler_target_lookup').get(),value=JSON.parse(row.state);value.candidate.payload='0'.repeat(64);const key=await crypto.subtle.importKey('raw',Buffer.from(f.env.MIGRATION_HISTORY_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);const signature=Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler-target.lookup-cursor.v1',value])))).toString('hex');f.db.prepare('UPDATE scheduler_target_lookup SET state=?,mac=?').run(JSON.stringify(value),signature);}
   const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),prep=mode==='begin'?{operation:'lookup-begin',...input}:(mode==='completed-begin'||mode==='badtype')?{operation:'lookup-begin',id:'lookup-two',jobId:'job-old'}:{operation:'lookup-next',...input,expectedRevision:2},guard=await actual.prepareIndexGuard(prep);
   if(mode==='action'){const row=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state),g=row.historyGuard;g.action.expectedRevision=1;const key=await crypto.subtle.importKey('raw',Buffer.from(f.env.INDEX_OBSERVATION_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);g.tag='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler.index-guard.v2','c'.repeat(64),g.id,g.operation,g.action,g.preCommitment])))).toString('hex');f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=?').run(JSON.stringify(row));}
   const env={EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),WITNESS_KEY:Buffer.alloc(32,33).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY,SOURCE:{guard:()=>actual.observeIndexGuard(),page:x=>actual.observeIndexPage(x)},HISTORY:{current:()=>f.env.DELTA_AUTHORITY.current()},JOURNAL:journal(objects)};
   const witness=()=>new IndexWitness({storage:storage(wdb)},env);await witness().lock();await witness().confirm();let offset=0,commitment=null;do{const p=await witness().page({id:guard.id,offset,commitment});offset=p.next;commitment=p.commitment;}while(offset!==null);let a;do{a=await witness().auditNext({id:guard.id});}while(!a.complete);await witness().compare({id:guard.id});
   const ae={...f.env,EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),WITNESS_KEY:Buffer.alloc(32,34).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY,CAPTURE:{capture:x=>witness().capture(x)},ARCHIVE:f.env.MIGRATION_ARCHIVE,JOURNAL:journal(archiveObjects)},archive=()=>new IndexArchive({storage:storage(adb)},ae);
   if(mode==='badtype'){const original=await witness().capture({id:guard.id}),o=JSON.parse(original.body),row=o[7][0],cursor=JSON.parse(row.state);cursor.id=42;const hk=await crypto.subtle.importKey('raw',Buffer.from(f.env.MIGRATION_HISTORY_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),ik=await crypto.subtle.importKey('raw',Buffer.from(f.env.INDEX_OBSERVATION_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),sign=async(k,fields)=>'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');row.state=JSON.stringify(cursor);row.mac=(await sign(hk,['cygnus.scheduler-target.lookup-cursor.v1',cursor])).slice(15);const b=o[3],g=b.historyGuard,plain={...b};delete plain.historyGuard;g.preProjection=JSON.stringify([o[0],o[1],o[2],plain,...o.slice(4)]);g.preCommitment=await sign(ik,['cygnus.scheduler.index-guard.pre-state.v2',g.preProjection]);g.tag=await sign(ik,['cygnus.scheduler.index-guard.v2',o[1],g.id,g.operation,g.action,g.preCommitment]);const body=JSON.stringify(o),commitment=await sign(ik,['cygnus.scheduler.index-observation.commitment.v1',body]);ae.CAPTURE={async capture(){return {body,commitment,currentSourceVerified:false,activationAuthorized:false};}};await assert.rejects(archive().begin({id:guard.id}),/index archive verification unavailable/);continue;}
   if(mode==='action'){await assert.rejects(archive().begin({id:guard.id}),/index archive verification unavailable/);continue;}
   await archive().begin({id:guard.id});for(let revision=1;revision<=f.snapshots.length;revision++)await archive().step({id:guard.id,expectedRevision:revision});await archive().inventory({id:guard.id,expectedCount:0,cursor:null});
   if(mode==='candidate')await assert.rejects(archive().compare({id:guard.id}),/index archive verification unavailable/);else {const result=await archive().compare({id:guard.id});assert.equal(result.archiveIndexMatches,true);assert.equal(result.lookupCursorMatches,mode==='begin'?null:true);}
  }finally{adb.close();wdb.close();f.db.close();}
 }
});


test('poststate prediction matches every actual historical target transition',async()=>{
 for(const operation of ['history-begin','segment','index','index-later','index-empty-final','lookup-begin','lookup-next','lookup-absent','lookup-replace']){
  const f=await bootstrapFixture(0,operation==='index-empty-final'?0:operation==='index-later'?110:60);
  try{await f.scheduler.bootstrapBegin(f.evidence);for(let i=0;i<f.snapshots.length;i++)await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapImportBatch();
   if(operation!=='history-begin')await f.scheduler.bootstrapHistoryBegin();
   if(operation==='index'||operation==='index-later'||operation==='index-empty-final')await f.scheduler.bootstrapHistoryNext();
   if(operation==='index-later')await f.scheduler.bootstrapHistoryNext();
   if(operation==='index-empty-final'){await f.scheduler.bootstrapHistoryNext();await f.scheduler.bootstrapHistoryNext();}
   if(operation.startsWith('lookup')){for(let n=0;n<20&&(await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';n++)await f.scheduler.bootstrapHistoryNext();assert.equal((await f.scheduler.bootstrapHistoryStatus()).phase,'indexed');if(operation==='lookup-next'||operation==='lookup-absent')await f.scheduler.bootstrapHistoricalLookupBegin({id:'lookup-one',jobId:operation==='lookup-absent'?'missing':'job-000'});if(operation==='lookup-replace'){await f.scheduler.bootstrapHistoricalLookupBegin({id:'lookup-old',jobId:'job-000'});await f.scheduler.bootstrapHistoricalLookupNext({id:'lookup-old',jobId:'job-000',expectedRevision:1});await f.scheduler.bootstrapHistoricalLookupNext({id:'lookup-old',jobId:'job-000',expectedRevision:2});}}
   const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),prep=operation==='history-begin'?{operation}:operation==='segment'||operation.startsWith('index')?{operation:'history-next'}:operation==='lookup-begin'||operation==='lookup-replace'?{operation:'lookup-begin',id:'lookup-one',jobId:'job-000'}:{operation:'lookup-next',id:'lookup-one',jobId:operation==='lookup-absent'?'missing':'job-000',expectedRevision:1},guard=await actual.prepareIndexGuard(prep);
   const capture=async()=>{let offset=0,commitment=null;const chunks=[];do{const page=await actual.observeIndexPage({id:guard.id,offset,commitment});chunks.push(Buffer.from(page.data,'base64'));offset=page.next;commitment=page.commitment;}while(offset!==null);return Buffer.concat(chunks).toString();};
   const before=await capture(),root=`scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/`,segment=operation==='segment'||operation.startsWith('index')||operation==='lookup-next'||operation==='lookup-absent'?f.objects.get(root+(operation==='index-empty-final'?'2':'1')+'.json'):null;
   const config={sourceNamespace:f.env.MIGRATION_SOURCE,targetNamespace:f.env.MIGRATION_TARGET,migrationId:f.env.MIGRATION_ID,keyId:f.env.MIGRATION_KEY_ID,epoch:Number(f.env.MIGRATION_EPOCH),anchorId:f.env.MIGRATION_ANCHOR_ID,anchorKeyId:f.env.MIGRATION_ANCHOR_KEY_ID,anchorPublicKey:f.env.MIGRATION_ANCHOR_PUBLIC_KEY,receiptKeyId:f.env.MIGRATION_RECEIPT_KEY_ID,receiptPublicKey:f.env.MIGRATION_RECEIPT_PUBLIC_KEY,anchor:f.evidence.anchor,receipt:f.evidence.receipt,key:f.env.MIGRATION_HISTORY_KEY};
   const target=new SchedulerHistoryTarget(f.storage,{async get(k){const item=await f.env.MIGRATION_ARCHIVE.get(k);return item?{size:item.size,text:async()=>item.body}:null;}},config,false);
   if(operation==='history-begin'){target.initializeSchema();await target.begin();}else if(operation==='segment')await target.importRevision(1);else if(operation.startsWith('index'))await target.indexBatch(operation==='index-empty-final'?2:1);else if(operation==='lookup-begin'||operation==='lookup-replace')await target.beginLookup({id:'lookup-one',jobId:'job-000'});else await target.lookupNext({id:'lookup-one',jobId:operation==='lookup-absent'?'missing':'job-000',expectedRevision:1});
   const expected=await expectedIndexPoststate(before,f.env.MIGRATION_HISTORY_KEY,segment),after=await capture();assert.equal(expected,after,operation);
   if(segment)await assert.rejects(expectedIndexPoststate(before,f.env.MIGRATION_HISTORY_KEY,segment+' '));
  }finally{f.db.close();}
 }
});


test('poststate prediction rejects a lookup cursor that cannot be persisted',async()=>{
 const f=await bootstrapFixture(0,false,0,8000);
 try{await f.scheduler.bootstrapBegin(f.evidence);for(let i=0;i<f.snapshots.length;i++)await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapHistoryBegin();for(let n=0;n<20&&(await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';n++)await f.scheduler.bootstrapHistoryNext();await f.scheduler.bootstrapHistoricalLookupBegin({id:'lookup-one',jobId:'job-old'});
  const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),guard=await actual.prepareIndexGuard({operation:'lookup-next',id:'lookup-one',jobId:'job-old',expectedRevision:1});let offset=0,commitment=null;const chunks=[];do{const page=await actual.observeIndexPage({id:guard.id,offset,commitment});chunks.push(Buffer.from(page.data,'base64'));offset=page.next;commitment=page.commitment;}while(offset!==null);
  const config={sourceNamespace:f.env.MIGRATION_SOURCE,targetNamespace:f.env.MIGRATION_TARGET,migrationId:f.env.MIGRATION_ID,keyId:f.env.MIGRATION_KEY_ID,epoch:Number(f.env.MIGRATION_EPOCH),anchorId:f.env.MIGRATION_ANCHOR_ID,anchorKeyId:f.env.MIGRATION_ANCHOR_KEY_ID,anchorPublicKey:f.env.MIGRATION_ANCHOR_PUBLIC_KEY,receiptKeyId:f.env.MIGRATION_RECEIPT_KEY_ID,receiptPublicKey:f.env.MIGRATION_RECEIPT_PUBLIC_KEY,anchor:f.evidence.anchor,receipt:f.evidence.receipt,key:f.env.MIGRATION_HISTORY_KEY},target=new SchedulerHistoryTarget(f.storage,{async get(k){const item=await f.env.MIGRATION_ARCHIVE.get(k);return item?{size:item.size,text:async()=>item.body}:null;}},config,false);
  await assert.rejects(target.lookupNext({id:'lookup-one',jobId:'job-old',expectedRevision:1}),/oversized/);await assert.rejects(expectedIndexPoststate(Buffer.concat(chunks).toString(),f.env.MIGRATION_HISTORY_KEY,f.objects.get(`scheduler-history-v2/${baseId.targetNamespace}/${baseId.migrationId}/1.json`)),/index poststate invalid/);
 }finally{f.db.close();}
});


test('poststate observer rejects an oversized escaped prestate before writing its pre checkpoint',async()=>{
 const db=new DatabaseSync(':memory:'),objects=new Map(),id='11111111-1111-4111-8111-111111111111',object='c'.repeat(64),observationKey=Buffer.alloc(32,31).toString('base64'),historyKey=Buffer.alloc(32,11).toString('base64'),journalKey=Buffer.alloc(32,41).toString('base64');
 const key=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),archive=await key(),post=await key(),anchor=await key(),receipt=await key(),exportPublic=async k=>Buffer.from(await crypto.subtle.exportKey('spki',k.publicKey)).toString('base64');const archivePublic=await exportPublic(archive),postPublic=await exportPublic(post),anchorPublic=await exportPublic(anchor),receiptPublic=await exportPublic(receipt),postPrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',post.privateKey)).toString('base64');
 const ik=await crypto.subtle.importKey('raw',Buffer.from(observationKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),mac=async fields=>'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',ik,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
 const guardTag='hmac-sha256:v2:'+'a'.repeat(64),action={kind:'history-begin'},observation=n=>JSON.stringify(['cygnus.scheduler.index-observation.v1',object,id,{evidence:{anchorPublicKey:anchorPublic,receiptPublicKey:receiptPublic},historyGuard:{operation:'history-begin',action,preCommitment:guardTag},padding:'\\'.repeat(n)},[],[],[],[]]);let lo=0,hi=2*1024*1024;while(lo<hi){const mid=Math.ceil((lo+hi)/2);if(Buffer.byteLength(observation(mid))<=2*1024*1024)lo=mid;else hi=mid-1;}const body=observation(lo),commitment=await mac(['cygnus.scheduler.index-observation.commitment.v1',body]);
 const fields=['cygnus.index-archive.evidence.v1',object,id,commitment,'history-begin',action,guardTag,'anchor-one',1,'hmac-sha256:v2:'+'b'.repeat(64),'hmac-sha256:v2:'+'c'.repeat(64),'hmac-sha256:v2:'+'d'.repeat(64),false,true,false],signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},archive.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),evidence=JSON.stringify([...fields,signature]),fingerprint=Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(evidence))).toString('hex');
 const successor=JSON.stringify(['cygnus.index-successor.prepared.v1',object,'hmac-sha256:v2:'+'e'.repeat(64),id,fingerprint,commitment,'history-begin',action,guardTag,'anchor-one',1,'hmac-sha256:v2:'+'b'.repeat(64),'hmac-sha256:v2:'+'c'.repeat(64),'hmac-sha256:v2:'+'d'.repeat(64),false,false,false,'hmac-sha256:v2:'+'f'.repeat(64)]);
 const storage={sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}},journal={async get(k){const body=objects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async put(k,body){if(!objects.has(k))objects.set(k,body);return {};}};
 const env={EXPECTED_SCHEDULER_OBJECT_ID:object,POST_JOURNAL_KEY:journalKey,INDEX_OBSERVATION_KEY:observationKey,MIGRATION_HISTORY_KEY:historyKey,ARCHIVE_EVIDENCE_PUBLIC_KEY:archivePublic,MIGRATION_ANCHOR_PUBLIC_KEY:anchorPublic,MIGRATION_RECEIPT_PUBLIC_KEY:receiptPublic,POST_PUBLIC_KEY:postPublic,POST_SIGNING_KEY:postPrivate,SUCCESSOR:{async reserve(){return {receipt:successor,poststateVerified:false,applyAuthorized:false,activationAuthorized:false};}},ARCHIVE_EVIDENCE:{async evidence(){return evidence;}},CAPTURE:{async capture(){return {body,commitment,currentSourceVerified:false,activationAuthorized:false};}},JOURNAL:journal};
 try{const observer=()=>new IndexPoststate({storage},env);await observer().begin({id});await observer().bind({id});await assert.rejects(observer().pre({id}),/index poststate unavailable/);assert.equal((await observer().status({id})).phase,'evidence');assert.equal([...objects.keys()].some(k=>k.endsWith('/pre.json')),false);}finally{db.close();}
});

test('workerd independent index witness preserves one target lock',async()=>{
 const {Miniflare,convertV4MiniflareOptions}=await import('miniflare');const f=await bootstrapFixture();let mf;
 try{
  await f.scheduler.bootstrapBegin(f.evidence);await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapVerifyNext();await f.scheduler.bootstrapImportBatch();await f.scheduler.bootstrapImportBatch();
  const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),before=f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state;
  const first=await actual.prepareIndexGuard({operation:'history-begin'}),guard=await actual.observeIndexGuard(),head=await f.env.DELTA_AUTHORITY.current();
  f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1').run(before);const second=await actual.prepareIndexGuard({operation:'history-begin'}),other=await actual.observeIndexGuard();assert.notEqual(first.id,second.id);
  const fixture=`import {WorkerEntrypoint} from 'cloudflare:workers';let guard=${JSON.stringify(guard)};const head=${JSON.stringify(head)};export class Source extends WorkerEntrypoint{guard(){return guard}set(x){guard=x}}export class History extends WorkerEntrypoint{current(){return head}}export default {fetch(){return new Response(null,{status:404})}}`;
  const client=`export default {async fetch(req,env){try{const {binding,method,input}=await req.json();return Response.json({value:(await env[binding][method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
  const witness=await load('../services/v2-index-witness/src/index.ts');
  mf=new Miniflare(convertV4MiniflareOptions({workers:[
   {name:'fixture',compatibilityDate:'2026-11-30',modules:true,script:fixture},
   {name:'witness',compatibilityDate:'2026-11-30',modules:true,script:witness,durableObjects:{WITNESS:{className:'IndexWitness',useSQLite:true}},r2Buckets:{JOURNAL:'journal'},bindings:{EXPECTED_SCHEDULER_OBJECT_ID:'c'.repeat(64),WITNESS_KEY:Buffer.alloc(32,33).toString('base64'),INDEX_OBSERVATION_KEY:f.env.INDEX_OBSERVATION_KEY},serviceBindings:{SOURCE:{name:'fixture',entrypoint:'Source'},HISTORY:{name:'fixture',entrypoint:'History'}}},
   {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{WITNESS:{name:'witness',entrypoint:'IndexWitnessAdmin'},SOURCE:{name:'fixture',entrypoint:'Source'}}},
  ]}));
  const call=async(binding,method,input)=>{const r=await (await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()}};
  const locked=await call('WITNESS','lock',{});assert.equal(locked.status,200,JSON.stringify(locked.body));assert.equal(locked.body.value.id,first.id);assert.equal(locked.body.value.activationAuthorized,false);
  assert.equal((await call('WITNESS','confirm',{})).status,200);assert.equal((await call('WITNESS','lock',{})).status,200);await call('SOURCE','set',other);assert.equal((await call('WITNESS','lock',{})).status,409);
  for(const method of ['release','apply','clear'])assert.equal((await call('WITNESS',method,{})).status,409);
 }finally{if(mf)await mf.dispose();f.db.close();}
});

async function heldIssuerFixture(id){
 const {V2OperationsControl}=await import(url(await load('../services/shared/v2-operations-control.ts'))),db=new DatabaseSync(':memory:'),objects=new Map(),historyKey=Buffer.alloc(32,61).toString('base64'),namespace='sha256:'+'e'.repeat(64);
 const storage={sql:{exec(q,...v){const stmt=db.prepare(q),rows=stmt.columns().length?stmt.all(...v):(stmt.run(...v),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const v=fn();db.exec('COMMIT');return v;}catch(e){db.exec('ROLLBACK');throw e;}}};
 const archive={async get(k){const body=objects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async head(k){return objects.has(k)?{}:null;},async put(k,v){if(objects.has(k))return null;objects.set(k,v);return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
 const control=new V2OperationsControl(storage,archive,{async current(){return {revision:1,digest:'hmac-sha256:v2:'+'d'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}},{controlId:'successor-test',targetNamespace:namespace,historyKey,admissionKey:Buffer.alloc(32,62).toString('base64')});
 await control.bootstrap();const before=JSON.parse(db.prepare('SELECT state FROM v2_control WHERE id=1').get().state),fields=['cygnus.v2-operations.control-event.v2','successor-test',namespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]],k=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
 objects.set('v2-control/successor-test/0000000000000001.json',body);db.prepare('UPDATE v2_control SET state=? WHERE id=1').run(JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
 const admission=await control.beginIssuer({id:`issuer:${id}`,kind:'issuer-v2-dispatch',capability:'cap:v1:'+'1'.repeat(64),expectedEpoch:2});return {control,admission,db};
}

test('held issuer successor observation authenticates exact roster and rejects forged acknowledgements',async()=>{
 const prior='11111111-1111-4111-8111-111111111111',nextId='22222222-2222-4222-8222-222222222222',cfg={...config,serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'};
 const prev={...cfg,jobId:prior,state:'complete',createdAt:1,previousExpiresAt:100000},upcoming={...cfg,jobId:nextId,state:'issuing',issuerEpoch:2,createdAt:2,previousExpiresAt:200000};
 const row=j=>({id:j.jobId,path:j.path,state:j.state,job:JSON.stringify(j)}),adoption={path:cfg.path,version:1,job_id:prior,deadline:1000,consumers:JSON.stringify(cfg.consumers),acknowledgements:JSON.stringify(cfg.consumers)};
 const snapshot=JSON.stringify({schedules:[{path:cfg.path,config:JSON.stringify(cfg),next_due:1000}],pendingSchedules:[],jobs:[row(prev),row(upcoming)],adoption:[adoption]});
 const f=await readyFixture(true,0,false,snapshot),held=await heldIssuerFixture(nextId),admission=held.admission,issuance={jobId:nextId,path:cfg.path,version:2,accountId:cfg.accountId,serviceTokenId:cfg.serviceTokenId,probeUrl:cfg.probeUrl,previousExpiresAt:upcoming.previousExpiresAt,refreshSeconds:cfg.refreshSeconds};
 const batch=reader=>({async batch({keys}){const objects=[];for(const key of keys){const item=await reader.get(key);if(!item)throw Error('missing');objects.push({key,...item});}const root=keys[0].slice(0,keys[0].lastIndexOf('/')+1),inventory=await reader.list({prefix:root,limit:keys.length+1});return {objects,inventory};}});
 const env={...f.env,SUCCESSOR_HISTORY_ENABLED:'true',ISSUER_PROOF:{assertEpoch:a=>held.control.assertIssuer(a)},MIGRATION_ARCHIVE:batch(f.env.MIGRATION_ARCHIVE),HISTORY_ARCHIVE:batch(f.env.RESTORE_HISTORY_ARCHIVE)};
 f.env.V2_SUCCESSOR_OBSERVATION_ENABLED='true';f.env.V2_ISSUER_PROOF=env.ISSUER_PROOF;const history=new SuccessorHistoryProof({},env);f.env.SUCCESSOR_HISTORY={verify:x=>history.verify(x)};
 try {
  await assert.rejects(held.control.beginScheduler({id:'other',kind:'scheduler-acknowledge',capability:'cap:v1:'+'2'.repeat(64),expectedEpoch:2}),/admission unavailable/);const input={admission,issuance,previousJobId:prior,previousVersion:1},result=await f.scheduler.observeSuccessor(input);assert.equal(result.consumerCount,1);assert.equal(result.historyVerified,true);assert.equal(result.successorAuthorized,false);assert.equal(result.quiescenceProven,false);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE adoption SET acknowledgements=? WHERE path=?').run('[]',cfg.path);f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.observeSuccessor(input),/rows differ/);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE adoption SET acknowledgements=? WHERE path=?').run(JSON.stringify(cfg.consumers),cfg.path);f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  let signal,release;const entered=new Promise(r=>signal=r),waiting=new Promise(r=>release=r),verify=f.env.SUCCESSOR_HISTORY.verify;f.env.SUCCESSOR_HISTORY.verify=async x=>{const result=await verify(x);signal();await waiting;return result;};
  const pending=f.scheduler.observeSuccessor(input);await entered;f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE adoption SET acknowledgements=? WHERE path=?').run('[]',cfg.path);f.db.exec('UPDATE v2_scheduler_control SET ready=1');release();await assert.rejects(pending,/observation changed/);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE adoption SET acknowledgements=? WHERE path=?').run(JSON.stringify(cfg.consumers),cfg.path);f.db.exec('UPDATE v2_scheduler_control SET ready=1');f.env.SUCCESSOR_HISTORY.verify=verify;
  const first=env.HISTORY_ARCHIVE.batch;let reads=0;env.HISTORY_ARCHIVE.batch=async x=>{const result=await first(x);if(++reads===2)result.objects[0].body+=' ';return result;};await assert.rejects(f.scheduler.observeSuccessor(input),/successor history unavailable/);
 }finally{f.db.close();held.db.close();}
 const incomplete=JSON.parse(snapshot);incomplete.adoption[0].acknowledgements='[]';const g=await readyFixture(true,0,false,JSON.stringify(incomplete)),held2=await heldIssuerFixture(nextId);
 try{
  const env2={...g.env,SUCCESSOR_HISTORY_ENABLED:'true',ISSUER_PROOF:{assertEpoch:a=>held2.control.assertIssuer(a)},MIGRATION_ARCHIVE:batch(g.env.MIGRATION_ARCHIVE),HISTORY_ARCHIVE:batch(g.env.RESTORE_HISTORY_ARCHIVE)},proof2=new SuccessorHistoryProof({},env2);g.env.V2_SUCCESSOR_OBSERVATION_ENABLED='true';g.env.V2_ISSUER_PROOF=env2.ISSUER_PROOF;g.env.SUCCESSOR_HISTORY={verify:x=>proof2.verify(x)};
  const input={admission,issuance,previousJobId:prior,previousVersion:1};await assert.rejects(g.scheduler.observeSuccessor(input),/consumers invalid|adoption incomplete/);
  g.db.exec('UPDATE v2_scheduler_control SET ready=0');g.db.prepare('UPDATE adoption SET acknowledgements=? WHERE path=?').run(JSON.stringify(cfg.consumers),cfg.path);g.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(g.scheduler.observeSuccessor(input),/rows differ/);
  for(const bad of [[cfg.consumers[0],cfg.consumers[0]],[{role:'reader',subject:'other'}]]){g.db.exec('UPDATE v2_scheduler_control SET ready=0');g.db.prepare('UPDATE adoption SET acknowledgements=? WHERE path=?').run(JSON.stringify(bad),cfg.path);g.db.exec('UPDATE v2_scheduler_control SET ready=1');await assert.rejects(g.scheduler.observeSuccessor(input),/bootstrap (?:roster|adoption)|rows differ/);}
  g.db.exec('UPDATE v2_scheduler_control SET ready=0');g.db.prepare('UPDATE adoption SET acknowledgements=? WHERE path=?').run('[]',cfg.path);g.db.exec('UPDATE v2_scheduler_control SET ready=1');let entered,release;const started=new Promise(r=>entered=r),waiting=new Promise(r=>release=r);g.env.SUCCESSOR_HISTORY.verify=async x=>{entered();await waiting;return proof2.verify(x);};const pending=g.scheduler.observeSuccessor(input);await started;await held2.control.pause();release();await assert.rejects(pending,/fenced/);assert.equal((await held2.control.status()).outstanding,1);
 }finally{g.db.close();held2.db.close();}
});

test('workerd successor history proof uses bounded archive RPCs and rejects altered retained history',async()=>{
 const {Miniflare,convertV4MiniflareOptions}=await import('miniflare'),f=await restoreHistoryFixture();let mf;
 try{
  f.scheduler.ctx.id={toString(){return 'c'.repeat(64);}};f.env.RESTORE_OBSERVATION_KEY=key;
  const pages=[];let offset=0,commitment=null;do{const p=await f.scheduler.observeRestorePage({id:f.id,offset,commitment});pages.push(Buffer.from(p.data,'base64'));offset=p.next;commitment=p.commitment;}while(offset!==null);
  const local=JSON.parse(Buffer.concat(pages).toString())[3],high=await f.env.DELTA_AUTHORITY.current();
  const file=async p=>({type:'ESModule',path:p.replace(/\.ts$/,'.js'),contents:(await load('../'+p)).replace(/(from ['"])(\.{1,2}\/[^'"]+)(['"])/g,'$1$2.js$3')});
  const modules=await Promise.all(['services/v2-successor-history/src/index.ts','services/shared/scheduler-restore-validation.ts','services/shared/scheduler-history-receipt.ts','services/shared/scheduler-history-v2.ts','services/shared/scheduler-history-target.ts'].map(file));
  const reader=await load('../services/v2-archive-reader/src/index.ts'),fixture=`import{WorkerEntrypoint}from'cloudflare:workers';let ops=0,heads=0;export class Ops extends WorkerEntrypoint{assertEpoch(a){ops++;if(a.kind!=='issuer-v2-dispatch'||a.epoch!==1)throw Error('fenced')}counts(){return {ops,heads}}}export class Head extends WorkerEntrypoint{current(){heads++;return ${JSON.stringify(high)}}}export default{fetch(){return new Response(null,{status:404})}}`;
  const client=`export default{async fetch(req,env){const x=await req.json();try{return Response.json({value:(await env[x.binding][x.method](x.input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
  mf=new Miniflare(convertV4MiniflareOptions({workers:[
   {name:'fixture',compatibilityDate:'2026-11-30',modules:true,script:fixture},
   {name:'reader',compatibilityDate:'2026-11-30',modules:true,script:reader,bindings:{TARGET_NAMESPACE:baseId.targetNamespace,MIGRATION_ID:baseId.migrationId},r2Buckets:{MIGRATION_ARCHIVE:'migration',HISTORY_ARCHIVE:'history'}},
   {name:'proof',compatibilityDate:'2026-11-30',modules,bindings:{SUCCESSOR_HISTORY_ENABLED:'true',MIGRATION_SOURCE:f.env.MIGRATION_SOURCE,MIGRATION_TARGET:f.env.MIGRATION_TARGET,MIGRATION_ID:f.env.MIGRATION_ID,MIGRATION_EPOCH:f.env.MIGRATION_EPOCH,MIGRATION_KEY_ID:f.env.MIGRATION_KEY_ID,MIGRATION_ANCHOR_ID:f.env.MIGRATION_ANCHOR_ID,MIGRATION_ANCHOR_KEY_ID:f.env.MIGRATION_ANCHOR_KEY_ID,MIGRATION_ANCHOR_PUBLIC_KEY:f.env.MIGRATION_ANCHOR_PUBLIC_KEY,MIGRATION_RECEIPT_KEY_ID:f.env.MIGRATION_RECEIPT_KEY_ID,MIGRATION_RECEIPT_PUBLIC_KEY:f.env.MIGRATION_RECEIPT_PUBLIC_KEY,MIGRATION_HISTORY_KEY:key},serviceBindings:{ISSUER_PROOF:{name:'fixture',entrypoint:'Ops'},DELTA_AUTHORITY:{name:'fixture',entrypoint:'Head'},MIGRATION_ARCHIVE:{name:'reader',entrypoint:'MigrationArchiveReader'},HISTORY_ARCHIVE:{name:'reader',entrypoint:'AuthorityArchiveReader'}}},
   {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{PROOF:{name:'proof',entrypoint:'SuccessorHistoryProof'},COUNT:{name:'fixture',entrypoint:'Ops'}}}
  ]}));
  const migration=await mf.getR2Bucket('MIGRATION_ARCHIVE','reader'),history=await mf.getR2Bucket('HISTORY_ARCHIVE','reader');for(const [k,v] of f.objects)await migration.put(k,v);for(const [k,v] of f.history)await history.put(k,v);
  const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://test',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:res.status,body:await res.json()};};
  const id='22222222-2222-4222-8222-222222222222',admission={id:`issuer:${id}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'1'.repeat(64)},result=await call('PROOF','verify',{admission,local});assert.equal(result.status,200,JSON.stringify(result.body));assert.equal(result.body.value.historyVerified,true);assert.equal(result.body.value.successorAuthorized,false);
  const counts=(await call('COUNT','counts',{})).body.value;assert.deepEqual(counts,{ops:6,heads:2});
  await history.put(f.prefix+'0000000000000000.json','{}');assert.equal((await call('PROOF','verify',{admission,local})).status,409);
 }finally{if(mf)await mf.dispose();f.db.close();}
});

test('bootstrap snapshots its request before asynchronous verification', async () => {
  const f = await bootstrapFixture();
  try {
    const input = { anchor: f.evidence.anchor, receipt: f.evidence.receipt };
    const pending = f.scheduler.bootstrapBegin(input);
    input.anchor = 'changed-after-call';
    input.receipt = 'changed-after-call';
    await pending;
    const stored = JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap WHERE id = 1').get().state);
    assert.equal(stored.anchor, f.evidence.anchor);
    assert.equal(stored.receipt, f.evidence.receipt);
  } finally { f.db.close(); }
});

test('Scheduler snapshots inherited mutation arguments before acquiring admission', async () => {
  const f = await readyFixture();
  try {
    const original = {...config, path:'access/snapshot', consumers:[{role:'reader',subject:'consumer'}]};
    const input = structuredClone(original);
    const pending = f.scheduler.configure(input, 'snapshot-request');
    input.path = 'access/changed';
    input.consumers[0].subject = 'changed';
    await pending;
    const row = f.db.prepare('SELECT config FROM schedules WHERE path=?').get(original.path);
    assert.deepEqual(JSON.parse(row.config), original);
    assert.equal(f.db.prepare('SELECT path FROM schedules WHERE path=?').get('access/changed'), undefined);
  } finally { f.db.close(); }
});

test('restore snapshots the same operation id across consume, marker and undo', async () => {
  const f = await sqlFixture(), id = '11111111-1111-4111-8111-111111111111', other = '22222222-2222-4222-8222-222222222222', ids = [];
  try {
    f.env.RESTORE_CONTROL = { async consumeRestore(input) { ids.push(input.id); return {bookmark:'a'}; },
      async recordRestoreBaseline(input) { ids.push(input.id); }, async recordRestoreUndo(input) { ids.push(input.id); } };
    const request = {id};
    const pending = f.scheduler.applyFencedRestore(request);
    request.id = other;
    await assert.rejects(pending, /independent fence remains held/);
    assert.deepEqual(ids, [id,id,id]);
    assert.deepEqual(f.db.prepare('SELECT id FROM cygnus_v2_restore_markers').all().map(row=>row.id), [id]);
  } finally { f.db.close(); }
});

test('replacement observer validates and forwards one snapshot even for accessor input', () => {
  const id='11111111-1111-4111-8111-111111111111', other='22222222-2222-4222-8222-222222222222';
  let reads=0, forwarded;
  const entry=new SchedulerV2ReplacementEvidence({}, {REPLACEMENT_EVIDENCE_JOB_ID:id,SCHEDULER_V2:{getByName(){return {replacementEvidence(input){forwarded=input;}}}}});
  entry.observe({get jobId(){return ++reads===1 ? id : other;}});
  assert.equal(reads,1);
  assert.deepEqual(forwarded,{jobId:id});
});

test('issuer proof snapshots nested admission and issuance before checking the held epoch', async () => {
  const f = await readyFixture(), jobId='11111111-1111-4111-8111-111111111111';
  try {
    const admission={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'1'.repeat(64)};
    const job={...config,jobId,state:'issuing',issuerEpoch:1,createdAt:1,previousExpiresAt:5000};
    const issuance={jobId,path:job.path,accountId:job.accountId,serviceTokenId:job.serviceTokenId,probeUrl:job.probeUrl,previousExpiresAt:job.previousExpiresAt,refreshSeconds:job.refreshSeconds,version:42};
    f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=0');
    f.storage.sql.exec('INSERT INTO jobs VALUES (?, ?, ?, ?)',jobId,job.path,job.state,JSON.stringify(job));
    f.storage.sql.exec('UPDATE v2_scheduler_control SET ready=1');
    f.env.V2_ISSUER_PROOF={async assertEpoch(input){assert.deepEqual(input,admission);}};
    let observed;
    f.env.ISSUER_RESERVATION_PROOF={async assertReservation(input){observed=input;}};
    const request={admission:structuredClone(admission),issuance:structuredClone(issuance)};
    const pending=f.scheduler.assertIssuance(request);
    request.admission.epoch=2;
    request.issuance.version=43;
    await pending;
    assert.deepEqual(observed,{admission,path:config.path,operationId:jobId,version:42});
  } finally {f.db.close();}
});

test('historical lookup snapshots identifiers before source fence checks', async () => {
  const f=await importedWithHistory();
  try {
    for(let n=0;n<10 && (await f.scheduler.bootstrapHistoryStatus()).phase!=='indexed';n++) await f.scheduler.bootstrapHistoryNext();
    await f.scheduler.bootstrapHistoricalLookupBegin({id:'lookup-one',jobId:'job-old'});
    const input={id:'lookup-one',jobId:'job-old'};
    const pending=f.scheduler.bootstrapHistoricalLookupStatus(input);
    input.id='lookup-other';
    input.jobId='job-other';
    const result=await pending;
    assert.equal(result.nextRevision,1);
  } finally { f.db.close(); }
});


test('Scheduler index apply entrypoint targets the same object as guard preparation',async()=>{
 const calls=[],expected={id:'guard',lease:{id:'lease',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},bundle:{}};
 const endpoint=new SchedulerV2IndexApply({}, {SCHEDULER_V2:{getByName(name){calls.push(name);return {applyPreparedIndex(input){assert.deepEqual(input,expected);return {applied:true,activationAuthorized:false};}};}}});
 assert.deepEqual(await endpoint.apply(expected),{applied:true,activationAuthorized:false});assert.deepEqual(calls,['rotation-scheduler']);
});

test('guarded lookup never reports an intervening matching lookup as its own apply',async()=>{
 const f=await readyFixture(true);try{
  f.db.prepare('UPDATE v2_scheduler_control SET ready=0 WHERE id=1').run();const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),guard=await actual.prepareIndexGuard({operation:'lookup-begin',id:'lookup-one',jobId:'job-old'});
  const config={sourceNamespace:f.env.MIGRATION_SOURCE,targetNamespace:f.env.MIGRATION_TARGET,migrationId:f.env.MIGRATION_ID,keyId:f.env.MIGRATION_KEY_ID,epoch:Number(f.env.MIGRATION_EPOCH),anchorId:f.env.MIGRATION_ANCHOR_ID,anchorKeyId:f.env.MIGRATION_ANCHOR_KEY_ID,anchorPublicKey:f.env.MIGRATION_ANCHOR_PUBLIC_KEY,receiptKeyId:f.env.MIGRATION_RECEIPT_KEY_ID,receiptPublicKey:f.env.MIGRATION_RECEIPT_PUBLIC_KEY,anchor:f.evidence.anchor,receipt:f.evidence.receipt,key:f.env.MIGRATION_HISTORY_KEY};
  const target=new SchedulerHistoryTarget(f.storage,{async get(k){const item=await f.env.MIGRATION_ARCHIVE.get(k);return item?{size:item.size,text:async()=>item.body}:null;}},config,false);
  f.env.INDEX_APPLY_ENABLED='true';f.env.INDEX_SUCCESSOR_CLAIM={async claim(){await target.beginLookup({id:'lookup-one',jobId:'job-old'});return {claimed:true,activationAuthorized:false};}};
  await assert.rejects(actual.applyPreparedIndex({id:guard.id,lease:{id:'lease',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},bundle:{}}),/guarded lookup no longer requires mutation/);
  assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard.id,guard.id);
 }finally{f.db.close();}
});


const replayVerifierCode=(await load('../services/v2-replay-verifier/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.V2TestBase, WorkerEntrypoint=globalThis.V2TestBase;').replace("'../../shared/scheduler-restore-validation'",`'${restoreValidationUrl}'`).replace("'../../shared/scheduler-history-receipt'",`'${receiptUrl}'`).replace("'../../shared/v2-replay-receipt'",`'${replayReceiptUrl}'`);
const {ReplayVerifier:ClosedReplayVerifier}=await import(url(replayVerifierCode));
const {ReplayVerifier}=await import(url(replayVerifierCode.replace('#replayIndexClosureVerified() { return false; }','#replayIndexClosureVerified() { return true; }')));
const replayGuardCode=(await load('../services/v2-replay-guard/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.V2TestBase, WorkerEntrypoint=globalThis.V2TestBase;').replace("'../../shared/v2-replay-receipt'",`'${replayReceiptUrl}'`);
const {ReplayGuard}=await import(url(replayGuardCode));
function journalFixture(){
 const objects=new Map();let lose=false;
 return {objects,lose(){lose=true;},async head(key){return objects.has(key)?{}:null;},async get(key){const value=objects.get(key);return value===undefined?null:{size:Buffer.byteLength(value),text:async()=>value};},async put(key,value){if(objects.has(key))return null;objects.set(key,value);if(lose){lose=false;throw Error('lost acknowledgement');}return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(key=>key.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
}
async function stagedReplayFixture(){
 const f=await restoreHistoryFixture(),names=['schedules','pending_schedules','jobs','adoption','audit_identities','audit_outbox'];
 const before=Object.fromEntries(names.map(name=>[name,f.db.prepare(`SELECT * FROM ${name}`).all()]));
 const next={...config,path:'access/replay'};await f.scheduler.configure(next,'replay-configure');await f.scheduler.activate(next,'replay-activate');
 const after=Object.fromEntries(names.map(name=>[name,f.db.prepare(`SELECT * FROM ${name} ORDER BY 1`).all()]));
 const rewind=()=>{f.db.exec('UPDATE v2_scheduler_control SET ready=0');for(const name of names){f.db.exec(`DELETE FROM ${name}`);for(const row of before[name]){const columns=Object.keys(row);f.db.prepare(`INSERT INTO ${name} (${columns.join(',')}) VALUES (${columns.map(()=>'?').join(',')})`).run(...Object.values(row));}}f.db.prepare('UPDATE v2_scheduler_control SET ready=1,acknowledged_revision=2,acknowledged_digest=?').run(f.evidence.genesis);f.db.exec('UPDATE history_revision SET revision=2');};
 rewind();const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
 const capture={rootId:f.id,operationId:f.id,target:'a'.repeat(32),gateGeneration:1,gateEpoch:2,selected:'0001',before:'0010',operationsEpoch:1,operationsRevision:6,operationsDigest:'sha256:'+'d'.repeat(64),operationsAnchorId:'anchor-1',baseline:'0011',undo:'0012',undoOf:null,schedulerObjectId:'c'.repeat(64),verifierPublicKey:publicKey,restoreAuthorized:false,activationAuthorized:false};
 const journal=journalFixture(),permits=journalFixture(),dbs=[],guardDb=new DatabaseSync(':memory:');
 const makeStorage=db=>({sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}});
 const control={async capture(){return structuredClone(capture);},async assert(input){await f.env.RESTORE_CONTROL.authorizeRestoreVerification({id:input.id});if(input.id!==f.id||JSON.stringify(input.capture)!==JSON.stringify(capture))throw Error('restore fence changed');}};
 Object.assign(f.env,{RESTORE_CAPTURE:control,RESTORE_REPLAY_CONTROL:control,REPLAY_PUBLIC_KEY:publicKey,V2_RESTORE_REPLAY_ENABLED:'true'});
 const guardEnv={GUARD:{idFromName(name){return {toString(){return name;}};}},JOURNAL:permits,GUARD_KEY:Buffer.alloc(32,87).toString('base64'),REPLAY_PUBLIC_KEY:publicKey,TARGET_NAMESPACE:capture.target,SCHEDULER_OBJECT_ID:capture.schedulerObjectId,REPLAY_ENABLED:'true',RESTORE_CONTROL:control,SOURCE:{observePage(input){return f.scheduler.observeReplayPage(input);}},DELTA_AUTHORITY:f.env.DELTA_AUTHORITY};
 const guard=new ReplayGuard({storage:makeStorage(guardDb),id:{toString(){return capture.schedulerObjectId;}}},guardEnv);await guard.bootstrap();await guard.openSession({rootId:f.id,operationId:f.id,target:capture.target});
 f.env.REPLAY_GUARD={reserve(input){return guard.reserve(input);}};
 const produce=async (revision,mode='pre',receipt)=>{
  const db=new DatabaseSync(':memory:');dbs.push(db);
  const storage=makeStorage(db),scope=`${f.id}:${mode}:${revision}`,verifier=new ReplayVerifier({storage,id:{toString(){return scope;}}},{...f.env,VERIFIER:{idFromName(name){return {toString(){return name;}};}},CAPTURE:control,SOURCE:{observePage(input){return f.scheduler.observeReplayPage(input);}},VERIFIER_JOURNAL:journal,VERIFIER_SIGNING_KEY:privateKey,VERIFIER_PUBLIC_KEY:publicKey,VERIFIER_JOURNAL_KEY:Buffer.alloc(32,44).toString('base64'),REPLAY_ENABLED:'true'});
  const input={id:f.id,expectedRevision:revision,mode};await verifier.begin(input);
  while(!(await verifier.next(input)).complete){}while(!(await verifier.auditNext(input)).complete){}
  await verifier.archiveBegin(input);while(!(await verifier.archiveNext(input)).complete){}
  await verifier.archiveInventory(input);if(mode==='pre')await verifier.compare(input);else await verifier.comparePost({...input,receipt});await verifier.confirmInventory(input);await verifier.confirmSource(input);
  return mode==='pre'?(await verifier.prepareReplay(input)).receipt:(await verifier.preparePost({...input,receipt})).proof;
 };
 return {...f,names,after,rewind,capture,journal,permits,privateKey,publicKey,produce,guard,guardDb,guardEnv,close(){for(const db of dbs)db.close();guardDb.close();f.db.close();}};
}

test('staged verifier and one-shot permit replay authenticated Scheduler history',async()=>{
 const f=await stagedReplayFixture();
 try {
  const first=await f.produce(2);const changed=JSON.parse(first);changed[4]='hmac-sha256:v2:'+'f'.repeat(64);
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt:JSON.stringify(changed)}),/receipt invalid/);assert.equal((await f.guard.status()).session.replay,null);
  const applied=await f.scheduler.replayRestoreReceipt({id:f.id,receipt:first});assert.equal(applied.revision,3);assert.equal(applied.restoreAuthorized,false);
  const proof=await f.produce(3,'post',first);assert.equal((await f.guard.complete({receipt:first,proof})).completed,true);
  const second=await f.produce(3);assert.equal((await f.scheduler.replayRestoreReceipt({id:f.id,receipt:second})).revision,4);const proof2=await f.produce(4,'post',second);await f.guard.complete({receipt:second,proof:proof2});
  for(const name of f.names)assert.deepEqual(f.db.prepare(`SELECT * FROM ${name} ORDER BY 1`).all(),f.after[name]);
  assert.equal(f.db.prepare('SELECT COUNT(*) n FROM v2_scheduler_dirty').get().n,0);assert.equal(f.recorded(),0);
  f.rewind();await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt:first}),/replay guard unavailable/);
  assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,2);
 }finally{f.close();}
});

test('lost one-shot permit acknowledgement stays fenced after a restored prestate',async()=>{
 const f=await stagedReplayFixture();
 try {
  const receipt=await f.produce(2);f.permits.lose();
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/replay guard unavailable/);
  assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,2);
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/replay guard unavailable/);
  await assert.rejects(f.guard.status(),/replay guard unavailable/);assert.equal(f.recorded(),0);
 }finally{f.close();}
});

test('staged replay fences stale leases and modified restored state even after a permit is consumed',async()=>{
 const f=await stagedReplayFixture();
 try {
  const receipt=await f.produce(2);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE schedules SET next_due=next_due+1 WHERE path=?').run('access/item-00');f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/prestate differs/);assert.equal((await f.guard.status()).session.replay,null);
  f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE schedules SET next_due=next_due-1 WHERE path=?').run('access/item-00');f.db.exec('UPDATE v2_scheduler_control SET ready=1');
  const reserve=f.env.REPLAY_GUARD.reserve;f.env.REPLAY_GUARD.reserve=async input=>{const value=await reserve(input);f.setAuthorized(false);return value;};
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/restore fence changed/);
  f.setAuthorized(true);f.env.REPLAY_GUARD.reserve=reserve;
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/replay guard unavailable/);
  assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,2);assert.notEqual((await f.guard.status()).session.replay,null);
 }finally{f.close();}
});

test('staged replay serializes simultaneous requests for the same one-shot receipt',async()=>{
 const f=await stagedReplayFixture();
 try {
  const receipt=await f.produce(2),attempts=await Promise.allSettled([f.scheduler.replayRestoreReceipt({id:f.id,receipt}),f.scheduler.replayRestoreReceipt({id:f.id,receipt})]);
  assert.equal(attempts.filter(x=>x.status==='fulfilled').length,1);assert.equal(attempts.filter(x=>x.status==='rejected').length,1);
  assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,3);assert.notEqual((await f.guard.status()).session.replay,null);
 }finally{f.close();}
});

test('staged replay refuses corrupted archived tail before signing a receipt',async()=>{
 const f=await stagedReplayFixture();
 try {
  const key=f.prefix+'0000000000000001.json',original=f.history.get(key);f.history.delete(key);
  await assert.rejects(f.produce(2),/archive unavailable/);f.history.set(key,original);
  const changed=JSON.parse(original);changed[10]='hmac-sha256:v2:'+'f'.repeat(64);f.history.set(key,JSON.stringify(changed));
  await assert.rejects(f.produce(2),/archive differs|authentication failed/);
  assert.equal((await f.guard.status()).session.replay,null);assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,2);
 }finally{f.close();}
});

test('failed SQLite replay after permit consumption stays fenced without partial changes',async()=>{
 const f=await stagedReplayFixture();
 try {
  const receipt=await f.produce(2),tables=['schedules','pending_schedules','audit_identities','audit_outbox','v2_scheduler_control','v2_scheduler_dirty','history_revision'];
  const before=Object.fromEntries(tables.map(name=>[name,f.db.prepare(`SELECT * FROM ${name} ORDER BY 1`).all()]));
  const exec=f.storage.sql.exec;let injected=false;f.storage.sql.exec=(query,...args)=>{if(!injected && query.startsWith('INSERT INTO audit_outbox')){injected=true;throw Error('injected transaction failure');}return exec(query,...args);};
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/injected transaction failure/);assert.equal(injected,true);f.storage.sql.exec=exec;
  for(const name of tables)assert.deepEqual(f.db.prepare(`SELECT * FROM ${name} ORDER BY 1`).all(),before[name]);
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/replay guard unavailable/);assert.notEqual((await f.guard.status()).session.replay,null);
 }finally{f.close();}
});

test('staged replay rejects a changed Scheduler prestate after permit consumption',async()=>{
 const f=await stagedReplayFixture();
 try {
  const receipt=await f.produce(2),check=f.env.RESTORE_CONTROL.authorizeRestoreVerification;
  f.env.RESTORE_CONTROL.authorizeRestoreVerification=async input=>{await check(input);f.db.exec('UPDATE v2_scheduler_control SET ready=0');f.db.prepare('UPDATE schedules SET next_due=next_due+1 WHERE path=?').run('access/item-00');f.db.exec('UPDATE v2_scheduler_control SET ready=1');};
  await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/replay state changed/);
  assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,2);assert.notEqual((await f.guard.status()).session.replay,null);
 }finally{f.close();}
});

test('independent guard blocks a different operation and detects guard state rollback',async()=>{
 const f=await stagedReplayFixture();
 try {
  const first=await f.produce(2),initial=f.guardDb.prepare('SELECT state FROM replay_guard').get().state;
  await f.scheduler.replayRestoreReceipt({id:f.id,receipt:first});
  const alternate=JSON.parse(first),other='22222222-2222-4222-8222-222222222222';alternate[1].rootId=other;alternate[1].operationId=other;
  const key=await crypto.subtle.importKey('pkcs8',Buffer.from(f.privateKey,'base64'),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);alternate[7]='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,new TextEncoder().encode(JSON.stringify(alternate.slice(0,7))))).toString('hex');
  await assert.rejects(f.guard.reserve({receipt:JSON.stringify(alternate)}),/replay guard unavailable/);
  const active=f.guardDb.prepare('SELECT state FROM replay_guard').get().state;f.guardDb.prepare('UPDATE replay_guard SET state=?').run(initial);
  await assert.rejects(f.guard.status(),/replay guard unavailable/);await assert.rejects(f.guard.reserve({receipt:JSON.stringify(alternate)}),/replay guard unavailable/);
  f.guardDb.prepare('UPDATE replay_guard SET state=?').run(active);
  const proof=await f.produce(3,'post',first);await f.guard.complete({receipt:first,proof});
  await assert.rejects(f.guard.reserve({receipt:JSON.stringify(alternate)}),/replay guard unavailable/);assert.equal((await f.guard.status()).session.rootId,f.id);
 }finally{f.close();}
});

test('lost guard-completion acknowledgement cannot reopen a second operation',async()=>{
 const f=await stagedReplayFixture();
 try {
  const first=await f.produce(2);await f.scheduler.replayRestoreReceipt({id:f.id,receipt:first});const proof=await f.produce(3,'post',first);
  f.permits.lose();await assert.rejects(f.guard.complete({receipt:first,proof}),/replay guard unavailable/);
  await assert.rejects(f.guard.status(),/replay guard unavailable/);await assert.rejects(f.guard.reserve({receipt:first}),/replay guard unavailable/);
  assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,3);
 }finally{f.close();}
});

test('replay guard rejects forged or stale poststate and retains the cross-operation lock',async()=>{
 const f=await stagedReplayFixture();
 try {
  const first=await f.produce(2);await f.scheduler.replayRestoreReceipt({id:f.id,receipt:first});const proof=await f.produce(3,'post',first);
  const forged=JSON.parse(proof);forged[5]='hmac-sha256:v2:'+'f'.repeat(64);await assert.rejects(f.guard.complete({receipt:first,proof:JSON.stringify(forged)}),/replay guard unavailable/);
  const saved=f.env.DELTA_AUTHORITY.current;f.env.DELTA_AUTHORITY.current=async()=>({...await saved(),digest:'hmac-sha256:v2:'+'e'.repeat(64)});
  await assert.rejects(f.guard.complete({receipt:first,proof}),/replay guard unavailable/);f.env.DELTA_AUTHORITY.current=saved;
  assert.notEqual((await f.guard.status()).session.replay,null);
  f.rewind();await assert.rejects(f.guard.complete({receipt:first,proof}),/replay guard unavailable/);assert.notEqual((await f.guard.status()).session.replay,null);
 }finally{f.close();}
});

test('guard cannot restart from an earlier database after a completed replay',async()=>{
 const f=await stagedReplayFixture();
 try {
  const original=f.guardDb.prepare('SELECT state FROM replay_guard').get().state,first=await f.produce(2);await f.scheduler.replayRestoreReceipt({id:f.id,receipt:first});
  const proof=await f.produce(3,'post',first);await f.guard.complete({receipt:first,proof});
  f.guardDb.prepare('UPDATE replay_guard SET state=?').run(original);
  const restarted=new ReplayGuard({storage:{sql:{exec(query,...args){const stmt=f.guardDb.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){f.guardDb.exec('BEGIN');try{const value=fn();f.guardDb.exec('COMMIT');return value;}catch(e){f.guardDb.exec('ROLLBACK');throw e;}}},id:{toString(){return f.capture.schedulerObjectId;}}},f.guardEnv);
  await assert.rejects(restarted.status(),/replay guard unavailable/);await assert.rejects(restarted.reserve({receipt:first}),/replay guard unavailable/);
 }finally{f.close();}
});

test('shared restore session atomically excludes replay, undo and release freeze',async()=>{
 for(const action of ['advance','freeze']){
  const f=await stagedReplayFixture(),next='22222222-2222-4222-8222-222222222222',claim='33333333-3333-4333-8333-333333333333';
  try {
   const receipt=await f.produce(2),session={rootId:f.id,operationId:f.id};
   const attempt=action==='advance'?()=>f.guard.advanceSession({...session,nextOperationId:next}):()=>f.guard.freezeSession({...session,claimId:claim});
   const results=await Promise.allSettled([f.guard.reserve({receipt}),attempt()]);
   assert.equal(results.filter(x=>x.status==='fulfilled').length,1);assert.equal(results.filter(x=>x.status==='rejected').length,1);
   const state=(await f.guard.status()).session;
   if(results[0].status==='fulfilled'){assert.notEqual(state.replay,null);await assert.rejects(attempt(),/replay guard unavailable/);}
   else {assert.equal(state.replay,null);assert.equal(state.phase,action==='advance'?'restoring':'frozen');await assert.rejects(f.guard.reserve({receipt}),/replay guard unavailable/);}
  }finally{f.close();}
 }
});

test('session advance enforces fresh undo identifiers and preserves rollback fencing',async()=>{
 const f=await stagedReplayFixture(),next='22222222-2222-4222-8222-222222222222',other='33333333-3333-4333-8333-333333333333';
 try {
  const receipt=await f.produce(2),previous=f.guardDb.prepare('SELECT state FROM replay_guard').get().state;
  await f.guard.advanceSession({rootId:f.id,operationId:f.id,nextOperationId:next});await f.guard.checkSession({rootId:f.id,operationId:next});
  await assert.rejects(f.guard.openSession({rootId:other,operationId:other,target:f.capture.target}),/replay guard unavailable/);
  const current=f.guardDb.prepare('SELECT state FROM replay_guard').get().state;f.guardDb.prepare('UPDATE replay_guard SET state=?').run(previous);
  await assert.rejects(f.guard.checkSession({rootId:f.id,operationId:f.id}),/replay guard unavailable/);
  f.guardDb.prepare('UPDATE replay_guard SET state=?').run(current);
  await assert.rejects(f.guard.advanceSession({rootId:f.id,operationId:next,nextOperationId:f.id}),/replay guard unavailable/);
  await assert.rejects(f.guard.status(),/replay guard unavailable/);await assert.rejects(f.guard.checkSession({rootId:f.id,operationId:f.id}),/replay guard unavailable/);await assert.rejects(f.guard.reserve({receipt}),/replay guard unavailable/);
 }finally{f.close();}
});

test('replay remains fenced while the pre-PITR marker is present',async()=>{
 for(const prepared of [false,true]){
  const f=await stagedReplayFixture();
  try {
   const receipt=prepared?await f.produce(2):null;
   f.db.exec('CREATE TABLE cygnus_v2_restore_markers (id TEXT PRIMARY KEY)');f.db.prepare('INSERT INTO cygnus_v2_restore_markers VALUES (?)').run(f.id);
   if(prepared)await assert.rejects(f.scheduler.replayRestoreReceipt({id:f.id,receipt}),/prestate differs/);
   else await assert.rejects(f.produce(2),/restore observation invalid/);
   assert.equal((await f.guard.status()).session.replay,null);
   assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,2);
  }finally{f.close();}
 }
});

test('real replay stays closed without an independently committed final index checkpoint',async()=>{
 const f=await stagedReplayFixture(),db=new DatabaseSync(':memory:');
 try {
  const receipt=await f.produce(2),rawScheduler=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env);
  await assert.rejects(rawScheduler.replayRestoreReceipt({id:f.id,receipt}),/independent index closure unavailable/);
  const storage={sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}}};
  const scope=`${f.id}:pre:2`,rawVerifier=new ClosedReplayVerifier({storage,id:{toString(){return scope;}}},{REPLAY_ENABLED:'true'});
  await assert.rejects(rawVerifier.prepareReplay({id:f.id}),/independent index closure unavailable/);
  await assert.rejects(rawVerifier.preparePost({id:f.id,receipt}),/independent index closure unavailable/);
  assert.equal((await f.guard.status()).session.replay,null);assert.equal(f.db.prepare('SELECT acknowledged_revision n FROM v2_scheduler_control').get().n,2);
 }finally{db.close();f.close();}
});

test('a restored index predecessor is not accepted without independent completion-chain proof',async()=>{
 const f=await stagedReplayFixture();
 try {
  const row=JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state);row.indexPredecessor={id:'44444444-4444-4444-8444-444444444444',postDigest:'hmac-sha256:v2:'+'e'.repeat(64)};
  f.db.prepare('UPDATE v2_scheduler_bootstrap SET state=?').run(JSON.stringify(row));
  await assert.rejects(f.produce(2),/restore bootstrap unavailable/);
  assert.equal((await f.guard.status()).session.replay,null);
 }finally{f.close();}
});

test('lost operation-marker acknowledgement cannot revive the prior restore operation',async()=>{
 const f=await stagedReplayFixture(),next='22222222-2222-4222-8222-222222222222';
 try {
  const receipt=await f.produce(2),put=f.permits.put.bind(f.permits);let lost=false;
  f.permits.put=async(key,body,options)=>{const result=await put(key,body,options);if(!lost && key.startsWith('v2-replay-operations/') && key.endsWith(`/${next}.json`)){lost=true;throw Error('lost operation marker acknowledgement');}return result;};
  await assert.rejects(f.guard.advanceSession({rootId:f.id,operationId:f.id,nextOperationId:next}),/replay guard unavailable/);assert.equal(lost,true);
  await assert.rejects(f.guard.checkSession({rootId:f.id,operationId:f.id}),/replay guard unavailable/);
  await assert.rejects(f.guard.advanceSession({rootId:f.id,operationId:f.id,nextOperationId:next}),/replay guard unavailable/);
  await assert.rejects(f.guard.reserve({receipt}),/replay guard unavailable/);
  const state=await f.guard.status();assert.equal(state.session.operationId,next);assert.equal(state.session.replay,null);
 }finally{f.close();}
});

test('independent replay guard rejects unexpected schema objects',()=>{
 for(const ddl of ['CREATE TABLE surprise(id TEXT)',"CREATE TRIGGER __cf_kv AFTER INSERT ON replay_guard BEGIN SELECT RAISE(ABORT,'unexpected'); END","CREATE TRIGGER _cf_METADATA AFTER INSERT ON replay_guard BEGIN SELECT RAISE(ABORT,'unexpected'); END","CREATE TRIGGER sqliteXevil AFTER INSERT ON replay_guard BEGIN SELECT RAISE(ABORT,'unexpected'); END"]){
  const db=new DatabaseSync(':memory:'),storage={sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}}};
  try{new ReplayGuard({storage},{});db.exec(ddl);assert.throws(()=>new ReplayGuard({storage},{}),/replay guard unavailable/);}finally{db.close();}
 }
});

test('staged Scheduler preparation and scheduling use separate calls with one-shot authorization',async()=>{
 const f=await sqlFixture(),id='11111111-1111-4111-8111-111111111111';let consumed=false,scheduled=0,reported=0;
 try {
  f.env.RESTORE_CONTROL={async consumeRestore(){return {bookmark:'a'};},async recordRestoreBaseline(input){assert.equal(input.bookmark,'z');},async consumeScheduling(){if(consumed)throw Error('schedule permit unavailable');consumed=true;return {bookmark:'a',baseline:'z'};},async recordScheduledUndo(input){reported++;assert.equal(input.bookmark,'undo');}};
  f.storage.onNextSessionRestoreBookmark=async value=>{scheduled++;assert.equal(value,'a');return 'undo';};
  assert.deepEqual(await f.scheduler.prepareFencedRestore({id}),{prepared:true,activationAuthorized:false});assert.equal(scheduled,0);
  await assert.rejects(f.scheduler.scheduleFencedRestore({id}),/scheduled or uncertain/);assert.equal(scheduled,1);assert.equal(reported,1);
  await assert.rejects(f.scheduler.scheduleFencedRestore({id}),/schedule permit unavailable/);assert.equal(scheduled,1);
 }finally{f.db.close();}
});

test('uncertain PITR scheduling always aborts and cannot issue another schedule',async()=>{
 const f=await sqlFixture(),id='11111111-1111-4111-8111-111111111111';let consumed=false,scheduled=0,reported=0;
 try {
  f.env.RESTORE_CONTROL={async consumeRestore(){return {bookmark:'a'};},async recordRestoreBaseline(){},async consumeScheduling(){if(consumed)throw Error('schedule permit unavailable');consumed=true;return {bookmark:'a',baseline:'z'};},async recordScheduledUndo(){reported++;}};
  f.storage.onNextSessionRestoreBookmark=async()=>{scheduled++;throw Error('unknown provider result');};
  await f.scheduler.prepareFencedRestore({id});await assert.rejects(f.scheduler.scheduleFencedRestore({id}),/scheduled or uncertain/);
  assert.equal(scheduled,1);assert.equal(reported,0);await assert.rejects(f.scheduler.scheduleFencedRestore({id}),/schedule permit unavailable/);assert.equal(scheduled,1);
 }finally{f.db.close();}
});

test('staged PITR consumes but does not dispatch if its prepared marker or bookmark changed',async()=>{
 const f=await sqlFixture(),id='11111111-1111-4111-8111-111111111111';let consumed=false,scheduled=0;
 try {
  f.env.RESTORE_CONTROL={async consumeRestore(){return {bookmark:'a'};},async recordRestoreBaseline(){},async consumeScheduling(){consumed=true;return {bookmark:'a',baseline:'z'};}};
  f.storage.onNextSessionRestoreBookmark=async()=>{scheduled++;return 'undo';};await f.scheduler.prepareFencedRestore({id});
  f.db.prepare('DELETE FROM cygnus_v2_restore_markers WHERE id=?').run(id);
  await assert.rejects(f.scheduler.scheduleFencedRestore({id}),/prestate changed/);assert.equal(consumed,true);assert.equal(scheduled,0);
 }finally{f.db.close();}
});

test('real Scheduler closes the old nested PITR entrypoint',async()=>{
 const f=await sqlFixture();try{const closed=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env);await assert.rejects(closed.applyFencedRestore({id:'11111111-1111-4111-8111-111111111111'}),/staged restore dispatch required/);}finally{f.db.close();}
});

test('retired historical reads snapshot caller inputs before an asynchronous gate check',async()=>{
  const {RetiredSchedulerImport}=await import(url(rawCode));
  const importer=new RetiredSchedulerImport({},null,null,null,'','a'.repeat(64),'true','','');
  const original='cap:v1:'+'a'.repeat(64), changed='cap:v1:'+'b'.repeat(64);
  let release,entered;const held=new Promise(r=>{release=r;}),started=new Promise(r=>{entered=r;});
  importer.current=async lease=>{entered();await held;assert.equal(lease.capability,original);return {x:{state:{revision:1,binding:{end:1}}},rows:[{id:'one',path:'x',state:'complete',job:'{}',identity:'a'},{id:'two',path:'x',state:'complete',job:'{}',identity:'b'}]};};
  const lookup={lease:{capability:original},jobId:'one'},result=importer.historicalJob(lookup);
  await started;lookup.jobId='two';lookup.lease.capability=changed;release();
  assert.equal((await result).job.id,'one');
  let releaseStatus,enteredStatus;const heldStatus=new Promise(r=>{releaseStatus=r;}),startedStatus=new Promise(r=>{enteredStatus=r;});
  importer.current=async lease=>{enteredStatus();await heldStatus;assert.equal(lease.capability,original);return {x:{state:{revision:1,binding:{end:1}}},rows:[]};};
  const statusInput={lease:{capability:original}},status=importer.status(statusInput);
  await startedStatus;statusInput.lease.capability=changed;releaseStatus();assert.equal((await status).phase,'complete');
});

test('disabled retired importer rejects before touching service bindings',async()=>{
  const f=await sqlFixture();let reads=0;
  f.env.RETIRED_IMPORT_ENABLED='false';f.env.RETIRED_EXPORT={readStart(){reads++;throw Error('unexpected');}};
  assert.throws(()=>f.scheduler.retiredBegin({exportId:'22222222-2222-4222-8222-222222222222',lease:{}}),/retired import disabled/);
  assert.equal(reads,0);f.db.close();
});

test('retired Scheduler import rejects malformed or authoritative source flags before retaining state',async()=>{
 const {RetiredSchedulerImport}=await import(url(rawCode)),tag=x=>'hmac-sha256:v2:'+x.repeat(64);
 const sourceNamespace='sha256:'+'b'.repeat(64),targetNamespace='sha256:'+'a'.repeat(64),exportId='22222222-2222-4222-8222-222222222222';
 const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:tag('c'),evidenceDigest:tag('d')};
 const start={cursor:'cursor0',end:1,sourceNamespace,retirementId:'33333333-3333-4333-8333-333333333333',bookmark:'bookmark',epoch:1,quarantineCommitment:tag('e'),manifestTag:tag('f'),unresolvedAdmissions:[{id:'legacy',kind:'writer',epoch:1}],provisional:true,quiescenceVerified:false,currentSourceVerified:false,topologyVerified:false,archiveInventoryComplete:false,restoreAuthorized:false,activationAuthorized:false};
 for(const [field,value] of [['provisional','true'],['provisional',false],['quiescenceVerified',true],['currentSourceVerified',true],['topologyVerified',true],['archiveInventoryComplete',true],['restoreAuthorized',true],['activationAuthorized',true],['topologyVerified',undefined],['archiveInventoryComplete',undefined]]){
  const f=await sqlFixture();let gates=0,writes=0;
  try{
   const source={async readStart(){return {...start,[field]:value};}},gate={async assertImported(){gates++;return {matched:true,quiescenceVerified:false,activationAuthorized:false};}};
   const journal={async put(){writes++;throw Error('unexpected journal write');},async get(){return null;}};
   const importer=new RetiredSchedulerImport(f.storage,journal,source,gate,Buffer.alloc(32,63).toString('base64'),'c'.repeat(64),'true',sourceNamespace,targetNamespace);
   await assert.rejects(importer.begin({exportId,lease}),/unavailable/);
   assert.equal(gates,0);assert.equal(writes,0);
   assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_retired_import'").get().n,0);
  }finally{f.db.close();}
 }
});

async function retiredSealFixture(stopAtBegin=false){
 const f=await sqlFixture(),{RetiredSchedulerImport}=await import(url(rawCode)),pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const objectId='c'.repeat(64),exportId='22222222-2222-4222-8222-222222222222',sourceNamespace='sha256:'+'b'.repeat(64),targetNamespace='sha256:'+'a'.repeat(64),t=x=>'hmac-sha256:v2:'+x.repeat(64);
 const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:t('c'),evidenceDigest:t('d')};
 const flags={provisional:true,quiescenceVerified:false,currentSourceVerified:false,topologyVerified:false,archiveInventoryComplete:false,restoreAuthorized:false,activationAuthorized:false};
 const start={cursor:'cursor0',end:1,sourceNamespace,retirementId:'33333333-3333-4333-8333-333333333333',bookmark:'bookmark',epoch:1,quarantineCommitment:t('e'),manifestTag:t('f'),unresolvedAdmissions:[{id:'legacy',kind:'writer',epoch:1}],...flags};
 const job={id:'j1',path:'access/test',state:'complete',job:JSON.stringify({jobId:'j1',path:'access/test',state:'complete',accountId:'account',serviceTokenId:'token'})};
 const snapshot=JSON.stringify({schedules:[],pendingSchedules:[],jobs:[job],adoption:[]});
 const source={async readStart(){return structuredClone(start);},async readNext(){return {cursor:'cursor1',record:{revision:1,snapshot,archive:JSON.stringify({revision:1,snapshot})},...flags};}};
 const gate={async assertImported(input){if(JSON.stringify(input.lease)!==JSON.stringify(lease))throw Error('lease differs');return {matched:true,quiescenceVerified:false,activationAuthorized:false};}},map=new Map();
 const journal={async put(k,v){if(map.has(k))return null;map.set(k,v);return {};},async get(k){const v=map.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};}};
 let preparedProof='',valid=true,checks=0;const prepared={async assert(input){checks++;if(!valid||input.proof!==preparedProof||JSON.stringify(input.lease)!==JSON.stringify(lease))throw Error('prepare changed');return {prepared:true,seq:4,head:t('8'),proof:preparedProof,activationAuthorized:false,restoreAuthorized:false};}};
 const importer=new RetiredSchedulerImport(f.storage,journal,source,gate,Buffer.alloc(32,63).toString('base64'),objectId,'true',sourceNamespace,targetNamespace,{enabled:'true',publicKey:Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'),prepared});
 await importer.begin({exportId,lease});if(stopAtBegin)return {...f,importer,lease,exportId,map,journal};await importer.next({lease});await importer.commit({lease});const projection=await importer.observeProjection({lease});
 const context={controlId:'control',targetNamespace,schedulerObjectId:objectId,leaseId:lease.id,leaseEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,seq:3,head:t('7'),admissionSet:t('9'),totalAdmissions:1,sourceNamespace,retirementId:start.retirementId,sourceBookmark:start.bookmark,sourceEpoch:start.epoch,quarantineCommitment:start.quarantineCommitment,manifestTag:start.manifestTag,exportId,exportEnd:1,quiescenceVerified:false,activationAuthorized:false};
 const fields=['cygnus.retired-scheduler.checkpoint.v1',objectId,exportId,context,projection.projection,projection.state.head,projection.state.cursor,1],sig='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,encoder.encode(JSON.stringify(fields)))).toString('hex');preparedProof=JSON.stringify([...fields,sig]);
 return {...f,importer,lease,exportId,proof:preparedProof,map,prepared,setValid(x){valid=x;},get checks(){return checks;}};
}
test('retired import inspection diagnoses interrupted preparation without granting retry',async()=>{
 const f=await retiredSealFixture(true);try{
  const {importer,lease,journal,map}=f;assert.equal((await importer.inspect({lease})).phase,'importing');
  const put=journal.put;journal.put=async()=>{throw Error('write unavailable');};await assert.rejects(importer.next({lease}),/unavailable/);
  let value=await importer.inspect({lease});assert.equal(value.phase,'pending_local');assert.equal(value.pendingRevision,1);assert.equal(value.safeToRetry,false);assert.equal(value.restoreAuthorized,false);assert.equal(value.activationAuthorized,false);
  await assert.rejects(importer.inspect({lease:{...lease,capability:'cap:v1:'+'b'.repeat(64)}}),/lease differs/);
  journal.put=put;await importer.next({lease});value=await importer.inspect({lease});assert.equal(value.phase,'pending_retained');assert.equal(value.safeToRetry,false);
  const key=[...map.keys()].find(k=>k.endsWith('/00000001.json')),body=map.get(key);map.set(key,'changed');await assert.rejects(importer.inspect({lease}),/unavailable/);map.set(key,body);
  const get=journal.get;let claimReads=0;journal.get=async k=>{if(k===key&&++claimReads===2)return {size:7,text:async()=> 'changed'};return get(k);};await assert.rejects(importer.inspect({lease}),/unavailable/);journal.get=get;assert.equal(map.get(key),body);
  map.set(key.replace('00000001.json','00000002.json'),'late');await assert.rejects(importer.inspect({lease}),/unavailable/);map.delete(key.replace('00000001.json','00000002.json'));
  await importer.commit({lease});value=await importer.inspect({lease});assert.equal(value.phase,'complete');assert.equal(value.pendingRevision,null);assert.equal(value.capturedSnapshotImported,true);
 }finally{f.db.close();}
});
test('retired checkpoint seals exact target and retains independently checked marker',async()=>{const f=await retiredSealFixture();try{assert.equal((await f.importer.seal({lease:f.lease,proof:f.proof})).sealed,true);const o=await f.importer.observeSeal({exportId:f.exportId});assert.equal(o.proof,f.proof);assert.equal(o.restoreAuthorized,false);assert.equal(f.checks,2);await assert.rejects(f.importer.status({lease:f.lease}),/unavailable/);await assert.rejects(f.importer.next({lease:f.lease}),/unavailable/);await f.importer.seal({lease:f.lease,proof:f.proof});f.db.exec('DROP TABLE v2_retired_seal');await assert.rejects(f.importer.status({lease:f.lease}),/unavailable/);}finally{f.db.close();}});
test('retired seal keeps ambiguous publication fenced until exact prepared lease returns',async()=>{const f=await retiredSealFixture();try{const assertPrepared=f.prepared.assert;let n=0;f.prepared.assert=async x=>{if(++n===2)throw Error('lost prepared fence');return assertPrepared(x);};await assert.rejects(f.importer.seal({lease:f.lease,proof:f.proof}),/lost prepared fence/);assert.equal([...f.map.keys()].some(k=>k.endsWith('/00000002.json')),true);await assert.rejects(f.importer.status({lease:f.lease}),/unavailable/);f.prepared.assert=assertPrepared;assert.equal((await f.importer.seal({lease:f.lease,proof:f.proof})).sealed,true);}finally{f.db.close();}});
test('retired seal rejects altered proof, target, or prepared generation',async()=>{for(const change of ['proof','target','prepared']){const f=await retiredSealFixture();try{let proof=f.proof;if(change==='proof'){const p=JSON.parse(proof);p[4]='hmac-sha256:v2:'+'0'.repeat(64);proof=JSON.stringify(p);f.prepared.assert=async()=>({prepared:true,seq:4,head:'hmac-sha256:v2:'+'8'.repeat(64),proof,activationAuthorized:false,restoreAuthorized:false});}if(change==='target')f.db.exec("UPDATE jobs SET state='superseded'");if(change==='prepared')f.setValid(false);await assert.rejects(f.importer.seal({lease:f.lease,proof}));}finally{f.db.close();}}});

test('a local stop arriving during index claim blocks the guarded target transaction',async()=>{
 const f=await readyFixture(true);try{
  f.db.prepare('UPDATE v2_scheduler_control SET ready=0 WHERE id=1').run();const actual=new ClosedRotationSchedulerV2(f.scheduler.ctx,f.env),guard=await actual.prepareIndexGuard({operation:'lookup-begin',id:'lookup-stop',jobId:'job-old'});
  f.env.INDEX_APPLY_ENABLED='true';f.env.INDEX_SUCCESSOR_CLAIM={async claim(){f.db.exec('CREATE TABLE v2_scheduler_local_stop (id INTEGER PRIMARY KEY CHECK(id=1))');f.db.exec('INSERT INTO v2_scheduler_local_stop VALUES(1)');return {claimed:true,activationAuthorized:false};}};
  await assert.rejects(actual.applyPreparedIndex({id:guard.id,lease:{id:'lease',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},bundle:{}}),/local stop held/);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM scheduler_target_lookup').get().n,0);assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_scheduler_bootstrap').get().state).historyGuard.id,guard.id);
 }finally{f.db.close();}
});
