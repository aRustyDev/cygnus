import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.IssuanceGateTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const rawSource = (await readFile(new URL('../services/issuer-gate/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.IssuanceGateTestBase, WorkerEntrypoint = globalThis.IssuanceGateTestBase;');
// Exercise internal transitions without exporting those # methods in Workers RPC.
const source = rawSource.replace('  #activate(', '  activate(').replace('  async #completeRestore(', '  async completeRestore(')
  .replace('  async #reconcileRestoreCompletion(', '  async reconcileRestoreCompletion(');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { IssuanceGate, IssuanceGateAdmin, GuardedIssuer, GuardedIssuerV2, IssuerGateProof, default: worker } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const rawJs = ts.transpileModule(rawSource, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const rawExports = await import(`data:text/javascript;base64,${Buffer.from(rawJs).toString('base64')}`);

const jobId = '11111111-1111-4111-8111-111111111111';
const anotherJob = '22222222-2222-4222-8222-222222222222';
const activationId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const anotherActivation = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const validResult = { itemId: 'test-item', digest: 'hmac-sha256:v2:' + 'a'.repeat(64) };
const v2Result = { ...validResult, receiptDigest:'hmac-sha256:v2:'+'b'.repeat(64) };
const input = { jobId, path: 'test', version: 1, accountId: 'a'.repeat(32), serviceTokenId: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
  probeUrl: 'https://example.com', previousExpiresAt: 2000000000000, refreshSeconds: 300 };

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...params) {
    const statement = db.prepare(query), rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []);
    return { toArray: () => rows };
  } }, transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } } };
  const gate = new IssuanceGate({ storage }, {});
  let calls = 0;
  const records=new Map(),journal={records,async get(key){const body=records.get(key);return body===undefined?null:{size:Buffer.byteLength(body),async text(){return body;}};},async put(key,body){if(records.has(key))return null;records.set(key,body);return {key};}},targets=new Map(),targetJournal={records:targets,async get(key){const body=targets.get(key);return body===undefined?null:{size:Buffer.byteLength(body),async text(){return body;}};},async put(key,body){if(targets.has(key))return null;targets.set(key,body);return {key};}};
  const env = { ISSUER_TARGET_JOURNAL:targetJournal,ISSUER_TARGET_FENCE_KEY:Buffer.alloc(32,34).toString('base64'),ISSUER_DISPATCH_JOURNAL:journal,ISSUER_GATE_PROOF_KEY:Buffer.alloc(32,33).toString('base64'), ISSUER_GENERATION: '1', GATE: { getByName: () => gate }, PROVIDER: { issue: async () => { calls++; return validResult; },
    verify: async () => ({ digest: 'test' }), inspectToken: async () => ({ createdAt: 'test', expiresAt: null }) } };
  gate.env=env;
  const issuer = new GuardedIssuer({}, env), admin = new IssuanceGateAdmin({}, env);
  return { db, storage, gate, env, issuer, admin, calls: () => calls };
}

test('issuer gate defaults paused, requires explicit generation activation, and blocks stale generations', async () => {
  const f = fixture();
  try {
    assert.deepEqual(f.gate.status(), { generation: 0, epoch: 0, paused: true, outstanding: 0, drained: true });
    await assert.rejects(f.issuer.issue(input), /fenced/);
    assert.equal(f.calls(), 0);
    const command = { id: activationId, expectedGeneration: 0, expectedEpoch: 0 };
    assert.deepEqual(f.gate.activate(command), { generation: 1, epoch: 1, paused: false, outstanding: 0, drained: false });
    assert.deepEqual(f.gate.activate(command), f.gate.status());
    assert.deepEqual(await f.issuer.issue(input), validResult);
    assert.equal(f.calls(), 1);
    await assert.rejects(f.issuer.issue(input), /already admitted/);
    assert.deepEqual(f.admin.pause(), { generation: 1, epoch: 2, paused: true, outstanding: 0, drained: true });
    assert.throws(() => f.gate.activate(command), /superseded/);
    assert.deepEqual(f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }),
      { generation: 2, epoch: 3, paused: false, outstanding: 0, drained: false });
    await assert.rejects(f.issuer.issue({ ...input, jobId: anotherJob }), /fenced/);
    assert.equal(f.calls(), 1);
  } finally { f.db.close(); }
});

test('pause never drains or activates while a previously admitted delegate can still dispatch', async () => {
  const f = fixture();
  try {
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    let dispatch;
    const entered = new Promise(resolve => { dispatch = resolve; });
    let finish;
    const waiting = new Promise(resolve => { finish = resolve; });
    let dispatches = 0;
    f.env.PROVIDER.issue = async () => { dispatches++; dispatch(); await waiting; return validResult; };
    const pending = f.issuer.issue(input);
    await entered;
    await assert.rejects(f.issuer.issue(input), /already admitted/);
    assert.equal(dispatches, 1);
    assert.deepEqual(f.admin.pause(), { generation: 1, epoch: 2, paused: true, outstanding: 1, drained: false });
    assert.throws(() => f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /not paused and drained/);
    await assert.rejects(f.issuer.issue(input), /fenced/);
    finish();
    assert.deepEqual(await pending, validResult);
    assert.deepEqual(f.admin.status(), { generation: 1, epoch: 2, paused: true, outstanding: 0, drained: true });
    f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 });
    f.env.ISSUER_GENERATION = '2';
    await assert.rejects(f.issuer.issue(input), /already admitted/);
  } finally { f.db.close(); }
});

test('pause after the admission check still waits for a delegate that can dispatch', async () => {
  const f = fixture();
  try {
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    let entered, release;
    const called = new Promise(resolve => { entered = resolve; });
    const wait = new Promise(resolve => { release = resolve; });
    f.env.GATE.getByName = () => ({
      begin: request => f.gate.begin(request),
      assertAdmission: admission => { f.gate.assertAdmission(admission); f.gate.pause(); },
      complete: admission => f.gate.complete(admission),
    });
    f.env.PROVIDER.issue = async () => { entered(); await wait; return validResult; };
    const pending = f.issuer.issue(input);
    await called;
    assert.deepEqual(f.gate.status(), { generation: 1, epoch: 2, paused: true, outstanding: 1, drained: false });
    assert.throws(() => f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /not paused and drained/);
    release();
    assert.deepEqual(await pending, validResult);
    assert.equal(f.gate.status().drained, true);
  } finally { f.db.close(); }
});

test('missing or malformed control, admission, and activation state fail closed', () => {
  for (const corruption of [
    'DELETE FROM issuer_gate',
    'UPDATE issuer_gate SET paused = 2',
    'UPDATE issuer_gate SET generation = -1',
    'UPDATE issuer_gate SET epoch = 0.5',
    "INSERT INTO issuer_gate_admissions VALUES ('11111111-1111-4111-8111-111111111111', 1, 1, 2)",
    "INSERT INTO issuer_gate_admissions VALUES ('11111111-1111-4111-8111-111111111111', 1, 1, 1)",
    "INSERT INTO issuer_gate_activations VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 0, 0, 1)",
  ]) {
    const f = fixture();
    try {
      f.db.exec(corruption);
      assert.throws(() => f.gate.status(), /issuer gate .* invalid/);
      assert.throws(() => f.gate.begin({ jobId, generation: 1 }), /issuer gate .* invalid/);
      assert.throws(() => new IssuanceGate({ storage: f.storage }, {}), /issuer gate .* invalid/);
    } finally { f.db.close(); }
  }
});

test('partial or altered gate schemas never reinitialize lost admissions', () => {
  for (const corruption of [
    'DROP TABLE issuer_gate_admissions',
    'DROP INDEX issuer_gate_outstanding',
    'DROP TRIGGER issuer_gate_activation_insert',
    'DROP TRIGGER issuer_gate_restore_immutable',
    'ALTER TABLE issuer_gate ADD COLUMN unexpected TEXT',
    'DROP INDEX issuer_gate_invalid_admission; CREATE INDEX issuer_gate_invalid_admission ON issuer_gate_admissions(job_id)',
  ]) {
    const f = fixture();
    try {
      f.db.exec(corruption);
      assert.throws(() => new IssuanceGate({ storage: f.storage }, {}), /issuer gate schema (incomplete|incompatible)/);
    } finally { f.db.close(); }
  }
});

test('removing recorded activation history fails closed without scanning it on each admission', () => {
  const f = fixture();
  try {
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    f.db.exec('DELETE FROM issuer_gate_activations');
    assert.throws(() => f.gate.status(), /issuer gate control state invalid/);
    assert.throws(() => f.gate.begin({ jobId, generation: 1 }), /issuer gate control state invalid/);
  } finally { f.db.close(); }
});

test('invalid gate state cannot complete an in-flight admission', async () => {
  const f = fixture();
  try {
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    f.env.PROVIDER.issue = async () => { f.db.exec('UPDATE issuer_gate SET paused = 2'); return validResult; };
    await assert.rejects(f.issuer.issue(input), /issuer gate control state invalid/);
    assert.equal(f.db.prepare('SELECT completed FROM issuer_gate_admissions WHERE job_id = ?').get(jobId).completed, 0);
  } finally { f.db.close(); }
});

test('a paused pre-dispatch admission remains fenced and a restore cannot resume it', async () => {
  const f = fixture();
  try {
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    const admission = f.gate.begin({ jobId, generation: 1 });
    f.admin.pause();
    const restarted = new IssuanceGate({ storage: f.storage }, {});
    assert.deepEqual(restarted.status(), f.gate.status());
    assert.throws(() => restarted.assertAdmission(admission), /fenced/);
    assert.throws(() => f.gate.assertAdmission(admission), /fenced/);
    assert.equal(f.admin.status().drained, false);
    assert.throws(() => f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /not paused and drained/);
    assert.equal(f.calls(), 0);
  } finally { f.db.close(); }
});

test('delegate error or malformed response leaves the durable claim unresolved and blocks replay and restore', async () => {
  for (const provider of [async () => { throw new Error('lost acknowledgement'); }, async () => ({ itemId: '', digest: 'invalid' })]) {
    const f = fixture();
    try {
      f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
      f.env.PROVIDER.issue = provider;
      await assert.rejects(f.issuer.issue(input));
      await assert.rejects(f.issuer.issue(input), /already admitted/);
      assert.equal(f.admin.pause().outstanding, 1);
      assert.throws(() => f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /not paused and drained/);
    } finally { f.db.close(); }
  }
});

test('admin and guarded issuer expose only private contracts and a 404 default fetch', async () => {
  const f = fixture();
  try {
    assert.equal(f.admin.begin, undefined);
    assert.equal(f.admin.complete, undefined);
    assert.equal(f.admin.activate, undefined);
    assert.equal(f.issuer.pause, undefined);
    assert.equal(rawExports.IssuanceGate.prototype.activate, undefined);
    assert.equal(rawExports.IssuanceGate.prototype.completeRestore, undefined);
    assert.equal(rawExports.IssuanceGate.prototype.reconcileRestoreCompletion, undefined);
    assert.equal(rawExports.IssuanceGateAdmin.prototype.gate, undefined);
    assert.equal(rawExports.IssuanceGateRestore.prototype.gate, undefined);
    assert.equal(worker.fetch().status, 404);
    assert.deepEqual(await f.issuer.verify(input, 'item'), { digest: 'test' });
    assert.deepEqual(await f.issuer.inspectToken(input), { createdAt: 'test', expiresAt: null });
  } finally { f.db.close(); }
});

const restoreId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const restoreClaimId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const restoreTarget = 'a'.repeat(32);
const restoreInput = { id: restoreId, target: restoreTarget, selected: '0001', before: '0002' };
const releaseClaim = { rootId: restoreId, claimId: restoreClaimId, operationId: restoreId, target: restoreTarget, generation: 1, epoch: 2,
  restored: '0003', undo: '0004', operationsEpoch: 4, operationsRevision: 6, operationsDigest: 'sha256:' + 'd'.repeat(64), anchorId: 'anchor-1' };
async function restoreAuthorities(f) {
  const make = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const history = await make(), consumers = await make();
  const encode = async key => Buffer.from(await crypto.subtle.exportKey('spki', key)).toString('base64');
  Object.assign(f.gate.env, { RESTORE_TARGET_NAMESPACE: restoreTarget, RESTORE_HISTORY_KEY_ID: 'history-1',
    RESTORE_HISTORY_PUBLIC_KEY: await encode(history.publicKey), RESTORE_CONSUMER_KEY_ID: 'consumers-1', RESTORE_CONSUMER_PUBLIC_KEY: await encode(consumers.publicKey) });
  return { history, consumers };
}
async function restoreReceipt(keys, claimDigest, changes = {}) {
  const now = Date.now();
  const values = ['cygnus.issuer-gate.restore-release.v1', restoreId, anotherActivation, restoreTarget, 1, 2,
    '0001', '0002', '0003', '0004', 'sha256:' + 'a'.repeat(64), 'sha256:' + 'b'.repeat(64),
    'sha256:' + 'c'.repeat(64), now, now + 60000, 'history-1', 'consumers-1', claimDigest];
  for (const [index, value] of Object.entries(changes)) values[Number(index)] = value;
  const sign = async (role, key) => 'ecdsa-p256-sha256:' + Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey,
    new TextEncoder().encode(JSON.stringify([role, ...values])))).toString('hex');
  return JSON.stringify([...values, await sign('history', keys.history), await sign('consumers', keys.consumers)]);
}

test('a durable restore lease blocks ordinary activation and needs two independently signed receipts', async () => {
  const f = fixture();
  try {
    const keys = await restoreAuthorities(f);
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    f.admin.pause();
    assert.deepEqual(f.gate.acquireRestore(restoreInput), { generation: 1, epoch: 2, paused: true, outstanding: 0, drained: true });
    assert.deepEqual(f.gate.acquireRestore(restoreInput), f.gate.status());
    assert.throws(() => f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /restore lease held/);
    assert.throws(() => f.gate.acquireRestore({ ...restoreInput, before: '0003' }), /lease differs/);
    const restarted = new IssuanceGate({ storage: f.storage }, f.gate.env);
    assert.equal(restarted.restoreLease({ id: restoreId }).state, 'held');
    assert.throws(() => restarted.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /restore lease held/);
    const { claimDigest } = await restarted.claimRestoreRelease(releaseClaim);
    const receipt = await restoreReceipt(keys, claimDigest);
    const parsed = JSON.parse(receipt); parsed[11] = 'sha256:' + 'd'.repeat(64);
    await assert.rejects(restarted.completeRestore({ receipt: JSON.stringify(parsed) }), /invalid restore receipt/);
    await assert.rejects(restarted.completeRestore({ receipt: await restoreReceipt(keys, claimDigest, { 3: 'b'.repeat(32) }) }), /evidence differs/);
    assert.equal(restarted.restoreLease({ id: restoreId }).state, 'held');
    assert.deepEqual(await restarted.completeRestore({ receipt }), { generation: 2, epoch: 3, paused: false, outstanding: 0, drained: false });
    assert.equal(restarted.restoreLease({ id: restoreId }).state, 'completed');
    assert.throws(() => f.db.exec(`DELETE FROM issuer_gate_restores WHERE id = '${restoreId}'`), /immutable/);
    assert.deepEqual(await restarted.completeRestore({ receipt }), restarted.status());
    assert.throws(() => restarted.acquireRestore(restoreInput), /lease differs/);
  } finally { f.db.close(); }
});

test('restore lease refuses untrusted authorities, replay, bad receipts and unresolved issuance', async () => {
  const f = fixture();
  try {
    const keys = await restoreAuthorities(f);
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    const admission = f.gate.begin({ jobId, generation: 1 });
    f.admin.pause();
    assert.throws(() => f.gate.acquireRestore(restoreInput), /not available/);
    f.gate.complete(admission);
    f.gate.acquireRestore(restoreInput);
    const { claimDigest } = await f.gate.claimRestoreRelease(releaseClaim);
    await assert.rejects(f.gate.completeRestore({ receipt: await restoreReceipt(keys, claimDigest, { 13: Date.now() - 3600000, 14: Date.now() - 1000 }) }), /expired/);
    const receipt = await restoreReceipt(keys, claimDigest);
    const original = f.gate.env.RESTORE_CONSUMER_PUBLIC_KEY;
    f.gate.env.RESTORE_CONSUMER_PUBLIC_KEY = f.gate.env.RESTORE_HISTORY_PUBLIC_KEY;
    await assert.rejects(f.gate.completeRestore({ receipt }), /independent/);
    f.gate.env.RESTORE_CONSUMER_PUBLIC_KEY = original;
    f.gate.env.RESTORE_HISTORY_KEY_ID = '';
    await assert.rejects(f.gate.completeRestore({ receipt }), /invalid/);
    f.gate.env.RESTORE_HISTORY_KEY_ID = 'history-1';
    await assert.rejects(f.gate.completeRestore({ receipt: '[0,'.repeat(5000) + '0' }), /invalid/);
    assert.equal(f.gate.restoreLease({ id: restoreId }).state, 'held');
    assert.throws(() => f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /restore lease held/);
  } finally { f.db.close(); }
});

test('an impossible completed restore cannot make the gate appear drained', async () => {
  const f = fixture();
  try {
    await restoreAuthorities(f);
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 }); f.gate.pause();
    f.gate.acquireRestore(restoreInput);
    await f.gate.claimRestoreRelease(releaseClaim);
    f.db.prepare("UPDATE issuer_gate_restores SET state = 'completed', evidence_digest = ? WHERE id = ?").run('a'.repeat(64), restoreId);
    assert.throws(() => f.gate.status(), /restore state invalid/);
    assert.throws(() => f.gate.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /restore state invalid/);
  } finally { f.db.close(); }
});

test('expired exact receipt reconciles a committed lost acknowledgement but never releases a held lease', async () => {
  const originalNow = Date.now, start = originalNow(), f = fixture(), pending = fixture();
  try {
    const keys = await restoreAuthorities(f), pendingKeys = await restoreAuthorities(pending);
    for (const item of [f, pending]) {
      item.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 }); item.gate.pause();
      item.gate.acquireRestore(restoreInput);
    }
    Date.now = () => start;
    const firstClaim = await f.gate.claimRestoreRelease(releaseClaim), pendingClaim = await pending.gate.claimRestoreRelease(releaseClaim);
    const receipt = await restoreReceipt(keys, firstClaim.claimDigest), uncommittedReceipt = await restoreReceipt(pendingKeys, pendingClaim.claimDigest);
    await f.gate.completeRestore({ receipt });
    Date.now = () => start + 120000;
    await assert.rejects(f.gate.completeRestore({ receipt }), /expired/);
    assert.deepEqual(await f.gate.reconcileRestoreCompletion({ receipt }), { id: restoreId, committed: true, evidenceScope: 'historical', currentStateVerified: false, activationAuthorized: false });
    await assert.rejects(pending.gate.completeRestore({ receipt: uncommittedReceipt }), /expired/);
    await assert.rejects(pending.gate.reconcileRestoreCompletion({ receipt: uncommittedReceipt }), /not recorded/);
    assert.equal(pending.gate.restoreLease({ id: restoreId }).state, 'held');
    const altered = JSON.parse(receipt); altered[12] = 'sha256:' + 'd'.repeat(64);
    await assert.rejects(f.gate.reconcileRestoreCompletion({ receipt: JSON.stringify(altered) }), /invalid restore receipt/);
  } finally { Date.now = originalNow; f.db.close(); pending.db.close(); }
});

test('only one frozen operation and its exact signed claim can complete a restore', async () => {
  const f = fixture();
  try {
    const keys = await restoreAuthorities(f);
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 }); f.gate.pause(); f.gate.acquireRestore(restoreInput);
    const noClaim = await restoreReceipt(keys, 'sha256:' + '0'.repeat(64));
    await assert.rejects(f.gate.completeRestore({ receipt: noClaim }), /claim unavailable/);
    const later = { ...releaseClaim, claimId: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', operationId: 'ffffffff-ffff-4fff-8fff-ffffffffffff', restored: '0008', undo: '0009' };
    const { claimDigest } = await f.gate.claimRestoreRelease(later);
    assert.deepEqual(await f.gate.claimRestoreRelease(later), { claimDigest });
    await assert.rejects(f.gate.claimRestoreRelease(releaseClaim), /claim differs/);
    // A validly signed earlier observation is stale even if it names the same root lease.
    await assert.rejects(f.gate.completeRestore({ receipt: await restoreReceipt(keys, claimDigest) }), /claim differs/);
    const exact = await restoreReceipt(keys, claimDigest, { 8: '0008', 9: '0009' });
    const corrupted = JSON.parse(f.db.prepare('SELECT release_claim FROM issuer_gate_restores WHERE id = ?').get(restoreId).release_claim);
    corrupted[10] += 1;
    f.db.prepare('UPDATE issuer_gate_restores SET release_claim = ? WHERE id = ?').run(JSON.stringify(corrupted), restoreId);
    await assert.rejects(f.gate.completeRestore({ receipt: exact }), /claim differs/);
    assert.equal(f.gate.restoreLease({ id: restoreId }).state, 'held');
  } finally { f.db.close(); }
});


test('v2 guarded issuer holds separate gate admission and forwards the exact capability', async () => {
  const f = fixture();
  try {
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    const held = { id: `issuer:${jobId}`, kind: 'issuer-v2-dispatch', epoch: 4, capability: 'cap:v1:' + 'a'.repeat(64) };
    let checks = 0, calls = 0;
    f.env.V2_ISSUER_PROOF = { async assertEpoch(admission) { assert.deepEqual(admission, held); checks++; } };
    f.env.PROVIDER_V2 = { async issue(request) { assert.deepEqual(request.issuance,input);assert.deepEqual(request.admission,held);const proof=new IssuerGateProof({},f.env);await proof.assert(request);await proof.consume(request);calls++;return v2Result; } };
    const issuer = new GuardedIssuerV2({}, f.env);
    assert.deepEqual(await issuer.issue({ issuance: input, admission: held }), validResult);
    assert.equal(checks, 2); assert.equal(calls, 1);
    assert.equal(f.gate.status().outstanding, 0);
  } finally { f.db.close(); }
});

test('v2 guarded issuer leaves gate admission outstanding on uncertain provider outcome', async () => {
  const f = fixture();
  try {
    f.gate.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    const held = { id: `issuer:${jobId}`, kind: 'issuer-v2-dispatch', epoch: 4, capability: 'cap:v1:' + 'a'.repeat(64) };
    f.env.V2_ISSUER_PROOF = { async assertEpoch() {} };
    f.env.PROVIDER_V2 = { async issue() { throw Error('unknown'); } };
    await assert.rejects(new GuardedIssuerV2({}, f.env).issue({ issuance: input, admission: held }), /unknown/);
    assert.equal(f.gate.status().outstanding, 1);
    assert.equal(f.admin.pause().drained, false);
  } finally { f.db.close(); }
});

test('v2 gate proof binds the full issuance and Operations admission and consumes once',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env);let captured;
 f.env.PROVIDER_V2={async issue(request){captured=request;await proof.assert(request);for(const altered of [
  {...request,issuance:{...input,path:'other'}},
  {...request,issuance:{...input,serviceTokenId:'cccccccc-cccc-cccc-cccc-cccccccccccc'}},
  {...request,issuance:{...input,previousExpiresAt:input.previousExpiresAt-1}},
  {...request,issuance:{...input,jobId:anotherJob},admission:{...held,id:`issuer:${anotherJob}`}},
  {...request,admission:{...held,capability:'cap:v1:'+'b'.repeat(64)}},
  {...request,admission:{...held,epoch:5}},
  {...request,gateProof:{...request.gateProof,signature:'hmac-sha256:v2:'+'0'.repeat(64)}},
 ]) await assert.rejects(proof.consume(altered),/invalid issuer gate proof/);
 const results=await Promise.allSettled([proof.consume(request),proof.consume(request)]);assert.equal(results.filter(x=>x.status==='fulfilled').length,1);assert.equal(results.filter(x=>x.status==='rejected').length,1);return v2Result;}};
 assert.deepEqual(await new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}),validResult);
 await assert.rejects(proof.consume(captured),/fenced|consumed/);assert.equal(f.gate.status().outstanding,0);
 }finally{f.db.close();}
});

test('a consumed provider call remains outstanding after pause until the delegate completes',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env);let entered,release;const atProvider=new Promise(r=>entered=r),wait=new Promise(r=>release=r);
 f.env.PROVIDER_V2={async issue(request){await proof.consume(request);entered();await wait;return v2Result;}};
 const pending=new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held});await atProvider;assert.equal(f.gate.status().outstanding,1);const paused=f.admin.pause();assert.equal(paused.drained,false);assert.equal(paused.outstanding,1);release();assert.deepEqual(await pending,validResult);assert.equal(f.gate.status().drained,true);
 }finally{f.db.close();}
});

test('missing gate key fails before allocating an issuance admission',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});f.env.ISSUER_GATE_PROOF_KEY='';f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}),/key unavailable/);assert.equal(f.gate.status().outstanding,0);}finally{f.db.close();}
});

test('deterministically invalid v2 proof inputs do not allocate an admission',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const issuer=new GuardedIssuerV2({},f.env),held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
 for(const request of [{issuance:{...input,unexpected:'x'.repeat(33000)},admission:held},{issuance:input,admission:{...held,capability:'bad'}},{issuance:input,admission:{...held,extra:'unexpected'}},{issuance:{...input,accountId:'bad'},admission:held},{issuance:{...input,serviceTokenId:'b'.repeat(36)},admission:held},{issuance:{...input,refreshSeconds:0},admission:held},{issuance:{...input,probeUrl:'http://example.com'},admission:held},{issuance:{...input,previousExpiresAt:0},admission:held},{issuance:{...input,previousExpiresAt:8640000000000001},admission:held}]) {await assert.rejects(issuer.issue(request),/invalid issuer gate proof/);assert.equal(f.gate.status().outstanding,0);}
 }finally{f.db.close();}
});

test('independent dispatch record prevents a second permit after gate state rollback',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const verifier=new IssuerGateProof({},f.env);let captured;
 f.env.PROVIDER_V2={async issue(request){captured=request;await verifier.consume(request);f.db.prepare('UPDATE issuer_gate_admissions SET completed=0 WHERE job_id=?').run(jobId);await assert.rejects(verifier.consume(request),/target requires reconciliation/);throw Error('provider outcome unknown');}};
 await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}),/provider outcome unknown/);
 assert.equal(f.env.ISSUER_DISPATCH_JOURNAL.records.size,1);const body=[...f.env.ISSUER_DISPATCH_JOURNAL.records.values()][0];assert.ok(!body.includes(held.capability));assert.ok(!body.includes(input.path));assert.ok(body.includes(captured.gateProof.signature));assert.equal(f.admin.pause().drained,false);
 }finally{f.db.close();}
});

test('lost dispatch journal acknowledgement remains fenced and is not a permit',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const verifier=new IssuerGateProof({},f.env),original=f.env.ISSUER_DISPATCH_JOURNAL.put;let captured;
 f.env.ISSUER_DISPATCH_JOURNAL.put=async(...args)=>{await original(...args);throw Error('lost acknowledgement');};f.env.PROVIDER_V2={async issue(request){captured=request;await verifier.consume(request);throw Error('must not post');}};
 await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}),/journal outcome unknown/);f.env.ISSUER_DISPATCH_JOURNAL.put=original;await assert.rejects(verifier.consume(captured),/target requires reconciliation/);assert.equal(f.admin.pause().outstanding,1);
 }finally{f.db.close();}
});

test('concurrent delayed conditional dispatch writes produce at most one permit',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const verifier=new IssuerGateProof({},f.env),original=f.env.ISSUER_DISPATCH_JOURNAL.put;let release,entered,once=true;const delayed=new Promise(r=>release=r),waiting=new Promise(r=>entered=r);
 f.env.ISSUER_DISPATCH_JOURNAL.put=async(...args)=>{if(once){once=false;entered();await delayed;}return original(...args);};f.env.PROVIDER_V2={async issue(request){const first=verifier.consume(request);await waiting;await assert.rejects(verifier.consume(request),/target requires reconciliation/);release();await first;return v2Result;}};
 assert.deepEqual(await new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}),validResult);assert.equal(f.env.ISSUER_DISPATCH_JOURNAL.records.size,2);
 }finally{f.db.close();}
});

test('independent target claim blocks a different job after gate rollback and completion',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const verifier=new IssuerGateProof({},f.env);let posts=0;
 f.env.PROVIDER_V2={async issue(request){await verifier.consume(request);posts++;return v2Result;}};
 const held=id=>({id:`issuer:${id}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)});
 assert.deepEqual(await new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held(jobId)}),validResult);assert.equal(posts,1);
 // Restore the local gate to a state predating the first admission, leaving the separately retained target record intact.
 f.db.prepare('DELETE FROM issuer_gate_admissions WHERE job_id=?').run(jobId);
 const next={...input,jobId:anotherJob,path:'another/path',accountId:input.accountId.toUpperCase(),serviceTokenId:input.serviceTokenId.toUpperCase()};
 await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:next,admission:held(anotherJob)}),/target requires reconciliation/);assert.equal(posts,1);assert.equal(f.env.ISSUER_TARGET_JOURNAL.records.size,1);
 const otherId='33333333-3333-4333-8333-333333333333',other={...input,jobId:otherId,serviceTokenId:'cccccccc-cccc-cccc-cccc-cccccccccccc'};
 assert.deepEqual(await new GuardedIssuerV2({},f.env).issue({issuance:other,admission:held(otherId)}),validResult);assert.equal(posts,2);assert.equal(f.env.ISSUER_TARGET_JOURNAL.records.size,2);
 }finally{f.db.close();}
});

test('lost target claim acknowledgement never sends a provider request or permits a different job',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const verifier=new IssuerGateProof({},f.env),put=f.env.ISSUER_TARGET_JOURNAL.put;let posts=0;
 f.env.ISSUER_TARGET_JOURNAL.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement');};f.env.PROVIDER_V2={async issue(request){await verifier.consume(request);posts++;return v2Result;}};
 const held=id=>({id:`issuer:${id}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)});
 await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held(jobId)}),/target journal outcome unknown/);f.env.ISSUER_TARGET_JOURNAL.put=put;
 await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:{...input,jobId:anotherJob},admission:held(anotherJob)}),/target requires reconciliation/);
 assert.equal(posts,0);assert.equal(f.env.ISSUER_DISPATCH_JOURNAL.records.size,0);
 }finally{f.db.close();}
});

test('target journal key must be distinct and valid before a gate admission',async()=>{
 const f=fixture();try{f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)},issuer=new GuardedIssuerV2({},f.env);
 for(const key of ['',f.env.ISSUER_GATE_PROOF_KEY]){f.env.ISSUER_TARGET_FENCE_KEY=key;await assert.rejects(issuer.issue({issuance:input,admission:held}),/key unavailable|key must be distinct/);assert.equal(f.gate.status().outstanding,0);assert.equal(f.env.ISSUER_TARGET_JOURNAL.records.size,0);}
 }finally{f.db.close();}
});

test('v2 completion requires a retained exact issuer result, not a completed row or a matching target alone',async()=>{
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});
  const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env);let captured,release,entered;
  const wait=new Promise(r=>release=r),started=new Promise(r=>entered=r);
  f.env.PROVIDER_V2={async issue(req){captured=req;await proof.consume(req);entered();await wait;return v2Result;}};
  const pending=new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held});await started;
  const targetPath=[...f.env.ISSUER_TARGET_JOURNAL.records.keys()][0],targetId=targetPath.split('/').at(-1).replace('.json','');
  const completion={gate:captured.gateProof.gate,targetId,signature:captured.gateProof.signature,result:v2Result};
  await assert.rejects(f.gate.completeV2(completion),/completion evidence differs/);
  // Simulate a stale binary falsely completing the local row. Independent
  // evidence is still absent and the successor observer refuses it.
  f.db.prepare('UPDATE issuer_gate_admissions SET completed=1 WHERE job_id=?').run(jobId);
  const observer=new rawExports.IssuerTargetSuccessorObservation({},f.env),next={issuance:{...input,jobId:anotherJob,version:2},admission:{...held,id:`issuer:${anotherJob}`},previousJobId:jobId};
  await assert.rejects(observer.observe(next),/completion unavailable/);
  f.db.prepare('UPDATE issuer_gate_admissions SET completed=2 WHERE job_id=?').run(jobId);release();assert.deepEqual(await pending,validResult);
  const key=`v2-issuer-completion/${jobId}.json`,body=f.env.ISSUER_DISPATCH_JOURNAL.records.get(key);assert.ok(body);assert.ok(!body.includes(held.capability));assert.ok(!body.includes(input.path));assert.ok(!body.includes(v2Result.itemId));assert.ok(!body.includes(v2Result.digest));assert.ok(!body.includes(v2Result.receiptDigest));
  assert.equal((await observer.observe(next)).successorAuthorized,false);
  const prior={...next,itemId:v2Result.itemId,itemDigest:v2Result.digest,receiptDigest:v2Result.receiptDigest};
  assert.deepEqual(await observer.assertPriorCompletion(prior),{completionVerified:true,quiescenceProven:false,successorAuthorized:false});
  for(const altered of [{...prior,itemId:'wrong'},{...prior,itemDigest:'hmac-sha256:v2:'+'c'.repeat(64)},{...prior,receiptDigest:'hmac-sha256:v2:'+'d'.repeat(64)},{...prior,issuance:{...prior.issuance,serviceTokenId:'cccccccc-cccc-cccc-cccc-cccccccccccc'}}])await assert.rejects(observer.assertPriorCompletion(altered));
  f.env.ISSUER_DISPATCH_JOURNAL.records.set(key,body.replace('completion.v1','completion.v2'));await assert.rejects(observer.observe(next));await assert.rejects(observer.assertPriorCompletion(prior));
 }finally{f.db.close();}
});

test('lost completion acknowledgement retains an unresolved gate and never repeats issuance',async()=>{
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env),put=f.env.ISSUER_DISPATCH_JOURNAL.put;let posts=0;
  f.env.PROVIDER_V2={async issue(req){await proof.consume(req);posts++;return v2Result;}};
  f.env.ISSUER_DISPATCH_JOURNAL.put=async(key,...args)=>{const result=await put(key,...args);if(key.startsWith('v2-issuer-completion/'))throw Error('lost completion response');return result;};
  const issuer=new GuardedIssuerV2({},f.env);await assert.rejects(issuer.issue({issuance:input,admission:held}),/completion journal outcome unknown/);
  assert.equal(posts,1);assert.equal(f.gate.status().outstanding,1);assert.ok(f.env.ISSUER_DISPATCH_JOURNAL.records.has(`v2-issuer-completion/${jobId}.json`));
  await assert.rejects(issuer.issue({issuance:input,admission:held}),/already admitted/);assert.equal(posts,1);assert.equal(f.admin.pause().drained,false);
 }finally{f.db.close();}
});

test('a delayed completion journal write keeps pause fenced until the exact result returns',async()=>{
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env),put=f.env.ISSUER_DISPATCH_JOURNAL.put;let release,entered,posts=0;
  const waiting=new Promise(r=>release=r),started=new Promise(r=>entered=r);
  f.env.PROVIDER_V2={async issue(req){await proof.consume(req);posts++;return v2Result;}};
  f.env.ISSUER_DISPATCH_JOURNAL.put=async(key,...args)=>{if(key.startsWith('v2-issuer-completion/')){entered();await waiting;}return put(key,...args);};
  const pending=new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held});await started;
  assert.equal(f.admin.pause().drained,false);assert.equal(f.gate.status().outstanding,1);assert.equal(f.env.ISSUER_DISPATCH_JOURNAL.records.has(`v2-issuer-completion/${jobId}.json`),false);
  release();assert.deepEqual(await pending,validResult);assert.equal(posts,1);assert.equal(f.gate.status().drained,true);
 }finally{f.db.close();}
});

test('a rejected completion write that arrives later cannot clear an unresolved gate',async()=>{
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env),put=f.env.ISSUER_DISPATCH_JOURNAL.put;let release,late,posts=0;
  const waiting=new Promise(r=>release=r);f.env.PROVIDER_V2={async issue(req){await proof.consume(req);posts++;return v2Result;}};
  f.env.ISSUER_DISPATCH_JOURNAL.put=async(key,...args)=>{if(key.startsWith('v2-issuer-completion/')){late=(async()=>{await waiting;return put(key,...args);})();throw Error('unknown result');}return put(key,...args);};
  await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}),/completion journal outcome unknown/);assert.equal(f.admin.pause().drained,false);
  release();await late;assert.ok(f.env.ISSUER_DISPATCH_JOURNAL.records.has(`v2-issuer-completion/${jobId}.json`));assert.equal(f.gate.status().outstanding,1);assert.equal(posts,1);
 }finally{f.db.close();}
});

test('paused gate reconciles only an exact retained staged result without repeating the issuer',async()=>{
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env),put=f.env.ISSUER_DISPATCH_JOURNAL.put;let posts=0,opsPaused=false,stage={itemId:v2Result.itemId,itemDigest:v2Result.digest,receiptDigest:v2Result.receiptDigest,quiescenceProven:false,promotionAuthorized:false};
  f.env.ISSUER_COMPLETION_RECOVERY_ENABLED='true';f.env.V2_ISSUER_RECONCILE_PROOF={async assertReconcile(a){if(!opsPaused || JSON.stringify(a)!==JSON.stringify(held))throw Error('operations fenced');}};
  f.env.V2_STAGE_RECOVERY={async observe(req){assert.deepEqual(req,{admission:held,operationId:jobId,path:input.path,version:input.version});return {...stage};}};
  f.env.PROVIDER_V2={async issue(req){await proof.consume(req);posts++;return v2Result;}};
  f.env.ISSUER_DISPATCH_JOURNAL.put=async(key,...args)=>{const value=await put(key,...args);if(key.startsWith('v2-issuer-completion/'))throw Error('lost completion reply');return value;};
  const issuer=new GuardedIssuerV2({},f.env);await assert.rejects(issuer.issue({issuance:input,admission:held}),/completion journal outcome unknown/);assert.equal(posts,1);
  const recovery=new rawExports.IssuerCompletionRecovery({},f.env);
  await assert.rejects(recovery.reconcile({issuance:input,admission:held}),/operations fenced/);
  f.admin.pause();opsPaused=true;
  await assert.rejects(recovery.reconcile({issuance:{...input,path:'wrong'},admission:held}),/proof differs/);
  await assert.rejects(recovery.reconcile({issuance:input,admission:{...held,capability:'cap:v1:'+'c'.repeat(64)}}),/operations fenced/);
  stage={...stage,receiptDigest:'hmac-sha256:v2:'+'d'.repeat(64)};await assert.rejects(recovery.reconcile({issuance:input,admission:held}),/completion evidence differs/);assert.equal(f.gate.status().outstanding,1);
  stage={...stage,receiptDigest:v2Result.receiptDigest};const key=`v2-issuer-completion/${jobId}.json`,body=f.env.ISSUER_DISPATCH_JOURNAL.records.get(key);f.env.ISSUER_DISPATCH_JOURNAL.records.set(key,'tampered');await assert.rejects(recovery.reconcile({issuance:input,admission:held}));f.env.ISSUER_DISPATCH_JOURNAL.records.set(key,body);
  const finish=f.gate.completeV2.bind(f.gate);let lost=true;f.gate.completeV2=async(x)=>{await finish(x);if(lost){lost=false;throw Error('lost gate completion');}};
  await assert.rejects(recovery.reconcile({issuance:input,admission:held}),/lost gate completion/);
  assert.equal(f.gate.status().paused,true);assert.equal(f.gate.status().outstanding,0);
  assert.deepEqual(await recovery.reconcile({issuance:input,admission:held}),{...v2Result,quiescenceProven:false,promotionAuthorized:false});
  assert.equal(posts,1);assert.equal(opsPaused,true);assert.equal(f.gate.status().paused,true);await assert.rejects(issuer.issue({issuance:input,admission:held}));assert.equal(posts,1);
 }finally{f.db.close();}
});

test('completion recovery cannot use an absent record or a stale gate row and rechecks Operations after stage read',async()=>{
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env);let posts=0,opsPaused=true,stageEntered,release;
  f.env.ISSUER_COMPLETION_RECOVERY_ENABLED='true';f.env.V2_ISSUER_RECONCILE_PROOF={async assertReconcile(){if(!opsPaused)throw Error('operations changed');}};
  f.env.PROVIDER_V2={async issue(req){await proof.consume(req);posts++;throw Error('provider outcome unknown');}};
  await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}),/provider outcome unknown/);f.admin.pause();
  const recovery=new rawExports.IssuerCompletionRecovery({},f.env);f.env.V2_STAGE_RECOVERY={async observe(){throw Error('must not observe missing completion');}};
  await assert.rejects(recovery.reconcile({issuance:input,admission:held}),/completion unavailable/);assert.equal(f.gate.status().outstanding,1);
  // A record from a truly successful delegate is created in a second isolated fixture.
 }finally{f.db.close();}
});

test('completion recovery rechecks the held Operations admission after a delayed stage read',async()=>{
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env),put=f.env.ISSUER_DISPATCH_JOURNAL.put;let opsPaused=true,release,entered;
  f.env.PROVIDER_V2={async issue(req){await proof.consume(req);return v2Result;}};f.env.ISSUER_DISPATCH_JOURNAL.put=async(key,...args)=>{const out=await put(key,...args);if(key.startsWith('v2-issuer-completion/'))throw Error('lost');return out;};
  await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:input,admission:held}));f.admin.pause();
  f.env.ISSUER_COMPLETION_RECOVERY_ENABLED='true';f.env.V2_ISSUER_RECONCILE_PROOF={async assertReconcile(){if(!opsPaused)throw Error('operations changed');}};
  const waiting=new Promise(r=>release=r),started=new Promise(r=>entered=r);f.env.V2_STAGE_RECOVERY={async observe(){entered();await waiting;return {itemId:v2Result.itemId,itemDigest:v2Result.digest,receiptDigest:v2Result.receiptDigest,quiescenceProven:false,promotionAuthorized:false};}};
  const work=new rawExports.IssuerCompletionRecovery({},f.env).reconcile({issuance:input,admission:held});await started;opsPaused=false;release();await assert.rejects(work,/operations changed/);assert.equal(f.gate.status().outstanding,1);
 }finally{f.db.close();}
});

test('legacy extra fields recover only with the original gate-signed serialization',async()=>{
 const source=(await readFile(new URL('../services/v2-issuer-dispatch/src/index.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject = globalThis.IssuanceGateTestBase, WorkerEntrypoint = globalThis.IssuanceGateTestBase;');
 const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const {Dispatch}=await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
 const f=fixture();try{
  f.gate.activate({id:activationId,expectedGeneration:0,expectedEpoch:0});const held={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:4,capability:'cap:v1:'+'a'.repeat(64)};
  f.env.V2_ISSUER_PROOF={async assertEpoch(){}};const proof=new IssuerGateProof({},f.env),put=f.env.ISSUER_DISPATCH_JOURNAL.put;let posts=0;
  const legacy={...input,legacyContext:{label:'original-extra',revision:7}};
  f.env.PROVIDER_V2={async issue(req){await proof.consume(req);posts++;return v2Result;}};
  f.env.ISSUER_DISPATCH_JOURNAL.put=async(key,...args)=>{const result=await put(key,...args);if(key.startsWith('v2-issuer-completion/'))throw Error('lost completion');return result;};
  await assert.rejects(new GuardedIssuerV2({},f.env).issue({issuance:legacy,admission:held}),/completion journal outcome unknown/);f.admin.pause();
  f.env.ISSUER_COMPLETION_RECOVERY_ENABLED='true';f.env.V2_ISSUER_RECONCILE_PROOF={async assertReconcile(a){assert.deepEqual(a,held);}};
  f.env.V2_STAGE_RECOVERY={async observe(){return {itemId:v2Result.itemId,itemDigest:v2Result.digest,receiptDigest:v2Result.receiptDigest,quiescenceProven:false,promotionAuthorized:false};}};
  const gateRecovery=new rawExports.IssuerCompletionRecovery({},f.env);
  let state={id:held.id,capability:held.capability,epoch:held.epoch,target:{path:legacy.path,version:legacy.version},phase:'dispatching',ledgerIntent:{step:'complete',revision:4,intentDigest:'sha256:'+'f'.repeat(64),state:'acknowledged'},receiptIntent:{path:legacy.path,version:legacy.version,digest:v2Result.receiptDigest,state:'acknowledged'}};
  const storage={async get(){return structuredClone(state);},async put(_key,value){state=structuredClone(value);},async transaction(fn){let update;const out=await fn({async get(){return structuredClone(state);},async put(_key,value){update=structuredClone(value);}});if(update)state=update;return out;}};
  const env={DISPATCH_COMPLETION_RECOVERY_ENABLED:'true',ISSUER_RECONCILE_PROOF:f.env.V2_ISSUER_RECONCILE_PROOF,OPERATIONS_RESTORE:{async status(){return {maintenance:true,restoreLease:null};}},GATE_COMPLETION_RECOVERY:{reconcile(x){return gateRecovery.reconcile(x);}},ISSUER_LEDGER:{async reconcile(){}},VAULT_RECEIPT_RECOVERY:{async inspectIssuerReceiptRecovery(){return {outcome:'committed',revision:4};}}};
  const dispatch=new Dispatch({storage},env),initial=structuredClone(state);
  await assert.rejects(dispatch.reconcileCompleted({issuance:{...legacy,legacyContext:{...legacy.legacyContext,revision:8}}}),/proof differs/);
  assert.deepEqual(state,initial);assert.equal(f.gate.status().outstanding,1);assert.equal(posts,1);
  await assert.rejects(dispatch.reconcileCompleted({issuance:{...legacy,legacyContext:'x'.repeat(33000)}}),/invalid issuer job/);assert.deepEqual(state,initial);
  assert.deepEqual(await dispatch.reconcileCompleted({issuance:legacy}),{...validResult,quiescenceProven:false,promotionAuthorized:false});
  assert.equal(state.phase,'recovered');assert.equal(Object.hasOwn(state,'issuanceBytes'),false);assert.ok(!JSON.stringify(state).includes('original-extra'));assert.equal(posts,1);assert.equal(f.gate.status().paused,true);
 }finally{f.db.close();}
});
