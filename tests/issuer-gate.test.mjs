import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.IssuanceGateTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/issuer-gate/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.IssuanceGateTestBase, WorkerEntrypoint = globalThis.IssuanceGateTestBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { IssuanceGate, IssuanceGateAdmin, GuardedIssuer, default: worker } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

const jobId = '11111111-1111-4111-8111-111111111111';
const anotherJob = '22222222-2222-4222-8222-222222222222';
const activationId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const anotherActivation = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const validResult = { itemId: 'test-item', digest: 'hmac-sha256:v2:' + 'a'.repeat(64) };
const input = { jobId, path: 'test', version: 1, accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36),
  probeUrl: 'https://example.com', previousExpiresAt: 2000000000000, refreshSeconds: 300 };

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...params) {
    const statement = db.prepare(query), rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []);
    return { toArray: () => rows };
  } }, transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } } };
  const gate = new IssuanceGate({ storage }, {});
  let calls = 0;
  const env = { ISSUER_GENERATION: '1', GATE: { getByName: () => gate }, PROVIDER: { issue: async () => { calls++; return validResult; },
    verify: async () => ({ digest: 'test' }), inspectToken: async () => ({ createdAt: 'test', expiresAt: null }) } };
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
    assert.deepEqual(f.admin.activate(command), { generation: 1, epoch: 1, paused: false, outstanding: 0, drained: false });
    assert.deepEqual(f.admin.activate(command), f.gate.status());
    assert.deepEqual(await f.issuer.issue(input), validResult);
    assert.equal(f.calls(), 1);
    await assert.rejects(f.issuer.issue(input), /already admitted/);
    assert.deepEqual(f.admin.pause(), { generation: 1, epoch: 2, paused: true, outstanding: 0, drained: true });
    assert.throws(() => f.admin.activate(command), /superseded/);
    assert.deepEqual(f.admin.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }),
      { generation: 2, epoch: 3, paused: false, outstanding: 0, drained: false });
    await assert.rejects(f.issuer.issue({ ...input, jobId: anotherJob }), /fenced/);
    assert.equal(f.calls(), 1);
  } finally { f.db.close(); }
});

test('pause never drains or activates while a previously admitted delegate can still dispatch', async () => {
  const f = fixture();
  try {
    f.admin.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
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
    assert.throws(() => f.admin.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /not paused and drained/);
    await assert.rejects(f.issuer.issue(input), /fenced/);
    finish();
    assert.deepEqual(await pending, validResult);
    assert.deepEqual(f.admin.status(), { generation: 1, epoch: 2, paused: true, outstanding: 0, drained: true });
    f.admin.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 });
    f.env.ISSUER_GENERATION = '2';
    await assert.rejects(f.issuer.issue(input), /already admitted/);
  } finally { f.db.close(); }
});

test('pause after the admission check still waits for a delegate that can dispatch', async () => {
  const f = fixture();
  try {
    f.admin.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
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
    f.admin.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    f.db.exec('DELETE FROM issuer_gate_activations');
    assert.throws(() => f.gate.status(), /issuer gate control state invalid/);
    assert.throws(() => f.gate.begin({ jobId, generation: 1 }), /issuer gate control state invalid/);
  } finally { f.db.close(); }
});

test('invalid gate state cannot complete an in-flight admission', async () => {
  const f = fixture();
  try {
    f.admin.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    f.env.PROVIDER.issue = async () => { f.db.exec('UPDATE issuer_gate SET paused = 2'); return validResult; };
    await assert.rejects(f.issuer.issue(input), /issuer gate control state invalid/);
    assert.equal(f.db.prepare('SELECT completed FROM issuer_gate_admissions WHERE job_id = ?').get(jobId).completed, 0);
  } finally { f.db.close(); }
});

test('a paused pre-dispatch admission remains fenced and a restore cannot resume it', async () => {
  const f = fixture();
  try {
    f.admin.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
    const admission = f.gate.begin({ jobId, generation: 1 });
    f.admin.pause();
    const restarted = new IssuanceGate({ storage: f.storage }, {});
    assert.deepEqual(restarted.status(), f.gate.status());
    assert.throws(() => restarted.assertAdmission(admission), /fenced/);
    assert.throws(() => f.gate.assertAdmission(admission), /fenced/);
    assert.equal(f.admin.status().drained, false);
    assert.throws(() => f.admin.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /not paused and drained/);
    assert.equal(f.calls(), 0);
  } finally { f.db.close(); }
});

test('delegate error or malformed response leaves the durable claim unresolved and blocks replay and restore', async () => {
  for (const provider of [async () => { throw new Error('lost acknowledgement'); }, async () => ({ itemId: '', digest: 'invalid' })]) {
    const f = fixture();
    try {
      f.admin.activate({ id: activationId, expectedGeneration: 0, expectedEpoch: 0 });
      f.env.PROVIDER.issue = provider;
      await assert.rejects(f.issuer.issue(input));
      await assert.rejects(f.issuer.issue(input), /already admitted/);
      assert.equal(f.admin.pause().outstanding, 1);
      assert.throws(() => f.admin.activate({ id: anotherActivation, expectedGeneration: 1, expectedEpoch: 2 }), /not paused and drained/);
    } finally { f.db.close(); }
  }
});

test('admin and guarded issuer expose only private contracts and a 404 default fetch', async () => {
  const f = fixture();
  try {
    assert.equal(f.admin.begin, undefined);
    assert.equal(f.admin.complete, undefined);
    assert.equal(f.issuer.pause, undefined);
    assert.equal(worker.fetch().status, 404);
    assert.deepEqual(await f.issuer.verify(input, 'item'), { digest: 'test' });
    assert.deepEqual(await f.issuer.inspectToken(input), { createdAt: 'test', expiresAt: null });
  } finally { f.db.close(); }
});
