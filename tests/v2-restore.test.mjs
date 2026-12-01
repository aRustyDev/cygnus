import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.RestoreTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const evidenceSource = ts.transpileModule(await readFile(new URL('../services/shared/v2-pitr-evidence.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const evidenceUrl = `data:text/javascript;base64,${Buffer.from(evidenceSource).toString('base64')}`;
const rawSource = (await readFile(new URL('../services/v2-restore/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.RestoreTestBase, WorkerEntrypoint = globalThis.RestoreTestBase;').replace("'../../shared/v2-pitr-evidence'", JSON.stringify(evidenceUrl));
// Test the proposed release freeze without exposing its # method via RPC.
const source = rawSource.replace('  async #freezeRelease(', '  async freezeRelease(');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { RestoreCoordinator, RestoreAdmin, SchedulerRestoreControl } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const rawJs = ts.transpileModule(rawSource, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const rawExports = await import(`data:text/javascript;base64,${Buffer.from(rawJs).toString('base64')}`);
const id = '11111111-1111-4111-8111-111111111111', undoId = '22222222-2222-4222-8222-222222222222', target = 'a'.repeat(32);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...params) { const statement = db.prepare(query), rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []); return { toArray: () => rows }; } },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } } };
  let gate = { generation: 1, epoch: 1, paused: false, outstanding: 0, drained: false }, lease = null, mark = 10, calls = 0, claim = null;
  let ops = { epoch: 1, maintenance: true, outstanding: 0 }, opsLease = null;
  let authority = { revision: 6, digest: 'sha256:' + 'd'.repeat(64), anchorId: 'anchor-1', restoreAuthorized: false };
  const evidence=new Map();let lostUndo=false,lostArm=false,lostConsume=false;
  const archive={async get(key){const body=evidence.get(key);return body===undefined?null:{size:Buffer.byteLength(body),async text(){return body;}};},async put(key,body){if(evidence.has(key))return null;evidence.set(key,body);if((lostUndo&&key.endsWith('/undo.json'))||(lostArm&&key.endsWith('/armed.json'))||(lostConsume&&key.endsWith('/consumed.json'))){lostUndo=false;lostArm=false;lostConsume=false;throw Error('lost evidence acknowledgment');}return {};}};
  const env = { TARGET_NAMESPACE: target, PITR_EVIDENCE:archive,PITR_EVIDENCE_KEY:Buffer.alloc(32,55).toString('base64'),
    GATE_ADMIN: { async pause() { if (!gate.paused) gate = { ...gate, paused: true, epoch: gate.epoch + 1, drained: gate.outstanding === 0 }; return { ...gate }; }, async status() { return { ...gate }; } },
    GATE_RESTORE: { async acquire(input) { if (!gate.drained) throw new Error('gate not drained'); if (lease && JSON.stringify(lease) !== JSON.stringify({ ...input, generation: gate.generation, epoch: gate.epoch, state: 'held' })) throw new Error('lease differs'); lease = { ...input, generation: gate.generation, epoch: gate.epoch, state: 'held' }; return { ...gate }; }, async lease({ id }) { return lease?.id === id ? { ...lease } : null; },
      async claim() { return claim ? {claim, claimDigest:'sha256:'+'e'.repeat(64)} : null; },
      async claimRelease(input) { if (claim && JSON.stringify(claim) !== JSON.stringify(input)) throw new Error('claim differs'); claim = input; return { claimDigest: 'sha256:' + 'e'.repeat(64) }; } },
    OPERATIONS_CONTROL: { async pause() { if (!ops.maintenance) ops = { ...ops, maintenance: true, epoch: ops.epoch + 1 }; return { ...ops }; }, async status() { return { ...ops }; },
      async acquireRestore({ id, expectedRevision, expectedDigest }) { if (!ops.maintenance || ops.outstanding || expectedRevision !== authority.revision || expectedDigest !== authority.digest) throw new Error('ops unavailable');
        const next = { id, epoch: ops.epoch, revision: authority.revision, digest: authority.digest, anchorId: authority.anchorId }; if (opsLease && JSON.stringify(opsLease) !== JSON.stringify(next)) throw new Error('ops lease differs'); opsLease = next; return { ...next }; },
      async assertRestore({ id, epoch }) { if (!ops.maintenance || ops.outstanding || !opsLease || opsLease.id !== id || opsLease.epoch !== epoch) throw new Error('ops lease unavailable'); return { ...opsLease }; } },
    OPERATIONS_AUTHORITY: { async current() { return { ...authority }; } },
    SCHEDULER: { async currentBookmark() { return String(mark).padStart(4, '0'); }, async applyRestore({ id }) {
      calls++; await state.consumeRestore({ id }); mark++; await state.recordRestoreBaseline({ id, bookmark: String(mark).padStart(4, '0') });
      mark++; await state.recordRestoreUndo({ id, bookmark: String(mark).padStart(4, '0') }); mark++; throw new Error('scheduled abort');
    }, async verifyRestore({ id }) { await state.authorizeRestoreVerification({ id }); await state.recordRestoreVerified({ id, bookmark: String(mark).padStart(4, '0') }); } } };
  const state = new RestoreCoordinator({ storage }, env);
  return { db, storage, env, state, evidence,loseUndo:()=>{lostUndo=true;},loseArm:()=>{lostArm=true;},loseConsume:()=>{lostConsume=true;},calls: () => calls, gate: () => gate, setGate: value => { gate = value; }, lease: () => lease,
    setOps: value => { ops = value; }, setAuthority: value => { authority = value; }, claim: () => claim };
}

test('restore and exact undo keep a durable gate lease and never authorize activation', async () => {
  const f = fixture();
  try {
    await f.state.prepare({ id, target, bookmark: '0001' });
    assert.equal(f.state.status({ id }).phase, 'ready');
    assert.equal(f.lease().state, 'held');
    assert.deepEqual(await f.state.dispatch({ id }), { scheduled: true, outcome: 'unknown' });
    assert.equal(f.state.status({ id }).phase, 'undo_recorded');
    const restarted = new RestoreCoordinator({ storage: f.storage }, f.env);
    assert.equal(restarted.status({ id }).phase, 'undo_recorded');
    await f.state.verify({ id });
    assert.deepEqual(f.state.status({ id }), { id, phase: 'verified', undoAvailable: true, maintenanceRequired: true, restoreAuthorized: false, activationAuthorized: false });
    await f.state.prepareUndo({ id: undoId, undoOf: id });
    assert.equal(f.state.status({ id }).undoAvailable, false);
    assert.equal(f.state.status({ id: undoId }).phase, 'ready');
    await f.state.dispatch({ id: undoId }); await f.state.verify({ id: undoId });
    assert.equal(f.state.status({ id: undoId }).phase, 'verified');
    assert.equal(f.state.status({ id: undoId }).undoAvailable, true);
    assert.equal(f.state.status({ id }).undoAvailable, false);
    assert.equal(f.calls(), 2);
    assert.equal(f.lease().id, id);
    assert.equal(f.gate().drained, true);
    assert.equal(new RestoreAdmin({}, { RESTORE: { getByName: () => f.state } }).activate, undefined);
    assert.equal(new SchedulerRestoreControl({}, { RESTORE: { getByName: () => f.state } }).prepare, undefined);
    for (const name of ['read', 'active', 'cas', 'held', 'freezeRelease']) assert.equal(rawExports.RestoreCoordinator.prototype[name], undefined);
    assert.equal(rawExports.RestoreAdmin.prototype.state, undefined);
    assert.equal(rawExports.SchedulerRestoreControl.prototype.state, undefined);
  } finally { f.db.close(); }
});

test('unknown dispatch cannot be repeated, even after restart', async () => {
  for (const claim of [false, true]) {
    const f = fixture();
    try {
      await f.state.prepare({ id, target, bookmark: '0001' });
      f.env.SCHEDULER.applyRestore = async ({ id }) => { if (claim) await f.state.consumeRestore({ id }); throw new Error('timeout'); };
      await assert.rejects(f.state.dispatch({ id }), /outcome unknown/);
      assert.equal(f.state.status({ id }).phase, claim ? 'claimed' : 'dispatching');
      const restarted = new RestoreCoordinator({ storage: f.storage }, f.env);
      await assert.rejects(restarted.dispatch({ id }), /dispatch unavailable/);
      assert.equal(f.lease().state, 'held');
    } finally { f.db.close(); }
  }
});

test('lost exact undo receipt after PITR scheduling stays fenced across restart', async () => {
  const f = fixture();
  try {
    await f.state.prepare({ id, target, bookmark: '0001' });
    f.env.SCHEDULER.applyRestore = async ({ id }) => {
      await f.state.consumeRestore({ id });
      await f.state.recordRestoreBaseline({ id, bookmark: '0011' });
      // Simulate scheduling PITR but losing the exact undo before it can be journaled.
      throw new Error('lost undo before independent record');
    };
    await assert.rejects(f.state.dispatch({ id }), /outcome unknown/);
    const restarted = new RestoreCoordinator({ storage: f.storage }, f.env);
    assert.equal(restarted.status({ id }).phase, 'baseline_recorded');
    await assert.rejects(restarted.dispatch({ id }), /dispatch unavailable/);
    await assert.rejects(restarted.verify({ id }), /verification unavailable/);
    await assert.rejects(restarted.reconcileRestoreUndo({ id }), /PITR evidence unavailable/);
    await assert.rejects(restarted.prepareUndo({ id: undoId, undoOf: id }), /undo unavailable/);
    assert.equal(f.lease().state, 'held');
    assert.equal(f.gate().drained, true);
  } finally { f.db.close(); }
});

test('lost undo journal acknowledgement is reconciled exactly without repeating PITR',async()=>{
 const f=fixture();
 try {
   await f.state.prepare({id,target,bookmark:'0001'});
   f.loseUndo();
   await assert.rejects(f.state.dispatch({id}),/outcome unknown/);
   assert.equal(f.state.status({id}).phase,'baseline_recorded');
   const restarted=new RestoreCoordinator({storage:f.storage},f.env);
   await restarted.reconcileRestoreUndo({id});
   assert.equal(restarted.status({id}).phase,'undo_recorded');
   await f.state.verify({id});
   assert.equal(f.calls(),1);
   assert.equal(f.lease().state,'held');
   assert.equal(f.gate().drained,true);
   await assert.rejects(restarted.reconcileRestoreUndo({id}),/unavailable/);
 } finally {f.db.close();}
});

test('create-only dispatch intent fences a restored coordinator and lost acknowledgement',async()=>{
 for(const lost of [false,true]) {
  const f=fixture();
  try {
   await f.state.prepare({id,target,bookmark:'0001'});
   const before=f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record;
   if(lost) f.loseArm();
   if(lost) await assert.rejects(f.state.dispatch({id}),/PITR evidence unavailable/);
   else await f.state.dispatch({id});
   const firstCalls=f.calls();
   f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(before,id);
   // Simulate a rollback to the earlier Scheduler bookmark as well.
   f.env.SCHEDULER.currentBookmark=async()=> '0010';
   const restarted=new RestoreCoordinator({storage:f.storage},f.env);
   await assert.rejects(restarted.dispatch({id}),/PITR evidence unavailable/);
   assert.equal(f.calls(),firstCalls);
   assert.equal(f.lease().state,'held');
  } finally {f.db.close();}
 }
});

test('Scheduler permit is consumed once across a stale coordinator rollback',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});
  let dispatching;
  f.env.SCHEDULER.applyRestore=async({id})=>{
   dispatching=f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record;
   const permit=await f.state.consumeRestore({id});assert.equal(permit.bookmark,'0001');
   throw Error('lost scheduling response');
  };
  await assert.rejects(f.state.dispatch({id}),/outcome unknown/);
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(dispatching,id);
  const stale=new RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(stale.consumeRestore({id}),/PITR evidence unavailable/);
  assert.equal(stale.status({id}).phase,'dispatching');
  assert.equal(f.lease().state,'held');
 } finally {f.db.close();}
});

test('lost permit acknowledgement remains fenced and concurrent consumers cannot both win',async()=>{
 for(const lost of [false,true]) {
  const f=fixture();
  try {
   await f.state.prepare({id,target,bookmark:'0001'});
   f.env.SCHEDULER.applyRestore=async({id})=>{
    if(lost) {
     f.loseConsume();await assert.rejects(f.state.consumeRestore({id}),/PITR evidence unavailable/);
     await assert.rejects(f.state.consumeRestore({id}),/PITR evidence unavailable/);
    } else {
     const results=await Promise.allSettled([f.state.consumeRestore({id}),f.state.consumeRestore({id})]);
     assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
    }
    throw Error('no further provider call');
   };
   await assert.rejects(f.state.dispatch({id}),/outcome unknown/);
   assert.equal(f.lease().state,'held');assert.equal(f.gate().drained,true);
  } finally {f.db.close();}
 }
});

test('a single independently journaled successor fences rollback and competing undo IDs',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.dispatch({id});await f.state.verify({id});
  const verified=f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record;
  const other='33333333-3333-4333-8333-333333333333';
  const attempts=await Promise.allSettled([f.state.prepareUndo({id:undoId,undoOf:id}),f.state.prepareUndo({id:other,undoOf:id})]);
  assert.equal(attempts.filter(x=>x.status==='fulfilled').length,1);
  const winner=attempts[0].status==='fulfilled'?undoId:other,loser=winner===undoId?other:undoId;
  await f.state.dispatch({id:winner});
  const count=f.calls();
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(verified,id);
  f.db.prepare('UPDATE v2_restore_active SET operation_id=? WHERE id=1').run(id);
  const stale=new RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(stale.prepareUndo({id:loser,undoOf:id}),/PITR evidence unavailable/);
  assert.equal(f.calls(),count);assert.equal(f.lease().state,'held');
 } finally {f.db.close();}
});

test('lost Scheduler acknowledgement after independently recorded undo never reschedules PITR', async () => {
  const f = fixture();
  try {
    await f.state.prepare({ id, target, bookmark: '0001' });
    let calls = 0;
    f.env.SCHEDULER.applyRestore = async ({ id }) => {
      calls++; await f.state.consumeRestore({ id }); await f.state.recordRestoreBaseline({ id, bookmark: '0011' });
      await f.state.recordRestoreUndo({ id, bookmark: '0012' }); throw new Error('abort or lost response');
    };
    assert.deepEqual(await f.state.dispatch({ id }), { scheduled: true, outcome: 'unknown' });
    const restarted = new RestoreCoordinator({ storage: f.storage }, f.env);
    assert.equal(restarted.status({ id }).phase, 'undo_recorded');
    await assert.rejects(restarted.dispatch({ id }), /dispatch unavailable/);
    assert.equal(calls, 1);
    assert.equal(f.lease().state, 'held');
  } finally { f.db.close(); }
});

test('a lost gate acquire acknowledgement reconciles only the same lease', async () => {
  const f = fixture();
  try {
    const acquire = f.env.GATE_RESTORE.acquire; let lost = true;
    f.env.GATE_RESTORE.acquire = async input => { const result = await acquire(input); if (lost) { lost = false; throw new Error('lost'); } return result; };
    await assert.rejects(f.state.prepare({ id, target, bookmark: '0001' }), /lost/);
    assert.equal(f.state.status({ id }).phase, 'captured');
    await f.state.prepare({ id, target, bookmark: '0001' });
    assert.equal(f.state.status({ id }).phase, 'ready');
    await assert.rejects(f.state.prepare({ id, target, bookmark: '0002' }), /already exists/);
  } finally { f.db.close(); }
});

test('unsettled issuer, changed gate or changed bookmark blocks restore', async () => {
  const f = fixture();
  try {
    f.setGate({ generation: 1, epoch: 1, paused: false, outstanding: 1, drained: false });
    await assert.rejects(f.state.prepare({ id, target, bookmark: '0001' }), /not drained/);
    assert.equal(f.state.status({ id }).phase, 'preparing');
    f.setGate({ generation: 1, epoch: 2, paused: true, outstanding: 0, drained: true });
    await f.state.prepare({ id, target, bookmark: '0001' });
    f.env.SCHEDULER.currentBookmark = async () => '0011';
    await assert.rejects(f.state.dispatch({ id }), /source changed/);
    f.env.SCHEDULER.currentBookmark = async () => '0010';
    f.setGate({ generation: 1, epoch: 3, paused: true, outstanding: 0, drained: true });
    await assert.rejects(f.state.dispatch({ id }), /fence changed/);
    assert.equal(f.calls(), 0);
  } finally { f.db.close(); }
});

test('Operations must be drained and an exact lost lease acknowledgement is safely reconciled', async () => {
  const f = fixture();
  try {
    f.setOps({ epoch: 1, maintenance: true, outstanding: 1 });
    await assert.rejects(f.state.prepare({ id, target, bookmark: '0001' }), /Operations not drained/);
    assert.equal(f.state.status({ id }).phase, 'preparing');
    assert.equal(f.lease(), null);
    f.setOps({ epoch: 1, maintenance: true, outstanding: 0 });
    const acquire = f.env.OPERATIONS_CONTROL.acquireRestore; let lost = true;
    f.env.OPERATIONS_CONTROL.acquireRestore = async input => { const result = await acquire(input); if (lost) { lost = false; throw new Error('lost Operations lease acknowledgement'); } return result; };
    await assert.rejects(f.state.prepare({ id, target, bookmark: '0001' }), /lost Operations/);
    assert.equal(f.state.status({ id }).phase, 'captured');
    assert.equal(f.lease(), null);
    await f.state.prepare({ id, target, bookmark: '0001' });
    assert.equal(f.state.status({ id }).phase, 'ready');
    assert.equal(f.lease().state, 'held');
    f.setAuthority({ revision: 5, digest: 'sha256:' + 'f'.repeat(64), anchorId: 'anchor-1', restoreAuthorized: false });
    await assert.rejects(f.state.dispatch({ id }), /restore fence changed/);
    assert.equal(f.calls(), 0);
    assert.equal(f.lease().state, 'held');
  } finally { f.db.close(); }
});

test('partial schema or missing active pointer cannot silently reset restore history', async () => {
  const f = fixture();
  try {
    await f.state.prepare({ id, target, bookmark: '0001' });
    f.db.exec('DELETE FROM v2_restore_active');
    assert.throws(() => new RestoreCoordinator({ storage: f.storage }, f.env), /active state missing/);
    f.db.exec('DROP TABLE v2_restore_active');
    assert.throws(() => new RestoreCoordinator({ storage: f.storage }, f.env), /schema incomplete/);
  } finally { f.db.close(); }
});

test('release freezes the verified operation, Operations lease and bookmark; further undo is denied', async () => {
  const f = fixture();
  try {
    await f.state.prepare({ id, target, bookmark: '0001' }); await f.state.dispatch({ id }); await f.state.verify({ id });
    const claimId = '33333333-3333-4333-8333-333333333333';
    assert.deepEqual(await f.state.freezeRelease({ id, claimId }), { claimDigest: 'sha256:' + 'e'.repeat(64) });
    assert.equal(f.state.status({ id }).phase, 'release_frozen');
    assert.equal(f.claim().operationId, id);
    assert.equal(f.claim().operationsRevision, 6);
    const evidence=await f.state.frozenEvidence({id}); assert.equal(evidence.claimDigest, 'sha256:'+'e'.repeat(64)); assert.equal(evidence.undo, '0012'); assert.equal(evidence.activationAuthorized,false);
    await assert.rejects(f.state.frozenEvidence({id:undoId}), /unavailable/);
    await assert.rejects(f.state.prepareUndo({ id: undoId, undoOf: id }), /undo unavailable/);
    await assert.rejects(f.state.dispatch({ id }), /dispatch unavailable/);
    assert.deepEqual(await f.state.freezeRelease({ id, claimId }), { claimDigest: 'sha256:' + 'e'.repeat(64) });
    f.setAuthority({ revision: 5, digest: 'sha256:' + 'f'.repeat(64), anchorId: 'anchor-1', restoreAuthorized: false });
    await assert.rejects(f.state.freezeRelease({ id, claimId }), /fence changed/);
    assert.equal(f.lease().state, 'held');
    assert.equal(new RestoreAdmin({}, { RESTORE: { getByName: () => f.state } }).freezeRelease, undefined);
  } finally { f.db.close(); }
});

test('a concurrent undo wins or loses atomically against release freeze', async () => {
  const f = fixture();
  try {
    await f.state.prepare({ id, target, bookmark: '0001' }); await f.state.dispatch({ id }); await f.state.verify({ id });
    const original = f.env.SCHEDULER.currentBookmark; let entered, release, first = true;
    const started = new Promise(resolve => { entered = resolve; }), wait = new Promise(resolve => { release = resolve; });
    f.env.SCHEDULER.currentBookmark = async () => { if (first) { first = false; entered(); await wait; } return original(); };
    const freezing = f.state.freezeRelease({ id, claimId: '33333333-3333-4333-8333-333333333333' });
    await started;
    await f.state.prepareUndo({ id: undoId, undoOf: id });
    release();
    await assert.rejects(freezing, /restore state changed/);
    assert.equal(f.state.status({ id: undoId }).phase, 'ready');
    assert.equal(f.claim(), null);
    assert.equal(f.lease().state, 'held');
  } finally { f.db.close(); }
});
