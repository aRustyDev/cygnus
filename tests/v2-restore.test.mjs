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
const source = rawSource.replace('  async #freezeRelease(', '  async freezeRelease(')
  .replace('#independentVerificationPresent(_state:Restore):boolean { return false; }','#independentVerificationPresent(_state:Restore):boolean { return true; }')
  .replace('#independentVerifierAvailable():boolean { return false; }','#independentVerifierAvailable():boolean { return true; }')
  .replace('#legacyNestedDispatchAllowed():boolean { return false; }','#legacyNestedDispatchAllowed():boolean { return true; }');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { RestoreCoordinator, RestoreAdmin, SchedulerRestoreControl } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const rawJs = ts.transpileModule(rawSource, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const rawExports = await import(`data:text/javascript;base64,${Buffer.from(rawJs).toString('base64')}`);
const id = '11111111-1111-4111-8111-111111111111', undoId = '22222222-2222-4222-8222-222222222222', target = 'a'.repeat(32);

// Test-only stand-in for a future independently authenticated verifier. It is
// deliberately not exported from product code or used by the denial tests.
class SyntheticVerifiedCoordinator extends RestoreCoordinator {
  async recordRestoreVerified(input) {
    await this.authorizeRestoreVerification(input);
    const sql=this.ctx.storage.sql;
    this.ctx.storage.transactionSync(()=>{
      const row=sql.exec('SELECT record FROM v2_restore_ops WHERE id=?',input.id).toArray()[0];
      if(!row)throw Error('fixture missing restore');const state=JSON.parse(row.record);
      if(state.phase==='verified'){if(state.restored!==input.bookmark)throw Error('fixture differs');return;}
      if(state.phase!=='undo_recorded' || input.bookmark===state.before)throw Error('fixture unavailable');
      sql.exec('UPDATE v2_restore_ops SET record=? WHERE id=?',JSON.stringify({...state,phase:'verified',restored:input.bookmark}),input.id);
    });
  }
}

function fixture({real=false}={}) {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...params) { const statement = db.prepare(query), rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []); return { toArray: () => rows }; } },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } } };
  let gate = { generation: 1, epoch: 1, paused: false, outstanding: 0, drained: false }, lease = null, mark = 10, calls = 0, pitrCalls = 0, claim = null;
  let ops = { epoch: 1, maintenance: true, outstanding: 0 }, opsLease = null, replaySession=null;
  let authority = { revision: 6, digest: 'sha256:' + 'd'.repeat(64), anchorId: 'anchor-1', restoreAuthorized: false };
  const evidence=new Map();let lostUndo=false,lostArm=false,lostConsume=false,lostBaseline=false,lostSchedule=false;
  const archive={async get(key){const body=evidence.get(key);return body===undefined?null:{size:Buffer.byteLength(body),async text(){return body;}};},async put(key,body){if(evidence.has(key))return null;evidence.set(key,body);if((lostUndo&&key.endsWith('/undo.json'))||(lostArm&&key.endsWith('/armed.json'))||(lostConsume&&key.endsWith('/consumed.json'))||(lostBaseline&&key.endsWith('/dispatch.json'))||(lostSchedule&&key.endsWith('/scheduling.json'))){lostUndo=false;lostArm=false;lostConsume=false;lostBaseline=false;lostSchedule=false;throw Error('lost evidence acknowledgment');}return {};}};
  const env = { REPLAY_SESSION:{async open(input){if(replaySession)throw Error('replay session unavailable');replaySession={...input,phase:'open'};},async check(input){if(!replaySession||replaySession.rootId!==input.rootId||replaySession.operationId!==input.operationId||replaySession.phase!=='open')throw Error('replay session unavailable');},async advance(input){if(!replaySession||replaySession.rootId!==input.rootId||replaySession.operationId!==input.operationId||replaySession.phase!=='open')throw Error('replay session unavailable');replaySession={...replaySession,operationId:input.nextOperationId};},async freeze(input){if(!replaySession||replaySession.rootId!==input.rootId||replaySession.operationId!==input.operationId||replaySession.phase!=='open')throw Error('replay session unavailable');replaySession={...replaySession,phase:'frozen'};}}, TARGET_NAMESPACE: target, EXPECTED_SCHEDULER_OBJECT_ID:'a'.repeat(64), PITR_EVIDENCE:archive,PITR_EVIDENCE_KEY:Buffer.alloc(32,55).toString('base64'),
    GATE_ADMIN: { async pause() { if (!gate.paused) gate = { ...gate, paused: true, epoch: gate.epoch + 1, drained: gate.outstanding === 0 }; return { ...gate }; }, async status() { return { ...gate }; } },
    GATE_RESTORE: { async acquire(input) { if (!gate.drained) throw new Error('gate not drained'); if (lease && JSON.stringify(lease) !== JSON.stringify({ ...input, generation: gate.generation, epoch: gate.epoch, state: 'held' })) throw new Error('lease differs'); lease = { ...input, generation: gate.generation, epoch: gate.epoch, state: 'held' }; return { ...gate }; }, async lease({ id }) { return lease?.id === id ? { ...lease } : null; },
      async claim() { return claim ? {claim, claimDigest:'sha256:'+'e'.repeat(64)} : null; },
      async claimRelease(input) { if (claim && JSON.stringify(claim) !== JSON.stringify(input)) throw new Error('claim differs'); claim = input; return { claimDigest: 'sha256:' + 'e'.repeat(64) }; } },
    OPERATIONS_CONTROL: { async pause() { if (!ops.maintenance) ops = { ...ops, maintenance: true, epoch: ops.epoch + 1 }; return { ...ops }; }, async status() { return { ...ops }; },
      async acquireRestore({ id, expectedRevision, expectedDigest }) { if (!ops.maintenance || ops.outstanding || expectedRevision !== authority.revision || expectedDigest !== authority.digest) throw new Error('ops unavailable');
        const next = { id, epoch: ops.epoch, revision: authority.revision, digest: authority.digest, anchorId: authority.anchorId }; if (opsLease && JSON.stringify(opsLease) !== JSON.stringify(next)) throw new Error('ops lease differs'); opsLease = next; return { ...next }; },
      async assertRestore({ id, epoch }) { if (!ops.maintenance || ops.outstanding || !opsLease || opsLease.id !== id || opsLease.epoch !== epoch) throw new Error('ops lease unavailable'); return { ...opsLease }; } },
    OPERATIONS_AUTHORITY: { async current() { return { ...authority }; } },
    SCHEDULER: { async observeRestoreIdentity(){return 'a'.repeat(64);}, async currentBookmark() { return String(mark).padStart(4, '0'); }, async applyRestore({ id }) {
      calls++; await state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}); mark++; await state.recordRestoreBaseline({ id, bookmark: String(mark).padStart(4, '0') });
      pitrCalls++; mark++; await state.recordRestoreUndo({ id, bookmark: String(mark).padStart(4, '0') }); mark++; throw new Error('scheduled abort');
    }, async verifyRestore({ id }) { await state.authorizeRestoreVerification({ id }); await state.recordRestoreVerified({ id, bookmark: String(mark).padStart(4, '0') }); } } };
  const state = new (real ? rawExports.RestoreCoordinator : SyntheticVerifiedCoordinator)({ storage }, env);
  return { db, storage, env, state, evidence,loseSchedule:()=>{lostSchedule=true;},loseBaseline:()=>{lostBaseline=true;},loseUndo:()=>{lostUndo=true;},loseArm:()=>{lostArm=true;},loseConsume:()=>{lostConsume=true;},calls: () => calls, pitrCalls: () => pitrCalls, gate: () => gate, setGate: value => { gate = value; }, lease: () => lease,
    setOps: value => { ops = value; }, setAuthority: value => { authority = value; }, claim: () => claim };
}

test('real coordinator refuses preparation before pausing either service',async()=>{
 const f=fixture({real:true});let gatePauses=0,opsPauses=0;
 f.env.GATE_ADMIN.pause=async()=>{gatePauses++;throw Error('unexpected gate pause');};
 f.env.OPERATIONS_CONTROL.pause=async()=>{opsPauses++;throw Error('unexpected Operations pause');};
 try {
  await assert.rejects(f.state.prepare({id,target,bookmark:'0001'}),/independent restore verifier unavailable/);
  assert.equal(gatePauses,0);assert.equal(opsPauses,0);assert.equal(f.state.status({id}),null);
  assert.equal(f.calls(),0);assert.equal(f.gate().paused,false);
  const legacy={id,rootId:id,target,selected:'0001',phase:'preparing',before:null,gateGeneration:null,gateEpoch:null,operationsEpoch:null,operationsRevision:null,operationsDigest:null,operationsAnchorId:null,baseline:null,undo:null,restored:null,undoOf:null,release:null};
  f.db.prepare('INSERT INTO v2_restore_ops VALUES (?,?)').run(id,JSON.stringify(legacy));
  f.db.prepare('INSERT INTO v2_restore_active VALUES (1,?)').run(id);
  await assert.rejects(f.state.prepare({id,target,bookmark:'0001'}),/independent restore verifier unavailable/);
  assert.equal(gatePauses,0);assert.equal(opsPauses,0);assert.equal(f.state.status({id}).phase,'preparing');
 } finally {f.db.close();}
});

test('legacy captured preparation cannot acquire new restore leases',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});
  const row=JSON.parse(f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record);
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(JSON.stringify({...row,phase:'captured'}),id);
  let opsAcquires=0,gateAcquires=0;
  f.env.OPERATIONS_CONTROL.acquireRestore=async()=>{opsAcquires++;throw Error('unexpected Operations lease');};
  f.env.GATE_RESTORE.acquire=async()=>{gateAcquires++;throw Error('unexpected gate lease');};
  const state=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(state.prepare({id,target,bookmark:'0001'}),/independent restore verifier unavailable/);
  assert.equal(opsAcquires,0);assert.equal(gateAcquires,0);assert.equal(state.status({id}).phase,'captured');
 }finally{f.db.close();}
});

test('real coordinator refuses old ready and delayed PITR dispatch',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});
  const state=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(state.dispatch({id}),/independent restore verifier unavailable/);
  assert.equal(f.calls(),0);assert.equal(state.status({id}).phase,'ready');
  const row=JSON.parse(f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record);
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(JSON.stringify({...row,phase:'dispatching'}),id);
  await assert.rejects(state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}),/independent restore verifier unavailable/);
  assert.equal(state.status({id}).phase,'dispatching');assert.equal(f.calls(),0);assert.equal(f.lease().state,'held');
  await assert.rejects(state.recordRestoreVerified({id,bookmark:'0013'}),/independent restore verification receipt required/);
 } finally {f.db.close();}
});

test('pre-upgrade verified and release-frozen rows cannot authorize undo or evidence',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.dispatch({id});
  const state=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  const row=JSON.parse(f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record);
  const verified={...row,phase:'verified',restored:'0013'};
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(JSON.stringify(verified),id);
  let status=state.status({id});assert.equal(status.phase,'verified');assert.equal(status.verificationTrusted,false);assert.equal(status.undoAvailable,false);
  await assert.rejects(state.prepareUndo({id:undoId,undoOf:id}),/independent restore verification receipt required/);
  await assert.rejects(state.verify({id}),/independent restore verification receipt required/);
  await assert.rejects(state.authorizeRestoreVerification({id}),/independent restore verification receipt required/);
  const pendingUndo={...verified,id:undoId,selected:verified.undo,before:'0015',phase:'ready',baseline:null,undo:null,restored:null,undoOf:id,release:null};
  f.db.prepare('INSERT INTO v2_restore_ops VALUES (?,?)').run(undoId,JSON.stringify(pendingUndo));
  f.db.prepare('UPDATE v2_restore_active SET operation_id=? WHERE id=1').run(undoId);
  await assert.rejects(state.dispatch({id:undoId}),/independent restore verifier unavailable/);
  f.db.prepare('UPDATE v2_restore_active SET operation_id=? WHERE id=1').run(id);
  const release={rootId:id,claimId:'33333333-3333-4333-8333-333333333333',operationId:id,target,generation:verified.gateGeneration,epoch:verified.gateEpoch,restored:verified.restored,undo:verified.undo,operationsEpoch:verified.operationsEpoch,operationsRevision:verified.operationsRevision,operationsDigest:verified.operationsDigest,anchorId:verified.operationsAnchorId};
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(JSON.stringify({...verified,phase:'release_frozen',release}),id);
  status=state.status({id});assert.equal(status.phase,'release_frozen');assert.equal(status.verificationTrusted,false);assert.equal(status.undoAvailable,false);
  await assert.rejects(state.frozenEvidence({id}),/independent restore verification receipt required/);
  assert.equal(f.calls(),1);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('legacy undo evidence remains preserved and cannot advance the real coordinator',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.dispatch({id});await f.state.verify({id});
  await f.state.prepareUndo({id:undoId,undoOf:id});f.loseUndo();
  await assert.rejects(f.state.dispatch({id:undoId}),/outcome unknown/);
  assert.equal(f.state.status({id:undoId}).phase,'baseline_recorded');
  const state=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(state.reconcileRestoreUndo({id:undoId}),/restore undo reconciliation unavailable/);
  assert.equal(state.status({id:undoId}).phase,'baseline_recorded');
  assert.ok(f.evidence.has(`v2-pitr-evidence/${undoId}/undo.json`));
  await assert.rejects(state.recordRestoreVerified({id:undoId,bookmark:'0020'}),/independent restore verification receipt required/);
  assert.equal(f.calls(),2);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('coordinator rejects a different Scheduler object before verification',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.dispatch({id});
  let calls=0,observations=0;f.env.SCHEDULER.observeRestoreIdentity=async()=>{observations++;return 'b'.repeat(64);};
  f.env.SCHEDULER.verifyRestore=async()=>{calls++;};
  f.env.EXPECTED_SCHEDULER_OBJECT_ID='';
  await assert.rejects(f.state.verify({id}),/expected Scheduler identity unavailable/);
  assert.equal(observations,0);f.env.EXPECTED_SCHEDULER_OBJECT_ID='a'.repeat(64);
  await assert.rejects(f.state.verify({id}),/Scheduler identity differs/);
  assert.equal(calls,0);assert.equal(f.state.status({id}).phase,'undo_recorded');assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('synthetic verifier exercises exact undo while retaining the gate lease', async () => {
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
    assert.deepEqual(f.state.status({ id }), { id, phase: 'verified', verificationTrusted:true, undoAvailable: true, maintenanceRequired: true, restoreAuthorized: false, activationAuthorized: false });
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
      f.env.SCHEDULER.applyRestore = async ({ id }) => { if (claim) await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}); throw new Error('timeout'); };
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
      await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});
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
   await assert.rejects(restarted.dispatch({id}),/replay session unavailable/);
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
   const permit=await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});assert.equal(permit.bookmark,'0001');
   throw Error('lost scheduling response');
  };
  await assert.rejects(f.state.dispatch({id}),/outcome unknown/);
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(dispatching,id);
  const stale=new RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(stale.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}),/PITR evidence unavailable/);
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
     f.loseConsume();await assert.rejects(f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}),/PITR evidence unavailable/);
     await assert.rejects(f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}),/PITR evidence unavailable/);
    } else {
     const results=await Promise.allSettled([f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}),f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)})]);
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
  await assert.rejects(stale.prepareUndo({id:loser,undoOf:id}),/replay session unavailable/);
  assert.equal(f.calls(),count);assert.equal(f.lease().state,'held');
 } finally {f.db.close();}
});

test('lost Scheduler acknowledgement after independently recorded undo never reschedules PITR', async () => {
  const f = fixture();
  try {
    await f.state.prepare({ id, target, bookmark: '0001' });
    let calls = 0;
    f.env.SCHEDULER.applyRestore = async ({ id }) => {
      calls++; await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}); await f.state.recordRestoreBaseline({ id, bookmark: '0011' });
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

test('synthetic verifier exercises private release freeze and denies further undo', async () => {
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

test('synthetic verifier races undo atomically against private release freeze', async () => {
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
    await assert.rejects(freezing, /restore state changed|replay session unavailable/);
    assert.equal(f.state.status({ id: undoId }).phase, 'ready');
    assert.equal(f.claim(), null);
    assert.equal(f.lease().state, 'held');
  } finally { f.db.close(); }
});

test('restore coordinator has no raw Scheduler namespace binding',async()=>{
 const source=await readFile(new URL('../services/v2-restore/cloudflare.config.ts',import.meta.url),'utf8');
 assert.match(source,/EXPECTED_SCHEDULER_OBJECT_ID: bindings\.text\(''\)/);
 assert.doesNotMatch(source,/SCHEDULER_IDENTITY|RotationSchedulerV2|SCHEDULER_V2/);
});

test('restore callbacks retain the validated bookmarks across delayed fence checks',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});
  let initial, undo;
  f.env.SCHEDULER.applyRestore=async({id})=>{
   await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});
   const status=f.env.GATE_ADMIN.status;
   initial={id,bookmark:'0011'};
   f.env.GATE_ADMIN.status=async()=>{initial.bookmark='0012';return status();};
   await f.state.recordRestoreBaseline(initial);
   f.env.GATE_ADMIN.status=status;
   undo={id,bookmark:'0012'};
   f.env.GATE_ADMIN.status=async()=>{undo.bookmark='0014';return status();};
   await f.state.recordRestoreUndo(undo);
   f.env.GATE_ADMIN.status=status;
  };
  await f.state.dispatch({id});
  const saved=JSON.parse(f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record);
  assert.equal(initial.bookmark,'0012');assert.equal(undo.bookmark,'0014');
  assert.equal(saved.baseline,'0011');assert.equal(saved.undo,'0012');
  const undoRecord=JSON.parse(f.evidence.get(`v2-pitr-evidence/${id}/undo.json`));
  assert.equal(undoRecord[9],'0011');assert.equal(undoRecord[10],'0012');
 }finally{f.db.close();}
});

test('exact undo snapshots its operation ID before awaiting the held fence',async()=>{
 const f=fixture();const other='44444444-4444-4444-8444-444444444444';
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.dispatch({id});await f.state.verify({id});
  const request={id:undoId,undoOf:id},status=f.env.GATE_ADMIN.status;
  f.env.GATE_ADMIN.status=async()=>{request.id=other;return status();};
  await f.state.prepareUndo(request);
  assert.equal(request.id,other);assert.equal(f.state.status({id:undoId}).phase,'ready');
  assert.equal(f.state.status({id:other}),null);
  const record=JSON.parse(f.evidence.get(`v2-pitr-evidence/${id}/successor.json`));
  assert.equal(record[2][3],undoId);
 }finally{f.db.close();}
});


test('lost baseline acknowledgement reconciles authenticated evidence without rescheduling PITR',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});f.loseBaseline();
  await assert.rejects(f.state.dispatch({id}),/outcome unknown/);
  assert.equal(f.calls(),1);assert.equal(f.state.status({id}).phase,'claimed');
  const real=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  await real.reconcileRestoreBaseline({id});
  assert.equal(real.status({id}).phase,'baseline_recorded');
  assert.equal(JSON.parse(f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record).baseline,'0011');
  await assert.rejects(real.reconcileRestoreBaseline({id}),/baseline reconciliation unavailable/);
  await assert.rejects(real.reconcileRestoreUndo({id}),/restore undo reconciliation unavailable/);
  await assert.rejects(real.dispatch({id}),/dispatch unavailable/);
  assert.equal(f.calls(),1);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('baseline reconciliation rejects altered evidence and leaves the dispatch claimed',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});f.loseBaseline();
  await assert.rejects(f.state.dispatch({id}),/outcome unknown/);
  const key=`v2-pitr-evidence/${id}/dispatch.json`, data=JSON.parse(f.evidence.get(key));
  data[9]='0012';f.evidence.set(key,JSON.stringify(data));
  const real=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(real.reconcileRestoreBaseline({id}),/PITR evidence unavailable/);
  assert.equal(real.status({id}).phase,'claimed');assert.equal(f.calls(),1);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('baseline reconciliation racing an in-flight callback never reissues PITR',async()=>{
 const f=fixture();let release,ready;
 const started=new Promise(resolve=>{ready=resolve;});const held=new Promise(resolve=>{release=resolve;});
 try {
  await f.state.prepare({id,target,bookmark:'0001'});
  const put=f.env.PITR_EVIDENCE.put.bind(f.env.PITR_EVIDENCE);
  f.env.PITR_EVIDENCE.put=async(key,body,opts)=>{
   const result=await put(key,body,opts);
   if(key.endsWith('/dispatch.json')) {ready();await held;}
   return result;
  };
  const original=f.state.dispatch({id});await started;
  const real=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  await real.reconcileRestoreBaseline({id});
  release();await assert.rejects(original,/outcome unknown/);
  assert.equal(real.status({id}).phase,'baseline_recorded');
  await assert.rejects(real.reconcileRestoreUndo({id}),/restore undo reconciliation unavailable/);
  await assert.rejects(real.dispatch({id}),/dispatch unavailable/);
  assert.equal(f.calls(),1);assert.equal(f.pitrCalls(),0);assert.equal(f.lease().state,'held');
 }finally{release?.();f.db.close();}
});

test('replay-only coordinator capture binds exact held lease and independent journal',async()=>{
 const f=fixture();
 try {
  f.env.VERIFIER_PUBLIC_KEY=Buffer.alloc(64,9).toString('base64');
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.dispatch({id});
  const real=new rawExports.RestoreCoordinator({storage:f.storage},f.env),capture=await real.replayCapture({id});
  assert.equal(capture.operationId,id);assert.equal(capture.baseline,'0011');assert.equal(capture.undo,'0012');assert.equal(capture.activationAuthorized,false);
  await real.assertReplayCapture({id,capture});
  await assert.rejects(real.assertReplayCapture({id,capture:{...capture,gateEpoch:capture.gateEpoch+1}}),/capture changed/);
  const prior=f.gate();f.setGate({...prior,epoch:prior.epoch+1});await assert.rejects(real.replayCapture({id}),/fence changed/);f.setGate(prior);
  const key=`v2-pitr-evidence/${id}/undo.json`,body=f.evidence.get(key);f.evidence.set(key,'tampered');await assert.rejects(real.replayCapture({id}),/PITR evidence unavailable/);f.evidence.set(key,body);
  assert.equal(real.status({id}).phase,'undo_recorded');assert.equal(real.status({id}).activationAuthorized,false);
 }finally{f.db.close();}
});

test('staged PITR arm, marker baseline and scheduling consume distinct durable transitions',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});assert.deepEqual(await f.state.stageDispatch({id}),{armed:true,restoreAuthorized:false,activationAuthorized:false});
  assert.equal(f.calls(),0);assert.equal(f.state.status({id}).phase,'dispatching');
  assert.deepEqual(await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)}),{bookmark:'0001'});await f.state.recordRestoreBaseline({id,bookmark:'0011'});
  assert.deepEqual(await f.state.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)}),{bookmark:'0001',baseline:'0011'});assert.equal(f.state.status({id}).phase,'scheduling');
  await assert.rejects(f.state.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)}),/unavailable/);await f.state.recordScheduledUndo({id,bookmark:'0012'});
  assert.equal(f.state.status({id}).phase,'undo_recorded');assert.equal(f.calls(),0);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('a rolled-back coordinator cannot reissue the one-shot scheduling permit',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.stageDispatch({id});await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});await f.state.recordRestoreBaseline({id,bookmark:'0011'});
  const baseline=f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record;await f.state.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)});
  f.db.prepare('UPDATE v2_restore_ops SET record=? WHERE id=?').run(baseline,id);
  await assert.rejects(f.state.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)}),/PITR evidence unavailable/);assert.equal(f.calls(),0);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('lost scheduling acknowledgement cannot authorize a retry or infer a stopped call',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.stageDispatch({id});await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});await f.state.recordRestoreBaseline({id,bookmark:'0011'});
  f.loseSchedule();await assert.rejects(f.state.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)}),/PITR evidence unavailable/);
  assert.equal(f.state.status({id}).phase,'baseline_recorded');
  await assert.rejects(f.state.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)}),/PITR evidence unavailable/);
  await assert.rejects(f.state.reconcileRestoreUndo({id}),/PITR evidence unavailable/);
  assert.equal(f.calls(),0);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('real coordinator and legacy dispatch remain closed when staged activation is unavailable',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});const real=new rawExports.RestoreCoordinator({storage:f.storage},f.env);
  await assert.rejects(real.stageDispatch({id}),/independent restore verifier unavailable/);
  await assert.rejects(real.dispatch({id}),/independent restore verifier unavailable/);
  assert.equal(real.status({id}).phase,'ready');assert.equal(f.calls(),0);
 }finally{f.db.close();}
});

test('staged scheduled undo acknowledgement is reconciled only from the exact scheduling journal',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.stageDispatch({id});await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});await f.state.recordRestoreBaseline({id,bookmark:'0011'});await f.state.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)});
  f.loseUndo();await assert.rejects(f.state.recordScheduledUndo({id,bookmark:'0012'}),/PITR evidence unavailable/);assert.equal(f.state.status({id}).phase,'scheduling');
  const scheduleKey=`v2-pitr-evidence/${id}/scheduling.json`,saved=f.evidence.get(scheduleKey);f.evidence.delete(scheduleKey);
  await assert.rejects(f.state.reconcileRestoreUndo({id}),/PITR evidence unavailable/);assert.equal(f.state.status({id}).phase,'scheduling');f.evidence.set(scheduleKey,saved);
  const restarted=new rawExports.RestoreCoordinator({storage:f.storage},f.env);await restarted.reconcileRestoreUndo({id});
  assert.equal(restarted.status({id}).phase,'undo_recorded');await assert.rejects(restarted.consumeScheduling({id,schedulerObjectId:'a'.repeat(64)}),/unavailable/);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('pre-schedule legacy undo callbacks and old undo records cannot advance staged PITR',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.stageDispatch({id});await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});await f.state.recordRestoreBaseline({id,bookmark:'0011'});
  const real=new rawExports.RestoreCoordinator({storage:f.storage},f.env),control=new rawExports.SchedulerRestoreControl({}, {RESTORE:{getByName(){return real;}}});
  await assert.rejects(control.recordRestoreUndo({id,bookmark:'0012'}),/legacy restore undo unavailable/);
  assert.equal(f.evidence.has(`v2-pitr-evidence/${id}/undo.json`),false);
  const {PitrEvidenceJournal}=await import(evidenceUrl),j=new PitrEvidenceJournal(f.env.PITR_EVIDENCE,f.env.PITR_EVIDENCE_KEY);
  const state=JSON.parse(f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record);
  const capture={rootId:state.rootId,operationId:state.id,target:state.target,gateGeneration:state.gateGeneration,gateEpoch:state.gateEpoch,selected:state.selected,before:state.before,operationsEpoch:state.operationsEpoch,operationsRevision:state.operationsRevision,operationsDigest:state.operationsDigest,operationsAnchorId:state.operationsAnchorId};
  await j.recordUndo(capture,'0011','0012'); // Authenticated legacy-shaped record, with no scheduling permit or PITR call.
  await assert.rejects(real.reconcileRestoreUndo({id}),/restore undo reconciliation unavailable/);
  assert.equal(real.status({id}).phase,'baseline_recorded');assert.equal(f.calls(),0);assert.equal(f.pitrCalls(),0);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('a retained legacy undo record cannot reconcile a staged baseline without scheduling',async()=>{
 const f=fixture();
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.stageDispatch({id});await f.state.consumeRestore({id,schedulerObjectId:'a'.repeat(64)});await f.state.recordRestoreBaseline({id,bookmark:'0011'});
  const real=new rawExports.RestoreCoordinator({storage:f.storage},f.env),{PitrEvidenceJournal}=await import(evidenceUrl),j=new PitrEvidenceJournal(f.env.PITR_EVIDENCE,f.env.PITR_EVIDENCE_KEY),state=JSON.parse(f.db.prepare('SELECT record FROM v2_restore_ops WHERE id=?').get(id).record);
  const capture={rootId:state.rootId,operationId:state.id,target:state.target,gateGeneration:state.gateGeneration,gateEpoch:state.gateEpoch,selected:state.selected,before:state.before,operationsEpoch:state.operationsEpoch,operationsRevision:state.operationsRevision,operationsDigest:state.operationsDigest,operationsAnchorId:state.operationsAnchorId};
  await j.recordUndo(capture,'0011','0012');await assert.rejects(real.reconcileRestoreUndo({id}),/restore undo reconciliation unavailable/);
  assert.equal(real.status({id}).phase,'baseline_recorded');assert.equal(f.pitrCalls(),0);assert.equal(f.lease().state,'held');
 }finally{f.db.close();}
});

test('staged permits bind the actual Scheduler identity and reject pin changes',async()=>{
 const f=fixture();const good='a'.repeat(64),wrong='b'.repeat(64);
 try {
  await f.state.prepare({id,target,bookmark:'0001'});await f.state.stageDispatch({id});
  await assert.rejects(f.state.consumeRestore({id,schedulerObjectId:wrong}),/scheduler identity differs/);
  assert.equal(f.state.status({id}).phase,'dispatching');assert.equal(f.evidence.has(`v2-pitr-evidence/${id}/consumed.json`),false);
  await f.state.consumeRestore({id,schedulerObjectId:good});await f.state.recordRestoreBaseline({id,bookmark:'0011'});
  f.env.EXPECTED_SCHEDULER_OBJECT_ID=wrong;
  await assert.rejects(f.state.consumeScheduling({id,schedulerObjectId:good}),/scheduler identity differs/);
  await assert.rejects(f.state.consumeScheduling({id,schedulerObjectId:wrong}),/scheduler identity changed/);
  assert.equal(f.state.status({id}).phase,'baseline_recorded');assert.equal(f.evidence.has(`v2-pitr-evidence/${id}/scheduling.json`),false);assert.equal(f.pitrCalls(),0);
  f.env.EXPECTED_SCHEDULER_OBJECT_ID=good;
  const status=f.env.GATE_ADMIN.status;let change=true;
  f.env.GATE_ADMIN.status=async()=>{const result=await status();if(change){change=false;f.env.EXPECTED_SCHEDULER_OBJECT_ID=wrong;}return result;};
  await assert.rejects(f.state.consumeScheduling({id,schedulerObjectId:good}),/scheduler identity differs/);
  assert.equal(f.state.status({id}).phase,'baseline_recorded');assert.equal(f.evidence.has(`v2-pitr-evidence/${id}/scheduling.json`),false);assert.equal(f.pitrCalls(),0);
 }finally{f.db.close();}
});
