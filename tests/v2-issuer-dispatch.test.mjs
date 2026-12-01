import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
globalThis.DispatchTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const raw = (await readFile(new URL('../services/v2-issuer-dispatch/src/index.ts', import.meta.url), 'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.DispatchTestBase, WorkerEntrypoint = globalThis.DispatchTestBase;');
const js = ts.transpileModule(raw, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { Dispatch, V2IssuerDispatch } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const jobId = '11111111-1111-4111-8111-111111111111';
const restoreId = '22222222-2222-4222-8222-222222222222';
const input = { jobId, path: 'test', version: 1, accountId: 'account', serviceTokenId: 'token', probeUrl: 'https://example.com', previousExpiresAt: 1, refreshSeconds: 60 };
const result = { itemId: 'item', digest: 'hmac-sha256:v2:' + 'a'.repeat(64) };
function fixture() {
  let state, held, tombstone, failBegin = false, providerCalls = 0, finishCalls = 0, schedulerCurrent = true, lostFinish = false, lostProvider = false, lostCancel = false, loseLedger = false, loseCompleted = false, maintenance = false, ledgerReconciles = 0;
  const storage = { async get() { return structuredClone(state); }, async put(_key, value) { state = structuredClone(value); }, async transaction(fn) { let written; const out=await fn({async get(){return structuredClone(state);},async put(_k,value){written=structuredClone(value);}});if(written)state=written;return out;} };
  const env = {
    DISPATCH_ENABLED: 'true',
    OPERATIONS_RESTORE: { async pause() { maintenance = true; return { maintenance:true, epoch:2, outstanding:1 }; }, async status() { return { maintenance, epoch:2, outstanding:1, restoreLease:null }; } },
    ISSUER_LEDGER: { async reconcile({admission,expectedRevision,step}) { assert.deepEqual(admission,held); assert.equal(expectedRevision,step==='complete'?4:1); ledgerReconciles++; } },
    ADMISSIONS: { async runningEpoch(){return {epoch:1};},async fencedAbsent(){throw Error('legacy fixture uses tombstones');}, async begin(a) { if (tombstone) throw Error('cancelled'); if (failBegin) throw Error('begin response unknown'); if (held) throw Error('duplicate'); held = { id:a.id,kind:a.kind,capability:a.capability,epoch:1 }; return held; },
      async reconcile(a) { return this.lookup(a); },
      async lookup(a) { if (held) return { state: 'active', epoch: held.epoch }; if (tombstone) { if (tombstone.capability !== a.capability) throw Error('false capability'); return { state: 'cancelled', epoch: 2 }; } return { state: 'absent' }; },
      async cancelUnderRestore(a) { if (a.restoreId !== restoreId || a.restoreEpoch !== 2 || held) throw Error('lease unavailable'); if (tombstone && tombstone.capability !== a.capability) throw Error('false capability'); tombstone = a; if (lostCancel) throw Error('cancel response unknown'); return { state: 'cancelled', epoch: 2 }; },
      async assertEpoch(a) { if (!held || held.id !== a.id || held.kind !== a.kind || held.epoch !== a.epoch || held.capability !== a.capability) throw Error('false capability'); },
      async finish(a) { if (!held || held.id !== a.id || held.kind !== a.kind || held.epoch !== a.epoch || held.capability !== a.capability) throw Error('false capability'); finishCalls++; if (lostFinish) throw Error('finish response lost'); } },
    SCHEDULER_PROOF: { async assertIssuance({ admission: a, issuance }) { await env.ADMISSIONS.assertEpoch(a); if (JSON.stringify(issuance) !== JSON.stringify(input)) throw Error('job or reservation differs'); if (!schedulerCurrent) throw Error('scheduler authority diverged'); } },
    GUARDED_ISSUER: { async issue(request) { assert.deepEqual(request.admission, held); assert.deepEqual(request.issuance, input); providerCalls++; if (lostProvider) throw Error('provider outcome unknown'); const d = new Dispatch({ storage }, env); if (loseLedger) { await d.prepareLedgerIntent({ admission: held, step:'capacity', revision:1, intentDigest:'sha256:'+'f'.repeat(64) }); throw Error('ledger response unknown'); } for (const [step,revision] of [['capacity',1],['claim',2],['receipt',3],['complete',4]]) { if(step==='receipt'){const r={admission:held,path:input.path,jobId,version:input.version,digest:result.digest};await d.prepareReceiptIntent(r);await d.acknowledgeReceiptIntent(r);} await d.prepareLedgerIntent({ admission: held, step, revision, intentDigest:'sha256:'+'f'.repeat(64) }); await d.acknowledgeLedgerIntent({ admission: held, step, revision, intentDigest:'sha256:'+'f'.repeat(64) }); } if(loseCompleted)throw Error('gate completion response lost'); return result; } },
    ISSUER_RECONCILE_PROOF:{async assertReconcile(a){if(!maintenance || !held || a.id!==held.id || a.kind!==held.kind || a.epoch!==held.epoch || a.capability!==held.capability)throw Error('reconcile fenced');}},
    GATE_COMPLETION_RECOVERY:{async reconcile({issuance,admission}){if(JSON.stringify(issuance)!==JSON.stringify(input) || !held || admission.id!==held.id || admission.kind!==held.kind || admission.epoch!==held.epoch || admission.capability!==held.capability)throw Error('completion differs');return {...result,receiptDigest:result.digest,quiescenceProven:false,promotionAuthorized:false};}},
    VAULT_RECEIPT_RECOVERY:{async inspectIssuerReceiptRecovery(){return {outcome:'committed',revision:1};}},
  };
  return { env, storage, newDispatch: () => new Dispatch({ storage }, env), state: () => state, calls: () => ({ providerCalls, finishCalls }), stale: () => { schedulerCurrent = false; }, loseFinish: () => { lostFinish = true; }, restoreFinish: () => { lostFinish = false; }, loseProvider: () => { lostProvider = true; }, loseLedger: () => { loseLedger = true; }, loseCompleted: () => { loseCompleted = true; }, ledgerReconciles: () => ledgerReconciles, failBegin: () => { failBegin = true; }, loseCancel: value => { lostCancel = value; }, clearHeld: () => { held = undefined; } };
}
test('queued issuance after out-of-band scheduler restore is fenced before provider', async () => {
  const f = fixture(), d = f.newDispatch(); f.stale();
  await assert.rejects(d.issue(input), /authority diverged/);
  assert.equal(f.state().phase, 'admitted'); assert.equal(f.calls().providerCalls, 0);
  await assert.rejects(f.newDispatch().issue(input), /already recorded/);
  await assert.rejects(f.newDispatch().reconcile({ jobId }), /requires recovery/);
});
test('unknown provider outcome never retries after restart and leaves operations admission held', async () => {
  const f = fixture(); f.loseProvider(); await assert.rejects(f.newDispatch().issue(input), /outcome unknown/);
  assert.equal(f.state().phase, 'dispatching'); assert.deepEqual(f.calls(), { providerCalls: 1, finishCalls: 0 });
  await assert.rejects(f.newDispatch().issue(input), /already recorded/);
  await assert.rejects(f.newDispatch().reconcile({ jobId }), /requires recovery/);
  assert.deepEqual(f.calls(), { providerCalls: 1, finishCalls: 0 });
});
test('known result reconciles lost finish without repeating provider', async () => {
  const f = fixture(); f.loseFinish(); await assert.rejects(f.newDispatch().issue(input), /response lost/);
  assert.equal(f.state().phase, 'result'); f.restoreFinish();
  assert.deepEqual(await f.newDispatch().reconcile({ jobId }), result);
  assert.deepEqual(await f.newDispatch().reconcile({ jobId }), result);
  assert.deepEqual(f.calls(), { providerCalls: 1, finishCalls: 2 });
  assert.equal(f.state().phase, 'finished');
});
test('forged completion capability cannot drain the outstanding operation', async () => {
  const f = fixture(); f.stale(); await assert.rejects(f.newDispatch().issue(input));
  const st = f.state();
  await assert.rejects(f.env.ADMISSIONS.finish({ id: st.id, kind: 'issuer-v2-dispatch', epoch: st.epoch, capability: 'cap:v1:' + '0'.repeat(64) }), /false capability/);
  assert.equal(f.calls().finishCalls, 0);
  assert.equal(V2IssuerDispatch.prototype.gate, undefined);
});

test('issuer dispatch defaults closed until explicitly enabled', async () => {
  const f = fixture(); f.env.DISPATCH_ENABLED = 'false';
  await assert.rejects(f.newDispatch().issue(input), /dispatch disabled/);
  assert.equal(f.state(), undefined); assert.equal(f.calls().providerCalls, 0);
});

test('only a restore-lease cancellation fences a delayed issuer begin after an absent lookup', async () => {
  const f = fixture(); f.failBegin();
  await assert.rejects(f.newDispatch().issue(input), /begin response unknown/);
  assert.equal(f.state().phase, 'beginning');
  await assert.rejects(f.newDispatch().cancelUndispatched({ jobId, restoreId, restoreEpoch: 3 }), /lease unavailable/);
  f.loseCancel(true);
  await assert.rejects(f.newDispatch().cancelUndispatched({ jobId, restoreId, restoreEpoch: 2 }), /response unknown/);
  f.loseCancel(false);
  assert.deepEqual(await f.newDispatch().cancelUndispatched({ jobId, restoreId, restoreEpoch: 2 }), { cancelled: true });
  assert.deepEqual(await f.newDispatch().cancelUndispatched({ jobId, restoreId, restoreEpoch: 2 }), { cancelled: true });
  const saved = f.state();
  await assert.rejects(f.env.ADMISSIONS.begin({ id: saved.id, kind: 'issuer-v2-dispatch', capability: saved.capability }), /cancelled/);
  assert.equal(f.state().phase, 'cancelled'); assert.equal(f.calls().providerCalls, 0);
});
test('an active admission or an uncertain dispatch is never cancelled or drained', async () => {
  const f = fixture(); f.loseProvider(); await assert.rejects(f.newDispatch().issue(input), /outcome unknown/);
  await assert.rejects(f.newDispatch().cancelUndispatched({ jobId, restoreId, restoreEpoch: 2 }), /requires recovery/);
  assert.equal(f.calls().finishCalls, 0); assert.equal(f.state().phase, 'dispatching');
  const g = fixture(); g.stale(); await assert.rejects(g.newDispatch().issue(input), /authority diverged/);
  await assert.rejects(g.newDispatch().cancelUndispatched({ jobId, restoreId, restoreEpoch: 2 }), /requires recovery/);
  assert.equal(g.calls().finishCalls, 0);
});

test('every provider issuance field is sent to the independent job and reservation proof', async () => {
  for (const [field, value] of Object.entries({ path: 'other', version: 2, accountId: 'other', serviceTokenId: 'other', probeUrl: 'https://other.example.com', previousExpiresAt: 2, refreshSeconds: 61 })) {
    const f = fixture();
    await assert.rejects(f.newDispatch().issue({ ...input, [field]: value }), /job or reservation differs/);
    assert.equal(f.calls().providerCalls, 0, field); assert.equal(f.calls().finishCalls, 0, field);
  }
});

test('maintenance reconciles only the exact durable pending ledger revision and never retries issuer', async () => {
  const f = fixture(); f.loseLedger(); await assert.rejects(f.newDispatch().issue(input), /ledger response unknown/);
  assert.deepEqual(f.state().ledgerIntent, { step:'capacity', revision:1, intentDigest:'sha256:'+'f'.repeat(64), state:'pending' });
  assert.deepEqual(await f.newDispatch().reconcileLedger({jobId}), {reconciled:true, requiresRecovery:true});
  assert.deepEqual(await f.newDispatch().reconcileLedger({jobId}), {reconciled:true, requiresRecovery:true});
  assert.equal(f.state().phase, 'dispatching'); assert.equal(f.state().ledgerIntent.state, 'reconciled');
  assert.equal(f.ledgerReconciles(), 2); assert.deepEqual(f.calls(), {providerCalls:1, finishCalls:0});
  await assert.rejects(f.newDispatch().issue(input), /already recorded/);
  await assert.rejects(f.newDispatch().reconcileUndispatched({jobId}), /requires recovery/);
});
test('ledger callbacks reject out-of-order steps and forged capabilities', async () => {
  const f = fixture(); f.loseLedger(); await assert.rejects(f.newDispatch().issue(input), /ledger response unknown/);
  const state = f.state(), good = { id:state.id, kind:'issuer-v2-dispatch', epoch:state.epoch, capability:state.capability };
  await assert.rejects(f.newDispatch().prepareLedgerIntent({admission:{...good, capability:'cap:v1:'+'0'.repeat(64)},step:'receipt',revision:2,intentDigest:'sha256:'+'f'.repeat(64)}), /false capability/);
  await assert.rejects(f.newDispatch().prepareLedgerIntent({admission:good,step:'receipt',revision:2,intentDigest:'sha256:'+'f'.repeat(64)}), /intent differs/);
  await assert.rejects(f.newDispatch().acknowledgeLedgerIntent({admission:good,step:'capacity',revision:2,intentDigest:'sha256:'+'f'.repeat(64)}), /intent differs/);
  await assert.rejects(f.newDispatch().acknowledgeLedgerIntent({admission:good,step:'capacity',revision:1,intentDigest:'sha256:'+'e'.repeat(64)}), /intent differs/);
});

test('failed exact ledger proof never releases or rewrites the pending intent', async () => {
  const f = fixture(); f.loseLedger(); await assert.rejects(f.newDispatch().issue(input), /ledger response unknown/);
  f.env.ISSUER_LEDGER.reconcile = async ({step,intentDigest}) => { assert.equal(step,'capacity'); assert.equal(intentDigest,'sha256:'+'f'.repeat(64)); throw Error('ledger proof differs'); };
  await assert.rejects(f.newDispatch().reconcileLedger({jobId}), /ledger proof differs/);
  assert.equal(f.state().ledgerIntent.state,'pending'); assert.equal(f.calls().finishCalls,0);
});

test('lost acknowledgement after intent commit remains independently reconcilable', async () => {
  const f=fixture(); f.loseLedger(); await assert.rejects(f.newDispatch().issue(input), /ledger response unknown/);
  const saved=f.state(), a={id:saved.id,kind:'issuer-v2-dispatch',epoch:saved.epoch,capability:saved.capability};
  await f.newDispatch().acknowledgeLedgerIntent({admission:a,step:'capacity',revision:1,intentDigest:saved.ledgerIntent.intentDigest});
  assert.equal(f.state().ledgerIntent.state,'acknowledged');
  assert.deepEqual(await f.newDispatch().reconcileLedger({jobId}),{reconciled:true,requiresRecovery:true});
  assert.equal(f.calls().finishCalls,0);
});

test('receipt intent survives dispatch restart and fences a never-delivered Vault RPC', async () => {
  const f=fixture(), digest='hmac-sha256:v2:'+'c'.repeat(64);let providerCalls=0,fenced=false,requests=0;
  f.env.GUARDED_ISSUER.issue=async ({admission})=>{
    providerCalls++;const d=f.newDispatch();
    for (const [step,revision] of [['capacity',1],['claim',2]]) {await d.prepareLedgerIntent({admission,step,revision,intentDigest:'sha256:'+'f'.repeat(64)});await d.acknowledgeLedgerIntent({admission,step,revision,intentDigest:'sha256:'+'f'.repeat(64)});}
    await d.prepareReceiptIntent({admission,path:input.path,jobId,version:input.version,digest});
    throw Error('Vault request was never delivered');
  };
  f.env.VAULT_RECEIPT_RECOVERY={async inspectIssuerReceiptRecovery(r){requests++;assert.equal(r.jobId,jobId);assert.equal(r.digest,digest);if(!fenced)throw Error('not recorded');return {outcome:'absent',revision:3};},async reconcileIssuerReceipt(){throw Error('not recorded');},async fenceAbsentIssuerReceipt(r){assert.equal(r.digest,digest);fenced=true;return {revision:3};}};
  await assert.rejects(f.newDispatch().issue(input),/never delivered/);
  assert.deepEqual(f.state().receiptIntent,{path:input.path,version:input.version,digest,state:'pending'});
  assert.equal(JSON.stringify(f.state()).includes('client_secret'),false);
  assert.deepEqual(await f.newDispatch().reconcileReceipt({jobId}),{outcome:'absent',requiresRecovery:true});
  assert.equal(f.state().receiptIntent.state,'absent');
  assert.equal(f.calls().finishCalls,0);assert.equal(providerCalls,1);assert.ok(requests>=2);
  assert.deepEqual(await f.newDispatch().reconcileReceipt({jobId}),{outcome:'absent',requiresRecovery:true});
  assert.equal(providerCalls,1);
});

test('receipt intent rejects a different job, target, capability or digest before Vault dispatch', async () => {
  const f=fixture(), digest='hmac-sha256:v2:'+'c'.repeat(64), other='22222222-2222-4222-8222-222222222222';
  f.env.GUARDED_ISSUER.issue=async ({admission})=>{
    const d=f.newDispatch();
    for (const [step,revision] of [['capacity',1],['claim',2]]) {await d.prepareLedgerIntent({admission,step,revision,intentDigest:'sha256:'+'f'.repeat(64)});await d.acknowledgeLedgerIntent({admission,step,revision,intentDigest:'sha256:'+'f'.repeat(64)});}
    const good={admission,path:input.path,jobId,version:input.version,digest};
    await assert.rejects(d.prepareReceiptIntent({...good,jobId:other}),/unavailable/);
    await assert.rejects(d.prepareReceiptIntent({...good,path:'other'}),/differs/);
    await assert.rejects(d.prepareReceiptIntent({...good,admission:{...admission,capability:'cap:v1:'+'b'.repeat(64)}}),/capability|differs/);
    await d.prepareReceiptIntent(good);
    await assert.rejects(d.acknowledgeReceiptIntent({...good,digest:'hmac-sha256:v2:'+'d'.repeat(64)}),/differs/);
    throw Error('stop after test');
  };
  await assert.rejects(f.newDispatch().issue(input),/stop after test/);
  assert.equal(f.state().receiptIntent.digest,digest);assert.equal(f.state().receiptIntent.state,'pending');
});

test('completion recovery records the exact result and retains the Operations admission',async()=>{
 const f=fixture();f.loseCompleted();await assert.rejects(f.newDispatch().issue(input),/completion response lost/);
 assert.equal(f.state().phase,'dispatching');assert.equal(f.state().ledgerIntent.step,'complete');
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/disabled/);f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/maintenance unavailable/);await f.env.OPERATIONS_RESTORE.pause();
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:{...input,path:'other'}}),/state unavailable/);
 const saved=structuredClone(f.state());const recovered=await f.newDispatch().reconcileCompleted({issuance:input});
 assert.deepEqual(recovered,{...result,quiescenceProven:false,promotionAuthorized:false});assert.equal(f.state().phase,'recovered');assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
 assert.deepEqual(await f.newDispatch().reconcileCompleted({issuance:input}),recovered);assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
 await assert.rejects(f.newDispatch().reconcile({jobId}),/requires recovery/);
 // Simulated local rollback never dispatches the provider: exact independent
 // gate, ledger and Vault observations must be repeated before restoring state.
 await f.storage.put('state',saved);assert.deepEqual(await f.newDispatch().reconcileCompleted({issuance:input}),recovered);assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
});

test('completion recovery rejects a mismatched receipt and lost admission before persisting result',async()=>{
 const f=fixture();f.loseCompleted();await assert.rejects(f.newDispatch().issue(input));f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';await f.env.OPERATIONS_RESTORE.pause();
 const saved=f.env.GATE_COMPLETION_RECOVERY.reconcile;f.env.GATE_COMPLETION_RECOVERY.reconcile=async()=>({...result,receiptDigest:'hmac-sha256:v2:'+'f'.repeat(64),quiescenceProven:false,promotionAuthorized:false});
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/result differs/);assert.equal(f.state().phase,'dispatching');f.env.GATE_COMPLETION_RECOVERY.reconcile=saved;
 f.env.VAULT_RECEIPT_RECOVERY.inspectIssuerReceiptRecovery=async()=>({outcome:'absent',revision:3});await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/receipt differs/);assert.equal(f.state().phase,'dispatching');
 f.env.VAULT_RECEIPT_RECOVERY.inspectIssuerReceiptRecovery=async()=>({outcome:'committed',revision:3});f.clearHeld();await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/reconcile fenced/);assert.equal(f.state().phase,'dispatching');assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
});

test('completion recovery never creates evidence for an unknown provider result',async()=>{
 const f=fixture();f.loseProvider();await assert.rejects(f.newDispatch().issue(input));await f.env.OPERATIONS_RESTORE.pause();f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';let called=0;f.env.GATE_COMPLETION_RECOVERY.reconcile=async()=>{called++;throw Error('must not call');};
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/state unavailable/);assert.equal(called,0);assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
});

test('lost recovered-state acknowledgement revalidates exact evidence without finishing or issuing',async()=>{
 const f=fixture();f.loseCompleted();await assert.rejects(f.newDispatch().issue(input));await f.env.OPERATIONS_RESTORE.pause();f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';
 const transaction=f.storage.transaction;let lose=true;f.storage.transaction=async(fn)=>{const out=await transaction(fn);if(lose){lose=false;throw Error('lost recovered state response');}return out;};
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/lost recovered state response/);assert.equal(f.state().phase,'recovered');
 assert.deepEqual(await f.newDispatch().reconcileCompleted({issuance:input}),{...result,quiescenceProven:false,promotionAuthorized:false});assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
});

test('completion recovery snapshots the issuance while remote checks are in flight',async()=>{
 const f=fixture();f.loseCompleted();await assert.rejects(f.newDispatch().issue(input));await f.env.OPERATIONS_RESTORE.pause();f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';let enter,release;
 const started=new Promise(r=>enter=r),wait=new Promise(r=>release=r),original=f.env.GATE_COMPLETION_RECOVERY.reconcile;f.env.GATE_COMPLETION_RECOVERY.reconcile=async args=>{enter();await wait;return original(args);};
 const request={issuance:{...input}},pending=f.newDispatch().reconcileCompleted(request);await started;request.issuance.path='changed';request.issuance.version=10;release();assert.deepEqual(await pending,{...result,quiescenceProven:false,promotionAuthorized:false});
});

test('completion recovery uses the exact persisted issuance bytes despite reordered caller keys',async()=>{
 const f=fixture();f.loseCompleted();await assert.rejects(f.newDispatch().issue(input),/completion response lost/);
 assert.equal(f.state().issuanceBytes,JSON.stringify(input));await f.env.OPERATIONS_RESTORE.pause();f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';
 const reordered=Object.fromEntries(Object.entries(input).reverse());assert.notEqual(JSON.stringify(reordered),JSON.stringify(input));
 assert.deepEqual(await f.newDispatch().reconcileCompleted({issuance:reordered}),{...result,quiescenceProven:false,promotionAuthorized:false});
 assert.equal(f.state().issuanceBytes,JSON.stringify(input));assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
});

test('legacy completion recovery requires the caller to supply the original signed byte order',async()=>{
 const f=fixture();f.loseCompleted();await assert.rejects(f.newDispatch().issue(input));const legacy=structuredClone(f.state());delete legacy.issuanceBytes;await f.storage.put('state',legacy);
 await f.env.OPERATIONS_RESTORE.pause();f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';const reordered=Object.fromEntries(Object.entries(input).reverse());
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:reordered}),/completion differs/);assert.equal(f.state().phase,'dispatching');
 assert.deepEqual(await f.newDispatch().reconcileCompleted({issuance:input}),{...result,quiescenceProven:false,promotionAuthorized:false});assert.equal(Object.hasOwn(f.state(),'issuanceBytes'),false);assert.deepEqual(f.calls(),{providerCalls:1,finishCalls:0});
});

test('unknown or corrupted issuance data cannot become a stored or recovered proof',async()=>{
 const f=fixture();await assert.rejects(f.newDispatch().issue({...input,unexpected:'secret'}),/invalid issuer job/);assert.equal(f.state(),undefined);assert.deepEqual(f.calls(),{providerCalls:0,finishCalls:0});
 f.loseCompleted();await assert.rejects(f.newDispatch().issue(input));await f.env.OPERATIONS_RESTORE.pause();f.env.DISPATCH_COMPLETION_RECOVERY_ENABLED='true';
 await assert.rejects(f.newDispatch().reconcileCompleted({issuance:{...input,unexpected:'secret'}}),/invalid issuer job/);await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input,unexpected:'secret'}),/recovery unavailable/);assert.equal(f.state().phase,'dispatching');
 const original=structuredClone(f.state());await f.storage.put('state',{...original,issuanceBytes:'{}'});await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}));assert.equal(f.calls().finishCalls,0);
 await f.storage.put('state',{...original,issuanceBytes:undefined});await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/original request unavailable/);
 const reordered=Object.fromEntries(Object.entries(input).reverse());await f.storage.put('state',{...original,issuanceBytes:JSON.stringify(reordered)});await assert.rejects(f.newDispatch().reconcileCompleted({issuance:input}),/completion differs/);assert.equal(f.calls().providerCalls,1);
});

test('a mutated proof argument cannot change the persisted or dispatched issuance bytes',async()=>{
 const f=fixture();f.env.SCHEDULER_PROOF.assertIssuance=async({issuance})=>{issuance.path='changed';issuance.version=50;};
 assert.deepEqual(await f.newDispatch().issue(input),result);assert.equal(f.state().issuanceBytes,JSON.stringify(input));assert.equal(f.calls().providerCalls,1);
});
