import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

// This fixture injects only a synthetic activation journal entry; production has
// no activation RPC. All admissions and named Worker entrypoints are real.
test('real Scheduler calls scoped Operations over Workers RPC', async () => {
  const opts = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
  const load = async file => ts.transpileModule(await readFile(new URL(file, import.meta.url), 'utf8'), opts).outputText;
  const main = (await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'", "'../../shared/v2-operations-control.js'");
  let scheduler = (await load('../services/rotation-v2/src/index.ts')).replace("'../../rotation/src/index'", "'../../rotation/src/index.js'")
    .replace("'../../shared/scheduler-history-receipt'", "'../../shared/scheduler-history-receipt.js'")
    .replace("'../../shared/scheduler-history-v2'", "'../../shared/scheduler-history-v2.js'").replace("\'../../shared/v2-replay-receipt\'","\'../../shared/v2-replay-receipt.js\'")
    .replace("'../../shared/scheduler-history-target'", "'../../shared/scheduler-history-target.js'")
    .replace("'../../shared/scheduler-index-proof'", "'../../shared/scheduler-index-proof.js'");
  scheduler = scheduler.replace("export default { fetch() { return new Response('Not Found', { status: 404 }); } };", `export default {async fetch(req,env) { try { const body=await req.json(); const stub=env.SCHEDULER_V2.getByName('scheduler'); const result=body.action==='reconcile' ? await stub.reconcileAdmission(body.restore) : body.action==='read' ? await stub.getSchedule(body.path) : await stub.configure(body.action==='configure'?body.config:body, 'rpc-configure'); return Response.json({result:result??null}); } catch(e) { return Response.json({error:String(e)},{status:409}); } } };`);
  const target = (await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'", "'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'", "'./scheduler-history-receipt.js'");
  const historyKey = Buffer.alloc(32, 11).toString('base64'), admissionKey = Buffer.alloc(32, 12).toString('base64');
  const targetNamespace = 'sha256:' + 'b'.repeat(64);
  const fakeHistory = `import {WorkerEntrypoint} from 'cloudflare:workers'; export class History extends WorkerEntrypoint { current(){return {revision:12,digest:'hmac-sha256:v2:'+ 'e'.repeat(64),anchorId:'anchor-one',restoreAuthorized:false};}} export default {fetch(){return new Response('test')}};`;
  // A separate service models a previously forwarded operation that can
  // finish after the Scheduler's local state has been reconstructed.
  const effect = `import {WorkerEntrypoint} from 'cloudflare:workers';let released=false,started=false,done=false;export class Effect extends WorkerEntrypoint{async hold(){started=true;for(let n=0;!released&&n<100;n++)await new Promise(r=>setTimeout(r,25));if(!released)throw Error('timed out');done=true;return {done};}status(){return {started,done};}release(){if(!started)throw Error('not started');released=true;return {released:true};}}export default {fetch(){return new Response(null,{status:404})}};`;
  // The shim only delays the reply after the real control has committed begin.
  const shim = `import {WorkerEntrypoint} from 'cloudflare:workers';let armed=false,started=false,released=false;export class Shim extends WorkerEntrypoint{arm(){armed=true;started=false;released=false;}status(){return {started};}release(){released=true;}async begin(x){const v=await this.env.REAL.begin(x);if(armed){armed=false;started=true;for(let n=0;!released&&n<100;n++)await new Promise(r=>setTimeout(r,25));if(!released)throw Error('timed out');}return v;}runningEpoch(){return this.env.REAL.runningEpoch();}fencedAbsent(x){return this.env.REAL.fencedAbsent(x);}lookup(x){return this.env.REAL.lookup(x);}reconcile(x){return this.env.REAL.reconcile(x);}cancel(x){return this.env.REAL.cancel(x);}cancelUnderRestore(x){return this.env.REAL.cancelUnderRestore(x);}finish(x){return this.env.REAL.finish(x);}assertEpoch(x){return this.env.REAL.assertEpoch(x);}}export default {fetch(){return new Response(null,{status:404})}};`;
  const client = `export default {async fetch(req,env){const {binding,method,input}=await req.json(); try{return Response.json({value:(await env[binding][method](input))??null});}catch(e){return Response.json({error:String(e)},{status:409});}}}`;
  const mf = new Miniflare(convertV4MiniflareOptions({ unsafeInspectDurableObjects:true, workers:[
    {name:'history',modules:true,script:fakeHistory,compatibilityDate:'2026-11-30'},
    {name:'effect',modules:true,script:effect,compatibilityDate:'2026-11-30'},
    {name:'shim',modules:true,script:shim,compatibilityDate:'2026-11-30',serviceBindings:{REAL:{name:'control',entrypoint:'V2SchedulerAdmissions'}}},
    {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}], durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
    {name:'scheduler', compatibilityDate:'2026-11-30', modules:[
      {type:'ESModule',path:'services/rotation-v2/src/index.js',contents:scheduler},{type:'ESModule',path:'services/shared/scheduler-index-proof.js',contents:await load('../services/shared/scheduler-index-proof.ts')},
      {type:'ESModule',path:'services/rotation/src/index.js',contents:await load('../services/rotation/src/index.ts')},
      {type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:(await load('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'")},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},
      {type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await load('../services/shared/scheduler-history-receipt.ts')},
      {type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target},
    ], durableObjects:{ SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true} },
      serviceBindings:{ V2_OPERATIONS:{name:'shim',entrypoint:'Shim'}, DELTA_AUTHORITY:{name:'history',entrypoint:'History'} }},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{EFFECT:{name:'effect',entrypoint:'Effect'},SHIM:{name:'shim',entrypoint:'Shim'},ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},ADMISSIONS:{name:'control',entrypoint:'V2SchedulerAdmissions'},ISSUER:{name:'control',entrypoint:'V2IssuerAdmissions'},PROOF:{name:'control',entrypoint:'V2SchedulerProof'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'}}}
  ]}));
  const call = async (binding,method,input) => {const worker=await mf.getWorker('client'); const res=await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input:method==='begin' && ['ADMISSIONS','ISSUER','VAULT','IA','VA'].includes(binding) ? {...input,expectedEpoch:input?.expectedEpoch??2} : input})}); return {status:res.status,body:await res.json()};};
  try {
    assert.equal((await call('ADMIN','bootstrap',{})).status,200);
    const cap='cap:v1:'+'a'.repeat(64), other='cap:v1:'+'b'.repeat(64);
    assert.equal((await call('ADMISSIONS','begin',{id:'one',kind:'scheduler-start',capability:cap})).status,409);
    const storage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'});
    const before=JSON.parse([...(await storage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state);
    const fields=['cygnus.v2-operations.control-event.v2','control-one',targetNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
    const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
    const body=JSON.stringify([...fields,digest]);
    await (await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/control-one/0000000000000001.json',body);
    await storage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    // Synthetic local activation is test-only; production has no activation RPC.
    const schedulerStorage = await mf.unsafeGetDurableObjectStorage('scheduler','RotationSchedulerV2',{name:'scheduler'});
    await schedulerStorage.exec('UPDATE history_revision SET revision=12 WHERE id=1');
    await schedulerStorage.exec('UPDATE v2_scheduler_control SET ready=1, acknowledged_revision=12, acknowledged_digest=? WHERE id=1', 'hmac-sha256:v2:'+'e'.repeat(64));
    await schedulerStorage.exec('INSERT INTO v2_scheduler_bootstrap VALUES (1, ?)', JSON.stringify({phase:'imported',evidence:{anchorId:'anchor-one'}}));
    const worker = await mf.getWorker('scheduler');
    const config = {path:'access/test', accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example.com',intervalSeconds:8000,graceSeconds:4000,refreshSeconds:600,consumers:[{role:'reader',subject:'consumer'}]};
    // A running issuer holds the exclusive gate while a Scheduler read tries
    // to start. Busy is never trusted as a rejection: the Scheduler must
    // journal a tombstone before removing its local begin intent.
    const issuerInput = {id:'issuer-held',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'9'.repeat(64)};
    const issuer = await call('ISSUER','begin',issuerInput); assert.equal(issuer.status,200,JSON.stringify(issuer.body));
    let blocked = await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'read',path:config.path})});
    assert.equal(blocked.status,409);
    assert.equal((await schedulerStorage.exec('SELECT * FROM v2_scheduler_admission')).length,0);
    assert.equal((await call('ISSUER','assertEpoch',issuer.body.value)).status,200);
    assert.equal((await call('ISSUER','finish',issuer.body.value)).status,200);
    // An out-of-band older Scheduler snapshot must fail before returning data.
    await schedulerStorage.exec('UPDATE history_revision SET revision=11 WHERE id=1');
    await schedulerStorage.exec('UPDATE v2_scheduler_control SET acknowledged_revision=11 WHERE id=1');
    blocked = await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'read',path:config.path})});
    assert.equal(blocked.status,409); assert.match((await blocked.json()).error,/authority diverged/);
    assert.equal((await schedulerStorage.exec('SELECT * FROM v2_scheduler_admission')).length,0);
    await schedulerStorage.exec('UPDATE history_revision SET revision=12 WHERE id=1');
    await schedulerStorage.exec('UPDATE v2_scheduler_control SET acknowledged_revision=12 WHERE id=1');
    const read = await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'read',path:config.path})});
    assert.equal(read.status,200);
    const control = JSON.parse([...(await storage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state);
    assert.equal(control.outstanding,0);
    assert.equal(control.totalAdmissions,4);
    // Real control commits begin while its reply is held. Simulate a restore
    // that removes the Scheduler's local intent before that reply arrives.
    assert.equal((await call('SHIM','arm',{})).status,200);
    const pendingMutation=worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'configure',config})});
    let shimState;for(let tries=0;tries<100;tries++){shimState=await call('SHIM','status',{});if(shimState.body.value.started)break;}
    assert.equal(shimState.body.value.started,true);
    const pendingRow=(await schedulerStorage.exec('SELECT id,kind,capability,epoch,phase FROM v2_scheduler_admission'))[0];assert.equal(pendingRow.phase,'beginning');
    await schedulerStorage.exec('DELETE FROM v2_scheduler_admission WHERE singleton=1');
    assert.equal((await call('SHIM','release',{})).status,200);
    const lateResponse=await pendingMutation;assert.equal(lateResponse.status,409);assert.match((await lateResponse.json()).error,/beginning intent changed/);
    assert.equal((await schedulerStorage.exec('SELECT count(*) AS n FROM schedules'))[0].n,0);
    assert.equal((await call('RESTORE','status',{})).body.value.outstanding,1);
    // Test-only resolution: no downstream mutation was dispatched in this fixture.
    assert.equal((await call('ADMISSIONS','finish',{id:pendingRow.id,kind:pendingRow.kind,capability:pendingRow.capability,epoch:pendingRow.epoch})).status,200);
    // A restored local beginning intent can point at an already-completed
    // admission, but completion alone cannot prove an old invocation stopped.
    const completed = {id:'restored-completed',kind:'scheduler-configure',capability:'cap:v1:'+'c'.repeat(64)};
    const acquired = await call('ADMISSIONS','begin',completed); assert.equal(acquired.status,200);
    assert.equal((await call('ADMISSIONS','finish',acquired.body.value)).status,200);
    await schedulerStorage.exec("INSERT INTO v2_scheduler_admission VALUES (1,?,?,?,NULL,'beginning')",completed.id,completed.kind,completed.capability);
    let reconciled = await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'reconcile'})});
    assert.equal(reconciled.status,409);assert.match((await reconciled.json()).error,/independent quiescence/);
    assert.equal((await schedulerStorage.exec('SELECT * FROM v2_scheduler_admission')).length,1);
    // Test-only cleanup of the completed fixture; no runtime release is offered.
    await schedulerStorage.exec('DELETE FROM v2_scheduler_admission WHERE singleton=1');
    // Absence alone is never treated as a completion: cancellation creates
    // an immutable tombstone before the local beginning intent is removed.
    const absent = {id:'restored-absent',kind:'scheduler-configure',capability:'cap:v1:'+'d'.repeat(64)};
    await schedulerStorage.exec("INSERT INTO v2_scheduler_admission VALUES (1,?,?,?,NULL,'beginning')",absent.id,absent.kind,absent.capability);
    reconciled = await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'reconcile'})});
    assert.equal(reconciled.status,200,JSON.stringify(await reconciled.json()));
    assert.equal((await call('ADMISSIONS','lookup',absent)).body.value.state,'cancelled');
    assert.equal((await call('ADMISSIONS','begin',absent)).status,409);
    // Restore a local beginning marker after a real begin has already
    // committed. A separate forwarded effect is held until after recovery and
    // pause attempts; no status observation proves it has stopped.
    const live={id:'held-ordinary',kind:'scheduler-configure',capability:'cap:v1:'+'8'.repeat(64)};
    const held=await call('ADMISSIONS','begin',live);assert.equal(held.status,200,JSON.stringify(held.body));
    await schedulerStorage.exec("INSERT INTO v2_scheduler_admission VALUES (1,?,?,?,?,'beginning')",live.id,live.kind,live.capability,held.body.value.epoch);
    const delayed=call('EFFECT','hold',{});let effectState;
    for(let tries=0;tries<100;tries++){effectState=await call('EFFECT','status',{});if(effectState.body.value.started)break;}
    assert.equal(effectState.body.value.started,true);assert.equal(effectState.body.value.done,false);
    // Local row insertion models a restored phase; no platform PITR occurs.
    for(const phase of ['beginning','active','finishing']){
      await schedulerStorage.exec('UPDATE v2_scheduler_admission SET phase=? WHERE singleton=1',phase);
      const denied=await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'reconcile'})});assert.equal(denied.status,409);assert.match((await denied.json()).error,/independent quiescence/);
      assert.equal((await call('RESTORE','status',{})).body.value.outstanding,1);
    }
    assert.equal((await call('RESTORE','pause',{})).status,200);
    assert.equal((await call('RESTORE','acquireRestore',{id:'blocked',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).status,409);
    assert.equal((await call('EFFECT','release',{})).status,200);const effectFinished=await delayed;assert.equal(effectFinished.status,200,JSON.stringify(effectFinished.body));assert.equal(effectFinished.body.value.done,true);
    // Test-only cleanup after the synthetic downstream operation is known to
    // finish. Production has no such unauthenticated completion shortcut.
    assert.equal((await call('ADMISSIONS','finish',held.body.value)).status,200);
    const after=await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'reconcile'})});assert.equal(after.status,409);assert.match((await after.json()).error,/independent quiescence/);
    assert.equal((await schedulerStorage.exec('SELECT phase FROM v2_scheduler_admission'))[0].phase,'finishing');
    await schedulerStorage.exec('DELETE FROM v2_scheduler_admission WHERE singleton=1');
    assert.equal((await call('RESTORE','pause',{})).status,200);
    const lease = await call('RESTORE','acquireRestore',{id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)});
    assert.equal(lease.status,200,JSON.stringify(lease.body));
    const isolated = {id:'restore-absent',kind:'scheduler-configure',capability:'cap:v1:'+'f'.repeat(64)};
    await schedulerStorage.exec("INSERT INTO v2_scheduler_admission VALUES (1,?,?,?,NULL,'beginning')",isolated.id,isolated.kind,isolated.capability);
    reconciled = await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'reconcile',restore:{restoreId:'wrong',restoreEpoch:lease.body.value.epoch}})});
    assert.equal(reconciled.status,409);
    assert.equal((await schedulerStorage.exec('SELECT * FROM v2_scheduler_admission')).length,1);
    reconciled = await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({action:'reconcile',restore:{restoreId:'restore-one',restoreEpoch:lease.body.value.epoch}})});
    assert.equal(reconciled.status,200,JSON.stringify(await reconciled.json()));
    assert.equal((await call('ADMISSIONS','lookup',isolated)).body.value.state,'cancelled');
    assert.equal((await call('RESTORE','status',{})).body.value.restoreLease.id,'restore-one');
  } finally { await mf.dispose(); }
});

test('actual Scheduler reports its object ID only under the operation restore fence', async () => {
  const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
  const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),opts).outputText;
  const scheduler=(await load('../services/rotation-v2/src/index.ts')).replace("'../../rotation/src/index'","'../../rotation/src/index.js'")
    .replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'")
    .replace("'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'").replace("\'../../shared/v2-replay-receipt\'","\'../../shared/v2-replay-receipt.js\'")
    .replace("'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'").replace("'../../shared/scheduler-index-proof'","'../../shared/scheduler-index-proof.js'");
  const target=(await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'");
  const id='11111111-1111-4111-8111-111111111111';
  const fixture=`import {WorkerEntrypoint} from 'cloudflare:workers'; export class Control extends WorkerEntrypoint { authorizeRestoreVerification(input){if(input?.id!=='${id}')throw Error('restore fence denied');} } export default {fetch(){return new Response(null,{status:404})}}`;
  const client=`export default {async fetch(req,env){try{const input=await req.json(); const observed=await env.RECOVERY.observeRestoreIdentity(input);return Response.json({observed,expected:env.EXPECTED.idFromName('rotation-scheduler').toString(),other:env.EXPECTED.idFromName('other-scheduler').toString()});}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
  const mf=new Miniflare(convertV4MiniflareOptions({workers:[
    {name:'control',modules:true,script:fixture,compatibilityDate:'2026-11-30'},
    {name:'scheduler',compatibilityDate:'2026-11-30',modules:[
      {type:'ESModule',path:'services/rotation-v2/src/index.js',contents:scheduler},{type:'ESModule',path:'services/shared/scheduler-index-proof.js',contents:await load('../services/shared/scheduler-index-proof.ts')},
      {type:'ESModule',path:'services/rotation/src/index.js',contents:await load('../services/rotation/src/index.ts')},
      {type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:(await load('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'")},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},
      {type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await load('../services/shared/scheduler-history-receipt.ts')},
      {type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],
      durableObjects:{SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true}},serviceBindings:{RESTORE_CONTROL:{name:'control',entrypoint:'Control'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{RECOVERY:{name:'scheduler',entrypoint:'SchedulerV2Recovery'}},
      durableObjects:{EXPECTED:{className:'RotationSchedulerV2',scriptName:'scheduler',useSQLite:true}}},
  ]}));
  try{
    const worker=await mf.getWorker('client');
    const call=async input=>{const r=await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify(input)});return {status:r.status,body:await r.json()};};
    const ok=await call({id});assert.equal(ok.status,200,JSON.stringify(ok.body));assert.equal(ok.body.observed,ok.body.expected);assert.notEqual(ok.body.observed,ok.body.other);
    const denied=await call({id:'22222222-2222-4222-8222-222222222222'});assert.equal(denied.status,409);assert.match(denied.body.error,/restore fence denied/);
  }finally{await mf.dispose();}
});
