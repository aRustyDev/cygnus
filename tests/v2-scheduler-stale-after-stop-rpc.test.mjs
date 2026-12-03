import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

for(const guarded of [false,true]) test(`old Scheduler after ${guarded?'trigger':'marker-only'} stop`,async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async file=>{
  let source=await readFile(new URL(file,import.meta.url),'utf8');
  if(guarded&&file==='./fixtures/rotation-v2-before-local-stop.ts'){
   // Old mutation methods remain unchanged. The exact pre-flight stop methods
   // from 88cf7cc are transplanted to model the historical trigger behavior;
   // the current stop additionally refuses tracked in-flight work.
   const current=await readFile(new URL('../services/rotation-v2/src/index.ts',import.meta.url),'utf8');
   const pre=current.slice(0,current.indexOf("import { WorkerEntrypoint }"));
   const schema=current.slice(current.indexOf('const SCHEDULER_STOP_MARKER'),current.indexOf('// Check the actual storage'));
   const methods=await readFile(new URL('./fixtures/scheduler-stop-before-flight.txt',import.meta.url),'utf8');
   assert.ok(pre&&schema&&methods&&methods.includes('#localStopped'));source=pre+source.replace('export class RotationSchedulerV2 extends RotationScheduler {',schema+'\nexport class RotationSchedulerV2 extends RotationScheduler {'+methods);
  }
  return ts.transpileModule(source,opts).outputText;
 };
 const main=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
 let scheduler=(await load('./fixtures/rotation-v2-before-local-stop.ts')).replace("'../../rotation/src/index'","'../../rotation/src/index.js'").replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'").replace("'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'").replace("'../../shared/v2-replay-receipt'","'../../shared/v2-replay-receipt.js'").replace("'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'").replace("'../../shared/scheduler-index-proof'","'../../shared/scheduler-index-proof.js'");
 scheduler = scheduler.replace("export default { fetch() { return new Response('Not Found', { status: 404 }); } };", `export default {async fetch(req,env){try{await env.SCHEDULER_V2.getByName('rotation-scheduler').configure(await req.json(),'configure-test');return Response.json({ok:true})}catch(e){return Response.json({error:String(e)},{status:409})}}};`);
 const target=(await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'");
 const historyKey=Buffer.alloc(32,11).toString('base64'),admissionKey=Buffer.alloc(32,12).toString('base64'),ns='sha256:'+'b'.repeat(64),digest='hmac-sha256:v2:'+'e'.repeat(64);
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),priv=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64');
 const history=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:12,digest:'${digest}',anchorId:'anchor-one',restoreAuthorized:false}}}export default {fetch(){return new Response(null,{status:404})}};`;
 const shim=`import {WorkerEntrypoint} from 'cloudflare:workers';let armed=false,count=0,started=false,released=false;export class Shim extends WorkerEntrypoint{arm(){armed=true;count=0;started=false;released=false;}status(){return {started};}release(){released=true;}runningEpoch(){return this.env.REAL.runningEpoch();}begin(x){return this.env.REAL.begin(x);}finish(x){return this.env.REAL.finish(x);}async assertEpoch(x){await this.env.REAL.assertEpoch(x);if(armed&&++count===2){armed=false;started=true;for(let n=0;!released&&n<100;n++)await new Promise(r=>setTimeout(r,25));if(!released)throw Error('timeout');}}}export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({value:(await env[x.binding][x.method](x.input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}};`;
 const spec={unsafeInspectDurableObjects:true,workers:[
  {name:'history',modules:true,script:history,compatibilityDate:'2026-11-30'},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:ns,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey,RUNNING_FINISH_UPGRADE_ENABLED:'true'},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
  {name:'shim',modules:true,script:shim,compatibilityDate:'2026-11-30',serviceBindings:{REAL:{name:'control',entrypoint:'V2SchedulerRunningAdmissions'}}},
  {name:'scheduler',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/rotation-v2/src/index.js',contents:scheduler},{type:'ESModule',path:'services/rotation/src/index.js',contents:await load('./fixtures/rotation-before-local-stop.ts')},{type:'ESModule',path:'services/shared/scheduler-index-proof.js',contents:await load('../services/shared/scheduler-index-proof.ts')},{type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:(await load('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'")},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await load('../services/shared/scheduler-history-receipt.ts')},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true},SCHEDULER:{className:'RotationSchedulerV2',useSQLite:true}},bindings:{SCHEDULER_AUDIT_KEY:Buffer.alloc(32,13).toString('base64'),ALLOWED_PROBE_HOSTS:'probe.example.com'},serviceBindings:{V2_OPERATIONS:{name:'shim',entrypoint:'Shim'},DELTA_AUTHORITY:{name:'history',entrypoint:'History'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},UPGRADE:{name:'control',entrypoint:'V2SchedulerFinishUpgrade'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},SHIM:{name:'shim',entrypoint:'Shim'},RECOVERY:{name:'scheduler',entrypoint:'SchedulerV2Recovery'}}}
 ]};Object.assign(spec.workers.find(w=>w.name==='scheduler').bindings,{SCHEDULER_TRIGGER_STOP_PRIVATE_KEY:priv,SCHEDULER_STOP_CONTROL_ID:'control-one',SCHEDULER_STOP_TARGET_NAMESPACE:ns});
 const mf=new Miniflare(convertV4MiniflareOptions(spec));
 const call=async(binding,method,input)=>{const r=await(await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()};};
 try{
  assert.equal((await call('ADMIN','bootstrap',{})).status,200);const upgrade=await call('UPGRADE','enable',{});assert.equal(upgrade.status,200,JSON.stringify(upgrade.body));assert.equal(upgrade.body.value.quiescenceVerified,false);assert.equal(upgrade.body.value.activationAuthorized,false);
  const cs=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'}),before=JSON.parse((await cs.exec('SELECT state FROM v2_control WHERE id=1'))[0].state);
  const fields=['cygnus.v2-operations.control-event.v9-running-finish','control-one',ns,before.seq+1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet,1]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,head]);
  await(await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put(`v2-control/control-one/${String(before.seq+1).padStart(16,'0')}.json`,body);await cs.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:before.seq+1,epoch:2,maintenance:false,head,lastBody:body}));await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
  const sql=await mf.unsafeGetDurableObjectStorage('scheduler','RotationSchedulerV2',{name:'rotation-scheduler'});await sql.exec('UPDATE history_revision SET revision=12 WHERE id=1');await sql.exec('UPDATE v2_scheduler_control SET ready=1,acknowledged_revision=12,acknowledged_digest=? WHERE id=1',digest);await sql.exec('INSERT INTO v2_scheduler_bootstrap VALUES(1,?)',JSON.stringify({phase:'imported',evidence:{anchorId:'anchor-one',end:12}}));
  const config={path:'access/test',accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example.com',intervalSeconds:8000,graceSeconds:4000,refreshSeconds:600,consumers:[{role:'reader',subject:'consumer'}]};
  assert.equal((await call('SHIM','arm',{})).status,200);const mutation=(async()=>{const r=await(await mf.getWorker('scheduler')).fetch('http://localhost/',{method:'POST',body:JSON.stringify(config)});return {status:r.status,body:await r.json()};})();let status;for(let n=0;n<100;n++){status=await call('SHIM','status',{});if(status.body.value.started)break;}if(!status.body.value.started){const early=await mutation;assert.fail(JSON.stringify(early));}
  const paused=await call('RESTORE','pause',{});assert.equal(paused.status,200);assert.equal(paused.body.value.outstanding,1);assert.equal((await call('RESTORE','acquireRestore',{id:'restore',expectedRevision:12,expectedDigest:digest})).status,409);
  // Simulate the new implementation's marker in this same SQLite object.
  // The old binary remains in flight and does not inspect the marker.
  if(guarded){const stub=(await mf.getDurableObjectNamespace('SCHEDULER_V2','scheduler')).getByName('rotation-scheduler');const proof=await stub.stopLocalWritesGuarded({epoch:2});assert.match(proof.signature,/^ecdsa-p256-sha256:/);}
  else{await sql.exec('CREATE TABLE v2_scheduler_local_stop (id INTEGER PRIMARY KEY CHECK(id=1))');await sql.exec('INSERT INTO v2_scheduler_local_stop VALUES(1)');}
  assert.equal((await call('SHIM','release',{})).status,200);const result=await mutation;assert.equal(result.status,409);assert.match(result.body.error,guarded?/scheduler local stop held/:/running admission fenced/);
  // The unmodified old Scheduler still writes, while ready=1 means existing
  // triggers capture the change as an outbox delta. Admission remains held.
  assert.equal((await sql.exec('SELECT count(*) AS n FROM schedules WHERE path=?',config.path))[0].n,guarded?0:1);assert.equal((await sql.exec('SELECT count(*) AS n FROM v2_scheduler_outbox'))[0].n,guarded?0:1);assert.equal((await sql.exec('SELECT phase FROM v2_scheduler_admission'))[0].phase,guarded?'active':'finishing');assert.equal((await sql.exec('SELECT revision FROM history_revision WHERE id=1'))[0].revision,guarded?12:13);assert.equal((await call('RESTORE','status',{})).body.value.outstanding,1);
  assert.equal((await call('RECOVERY','reconcileAdmission',{})).status,409);assert.equal((await call('RESTORE','acquireRestore',{id:'restore',expectedRevision:12,expectedDigest:digest})).status,409);
 }finally{await mf.dispose();}
});
