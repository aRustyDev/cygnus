import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';
const load=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
for(const mode of ['prepare','schedule','bookmark'])test(`local stop waits for delayed ${mode} restore stage`,async()=>{
 let scheduler=(await load('../services/rotation-v2/src/index.ts')).replace("'../../rotation/src/index'","'../../rotation/src/index.js'").replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'").replace("'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'").replace("'../../shared/v2-replay-receipt'","'../../shared/v2-replay-receipt.js'").replace("'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'").replace("'../../shared/scheduler-index-proof'","'../../shared/scheduler-index-proof.js'").replaceAll('this.ctx.storage.getCurrentBookmark()','this.env.TEST_PITR.bookmark()').replaceAll('this.ctx.storage.onNextSessionRestoreBookmark(','this.env.TEST_PITR.schedule(');
 const target=(await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'");
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64');
 const fixture=`import {WorkerEntrypoint} from 'cloudflare:workers';let started=false,released=false,calls=0,remote=0;async function wait(k){if(k==='${mode}'){started=true;for(let i=0;!released&&i<100;i++)await new Promise(r=>setTimeout(r,25));if(!released)throw Error('timeout');}}export class Control extends WorkerEntrypoint{async consumeRestore(){remote++;await wait('prepare');return {bookmark:'0001'}}async consumeScheduling(){remote++;await wait('schedule');return {bookmark:'0001',baseline:'${mode==='schedule'?'0000':'0010'}'}}recordRestoreBaseline(){}recordScheduledUndo(){}}export class Pitr extends WorkerEntrypoint{async bookmark(){remote++;await wait('bookmark');return '${mode==='bookmark'?'mismatch':'0010'}'}schedule(){calls++;return '0011'}}export class Admin extends WorkerEntrypoint{status(){return {started,calls,remote}}release(){released=true}}export default {fetch(){return new Response()}};`;
 const client=`export default {async fetch(r,e){const x=await r.json();try{return Response.json({value:(await e[x.binding][x.method](x.input))??null})}catch(err){return Response.json({error:String(err)},{status:409})}}};`;
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'fixture',modules:true,script:fixture,compatibilityDate:'2026-11-30'},
  {name:'scheduler',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/rotation-v2/src/index.js',contents:scheduler},{type:'ESModule',path:'services/rotation/src/index.js',contents:await load('../services/rotation/src/index.ts')},{type:'ESModule',path:'services/shared/scheduler-index-proof.js',contents:await load('../services/shared/scheduler-index-proof.ts')},{type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:(await load('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'")},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await load('../services/shared/scheduler-history-receipt.ts')},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true}},bindings:{SCHEDULER_STOP_PRIVATE_KEY:privateKey,SCHEDULER_STOP_CONTROL_ID:'control-one',SCHEDULER_STOP_TARGET_NAMESPACE:'sha256:'+'b'.repeat(64)},serviceBindings:{RESTORE_CONTROL:{name:'fixture',entrypoint:'Control'},TEST_PITR:{name:'fixture',entrypoint:'Pitr'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{PREP:{name:'scheduler',entrypoint:'SchedulerV2RestorePreparation'},SCHEDULE:{name:'scheduler',entrypoint:'SchedulerV2RestoreScheduling'},FENCE:{name:'scheduler',entrypoint:'SchedulerV2LocalFence'},ADMIN:{name:'fixture',entrypoint:'Admin'}}}
 ]}));
 const call=async(binding,method,input={})=>{const r=await(await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()};};
 try{
  const sql=await mf.unsafeGetDurableObjectStorage('scheduler','RotationSchedulerV2',{name:'rotation-scheduler'}),id='11111111-1111-4111-8111-111111111111';
  if(mode!=='prepare'){await sql.exec('CREATE TABLE cygnus_v2_restore_markers (id TEXT PRIMARY KEY)');await sql.exec('INSERT INTO cygnus_v2_restore_markers VALUES(?)',id);}
  const pending=call(mode==='prepare'?'PREP':'SCHEDULE',mode==='prepare'?'prepare':'schedule',{id});let status;for(let i=0;i<100;i++){status=await call('ADMIN','status');if(status.body.value.started)break;}assert.equal(status.body.value.started,true);
  const refused=await call('FENCE','stop',{epoch:2});assert.equal(refused.status,409);assert.match(refused.body.error,/invocation in flight/);
  assert.equal((await sql.exec("SELECT name FROM sqlite_master WHERE name='v2_scheduler_local_stop'")).length,0);
  await call('ADMIN','release');const result=await pending;
  if(mode==='prepare'){assert.equal(result.status,200);assert.equal((await sql.exec('SELECT id FROM cygnus_v2_restore_markers WHERE id=?',id)).length,1);}
  else {assert.equal(result.status,409);assert.match(result.body.error,/restore scheduling prestate changed/);}
  assert.equal((await call('ADMIN','status')).body.value.calls,0);
  assert.equal((await call('FENCE','stop',{epoch:2})).status,200);
  const before=(await call('ADMIN','status')).body.value;
  const stopped=await call(mode==='prepare'?'PREP':'SCHEDULE',mode==='prepare'?'prepare':'schedule',{id});
  assert.equal(stopped.status,409);assert.match(stopped.body.error,/local stop held/);
  assert.deepEqual((await call('ADMIN','status')).body.value,before);
 }finally{await mf.dispose();}
});
