import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),options).outputText;

test('real source witness uses batched owner RPCs and preserves both final checks',async()=>{
 const ops=(await load('../services/operations/src/index.ts')).replace("'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'").replace('return this.ctx.storage.getCurrentBookmark();',"return Promise.resolve('ops-bookmark');");
 const scheduler=(await load('../services/rotation/src/index.ts')).replace('return this.ctx.storage.getCurrentBookmark();',"return Promise.resolve('scheduler-bookmark:'+this.ctx.storage.sql.exec('SELECT revision FROM history_revision WHERE id=1').toArray()[0].revision);");
 let source=(await load('../services/scheduler-migration/src/index.ts')).replace("'../../shared/scheduler-history-migration'","'../../shared/scheduler-history-migration.js'");
 // Test-only instrumentation counts actual named Worker RPC dispatches, without adding proxy Workers.
 source=source.replace("async observe() { return new SourceObserver(this.env, await topology(this.env)).observe(); }",`async observe() {const tracked={...this.env,SOURCE_OPERATIONS:{sourceStateWithLatest:(...a)=>(globalThis.counts.ops++,this.env.SOURCE_OPERATIONS.sourceStateWithLatest(...a)),sourceState:(...a)=>(globalThis.counts.ops++,this.env.SOURCE_OPERATIONS.sourceState(...a)),historyPage:(...a)=>(globalThis.counts.ops++,this.env.SOURCE_OPERATIONS.historyPage(...a))},SOURCE_SCHEDULER:{migrationCutoverObservation:(...a)=>(globalThis.counts.scheduler++,this.env.SOURCE_SCHEDULER.migrationCutoverObservation(...a)),currentBookmark:(...a)=>(globalThis.counts.scheduler++,this.env.SOURCE_SCHEDULER.currentBookmark(...a))}};return new SourceObserver(tracked,await topology(tracked)).observe();}`);
 source=source.replace('const [opsAfter, schedulerAfter] = await Promise.all([','await globalThis.awaitGate(); const [opsAfter, schedulerAfter] = await Promise.all([');
 source+=`
let armed=false,releaseGate=null;globalThis.awaitGate=async()=>{if(armed)await Promise.race([new Promise(r=>{releaseGate=r;}),new Promise((_,reject)=>setTimeout(()=>reject(Error('gate timed out')),3000))]);};globalThis.counts={ops:0,scheduler:0};export class Counts extends WorkerEntrypoint {get(){return globalThis.counts;} arm(){armed=true;} ready(){return !!releaseGate;} release(){if(!releaseGate)throw Error('gate not ready');armed=false;releaseGate();releaseGate=null;}}`;

 const client=`export default {async fetch(req,env){const {binding,method,input}=await req.json();try{return Response.json({value:(await env[binding][method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'ops',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/operations/src/index.js',contents:ops},{type:'ESModule',path:'services/shared/migration-inventory-schema.js',contents:await load('../services/shared/migration-inventory-schema.ts')}],durableObjects:{OPERATIONS:{className:'OperationsState',useSQLite:true}},r2Buckets:{OPERATIONS_ARCHIVE:'ops-archive'}},
  {name:'scheduler',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/rotation/src/index.js',contents:scheduler}],durableObjects:{SCHEDULER:{className:'RotationScheduler',useSQLite:true}}},
  {name:'witness',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/scheduler-migration/src/index.js',contents:source},{type:'ESModule',path:'services/shared/scheduler-history-migration.js',contents:(await load('../services/shared/scheduler-history-migration.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'")},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')}],bindings:{SOURCE_OPERATIONS_NAMESPACE_ID:'1'.repeat(32),SOURCE_SCHEDULER_NAMESPACE_ID:'2'.repeat(32),TARGET_OPERATIONS_NAMESPACE_ID:'3'.repeat(32),TARGET_SCHEDULER_NAMESPACE_ID:'4'.repeat(32),TARGET_COORDINATOR_NAMESPACE_ID:'5'.repeat(32),SOURCE_ARCHIVE_BUCKET:'source-bucket',DESTINATION_BUCKET:'destination-bucket',SOURCE_ADMISSION_ID:'admission',SOURCE_EPOCH:'2'},serviceBindings:{SOURCE_OPERATIONS:{name:'ops',entrypoint:'OperationsMigration'},SOURCE_SCHEDULER:{name:'scheduler',entrypoint:'SchedulerRecovery'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{OPS:{name:'ops'},ADMIN:{name:'ops',entrypoint:'OperationsAdmin'},RECOVERY:{name:'ops',entrypoint:'OperationsRecovery'},SCHEDULER:{name:'scheduler',entrypoint:'SchedulerRecovery'},WITNESS:{name:'witness',entrypoint:'MigrationSourceEvidence'},COUNTS:{name:'witness',entrypoint:'Counts'}}}
 ]}));
 const call=async(binding,method,input={})=>{const response=await(await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:response.status,body:await response.json()};};
 try {
  assert.equal((await call('SCHEDULER','bridgeCutoverState')).status,200);
  const store=await mf.unsafeGetDurableObjectStorage('scheduler','RotationScheduler',{name:'rotation-scheduler'});
  await store.exec('UPDATE history_revision SET revision=1 WHERE id=1');
  const schedulerState=(await call('SCHEDULER','bridgeCutoverState')).body.value;assert.equal(schedulerState.revision,1);
  assert.equal((await call('OPS','recordSchedulerHistory',{revision:1,snapshot:schedulerState.snapshot})).status,200);
  assert.equal((await call('ADMIN','pause')).status,200);
  const lease=await call('RECOVERY','beginSchedulerHistoryRecovery',{id:'admission'});assert.equal(lease.status,200);assert.equal(lease.body.value.epoch,2);
  const observed=await call('WITNESS','observe');assert.equal(observed.status,200,JSON.stringify(observed.body));assert.equal(observed.body.value.schedulerMatchesLedger,true);
  assert.deepEqual((await call('COUNTS','get')).body.value,{ops:2,scheduler:2});
  const waitReady=async()=>{for(let i=0;i<100;i++){if((await call('COUNTS','ready')).body.value)return;await new Promise(r=>setTimeout(r,5));}throw Error('gate not ready');};
  await call('COUNTS','arm');const schedulerRace=call('WITNESS','observe');await waitReady();
  await store.exec('UPDATE history_revision SET revision=2 WHERE id=1');await call('COUNTS','release');
  const changed=await schedulerRace;assert.equal(changed.status,409);assert.match(changed.body.error,/source fence changed/);
  await store.exec('UPDATE history_revision SET revision=1 WHERE id=1');
  await call('COUNTS','arm');const opsRace=call('WITNESS','observe');await waitReady();
  assert.equal((await call('RECOVERY','finish',{id:'admission'})).status,200);await call('COUNTS','release');
  assert.equal((await opsRace).status,409);
 } finally {await mf.dispose();}
});
