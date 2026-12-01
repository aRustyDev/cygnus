import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';

const compile=async(path)=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
test('real coordinator and R2 journal fence a synthetic Scheduler restore and exact undo',async()=>{
 const restore=(await compile('../services/v2-restore/src/index.ts')).replace("'../../shared/v2-pitr-evidence'","'./journal.js'");
 const journal=await compile('../services/shared/v2-pitr-evidence.ts');
 const fixture=`import {WorkerEntrypoint} from 'cloudflare:workers';
 let gate={generation:1,epoch:1,paused:false,outstanding:0,drained:false},lease=null,opsLease=null,mark=10,calls=0;
 const authority={revision:6,digest:'sha256:'+'d'.repeat(64),anchorId:'anchor-1',restoreAuthorized:false};
 export class GateAdmin extends WorkerEntrypoint{pause(){gate={...gate,paused:true,epoch:2,drained:true};return gate}status(){return gate}}
 export class GateRestore extends WorkerEntrypoint{acquire(x){lease={...x,generation:gate.generation,epoch:gate.epoch,state:'held'};return gate}lease(){return lease}}
 export class Ops extends WorkerEntrypoint{pause(){return {epoch:1,maintenance:true,outstanding:0}}status(){return {epoch:1,maintenance:true,outstanding:0}}acquireRestore(x){opsLease={id:x.id,epoch:1,revision:authority.revision,digest:authority.digest,anchorId:authority.anchorId};return opsLease}assertRestore(){return opsLease}}
 export class Authority extends WorkerEntrypoint{current(){return authority}}
 export class Scheduler extends WorkerEntrypoint{currentBookmark(){return String(mark).padStart(4,'0')}async applyRestore({id}){calls++;await this.env.CONTROL.consumeRestore({id});mark++;await this.env.CONTROL.recordRestoreBaseline({id,bookmark:String(mark).padStart(4,'0')});mark++;await this.env.CONTROL.recordRestoreUndo({id,bookmark:String(mark).padStart(4,'0')});mark++;throw Error('synthetic abort')}async verifyRestore({id}){await this.env.CONTROL.authorizeRestoreVerification({id});await this.env.CONTROL.recordRestoreVerified({id,bookmark:String(mark).padStart(4,'0')})}count(){return calls}}
 export default {fetch(){return new Response(null,{status:404})}}`;
 const client=`export default {async fetch(req,env){try{const {binding,method,input}=await req.json();return Response.json({value:(await env[binding][method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'restore',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:restore},{type:'ESModule',path:'journal.js',contents:journal}],durableObjects:{RESTORE:{className:'RestoreCoordinator',useSQLite:true}},r2Buckets:{PITR_EVIDENCE:'evidence'},bindings:{TARGET_NAMESPACE:'a'.repeat(32),PITR_EVIDENCE_KEY:Buffer.alloc(32,55).toString('base64')},serviceBindings:{GATE_ADMIN:{name:'fixture',entrypoint:'GateAdmin'},GATE_RESTORE:{name:'fixture',entrypoint:'GateRestore'},OPERATIONS_CONTROL:{name:'fixture',entrypoint:'Ops'},OPERATIONS_AUTHORITY:{name:'fixture',entrypoint:'Authority'},SCHEDULER:{name:'fixture',entrypoint:'Scheduler'}}},
  {name:'fixture',compatibilityDate:'2026-11-30',modules:true,script:fixture,serviceBindings:{CONTROL:{name:'restore',entrypoint:'SchedulerRestoreControl'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{ADMIN:{name:'restore',entrypoint:'RestoreAdmin'},SCHEDULER:{name:'fixture',entrypoint:'Scheduler'}}},
 ]}));
 const call=async(binding,method,input)=>{const r=await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()}};
 const id='11111111-1111-4111-8111-111111111111',undo='22222222-2222-4222-8222-222222222222';
 try{
  assert.equal((await call('ADMIN','prepare',{id,bookmark:'0001',target:'a'.repeat(32)})).status,200);
  assert.equal((await call('ADMIN','dispatch',{id})).status,200);
  assert.equal((await call('ADMIN','verify',{id})).status,200);
  assert.equal((await call('ADMIN','prepareUndo',{id:undo,undoOf:id})).status,200);
  const bucket=await mf.getR2Bucket('PITR_EVIDENCE','restore');const record=await bucket.get(`v2-pitr-evidence/${undo}/capture.json`);
  assert.ok((await record.text()).includes('0012'));
  assert.equal((await call('ADMIN','dispatch',{id:undo})).status,200);
  assert.equal((await call('ADMIN','verify',{id:undo})).status,200);
  assert.equal((await call('ADMIN','dispatch',{id:undo})).status,409);
  assert.equal((await call('SCHEDULER','count',{})).body.value,2);
  const status=await call('ADMIN','status',{id:undo});assert.equal(status.body.value.activationAuthorized,false);assert.equal(status.body.value.restoreAuthorized,false);
 }finally{await mf.dispose();}
});
