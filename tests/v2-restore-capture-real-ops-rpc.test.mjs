import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const compile=async path=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;

test('real Operations control participates in every held capture check',async()=>{
 const journal=await compile('../services/shared/v2-pitr-evidence.ts');
 const control=(await compile('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");const operations=await compile('../services/shared/v2-operations-control.ts');
 const {PitrEvidenceJournal}=await import(`data:text/javascript;base64,${Buffer.from(journal).toString('base64')}`);
 const restore=(await compile('../services/v2-restore/src/index.ts')).replace("'../../shared/v2-pitr-evidence'","'./journal.js'");
 const id='11111111-1111-4111-8111-111111111111',target='a'.repeat(32),schedulerId='b'.repeat(64),key=Buffer.alloc(32,55).toString('base64');
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
 const capture={rootId:id,operationId:id,target,gateGeneration:1,gateEpoch:2,selected:'0001',before:'0010',operationsEpoch:1,operationsRevision:6,operationsDigest:'hmac-sha256:v2:'+'d'.repeat(64),operationsAnchorId:'anchor-1'};
 const state={id,rootId:id,target,selected:'0001',phase:'undo_recorded',before:'0010',gateGeneration:1,gateEpoch:2,operationsEpoch:1,operationsRevision:6,operationsDigest:capture.operationsDigest,operationsAnchorId:'anchor-1',baseline:'0011',undo:'0012',restored:null,undoOf:null,release:null};
 const fixture=`import {WorkerEntrypoint} from 'cloudflare:workers';let bad=false;let diagnostic='';let gateCalls=0,leaseCalls=0,historyCalls=0;const a={revision:6,digest:'hmac-sha256:v2:'+'d'.repeat(64),anchorId:'anchor-1',restoreAuthorized:false};export class Evidence extends WorkerEntrypoint{diagnostic(){return diagnostic}set(input){diagnostic=input.value}}export class GateAdmin extends WorkerEntrypoint{status(){gateCalls++;return {generation:1,epoch:bad?3:2,paused:true,outstanding:0,drained:true}}setBad(input){bad=input.bad}}export class GateRestore extends WorkerEntrypoint{lease(){leaseCalls++;return {id:'${id}',generation:1,epoch:2,target:'${target}',selected:'0001',before:'0010',state:'held'}}}export class Ops extends WorkerEntrypoint{assertRestore(){return {id:'${id}',epoch:1,revision:6,digest:a.digest,anchorId:a.anchorId}}}export class Authority extends WorkerEntrypoint{current(){historyCalls++;return a}}export class Counters extends WorkerEntrypoint{reset(){gateCalls=0;leaseCalls=0;historyCalls=0}read(){return {gateCalls,leaseCalls,historyCalls}}}export class SchedulerHistory extends WorkerEntrypoint{current(){return {revision:6,digest:'hmac-sha256:v2:'+'f'.repeat(64),anchorId:'anchor-1',restoreAuthorized:false}}}export default {fetch(){return new Response(null,{status:404})}}`;
 const client=`export default {async fetch(req,env){try{const {binding,method,input}=await req.json();return Response.json({value:(await env[binding][method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'restore',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:restore},{type:'ESModule',path:'journal.js',contents:journal}],durableObjects:{RESTORE:{className:'RestoreCoordinator',useSQLite:true}},r2Buckets:{PITR_EVIDENCE:'evidence'},bindings:{TARGET_NAMESPACE:target,EXPECTED_SCHEDULER_OBJECT_ID:schedulerId,PITR_EVIDENCE_KEY:key,VERIFIER_PUBLIC_KEY:publicKey},serviceBindings:{VERIFIER_DIAGNOSTIC:{name:'fixture',entrypoint:'Evidence'},SCHEDULER_HISTORY:{name:'fixture',entrypoint:'SchedulerHistory'},GATE_ADMIN:{name:'fixture',entrypoint:'GateAdmin'},GATE_RESTORE:{name:'fixture',entrypoint:'GateRestore'},OPERATIONS_CONTROL:{name:'control',entrypoint:'V2OperationsRestore'},OPERATIONS_AUTHORITY:{name:'fixture',entrypoint:'Authority'}}},
  {name:'fixture',compatibilityDate:'2026-11-30',modules:true,script:fixture},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:operations}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:'sha256:'+'b'.repeat(64),HISTORY_KEY:Buffer.alloc(32,11).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,12).toString('base64')},serviceBindings:{HISTORY:{name:'fixture',entrypoint:'Authority'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{CAPTURE:{name:'restore',entrypoint:'RestoreVerifierCapture'},ADMIN:{name:'restore',entrypoint:'RestoreAdmin'},GATE:{name:'fixture',entrypoint:'GateAdmin'},EVIDENCE:{name:'fixture',entrypoint:'Evidence'},COUNTERS:{name:'fixture',entrypoint:'Counters'},CONTROL_ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},CONTROL_RESTORE:{name:'control',entrypoint:'V2OperationsRestore'}}},
 ]}));
 const call=async(binding,method,input)=>{const r=await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()}};
 try{
  assert.equal((await call('CONTROL_ADMIN','bootstrap',{})).status,200);
  assert.equal((await call('CONTROL_RESTORE','pause',{})).status,200);
  const acquired=await call('CONTROL_RESTORE','acquireRestore',{id,expectedRevision:6,expectedDigest:capture.operationsDigest});assert.equal(acquired.status,200,JSON.stringify(acquired.body));
  assert.equal((await call('ADMIN','status',{id})).body.value,null);
  const sql=await mf.unsafeGetDurableObjectStorage('restore','RestoreCoordinator',{name:'restore'});
  await sql.exec('INSERT INTO v2_restore_ops VALUES (?,?)',id,JSON.stringify(state));await sql.exec('INSERT INTO v2_restore_active VALUES (1,?)',id);
  await mf.unsafeEvictDurableObject('restore','RestoreCoordinator',{name:'restore'});
  const bucket=await mf.getR2Bucket('PITR_EVIDENCE','restore'),evidence=new PitrEvidenceJournal(bucket,key);
  await evidence.recordCapture(capture);await evidence.armDispatch(capture);await evidence.consumePermit(capture);await evidence.recordDispatch(capture,'0011');await evidence.recordUndo(capture,'0011','0012');
  await call('COUNTERS','reset',{});const result=await call('CAPTURE','capture',{id});assert.equal(result.status,200,JSON.stringify(result.body));
  assert.deepEqual(result.body.value,{...capture,baseline:'0011',undo:'0012',undoOf:null,schedulerObjectId:schedulerId,verifierPublicKey:publicKey,restoreAuthorized:false,activationAuthorized:false});
  assert.deepEqual((await call('COUNTERS','read',{})).body.value,{gateCalls:3,leaseCalls:3,historyCalls:6});
  const fields=['cygnus.restore-verifier.business-diagnostic.v1',result.body.value,'hmac-sha256:v2:'+'e'.repeat(64),{revision:6,digest:'hmac-sha256:v2:'+'f'.repeat(64),anchorId:'anchor-1',restoreAuthorized:false}];
  const signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  const diagnostic=JSON.stringify([...fields,signature]);await call('EVIDENCE','set',{value:diagnostic});
  const observed=await call('ADMIN','businessDiagnostic',{id});assert.equal(observed.status,200,JSON.stringify(observed.body));assert.equal(observed.body.value.restoreAuthorized,false);
  const forged=JSON.stringify([...fields,'ecdsa-p256-sha256:'+'0'.repeat(128)]);await call('EVIDENCE','set',{value:forged});assert.equal((await call('ADMIN','businessDiagnostic',{id})).status,409);await call('EVIDENCE','set',{value:diagnostic});
  const altered=[...fields];altered[1]={...result.body.value,gateEpoch:3};const alteredSignature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(altered)))).toString('hex');await call('EVIDENCE','set',{value:JSON.stringify([...altered,alteredSignature])});assert.equal((await call('ADMIN','businessDiagnostic',{id})).status,409);await call('EVIDENCE','set',{value:diagnostic});
  assert.equal((await call('ADMIN','status',{id})).body.value.phase,'undo_recorded');

  assert.equal((await call('CAPTURE','capture',{id:'22222222-2222-4222-8222-222222222222'})).status,409);
  for(const method of ['dispatch','prepare','verify','prepareUndo','recordRestoreVerified'])assert.equal((await call('CAPTURE',method,{id})).status,409);
  await call('GATE','setBad',{bad:true});assert.equal((await call('CAPTURE','capture',{id})).status,409);await call('GATE','setBad',{bad:false});
  const path=`v2-pitr-evidence/${id}/undo.json`,saved=await (await bucket.get(path)).text();await bucket.put(path,'tampered');
  assert.equal((await call('CAPTURE','capture',{id})).status,409);await bucket.put(path,saved);
  assert.equal((await call('CAPTURE','capture',{id})).status,200);
 }finally{await mf.dispose();}
});
