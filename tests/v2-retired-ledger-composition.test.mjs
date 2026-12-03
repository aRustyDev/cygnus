import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import {namespace,sourceNamespace,controlNamespace,lease,retirementId,observation} from './fixtures/retired-ledger-stage-data.mjs';

const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
const load=async path=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),opts).outputText;
const moduleFile=(path,contents)=>({type:'ESModule',path,contents});
const counter=`await this.env.COUNT.put(crypto.randomUUID(),'x');`;
const instrument=(code,search,replacement)=>{assert.ok(code.includes(search),`missing instrument point ${search}`);return code.replace(search,replacement)};

test('real seed, control and retained evidence compose with inert Ledger staging in Workerd',async()=>{
 const data=observation(),tables=new Map(JSON.parse(data.operationsSnapshot)[1]);
 const capture={retained:true,provisional:true,sourceNamespace,retirementId,commitment:data.captureCommitment,unresolvedAdmissions:data.unresolvedAdmissions,currentSourceVerified:false,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
 const observed={bookmark:'bookmark',epoch:2,maintenance:true,outstanding:13,snapshot:data.operationsSnapshot,retirementArchive:tables.get('retirement')[0].evidence};
 const main=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
 let control=instrument(main,'context(input) { return this.env.CONTROL.getByName(\'control\').legacyInventoryContext(input); }',`async context(input) { ${counter} return this.env.CONTROL.getByName('control').legacyInventoryContext(input); }`);
 control=instrument(control,'legacyInventoryContext(input) { return this.legacyInventory().context(input); }',`async legacyInventoryContext(input) { ${counter} return this.legacyInventory().context(input); }`);
 let seed=(await load('../services/v2-quarantine-seed/src/index.ts')).replace("'./seed'","'./seed.js'").replace("'./multi-seed'","'./multi-seed.js'");
 seed=instrument(seed,'current() { return seed(this.env).current(); }',`async current() { ${counter} return seed(this.env).current(); }`);
 let evidence=(await load('../services/retired-ledger-evidence/src/index.ts')).replace("'./evidence'","'./evidence.js'");
 for(const method of ['stage(input)','read(input, targetNamespace)','assertBound(input, observation, targetNamespace)']){
  const needle=method+' { return service(this.env).';
  evidence=instrument(evidence,needle,'async '+method+' { '+counter+' return service(this.env).');
 }
 const fake=`import {WorkerEntrypoint} from 'cloudflare:workers';
 export class Witness extends WorkerEntrypoint{async read(){${counter}return JSON.parse(this.env.CAPTURE)}}
 export class Inventory extends WorkerEntrypoint{async read(){${counter}return {capture:JSON.parse(this.env.CAPTURE),observation:JSON.parse(this.env.OBSERVATION)}}}
 export class Source extends WorkerEntrypoint{async sourceIdentity(){${counter}return this.env.SOURCE} async observe(){${counter}return JSON.parse(this.env.OBSERVATION)}}
 export default {fetch(){return new Response(null,{status:404})}};`;
 const fixture=`import {DurableObject} from 'cloudflare:workers';import {V2Ledger} from './ledger.js';
 export class Fixture extends DurableObject{constructor(ctx,env){super(ctx,env);const gate={async assertEpoch(){},async assertReconcile(){}},history={};const retired={sourceNamespace:env.SOURCE,controlNamespace:env.CONTROL_NS,actualTargetIdentity:async()=>env.TARGET,read:(i,t)=>env.EVIDENCE.read(i,t),assertBound:(i,o,t)=>env.EVIDENCE.assertBound(i,o,t)};this.ledger=new V2Ledger(ctx.storage,gate,history,env.ARCHIVE,env.TARGET,env.KEY,env.PRIVATE_KEY,undefined,retired)}
 async run(method,input){return this.ledger[method](input)}}
 export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,result:await env.FIXTURE.getByName('test').run(x.method,x.input)})}catch(e){return Response.json({ok:false,error:String(e)})}}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,result:await env[x.binding][x.method](x.input)})}catch(e){return Response.json({ok:false,error:String(e)})}}};`;
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64');
 const bucket={COUNT:'count'};
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'fake',compatibilityDate:'2026-11-30',modules:true,script:fake,r2Buckets:bucket,bindings:{CAPTURE:JSON.stringify(capture),OBSERVATION:JSON.stringify(observed),SOURCE:sourceNamespace}},
  {name:'seed',compatibilityDate:'2026-11-30',modules:[moduleFile('index.js',seed),moduleFile('seed.js',await load('../services/v2-quarantine-seed/src/seed.ts')),moduleFile('multi-seed.js',await load('../services/v2-quarantine-seed/src/multi-seed.ts'))],r2Buckets:{...bucket,JOURNAL:'seed'},bindings:{ENABLED:'true',CONTROL_ID:'control',TARGET_NAMESPACE:controlNamespace,SOURCE_NAMESPACE:sourceNamespace,RETIREMENT_ID:retirementId,ANCHOR_ID:'anchor',SEED_KEY:Buffer.alloc(32,8).toString('base64')},serviceBindings:{WITNESS:{name:'fake',entrypoint:'Witness'}}},
  {name:'control',compatibilityDate:'2026-11-30',modules:[moduleFile('services/v2-control/src/index.js',control),moduleFile('services/shared/v2-operations-control.js',await load('../services/shared/v2-operations-control.ts'))],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{...bucket,CONTROL_ARCHIVE:'control',LEGACY_INVENTORY_JOURNAL:'inventory'},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:controlNamespace,HISTORY_KEY:Buffer.alloc(32,11).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,12).toString('base64'),ADMISSION_INDEX_KEY:Buffer.alloc(32,13).toString('base64'),QUARANTINE_IMPORT_ENABLED:'true',QUARANTINE_SOURCE_NAMESPACE:sourceNamespace,QUARANTINE_SEED_ENABLED:'true',QUARANTINE_SEED_RETIREMENT_ID:retirementId,LEGACY_INVENTORY_ENABLED:'true',LEGACY_INVENTORY_KEY:Buffer.alloc(32,14).toString('base64')},serviceBindings:{HISTORY:{name:'seed',entrypoint:'QuarantineSeedReader'},QUARANTINE_WITNESS:{name:'fake',entrypoint:'Witness'},LEGACY_INVENTORY_CAPTURE:{name:'fake',entrypoint:'Inventory'},LEGACY_INVENTORY_SOURCE:{name:'fake',entrypoint:'Source'}}},
  {name:'evidence',compatibilityDate:'2026-11-30',modules:[moduleFile('services/retired-ledger-evidence/src/index.js',evidence),moduleFile('services/retired-ledger-evidence/src/evidence.js',(await load('../services/retired-ledger-evidence/src/evidence.ts')).replace("'../../ledger-v2/src/reconcile-source'","'../../ledger-v2/src/reconcile-source.js'")),moduleFile('services/ledger-v2/src/reconcile-source.js',(await load('../services/ledger-v2/src/reconcile-source.ts')).replace("'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'")),moduleFile('services/shared/migration-inventory-schema.js',await load('../services/shared/migration-inventory-schema.ts'))],r2Buckets:{...bucket,JOURNAL:'evidence'},bindings:{ENABLED:'true',CONTROL_ID:'control',SOURCE_NAMESPACE:sourceNamespace,CONTROL_NAMESPACE:controlNamespace,TARGET_NAMESPACE:namespace,ENCRYPTION_KEY:Buffer.alloc(32,3).toString('base64'),COMMITMENT_KEY:Buffer.alloc(32,4).toString('base64')},serviceBindings:{CONTEXT:{name:'control',entrypoint:'V2LegacyOperationsInventory'}}},
  {name:'fixture',compatibilityDate:'2026-11-30',modules:[moduleFile('worker.js',fixture),moduleFile('ledger.js',(await load('../services/ledger-v2/src/ledger.ts')).replace("'./reconcile-source'","'./reconcile.js'").replace("'../../shared/v2-migration-target'","'./target.js'")),moduleFile('reconcile.js',(await load('../services/ledger-v2/src/reconcile-source.ts')).replace("'../../shared/migration-inventory-schema'","'./schema.js'")),moduleFile('target.js',await load('../services/shared/v2-migration-target.ts')),moduleFile('schema.js',await load('../services/shared/migration-inventory-schema.ts'))],durableObjects:{FIXTURE:{className:'Fixture',useSQLite:true}},r2Buckets:{ARCHIVE:'ledger'},bindings:{SOURCE:sourceNamespace,CONTROL_NS:controlNamespace,TARGET:namespace,KEY:Buffer.alloc(32,9).toString('base64'),PRIVATE_KEY:privateKey},serviceBindings:{EVIDENCE:{name:'evidence',entrypoint:'RetiredLedgerEvidenceReader'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{SEED:{name:'seed',entrypoint:'QuarantineSeedAdmin'},BOOT:{name:'control',entrypoint:'V2OperationsBootstrap'},GATE:{name:'control',entrypoint:'V2MigrationGate'},QUARANTINE:{name:'control',entrypoint:'V2QuarantineImport'},INVENTORY:{name:'control',entrypoint:'V2LegacyOperationsInventory'},EVIDENCE:{name:'evidence',entrypoint:'RetiredLedgerEvidenceAdmin'},STATUS:{name:'control',entrypoint:'V2OperationsRestore'}}}
 ]}));
 try{
  const worker=await mf.getWorker('client'),ledgerWorker=await mf.getWorker('fixture');
  const call=async(binding,method,input)=>(await(await worker.fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json());
  const ledgerCall=async(method,input)=>(await(await ledgerWorker.fetch('http://local/',{method:'POST',body:JSON.stringify({method,input})})).json());
  const counts=await mf.getR2Bucket('COUNT','fake'),count=async()=>(await counts.list()).objects.length;
  for(const [binding,method,input] of [['SEED','initialize',{}],['BOOT','bootstrap',{}],['GATE','acquire',lease],['GATE','bindEvidence',lease],...([0,8].map(offset=>['QUARANTINE','import',{lease,retirementId,offset}])),['INVENTORY','import',{lease,retirementId}]]){const x=await call(binding,method,input);assert.equal(x.ok,true,`${binding}.${method}: ${x.error}`)}
  let before=await count();const staged=await call('EVIDENCE','stage',{lease,retirementId,targetNamespace:namespace,vaultSnapshot:data.vaultSnapshot,operationsArchive:data.operationsArchive});assert.equal(staged.ok,true,staged.error);let delta=await count()-before;console.log('evidence stage instrumented invocations',delta);
  for(const method of ['prepareRetired','commitRetired','verifyRetiredStage','inspectRetiredStage']){before=await count();const x=await ledgerCall(method,{lease,retirementId});assert.equal(x.ok,true,`${method}: ${x.error}`);delta=await count()-before;console.log(method,'instrumented invocations',delta);// Allow for the initiating client, production Ledger RPC/DO, and two source DO calls. This is instrumentation, not enforcement of the provider limit.
   assert.ok(delta+5<=32,`${method} may exceed 32 invocations`);assert.equal(x.result.activationAuthorized,false)}
  const status=await call('STATUS','status',{});assert.equal(status.result.maintenance,true);assert.equal(status.result.legacyUnresolved,13);
 }finally{await mf.dispose()}
});
