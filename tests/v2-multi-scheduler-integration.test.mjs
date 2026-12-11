import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';
const loadControl=async path=>{const source=await readFile(new URL(path,import.meta.url),'utf8'),js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;return import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));};
const {V2OperationsControl}=await loadControl('../services/shared/v2-operations-control.ts'),{MultiQuarantineSeed}=await loadControl('../services/v2-quarantine-seed/src/multi-seed.ts');
const tag=x=>'hmac-sha256:v2:'+x.repeat(64),ns=x=>'sha256:'+x.repeat(64),sourceId='c'.repeat(64),head=tag('3'),retirementId='11111111-1111-1111-1111-111111111111',seedKey=Buffer.alloc(32,11).toString('base64'),rowsKey=Buffer.alloc(32,13).toString('base64'),admissionKey=Buffer.alloc(32,15).toString('base64');
function archive(){const objects=new Map();return {objects,async head(k){return objects.has(k)?{}:null;},async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async put(k,v){if(objects.has(k))return null;objects.set(k,v);return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};}
function storage(){const db=new DatabaseSync(':memory:');return {db,sql:{exec(q,...p){const s=db.prepare(q),rows=s.columns().length?s.all(...p):(s.run(...p),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}}};}
async function fixture(legacyId='shared-id',sourceRows=[{id:'shared-id',epoch:2,kind:'issuer-v2-dispatch',owner:'issuer-v2',verifier:tag('4'),completed:0}]){
 const seedArchive=archive(),journal=archive(),db=storage();let v1={retained:true,provisional:true,sourceNamespace:ns('1'),retirementId,commitment:tag('8'),unresolvedAdmissions:[{id:legacyId,epoch:1,kind:'gateway'}],quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};
 const witness={async read(){return structuredClone(v1);}},source={async observe(){return {controlId:'source-control',targetNamespace:ns('2'),objectId:sourceId,pauseSequence:5,pauseHead:head,epoch:3,admissionSet:tag('5'),rows:structuredClone(sourceRows),indexPresent:true,indexRoot:tag('6'),indexKeyId:tag('7'),historical:true,currentSourceVerified:false,quiescenceVerified:false,activationAuthorized:false};}},closure={async observe(){return {retained:true,sourceCurrentVerified:false,quiescenceVerified:false,activationAuthorized:false};}},candidate={pauseEvidence:head,priorTarget:{controlId:'source-control',targetNamespace:ns('2'),controlEpoch:2}},seed=new MultiQuarantineSeed(seedArchive,witness,source,closure,{controlId:'target-control',targetNamespace:ns('9'),legacyNamespace:ns('1'),retirementId,anchorId:'anchor',sourceControlId:'source-control',sourceNamespace:ns('2'),sourceObjectId:sourceId,pauseSequence:5,pauseHead:head,candidate,key:seedKey,encryptionKey:Buffer.alloc(32,12).toString('base64'),rowsKey});
 await seed.initialize();let corrupt=false,forgeLegacy=false,mutateOnWitness=false,lastReturned;const targetWitness={sourceNamespace:ns('1'),async read(){if(mutateOnWitness&&lastReturned?.rows[0])lastReturned.rows[0].kind='mutated-after-return';const q=await witness.read();if(forgeLegacy)q.unresolvedAdmissions[0].id='forged';return q;}},multi={async readV2(){const x=await seed.readV2();if(corrupt)x.rows[0].kind='forged';lastReturned=x;return x;}},config={controlId:'target-control',targetNamespace:ns('9'),historyKey:Buffer.alloc(32,14).toString('base64'),admissionKey,multiRowsKey:rowsKey,quarantineSeed:{sourceNamespace:ns('1'),retirementId,v2:{controlId:'source-control',targetNamespace:ns('2'),objectId:sourceId,pauseSequence:5,pauseHead:head}}};
 const control=new V2OperationsControl(db,journal,{current:()=>seed.current()},config,undefined,targetWitness,undefined,multi),lease={id:'migration',capability:'cap:v1:'+'a'.repeat(64),contextDigest:tag('a')};await control.bootstrap();lease.epoch=(await control.acquireMigration(lease)).epoch;lease.evidenceDigest=tag('b');await control.bindMigrationEvidence(lease);
 return {seed,seedArchive,journal,db,control,lease,config,targetWitness,multi,setCorrupt:x=>{corrupt=x;},setForgeLegacy:x=>{forgeLegacy=x;},setMutateOnWitness:x=>{mutateOnWitness=x;}};
}

const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const loadRotation = async file => ts.transpileModule(await readFile(new URL(file, import.meta.url), 'utf8'), options).outputText;
const url = code => `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
const codecUrl = url(await loadRotation('../services/shared/scheduler-history-v2.ts'));
const receiptUrl = url(await loadRotation('../services/shared/scheduler-history-receipt.ts'));
const indexProofUrl=url(await loadRotation('../services/shared/scheduler-index-proof.ts'));
const finalIndexCode=(await loadRotation('../services/shared/scheduler-index-closure.ts')).replace("'./scheduler-index-proof'",`'${indexProofUrl}'`).replace("'./scheduler-history-receipt'",`'${receiptUrl}'`);
const {verifyFinalIndex}=await import(url(finalIndexCode));
const replayReceiptUrl=url((await loadRotation('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'",`'${codecUrl}'`));
const targetUrl = url((await loadRotation('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'", `'${codecUrl}'`).replace("'./scheduler-history-receipt'", `'${receiptUrl}'`));
globalThis.V2TestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const base = (await loadRotation('../services/rotation/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.V2TestBase, WorkerEntrypoint = globalThis.V2TestBase, WorkflowEntrypoint = globalThis.V2TestBase;');
const baseUrl = url(base);
const rawCode = (await loadRotation('../services/rotation-v2/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.V2TestBase;')
  .replace("'../../rotation/src/index'", `'${baseUrl}'`).replace("'../../shared/scheduler-history-receipt'", `'${receiptUrl}'`)
  .replace("'../../shared/scheduler-history-v2'", `'${codecUrl}'`).replace("'../../shared/scheduler-history-target'", `'${targetUrl}'`).replace("'../../shared/scheduler-index-proof'",`'${indexProofUrl}'`).replace("'../../shared/v2-replay-receipt'",`'${replayReceiptUrl}'`);

const {RotationSchedulerV2:Scheduler,RetiredSchedulerImport}=await import(url(rawCode));
async function sqlFixture() {
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...bindings) { const statement = db.prepare(query); const rows = statement.columns().length ? statement.all(...bindings) : (statement.run(...bindings), []); return { toArray: () => rows }; } },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
    async list() { return new Map(); }, async getAlarm() { return null; }, async setAlarm() {}, async sync() {}, async getCurrentBookmark() { return 'z'; }, async onNextSessionRestoreBookmark() { return 'undo'; } };
  const calls = [], admissions = new Map(), env = { V2_OPERATIONS: { async runningEpoch(){return {epoch:1};},async fencedAbsent(){throw Error('not paused');}, async begin({ id, kind, capability }) { assert.match(capability, /^cap:v1:[0-9a-f]{64}$/); calls.push(['begin', id]); const value={id,kind,epoch:1,capability}; admissions.set(id,{...value,state:'active'}); return value; }, async assertEpoch(input) { assert.match(input.capability, /^cap:v1:[0-9a-f]{64}$/); calls.push(['assert', input.id]); }, async finish(input) { assert.match(input.capability, /^cap:v1:[0-9a-f]{64}$/); calls.push(['finish', input.id]); admissions.get(input.id).state='completed'; }, async reconcile(input) { const row=admissions.get(input.id); if (!row) return {state:'absent'}; assert.equal(input.capability,row.capability); return {state:row.state,epoch:row.epoch}; } },
    DELTA_AUTHORITY: { async recordSchedulerDelta(input) { calls.push(['record', input]); return { revision: input.revision, digest: 'hmac-sha256:v2:' + 'd'.repeat(64) }; } }, RESTORE_CONTROL: {} };
  Object.assign(env,{INDEX_OBSERVATION_KEY:Buffer.alloc(32,22).toString('base64'),RESTORE_OBSERVATION_KEY:Buffer.alloc(32,23).toString('base64')});
  let init; const ctx = { storage, id:{toString(){return 'c'.repeat(64);}}, blockConcurrencyWhile(fn) { init = fn(); }, abort(reason) { throw new Error(reason); } };
  const scheduler = new Scheduler(ctx, env); await init;
  return { db, storage, env, calls, scheduler };
}


async function integrated(sourceRows){
 const c=await fixture('shared-id',sourceRows),s=await sqlFixture(),exportId='22222222-2222-4222-8222-222222222222';
 const flags={provisional:true,quiescenceVerified:false,currentSourceVerified:false,topologyVerified:false,archiveInventoryComplete:false,restoreAuthorized:false,activationAuthorized:false};
 const start={cursor:'cursor0',end:1,sourceNamespace:ns('1'),retirementId,bookmark:'bookmark',epoch:1,quarantineCommitment:tag('8'),manifestTag:tag('9'),unresolvedAdmissions:[{id:'shared-id',epoch:1,kind:'gateway'}],...flags};
 const job={id:'job1',path:'access/test',state:'complete',job:JSON.stringify({jobId:'job1',path:'access/test',state:'complete',accountId:'account',serviceTokenId:'token'})};
 const snapshot=JSON.stringify({schedules:[],pendingSchedules:[],jobs:[job],adoption:[]}),journal=archive();
 Object.assign(s.env,{RETIRED_IMPORT_ENABLED:'true',RETIRED_MULTI_IMPORT_ENABLED:'true',RETIRED_TARGET_OBJECT_ID:'c'.repeat(64),RETIRED_SOURCE_NAMESPACE:ns('1'),RETIRED_CONTROL_TARGET:ns('9'),RETIRED_IMPORT_KEY:Buffer.alloc(32,63).toString('base64'),RETIRED_IMPORT_JOURNAL:journal,
 RETIRED_EXPORT:{async readStart(){return structuredClone(start);},async readNext(){return {cursor:'cursor1',record:{revision:1,snapshot,archive:JSON.stringify({revision:1,snapshot})},...flags};}},
 RETIRED_GATE:{assertImported:x=>c.control.assertQuarantineImported(x)},RETIRED_MULTI_GATE:{assertCombinedImported:x=>c.control.assertMultiQuarantineImported(x)},RETIRED_CHECKPOINT_ENABLED:'true',RETIRED_CHECKPOINT_PREPARED:{async assert(){throw Error('checkpoint must not be reached');}}});
 return {c,s,start,exportId,journal,close(){c.db.db.close();s.db.close();}};
}

async function importBoth(f){
 const {control,lease}=f.c;
 await control.importQuarantinedAdmissions({lease,retirementId,offset:0});
 await control.importMultiSourceAdmissions({lease,offset:0});
}

async function oldImporter(f){
 const code=(await loadRotation('./fixtures/rotation-v2-before-local-stop.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint = globalThis.V2TestBase;').replace("'../../rotation/src/index'",`'${baseUrl}'`).replace("'../../shared/scheduler-history-receipt'",`'${receiptUrl}'`).replace("'../../shared/scheduler-history-v2'",`'${codecUrl}'`).replace("'../../shared/scheduler-history-target'",`'${targetUrl}'`).replace("'../../shared/scheduler-index-proof'",`'${indexProofUrl}'`).replace("'../../shared/v2-replay-receipt'",`'${replayReceiptUrl}'`);
 const {RetiredSchedulerImport:OldImporter}=await import(url(code));
 return new OldImporter(f.s.storage,f.journal,f.s.env.RETIRED_EXPORT,f.s.env.RETIRED_GATE,f.s.env.RETIRED_IMPORT_KEY,'c'.repeat(64),'true',ns('1'),ns('9'));
}

// Exercise the real control entrypoint and its service bindings with a
// synthetic prepared SQLite state and matching retained journal.
async function workerSealRouting(f,lease,publicKey,seal){
 const control=(await loadRotation('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'"),shared=await loadRotation('../services/shared/v2-operations-control.ts');
 const seed=await f.c.seed.current(),json=value=>JSON.stringify(JSON.stringify(value));
 const mocks=`import {WorkerEntrypoint} from 'cloudflare:workers';let good=0,legacy=0,wrong=0;const value=JSON.parse(${json(seal)});export class History extends WorkerEntrypoint{current(){return JSON.parse(${json(seed)});}}export class Good extends WorkerEntrypoint{observe(){good++;return structuredClone(value);}}export class Legacy extends WorkerEntrypoint{observe(){legacy++;return structuredClone(value);}}export class Wrong extends WorkerEntrypoint{observe(){wrong++;return {...structuredClone(value),proof:'wrong'};}}export class Counts extends WorkerEntrypoint{status(){return {good,legacy,wrong};}}export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,value:await env[x.binding][x.method](x.input)})}catch(e){return Response.json({ok:false,error:String(e)})}}};`;
 const modules=[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:shared}];
 const bindings={CONTROL_ID:f.c.config.controlId,TARGET_NAMESPACE:f.c.config.targetNamespace,HISTORY_KEY:f.c.config.historyKey,ADMISSION_KEY:f.c.config.admissionKey,QUARANTINE_SEED_ENABLED:'true',QUARANTINE_IMPORT_ENABLED:'true',QUARANTINE_SOURCE_NAMESPACE:ns('1'),QUARANTINE_SEED_RETIREMENT_ID:retirementId,MULTI_SEED_ENABLED:'true',MULTI_IMPORT_ENABLED:'true',MULTI_ROWS_KEY:rowsKey,MULTI_SOURCE_CONTROL_ID:'source-control',MULTI_SOURCE_NAMESPACE:ns('2'),MULTI_SOURCE_OBJECT_ID:sourceId,MULTI_PAUSE_SEQUENCE:'5',MULTI_PAUSE_HEAD:head,RETIRED_CHECKPOINT_ENABLED:'true',RETIRED_CHECKPOINT_SCHEDULER_ID:sourceId,RETIRED_CHECKPOINT_PUBLIC_KEY:publicKey};
 const workers=['good','missing','wrong'].map(mode=>({name:`control-${mode}`,compatibilityDate:'2026-11-30',modules,durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:`control-${mode}`},bindings,serviceBindings:{HISTORY:{name:'mocks',entrypoint:'History'},RETIRED_CHECKPOINT_SEAL:{name:'mocks',entrypoint:'Legacy'},...(mode==='missing'?{}:{RETIRED_MULTI_CHECKPOINT_SEAL:{name:'mocks',entrypoint:mode==='good'?'Good':'Wrong'}})}}));
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[{name:'mocks',modules:true,script:mocks,compatibilityDate:'2026-11-30'},...workers,{name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{GOOD:{name:'control-good',entrypoint:'V2RetiredCheckpointAdmin'},MISSING:{name:'control-missing',entrypoint:'V2RetiredCheckpointAdmin'},WRONG:{name:'control-wrong',entrypoint:'V2RetiredCheckpointAdmin'},FINAL:{name:'control-good',entrypoint:'V2RetiredCheckpointFinal'},COUNTS:{name:'mocks',entrypoint:'Counts'}}}]}));
 try{
  const state=f.c.db.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,rows=f.c.db.sql.exec('SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions').toArray();
  for(const mode of ['good','missing','wrong']){const name=`control-${mode}`,bucket=await mf.getR2Bucket('CONTROL_ARCHIVE',name);for(const [key,value] of f.c.journal.objects)await bucket.put(key,value);const ns=await mf.getDurableObjectNamespace('CONTROL',name);await assert.rejects(ns.getByName('control').status(),/bootstrapped/);const storage=await mf.unsafeGetDurableObjectStorage(name,'ControlState',{name:'control'});await storage.exec('INSERT INTO v2_control VALUES(1,?)',state);for(const row of rows)await storage.exec('INSERT INTO v2_control_admissions VALUES(?,?,?,?,?,?)',row.id,row.epoch,row.kind,row.owner,row.verifier,row.completed);}
  const worker=await mf.getWorker('client'),call=async(binding,method,input)=>await(await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})})).json(),input={lease,exportId:f.exportId};
  const missing=await call('MISSING','complete',input);assert.equal(missing.ok,false);assert.match(missing.error,/multi-source retired seal unavailable/);
  const wrong=await call('WRONG','complete',input);assert.equal(wrong.ok,false);assert.match(wrong.error,/retired seal differs/);
  const good=await call('GOOD','complete',input);assert.equal(good.ok,true,good.error);assert.equal(good.value.activationAuthorized,false);
  const final=await call('FINAL','observe',input);assert.equal(final.ok,true,final.error);assert.equal(final.value.proof,seal.proof);
  const counts=(await call('COUNTS','status',{})).value;assert.equal(counts.legacy,0);assert.equal(counts.wrong,1);assert.ok(counts.good>=3);
 }finally{await mf.dispose();}
}

test('real multi-source proof gates real Scheduler history import and keeps checkpoint closed',async()=>{
 const f=await integrated();try{
  const {control,lease}=f.c,op={exportId:f.exportId,lease};
  await assert.rejects(f.s.scheduler.retiredBegin(op),/imported set differs/);
  await control.importQuarantinedAdmissions({lease,retirementId,offset:0});
  await assert.rejects(f.s.scheduler.retiredBegin(op),/imported set differs/);
  await control.importMultiSourceAdmissions({lease,offset:0});
  assert.equal((await f.s.scheduler.retiredBegin(op)).phase,'importing');
  const persisted=JSON.parse(f.s.db.prepare('SELECT state FROM v2_retired_import').get().state);
  assert.equal(persisted.version,'cygnus.retired-scheduler-import.multi.v1');assert.match(persisted.multiSeedDigest,/^hmac-sha256:v2:/);
  assert.equal((await f.s.scheduler.retiredNext({lease})).phase,'prepared');
  const committed=await f.s.scheduler.retiredCommit({lease});assert.equal(committed.phase,'complete');assert.equal(committed.activationAuthorized,false);
  assert.equal((await f.s.scheduler.retiredHistoricalJob({lease,jobId:'job1'})).job.id,'job1');
  await assert.rejects(f.s.scheduler.retiredProjection({lease}),/unavailable/);
  await assert.rejects(f.s.scheduler.retiredSeal({lease,proof:'forged'}),/unavailable/);
  f.s.env.RETIRED_MULTI_IMPORT_ENABLED='false';await assert.rejects(f.s.scheduler.retiredStatus({lease}),/unavailable/);
 }finally{f.close();}
});

test('multi-source checkpoint binds both quarantines through prepare, Scheduler seal, and Operations completion',async()=>{
 const f=await integrated();let verifierStore,genesisStore;try{
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
  f.s.env.RETIRED_CHECKPOINT_PUBLIC_KEY=publicKey;
  const bridge={schedulerObjectId:()=>sourceId,publicKey:()=>publicKey,readStart:x=>f.s.env.RETIRED_EXPORT.readStart(x),observe:()=>{throw Error('legacy seal must not be called');},observeMulti:x=>f.s.scheduler.retiredMultiSealObservation(x)};
  f.c.control=new V2OperationsControl(f.c.db,f.c.journal,{current:()=>f.c.seed.current()},f.c.config,undefined,f.c.targetWitness,bridge,f.c.multi);
  f.s.env.RETIRED_CHECKPOINT_PREPARED={assert:x=>f.c.control.assertRetiredPrepared(x)};
  const {control,lease}=f.c;await importBoth(f);
  await f.s.scheduler.retiredBegin({exportId:f.exportId,lease});await f.s.scheduler.retiredNext({lease});await f.s.scheduler.retiredCommit({lease});
  const projection=await f.s.scheduler.retiredMultiProjection({lease});
  const context=await control.captureRetiredMultiCheckpointContext({lease,exportId:f.exportId});
  assert.equal(projection.state.multiSeedDigest,context.multiSeedDigest);assert.equal(context.totalAdmissions,2);assert.equal(context.indexEnforced,false);
  const fields=['cygnus.retired-scheduler.checkpoint.multi.v1',sourceId,f.exportId,context,projection.projection,projection.state.head,projection.state.cursor,projection.state.revision];
  const sign=async fields=>'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  const verifierCode=(await loadRotation('../services/retired-multi-checkpoint-verifier/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.V2TestBase,WorkerEntrypoint=globalThis.V2TestBase;').replace("'../../shared/scheduler-history-target'",`'${targetUrl}'`);
  const {MultiVerifier}=await import(url(verifierCode));verifierStore=storage();
  const verifier=new MultiVerifier({storage:verifierStore,id:{toString:()=> 'test-verifier'}},{MULTI_VERIFIER:{idFromName:()=>({toString:()=> 'test-verifier'})},MULTI_ENABLED:'true',MULTI_TARGET_OBJECT_ID:sourceId,MULTI_SOURCE_NAMESPACE:ns('1'),MULTI_CONTROL_TARGET:ns('9'),MULTI_JOURNAL_KEY:Buffer.alloc(32,91).toString('base64'),MULTI_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),MULTI_PUBLIC_KEY:publicKey,MULTI_JOURNAL:archive(),MULTI_SOURCE:f.s.env.RETIRED_EXPORT,MULTI_TARGET:{observe:x=>f.s.scheduler.retiredMultiProjection(x)},MULTI_GATE:{context:x=>control.captureRetiredMultiCheckpointContext(x)}});
  await verifier.begin({exportId:f.exportId,lease});await verifier.next({lease});await verifier.prepare({lease});const {proof}=await verifier.finish({lease});
  const wrong=[...fields];wrong[0]='cygnus.retired-scheduler.checkpoint.v1';await assert.rejects(control.prepareRetiredCheckpoint({lease,proof:JSON.stringify([...wrong,await sign(wrong)])}));
  const changed=structuredClone(fields);changed[3].multiSeedIdentity.v2.indexRoot=tag('f');await assert.rejects(control.prepareRetiredCheckpoint({lease,proof:JSON.stringify([...changed,await sign(changed)])}));
  const {V2OperationsControl:PriorControl}=await loadControl('./fixtures/v2-operations-control-before-completed-claims.ts');
  const old=new PriorControl(f.c.db,f.c.journal,{current:()=>f.c.seed.current()},f.c.config,undefined,f.c.targetWitness,bridge,f.c.multi);
  assert.equal((await old.status()).maintenance,true);
  const stale=f.c.db.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  const prepared=await control.prepareRetiredCheckpoint({lease,proof});assert.equal(prepared.prepared,true);assert.equal(prepared.activationAuthorized,false);
  const last=JSON.parse(f.c.db.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.equal(JSON.parse(last.lastBody)[0],'cygnus.v2-operations.control-event.v18-multi-checkpoint');
  await assert.rejects(old.status(),/current event differs/);
  await assert.rejects(f.s.scheduler.retiredSeal({lease,proof}),/unavailable/);
  assert.equal((await f.s.scheduler.retiredMultiSeal({lease,proof})).sealed,true);
  await workerSealRouting(f,lease,publicKey,await f.s.scheduler.retiredMultiSealObservation({exportId:f.exportId}));
  const multiObserve=bridge.observeMulti;bridge.observeMulti=undefined;
  await assert.rejects(control.completeRetiredCheckpoint({lease,exportId:f.exportId}),/multi-source retired seal unavailable/);
  bridge.observeMulti=multiObserve;
  const completed=await control.completeRetiredCheckpoint({lease,exportId:f.exportId});assert.equal(completed.completed,true);assert.equal(completed.activationAuthorized,false);
  assert.equal((await control.observeRetiredCheckpointFinal({lease,exportId:f.exportId})).proof,proof);
  await assert.rejects(control.captureRetiredCheckpointContext({lease,exportId:f.exportId}));
  // Continue through actual genesis, archive observer, retained control fence,
  // seed closure and successor choice. Source/activation evidence is synthetic.
  const genesisCode=(await loadRotation('../services/retired-history-genesis/src/multi.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.V2TestBase,WorkerEntrypoint=globalThis.V2TestBase;');
  const {RetiredMultiHistoryGenesis}=await import(url(genesisCode));genesisStore=storage();genesisStore.list=async()=>new Map();genesisStore.getAlarm=async()=>null;
  const genesisArchive=archive(),genesisKey=Buffer.alloc(32,92).toString('base64');
  const genesis=new RetiredMultiHistoryGenesis({storage:genesisStore,id:{toString:()=> 'genesis-test'}},{MULTI_GENESIS:{idFromName:()=>({toString:()=> 'genesis-test'})},MULTI_ENABLED:'true',MULTI_TARGET_NAMESPACE:ns('9'),MULTI_TARGET_OBJECT_ID:sourceId,MULTI_GENESIS_KEY:genesisKey,MULTI_CHECKPOINT_PUBLIC_KEY:publicKey,MULTI_JOURNAL:genesisArchive,MULTI_SEED:f.c.seed,MULTI_CONTROL:{observe:x=>control.observeRetiredCheckpointFinal(x)},MULTI_TARGET:{observe:x=>f.s.scheduler.retiredMultiSealObservation(x)},MULTI_SOURCE:f.s.env.RETIRED_EXPORT});
  await genesis.begin({lease,exportId:f.exportId});assert.equal((await genesis.commit({lease,exportId:f.exportId})).activationAuthorized,false);
  const {observeMultiRetiredCheckpoint}=await loadControl('../services/v2-successor-choice/src/retired-multi.ts');
  const retired={observe:x=>observeMultiRetiredCheckpoint(genesisArchive,f.c.journal,f.c.seed,{targetNamespace:ns('9'),controlId:'target-control',schedulerId:sourceId,genesisKey,controlKey:f.c.config.historyKey,checkpointPublicKey:publicKey},x)};
  assert.equal((await retired.observe(lease)).seed.kind,'quarantine-seed-v2');
  const {ControlRetirementFence}=await loadControl('../services/v2-control-retirement-fence/src/fence.ts');
  const fence=new ControlRetirementFence(f.c.journal,{controlId:'target-control',targetNamespace:ns('9'),predecessorSeq:completed.seq,predecessorHead:completed.head,controlKey:f.c.config.historyKey,fenceKey:Buffer.alloc(32,93).toString('base64'),fenceId:'fence',multiCheckpoint:true,checkpointPublicKey:publicKey});
  await fence.fence();const {SeedClosure}=await loadControl('../services/v2-seed-closure/src/closure.ts');
  const closure=new SeedClosure(archive(),{operations:{observe:x=>fence.observeBound(x,f.c.config.admissionKey)},seed:f.c.seed,retired},{targetNamespace:ns('9'),controlId:'target-control',fenceId:'fence',key:Buffer.alloc(32,94).toString('base64'),multi:true});
  assert.equal((await closure.record(lease)).activationAuthorized,false);
  const {SuccessorChoice}=await loadControl('../services/v2-successor-choice/src/choice.ts'),targetObject=n=>({worker:'worker'+n,className:'Object'+n,objectId:n.repeat(64),versionId:'33333333-3333-4333-8333-333333333333'});
  const choice=new SuccessorChoice(archive(),closure,retired,{sourceNamespace:ns('9'),sourceControlId:'target-control',sourceGeneration:lease.epoch,closureFenceId:'fence',closureScope:'control-slot-and-quarantine-seed',retiredSchedulerId:sourceId,targets:{accountId:'a'.repeat(32),scheduler:targetObject('1'),operations:targetObject('2'),history:targetObject('3'),vault:targetObject('4')},key:Buffer.alloc(32,95).toString('base64')});
  assert.equal((await choice.select(lease)).activationAuthorized,false);assert.equal((await choice.observeContext(lease)).retired.seed.kind,'quarantine-seed-v2');
  // Replay uses the actual retained import and re-observes the real choice;
  // the source and activation fixture remain synthetic.
  const replayCode=(await loadRotation('../services/retired-multi-full-replay/src/replay.ts')).replace("'../../shared/scheduler-history-target'",`'${targetUrl}'`),{RetiredMultiFullReplay}=await import(url(replayCode)),progress=archive();
  const replay=new RetiredMultiFullReplay(f.journal,progress,{source:f.s.env.RETIRED_EXPORT,choice},{targetNamespace:ns('9'),sourceNamespace:ns('1'),objectId:sourceId,exportId:f.exportId,importKey:f.s.env.RETIRED_IMPORT_KEY,replayKey:Buffer.alloc(32,96).toString('base64'),encryptionKey:Buffer.alloc(32,97).toString('base64'),checkpointPublicKey:publicKey});
  assert.equal((await replay.begin(lease)).activationAuthorized,false);assert.equal((await replay.next({revision:1,lease})).complete,true);
  const replayed=await replay.finish(lease);assert.equal(replayed.capturedExportReplayed,true);assert.equal(replayed.activationAuthorized,false);
  const report=await replay.observeReport(lease);assert.equal(report.reportDigest,replayed.reportDigest);assert.equal(report.sourceCurrentVerified,false);
  const {RetiredSuccessorRoot}=await loadControl('../services/v2-retired-successor-history/src/root.ts'),rootArchive=archive(),rootConfig={sourceNamespace:ns('9'),sourceControlId:'target-control',sourceGeneration:lease.epoch,accountId:'a'.repeat(32),historyTarget:targetObject('3'),key:Buffer.alloc(32,98).toString('base64'),multi:true};
  const root=new RetiredSuccessorRoot(rootArchive,replay,rootConfig,'3'.repeat(64)),rootResult=await root.record(lease);
  assert.equal(rootResult.format,'cygnus.retired-successor-history.multi.v1');assert.equal(rootResult.multiSeedDigest,context.multiSeedDigest);assert.equal(rootResult.indexEnforced,false);assert.equal(rootResult.activationAuthorized,false);
  assert.equal((await root.current(lease)).digest,rootResult.digest);
  const alteredReport={async observeReport(x){const r=await replay.observeReport(x);r.multiSeedIdentity.v2.indexRoot=tag('f');return r;}};
  await assert.rejects(new RetiredSuccessorRoot(rootArchive,alteredReport,rootConfig,'3'.repeat(64)).current(lease),/unavailable/);
  await assert.rejects(new RetiredSuccessorRoot(archive(),replay,{...rootConfig,multi:false},'3'.repeat(64)).record(lease),/unavailable/);
  assert.throws(()=>new RetiredSuccessorRoot(archive(),replay,rootConfig,'4'.repeat(64)),/unavailable/);
  const reportBody=progress.objects.get(report.reportKey);progress.objects.set(report.reportKey,reportBody+' ');await assert.rejects(replay.observeReport(lease),/unavailable/);progress.objects.set(report.reportKey,reportBody);
  const replayConfig={targetNamespace:ns('9'),sourceNamespace:ns('1'),objectId:sourceId,exportId:f.exportId,importKey:f.s.env.RETIRED_IMPORT_KEY,replayKey:Buffer.alloc(32,96).toString('base64'),encryptionKey:Buffer.alloc(32,97).toString('base64'),checkpointPublicKey:publicKey};
  for(const alter of ['identity','signature','proof-domain']){const forgedChoice={async observeContext(x){const value=await choice.observeContext(x);if(alter==='identity')value.retired.seed.identity.v2.pauseHead=tag('f');else{const p=JSON.parse(value.retired.checkpointProof);if(alter==='signature')p[8]='ecdsa-p256-sha256:'+'0'.repeat(128);else p[0]='cygnus.retired-scheduler.checkpoint.v1';value.retired.checkpointProof=JSON.stringify(p);}return value;}};const rejected=new RetiredMultiFullReplay(f.journal,archive(),{source:f.s.env.RETIRED_EXPORT,choice:forgedChoice},replayConfig);await assert.rejects(rejected.begin(lease),/unavailable/);}
  const alteredSource={readStart:x=>f.s.env.RETIRED_EXPORT.readStart(x),async readNext(x){const value=await f.s.env.RETIRED_EXPORT.readNext(x),snapshot=JSON.parse(value.record.snapshot);snapshot.jobs[0].state='superseded';const job=JSON.parse(snapshot.jobs[0].job);job.state='superseded';snapshot.jobs[0].job=JSON.stringify(job);value.record.snapshot=JSON.stringify(snapshot);value.record.archive=JSON.stringify({revision:value.record.revision,snapshot:value.record.snapshot});return value;}};
  const wrongSource=new RetiredMultiFullReplay(f.journal,archive(),{source:alteredSource,choice},replayConfig);await wrongSource.begin(lease);await assert.rejects(wrongSource.next({revision:1,lease}),/unavailable/);
  // Simulated stale local projection with its newer retained journal intact.
  f.c.db.sql.exec('UPDATE v2_control SET state=? WHERE id=1',stale);
  await assert.rejects(old.status(),/journal rollback/);await assert.rejects(control.status(),/journal rollback/);
 }finally{genesisStore?.db.close();verifierStore?.db.close();f.close();}
});

test('multi-source Scheduler rejects altered inventories, binding, lease and result flags',async()=>{
 const f=await integrated();try{
  const {control,lease}=f.c;await control.importQuarantinedAdmissions({lease,retirementId,offset:0});await control.importMultiSourceAdmissions({lease,offset:0});
  const bind={lease,retirementId,sourceNamespace:ns('1'),targetNamespace:ns('9'),commitment:tag('8'),unresolvedAdmissions:structuredClone(f.start.unresolvedAdmissions)};
  const result=await control.assertMultiQuarantineImported(bind);assert.equal(result.legacyImported,true);assert.equal(result.sourceV2Imported,true);assert.equal(result.indexEnforced,false);assert.equal(result.sourceCurrentVerified,false);assert.equal(result.activationAuthorized,false);
  for(const changed of [{...bind,targetNamespace:ns('2')},{...bind,commitment:tag('7')},{...bind,unresolvedAdmissions:[{...bind.unresolvedAdmissions[0],id:'wrong'}]},{...bind,lease:{...lease,capability:'cap:v1:'+'e'.repeat(64)}}])await assert.rejects(control.assertMultiQuarantineImported(changed));
  f.c.setForgeLegacy(true);await assert.rejects(control.assertMultiQuarantineImported(bind));f.c.setForgeLegacy(false);
  f.c.setCorrupt(true);await assert.rejects(control.assertMultiQuarantineImported(bind));f.c.setCorrupt(false);
  const real=f.s.env.RETIRED_MULTI_GATE;f.s.env.RETIRED_MULTI_GATE={async assertCombinedImported(x){return {...await real.assertCombinedImported(x),indexEnforced:true};}};
  await assert.rejects(f.s.scheduler.retiredBegin({exportId:f.exportId,lease}),/unavailable/);f.s.env.RETIRED_MULTI_GATE=real;
  f.c.setMutateOnWitness(true);assert.equal((await control.assertMultiQuarantineImported(bind)).matched,true);
  await f.s.scheduler.retiredBegin({exportId:f.exportId,lease});
  f.c.db.db.prepare("DELETE FROM v2_control_admissions WHERE owner='source-v2-quarantine'").run();
  await assert.rejects(f.s.scheduler.retiredNext({lease}));
 }finally{f.close();}
});

test('older v1 importer cannot consume the authenticated multi-source state',async()=>{
 const f=await integrated();try{
  const {control,lease}=f.c;await control.importQuarantinedAdmissions({lease,retirementId,offset:0});await control.importMultiSourceAdmissions({lease,offset:0});await f.s.scheduler.retiredBegin({exportId:f.exportId,lease});
  const old=await oldImporter(f);
  await assert.rejects(old.status({lease}),/unavailable/);
  const path=[...f.c.seedArchive.objects.keys()].find(k=>k.endsWith('-multi-rows.json'));f.c.seedArchive.objects.delete(path);await assert.rejects(f.s.scheduler.retiredNext({lease}));
 }finally{f.close();}
});

test('old importer cannot initialize before the v15 target through the legacy gate',async()=>{
 const f=await integrated();try{
  await importBoth(f);const old=await oldImporter(f),lease=f.c.lease;
  await assert.rejects(old.begin({exportId:f.exportId,lease}),/multi-source combined proof unavailable/);
  assert.equal(f.s.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_retired_import'").get().n,0);
  assert.equal(f.journal.objects.size,0);
  assert.equal((await f.s.scheduler.retiredBegin({exportId:f.exportId,lease})).phase,'importing');
 }finally{f.close();}
});

test('pending import retries an interrupted claim and resolves a lost R2 acknowledgement',async()=>{
 const f=await integrated();try{
  await importBoth(f);const lease=f.c.lease;await f.s.scheduler.retiredBegin({exportId:f.exportId,lease});
  const put=f.journal.put.bind(f.journal);let mode='before';
  f.journal.put=async(k,v,options)=>{
   if(mode==='before'){mode='after';throw Error('write interrupted');}
   if(mode==='after'){mode='done';await put(k,v,options);throw Error('acknowledgement lost');}
   return put(k,v,options);
  };
  await assert.rejects(f.s.scheduler.retiredNext({lease}),/unavailable/);
  const pending=f.s.db.prepare('SELECT state,pending FROM v2_retired_import').get();
  assert.ok(pending.pending);assert.equal(JSON.parse(pending.state).seq,0);
  assert.equal((await f.s.scheduler.retiredNext({lease})).phase,'prepared');
  assert.equal(f.s.db.prepare('SELECT pending FROM v2_retired_import').get().pending,pending.pending);
  assert.equal((await f.s.scheduler.retiredNext({lease})).phase,'prepared');
  assert.equal((await f.s.scheduler.retiredCommit({lease})).phase,'complete');
  assert.equal((await f.s.scheduler.retiredStatus({lease})).revision,1);
 }finally{f.close();}
});

test('pending import cannot overwrite or commit a conflicting journal claim',async()=>{
 const f=await integrated();try{
  await importBoth(f);const lease=f.c.lease;await f.s.scheduler.retiredBegin({exportId:f.exportId,lease});
  const put=f.journal.put.bind(f.journal);f.journal.put=async()=>{throw Error('write interrupted');};
  await assert.rejects(f.s.scheduler.retiredNext({lease}),/unavailable/);
  const genesis=[...f.journal.objects.keys()][0],claim=genesis.replace('00000000.json','00000001.json');
  f.journal.objects.set(claim,'conflicting late write');f.journal.put=put;
  await assert.rejects(f.s.scheduler.retiredNext({lease}),/unavailable/);
  await assert.rejects(f.s.scheduler.retiredCommit({lease}),/unavailable/);
  assert.equal(f.journal.objects.get(claim),'conflicting late write');
  assert.equal(JSON.parse(f.s.db.prepare('SELECT state FROM v2_retired_import').get().state).seq,0);
 }finally{f.close();}
});

test('lost commit acknowledgement is observable and a stale SQLite snapshot is rejected',async()=>{
 const f=await integrated();try{
  await importBoth(f);const lease=f.c.lease;await f.s.scheduler.retiredBegin({exportId:f.exportId,lease});
  const stale=f.s.db.prepare('SELECT state FROM v2_retired_import').get().state;
  await f.s.scheduler.retiredNext({lease});
  const transaction=f.s.storage.transactionSync.bind(f.s.storage);let loseAck=true;
  f.s.storage.transactionSync=fn=>{const result=transaction(fn);if(loseAck){loseAck=false;throw Error('commit acknowledgement lost');}return result;};
  await assert.rejects(f.s.scheduler.retiredCommit({lease}),/commit acknowledgement lost/);
  assert.equal((await f.s.scheduler.retiredStatus({lease})).phase,'complete');
  await assert.rejects(f.s.scheduler.retiredCommit({lease}),/unavailable/);
  // Model restoration of the pre-import SQLite projection while retaining its journal.
  f.s.db.exec('DELETE FROM v2_retired_jobs; DELETE FROM jobs');
  f.s.db.prepare('UPDATE v2_retired_import SET state=?,pending=NULL').run(stale);
  await assert.rejects(f.s.scheduler.retiredStatus({lease}),/unavailable/);
  await assert.rejects(f.s.scheduler.retiredNext({lease}),/unavailable/);
 }finally{f.close();}
});

test('multi-source proof requires both complete inventories even with zero v2 rows',async()=>{
 const f=await fixture('legacy-only',[]);try{
  const {lease,control}=f,bind={lease,retirementId,sourceNamespace:ns('1'),targetNamespace:ns('9'),commitment:tag('8'),unresolvedAdmissions:[{id:'legacy-only',epoch:1,kind:'gateway'}]};
  await control.importMultiSourceAdmissions({lease,offset:0});await assert.rejects(control.assertMultiQuarantineImported(bind),/imported set differs/);
  await control.importQuarantinedAdmissions({lease,retirementId,offset:0});assert.equal((await control.assertMultiQuarantineImported(bind)).matched,true);
  f.db.db.prepare("INSERT INTO v2_control_admissions (id,epoch,kind,owner,verifier,completed) VALUES ('unexpected',1,'source-v2-admission','source-v2-quarantine',?,2)").run(tag('f'));
  await assert.rejects(control.assertMultiQuarantineImported(bind));
 }finally{f.db.db.close();}
});

test('Scheduler cannot start between multi-source batches',async()=>{
 const rows=Array.from({length:9},(_,i)=>({id:`source-${String(i).padStart(2,'0')}`,epoch:2,kind:'issuer-v2-dispatch',owner:'issuer-v2',verifier:tag('4'),completed:0}));
 const f=await integrated(rows);try{
  const {control,lease}=f.c;await control.importQuarantinedAdmissions({lease,retirementId,offset:0});
  assert.equal((await control.importMultiSourceAdmissions({lease,offset:0})).complete,false);
  await assert.rejects(f.s.scheduler.retiredBegin({exportId:f.exportId,lease}),/imported set differs/);
  assert.equal((await control.importMultiSourceAdmissions({lease,offset:8})).complete,true);
  assert.equal((await f.s.scheduler.retiredBegin({exportId:f.exportId,lease})).phase,'importing');
 }finally{f.close();}
});
