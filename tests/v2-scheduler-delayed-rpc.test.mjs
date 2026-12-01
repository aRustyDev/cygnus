import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

// Test-only signed bootstrap and activation; production activation is absent.
test('maintenance recovery waits for the exact delayed immutable authority write', async () => {
  const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
  const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),opts).outputText;
  const receiptSource=await load('../services/shared/scheduler-history-receipt.ts');
  const {verifyMigrationEvidence}=await import('data:text/javascript;base64,'+Buffer.from(receiptSource).toString('base64'));
  const codecSource=await load('../services/shared/scheduler-history-v2.ts');
  const {createSchedulerHistorySegment}=await import('data:text/javascript;base64,'+Buffer.from(codecSource).toString('base64'));
  const historyKey=Buffer.alloc(32,11).toString('base64'),admissionKey=Buffer.alloc(32,12).toString('base64');
  const base={sourceNamespace:'sha256:'+'a'.repeat(64),targetNamespace:'sha256:'+'b'.repeat(64),migrationId:'migration-one',epoch:3,keyId:'key-one'};
  const enc=new TextEncoder(), hex=data=>Buffer.from(data).toString('hex');
  const hkey=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const mac=async fields=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',hkey,enc.encode(JSON.stringify(fields))));
  const akey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const rkey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const archiveEvidenceKey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),archiveEvidencePublic=Buffer.from(await crypto.subtle.exportKey('spki',archiveEvidenceKey.publicKey)).toString('base64'),archiveEvidencePrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',archiveEvidenceKey.privateKey)).toString('base64');
  const postKey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),postPublic=Buffer.from(await crypto.subtle.exportKey('spki',postKey.publicKey)).toString('base64'),postPrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',postKey.privateKey)).toString('base64');
  const sign=async(key,fields)=>'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,enc.encode(JSON.stringify(fields))));
  const keyCommitment=await mac(['cygnus.scheduler-migration.history-key-commitment.v1',base.sourceNamespace,base.targetNamespace,base.migrationId,base.keyId]);
  const anchorFields=['cygnus.scheduler-migration.high-water-anchor.v2','anchor-one','anchor-key',base.sourceNamespace,base.targetNamespace,base.migrationId,base.epoch,base.keyId,keyCommitment,2,'ops-bookmark','scheduler-bookmark','admission','sha256:'+'f'.repeat(64)];
  const snapshot=JSON.stringify({schedules:[],pendingSchedules:[],jobs:[],adoption:[]});
  const segment1=await createSchedulerHistorySegment({...base,firstRevision:1,previousCommitment:null},[{revision:1,snapshot}],historyKey);
  const segment2=await createSchedulerHistorySegment({...base,firstRevision:2,previousCommitment:JSON.parse(segment1).at(-1)},[{revision:2,snapshot}],historyKey);
  const anchorSig=await sign(akey,anchorFields), finalCommitment=JSON.parse(segment2).at(-1);
  const receiptFields=['cygnus.scheduler-migration.completion-receipt.v1','anchor-one',base.sourceNamespace,base.targetNamespace,base.migrationId,base.epoch,base.keyId,2,finalCommitment,anchorSig,'receipt-key'];
  const anchor=JSON.stringify([...anchorFields,anchorSig]),receipt=JSON.stringify([...receiptFields,await sign(rkey,receiptFields)]);
  const genesis=await mac(['cygnus.scheduler-history.authority-event.v1','genesis',base.sourceNamespace,base.targetNamespace,base.migrationId,'anchor-one',2,finalCommitment,anchor,receipt]);
  const anchorPublic=Buffer.from(await crypto.subtle.exportKey('spki',akey.publicKey)).toString('base64'),receiptPublic=Buffer.from(await crypto.subtle.exportKey('spki',rkey.publicKey)).toString('base64');
  const evidence=await verifyMigrationEvidence(anchor,receipt,{...base,anchorId:'anchor-one',anchorKeyId:'anchor-key',anchorPublicKey:anchorPublic,receiptKeyId:'receipt-key',receiptPublicKey:receiptPublic,historyKey});
  const state={phase:'imported',anchor,receipt,evidence,authorityDigest:genesis,revision:2,previous:finalCommitment,snapshot,cursor:0};
  const proxy=`import {WorkerEntrypoint} from 'cloudflare:workers'; let calls=0; export class Proxy extends WorkerEntrypoint { current(){return this.env.REAL.current();} verifyAuditSnapshot(input){return this.env.REAL.verifyAuditSnapshot(input);} reconcileSchedulerDelta(input){return this.env.REAL.reconcileSchedulerDelta(input);} async recordSchedulerDelta(input){calls++; return this.env.REAL.recordSchedulerDelta(input);} } export default {fetch(){return Response.json({calls});}};`;
  let authority=(await load('../services/v2-history-authority/src/index.ts')).replace("'../../shared/v2-history-authority'","'../../shared/v2-history-authority.js'").replace("'../../shared/v2-authority-config'","'../../shared/v2-authority-config.js'");
  authority += `
let armed=false, releaseDelay=null; globalThis.__testDelay=async key=>{if(armed && key.endsWith('0000000000000001.json')) await new Promise(resolve=>{releaseDelay=resolve;});}; export class TestGate extends WorkerEntrypoint { arm(){armed=true;} ready(){return !!releaseDelay;} release(){if(!releaseDelay) throw Error('not ready'); armed=false; releaseDelay(); releaseDelay=null;} }`;
  const put='await this.archive.put(key, body, { onlyIf: new Headers({ \'If-None-Match\': \'*\' }) });';
  let authorityLib=(await load('../services/shared/v2-history-authority.ts')).replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'").replaceAll("'./scheduler-history-v2'","'./scheduler-history-v2.js'");
  assert.ok(authorityLib.includes(put)); authorityLib=authorityLib.replace(put,'await globalThis.__testDelay(key); '+put);
  const authorityConfig=await load('../services/shared/v2-authority-config.ts');
  const fakeHead=`import {WorkerEntrypoint} from 'cloudflare:workers'; export class Head extends WorkerEntrypoint {current(){return {revision:2,digest:${JSON.stringify(genesis)},anchorId:'anchor-one',restoreAuthorized:false};}} export default {fetch(){return new Response('test')}};`;
  const fakeSource=`import {WorkerEntrypoint} from 'cloudflare:workers'; export class Source extends WorkerEntrypoint {observe(){return ${JSON.stringify({sourceOperationsIdentity:'sha256:'+'f'.repeat(64),sourceNamespace:base.sourceNamespace,targetNamespace:base.targetNamespace,admissionId:'admission',epoch:base.epoch,operationsBookmark:'ops-bookmark',schedulerBookmark:'scheduler-bookmark',end:2,maintenance:true,outstanding:1,schedulerPending:0,schedulerAuditPending:0,schedulerRebased:false,schedulerMatchesLedger:true})};}} export default {fetch(){return new Response('test')}};`;
  const reader=await load('../services/v2-archive-reader/src/index.ts');
  const fakeKV=`import {WorkerEntrypoint} from 'cloudflare:workers'; export class KV extends WorkerEntrypoint {markManaged(){}} export default {fetch(){return new Response('test')}};`;
  const client=`export default {async fetch(req,env){const {binding,method,input}=await req.json();try{return Response.json({value:(await env[binding][method](input))??null});}catch(e){return Response.json({error:String(e)},{status:409});}}}`;
  const control=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
  let scheduler=(await load('../services/rotation-v2/src/index.ts')).replace("'../../rotation/src/index'","'../../rotation/src/index.js'").replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'").replace("'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'").replace("'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'");
  // Test-only legacy execution exercises journal failure behavior; production stays closed.
  scheduler=scheduler.replace('#legacyIndexMutationAllowed() { return false; }','#legacyIndexMutationAllowed() { return true; }');
  scheduler += "\nexport class TestBootstrap extends WorkerEntrypoint {schedulerId(){return this.env.SCHEDULER_V2.idFromName('rotation-scheduler').toString()} begin(x){return this.env.SCHEDULER_V2.getByName('bootstrap-scheduler').bootstrapBegin(x)} verifyNext(){return this.env.SCHEDULER_V2.getByName('bootstrap-scheduler').bootstrapVerifyNext()} importBatch(){return this.env.SCHEDULER_V2.getByName('bootstrap-scheduler').bootstrapImportBatch()} historyBegin(){return this.env.SCHEDULER_V2.getByName('bootstrap-scheduler').bootstrapHistoryBegin()} historyNext(){return this.env.SCHEDULER_V2.getByName('bootstrap-scheduler').bootstrapHistoryNext()} historyStatus(){return this.env.SCHEDULER_V2.getByName('bootstrap-scheduler').bootstrapHistoryStatus()}} export { default as TestRotationFacade } from '../../rotation/src/index.js'; export class TestAudit extends WorkerEntrypoint { read(){return this.env.SCHEDULER_V2.getByName('rotation-scheduler').auditEvents();} }";
  const witness=(await load('../services/v2-index-witness/src/index.ts')) + `\nexport class TestIndexWitness extends IndexWitness {constructor(ctx,env){super(ctx,{...env,EXPECTED_SCHEDULER_OBJECT_ID:env.SCHEDULER.idFromName('rotation-scheduler').toString()})}}`;
  const archiveVerifier=(await load('../services/v2-index-archive/src/index.ts')).replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'").replace("'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'").replace("'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'") + `\nexport class TestIndexArchive extends IndexArchive {constructor(ctx,env){super(ctx,{...env,EXPECTED_SCHEDULER_OBJECT_ID:env.SCHEDULER.idFromName('rotation-scheduler').toString()})}}`;
  const successor=(await load('../services/v2-index-successor/src/index.ts'))+`\nexport class TestIndexSuccessor extends IndexSuccessor {constructor(ctx,env){super(ctx,{...env,EXPECTED_SCHEDULER_OBJECT_ID:env.SCHEDULER.idFromName('rotation-scheduler').toString()})}}`;
  const postObserver=(await load('../services/v2-index-poststate/src/index.ts')).replace("'../../shared/scheduler-index-poststate'","'../../shared/scheduler-index-poststate.js'")+`\nexport class TestIndexPoststate extends IndexPoststate {constructor(ctx,env){super(ctx,{...env,EXPECTED_SCHEDULER_OBJECT_ID:env.SCHEDULER.idFromName('rotation-scheduler').toString()})}}`;
  const postPredictor=(await load('../services/shared/scheduler-index-poststate.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-target'","'./scheduler-history-target.js'");
  const target=(await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'");
  const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
    {name:'history',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-history-authority/src/index.js',contents:authority},{type:'ESModule',path:'services/shared/v2-history-authority.js',contents:authorityLib},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/v2-authority-config.js',contents:authorityConfig},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:receiptSource}],durableObjects:{AUTHORITY:{className:'AuthorityState',useSQLite:true}},r2Buckets:{HISTORY_ARCHIVE:'history-archive'},bindings:{SOURCE_NAMESPACE:base.sourceNamespace,TARGET_NAMESPACE:base.targetNamespace,MIGRATION_ID:base.migrationId,SOURCE_EPOCH:'3',HISTORY_KEY_ID:base.keyId,HISTORY_KEY:historyKey,ANCHOR_ID:'anchor-one',ANCHOR_KEY_ID:'anchor-key',ANCHOR_PUBLIC_KEY:anchorPublic,RECEIPT_KEY_ID:'receipt-key',RECEIPT_PUBLIC_KEY:receiptPublic},serviceBindings:{CONTROL:{name:'control',entrypoint:'V2SchedulerProof'}}},
    {name:'reader',modules:true,script:reader,compatibilityDate:'2026-11-30',bindings:{TARGET_NAMESPACE:base.targetNamespace,MIGRATION_ID:base.migrationId},r2Buckets:{MIGRATION_ARCHIVE:'migration-archive',HISTORY_ARCHIVE:'unused'}},
    {name:'fake-source',modules:true,script:fakeSource,compatibilityDate:'2026-11-30'},
    {name:'fake-head',modules:true,script:fakeHead,compatibilityDate:'2026-11-30'},
    {name:'proxy',modules:true,script:proxy,compatibilityDate:'2026-11-30',serviceBindings:{REAL:{name:'history',entrypoint:'V2HistoryRecorder'}}},
    {name:'kv',modules:true,script:fakeKV,compatibilityDate:'2026-11-30'},
    {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:base.targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey},serviceBindings:{HISTORY:{name:'fake-head',entrypoint:'Head'}}},
    {name:'scheduler',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/rotation-v2/src/index.js',contents:scheduler},{type:'ESModule',path:'services/rotation/src/index.js',contents:await load('../services/rotation/src/index.ts')},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:receiptSource},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true},SCHEDULER:{className:'RotationSchedulerV2',useSQLite:true}},bindings:{ALLOWED_PROBE_HOSTS:'probe.example.com',MIGRATION_SOURCE:base.sourceNamespace,MIGRATION_TARGET:base.targetNamespace,MIGRATION_ID:base.migrationId,MIGRATION_EPOCH:'3',MIGRATION_KEY_ID:base.keyId,MIGRATION_ANCHOR_ID:'anchor-one',MIGRATION_ANCHOR_KEY_ID:'anchor-key',MIGRATION_ANCHOR_PUBLIC_KEY:anchorPublic,MIGRATION_RECEIPT_KEY_ID:'receipt-key',MIGRATION_RECEIPT_PUBLIC_KEY:receiptPublic,MIGRATION_HISTORY_KEY:historyKey,RESTORE_OBSERVATION_KEY:Buffer.alloc(32,30).toString('base64'),INDEX_OBSERVATION_KEY:Buffer.alloc(32,31).toString('base64')},serviceBindings:{V2_OPERATIONS:{name:'control',entrypoint:'V2SchedulerAdmissions'},DELTA_AUTHORITY:{name:'proxy',entrypoint:'Proxy'},KV:{name:'kv',entrypoint:'KV'},MIGRATION_ARCHIVE:{name:'reader',entrypoint:'MigrationArchiveReader'},MIGRATION_SOURCE_EVIDENCE:{name:'fake-source',entrypoint:'Source'}}},
    {name:'index-witness',modules:true,script:witness,compatibilityDate:'2026-11-30',durableObjects:{WITNESS:{className:'TestIndexWitness',useSQLite:true},SCHEDULER:{className:'RotationSchedulerV2',scriptName:'scheduler'}},r2Buckets:{JOURNAL:'index-witness-journal'},bindings:{EXPECTED_SCHEDULER_OBJECT_ID:'',WITNESS_KEY:Buffer.alloc(32,33).toString('base64'),INDEX_OBSERVATION_KEY:Buffer.alloc(32,31).toString('base64')},serviceBindings:{SOURCE:{name:'scheduler',entrypoint:'SchedulerV2IndexObservation'},HISTORY:{name:'proxy',entrypoint:'Proxy'}}},
    {name:'index-archive',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-index-archive/src/index.js',contents:archiveVerifier},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:receiptSource},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:codecSource},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{VERIFIER:{className:'TestIndexArchive',useSQLite:true},SCHEDULER:{className:'RotationSchedulerV2',scriptName:'scheduler'}},r2Buckets:{JOURNAL:'index-archive-journal'},bindings:{EXPECTED_SCHEDULER_OBJECT_ID:'',WITNESS_KEY:Buffer.alloc(32,34).toString('base64'),INDEX_OBSERVATION_KEY:Buffer.alloc(32,31).toString('base64'),MIGRATION_HISTORY_KEY:historyKey,MIGRATION_SOURCE:base.sourceNamespace,MIGRATION_TARGET:base.targetNamespace,MIGRATION_ID:base.migrationId,MIGRATION_EPOCH:'3',MIGRATION_KEY_ID:base.keyId,MIGRATION_ANCHOR_ID:'anchor-one',MIGRATION_ANCHOR_KEY_ID:'anchor-key',MIGRATION_ANCHOR_PUBLIC_KEY:anchorPublic,MIGRATION_RECEIPT_KEY_ID:'receipt-key',MIGRATION_RECEIPT_PUBLIC_KEY:receiptPublic,ARCHIVE_EVIDENCE_SIGNING_KEY:archiveEvidencePrivate,ARCHIVE_EVIDENCE_PUBLIC_KEY:archiveEvidencePublic},serviceBindings:{CAPTURE:{name:'index-witness',entrypoint:'IndexWitnessEvidence'},ARCHIVE:{name:'reader',entrypoint:'MigrationArchiveReader'}}},
    {name:'index-successor',modules:true,script:successor,compatibilityDate:'2026-11-30',durableObjects:{SUCCESSOR:{className:'TestIndexSuccessor',useSQLite:true},SCHEDULER:{className:'RotationSchedulerV2',scriptName:'scheduler'}},r2Buckets:{JOURNAL:'index-successor-journal'},bindings:{EXPECTED_SCHEDULER_OBJECT_ID:'',SUCCESSOR_KEY:Buffer.alloc(32,40).toString('base64'),ARCHIVE_EVIDENCE_PUBLIC_KEY:archiveEvidencePublic,POST_PUBLIC_KEY:postPublic},serviceBindings:{ARCHIVE_EVIDENCE:{name:'index-archive',entrypoint:'IndexArchiveEvidence'},POST_EVIDENCE:{name:'index-poststate',entrypoint:'IndexPoststateEvidence'}}},
    {name:'index-poststate',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-index-poststate/src/index.js',contents:postObserver},{type:'ESModule',path:'services/shared/scheduler-index-poststate.js',contents:postPredictor},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:receiptSource},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:codecSource},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{VERIFIER:{className:'TestIndexPoststate',useSQLite:true},SCHEDULER:{className:'RotationSchedulerV2',scriptName:'scheduler'}},r2Buckets:{JOURNAL:'index-poststate-journal'},bindings:{EXPECTED_SCHEDULER_OBJECT_ID:'',POST_JOURNAL_KEY:Buffer.alloc(32,41).toString('base64'),INDEX_OBSERVATION_KEY:Buffer.alloc(32,31).toString('base64'),MIGRATION_HISTORY_KEY:historyKey,ARCHIVE_EVIDENCE_PUBLIC_KEY:archiveEvidencePublic,MIGRATION_ANCHOR_PUBLIC_KEY:anchorPublic,MIGRATION_RECEIPT_PUBLIC_KEY:receiptPublic,POST_PUBLIC_KEY:postPublic,POST_SIGNING_KEY:postPrivate},serviceBindings:{SUCCESSOR:{name:'index-successor',entrypoint:'IndexSuccessorAdmin'},ARCHIVE_EVIDENCE:{name:'index-archive',entrypoint:'IndexArchiveEvidence'},CAPTURE:{name:'index-witness',entrypoint:'IndexWitnessEvidence'},SOURCE:{name:'scheduler',entrypoint:'SchedulerV2IndexObservation'},ARCHIVE:{name:'reader',entrypoint:'MigrationArchiveReader'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{POST:{name:'index-poststate',entrypoint:'IndexPoststateAdmin'},POST_PROOF:{name:'index-poststate',entrypoint:'IndexPoststateEvidence'},SUCCESSOR:{name:'index-successor',entrypoint:'IndexSuccessorAdmin'},ARCHIVE:{name:'index-archive',entrypoint:'IndexArchiveAdmin'},WITNESS:{name:'index-witness',entrypoint:'IndexWitnessAdmin'},ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},AUTHORITY_ADMIN:{name:'history',entrypoint:'V2HistoryAuthorityAdmin'},RECOVERY:{name:'scheduler',entrypoint:'SchedulerV2Recovery'},HISTORY_GATE:{name:'history',entrypoint:'TestGate'},HISTORY:{name:'history',entrypoint:'V2HistoryRecorder'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},FACADE:{name:'scheduler',entrypoint:'TestRotationFacade'},AUDIT:{name:'scheduler',entrypoint:'TestAudit'},BOOT:{name:'scheduler',entrypoint:'TestBootstrap'},AUDIT_PROOF:{name:'history',entrypoint:'V2AuditPendingProof'},ADMISSIONS:{name:'control',entrypoint:'V2SchedulerAdmissions'},INDEX:{name:'scheduler',entrypoint:'SchedulerV2IndexObservation'}}}
  ]}));
  const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input:method==='begin' && ['ADMISSIONS','ISSUER','VAULT','IA','VA'].includes(binding) ? {...input,expectedEpoch:input?.expectedEpoch??2} : input})}); return {status:res.status,body:await res.json()};};
  try {
    const migrationBucket=await mf.getR2Bucket('MIGRATION_ARCHIVE','reader');
    const migrationPrefix=`scheduler-history-v2/${base.targetNamespace}/${base.migrationId}/`;
    await migrationBucket.put(migrationPrefix+'1.json',segment1);await migrationBucket.put(migrationPrefix+'2.json',segment2);
    assert.equal((await call('AUTHORITY_ADMIN','bootstrap',{anchor,receipt})).status,200);
    assert.equal((await call('BOOT','begin',{anchor,receipt})).status,200);
    assert.equal((await call('BOOT','verifyNext',{})).status,200);
    assert.equal((await call('BOOT','verifyNext',{})).status,200);
    assert.equal((await call('BOOT','importBatch',{})).status,200);
    assert.equal((await call('BOOT','historyBegin',{})).status,200);
    for(let i=0;i<8;i++){const status=await call('BOOT','historyStatus',{});if(status.body.value?.phase==='indexed')break;assert.equal((await call('BOOT','historyNext',{})).status,200);}
    assert.equal((await call('BOOT','historyStatus',{})).body.value.phase,'indexed');
    assert.equal((await call('ADMIN','bootstrap',{})).status,200);
    const controlStorage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'});
    const before=JSON.parse((await controlStorage.exec('SELECT state FROM v2_control WHERE id=1'))[0].state);
    const fields=['cygnus.v2-operations.control-event.v2','control-one',base.targetNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]], tag=await mac(fields), body=JSON.stringify([...fields,tag]);
    await(await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/control-one/0000000000000001.json',body);
    await controlStorage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:tag,lastBody:body}));
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    const sql=await mf.unsafeGetDurableObjectStorage('scheduler','RotationSchedulerV2',{name:'rotation-scheduler'});
    const guardId='11111111-1111-4111-8111-111111111111';
    await sql.exec('CREATE TABLE scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)');
    await sql.exec('CREATE TABLE scheduler_target_jobs (job_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, identity_tag TEXT NOT NULL, payload_tag TEXT NOT NULL, segment_commitment TEXT NOT NULL, previous_commitment TEXT)');
    await sql.exec('CREATE TABLE scheduler_target_lookup (id INTEGER PRIMARY KEY CHECK (id=1), state TEXT NOT NULL, mac TEXT NOT NULL)');
    const objectId=(await call('BOOT','schedulerId',{})).body.value,action={kind:'lookup-next',id:'lookup-one',jobId:'missing-job',expectedRevision:2},firstCommitment=JSON.parse(segment1).at(-1);
    const targetState={config:evidence,phase:'indexed',revision:2,previous:firstCommitment,pending:finalCommitment,jobCount:0,cursor:0};await sql.exec('INSERT INTO scheduler_target_import VALUES (1,?)',JSON.stringify(targetState));
    const lookupState={config:evidence,id:'lookup-one',jobId:'missing-job',revision:2,previous:firstCommitment,candidate:null,phase:'walking'};const lookupTag=(await mac(['cygnus.scheduler-target.lookup-cursor.v1',lookupState])).slice(15);await sql.exec('INSERT INTO scheduler_target_lookup VALUES (1,?,?)',JSON.stringify(lookupState),lookupTag);
    const schema=await sql.exec("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name LIMIT 129"),imports=await sql.exec('SELECT id,state FROM scheduler_target_import LIMIT 2'),lookup=await sql.exec('SELECT id,state,mac FROM scheduler_target_lookup LIMIT 2');
    const preProjection=JSON.stringify(['cygnus.scheduler.index-observation.v1',objectId,guardId,state,schema,imports,[],lookup]);
    const guardKey=await crypto.subtle.importKey('raw',Buffer.alloc(32,31),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const preCommitment='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',guardKey,enc.encode(JSON.stringify(['cygnus.scheduler.index-guard.pre-state.v2',preProjection]))));
    const guardTag='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',guardKey,enc.encode(JSON.stringify(['cygnus.scheduler.index-guard.v2',objectId,guardId,'lookup-next',action,preCommitment]))));
    await sql.exec('INSERT INTO v2_scheduler_bootstrap VALUES (1,?)',JSON.stringify({...state,historyGuard:{version:'cygnus.scheduler.index-guard.v2',id:guardId,operation:'lookup-next',action,preProjection,preCommitment,tag:guardTag}}));
    const guard=await call('INDEX','guard',{});assert.equal(guard.status,200,JSON.stringify(guard.body));assert.equal(guard.body.value.id,guardId);assert.match(guard.body.value.objectId,/^[0-9a-f]{64}$/);
    const observed=await call('INDEX','page',{id:guardId,offset:0,commitment:null});assert.equal(observed.status,200,JSON.stringify(observed.body));assert.equal(observed.body.value.activationAuthorized,false);
    assert.equal((await call('WITNESS','lock',{})).status,200);assert.equal((await call('WITNESS','confirm',{})).status,200);
    let pos=0,commit=null;do{const result=await call('WITNESS','page',{id:guardId,offset:pos,commitment:commit});assert.equal(result.status,200,JSON.stringify(result.body));pos=result.body.value.next;commit=result.body.value.commitment;}while(pos!==null);
    const wsql=await mf.unsafeGetDurableObjectStorage('index-witness','TestIndexWitness',{name:'index-witness'});await wsql.exec('DROP TABLE IF EXISTS __miniflare_do_name');
    let audit;do{audit=await call('WITNESS','auditNext',{id:guardId});assert.equal(audit.status,200,JSON.stringify(audit.body));}while(!audit.body.value.complete);
    const comparison=await call('WITNESS','compare',{id:guardId});assert.equal(comparison.status,200,JSON.stringify(comparison.body));assert.equal(comparison.body.value.capturedProjectionMatchesGuard,true);assert.equal(comparison.body.value.activationAuthorized,false);
    const finished=await call('WITNESS','finish',{id:guardId});assert.equal(finished.status,200,JSON.stringify(finished.body));assert.equal(finished.body.value.currentSourceVerified,false);
    const archiveSql=await mf.unsafeGetDurableObjectStorage('index-archive','TestIndexArchive',{name:'index-archive'});await archiveSql.exec('DROP TABLE IF EXISTS __miniflare_do_name');
    const started=await call('ARCHIVE','begin',{id:guardId});assert.equal(started.status,200,JSON.stringify(started.body));
    for(let revision=1;revision<=2;revision++){const step=await call('ARCHIVE','step',{id:guardId,expectedRevision:revision});assert.equal(step.status,200,JSON.stringify(step.body));}
    const inventory=await call('ARCHIVE','inventory',{id:guardId,expectedCount:0,cursor:null});assert.equal(inventory.status,200,JSON.stringify(inventory.body));assert.equal(inventory.body.value.complete,true);
    const archiveResult=await call('ARCHIVE','compare',{id:guardId});assert.equal(archiveResult.status,200,JSON.stringify(archiveResult.body));assert.equal(archiveResult.body.value.archiveIndexMatches,true);assert.equal(archiveResult.body.value.lookupCursorMatches,true);assert.equal(archiveResult.body.value.activationAuthorized,false);
    const prepared=await call('SUCCESSOR','reserve',{id:guardId});assert.equal(prepared.status,200,JSON.stringify(prepared.body));assert.equal(prepared.body.value.applyAuthorized,false);assert.equal(prepared.body.value.poststateVerified,false);assert.deepEqual((await call('SUCCESSOR','reserve',{id:guardId})).body.value,prepared.body.value);assert.equal((await call('SUCCESSOR','status',{id:guardId})).body.value.state,'selected');
    const postSql=await mf.unsafeGetDurableObjectStorage('index-poststate','TestIndexPoststate',{name:'poststate'});await postSql.exec('DROP TABLE IF EXISTS __miniflare_do_name');
    for(const method of ['begin','bind','pre']){const r=await call('POST',method,{id:guardId});assert.equal(r.status,200,JSON.stringify(r.body));}
    // Test-only direct mutation simulates a successful lookup step; no production apply exists.
    const completedLookup={...lookupState,revision:3,previous:finalCommitment,phase:'complete'},completedTag=(await mac(['cygnus.scheduler-target.lookup-cursor.v1',completedLookup])).slice(15);await sql.exec('UPDATE scheduler_target_lookup SET state=?,mac=? WHERE id=1',JSON.stringify(completedLookup),completedTag);
    let postOffset=0,postCommitment=null;do{const r=await call('POST','page',{id:guardId,expectedOffset:postOffset,commitment:postCommitment});assert.equal(r.status,200,JSON.stringify(r.body));postOffset=r.body.value.next;postCommitment=r.body.value.commitment;}while(postOffset!==null);
    let auditOffset=0,postAudit;do{postAudit=await call('POST','audit',{id:guardId,expectedOffset:auditOffset});assert.equal(postAudit.status,200,JSON.stringify(postAudit.body));auditOffset=postAudit.body.value.offset;}while(!postAudit.body.value.complete);
    const postResult=await call('POST','compare',{id:guardId});assert.equal(postResult.status,200,JSON.stringify(postResult.body));assert.equal(postResult.body.value.poststateMatches,true);assert.equal(postResult.body.value.applyAuthorized,false);
    const postProof=await call('POST_PROOF','evidence',{id:guardId});assert.equal(postProof.status,200,JSON.stringify(postProof.body));assert.equal(typeof postProof.body.value,'string');
    const recordedPost=await call('SUCCESSOR','recordPoststate',{id:guardId});assert.equal(recordedPost.status,200,JSON.stringify(recordedPost.body));assert.equal(recordedPost.body.value.poststateRecorded,true);assert.equal(recordedPost.body.value.applyAuthorized,false);assert.deepEqual((await call('SUCCESSOR','recordPoststate',{id:guardId})).body.value,recordedPost.body.value);
    assert.equal((await call('INDEX','observeIndexPage',{})).status,409);
    assert.equal((await call('INDEX','page',{id:'22222222-2222-4222-8222-222222222222',offset:0,commitment:null})).status,409);
    await sql.exec('DELETE FROM v2_scheduler_bootstrap');
    await sql.exec('DROP TABLE scheduler_target_import');await sql.exec('DROP TABLE scheduler_target_jobs');await sql.exec('DROP TABLE scheduler_target_lookup');
    await sql.exec('UPDATE history_revision SET revision=2 WHERE id=1');
    await sql.exec('UPDATE v2_scheduler_control SET ready=1,acknowledged_revision=2,acknowledged_digest=? WHERE id=1',genesis);
    await sql.exec('INSERT INTO v2_scheduler_bootstrap VALUES (1,?)',JSON.stringify(state));
    assert.deepEqual((await call('AUDIT','read',{})),{status:200,body:{value:[]}});
    const delivery=await call('ADMISSIONS','begin',{id:'test-audit',kind:'scheduler-v2-audit-drain',capability:'cap:v1:'+'b'.repeat(64)});
    assert.equal(delivery.status,200);
    const noEvent=await call('AUDIT_PROOF','assertPendingAudit',{admission:delivery.body.value,id:'absent',event:'{}',expectedRevision:2,expectedDigest:genesis});
    assert.equal(noEvent.status,409);
    assert.equal((await call('AUDIT_PROOF','current',{})).status,409);
    assert.equal((await call('ADMISSIONS','finish',delivery.body.value)).status,200);
    const config={path:'access/test',accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example.com',intervalSeconds:8000,graceSeconds:4000,refreshSeconds:600,consumers:[{role:'reader',subject:'consumer'}]};
    assert.equal((await call('HISTORY_GATE','arm',{})).status,200);
    const pending=call('FACADE','configure',config);
    let ready=false;
    for (let n=0;n<100;n++) { const status=await call('HISTORY_GATE','ready',{}); if(status.body.value){ready=true;break;} await new Promise(resolve=>setTimeout(resolve,5)); }
    assert.equal(ready,true);
    const row=(await sql.exec('SELECT id,kind,epoch,capability FROM v2_scheduler_admission WHERE singleton=1'))[0];
    const intent=(await sql.exec('SELECT revision,delta,previous_digest FROM v2_scheduler_dispatch WHERE singleton=1'))[0];
    assert.equal((await call('RESTORE','pause',{})).status,200);
    const request={revision:intent.revision,delta:intent.delta,previousDigest:intent.previous_digest,admission:row};
    const premature=await call('HISTORY','reconcileSchedulerDelta',request); assert.equal(premature.status,409); assert.match(premature.body.error,/archive unavailable/);
    for (const changed of [
      {...request,admission:{...row,capability:'cap:v1:'+'0'.repeat(64)}},
      {...request,previousDigest:'hmac-sha256:v2:'+'0'.repeat(64)},
      {...request,delta:JSON.stringify({format:'cygnus-scheduler-delta-v2',revision:intent.revision,changes:[]})},
    ]) assert.equal((await call('HISTORY','reconcileSchedulerDelta',changed)).status,409);
    // An absent read did not clear or finish the admitted operation.
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_dispatch'))[0].n,1);
    assert.equal((await call('HISTORY_GATE','release',{})).status,200);
    const failed=await pending; assert.equal(failed.status,409); // old writer is fenced after its delayed put
    const recovered=await call('RECOVERY','reconcileHistoryDispatch',{}); assert.equal(recovered.status,200,JSON.stringify(recovered.body));
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_outbox'))[0].n,0);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_dispatch'))[0].n,0);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_admission'))[0].n,0);
    assert.equal((await (await (await mf.getWorker('proxy')).fetch('http://localhost/')).json()).calls,1);
  } finally { await mf.dispose(); }
});

test('production workerd closes every legacy index mutation RPC on the DO and Worker',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};const load=async f=>ts.transpileModule(await readFile(new URL(f,import.meta.url),'utf8'),opts).outputText;
 const scheduler=(await load('../services/rotation-v2/src/index.ts')).replace("'../../rotation/src/index'","'../../rotation/src/index.js'").replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'").replace("'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'").replace("'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'");
 const target=(await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'");
 const client=`export default {async fetch(req,env){try{const {binding,method,input}=await req.json();const service=binding==='BOOT'?env.BOOT:env.RAW.getByName('rotation-scheduler');await service[method](input);return Response.json({ok:true})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'scheduler',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/rotation-v2/src/index.js',contents:scheduler},{type:'ESModule',path:'services/rotation/src/index.js',contents:await load('../services/rotation/src/index.ts')},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await load('../services/shared/scheduler-history-receipt.ts')},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{BOOT:{name:'scheduler',entrypoint:'SchedulerV2Bootstrap'}},durableObjects:{RAW:{className:'RotationSchedulerV2',scriptName:'scheduler',useSQLite:true}}},
 ]}));
 try{
  const calls=[['BOOT','historyBegin'],['BOOT','historyNext'],['BOOT','historicalLookupBegin'],['BOOT','historicalLookupNext'],['RAW','bootstrapHistoryBegin'],['RAW','bootstrapHistoryNext'],['RAW','bootstrapHistoricalLookupBegin'],['RAW','bootstrapHistoricalLookupNext']];
  for(const [binding,method] of calls){const response=await (await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input:{id:'lookup',jobId:'job',expectedRevision:1}})});const body=await response.json();assert.equal(response.status,409,`${binding}.${method}`);assert.match(body.error,/independent index guard required/,`${binding}.${method}`);}
 }finally{await mf.dispose();}
});
