import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

// Test-only signed bootstrap and activation; production activation is absent.
test('real Rotation facade configures and acknowledges via the v2 Scheduler', async () => {
  const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
  const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),opts).outputText;
  const receiptSource=await load('../services/shared/scheduler-history-receipt.ts');
  const {verifyMigrationEvidence}=await import('data:text/javascript;base64,'+Buffer.from(receiptSource).toString('base64'));
  const historyKey=Buffer.alloc(32,11).toString('base64'),admissionKey=Buffer.alloc(32,12).toString('base64');
  const base={sourceNamespace:'sha256:'+'a'.repeat(64),targetNamespace:'sha256:'+'b'.repeat(64),migrationId:'migration-one',epoch:3,keyId:'key-one'};
  const enc=new TextEncoder(), hex=data=>Buffer.from(data).toString('hex');
  const hkey=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const mac=async fields=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',hkey,enc.encode(JSON.stringify(fields))));
  const akey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const rkey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const sign=async(key,fields)=>'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,enc.encode(JSON.stringify(fields))));
  const keyCommitment=await mac(['cygnus.scheduler-migration.history-key-commitment.v1',base.sourceNamespace,base.targetNamespace,base.migrationId,base.keyId]);
  const anchorFields=['cygnus.scheduler-migration.high-water-anchor.v2','anchor-one','anchor-key',base.sourceNamespace,base.targetNamespace,base.migrationId,base.epoch,base.keyId,keyCommitment,2,'ops-bookmark','scheduler-bookmark','admission','sha256:'+'f'.repeat(64)];
  const anchorSig=await sign(akey,anchorFields), finalCommitment='hmac-sha256:v2:'+'d'.repeat(64);
  const receiptFields=['cygnus.scheduler-migration.completion-receipt.v1','anchor-one',base.sourceNamespace,base.targetNamespace,base.migrationId,base.epoch,base.keyId,2,finalCommitment,anchorSig,'receipt-key'];
  const anchor=JSON.stringify([...anchorFields,anchorSig]),receipt=JSON.stringify([...receiptFields,await sign(rkey,receiptFields)]);
  const genesis=await mac(['cygnus.scheduler-history.authority-event.v1','genesis',base.sourceNamespace,base.targetNamespace,base.migrationId,'anchor-one',2,finalCommitment,anchor,receipt]);
  const anchorPublic=Buffer.from(await crypto.subtle.exportKey('spki',akey.publicKey)).toString('base64'),receiptPublic=Buffer.from(await crypto.subtle.exportKey('spki',rkey.publicKey)).toString('base64');
  const evidence=await verifyMigrationEvidence(anchor,receipt,{...base,anchorId:'anchor-one',anchorKeyId:'anchor-key',anchorPublicKey:anchorPublic,receiptKeyId:'receipt-key',receiptPublicKey:receiptPublic,historyKey});
  const state={phase:'imported',anchor,receipt,evidence,authorityDigest:genesis,revision:2,previous:finalCommitment,snapshot:'{}',cursor:0};
  const fakeHistory=`import {WorkerEntrypoint} from 'cloudflare:workers'; let revision=2,digest=${JSON.stringify(genesis)}; const source=${JSON.stringify(base.sourceNamespace)},target=${JSON.stringify(base.targetNamespace)},migration=${JSON.stringify(base.migrationId)},baseCommitment=${JSON.stringify(finalCommitment)},key=${JSON.stringify(historyKey)}; export class History extends WorkerEntrypoint { current(){return {revision,digest,anchorId:'anchor-one',restoreAuthorized:false};} async recordSchedulerDelta(input){ if(input.revision!==revision+1) throw Error('revision'); const fields=['cygnus.scheduler-history.authority-event.v1',source,target,migration,'anchor-one',2,baseCommitment,input.revision,digest,input.delta]; const raw=Uint8Array.from(atob(key),c=>c.charCodeAt(0)),k=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']),bytes=await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(fields))); digest='hmac-sha256:v2:'+Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join(''); revision=input.revision; return {revision,digest};} } export default {fetch(){return new Response('test')}};`;
  const fakeKV=`import {WorkerEntrypoint} from 'cloudflare:workers'; export class KV extends WorkerEntrypoint {markManaged(){}} export class Reservation extends WorkerEntrypoint {assertReservation(input){if(input.version!==1)throw Error('wrong version');}} export default {fetch(){return new Response('test')}};`;
  const gateSource=(await load('../services/issuer-gate/src/index.ts')).replace('#activate(', 'activate(')+`\nexport class TestGateAdmin extends WorkerEntrypoint {activate(input){return this.env.GATE.getByName('issuance').activate(input)}}`;
  const provider=`import {WorkerEntrypoint} from 'cloudflare:workers';let posts=0;export class Observe extends WorkerEntrypoint{count(){return posts}}export default {async fetch(req){const id=new URL(req.url).pathname.split('/').pop();if(req.method==='GET')return Response.json({success:true,result:{id,enabled:true,duration:'forever'}});posts++;return Response.json({success:true,result:{client_id:'synthetic-id',client_secret:'synthetic-secret'}})}}`;
  const issuerFixtures=`import {WorkerEntrypoint} from 'cloudflare:workers';let rev=0;export class Ledger extends WorkerEntrypoint{nextRevision(){return ++rev}publicationHighWater(){return 0}reserveIssuerCapacity(){}claimIssue(){return true}recordReceipt(){}completeIssue(){}}export class Adapter extends WorkerEntrypoint{ensureReady(){}}export class Receipt extends WorkerEntrypoint{recordIssuerReceipt(){}}export class Stage extends WorkerEntrypoint{stage(i){return {itemId:i.operationId}}}export default {fetch(){return new Response(null,{status:404})}}`;
  const admissionShim=`import {WorkerEntrypoint} from 'cloudflare:workers'; let armed=false,saved=null;export class Shim extends WorkerEntrypoint {runningEpoch(){return this.env.REAL.runningEpoch()} fencedAbsent(x){return this.env.REAL.fencedAbsent(x)} async begin(x){if(armed){saved=x;throw Error('lost before begin');}return this.env.REAL.begin(x)} assertEpoch(x){return this.env.REAL.assertEpoch(x)} finish(x){return this.env.REAL.finish(x)} reconcile(x){if(armed)throw Error('recovery held');return this.env.REAL.reconcile(x)} cancel(x){return this.env.REAL.cancel(x)} cancelUnderRestore(x){return this.env.REAL.cancelUnderRestore(x)} arm(){armed=true} allow(){armed=false} replay(){if(!saved)throw Error('missing request');return this.env.REAL.begin(saved)}} export default {fetch(){return new Response(null,{status:404})}}`;
  const client=`export default {async fetch(req,env){const {binding,method,input}=await req.json();try{return Response.json({value:(await env[binding][method](...(Array.isArray(input)?input:[input])))??null});}catch(e){return Response.json({error:String(e)},{status:409});}}}`;
  const control=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
  let scheduler=(await load('../services/rotation-v2/src/index.ts')).replace("'../../rotation/src/index'","'../../rotation/src/index.js'").replace("'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'").replace("'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'").replace("\'../../shared/v2-replay-receipt\'","\'../../shared/v2-replay-receipt.js\'").replace("'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'").replace("'../../shared/scheduler-index-proof'","'../../shared/scheduler-index-proof.js'");
  scheduler += "\nexport { default as TestRotationFacade } from '../../rotation/src/index.js';";
  const target=(await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'","'./scheduler-history-receipt.js'");
  const issuer=(await load('../services/v2-issuer/src/index.ts')).replace("'../../shared/integrity'","'../../shared/integrity.js'").replace("'../../shared/v2-issuer-ledger-intent'","'../../shared/v2-issuer-ledger-intent.js'").replace(/#dispatchGraphVerified\(\)\s*\{\s*return false;\s*\}/,'#dispatchGraphVerified(){return true;}').replaceAll('await fetch(', 'await this.env.TEST_FETCH.fetch(');
  const dispatch=await load('../services/v2-issuer-dispatch/src/index.ts');
  const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
    {name:'history',modules:true,script:fakeHistory,compatibilityDate:'2026-11-30'},
    {name:'kv',modules:true,script:fakeKV,compatibilityDate:'2026-11-30'},
    {name:'provider',modules:true,script:provider,compatibilityDate:'2026-11-30'},
    {name:'issuer-fixtures',modules:true,script:issuerFixtures,compatibilityDate:'2026-11-30'},
    {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:base.targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
    {name:'admission-shim',compatibilityDate:'2026-11-30',modules:true,script:admissionShim,serviceBindings:{REAL:{name:'control',entrypoint:'V2SchedulerAdmissions'}}},
    {name:'scheduler',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/rotation-v2/src/index.js',contents:scheduler},{type:'ESModule',path:'services/shared/scheduler-index-proof.js',contents:await load('../services/shared/scheduler-index-proof.ts')},{type:'ESModule',path:'services/rotation/src/index.js',contents:await load('../services/rotation/src/index.ts')},{type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:(await load('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'")},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await load('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:receiptSource},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:target}],durableObjects:{SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true},SCHEDULER:{className:'RotationSchedulerV2',useSQLite:true}},bindings:{V2_CLAIM_ENABLED:'true',V2_ISSUE_ENABLED:'true',ALLOWED_PROBE_HOSTS:'probe.example.com',MIGRATION_SOURCE:base.sourceNamespace,MIGRATION_TARGET:base.targetNamespace,MIGRATION_ID:base.migrationId,MIGRATION_EPOCH:'3',MIGRATION_KEY_ID:base.keyId,MIGRATION_ANCHOR_ID:'anchor-one',MIGRATION_ANCHOR_KEY_ID:'anchor-key',MIGRATION_ANCHOR_PUBLIC_KEY:anchorPublic,MIGRATION_RECEIPT_KEY_ID:'receipt-key',MIGRATION_RECEIPT_PUBLIC_KEY:receiptPublic,MIGRATION_HISTORY_KEY:historyKey},serviceBindings:{V2_OPERATIONS:{name:'admission-shim',entrypoint:'Shim'},V2_ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},V2_ISSUER_DISPATCH:{name:'dispatch',entrypoint:'V2IssuerDispatch'},ISSUER_RESERVATION_PROOF:{name:'kv',entrypoint:'Reservation'},DELTA_AUTHORITY:{name:'history',entrypoint:'History'},KV:{name:'kv',entrypoint:'KV'}}},
    {name:'dispatch',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-issuer-dispatch/src/index.js',contents:dispatch}],durableObjects:{DISPATCH:{className:'Dispatch',useSQLite:true}},bindings:{DISPATCH_ENABLED:'true'},serviceBindings:{ADMISSIONS:{name:'control',entrypoint:'V2IssuerAdmissions'},SCHEDULER_PROOF:{name:'scheduler',entrypoint:'SchedulerV2IssuerProof'},GUARDED_ISSUER:{name:'gate',entrypoint:'GuardedIssuerV2'}}},
    {name:'gate',compatibilityDate:'2026-11-30',modules:true,script:gateSource,durableObjects:{GATE:{className:'IssuanceGate',useSQLite:true}},r2Buckets:{ISSUER_DISPATCH_JOURNAL:'issuer-dispatch-journal',ISSUER_TARGET_JOURNAL:'issuer-target-journal'},bindings:{ISSUER_TARGET_FENCE_KEY:Buffer.alloc(32,40).toString('base64'),ISSUER_GENERATION:'1',ISSUER_GATE_PROOF_KEY:Buffer.alloc(32,39).toString('base64')},serviceBindings:{V2_ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},PROVIDER_V2:{name:'issuer',entrypoint:'V2Issuer'}}},
    {name:'issuer',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-issuer/src/index.js',contents:issuer},{type:'ESModule',path:'services/shared/integrity.js',contents:await load('../services/shared/integrity.ts')},{type:'ESModule',path:'services/shared/v2-issuer-ledger-intent.js',contents:await load('../services/shared/v2-issuer-ledger-intent.ts')}],bindings:{ISSUER_ENABLED:'true',CLOUDFLARE_API_TOKEN:'synthetic',INTEGRITY_KEY:Buffer.alloc(32,33).toString('base64'),ALLOWED_PROBE_HOSTS:'probe.example.com'},serviceBindings:{ISSUER_GATE_PROOF:{name:'gate',entrypoint:'IssuerGateProof'},TEST_FETCH:'provider',V2_ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},SCHEDULER_PROOF:{name:'scheduler',entrypoint:'SchedulerV2IssuerProof'},RECEIPT_INTENTS:{name:'dispatch',entrypoint:'V2IssuerReceiptIntents'},LEDGER_INTENTS:{name:'dispatch',entrypoint:'V2IssuerLedgerIntents'},V2_LEDGER:{name:'issuer-fixtures',entrypoint:'Ledger'},ADAPTER:{name:'issuer-fixtures',entrypoint:'Adapter'},V2_STAGE:{name:'issuer-fixtures',entrypoint:'Stage'},RECEIPTS:{name:'issuer-fixtures',entrypoint:'Receipt'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{GATE_ADMIN:{name:'gate',entrypoint:'TestGateAdmin'},SHIM:{name:'admission-shim',entrypoint:'Shim'},RECOVERY:{name:'scheduler',entrypoint:'SchedulerV2Recovery'},ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},ISSUER:{name:'control',entrypoint:'V2IssuerAdmissions'},DISPATCHER:{name:'dispatch',entrypoint:'V2IssuerDispatch'},PROVIDER:{name:'provider',entrypoint:'Observe'},ISSUE:{name:'scheduler',entrypoint:'SchedulerV2Issue'},CLAIM:{name:'scheduler',entrypoint:'SchedulerV2IssuerClaim'},CLAIM_PROOF:{name:'scheduler',entrypoint:'SchedulerV2IssuerProof'},FACADE:{name:'scheduler',entrypoint:'TestRotationFacade'}}}
  ]}));
  const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input:method==='begin' && ['ADMISSIONS','ISSUER','VAULT','IA','VA'].includes(binding) ? {...input,expectedEpoch:input?.expectedEpoch??2} : input})}); return {status:res.status,body:await res.json()};};
  try {
    assert.equal((await call('ADMIN','bootstrap',{})).status,200);
    assert.equal((await call('GATE_ADMIN','activate',{id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',expectedGeneration:0,expectedEpoch:0})).status,200);
    const controlStorage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'});
    const before=JSON.parse((await controlStorage.exec('SELECT state FROM v2_control WHERE id=1'))[0].state);
    const fields=['cygnus.v2-operations.control-event.v2','control-one',base.targetNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]], tag=await mac(fields), body=JSON.stringify([...fields,tag]);
    await(await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/control-one/0000000000000001.json',body);
    await controlStorage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:tag,lastBody:body}));
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    const sql=await mf.unsafeGetDurableObjectStorage('scheduler','RotationSchedulerV2',{name:'rotation-scheduler'});
    await sql.exec('UPDATE history_revision SET revision=2 WHERE id=1');
    await sql.exec('UPDATE v2_scheduler_control SET ready=1,acknowledged_revision=2,acknowledged_digest=? WHERE id=1',genesis);
    await sql.exec('INSERT INTO v2_scheduler_bootstrap VALUES (1,?)',JSON.stringify(state));
    const config={path:'access/test',accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example.com',intervalSeconds:8000,graceSeconds:4000,refreshSeconds:600,consumers:[{role:'reader',subject:'consumer'}]};
    const configured=await call('FACADE','configure',config); assert.equal(configured.status,200,JSON.stringify(configured.body));
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM pending_schedules'))[0].n,0);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_outbox'))[0].n,0);
    assert.equal((await sql.exec('SELECT revision FROM history_revision'))[0].revision,4);
    const duplicate=await call('FACADE','configure',{...config,path:'access/duplicate'}); assert.equal(duplicate.status,409);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_admission'))[0].n,0);
    const first={...config,path:'access/reuse-one',serviceTokenId:'c'.repeat(36)};
    const second={...config,path:'access/reuse-two',serviceTokenId:'d'.repeat(36)};
    assert.equal((await call('FACADE','configure',[first,'reuse-request'])).status,200);
    const reused=await call('FACADE','configure',[second,'reuse-request']);
    assert.equal(reused.status,409);assert.match(reused.body.error,/audit event ID already used/);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM schedules WHERE path=?',second.path))[0].n,0);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_admission'))[0].n,0);
    await sql.exec('UPDATE v2_scheduler_control SET ready=0');
    await sql.exec('INSERT INTO adoption VALUES (?,?,?,?,?,?)',config.path,5,'old-job',9000,JSON.stringify(config.consumers),'[]');
    await sql.exec('UPDATE v2_scheduler_control SET ready=1');
    const denied=await call('FACADE','acknowledge',{path:config.path,version:5,role:'reader',subject:'wrong',requestId:'denied'}); assert.equal(denied.status,409);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_admission'))[0].n,0);
    const ack=await call('FACADE','acknowledge',{path:config.path,version:5,role:'reader',subject:'consumer',requestId:'ok'}); assert.equal(ack.status,200,JSON.stringify(ack.body));
    assert.equal(ack.body.value.acknowledgements.length,1);
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_outbox'))[0].n,0);
    const jobId='11111111-1111-4111-8111-111111111111',job={...config,jobId,state:'reserved',createdAt:1,previousExpiresAt:0};
    await sql.exec('UPDATE v2_scheduler_control SET ready=0');
    await sql.exec('INSERT INTO jobs VALUES (?,?,?,?)',jobId,job.path,job.state,JSON.stringify(job));
    await sql.exec('UPDATE v2_scheduler_control SET ready=1');
    const claim=await call('CLAIM','claim',{jobId});assert.equal(claim.status,200,JSON.stringify(claim.body));assert.equal(claim.body.value.issuerEpoch,2);
    const admission=await call('ISSUER','begin',{id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',capability:'cap:v1:'+'f'.repeat(64)});
    assert.equal(admission.status,200,JSON.stringify(admission.body));
    const issuance={...claim.body.value,version:1};
    assert.equal((await call('CLAIM_PROOF','assertIssuance',{admission:admission.body.value,issuance})).status,200);
    assert.equal((await call('ISSUER','finish',admission.body.value)).status,200);
    const workflowId='33333333-3333-4333-8333-333333333333',workflowJob={...config,path:'access/workflow',serviceTokenId:'ffffffff-ffff-ffff-ffff-ffffffffffff',jobId:workflowId,state:'reserved',createdAt:1,previousExpiresAt:0};
    await sql.exec('UPDATE v2_scheduler_control SET ready=0');await sql.exec('INSERT INTO jobs VALUES (?,?,?,?)',workflowId,workflowJob.path,workflowJob.state,JSON.stringify(workflowJob));await sql.exec('UPDATE v2_scheduler_control SET ready=1');
    const issued=await call('ISSUE','issue',{jobId:workflowId,version:1});assert.equal(issued.status,200,JSON.stringify(issued.body));assert.equal(issued.body.value.itemId,workflowId);
    assert.equal((await call('ISSUE','issue',{jobId:workflowId,version:1})).status,409);
    assert.equal((await call('PROVIDER','count',{})).body.value,1);
    const lateJobId='22222222-2222-4222-8222-222222222222',lateJob={...config,path:'access/late',serviceTokenId:'e'.repeat(36),jobId:lateJobId,state:'reserved',createdAt:1,previousExpiresAt:0};
    await sql.exec('UPDATE v2_scheduler_control SET ready=0');
    await sql.exec('INSERT INTO jobs VALUES (?,?,?,?)',lateJobId,lateJob.path,lateJob.state,JSON.stringify(lateJob));
    await sql.exec('UPDATE v2_scheduler_control SET ready=1');
    const lateClaim=await call('CLAIM','claim',{jobId:lateJobId});assert.equal(lateClaim.status,200,JSON.stringify(lateClaim.body));assert.equal(lateClaim.body.value.issuerEpoch,2);
    assert.equal((await call('SHIM','arm',{})).status,200);
    const lost=await call('FACADE','configure',{...config,path:'access/epoch-lost'});assert.equal(lost.status,409);assert.match(lost.body.error,/lost before begin/);
    const beginning=(await sql.exec('SELECT id,epoch,phase FROM v2_scheduler_admission WHERE singleton=1'))[0];assert.equal(beginning.epoch,2);assert.equal(beginning.phase,'beginning');
    const pause=await call('RESTORE','pause',{});assert.equal(pause.status,200);
    assert.equal((await call('SHIM','allow',{})).status,200);
    const recovered=await call('RECOVERY','reconcileAdmission');assert.equal(recovered.status,200,JSON.stringify(recovered.body));
    assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_admission'))[0].n,0);
    assert.equal((await controlStorage.exec('SELECT COUNT(*) AS n FROM v2_control_admissions WHERE id=?',beginning.id))[0].n,0);
    assert.equal((await call('SHIM','replay',{})).status,409);
    await sql.exec("INSERT INTO v2_scheduler_admission VALUES (1,?,?,?,NULL,'beginning')",'legacy-scheduler','scheduler-configure','cap:v1:'+'a'.repeat(64));assert.equal((await call('RECOVERY','reconcileAdmission')).status,200);assert.equal((await sql.exec('SELECT COUNT(*) AS n FROM v2_scheduler_admission'))[0].n,0);assert.equal((await controlStorage.exec("SELECT COUNT(*) AS n FROM v2_control_admissions WHERE id='legacy-scheduler' AND completed=2"))[0].n,1);
    const paused=JSON.parse((await controlStorage.exec('SELECT state FROM v2_control WHERE id=1'))[0].state);
    const resumedFields=['cygnus.v2-operations.control-event.v2','control-one',base.targetNamespace,paused.seq+1,paused.head,'test-resume',{},[paused.epoch,false,0,paused.totalAdmissions,null,paused.admissionSet]], resumedDigest=await mac(resumedFields),resumedBody=JSON.stringify([...resumedFields,resumedDigest]);
    await(await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put(`v2-control/control-one/${String(paused.seq+1).padStart(16,'0')}.json`,resumedBody);
    await controlStorage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...paused,seq:paused.seq+1,maintenance:false,head:resumedDigest,lastBody:resumedBody}));
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    const staleJob={...lateClaim.body.value,version:1},issuanceFields=['jobId','path','version','accountId','serviceTokenId','probeUrl','previousExpiresAt','refreshSeconds'];
    const stale=await call('DISPATCHER','issue',Object.fromEntries(issuanceFields.map(field=>[field,staleJob[field]])));
    assert.equal(stale.status,409);assert.match(stale.body.error,/issuer job differs/);
    assert.equal((await call('PROVIDER','count',{})).body.value,1);
    assert.equal((await call('RESTORE','status',{})).body.value.outstanding,1);
  } finally { await mf.dispose(); }
});
