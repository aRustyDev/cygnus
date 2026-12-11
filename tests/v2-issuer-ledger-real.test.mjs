import {migrationImports} from './migration-test-imports.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
async function load(path){const source=await readFile(new URL(path,import.meta.url),'utf8');const js=ts.transpileModule(migrationImports(source),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);}
const {V2OperationsControl: NativeControl}=await load('../services/shared/v2-operations-control.ts');
// Synthetic fixture defaults; production requires an explicit persisted epoch.
class V2OperationsControl extends NativeControl { beginScheduler(x){return super.beginScheduler({...x,expectedEpoch:x.expectedEpoch??2});} beginVault(x){return super.beginVault({...x,expectedEpoch:x.expectedEpoch??2});} beginIssuer(x){return super.beginIssuer({...x,expectedEpoch:x.expectedEpoch??2});} }
const {V2LedgerAuthority}=await load('../services/ledger-v2/src/history-authority.ts');
const {V2Ledger}=await load('../services/ledger-v2/src/ledger.ts');
const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64');
const publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
const stateKey=Buffer.alloc(32,9).toString('base64'), controlKey=Buffer.alloc(32,10).toString('base64'), admissionKey=Buffer.alloc(32,11).toString('base64'), historyKey=Buffer.alloc(32,12).toString('base64');
const namespace='sha256:'+'a'.repeat(64), tag='hmac-sha256:v2:'+'f'.repeat(64);
function storage(){const db=new DatabaseSync(':memory:');return {db,async getAlarm(){return null;},async list(){return new Map();},sql:{exec(query,...args){const s=db.prepare(query),rows=s.columns().length?s.all(...args):(s.run(...args),[]);return {toArray:()=>rows,one:()=>{if(rows.length!==1)throw Error('not one');return rows[0];}};}},transactionSync(f){db.exec('BEGIN');try{const r=f();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};}
function bucket(){const objects=new Map();return {objects,async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async head(k){return objects.has(k)?{}:null;},async put(k,v){if(objects.has(k))return null;objects.set(k,v);return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};}
async function activate(control,store,archive){
 const before=JSON.parse(store.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
 const fields=['cygnus.v2-operations.control-event.v2','control',namespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
 const k=await crypto.subtle.importKey('raw',Buffer.from(controlKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
 const body=JSON.stringify([...fields,digest]);archive.objects.set('v2-control/control/0000000000000001.json',body);
 store.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
}

globalThis.RealDispatchBase = class { constructor(ctx,env) { this.ctx=ctx; this.env=env; } };
const dispatchRaw = (await readFile(new URL('../services/v2-issuer-dispatch/src/index.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.RealDispatchBase, WorkerEntrypoint=globalThis.RealDispatchBase;');
const dispatchJs=ts.transpileModule(dispatchRaw,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {Dispatch}=await import(`data:text/javascript;base64,${Buffer.from(dispatchJs).toString('base64')}`);
const {issuerLedgerIntentDigest}=await import(new URL('../services/shared/v2-issuer-ledger-intent.ts',import.meta.url));
for(const lost of ['committed','archive'])test(`real ledger and Operations reconcile ${lost} issuer capacity under its exact stored intent`,async()=>{
 const cStore=storage(), cArchive=bucket(), schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap(); await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const aStore=storage(),aArchive=bucket(),authority=new V2LedgerAuthority(aStore,aArchive,gate,namespace,historyKey,publicKey);
 const lStore=storage(),lArchive=bucket(),ledger=new V2Ledger(lStore,gate,authority,lArchive,namespace,stateKey,privateKey);
 const vault=await control.beginVault({id:'bootstrap',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 let value; const ds={async get(){return structuredClone(value);},async put(_k,v){value=structuredClone(v);}};
 let calls=0;
 const env={DISPATCH_ENABLED:'true',OPERATIONS_RESTORE:control,ADMISSIONS:{runningEpoch:()=>control.runningEpoch(),fencedAbsent:x=>control.fencedAbsentIssuer(x),begin:x=>control.beginIssuer(x),assertEpoch:x=>control.assertIssuer(x),finish:x=>control.finishIssuer(x),reconcile:x=>control.reconcileIssuer(x)},
  SCHEDULER_PROOF:{async assertIssuance(){}},ISSUER_LEDGER:{async reconcile(x){await ledger.reconcile(x);},async fenceAbsent(x){await ledger.fenceAbsent(x);}},
  GUARDED_ISSUER:{async issue({issuance,admission}){calls++;const expectedRevision=await ledger.nextRevision({admission});const intentDigest=await issuerLedgerIntentDigest('capacity',issuance.jobId,[issuance.path,issuance.version]);const callback=new Dispatch({storage:ds},env);await callback.prepareLedgerIntent({admission,step:'capacity',revision:expectedRevision,intentDigest});
    if(lost==='archive'){const put=lArchive.put;let first=true;lArchive.put=async(...a)=>{if(first){first=false;throw Error('archive unavailable');}return put(...a);};}
    await ledger.reserveIssuerCapacity({admission,jobId:issuance.jobId,path:issuance.path,version:issuance.version,expectedRevision,intentDigest});throw Error('lost ledger acknowledgement');}}};
 const jobId='11111111-1111-4111-8111-111111111111',input={jobId,path:'path',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://example.test',previousExpiresAt:2e12,refreshSeconds:300};
 await assert.rejects(new Dispatch({storage:ds},env).issue(input));
 assert.equal(value.phase,'dispatching');assert.equal(value.ledgerIntent.state,'pending');
 await control.pause();
 const exact={admission:{id:value.id,kind:'issuer-v2-dispatch',epoch:value.epoch,capability:value.capability},expectedRevision:value.ledgerIntent.revision,step:value.ledgerIntent.step,intentDigest:value.ledgerIntent.intentDigest};
 await assert.rejects(ledger.reconcile({...exact,step:'claim'}));
 await assert.rejects(ledger.reconcile({...exact,intentDigest:'sha256:'+'e'.repeat(64)}));
 await assert.rejects(ledger.reconcile({...exact,expectedRevision:exact.expectedRevision+1}));
 await assert.rejects(ledger.reconcile({...exact,admission:{...exact.admission,capability:'cap:v1:'+'f'.repeat(64)}}));
 await assert.rejects(new Dispatch({storage:ds},env).fenceAbsentLedger({jobId}));
 assert.equal(value.ledgerIntent.state,'fencing_absent');
 assert.deepEqual(await new Dispatch({storage:ds},env).reconcileLedger({jobId}),{reconciled:true,requiresRecovery:true});
 assert.equal(value.ledgerIntent.state,'reconciled');assert.equal((await control.status()).outstanding,1);assert.equal(calls,1);
 await assert.rejects(new Dispatch({storage:ds},env).issue(input),/already recorded/);
 await assert.rejects(new Dispatch({storage:ds},env).reconcileUndispatched({jobId}),/requires recovery/);
});

test('synthetic-open issuer and real ledger execute capacity, claim, receipt and completion',async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const aStore=storage(),aArchive=bucket(),authority=new V2LedgerAuthority(aStore,aArchive,gate,namespace,historyKey,publicKey);
 const lStore=storage(),lArchive=bucket(),ledger=new V2Ledger(lStore,gate,authority,lArchive,namespace,stateKey,privateKey);
 const vault=await control.beginVault({id:'bootstrap',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 let value,posts=0,stages=0;const ds={async get(){return structuredClone(value);},async put(_k,v){value=structuredClone(v);}};
 const env={DISPATCH_ENABLED:'true',OPERATIONS_RESTORE:control,ADMISSIONS:{runningEpoch:()=>control.runningEpoch(),fencedAbsent:x=>control.fencedAbsentIssuer(x),begin:x=>control.beginIssuer(x),assertEpoch:x=>control.assertIssuer(x),finish:x=>control.finishIssuer(x),reconcile:x=>control.reconcileIssuer(x)},SCHEDULER_PROOF:{async assertIssuance(){}},ISSUER_LEDGER:{async reconcile(x){return ledger.reconcile(x);}}};
 globalThis.RealIssuerBase=class {constructor(ctx,env){this.ctx=ctx;this.env=env;}};
 const issuerRaw=(await readFile(new URL('../services/v2-issuer/src/index.ts',import.meta.url),'utf8')).replace('#dispatchGraphVerified():boolean{return false;}','#dispatchGraphVerified():boolean{return true;}').replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.RealIssuerBase;').replace("'../../shared/integrity'",JSON.stringify(new URL('../services/shared/integrity.ts',import.meta.url).href)).replace("'../../shared/v2-issuer-ledger-intent'",JSON.stringify(new URL('../services/shared/v2-issuer-ledger-intent.ts',import.meta.url).href));
 const issuerJs=ts.transpileModule(issuerRaw,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const {V2Issuer}=await import(`data:text/javascript;base64,${Buffer.from(issuerJs).toString('base64')}`);
 let receipt=null;
 const ienv={ISSUER_GATE_PROOF:{async assert(){},async consume(){}},ISSUER_ENABLED:'true',INTEGRITY_KEY:Buffer.alloc(32,3).toString('base64'),CLOUDFLARE_API_TOKEN:'not-a-real-token',ALLOWED_PROBE_HOSTS:'probe.example',V2_LEDGER:{nextRevision:x=>ledger.nextRevision(x),publicationHighWater:x=>ledger.publicationHighWater(x),reserveIssuerCapacity:x=>ledger.reserveIssuerCapacity(x),recordReceipt:x=>ledger.recordReceipt(x),completeIssue:x=>ledger.completeIssue(x),async claimIssue(x){const result=await ledger.claimIssue(x);const claim={admission:x.admission,jobId:x.jobId,path:x.path,version:x.version,accountId:x.accountId,serviceTokenId:x.serviceTokenId};await ledger.assertIssuerClaim(claim);for(const changed of [{...claim,path:'other'},{...claim,version:claim.version+1},{...claim,accountId:'f'.repeat(32)},{...claim,serviceTokenId:'cccccccc-cccc-cccc-cccc-cccccccccccc'},{...claim,admission:{...claim.admission,capability:'cap:v1:'+'f'.repeat(64)}}])await assert.rejects(ledger.assertIssuerClaim(changed));return result;}},V2_ISSUER_PROOF:{assertEpoch:a=>control.assertIssuer(a)},SCHEDULER_PROOF:{async assertIssuance(){}},
  RECEIPT_INTENTS:{prepare:i=>new Dispatch({storage:ds},env).prepareReceiptIntent(i),acknowledge:i=>new Dispatch({storage:ds},env).acknowledgeReceiptIntent(i)},
  LEDGER_INTENTS:{prepare:i=>new Dispatch({storage:ds},env).prepareLedgerIntent(i),acknowledge:i=>new Dispatch({storage:ds},env).acknowledgeLedgerIntent(i)},
  RECEIPTS:{async recordIssuerReceipt(i){await control.assertIssuer(i.admission);receipt=i.digest;}},ADAPTER:{async ensureReady(){}},V2_STAGE:{async stage(){assert.ok(receipt);stages++;return {itemId:'item'};}}};
 // This in-process ledger test uses a synthetic gate; the composed RPC tests exercise the real gate.
 env.GUARDED_ISSUER={issue:x=>new V2Issuer({},ienv).issue({...x,gateProof:{gate:{jobId:x.issuance.jobId,generation:1,epoch:1},signature:'hmac-sha256:v2:'+'f'.repeat(64)}})};
 const jobId='11111111-1111-4111-8111-111111111111',input={jobId,path:'path',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://probe.example/',previousExpiresAt:Date.now()+3600000,refreshSeconds:300};
 const original=globalThis.fetch;globalThis.fetch=async(_url,options)=>{if(options.method==='GET')return Response.json({success:true,result:{id:input.serviceTokenId,enabled:true,duration:'forever'}});posts++;return Response.json({success:true,result:{client_id:'id',client_secret:'secret'}});};
 try {
  const result=await new Dispatch({storage:ds},env).issue(input);
  assert.equal(result.itemId,'item');assert.equal(posts,1);assert.equal(stages,1);
  assert.equal(value.ledgerIntent.step,'complete');assert.equal(value.ledgerIntent.state,'acknowledged');
  assert.equal(lStore.sql.exec('SELECT COUNT(*) AS n FROM ledger_operation_intents').one().n,4);
  assert.equal(lStore.sql.exec('SELECT COUNT(*) AS n FROM ledger_capacity_reservations').one().n,1);
  assert.equal(lStore.sql.exec('SELECT settled FROM ledger_attempts WHERE job_id=?',jobId).one().settled,1);
  assert.equal((await control.status()).outstanding,0);
 } finally {globalThis.fetch=original;}
});


test('real ledger absence fence survives lost acknowledgement and burns the delayed exact mutation',async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const aStore=storage(),aArchive=bucket(),authority=new V2LedgerAuthority(aStore,aArchive,gate,namespace,historyKey,publicKey),lStore=storage(),lArchive=bucket(),ledger=new V2Ledger(lStore,gate,authority,lArchive,namespace,stateKey,privateKey);
 const vault=await control.beginVault({id:'bootstrap',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 let value, originalRequest, fenceCalls=0, providerCalls=0; const ds={async get(){return structuredClone(value);},async put(_k,v){value=structuredClone(v);}};
 const env={DISPATCH_ENABLED:'true',OPERATIONS_RESTORE:control,ADMISSIONS:{runningEpoch:()=>control.runningEpoch(),fencedAbsent:x=>control.fencedAbsentIssuer(x),begin:x=>control.beginIssuer(x),assertEpoch:x=>control.assertIssuer(x),finish:x=>control.finishIssuer(x),reconcile:x=>control.reconcileIssuer(x)},SCHEDULER_PROOF:{async assertIssuance(){}},
  ISSUER_LEDGER:{async reconcile(x){return ledger.reconcile(x);},async fenceAbsent(x){await ledger.fenceAbsent(x);if(++fenceCalls===1)throw Error('lost absence acknowledgement');}},
  GUARDED_ISSUER:{async issue({issuance,admission}){providerCalls++;const expectedRevision=await ledger.nextRevision({admission}),intentDigest=await issuerLedgerIntentDigest('capacity',issuance.jobId,[issuance.path,issuance.version]);originalRequest={admission,jobId:issuance.jobId,path:issuance.path,version:issuance.version,expectedRevision,intentDigest};await new Dispatch({storage:ds},env).prepareLedgerIntent({admission,step:'capacity',revision:expectedRevision,intentDigest});throw Error('request not sent');}}};
 const jobId='11111111-1111-4111-8111-111111111111',input={jobId,path:'path',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://example.test',previousExpiresAt:2e12,refreshSeconds:300};
 await assert.rejects(new Dispatch({storage:ds},env).issue(input),/request not sent/);
 await assert.rejects(new Dispatch({storage:ds},env).fenceAbsentLedger({jobId}),/lost absence acknowledgement/);
 assert.equal(value.ledgerIntent.state,'fencing_absent');
 assert.deepEqual(await new Dispatch({storage:ds},env).fenceAbsentLedger({jobId}),{fenced:true,requiresRecovery:true});
 assert.deepEqual(await new Dispatch({storage:ds},env).fenceAbsentLedger({jobId}),{fenced:true,requiresRecovery:true});
 assert.equal(value.ledgerIntent.state,'absent');assert.equal((await control.status()).outstanding,1);assert.equal(providerCalls,1);
 // Test-only simulated post-maintenance delivery; actual control remains paused.
 gate.assertEpoch=async()=>{};
 await assert.rejects(ledger.reserveIssuerCapacity(originalRequest),/revision|fenced|diverged/);
 assert.equal(lStore.sql.exec('SELECT COUNT(*) AS n FROM ledger_capacity_reservations').one().n,0);
 await assert.rejects(new Dispatch({storage:ds},env).issue(input),/already recorded/);
 await assert.rejects(new Dispatch({storage:ds},env).reconcileUndispatched({jobId}),/requires recovery/);
});

test('in-flight original ledger mutation cannot be fenced absent and reconciles as committed action',async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const aStore=storage(),aArchive=bucket(),authority=new V2LedgerAuthority(aStore,aArchive,gate,namespace,historyKey,publicKey),lStore=storage(),lArchive=bucket(),ledger=new V2Ledger(lStore,gate,authority,lArchive,namespace,stateKey,privateKey);
 const vault=await control.beginVault({id:'bootstrap',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 let value,release,ready;const blocked=new Promise(resolve=>{release=resolve;}),entered=new Promise(resolve=>{ready=resolve;});const put=lArchive.put;
 lArchive.put=async(...args)=>{if(args[0].endsWith('0000000000000001.json')){ready();await blocked;}return put(...args);};
 const ds={async get(){return structuredClone(value);},async put(_k,v){value=structuredClone(v);}};
 const env={DISPATCH_ENABLED:'true',OPERATIONS_RESTORE:control,ADMISSIONS:{runningEpoch:()=>control.runningEpoch(),fencedAbsent:x=>control.fencedAbsentIssuer(x),begin:x=>control.beginIssuer(x),assertEpoch:x=>control.assertIssuer(x),finish:x=>control.finishIssuer(x),reconcile:x=>control.reconcileIssuer(x)},SCHEDULER_PROOF:{async assertIssuance(){}},ISSUER_LEDGER:{reconcile:x=>ledger.reconcile(x),fenceAbsent:x=>ledger.fenceAbsent(x)},
  GUARDED_ISSUER:{async issue({issuance,admission}){const expectedRevision=await ledger.nextRevision({admission}),intentDigest=await issuerLedgerIntentDigest('capacity',issuance.jobId,[issuance.path,issuance.version]);await new Dispatch({storage:ds},env).prepareLedgerIntent({admission,step:'capacity',revision:expectedRevision,intentDigest});await ledger.reserveIssuerCapacity({admission,jobId:issuance.jobId,path:issuance.path,version:issuance.version,expectedRevision,intentDigest});throw Error('no provider');}}};
 const jobId='11111111-1111-4111-8111-111111111111',input={jobId,path:'path',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://example.test',previousExpiresAt:2e12,refreshSeconds:300};
 const issued=new Dispatch({storage:ds},env).issue(input); const outcome=assert.rejects(issued);await entered;
 await assert.rejects(new Dispatch({storage:ds},env).fenceAbsentLedger({jobId}),/operation in flight/);
 release();await outcome;assert.equal((await control.status()).outstanding,1);
 await assert.rejects(new Dispatch({storage:ds},env).fenceAbsentLedger({jobId}),/prior mutation/);
 assert.deepEqual(await new Dispatch({storage:ds},env).reconcileLedger({jobId}),{reconciled:true,requiresRecovery:true});
 assert.equal(lStore.sql.exec('SELECT COUNT(*) AS n FROM ledger_capacity_reservations').one().n,1);
 assert.equal((await control.status()).outstanding,1);
});
