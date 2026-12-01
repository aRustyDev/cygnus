import {migrationImports} from './migration-test-imports.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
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
const intent=(step,job,...fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,job,...fields])).digest('hex');
async function reserve(ledger,a){return ledger.reserveIssuerCapacity({...a,expectedRevision:await ledger.nextRevision({admission:a.admission}),intentDigest:intent('capacity',a.jobId,a.path,a.version)});}
async function claimArgs(ledger,a){return {...a,expectedRevision:await ledger.nextRevision({admission:a.admission}),intentDigest:intent('claim',a.jobId,a.path,a.version,a.accountId.toLowerCase(),a.serviceTokenId.toLowerCase())};}
function exactLedger(ledger) {
  const specs={preparePublication:['vault-prepare-publication',i=>[i.path,i.version,i.itemId,i.digest]],completePublication:['vault-complete-publication',i=>[i.path,i.version,i.itemId,i.digest]],prepareDeletion:['vault-prepare-deletion',i=>[i.path,i.version,i.deletedAt]],completeDeletion:['vault-complete-deletion',i=>[i.path,i.version,i.deletedAt]],fenceNeverIssued:['vault-fence-never-issued',i=>[i.path,i.version]]};
  return new Proxy(ledger,{get(target,name){const fn=target[name];if(name in specs)return async input=>{const [step,fields]=specs[name],id=input.jobId ?? input.operationId,revision=input.expectedRevision ?? await target.nextRevision({admission:input.admission});const intentDigest='sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,id,...fields(input)])).digest('hex');return fn.call(target,{...input,expectedRevision:revision,intentDigest});};return typeof fn==='function'?fn.bind(target):fn;}});
}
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
for (const pausePoint of ['ledger snapshot','authority event']) test(`real Operations pause during ${pausePoint} permits only same-capability exact journaling`,async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const authorityStore=storage(),authorityArchive=bucket(),authority=new V2LedgerAuthority(authorityStore,authorityArchive,gate,namespace,historyKey,publicKey);
 const ledgerStore=storage(),ledgerArchive=bucket(),ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 const vault=await control.beginVault({id:'v',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 const issuer=await control.beginIssuer({id:'i',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'c'.repeat(64)});
 const baseAttempt={jobId:'job',path:'path',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admission:issuer};
 await reserve(ledger,baseAttempt); const attempt=await claimArgs(ledger,baseAttempt);
 const target=pausePoint==='ledger snapshot'?ledgerArchive:authorityArchive,put=target.put;let pauseOnce=true;
 target.put=async(k,v,o)=>{const r=await put(k,v,o);if(pauseOnce && k.endsWith('0000000000000002.json')){pauseOnce=false;await control.pause();}return r;};
 await assert.rejects(ledger.claimIssue(attempt),/fenced/);
 assert.equal(JSON.stringify(authorityStore.sql.exec('SELECT state FROM v2_ledger_authority').toArray()).includes(issuer.capability),false);
 for(const body of authorityArchive.objects.values()) assert.equal(body.includes(issuer.capability),false);
 assert.equal(JSON.stringify(ledgerStore.sql.exec('SELECT * FROM ledger_dirty_admission').toArray()).includes(issuer.capability),false);
 for(const body of ledgerArchive.objects.values()) assert.equal(body.includes(issuer.capability),false);
 await assert.rejects(ledger.reconcile({...issuer,capability:'cap:v1:'+'d'.repeat(64)}),/fenced/);
 await assert.rejects(authority.recordReconcile({revision:1,previousDigest:tag,stateDigest:tag,admission:issuer,proof:tag}),/invalid reconciliation proof/);
 await ledger.reconcile({admission:issuer,expectedRevision:attempt.expectedRevision,step:'claim',intentDigest:attempt.intentDigest});
 assert.equal((await authority.current()).revision,2);
 assert.equal(ledgerStore.sql.exec('SELECT COUNT(*) AS n FROM ledger_attempts').one().n,1);
 await assert.rejects(ledger.claimIssue(attempt),/fenced/);
 assert.equal((await control.status()).outstanding,1);
 await control.finishIssuer(issuer);
 assert.equal((await control.status()).outstanding,0);
 await assert.rejects(ledger.reconcile(issuer),/fenced/);
});

for (const pausePoint of ['ledger genesis snapshot','authority genesis event']) test(`paused ${pausePoint} recovers only the original genesis intent`,async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return control.assertVault(a);},async assertReconcile(a){return control.assertVaultReconcile(a);}};
 const authorityStore=storage(),authorityArchive=bucket(),authority=new V2LedgerAuthority(authorityStore,authorityArchive,gate,namespace,historyKey,publicKey);
 const ledgerStore=storage(),ledgerArchive=bucket(),ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 const vault=await control.beginVault({id:'genesis',kind:'vault-v2-mutation',capability:'cap:v1:'+'e'.repeat(64)});
 const target=pausePoint==='ledger genesis snapshot'?ledgerArchive:authorityArchive,put=target.put;let once=true;
 target.put=async(k,v,o)=>{const r=await put(k,v,o);if(once && k.endsWith('0000000000000000.json')){once=false;await control.pause();}return r;};
 await assert.rejects(ledger.bootstrapEmpty(vault),/fenced/);
 assert.equal(ledgerStore.sql.exec('SELECT count(*) AS n FROM ledger_genesis_intent').one().n,1);
 assert.equal(JSON.stringify(ledgerStore.sql.exec('SELECT * FROM ledger_genesis_intent').toArray()).includes(vault.capability),false);
 assert.equal(JSON.stringify(authorityStore.sql.exec('SELECT state FROM v2_ledger_authority').toArray()).includes(vault.capability),false);
 for(const body of authorityArchive.objects.values())assert.equal(body.includes(vault.capability),false);
 await assert.rejects(ledger.reconcileGenesis({...vault,capability:'cap:v1:'+'f'.repeat(64)}),/fenced/);
 await assert.rejects(authority.bootstrapReconcile({stateDigest:tag,admission:vault,proof:tag}),/invalid reconciliation proof/);
 const foreign=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const proofFields=['cygnus.v2-ledger-genesis-proof.v1',namespace,tag,vault.id,vault.kind,vault.epoch,vault.capability];
 const badProof='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},foreign.privateKey,new TextEncoder().encode(JSON.stringify(proofFields)))).toString('hex');
 await assert.rejects(authority.bootstrapReconcile({stateDigest:tag,admission:vault,proof:badProof}),/invalid reconciliation proof/);
 await ledger.reconcileGenesis(vault);
 assert.equal((await authority.current()).revision,0);
 assert.equal(ledgerStore.sql.exec('SELECT count(*) AS n FROM ledger_genesis_intent').one().n,0);
 assert.equal((await control.status()).outstanding,1);
 await control.finishVault(vault);
 await assert.rejects(ledger.reconcileGenesis(vault),/fenced/);
});

test('lost genesis response after local commit reconciles after restart and pause',async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return control.assertVault(a);},async assertReconcile(a){return control.assertVaultReconcile(a);}};
 const authorityStore=storage(),authorityArchive=bucket(),authority=new V2LedgerAuthority(authorityStore,authorityArchive,gate,namespace,historyKey,publicKey);
 const ledgerStore=storage(),ledgerArchive=bucket();let ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 const vault=await control.beginVault({id:'genesis',kind:'vault-v2-mutation',capability:'cap:v1:'+'e'.repeat(64)});
 await ledger.bootstrapEmpty(vault); // response was lost after the final transaction
 await control.pause();ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 assert.equal(ledgerStore.sql.exec('SELECT COUNT(*) AS n FROM ledger_genesis_intent').one().n,0);
 await assert.rejects(ledger.reconcileGenesis({...vault,capability:'cap:v1:'+'f'.repeat(64)}),/fenced/);
 await ledger.reconcileGenesis(vault);await ledger.reconcileGenesis(vault);
 assert.equal((await authority.current()).revision,0);assert.equal((await control.status()).outstanding,1);
 await control.finishVault(vault);
});

test('lost dirty completion response reconciles exact revision after restart and pause',async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const authorityStore=storage(),authorityArchive=bucket(),authority=new V2LedgerAuthority(authorityStore,authorityArchive,gate,namespace,historyKey,publicKey);
 const ledgerStore=storage(),ledgerArchive=bucket();let ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 const vault=await control.beginVault({id:'genesis',kind:'vault-v2-mutation',capability:'cap:v1:'+'e'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 const issuer=await control.beginIssuer({id:'issuer',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'c'.repeat(64)});
 const baseAttempt={jobId:'job',path:'p',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admission:issuer};
 await reserve(ledger,baseAttempt);const attempt=await claimArgs(ledger,baseAttempt);
 assert.equal(await ledger.claimIssue(attempt),true); // caller loses this acknowledgement
 await control.pause();ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 await assert.rejects(ledger.reconcile(issuer),/revision required/);
 await assert.rejects(ledger.reconcile({admission:issuer,expectedRevision:3,step:'claim',intentDigest:attempt.intentDigest}),/receipt differs/);
 await assert.rejects(ledger.reconcile({admission:{...issuer,capability:'cap:v1:'+'d'.repeat(64)},expectedRevision:2,step:'claim',intentDigest:attempt.intentDigest}),/fenced/);
 const receipt=ledgerStore.sql.exec('SELECT state_digest FROM ledger_completed_receipts WHERE admission_id=? AND revision=2',issuer.id).one();
 ledgerStore.sql.exec('UPDATE ledger_completed_receipts SET state_digest=? WHERE admission_id=? AND revision=2',tag,issuer.id);
 await assert.rejects(ledger.reconcile({admission:issuer,expectedRevision:2,step:'claim',intentDigest:attempt.intentDigest}),/receipt differs/);
 ledgerStore.sql.exec('UPDATE ledger_completed_receipts SET state_digest=? WHERE admission_id=? AND revision=2',receipt.state_digest,issuer.id);
 await ledger.reconcile({admission:issuer,expectedRevision:2,step:'claim',intentDigest:attempt.intentDigest});await ledger.reconcile({admission:issuer,expectedRevision:2,step:'claim',intentDigest:attempt.intentDigest});
 assert.equal(ledgerStore.sql.exec('SELECT COUNT(*) AS n FROM ledger_attempts').one().n,1);
 assert.equal((await control.status()).outstanding,1);await control.finishIssuer(issuer);
});

test('never-issued proof remains under exclusive Vault admission and rejects claimed versions',async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const authority=new V2LedgerAuthority(storage(),bucket(),gate,namespace,historyKey,publicKey),ledger=exactLedger(new V2Ledger(storage(),gate,authority,bucket(),namespace,stateKey,privateKey));
 const request={id:'v',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)};const vault=await control.beginVault(request);
 await ledger.bootstrapEmpty(vault);
 await ledger.assertNeverIssued({admission:vault,path:'p',jobId:'job',version:1});
 await assert.rejects(control.beginIssuer({id:'i',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'b'.repeat(64)}),/unavailable/);
 const expectedRevision=await ledger.nextRevision({admission:vault});
 await assert.rejects(ledger.fenceNeverIssued({admission:vault,path:'p',jobId:'job',version:1,expectedRevision:expectedRevision+1}),/expected revision differs/);
 await ledger.fenceNeverIssued({admission:vault,path:'p',jobId:'job',version:1,expectedRevision});
 await ledger.fenceNeverIssued({admission:vault,path:'p',jobId:'job',version:1});
 await assert.rejects(ledger.fenceNeverIssued({admission:vault,path:'p',jobId:'other',version:1}),/fence differs/);
 await control.finishVault(vault);
 const issuer=await control.beginIssuer({id:'i',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'b'.repeat(64)});
 const blocked={admission:issuer,jobId:'job',path:'p',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'};
 await assert.rejects(ledger.claimIssue(await claimArgs(ledger,blocked)),/fenced/);
 await assert.rejects(ledger.claimIssue(await claimArgs(ledger,{...blocked,jobId:'other'})),/fenced/);
 const allowed={...blocked,jobId:'job2',path:'p2'};await reserve(ledger,allowed);await ledger.claimIssue(await claimArgs(ledger,allowed));await control.finishIssuer(issuer);
 const next=await control.beginVault({...request,id:'v2'});
 await assert.rejects(ledger.assertNeverIssued({admission:next,path:'p2',jobId:'job2',version:1}),/attempt/);
 await assert.rejects(ledger.assertNeverIssued({admission:next,path:'p2',jobId:'other',version:1}),/attempt/);
 await assert.rejects(ledger.fenceNeverIssued({admission:next,path:'p2',jobId:'job2',version:1}),/attempt/);
});

test('concurrent reservation attempts under real control cannot share one ledger revision',async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const ledgerStore=storage(),authority=new V2LedgerAuthority(storage(),bucket(),gate,namespace,historyKey,publicKey),ledger=new V2Ledger(ledgerStore,gate,authority,bucket(),namespace,stateKey,privateKey);
 const vault=await control.beginVault({id:'v',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 const issuer=await control.beginIssuer({id:'i',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'b'.repeat(64)});
 const revision=await ledger.nextRevision({admission:issuer});
 const request=(jobId,path)=>({admission:issuer,jobId,path,version:1,expectedRevision:revision,intentDigest:intent('capacity',jobId,path,1)});
 const result=await Promise.allSettled([ledger.reserveIssuerCapacity(request('j1','p1')),ledger.reserveIssuerCapacity(request('j2','p2'))]);
 assert.equal(result.filter(x=>x.status==='fulfilled').length,1);
 assert.equal(ledgerStore.sql.exec('SELECT count(*) AS n FROM ledger_capacity_reservations').one().n,1);
 assert.equal((await control.status()).outstanding,1);
});

async function resumeForTestOnly(store,archive){
 const before=JSON.parse(store.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),seq=before.seq+1,epoch=before.epoch+1;
 assert.equal(before.maintenance,true);assert.equal(before.outstanding,0);assert.equal(before.lease,null);
 const fields=['cygnus.v2-operations.control-event.v2','control',namespace,seq,before.head,'test-activation',{},[epoch,false,0,before.totalAdmissions,null,before.admissionSet]];
 const k=await crypto.subtle.importKey('raw',Buffer.from(controlKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
 archive.objects.set(`v2-control/control/${String(seq).padStart(16,'0')}.json`,body);
 store.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq,epoch,maintenance:false,head:digest,lastBody:body}));
}
async function absenceFixture(){
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});
 await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const historyArchive=bucket(),ledgerArchive=bucket(),ledgerStore=storage(),authority=new V2LedgerAuthority(storage(),historyArchive,gate,namespace,historyKey,publicKey);
 const ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 const vault=await control.beginVault({id:'v',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 const issuer=await control.beginIssuer({id:'i',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'b'.repeat(64)});
 return {control,cStore,cArchive,gate,ledger,ledgerStore,ledgerArchive,historyArchive,authority,issuer};
}
test('absence fence journals exact action and burns revision before delayed delivery',async()=>{
 const f=await absenceFixture();const req={admission:f.issuer,jobId:'j',path:'p',version:1,expectedRevision:1,intentDigest:intent('capacity','j','p',1)};
 const missing={admission:f.issuer,jobId:'j',expectedRevision:1,step:'capacity',intentDigest:req.intentDigest};
 await f.control.pause();await f.ledger.fenceAbsent(missing);await f.ledger.fenceAbsent(missing);
 const restarted=exactLedger(new V2Ledger(f.ledgerStore,f.gate,f.authority,f.ledgerArchive,namespace,stateKey,privateKey));
 await restarted.fenceAbsent(missing); // acknowledgement lost after local commit
 await assert.rejects(f.ledger.fenceAbsent({...missing,intentDigest:'sha256:'+'0'.repeat(64)}),/not fenced|differs/);
 await assert.rejects(f.ledger.reserveIssuerCapacity(req),/fenced/);
 assert.equal((await f.authority.current()).revision,1);
 await f.control.finishIssuer(f.issuer);await resumeForTestOnly(f.cStore,f.cArchive);
 const next=await f.control.beginIssuer({id:'new',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'c'.repeat(64),expectedEpoch:4});
 await assert.rejects(f.ledger.reserveIssuerCapacity({...req,admission:next}),/expected revision differs/);
 assert.equal(f.ledgerStore.sql.exec('SELECT count(*) AS n FROM ledger_capacity_reservations').one().n,0);
});
test('absence fencing snapshots the exact request before awaiting control',async()=>{
 const f=await absenceFixture(),original=intent('capacity','j','p',1);
 const missing={admission:{...f.issuer},jobId:'j',expectedRevision:1,step:'capacity',intentDigest:original};
 await f.control.pause();const pending=f.ledger.fenceAbsent(missing);
 missing.jobId='other';missing.intentDigest='sha256:'+'0'.repeat(64);missing.admission.capability='cap:v1:'+'f'.repeat(64);
 await pending;
 const rows=f.ledgerStore.sql.exec('SELECT job_id,intent_digest FROM ledger_absence_fences').toArray();
 assert.deepEqual(rows.map(row=>({...row})),[{job_id:'j',intent_digest:original}]);
 assert.equal((await f.control.status()).outstanding,1);
});
test('interrupted absence journal resumes exactly without treating provider outcome as known',async()=>{
 const f=await absenceFixture();const missing={admission:f.issuer,jobId:'j',expectedRevision:1,step:'receipt',intentDigest:intent('receipt','j',tag)};
 await f.control.pause();const original=f.historyArchive.get;let block=true;
 f.historyArchive.get=async key=>block && key.endsWith('0000000000000001.json')?null:original(key);
 await assert.rejects(f.ledger.fenceAbsent(missing),/journal write unavailable/);
 assert.equal(f.ledgerStore.sql.exec('SELECT action_phase FROM ledger_dirty_admission').one().action_phase,'absence');
 await assert.rejects(f.ledger.fenceAbsent({...missing,jobId:'other'}),/prior mutation/);
 block=false;await f.ledger.fenceAbsent(missing);await f.ledger.fenceAbsent(missing);
 assert.equal(f.ledgerStore.sql.exec('SELECT count(*) AS n FROM ledger_absence_fences').one().n,1);
 assert.equal((await f.control.status()).outstanding,1);
});
test('absence fence cannot overtake an in-flight or already committed issuer step',async()=>{
 const f=await absenceFixture(),base={admission:f.issuer,jobId:'job',path:'p',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'};
 await reserve(f.ledger,base);const attempt=await claimArgs(f.ledger,base);
 let entered,release;const arrived=new Promise(r=>{entered=r;}),wait=new Promise(r=>{release=r;}),put=f.ledgerArchive.put;
 f.ledgerArchive.put=async(k,v,o)=>{if(k.endsWith('0000000000000002.json')){entered();await wait;}return put(k,v,o);};
 const call=f.ledger.claimIssue(attempt);await arrived;await f.control.pause();
 const missing={admission:f.issuer,jobId:'job',expectedRevision:2,step:'claim',intentDigest:attempt.intentDigest};
 await assert.rejects(f.ledger.fenceAbsent(missing),/in flight/);
 release();await assert.rejects(call,/fenced/);
 await assert.rejects(f.ledger.fenceAbsent(missing),/prior mutation/);
 await f.ledger.reconcile({admission:f.issuer,expectedRevision:2,step:'claim',intentDigest:attempt.intentDigest});
 await assert.rejects(f.ledger.fenceAbsent(missing),/not fenced absent/);
 assert.equal(f.ledgerStore.sql.exec('SELECT count(*) AS n FROM ledger_attempts').one().n,1);
});

test('a no-op issuer retry is still journaled and cannot be mistaken for absence',async()=>{
 const f=await absenceFixture(),base={admission:f.issuer,jobId:'job',path:'p',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'};
 await reserve(f.ledger,base);await f.ledger.claimIssue(await claimArgs(f.ledger,base));
 const retry=await claimArgs(f.ledger,base);assert.equal(await f.ledger.claimIssue(retry),false);
 await f.control.pause();
 const missing={admission:f.issuer,jobId:'job',expectedRevision:retry.expectedRevision,step:'claim',intentDigest:retry.intentDigest};
 await assert.rejects(f.ledger.fenceAbsent(missing),/not fenced absent/);
 await f.ledger.reconcile({admission:f.issuer,expectedRevision:retry.expectedRevision,step:'claim',intentDigest:retry.intentDigest});
});

test('ordinary ledger and authority genesis reject unexplained or truncated archive prefixes',async()=>{
 const gate={async assertEpoch(){},async assertReconcile(){}},admission={id:'g',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)};
 const aStore=storage(),aArchive=bucket(),authority=new V2LedgerAuthority(aStore,aArchive,gate,namespace,historyKey,publicKey),aPrefix=`v2-ledger-history/${namespace}/`;
 const lStore=storage(),lArchive=bucket(),ledger=new V2Ledger(lStore,gate,authority,lArchive,namespace,stateKey,privateKey),lPrefix=`v2-ledger-snapshots/${namespace}/`;
 const initialLedger=Buffer.from(lStore.db.serialize());
 for(const archive of [aArchive,lArchive]){
   const prefix=archive===aArchive?aPrefix:lPrefix, invoke=()=>ledger.bootstrapEmpty(admission),list=archive.list;
   for(const suffix of ['0000000000000010.json','malformed']){
     archive.objects.set(prefix+suffix,'foreign');await assert.rejects(invoke(),/archive prefix/);assert.deepEqual(Buffer.from(lStore.db.serialize()),initialLedger);archive.objects.clear();
   }
   archive.list=async()=>({objects:[],truncated:true});await assert.rejects(invoke(),/archive prefix/);assert.deepEqual(Buffer.from(lStore.db.serialize()),initialLedger);archive.list=list;
 }
 assert.equal(lStore.sql.exec("SELECT count(*) AS n FROM sqlite_schema WHERE name='ledger_genesis_intent'").one().n,0);
 assert.equal(aStore.sql.exec('SELECT count(*) AS n FROM v2_ledger_authority').one().n,0);
 await authority.bootstrap({stateDigest:tag,admission});
 await assert.rejects(ledger.bootstrapEmpty(admission),/authority already initialized/);
 assert.deepEqual(Buffer.from(lStore.db.serialize()),initialLedger);assert.equal(lArchive.objects.size,0);
 aStore.db.exec('DELETE FROM v2_ledger_authority');aArchive.objects.clear();
 const put=aArchive.put;let race=true;
 aArchive.put=async(...args)=>{const result=await put(...args);if(race){race=false;aArchive.objects.set(aPrefix+'0000000000000010.json','concurrent');}return result;};
 await assert.rejects(ledger.bootstrapEmpty(admission),/archive prefix/);
 assert.equal(lStore.sql.exec('SELECT count(*) AS n FROM ledger_head').one().n,0);
 aArchive.objects.delete(aPrefix+'0000000000000010.json');
 // Only the original durable intent can complete after a lost response.
 await ledger.reconcileGenesis(admission);
 lArchive.objects.set(lPrefix+'0000000000000010.json','late');
 await assert.rejects(ledger.reconcileGenesis(admission),/archive prefix/);
 lArchive.objects.delete(lPrefix+'0000000000000010.json');await ledger.reconcileGenesis(admission);
 aArchive.objects.set(aPrefix+'malformed','late');
 await assert.rejects(ledger.reconcileGenesis(admission),/archive prefix/);
 const proofFields=['cygnus.v2-ledger-genesis-proof.v1',namespace,(await authority.current()).stateDigest,admission.id,admission.kind,admission.epoch,admission.capability];
 const proof='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(proofFields)))).toString('hex');
 await assert.rejects(authority.bootstrapReconcile({stateDigest:proofFields[2],admission,proof}),/archive prefix/);
});

// Real Ledger and history-authority classes with the same begin/complete order
// used by LedgerStateV2.invoke. The independent archive deliberately exposes
// the expected object while the rejected conditional request is still delayed.
globalThis.LedgerWriterFenceTestBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const fenceSource=(await readFile(new URL('../services/ledger-writer-fence/src/index.ts',import.meta.url),'utf8')).replace("import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';",'const DurableObject=globalThis.LedgerWriterFenceTestBase,WorkerEntrypoint=globalThis.LedgerWriterFenceTestBase;');
const fenceJs=ts.transpileModule(fenceSource,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {LedgerWriterFence}=await import(`data:text/javascript;base64,${Buffer.from(fenceJs).toString('base64')}`);
for(const targetName of ['ledger snapshot','history event'])test(`rejected ${targetName} PUT remains fenced despite matching readback and a late request`,async()=>{
 const cStore=storage(),cArchive=bucket(),schedulerHistory={async current(){return {revision:1,digest:tag,anchorId:'anchor',restoreAuthorized:false};}};
 const control=new V2OperationsControl(cStore,cArchive,schedulerHistory,{controlId:'control',targetNamespace:namespace,historyKey:controlKey,admissionKey});await control.bootstrap();await activate(control,cStore,cArchive);
 const gate={async assertEpoch(a){return a.kind==='vault-v2-mutation'?control.assertVault(a):control.assertIssuer(a);},async assertReconcile(a){return a.kind==='vault-v2-mutation'?control.assertVaultReconcile(a):control.assertIssuerReconcile(a);}};
 const authorityStore=storage(),authorityArchive=bucket(),authority=new V2LedgerAuthority(authorityStore,authorityArchive,gate,namespace,historyKey,publicKey),ledgerStore=storage(),ledgerArchive=bucket(),ledger=exactLedger(new V2Ledger(ledgerStore,gate,authority,ledgerArchive,namespace,stateKey,privateKey));
 const vault=await control.beginVault({id:'v',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)});await ledger.bootstrapEmpty(vault);await control.finishVault(vault);
 const issuer=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'c'.repeat(64)}),base={jobId:'job',path:'path',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admission:issuer};
 await reserve(ledger,base);const claim=await claimArgs(ledger,base);
 let saved;const fenceStorage={async get(){return structuredClone(saved);},async put(_k,v){saved=structuredClone(v);}},fenceArchive=bucket();
 const fenceEnv={FENCE_ENABLED:'true',FENCE_NAMESPACE:'sha256:'+'d'.repeat(64),FENCE_KEY:Buffer.alloc(32,44).toString('base64'),FENCE_ARCHIVE:fenceArchive,FENCE:{idFromName:()=>({toString:()=> 'fence-id'})},ISSUER_PROOF:{assertEpoch:a=>control.assertIssuer(a)}};
 const fence=new LedgerWriterFence({id:{toString:()=> 'fence-id'},storage:fenceStorage},fenceEnv),writer={admission:issuer,writerId:'22222222-2222-4222-8222-222222222222',writerCapability:'cap:v1:'+'e'.repeat(64),method:'claimIssue'};
 const target=targetName==='ledger snapshot'?ledgerArchive:authorityArchive,put=target.put;let release,late;const waiting=new Promise(r=>release=r);
 target.put=async(k,v,o)=>{if(k.endsWith('0000000000000002.json')){target.objects.set(k,v);late=(async()=>{await waiting;return put(k,v,o);})();throw Error('PUT response unknown');}return put(k,v,o);};
 const guarded=async()=>{await fence.begin(writer);const value=await ledger.claimIssue(claim);await fence.complete(writer);return value;};
 await assert.rejects(guarded(),/write outcome unknown/);assert.ok(late);assert.ok([...target.objects.keys()].some(k=>k.endsWith('0000000000000002.json')));
 await assert.rejects(fence.seal({admission:issuer}));assert.equal(saved.writers.length,1);
 release();await late;await assert.rejects(fence.seal({admission:issuer}));assert.equal(saved.writers.length,1);
 assert.equal(ledgerStore.sql.exec('SELECT dirty FROM ledger_head WHERE id=1').one().dirty,1);
});
