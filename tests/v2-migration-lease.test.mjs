import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import ts from 'typescript';
const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
const loadText=async path=>await readFile(new URL(path,import.meta.url),'utf8');
const url=source=>`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
const compile=source=>ts.transpileModule(source,options).outputText;
const schemaUrl=url(compile(await loadText('../services/shared/migration-inventory-schema.ts')));
const reconcileUrl=url(compile((await loadText('../services/ledger-v2/src/reconcile-source.ts')).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
const signerJs=compile(await loadText('../services/ledger-v2/src/migration-signer.ts')).replace("'./reconcile-source'",`'${reconcileUrl}'`);
const {V2MigrationSigner,verifyMigrationBundle}=await import(url(signerJs));
const integrityUrl=url(compile(await loadText('../services/shared/integrity.ts')));
globalThis.MigrationDOBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const replaceWorkers=source=>source.replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.MigrationDOBase;const WorkerEntrypoint=globalThis.MigrationDOBase;');
const opsJs=compile(replaceWorkers((await loadText('../services/operations/src/index.ts')).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
const {OperationsState,OperationsMigration}=await import(url(opsJs));
const kvJs=compile(replaceWorkers((await loadText('../services/kv/src/index.ts')).replace("'../../shared/integrity'",`'${integrityUrl}'`).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
const {Vault,default:KV,VaultMigrationSource}=await import(url(kvJs));
const keyPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keyPair.privateKey)).toString('base64');
const publicKey=Buffer.from(await crypto.subtle.exportKey('spki',keyPair.publicKey)).toString('base64');
const objectIdentity=(kind,value)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v1-migration-source.v1',kind,value])).digest('hex');
const names={migrationId:'migration',sourceOpsNamespace:objectIdentity('operations','1'.repeat(64)),sourceVaultNamespace:objectIdentity('vault','2'.repeat(64)),targetLedgerNamespace:'sha256:'+'3'.repeat(64),targetVaultNamespace:'sha256:'+'4'.repeat(64)};
function storage(bookmark){const db=new DatabaseSync(':memory:');let alarm=null;return {db,async getCurrentBookmark(){return bookmark;},async getAlarm(){return alarm;},async setAlarm(x){alarm=x;},sql:{exec(query,...args){const s=db.prepare(query),rows=s.columns().length?s.all(...args):(s.run(...args),[]);return {toArray:()=>rows,one:()=>{if(rows.length!==1)throw Error('not one');return rows[0];}};}},transactionSync(f){db.exec('BEGIN');try{const r=f();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};}
function archive(){const map=new Map();return {map,async put(k,v){if(map.has(k))return null;map.set(k,v);return {};},async get(k){const v=map.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async head(k){return map.has(k)?{}:null;},async list({prefix,limit}){const keys=[...map.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key,size:Buffer.byteLength(map.get(key))})),truncated:keys.length>limit};}};}
async function fixture(){
 const opStore=storage('ops-bookmark'),vaultStore=storage('vault-bookmark'),archiveBucket=archive();
 const state=new OperationsState({storage:opStore,blockConcurrencyWhile:fn=>fn()},{OPERATIONS_ARCHIVE:archiveBucket});
 const operationsMigration=new OperationsMigration({}, {OPERATIONS:{getByName:()=>state,idFromName:()=>({toString:()=> '1'.repeat(64)})}});
 const items=new Map(),adapter={async stageVersion({operationId,data}){items.set(operationId,structuredClone(data));return {itemId:operationId};},async findStagedVersion({operationId}){return items.has(operationId)?{itemId:operationId}:null;},async readVersion({itemId}){if(!items.has(itemId))throw Error('missing');return {data:structuredClone(items.get(itemId))};}};
 const INTEGRITY_KEY=Buffer.alloc(32,7).toString('base64');
 const env={ADAPTER:adapter,OPERATIONS:state,RECOVERY_OPERATIONS:state,MIGRATION_OPERATIONS:operationsMigration,INTEGRITY_KEY};
 const vault=new Vault({storage:vaultStore,blockConcurrencyWhile:fn=>fn()},env);
 const VAULT={getByName:()=>vault,idFromName:()=>({toString:()=> '2'.repeat(64)})};
 const worker=new KV({}, {...env,VAULT});
 await worker.write({path:'managed/example',data:{value:'never-return-this-secret'},requestId:'operation-one'});
 const events=vault.auditEvents();await vault.ackAudit({ids:events.map(e=>e.id)});
 state.pause();const sourceLease=state.beginSchedulerHistoryRecovery({id:'source-migration'});
 const targetLease={id:'target-migration',epoch:3,capability:'cap:v1:'+'a'.repeat(64)};
 let calls=0,failAt=0;
 const target={async assertMigration(input){calls++;if(failAt===calls || JSON.stringify(input)!==JSON.stringify({...targetLease,names}))throw Error('target lease unavailable');}};
 const vaultSource=new VaultMigrationSource({}, {...env,VAULT});
 const config={names,sourceLease:{id:sourceLease.id,epoch:sourceLease.epoch},targetLease,privateKey,publicKey};
 const expected={names,sourceLease:config.sourceLease,targetLeaseId:targetLease.id,targetLeaseEpoch:targetLease.epoch};
 const anchorArchive=archive();
 const signer=new V2MigrationSigner(operationsMigration,vaultSource,target,anchorArchive,config);
 return {signer,state,vault,items,opStore,vaultStore,archiveBucket,anchorArchive,target,config,expected,operationsMigration,vaultSource,failTargetAt(n){failAt=n;},get calls(){return calls;}};
}

const controlUrl=url(compile(await loadText('../services/shared/v2-operations-control.ts')));
const {V2OperationsControl}=await import(controlUrl);
const leaseSource=(await loadText('../services/v2-migration-lease/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.MigrationDOBase;').replace("'../../ledger-v2/src/migration-signer'",`'${url(signerJs)}'`);
const {V2MigrationAdmin,V2MigrationProof,V2MigrationImportProof}=await import(url(compile(leaseSource)));

test('nonempty signer uses a separately journaled target migration gate and exact bound evidence',async()=>{
 const source=await fixture(),targetStorage=storage('target'),targetArchive=archive();
 const controlConfig={controlId:'migration-control',targetNamespace:names.targetLedgerNamespace,historyKey:Buffer.alloc(32,31).toString('base64'),admissionKey:Buffer.alloc(32,32).toString('base64')};
 const history={async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}};
 let gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig); await gate.bootstrap();
 const gateBinding={acquire:x=>gate.acquireMigration(x),assert:x=>gate.assertMigration(x),bindEvidence:x=>gate.bindMigrationEvidence(x),reconcileEvidence:x=>gate.reconcileMigrationEvidence(x),assertEvidence:x=>gate.assertMigrationEvidence(x)};
 const env={MIGRATION_NAMES:JSON.stringify(names),SOURCE_LEASE_ID:source.config.sourceLease.id,SOURCE_LEASE_EPOCH:String(source.config.sourceLease.epoch),CONTEXT_KEY:Buffer.alloc(32,33).toString('base64'),SIGNER_KEY_ID:'signer-key-one',SIGNER_PUBLIC_KEY:publicKey,GATE:gateBinding,SOURCE_OPS:source.operationsMigration,SOURCE_VAULT:source.vaultSource,TARGET_LEDGER_IDENTITY:{async targetIdentity(){return names.targetLedgerNamespace;}},TARGET_VAULT_IDENTITY:{async targetIdentity(){return names.targetVaultNamespace;}}};
 const admin=new V2MigrationAdmin({},env),proof=new V2MigrationProof({},env),importProof=new V2MigrationImportProof({},env);
 const initialJournalSize=targetArchive.map.size;
 const asString=value=>({toString(){return value;}});
 for (const [field,value] of [
   ...[undefined,null,asString('signer-key-one')].map(value=>['SIGNER_KEY_ID',value]),
   ...[undefined,null,asString(publicKey)].map(value=>['SIGNER_PUBLIC_KEY',value]),
   ...[undefined,null,asString(Buffer.alloc(32,33).toString('base64'))].map(value=>['CONTEXT_KEY',value]),
   ...[undefined,null,asString(source.config.sourceLease.id)].map(value=>['SOURCE_LEASE_ID',value]),
   ...[undefined,null,asString(String(source.config.sourceLease.epoch))].map(value=>['SOURCE_LEASE_EPOCH',value]),
   ...[undefined,null,asString(JSON.stringify(names))].map(value=>['MIGRATION_NAMES',value]),
 ]) {
   const old=env[field]; env[field]=value;
   await assert.rejects(admin.acquire({id:'bad-config',capability:'cap:v1:'+'a'.repeat(64)}),/unavailable/);
   env[field]=old; assert.equal(targetArchive.map.size,initialJournalSize);
 }
 for (const field of ['migrationId','sourceOpsNamespace','sourceVaultNamespace','targetLedgerNamespace','targetVaultNamespace']) {
   for (const value of [undefined,null,{},123]) {
     const old=env.MIGRATION_NAMES; env.MIGRATION_NAMES=JSON.stringify({...names,[field]:value});
     await assert.rejects(admin.acquire({id:'bad-name',capability:'cap:v1:'+'a'.repeat(64)}),/unavailable/);
     env.MIGRATION_NAMES=old; assert.equal(targetArchive.map.size,initialJournalSize);
   }
 }
 for (const invalid of [undefined,null,asString('target-migration')]) {
   await assert.rejects(admin.acquire({id:invalid,capability:'cap:v1:'+'a'.repeat(64)}),/unavailable/);
   await assert.rejects(gate.acquireMigration({id:invalid,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'c'.repeat(64)}),/invalid/);
   assert.equal(targetArchive.map.size,initialJournalSize);
 }
 for (const invalid of [undefined,null,asString('cap:v1:'+'a'.repeat(64))]) {
   await assert.rejects(admin.acquire({id:'bad-cap',capability:invalid}),/unavailable/);
   await assert.rejects(gate.acquireMigration({id:'bad-cap',capability:invalid,contextDigest:'hmac-sha256:v2:'+'c'.repeat(64)}),/invalid/);
   assert.equal(targetArchive.map.size,initialJournalSize);
 }
 for (const invalid of [undefined,null,asString('hmac-sha256:v2:'+'c'.repeat(64))]) {
   await assert.rejects(gate.acquireMigration({id:'bad-context',capability:'cap:v1:'+'a'.repeat(64),contextDigest:invalid}),/invalid/);
   assert.equal(targetArchive.map.size,initialJournalSize);
 }
 const capability='cap:v1:'+'a'.repeat(64);
 const readBeforeAcquire=targetArchive.get; let loseAcquire=true;
 targetArchive.get=async key=>{if(loseAcquire && key.endsWith('0000000000000001.json')){loseAcquire=false;return null;}return readBeforeAcquire.call(targetArchive,key);};
 await assert.rejects(admin.acquire({id:'target-migration',capability}),/journal write unavailable/);
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig);
 await assert.rejects(admin.acquire({id:'target-migration',capability:'cap:v1:'+'b'.repeat(64)}),/pending control event differs/);
 const opened=await admin.acquire({id:'target-migration',capability}),lease={id:opened.id,epoch:opened.epoch,capability};
 assert.equal(opened.activationAuthorized,false); assert.equal((await gate.status()).maintenance,true);
 const leasedJournalSize=targetArchive.map.size;
 for (const [field,values] of [['id',[undefined,null,asString(lease.id)]],['capability',[undefined,null,asString(lease.capability)]],['epoch',[undefined,null,asString(String(lease.epoch))]]]) {
   for (const value of values) {
     await assert.rejects(proof.assertMigration({...lease,[field]:value,names}),/unavailable/);
     assert.equal(targetArchive.map.size,leasedJournalSize);
   }
 }
 const other=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const otherPublic=Buffer.from(await crypto.subtle.exportKey('spki',other.publicKey)).toString('base64');
 // A redeploy cannot swap signer key or key ID while retaining this lease.
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig);
 env.SIGNER_PUBLIC_KEY=otherPublic;
 await assert.rejects(proof.assertMigration({...lease,names}),/unavailable/);
 await assert.rejects(admin.acquire({id:lease.id,capability:lease.capability}),/unavailable/);
 env.SIGNER_PUBLIC_KEY=publicKey; env.SIGNER_KEY_ID='replacement-key';
 await assert.rejects(proof.assertMigration({...lease,names}),/unavailable/);
 env.SIGNER_KEY_ID='signer-key-one'; env.SIGNER_PUBLIC_KEY=publicKey+'=';
 await assert.rejects(proof.assertMigration({...lease,names}),/unavailable/);
 env.SIGNER_PUBLIC_KEY=publicKey; await proof.assertMigration({...lease,names});
 assert.deepEqual(await admin.acquire({id:lease.id,capability:lease.capability}),opened);
 await assert.rejects(gate.beginVault({id:'writer',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)}),/admission unavailable/);
 await assert.rejects(gate.assertRestore({id:lease.id,epoch:lease.epoch}),/restore lease unavailable/);
 const signer=new V2MigrationSigner(source.operationsMigration,source.vaultSource,proof,archive(),{...source.config,targetLease:lease});
 const bundle=await signer.capture();
 assert.equal(JSON.stringify(bundle).includes('never-return-this-secret'),false);
 const read=targetArchive.get; let lost=true;
 targetArchive.get=async key=>{if(lost && key.endsWith('0000000000000002.json')){lost=false;return null;}return read.call(targetArchive,key);};
 await assert.rejects(admin.bindEvidence({lease,bundle}),/journal write unavailable/);
 // Recreated Operations reconciles only the same signed bundle and capability.
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig);
 await assert.rejects(admin.bindEvidence({lease:{...lease,capability:'cap:v1:'+'b'.repeat(64)},bundle}),/unavailable/);
 assert.deepEqual(await admin.bindEvidence({lease,bundle}),{bound:true,activationAuthorized:false});
 assert.equal(JSON.stringify([...targetArchive.map.values()]).includes(capability),false);
 await importProof.assertBound({lease,bundle});
 await assert.rejects(importProof.assertBound({lease,bundle:{...bundle,vaultSnapshot:bundle.vaultSnapshot+' '}}),/unavailable/);
 await assert.rejects(proof.assertMigration({...lease,names:{...names,targetVaultNamespace:'sha256:'+'9'.repeat(64)}}),/unavailable/);
 await assert.rejects(proof.assertMigration({...lease,capability:'cap:v1:'+'b'.repeat(64),names}),/unavailable/);
 // Reopen the same SQLite projection and immutable journal; identity/capability
 // and exact evidence remain bound and there is no activation path.
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig);
 await proof.assertMigration({...lease,names}); await importProof.assertBound({lease,bundle});
 env.TARGET_VAULT_IDENTITY={async targetIdentity(){return 'sha256:'+'9'.repeat(64);}};
 await assert.rejects(proof.assertMigration({...lease,names}),/unavailable/);
 env.TARGET_VAULT_IDENTITY={async targetIdentity(){return names.targetVaultNamespace;}};
 source.state.finishRecovery({id:source.config.sourceLease.id});
 await assert.rejects(proof.assertMigration({...lease,names}),/fence|unavailable/);
 assert.equal((await gate.status()).maintenance,true);
});

test('signer rejects non-string identities and lease tokens before capture',async()=>{
 const f=await fixture(), fake=value=>({toString(){return value;}}), sourceId=f.config.sourceLease.id, targetId=f.config.targetLease.id, cap=f.config.targetLease.capability;
 for(const value of [undefined,null,fake(sourceId)]) {
   assert.throws(()=>new V2MigrationSigner(f.operationsMigration,f.vaultSource,f.target,archive(),{...f.config,sourceLease:{...f.config.sourceLease,id:value}}),/invalid lease/);
 }
 for(const value of [undefined,null,fake(targetId)]) {
   assert.throws(()=>new V2MigrationSigner(f.operationsMigration,f.vaultSource,f.target,archive(),{...f.config,targetLease:{...f.config.targetLease,id:value}}),/invalid lease/);
 }
 for(const value of [undefined,null,fake(cap)]) {
   assert.throws(()=>new V2MigrationSigner(f.operationsMigration,f.vaultSource,f.target,archive(),{...f.config,targetLease:{...f.config.targetLease,capability:value}}),/invalid lease/);
 }
 for(const field of ['migrationId','sourceOpsNamespace','sourceVaultNamespace','targetLedgerNamespace','targetVaultNamespace']) {
   for(const value of [undefined,null,fake(names[field])]) {
     assert.throws(()=>new V2MigrationSigner(f.operationsMigration,f.vaultSource,f.target,archive(),{...f.config,names:{...names,[field]:value}}),/invalid identities/);
   }
 }
 assert.equal(f.anchorArchive.map.size,0);
 const bundle=await f.signer.capture();
 assert.equal(await verifyMigrationBundle(publicKey,{...f.expected,targetLeaseId:fake(f.expected.targetLeaseId)},bundle),false);
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,{...bundle,signature:fake(bundle.signature)}),false);
});
