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
const migrationRpcUrl=url(compile(await loadText('../services/shared/v2-migration-rpc.ts')));
const signerJs=compile(await loadText('../services/ledger-v2/src/migration-signer.ts')).replace("'./reconcile-source'",`'${reconcileUrl}'`).replace("'../../shared/v2-migration-rpc'",`'${migrationRpcUrl}'`);
const {V2MigrationSigner,verifyMigrationBundle}=await import(url(signerJs));
const {validateTargetIdentifiers}=await import(reconcileUrl);
const integrityUrl=url(compile(await loadText('../services/shared/integrity.ts')));
globalThis.MigrationDOBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const replaceWorkers=source=>source.replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.MigrationDOBase;const WorkerEntrypoint=globalThis.MigrationDOBase;');
const opsJs=compile(replaceWorkers((await loadText('../services/operations/src/index.ts')).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
const {OperationsState,OperationsMigration,OperationsRetiredMigration}=await import(url(opsJs));
const kvJs=compile(replaceWorkers((await loadText('../services/kv/src/index.ts')).replace("'../../shared/integrity'",`'${integrityUrl}'`).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
const {Vault,default:KV,VaultMigrationSource}=await import(url(kvJs));
const keyPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keyPair.privateKey)).toString('base64');
const publicKey=Buffer.from(await crypto.subtle.exportKey('spki',keyPair.publicKey)).toString('base64');
const targetPairs=await Promise.all([0,1].map(()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])));
const targetPublicKeys=await Promise.all(targetPairs.map(async pair=>Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64')));
const objectIdentity=(kind,value)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v1-migration-source.v1',kind,value])).digest('hex');
const names={migrationId:'migration',sourceOpsNamespace:objectIdentity('operations','1'.repeat(64)),sourceVaultNamespace:objectIdentity('vault','2'.repeat(64)),targetLedgerNamespace:'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-migration-target.v1','ledger','3'.repeat(64)])).digest('hex'),targetVaultNamespace:'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-migration-target.v1','vault','4'.repeat(64)])).digest('hex')};
function storage(bookmark){const db=new DatabaseSync(':memory:');let alarm=null;return {db,async list(){return new Map();},async getCurrentBookmark(){return bookmark;},async getAlarm(){return alarm;},async setAlarm(x){alarm=x;},sql:{exec(query,...args){const s=db.prepare(query),rows=s.columns().length?s.all(...args):(s.run(...args),[]);return {toArray:()=>rows,one:()=>{if(rows.length!==1)throw Error('not one');return rows[0];}};}},transactionSync(f){db.exec('BEGIN');try{const r=f();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};}
function archive(){const map=new Map();return {map,async put(k,v){if(map.has(k))return null;map.set(k,v);return {};},async get(k){const v=map.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async head(k){return map.has(k)?{}:null;},async list({prefix,limit}){const keys=[...map.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key,size:Buffer.byteLength(map.get(key))})),truncated:keys.length>limit};}};}
async function rejectUnexpectedPrefix(archive,prefix,invoke,db) {
 const before=Buffer.from(db.serialize()), list=archive.list;
 for(const key of ['0000000000000010.json','malformed']) {
   archive.map.set(prefix+key,'unexpected');
   await assert.rejects(invoke(),/archive prefix/);assert.deepEqual(Buffer.from(db.serialize()),before);archive.map.clear();
 }
 archive.list=async()=>({objects:[],truncated:true});
 await assert.rejects(invoke(),/archive prefix/);assert.deepEqual(Buffer.from(db.serialize()),before);
 archive.list=async()=>({objects:[{}],truncated:false});
 await assert.rejects(invoke(),/archive prefix/);assert.deepEqual(Buffer.from(db.serialize()),before);
 archive.list=list;
}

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
const {V2OperationsControl: NativeControl}=await import(controlUrl);
// Synthetic fixture defaults; production requires an explicit persisted epoch.
class V2OperationsControl extends NativeControl { beginScheduler(x){return super.beginScheduler({...x,expectedEpoch:x.expectedEpoch??2});} beginVault(x){return super.beginVault({...x,expectedEpoch:x.expectedEpoch??2});} beginIssuer(x){return super.beginIssuer({...x,expectedEpoch:x.expectedEpoch??2});} }
const indexProofUrl=url(compile(await loadText('../services/shared/scheduler-index-proof.ts')));
const schedReceiptUrl=url(compile(await loadText('../services/shared/scheduler-history-receipt.ts')));
const authorityConfigUrl=url(compile(await loadText('../services/shared/v2-authority-config.ts')));
const leaseSource=(await loadText('../services/v2-migration-lease/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.MigrationDOBase;').replace("'../../ledger-v2/src/migration-signer'",`'${url(signerJs)}'`).replace("'../../shared/v2-migration-rpc'",`'${migrationRpcUrl}'`).replace("'../../shared/scheduler-history-receipt'",`'${schedReceiptUrl}'`).replace("'../../shared/v2-authority-config'",`'${authorityConfigUrl}'`).replace("'../../shared/scheduler-index-proof'",`'${indexProofUrl}'`);
const {V2MigrationAdmin,V2MigrationProof,V2MigrationImportProof,V2RetiredMigrationProof,V2SchedulerIndexClaim}=await import(url(compile(leaseSource)));
const targetUrl=url(compile(await loadText('../services/shared/v2-migration-target.ts')));
const observationUrl=url(compile(await loadText('../services/shared/v2-migration-observation.ts')));
const crossSource=(await loadText('../services/v2-cross-target-observation/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.MigrationDOBase;').replace("'../../shared/v2-migration-target'",`'${targetUrl}'`).replace("'../../shared/v2-migration-observation'",`'${observationUrl}'`);
const {V2CrossTargetObservation}=await import(url(compile(crossSource)));

const ledgerSource=(await loadText('../services/ledger-v2/src/ledger.ts')).replace("'./reconcile-source'",`'${reconcileUrl}'`).replace("'../../shared/v2-migration-target'",`'${targetUrl}'`).replace("'../../shared/v2-migration-observation'",`'${observationUrl}'`);
const {V2Ledger}=await import(url(compile(ledgerSource)));
const ledgerAuthoritySource=(await loadText('../services/ledger-v2/src/history-authority.ts')).replace("'../../shared/v2-migration-target'",`'${targetUrl}'`);
const {V2LedgerAuthority}=await import(url(compile(ledgerAuthoritySource)));
const vaultAuthoritySource=(await loadText('../services/shared/v2-vault-authority.ts')).replace("'./v2-migration-target'",`'${targetUrl}'`);
const {V2VaultAuthority}=await import(url(compile(vaultAuthoritySource)));
const retiredCaptureUrl=url(compile(await loadText('../services/shared/v2-retired-vault-capture.ts')));
const kvV2Source=(await loadText('../services/kv-v2/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.MigrationDOBase;').replace("'../../kv/src/index'",`'${url(kvJs)}'`).replace("'../../shared/v2-retired-vault-capture'",`'${retiredCaptureUrl}'`).replace("'../../shared/integrity'",`'${integrityUrl}'`).replace("'../../shared/v2-migration-target'",`'${targetUrl}'`).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`).replace("'../../ledger-v2/src/reconcile-source'",`'${reconcileUrl}'`).replace("'../../shared/v2-migration-observation'",`'${observationUrl}'`);
const {VaultV2}=await import(url(compile(kvV2Source)));
const targetPrivateKeys=await Promise.all(targetPairs.map(async pair=>Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64')));


test('nonempty signer uses a separately journaled target migration gate and exact bound evidence',async()=>{
 const source=await fixture(),targetStorage=storage('target'),targetArchive=archive();
 const controlConfig={controlId:'migration-control',targetNamespace:names.targetLedgerNamespace,historyKey:Buffer.alloc(32,31).toString('base64'),admissionKey:Buffer.alloc(32,32).toString('base64'),indexKey:Buffer.alloc(32,33).toString('base64')};
 const history={async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}};
 let gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig); await gate.bootstrap();await gate.enableAdmissionIndex();
 const gateBinding={acquire:x=>gate.acquireMigration(x),assert:x=>gate.assertMigration(x),bindEvidence:x=>gate.bindMigrationEvidence(x),reconcileEvidence:x=>gate.reconcileMigrationEvidence(x),assertEvidence:x=>gate.assertMigrationEvidence(x),assertRetirementEvidence:x=>gate.assertRetirementEvidence(x)};
 const env={MIGRATION_NAMES:JSON.stringify(names),SOURCE_LEASE_ID:source.config.sourceLease.id,SOURCE_LEASE_EPOCH:String(source.config.sourceLease.epoch),CONTEXT_KEY:Buffer.alloc(32,33).toString('base64'),SIGNER_KEY_ID:'signer-key-one',SIGNER_PUBLIC_KEY:publicKey,TARGET_LEDGER_PUBLIC_KEY:targetPublicKeys[0],TARGET_VAULT_PUBLIC_KEY:targetPublicKeys[1],GATE:gateBinding,INDEX_GATE:gateBinding,SOURCE_OPS:source.operationsMigration,SOURCE_VAULT:source.vaultSource,TARGET_LEDGER_IDENTITY:{async targetIdentity(){return names.targetLedgerNamespace;}},TARGET_VAULT_IDENTITY:{async targetIdentity(){return names.targetVaultNamespace;}}};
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
 targetArchive.get=async key=>{if(loseAcquire && key.endsWith('0000000000000002.json')){loseAcquire=false;return null;}return readBeforeAcquire.call(targetArchive,key);};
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
 await proof.assertSignerKey({lease,names,publicKey});
 await assert.rejects(proof.assertSignerKey({lease,names,publicKey:otherPublic}),/unavailable/);
 await assert.rejects(proof.assertSignerKey({lease:{...lease,epoch:lease.epoch+1},names,publicKey}),/unavailable/);
 await assert.rejects(proof.assertSignerKey({lease,names:{...names,targetLedgerNamespace:'sha256:'+'9'.repeat(64)},publicKey}),/unavailable/);
 assert.deepEqual(await admin.acquire({id:lease.id,capability:lease.capability}),opened);
 await assert.rejects(gate.beginVault({id:'writer',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)}),/admission unavailable/);
 await assert.rejects(gate.assertRestore({id:lease.id,epoch:lease.epoch}),/restore lease unavailable/);
 for(let i=0;i<17;i++)source.opStore.db.prepare('INSERT INTO admissions VALUES (?,1,?,1)').run('legacy-'+String(i).padStart(2,'0'),'old-writer');
 const migrationAnchor=archive(),signer=new V2MigrationSigner(source.operationsMigration,source.vaultSource,proof,migrationAnchor,{...source.config,targetLease:lease});
 const bundle=await signer.capture();
 assert.equal(JSON.stringify(bundle).includes('never-return-this-secret'),false);
 // An oversized legacy bundle must not bind any new control event, even if
 // a previous signer already created its anchor.
 const beforeOversize=targetArchive.map.size;
 const oversized={...bundle,vaultSnapshot:'x'.repeat(70_000)};
 await assert.rejects(admin.bindEvidence({lease,bundle:oversized}),/migration bundle exceeds ledger RPC capacity/);
 await assert.rejects(importProof.assertBound({lease,bundle:oversized}),/migration bundle exceeds ledger RPC capacity/);
 assert.equal(targetArchive.map.size,beforeOversize);
 const read=targetArchive.get; let lost=true;
 targetArchive.get=async key=>{if(lost && key.endsWith('0000000000000003.json')){lost=false;return null;}return read.call(targetArchive,key);};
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

 // Import real nonempty source through the actual bound lease and both actual
 // independent authorities. An interrupted archive write must retry exactly.
 await importProof.assertTargetKey({lease,bundle,kind:'ledger',publicKey:targetPublicKeys[0]});
 await assert.rejects(importProof.assertTargetKey({lease,bundle,kind:'ledger',publicKey:publicKey}),/unavailable/);
 env.TARGET_LEDGER_PUBLIC_KEY=publicKey;
 await assert.rejects(importProof.assertBound({lease,bundle}),/unavailable/);
 env.TARGET_LEDGER_PUBLIC_KEY=targetPublicKeys[0];
 const deadGate={async assertEpoch(){throw Error('disabled');},async assertReconcile(){throw Error('disabled');}};
 const ledgerStore=storage('ledger'),ledgerHistoryStore=storage('ledger-history'),ledgerArchive=archive(),ledgerHistoryArchive=archive();
 const ledgerAuthority=new V2LedgerAuthority(ledgerHistoryStore,ledgerHistoryArchive,deadGate,names.targetLedgerNamespace,Buffer.alloc(32,61).toString('base64'),targetPublicKeys[0],importProof);
 const {targetIdentity}=await import(targetUrl);
 const deps={proof:importProof,actualTargetIdentity:()=>targetIdentity('ledger','3'.repeat(64))};
 let ledgerAckLoss=true; const ledgerHistory=new Proxy(ledgerAuthority,{get(target,name){const fn=target[name];if(name==='bootstrapMigration')return async input=>{const result=await fn.call(target,input);if(ledgerAckLoss){ledgerAckLoss=false;throw Error('lost authority acknowledgement');}return result;};return typeof fn==='function'?fn.bind(target):fn;}});
 const makeLedger=()=>new V2Ledger(ledgerStore,deadGate,ledgerHistory,ledgerArchive,names.targetLedgerNamespace,Buffer.alloc(32,62).toString('base64'),targetPrivateKeys[0],deps);
 let ledger=makeLedger();
 const allowGate={async assertEpoch(){},async assertReconcile(){}};
 const foreignLedgerAuthority=new V2LedgerAuthority(ledgerHistoryStore,ledgerHistoryArchive,allowGate,names.targetLedgerNamespace,Buffer.alloc(32,61).toString('base64'),targetPublicKeys[0],importProof);
 const admission={id:'foreign',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'f'.repeat(64)};
 await foreignLedgerAuthority.bootstrap({stateDigest:'hmac-sha256:v2:'+'1'.repeat(64),admission});
 const originalLedger=Buffer.from(ledgerStore.db.serialize());
 await assert.rejects(ledger.bootstrapMigration({lease,bundle}),/authority already contains history/);
 assert.deepEqual(Buffer.from(ledgerStore.db.serialize()),originalLedger);
 ledgerHistoryStore.db.exec('DELETE FROM v2_ledger_authority');ledgerHistoryArchive.map.clear();
 await rejectUnexpectedPrefix(ledgerHistoryArchive,`v2-ledger-history/${names.targetLedgerNamespace}/`,()=>ledger.bootstrapMigration({lease,bundle}),ledgerStore.db);
 await rejectUnexpectedPrefix(ledgerArchive,`v2-ledger-snapshots/${names.targetLedgerNamespace}/`,()=>ledger.bootstrapMigration({lease,bundle}),ledgerStore.db);
 const ledgerSnapshotKey=`v2-ledger-snapshots/${names.targetLedgerNamespace}/0000000000000000.json`;
 ledgerArchive.map.set(ledgerSnapshotKey,'conflicting snapshot');
 await assert.rejects(ledger.bootstrapMigration({lease,bundle}),/archive prefix/);
 assert.deepEqual(Buffer.from(ledgerStore.db.serialize()),originalLedger);ledgerArchive.map.clear();
 let loss=true, ledgerGet=ledgerArchive.get;
 ledgerArchive.get=async key=>{if(loss){loss=false;return null;}return ledgerGet.call(ledgerArchive,key);};
 await assert.rejects(ledger.bootstrapMigration({lease,bundle}),/archive/);
 const snapshotPut=ledgerArchive.put;let snapshotRace=true;
 ledgerArchive.put=async(key,body,options)=>{const result=await snapshotPut.call(ledgerArchive,key,body,options);if(snapshotRace){snapshotRace=false;ledgerArchive.map.set(`v2-ledger-snapshots/${names.targetLedgerNamespace}/0000000000000010.json`,'concurrent');}return result;};
 ledger=makeLedger();await assert.rejects(ledger.bootstrapMigration({lease,bundle}),/archive prefix/);
 assert.equal(ledgerStore.db.prepare('SELECT count(*) n FROM ledger_head').get().n,0);
 ledgerArchive.map.delete(`v2-ledger-snapshots/${names.targetLedgerNamespace}/0000000000000010.json`);
 const installedLedger=Buffer.from(ledgerStore.db.serialize());
 await foreignLedgerAuthority.bootstrap({stateDigest:'hmac-sha256:v2:'+'1'.repeat(64),admission});
 ledger=makeLedger();await assert.rejects(ledger.bootstrapMigration({lease,bundle}),/authority genesis differs/);
 assert.deepEqual(Buffer.from(ledgerStore.db.serialize()),installedLedger);
 ledgerHistoryStore.db.exec('DELETE FROM v2_ledger_authority');ledgerHistoryArchive.map.clear();
 ledger=makeLedger();
 await assert.rejects(ledger.bootstrapMigration({lease:{...lease,capability:'cap:v1:'+'b'.repeat(64)},bundle}),/unavailable/);
 const ledgerPut=ledgerHistoryArchive.put;let ledgerRace=true;
 ledgerHistoryArchive.put=async(key,body,options)=>{const result=await ledgerPut.call(ledgerHistoryArchive,key,body,options);if(ledgerRace){ledgerRace=false;ledgerHistoryArchive.map.set(`v2-ledger-history/${names.targetLedgerNamespace}/0000000000000010.json`,'concurrent');}return result;};
 await assert.rejects(ledger.bootstrapMigration({lease,bundle}),/archive prefix/);
 assert.equal(ledgerStore.db.prepare('SELECT count(*) n FROM ledger_head').get().n,0);
 ledgerHistoryArchive.map.delete(`v2-ledger-history/${names.targetLedgerNamespace}/0000000000000010.json`);ledger=makeLedger();
 await assert.rejects(ledger.bootstrapMigration({lease,bundle}),/lost authority acknowledgement/);
 ledger=makeLedger();
 assert.deepEqual(await ledger.bootstrapMigration({lease,bundle}),{imported:true,activationAuthorized:false});
 ledger=makeLedger();assert.deepEqual(await ledger.bootstrapMigration({lease,bundle}),{imported:true,activationAuthorized:false});
 assert.equal(ledgerStore.db.prepare('SELECT count(*) n FROM ledger_publications').get().n,1);
 assert.equal(JSON.stringify([...ledgerArchive.map.values()]).includes('never-return-this-secret'),false);
 const vaultStore=storage('vault-target'),vaultHistoryStore=storage('vault-history'),vaultArchive=archive(),vaultHistoryArchive=archive();
 const vaultAuthority=new V2VaultAuthority(vaultHistoryStore,vaultHistoryArchive,deadGate,names.targetVaultNamespace,Buffer.alloc(32,71).toString('base64'),targetPublicKeys[1],importProof);
 let vaultAckLoss=true;const vaultHistory=new Proxy(vaultAuthority,{get(target,name){const fn=target[name];if(name==='bootstrapMigration')return async input=>{const result=await fn.call(target,input);if(vaultAckLoss){vaultAckLoss=false;throw Error('lost authority acknowledgement');}return result;};return typeof fn==='function'?fn.bind(target):fn;}});
 const envV={V2_VAULT_NAMESPACE:names.targetVaultNamespace,V2_VAULT_STATE_KEY:Buffer.alloc(32,72).toString('base64'),V2_VAULT_RECEIPT_SIGNING_KEY:targetPrivateKeys[1],V2_MIGRATION_PROOF:importProof,V2_VAULT_MIGRATION_ARCHIVE:vaultArchive,V2_VAULT_HISTORY:vaultHistory,INTEGRITY_KEY:Buffer.alloc(32,7).toString('base64'),ADAPTER:{async readVersion({itemId}){return {data:structuredClone(source.items.get(itemId))};}}};
 let ready;const ctx={id:{toString:()=> '4'.repeat(64)},storage:vaultStore,blockConcurrencyWhile(fn){ready=fn();}};
 let vault=new VaultV2(ctx,envV);await ready;
 const foreignVaultAuthority=new V2VaultAuthority(vaultHistoryStore,vaultHistoryArchive,allowGate,names.targetVaultNamespace,Buffer.alloc(32,71).toString('base64'),targetPublicKeys[1],importProof);
 const fakeDigest='hmac-sha256:v2:'+'1'.repeat(64),fakeFields=['cygnus.v2-vault-empty-genesis.v1',names.targetVaultNamespace,admission.id,admission.kind,admission.epoch,admission.capability,fakeDigest],fakeProof='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},targetPairs[1].privateKey,new TextEncoder().encode(JSON.stringify(fakeFields)))).toString('hex');
 await foreignVaultAuthority.bootstrap({stateDigest:fakeDigest,admission,proof:fakeProof});
 const originalVault=Buffer.from(vaultStore.db.serialize());
 await assert.rejects(vault.bootstrapMigration({lease,bundle}),/authority already contains history/);
 assert.deepEqual(Buffer.from(vaultStore.db.serialize()),originalVault);
 vaultHistoryStore.db.exec('DELETE FROM v2_vault_authority');vaultHistoryArchive.map.clear();
 await rejectUnexpectedPrefix(vaultHistoryArchive,`v2-vault-history/${names.targetVaultNamespace}/`,()=>vault.bootstrapMigration({lease,bundle}),vaultStore.db);
 await rejectUnexpectedPrefix(vaultArchive,`v2-vault-migration/${encodeURIComponent(names.migrationId)}/`,()=>vault.bootstrapMigration({lease,bundle}),vaultStore.db);
 const vaultSnapshotKey=`v2-vault-migration/${encodeURIComponent(names.migrationId)}/source.json`;
 vaultArchive.map.set(vaultSnapshotKey,'conflicting snapshot');
 await assert.rejects(vault.bootstrapMigration({lease,bundle}),/archive prefix/);
 assert.deepEqual(Buffer.from(vaultStore.db.serialize()),originalVault);vaultArchive.map.clear();
 let vaultLoss=true, vaultGet=vaultArchive.get;
 vaultArchive.get=async key=>{if(vaultLoss){vaultLoss=false;return null;}return vaultGet.call(vaultArchive,key);};
 await assert.rejects(vault.bootstrapMigration({lease,bundle}),/archive/);
 const snapshotPutV=vaultArchive.put;let snapshotRaceV=true;
 vaultArchive.put=async(key,body,options)=>{const result=await snapshotPutV.call(vaultArchive,key,body,options);if(snapshotRaceV){snapshotRaceV=false;vaultArchive.map.set(`v2-vault-migration/${encodeURIComponent(names.migrationId)}/later.json`,'concurrent');}return result;};
 vault=new VaultV2(ctx,envV);await ready;await assert.rejects(vault.bootstrapMigration({lease,bundle}),/archive prefix/);
 assert.equal(vaultStore.db.prepare('SELECT count(*) n FROM v2_vault_head').get().n,0);
 vaultArchive.map.delete(`v2-vault-migration/${encodeURIComponent(names.migrationId)}/later.json`);
 const installedVault=Buffer.from(vaultStore.db.serialize());
 await foreignVaultAuthority.bootstrap({stateDigest:fakeDigest,admission,proof:fakeProof});
 vault=new VaultV2(ctx,envV);await ready;
 await assert.rejects(vault.bootstrapMigration({lease,bundle}),/authority genesis differs/);
 assert.deepEqual(Buffer.from(vaultStore.db.serialize()),installedVault);
 vaultHistoryStore.db.exec('DELETE FROM v2_vault_authority');vaultHistoryArchive.map.clear();
 vault=new VaultV2(ctx,envV);await ready;
 const vaultPut=vaultHistoryArchive.put;let vaultRace=true;
 vaultHistoryArchive.put=async(key,body,options)=>{const result=await vaultPut.call(vaultHistoryArchive,key,body,options);if(vaultRace){vaultRace=false;vaultHistoryArchive.map.set(`v2-vault-history/${names.targetVaultNamespace}/0000000000000010.json`,'concurrent');}return result;};
 await assert.rejects(vault.bootstrapMigration({lease,bundle}),/archive prefix/);
 assert.equal(vaultStore.db.prepare('SELECT count(*) n FROM v2_vault_head').get().n,0);
 vaultHistoryArchive.map.delete(`v2-vault-history/${names.targetVaultNamespace}/0000000000000010.json`);
 vault=new VaultV2(ctx,envV);await ready;
 await assert.rejects(vault.bootstrapMigration({lease,bundle}),/lost authority acknowledgement/);
 vault=new VaultV2(ctx,envV);await ready;
 const priorMarkerPut=vaultHistoryArchive.put;let blockMarker=true;vaultHistoryArchive.put=async(k,v,o)=>{if(k.includes('v2-vault-migration-markers/')&&blockMarker){blockMarker=false;throw Error('marker unavailable');}return priorMarkerPut(k,v,o);};
 await assert.rejects(vault.bootstrapMigration({lease,bundle}),/marker archive differs/);await assert.rejects(vault.observeMigrationGenesis({lease,bundle,nonce:'blocked-marker'}),/not attested/);
 let lostMarkerAck=true;vaultHistoryArchive.put=async(k,v,o)=>{const result=await priorMarkerPut(k,v,o);if(k.includes('v2-vault-migration-markers/')&&lostMarkerAck){lostMarkerAck=false;throw Error('lost marker acknowledgement');}return result;};
 assert.deepEqual(await vault.bootstrapMigration({lease,bundle}),{imported:true,activationAuthorized:false});
 vault=new VaultV2(ctx,envV);await ready;
 assert.deepEqual(await vault.bootstrapMigration({lease,bundle}),{imported:true,activationAuthorized:false});
 const marker=vaultStore.db.prepare('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM v2_migration_intent WHERE singleton=1').get(),repairAdmission={id:'issuer:job',kind:'issuer-v2-dispatch',epoch:2,capability:'cap:v1:'+'a'.repeat(64)};
 const markerReader=new V2VaultAuthority(vaultHistoryStore,vaultHistoryArchive,allowGate,names.targetVaultNamespace,Buffer.alloc(32,71).toString('base64'),targetPublicKeys[1],importProof);
 await markerReader.assertRepairMarker({admission:repairAdmission,marker});
 for(const bad of [null,{...marker,phase:'installed'},{...marker,verifier:'hmac-sha256:v2:'+'f'.repeat(64)},{...marker,lease_id:'other'},{...marker,bundle_digest:'sha256:'+'e'.repeat(64)}])await assert.rejects(markerReader.assertRepairMarker({admission:repairAdmission,marker:bad}));
 const markerKey=`v2-vault-migration-markers/${names.targetVaultNamespace}/marker.json`,savedMarker=vaultHistoryArchive.map.get(markerKey);assert.ok(savedMarker);vaultHistoryArchive.map.delete(markerKey);await assert.rejects(markerReader.assertRepairMarker({admission:repairAdmission,marker}),/not attested/);vaultHistoryArchive.map.set(markerKey,savedMarker);
 assert.equal(vaultStore.db.prepare('SELECT count(*) n FROM versions').get().n,1);
 assert.equal(JSON.stringify([...vaultArchive.map.values()]).includes('never-return-this-secret'),false);
 // Real source, bound lease, Ledger/Vault and independent authorities; no
 // caller attestation is used and the observation cannot release anything.
 const crossEnv={MIGRATION_PROOF:importProof,LEDGER_PUBLIC_KEY:targetPublicKeys[0],VAULT_PUBLIC_KEY:targetPublicKeys[1],
   LEDGER_IDENTITY:{async targetIdentity(){return targetIdentity('ledger','3'.repeat(64));}},VAULT_IDENTITY:{async targetIdentity(){return targetIdentity('vault','4'.repeat(64));}},
   LEDGER_TARGET:{observeMigrationGenesis:input=>ledger.observeMigrationGenesis(input)},VAULT_TARGET:{observeMigrationGenesis:input=>vault.observeMigrationGenesis(input)},
   LEDGER_HISTORY:{current:()=>ledgerHistory.current()},VAULT_HISTORY:{current:()=>vaultHistory.current()}};
 const observer=new V2CrossTargetObservation({},crossEnv), request={lease,bundle,nonce:'observation-one'};
 const beforeLedger=Buffer.from(ledgerStore.db.serialize()),beforeVault=Buffer.from(vaultStore.db.serialize());
 const observation=await observer.observe(request);
 assert.equal(observation.sourceLeaseObserved,true);assert.equal(observation.topologyVerified,false);assert.equal(observation.revocationVerified,false);assert.equal(observation.activationAuthorized,false);
 assert.equal(observation.ledger.namespace,names.targetLedgerNamespace);assert.equal(observation.vault.namespace,names.targetVaultNamespace);
 assert.deepEqual(Buffer.from(ledgerStore.db.serialize()),beforeLedger);assert.deepEqual(Buffer.from(vaultStore.db.serialize()),beforeVault);
 // Rows outside the authenticated business snapshot must not be mistaken for a clean genesis.
 const extraLedger=[
  ['ledger_genesis_intent',"INSERT INTO ledger_genesis_intent VALUES (1,'a','kind',1,'v','d')"],
  ['ledger_dirty_admission',"INSERT INTO ledger_dirty_admission VALUES (1,'a','kind',1,'v',NULL,NULL,'mutation')"],
  ['ledger_completed_receipts',"INSERT INTO ledger_completed_receipts VALUES ('a','kind',1,'v',0,'d','s','genesis',NULL,NULL)"],
 ];
 const extraVault=[
  ['v2_vault_genesis_intent',"INSERT INTO v2_vault_genesis_intent VALUES (1,'a',1,'d','p')"],
  ['v2_vault_commit_intents',"INSERT INTO v2_vault_commit_intents VALUES (1,'a',0,'d','s','i')"],
  ['v2_write_intents',"INSERT INTO v2_write_intents VALUES (1,'a','p','o',NULL,'d',0,'h','t')"],
  ['v2_ledger_intents',"INSERT INTO v2_ledger_intents VALUES ('a',1,'s','o','d','pending')"],
  ['v2_issuer_receipt_intents',"INSERT INTO v2_issuer_receipt_intents VALUES (1,'a',1,'c','p','j',1,'d',0,'h','mode')"],
 ];
 for(const [store,entries] of [[ledgerStore,extraLedger],[vaultStore,extraVault]]) for(const [table,insert] of entries) {
   store.db.prepare(insert).run();await assert.rejects((store===ledgerStore?ledger:vault).observeMigrationGenesis(request),/internal state differs/);store.db.prepare(`DELETE FROM ${table}`).run();
 }
 const originalReady=ledgerHistory.assertMigrationReady.bind(ledgerHistory);
 ledgerHistory.assertMigrationReady=async value=>{await originalReady(value);ledgerStore.db.prepare(extraLedger[1][1]).run();};
 await assert.rejects(ledger.observeMigrationGenesis(request),/observation changed/);ledgerStore.db.prepare(`DELETE FROM ${extraLedger[1][0]}`).run();ledgerHistory.assertMigrationReady=originalReady;
 const vaultReady=vaultHistory.assertMigrationReady.bind(vaultHistory);
 vaultHistory.assertMigrationReady=async value=>{await vaultReady(value);vaultStore.db.prepare(extraVault[2][1]).run();};
 await assert.rejects(vault.observeMigrationGenesis(request),/observation changed/);vaultStore.db.prepare(`DELETE FROM ${extraVault[2][0]}`).run();vaultHistory.assertMigrationReady=vaultReady;
 const idBinding=crossEnv.VAULT_IDENTITY;crossEnv.VAULT_IDENTITY={async targetIdentity(){return 'sha256:'+'f'.repeat(64);}};
 await assert.rejects(observer.observe(request),/unavailable/);crossEnv.VAULT_IDENTITY=idBinding;
 const originalHistory=crossEnv.LEDGER_HISTORY;crossEnv.LEDGER_HISTORY={async current(){return {...await ledgerHistory.current(),revision:1};}};
 await assert.rejects(observer.observe(request),/unavailable/);crossEnv.LEDGER_HISTORY=originalHistory;
 const ledgerBinding=crossEnv.LEDGER_TARGET;crossEnv.LEDGER_TARGET={async observeMigrationGenesis(value){return {...await ledger.observeMigrationGenesis(value),signature:'ecdsa-p256-sha256:'+'0'.repeat(128)};}};
 await assert.rejects(observer.observe(request),/unavailable/);crossEnv.LEDGER_TARGET=ledgerBinding;
 await assert.rejects(observer.observe({...request,bundle:{...bundle,vaultSnapshot:bundle.vaultSnapshot+' '}}),/unavailable/);
 const originalItem=source.items.get('operation-one');source.items.set('operation-one',{value:'tampered'});
 await assert.rejects(observer.observe(request),/integrity/);source.items.set('operation-one',originalItem);
 assert.equal((await gate.status()).maintenance,true);
 const retirementId='11111111-1111-4111-8111-111111111111';
 await source.state.retire({id:retirementId,expectedAdmissionIds:[source.config.sourceLease.id],reason:'cutover',operator:'operator',requestId:'request',confirm:true});
 const retiredProof=new V2RetiredMigrationProof({},env);
 const retiredSource=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>source.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}});
 const witnessCode=compile((await loadText('../services/v2-retirement-witness/src/witness.ts')).replace("'../../ledger-v2/src/migration-signer'",`'${url(signerJs)}'`).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`));
 const {observeRetirement}=await import(url(witnessCode)),witnessPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const witnessConfig={expected:{names,sourceLease:source.config.sourceLease,targetLeaseId:lease.id,targetLeaseEpoch:lease.epoch},prePublicKey:publicKey,publicKey:Buffer.from(await crypto.subtle.exportKey('spki',witnessPair.publicKey)).toString('base64'),privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',witnessPair.privateKey)).toString('base64'),commitKey:Buffer.alloc(32,55).toString('base64')};
 const witnessJournal=archive(),anchorReader={async readAnchor({migrationId}){const value=migrationAnchor.map.get(`v2-migration-anchors/${encodeURIComponent(migrationId)}.json`);if(!value)throw Error('missing');return value;}};
 const legacyDeps={assertRetiredBound:x=>retiredProof.assertRetiredBound(x),observe:x=>observeRetirement(x,retiredSource,anchorReader,witnessJournal,witnessConfig)};
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig,legacyDeps);
 const requestImport={lease,bundle,retirementId,offset:0};
 assert.equal((await gate.status()).migrationActive,true);assert.equal((await gate.status()).quiescenceVerified,false);
 await assert.rejects(gate.importLegacyAdmissions({...requestImport,lease:{...lease,capability:'cap:v1:'+'b'.repeat(64)}}),/unavailable/);
 let unblock,arrived;const entered=new Promise(resolve=>arrived=resolve),blocked=new Promise(resolve=>unblock=resolve);
 const blockedDeps={...legacyDeps,async assertRetiredBound(x){arrived();await blocked;return legacyDeps.assertRetiredBound(x);}};
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig,blockedDeps);
 const mutated={...requestImport,lease:{...lease,capability:'cap:v1:'+'b'.repeat(64)}};
 const pendingMutation=gate.importLegacyAdmissions(mutated);await entered;mutated.lease.capability=lease.capability;unblock();await assert.rejects(pendingMutation,/unavailable/);
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig,legacyDeps);
 let loseLegacy=true;const archiveGet=targetArchive.get;
 targetArchive.get=async key=>{if(loseLegacy && key.endsWith('0000000000000004.json')){loseLegacy=false;return null;}return archiveGet.call(targetArchive,key);};
 await assert.rejects(gate.importLegacyAdmissions(requestImport),/journal write unavailable/);
 gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig,legacyDeps);
 await assert.rejects(gate.importLegacyAdmissions({...requestImport,bundle:{...bundle,operationsSnapshot:bundle.operationsSnapshot+' '}}),/unavailable/);
 await assert.rejects(gate.importLegacyAdmissions({...requestImport,offset:8}),/prefix|offset/);
 const first=await gate.importLegacyAdmissions(requestImport);assert.equal(first.nextOffset,8);assert.equal(first.quiescenceVerified,false);assert.equal(first.activationAuthorized,false);
 assert.equal((await gate.status()).migrationActive,true);assert.equal((await gate.status()).quiescenceVerified,false);
 assert.deepEqual(await gate.importLegacyAdmissions(requestImport),first);
 await assert.rejects(gate.importLegacyAdmissions({...requestImport,offset:9}),/prefix|offset/);
 const competing=await Promise.allSettled([gate.importLegacyAdmissions({...requestImport,offset:8}),gate.importLegacyAdmissions({...requestImport,offset:8})]);
 assert.ok(competing.some(x=>x.status==='fulfilled'));assert.equal(targetStorage.db.prepare('SELECT count(*) AS n FROM v2_control_admissions').get().n,16);
 let offset=first.nextOffset,last=first;
 while(offset<first.total){last=await gate.importLegacyAdmissions({...requestImport,offset});offset=last.nextOffset;}
 assert.equal(last.complete,true);assert.equal(last.unresolved,1);
 const imported=targetStorage.db.prepare('SELECT id,owner,completed FROM v2_control_admissions ORDER BY id').all();
 assert.equal(imported.length,first.total);assert.equal(imported.filter(x=>x.owner==='legacy-v1-unresolved').length,1);
 assert.equal(imported.find(x=>x.id==='source-migration').owner,'legacy-v1-unresolved');assert.ok(imported.every(x=>x.completed===2));
 for(const row of imported) await assert.rejects(gate.compactAdmission({id:row.id}),/compaction unavailable/);
 assert.deepEqual(targetStorage.db.prepare('SELECT id,owner,completed FROM v2_control_admissions ORDER BY id').all(),imported);
 // Test-only simulated signed transition: no production API releases a migration lease.
 const beforeSynthetic=targetStorage.db.prepare('SELECT state FROM v2_control WHERE id=1').get().state,prior=JSON.parse(beforeSynthetic);
 const fields=['cygnus.v2-operations.control-event.v3',controlConfig.controlId,controlConfig.targetNamespace,prior.seq+1,prior.head,'test-only-simulated-lease-release',{},[prior.epoch,prior.maintenance,prior.outstanding,prior.totalAdmissions,null,prior.admissionSet,prior.indexRoot,prior.indexKeyId]];
 const key=await crypto.subtle.importKey('raw',Buffer.from(controlConfig.historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
 const syntheticKey='v2-control/'+controlConfig.controlId+'/'+String(prior.seq+1).padStart(16,'0')+'.json';
 targetArchive.map.set(syntheticKey,body);targetStorage.db.prepare('UPDATE v2_control SET state=? WHERE id=1').run(JSON.stringify({...prior,lease:null,seq:prior.seq+1,head:digest,lastBody:body}));
 for(const row of imported) await assert.rejects(gate.compactAdmission({id:row.id}),/compaction unavailable/);
 assert.deepEqual(targetStorage.db.prepare('SELECT id,owner,completed FROM v2_control_admissions ORDER BY id').all(),imported);
 targetStorage.db.prepare('UPDATE v2_control SET state=? WHERE id=1').run(beforeSynthetic);targetArchive.map.delete(syntheticKey);

 assert.equal((await gate.status()).legacyUnresolved,1);assert.equal((await gate.status()).quiescenceVerified,false);
 targetStorage.db.prepare("UPDATE v2_control_admissions SET kind='altered' WHERE id='legacy-00'").run();
 await assert.rejects(gate.importLegacyAdmissions(requestImport),/admission set differs/);
 targetStorage.db.prepare("UPDATE v2_control_admissions SET kind='old-writer' WHERE id='legacy-00'").run();
 await assert.rejects(gate.cancelScheduler({id:'legacy-00',kind:'scheduler-start',capability:'cap:v1:'+'f'.repeat(64)}),/unavailable/);
 assert.deepEqual(await gate.importLegacyAdmissions({...requestImport,offset:last.nextOffset===first.total?Math.floor((first.total-1)/8)*8:0}),last);
 await assert.rejects(proof.assertMigration({...lease,names}),/fence|unavailable|retired/);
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


test('target identifier limits reject inaccessible paths, items and operations',async()=>{
 const f=await fixture(),bundle=await f.signer.capture();
 function changed(table,column,value,ops=false) {
   const key=ops?'operationsSnapshot':'vaultSnapshot',copy=structuredClone(bundle),data=JSON.parse(copy[key]);
   data[1].find(([name])=>name===table)[1][0][column]=value;copy[key]=JSON.stringify(data);return copy;
 }
 for(const [table,column,ops] of [['paths','path',false],['vault_publications','path',true]]) {
   assert.doesNotThrow(()=>validateTargetIdentifiers(changed(table,column,'a'.repeat(512),ops)));
   assert.throws(()=>validateTargetIdentifiers(changed(table,column,'a'.repeat(513),ops)),/target path/);
   for(const bad of ['a//b','../x','a\\b','a/./b',''])assert.throws(()=>validateTargetIdentifiers(changed(table,column,bad,ops)),/target path/);
 }
 for(const [table,column,ops] of [['operations','operation_id',false],['vault_publications','operation_id',true]]) {
   assert.doesNotThrow(()=>validateTargetIdentifiers(changed(table,column,'a'.repeat(128),ops)));
   assert.throws(()=>validateTargetIdentifiers(changed(table,column,'a'.repeat(129),ops)),/target operation ID/);
   for(const bad of ['bad_id','bad id',''])assert.throws(()=>validateTargetIdentifiers(changed(table,column,bad,ops)),/target operation ID/);
 }
 const withAttempt=job=>{const copy=structuredClone(bundle),data=JSON.parse(copy.operationsSnapshot);data[1].find(([name])=>name==='issuer_attempts')[1].push({job_id:job,path:'managed/example',account_id:'a'.repeat(32),token_id:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admission_id:'issuer',created_at:'2026-01-01T00:00:00.000Z',settled:1,version:1});copy.operationsSnapshot=JSON.stringify(data);return copy;};
 assert.doesNotThrow(()=>validateTargetIdentifiers(withAttempt('a'.repeat(121))));
 assert.throws(()=>validateTargetIdentifiers(withAttempt('a'.repeat(122))),/target issuer ID/);
 for(const [table,ops] of [['versions',false],['vault_publications',true]]) {
   assert.doesNotThrow(()=>validateTargetIdentifiers(changed(table,'item_id','a'.repeat(512),ops)));
   assert.throws(()=>validateTargetIdentifiers(changed(table,'item_id','a'.repeat(513),ops)),/target item ID/);
 }
});

test('held target lease imports thirteen authenticated quarantine tombstones, retries and rejects rollback',async()=>{
 const f=await fixture(),retirementId='11111111-1111-4111-8111-111111111111';
 const qcode=compile((await loadText('../services/v2-retirement-witness/src/quarantine.ts')).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`));
 const {captureQuarantinedRetirement:capture,readQuarantinedRetirement:read,readQuarantinedInventory:readInventory}=await import(url(qcode));
 const targetStorage=storage('target'),targetArchive=archive(),journal=archive();
 try {
  const legacyIds=['normal-00','\uFEFFleading-id','bad space','z','z\0tail','é','e\u0301','\uE000','🧪','x'.repeat(256),'alpha\tbeta','案'];
  for(const id of legacyIds)f.opStore.db.prepare('INSERT INTO admissions VALUES (?,1,?,0)').run(id,id==='\uFEFFleading-id'?'\uFEFFold-writer':'old-writer');
  const ids=[f.config.sourceLease.id,...legacyIds].sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b)));
  await f.state.retire({id:retirementId,expectedAdmissionIds:ids,reason:'migration',operator:'operator',requestId:'request',confirm:true});
  const source=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>f.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}});
  const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const qconfig={sourceNamespace:names.sourceOpsNamespace,privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64'),publicKey:Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64'),commitKey:Buffer.alloc(32,51).toString('base64'),encryptionKey:Buffer.alloc(32,52).toString('base64')};
  await capture({retirementId},source,journal,qconfig);
  const retained=await readInventory({retirementId},journal,qconfig);
  assert.deepEqual(retained.capture,await read({retirementId},journal,qconfig));
  assert.deepEqual(retained.observation,await source.observe({id:retirementId}));
  const targetConfig={controlId:'quarantine-control',targetNamespace:names.targetLedgerNamespace,historyKey:Buffer.alloc(32,31).toString('base64'),admissionKey:Buffer.alloc(32,32).toString('base64'),indexKey:Buffer.alloc(32,33).toString('base64')};
  const history={async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}};
  const qproof={sourceNamespace:names.sourceOpsNamespace,read:x=>read(x,journal,qconfig)};
  const legacy={async assertRetiredBound(){},async observe(){return {observed:true,unresolvedAdmissions:1,topologyVerified:false,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};}};
  const gate=new V2OperationsControl(targetStorage,targetArchive,history,targetConfig,legacy,qproof);await gate.bootstrap();await gate.enableAdmissionIndex();
  const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};
  await gate.acquireMigration(lease);await gate.bindMigrationEvidence(lease);
  const request={lease,retirementId,offset:0},saved=journal.map.get('v1-quarantine-provisional/'+retirementId+'.json');
  journal.map.set('v1-quarantine-provisional/'+retirementId+'.json',saved.replace(/.$/,' '));await assert.rejects(gate.importQuarantinedAdmissions(request));
  await assert.rejects(readInventory({retirementId},journal,qconfig));
  assert.equal(targetStorage.db.prepare('SELECT count(*) n FROM v2_control_admissions').get().n,0);
  journal.map.set('v1-quarantine-provisional/'+retirementId+'.json',saved);
  // Ill-formed UTF-16 cannot round-trip through SQLite's UTF-8 text storage.
  // Even a compromised witness cannot cause the target to record a replacement ID.
  const readQuarantine=qproof.read;
  qproof.read=async x=>{const observed=await readQuarantine(x);return {...observed,unresolvedAdmissions:[{id:'\ud800',epoch:1,kind:'old-writer'}]};};
  await assert.rejects(gate.importQuarantinedAdmissions(request),/quarantine inventory invalid/);
  qproof.read=async x=>{const observed=await readQuarantine(x);return {...observed,unresolvedAdmissions:[{id:'valid',epoch:1,kind:'\ud800'}]};};
  await assert.rejects(gate.importQuarantinedAdmissions(request),/quarantine inventory invalid/);
  assert.equal(targetStorage.db.prepare('SELECT count(*) n FROM v2_control_admissions').get().n,0);qproof.read=readQuarantine;
  await assert.rejects(gate.beginScheduler({id:'bad space',kind:'scheduler-configure',capability:'cap:v1:'+'e'.repeat(64),expectedEpoch:1}),/invalid admission/);
  // A syntactically valid v1 ID still conflicts with a compacted v2 identity.
  const collisionStore=storage('collision'),collisionArchive=archive();
  try {
   const collision=new V2OperationsControl(collisionStore,collisionArchive,history,targetConfig,legacy,qproof);await collision.bootstrap();
   await collision.cancelScheduler({id:'z',kind:'scheduler-start',capability:'cap:v1:'+'f'.repeat(64)});
   await collision.enableAdmissionIndex();await collision.compactAdmission({id:'z'});await collision.acquireMigration(lease);await collision.bindMigrationEvidence(lease);
   await assert.rejects(collision.importQuarantinedAdmissions(request),/admission already compacted/);
   assert.equal(collisionStore.db.prepare('SELECT count(*) n FROM v2_control_admissions').get().n,0);
  } finally {collisionStore.db.close();}
  const put=targetArchive.put;let failed=false;targetArchive.put=async(...args)=>{if(!failed){failed=true;throw Error('lost before write');}return put(...args);};
  await assert.rejects(gate.importQuarantinedAdmissions(request),/journal write unavailable/);targetArchive.put=put;
  const other=await fixture(),otherId='22222222-2222-4222-8222-222222222222';
  try {
   for(const id of legacyIds)other.opStore.db.prepare('INSERT INTO admissions VALUES (?,1,?,0)').run(id,id==='\uFEFFleading-id'?'\uFEFFold-writer':'old-writer');
   await other.state.retire({id:otherId,expectedAdmissionIds:ids,reason:'second retirement',operator:'operator',requestId:'request',confirm:true});
   const otherSource=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>other.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}});
   await capture({retirementId:otherId},otherSource,journal,qconfig);
   await assert.rejects(gate.importQuarantinedAdmissions({...request,retirementId:otherId}),/pending control event differs/);
  }finally{other.opStore.db.close();other.vaultStore.db.close();}
  const legacyBundle={fields:{operationsDigest:'sha256:'+'1'.repeat(64)},operationsSnapshot:JSON.stringify(['cygnus.v1-ledger-inventory.v2',[['admissions',[{id:'source-migration',epoch:1,kind:'scheduler-history-recovery',completed:0}]]]])};
  await assert.rejects(gate.importLegacyAdmissions({lease,bundle:legacyBundle,retirementId,offset:0}),/pending control event differs/);
  assert.deepEqual(await gate.importQuarantinedAdmissions(request),{nextOffset:8,total:13,complete:false,quiescenceVerified:false,activationAuthorized:false});
  assert.deepEqual(await gate.importQuarantinedAdmissions(request),{nextOffset:8,total:13,complete:false,quiescenceVerified:false,activationAuthorized:false});
  const previousState=targetStorage.db.prepare('SELECT state FROM v2_control').get().state;
  assert.deepEqual(await gate.importQuarantinedAdmissions({...request,offset:8}),{nextOffset:13,total:13,complete:true,quiescenceVerified:false,activationAuthorized:false});
  assert.deepEqual(targetStorage.db.prepare('SELECT id FROM v2_control_admissions ORDER BY id').all().map(x=>x.id),ids);
  assert.equal(targetStorage.db.prepare("SELECT count(*) n FROM v2_control_admissions WHERE owner='legacy-v1-quarantine' AND completed=2").get().n,13);
  // A legal v2 spelling remains an unusable legacy tombstone, not a capability.
  await assert.rejects(gate.lookupScheduler({id:'z',kind:'scheduler-start',capability:'cap:v1:'+'f'.repeat(64)}),/admission unavailable/);
  await assert.rejects(gate.compactAdmission({id:'z'}),/compaction unavailable/);
  const finalControl=JSON.parse(targetStorage.db.prepare('SELECT state FROM v2_control WHERE id=1').get().state);
  assert.equal(finalControl.rawQuarantineProtocol,1);assert.equal(JSON.parse(finalControl.lastBody)[0],'cygnus.v2-operations.control-event.v6-raw-quarantine');
  // The checkpoint context is a capability-checked observation of the held
  // lease and complete imported quarantine, not a drain or release proof.
  const exportId='33333333-3333-4333-8333-333333333333',quarantine=await qproof.read({retirementId});
  const sourceObservation=await source.observe({id:retirementId});
  const start={cursor:'sealed-cursor',end:2,sourceNamespace:quarantine.sourceNamespace,retirementId,bookmark:sourceObservation.bookmark,epoch:sourceObservation.epoch,quarantineCommitment:quarantine.commitment,manifestTag:'hmac-sha256:v2:'+'d'.repeat(64),unresolvedAdmissions:quarantine.unresolvedAdmissions,provisional:true,quiescenceVerified:false,currentSourceVerified:false,topologyVerified:false,archiveInventoryComplete:false,restoreAuthorized:false,activationAuthorized:false};
  let exportValue=start,pin='1'.repeat(64),calls=0;
  const checkpoint={schedulerObjectId:()=>pin,async readStart(input){assert.equal(input.exportId,exportId);calls++;return exportValue;}};
  const observer=new V2OperationsControl(targetStorage,targetArchive,history,targetConfig,legacy,qproof,checkpoint);
  const beforeRead=targetStorage.db.prepare('SELECT state FROM v2_control').get().state,archiveBefore=[...targetArchive.map];
  const context=await observer.captureRetiredCheckpointContext({lease,exportId});
  assert.deepEqual(context,{controlId:targetConfig.controlId,targetNamespace:targetConfig.targetNamespace,schedulerObjectId:pin,leaseId:lease.id,leaseEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,seq:finalControl.seq,head:finalControl.head,admissionSet:finalControl.admissionSet,totalAdmissions:13,sourceNamespace:start.sourceNamespace,retirementId,sourceBookmark:start.bookmark,sourceEpoch:start.epoch,quarantineCommitment:start.quarantineCommitment,manifestTag:start.manifestTag,exportId,exportEnd:2,quiescenceVerified:false,activationAuthorized:false});
  assert.equal(targetStorage.db.prepare('SELECT state FROM v2_control').get().state,beforeRead);assert.deepEqual([...targetArchive.map],archiveBefore);
  assert(!JSON.stringify(context).includes(lease.capability));assert(!JSON.stringify(context).includes(legacyIds[0]));
  await assert.rejects(observer.captureRetiredCheckpointContext({lease:{...lease,capability:'cap:v1:'+'d'.repeat(64)},exportId}));
  await assert.rejects(observer.captureRetiredCheckpointContext({lease:{...lease,evidenceDigest:'hmac-sha256:v2:'+'d'.repeat(64)},exportId}));
  exportValue={...start,unresolvedAdmissions:start.unresolvedAdmissions.slice(1)};await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}));
  exportValue={...start,sourceNamespace:'sha256:'+'f'.repeat(64)};await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}));
  exportValue={...start,activationAuthorized:true};await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}));
  exportValue=start;calls=0;await observer.captureRetiredCheckpointContext({lease,exportId});assert.equal(calls,1);
  // Interrupt the witness read with changes to the independently checked
  // pin, history and local rows. No mixed observation may be returned.
  qproof.read=async x=>{const result=await readQuarantine(x);pin='2'.repeat(64);return result;};
  await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}),/export changed/);pin='1'.repeat(64);
  qproof.read=async x=>{const result=await readQuarantine(x);targetStorage.db.prepare("UPDATE v2_control_admissions SET kind='changed' WHERE id='z'").run();return result;};
  await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}));targetStorage.db.prepare("UPDATE v2_control_admissions SET kind='old-writer' WHERE id='z'").run();
  const currentHistory=history.current;let historyCalls=0;
  history.current=async()=>{historyCalls++;const result=await currentHistory();return historyCalls===2?{...result,digest:'hmac-sha256:v2:'+'0'.repeat(64)}:result;};
  qproof.read=readQuarantine;await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}),/history changed/);history.current=currentHistory;
  pin='invalid';await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}));pin='1'.repeat(64);
  const noExporter=new V2OperationsControl(targetStorage,targetArchive,history,targetConfig,legacy,qproof);await assert.rejects(noExporter.captureRetiredCheckpointContext({lease,exportId}));
  assert.deepEqual(targetStorage.db.prepare("SELECT id,kind FROM v2_control_admissions WHERE owner='legacy-v1-quarantine' ORDER BY id COLLATE BINARY").all().map(r=>({...r})),ids.map(id=>({id,kind:id===f.config.sourceLease.id?'scheduler-history-recovery':id==='\uFEFFleading-id'?'\uFEFFold-writer':'old-writer'})));
  // The immediately previous binary cannot interpret unrestricted legacy rows.
  const previousSource=await loadText('./fixtures/v2-operations-control-before-raw-quarantine.ts'),{V2OperationsControl:PreviousControl}=await import(url(compile(previousSource)));
  const previous=new PreviousControl(targetStorage,targetArchive,history,targetConfig,legacy,qproof);await assert.rejects(previous.status(),/invalid or oversized admissions/);
  const oldSource=await loadText('./fixtures/v2-operations-control-before-quarantine.ts'),{V2OperationsControl:OldControl}=await import(url(compile(oldSource)));
  const old=new OldControl(targetStorage,targetArchive,history,targetConfig);await assert.rejects(old.status(),/invalid admissions|state invalid|invalid control|rollback|admission/);
  const status=await gate.status();assert.equal(status.legacyUnresolved,13);assert.equal(status.maintenance,true);assert.equal(status.quiescenceVerified,false);
  await assert.rejects(gate.importLegacyAdmissions({lease,bundle:legacyBundle,retirementId,offset:0}),/legacy import unavailable/);
  const separateBundle={...legacyBundle,operationsSnapshot:JSON.stringify(['cygnus.v1-ledger-inventory.v2',[['admissions',[{id:'separate-legacy',epoch:1,kind:'scheduler-history-recovery',completed:0}]]]])};
  const legacyRequest={lease,bundle:separateBundle,retirementId,offset:0};
  const legacyResult=await gate.importLegacyAdmissions(legacyRequest);assert.equal(legacyResult.complete,true);assert.deepEqual(await gate.importLegacyAdmissions(legacyRequest),legacyResult);
  await assert.rejects(gate.importQuarantinedAdmissions({...request,retirementId:otherId}),/admission conflicts/);
  await assert.rejects(read({retirementId},journal,{...qconfig,encryptionKey:Buffer.alloc(32,53).toString('base64')}));
  await assert.rejects(read({retirementId},journal,{...qconfig,sourceNamespace:'sha256:'+'f'.repeat(64)}));
  await assert.rejects(gate.importQuarantinedAdmissions({...request,lease:{...lease,capability:'cap:v1:'+'d'.repeat(64)}}));
  // An independently signed verifier receipt prepares an exact journal head.
  // The seal reader below is a unit fixture; end-to-end trust is covered by
  // the separately deployed Scheduler seal implementation.
  const verifierKeys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  checkpoint.publicKey=()=>Buffer.from(cryptoKeySpki).toString('base64');
  const cryptoKeySpki=await crypto.subtle.exportKey('spki',verifierKeys.publicKey);
  const captured=await observer.captureRetiredCheckpointContext({lease,exportId}),projection='hmac-sha256:v2:'+'8'.repeat(64),importHead='hmac-sha256:v2:'+'9'.repeat(64);
  const fields=['cygnus.retired-scheduler.checkpoint.v1',pin,exportId,captured,projection,importHead,'final-cursor',2];
  const signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},verifierKeys.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  const proof=JSON.stringify([...fields,signature]),altered=JSON.parse(proof);altered[3].seq++;await assert.rejects(observer.prepareRetiredCheckpoint({lease,proof:JSON.stringify(altered)}));
  // A previously issued index guard can still have a delayed claimant. Even
  // a freshly signed observation cannot prepare around that live claim.
  const forkStorage=storage('fork'),forkArchive=archive();for(const [key,value] of targetArchive.map)forkArchive.map.set(key,value);
  try {
   const fork=new V2OperationsControl(forkStorage,forkArchive,history,targetConfig,legacy,qproof,checkpoint);
   forkStorage.db.prepare('INSERT INTO v2_control VALUES (1,?)').run(targetStorage.db.prepare('SELECT state FROM v2_control').get().state);
   const insert=forkStorage.db.prepare('INSERT INTO v2_control_admissions VALUES (?,?,?,?,?,?)');
   for(const row of targetStorage.db.prepare('SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions').all())insert.run(row.id,row.epoch,row.kind,row.owner,row.verifier,row.completed);
   let unblockMarker,signalBlocked;const blockedMarker=new Promise(resolve=>{signalBlocked=resolve;}),markerGate=new Promise(resolve=>{unblockMarker=resolve;}),forkPut=forkArchive.put;
   forkArchive.put=async (...args)=>{if(String(args[0]).includes('v2-control-index-claims/')){signalBlocked();await markerGate;}return forkPut(...args);};
   const delayedClaim=fork.claimSchedulerIndex({...lease,indexClaimId:'delayed-claim',indexGuardTag:'hmac-sha256:v2:'+'a'.repeat(64)});await blockedMarker;
   await assert.rejects(fork.prepareRetiredCheckpoint({lease,proof}),/context differs/);
   const forkContext=await fork.captureRetiredCheckpointContext({lease,exportId}),forkFields=[...fields];forkFields[3]=forkContext;
   const forkSignature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},verifierKeys.privateKey,new TextEncoder().encode(JSON.stringify(forkFields)))).toString('hex');
   await assert.rejects(fork.prepareRetiredCheckpoint({lease,proof:JSON.stringify([...forkFields,forkSignature])}),/prepare unavailable/);
   unblockMarker();assert.equal((await delayedClaim).claimed,true);
  } finally {forkStorage.db.close();}
  // A legitimate control event that commits during the witness RPC must
  // invalidate the initially sampled control state even if its rows match.
  const raceStorage=storage('race'),raceArchive=archive();for(const [key,value] of targetArchive.map)raceArchive.map.set(key,value);
  try {
   let race,invoked=false;const raceWitness={...qproof,async read(input){const result=await qproof.read(input);if(!invoked){invoked=true;await race.claimSchedulerIndex({...lease,indexClaimId:'concurrent-claim',indexGuardTag:'hmac-sha256:v2:'+'a'.repeat(64)});}return result;}};
   race=new V2OperationsControl(raceStorage,raceArchive,history,targetConfig,legacy,raceWitness,checkpoint);
   raceStorage.db.prepare('INSERT INTO v2_control VALUES (1,?)').run(targetStorage.db.prepare('SELECT state FROM v2_control').get().state);
   const insert=raceStorage.db.prepare('INSERT INTO v2_control_admissions VALUES (?,?,?,?,?,?)');
   for(const row of targetStorage.db.prepare('SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions').all())insert.run(row.id,row.epoch,row.kind,row.owner,row.verifier,row.completed);
   await assert.rejects(race.captureRetiredCheckpointContext({lease,exportId}),/changed/);assert.equal(invoked,true);
  } finally {raceStorage.db.close();}
  // Exact pre-checkpoint v6 source from ab0fb020ce2e71d8878293052a8cbd885c3a2953.
  const v6Source=await loadText('./fixtures/v2-operations-control-before-retired-checkpoint.ts');
  assert.equal(createHash('sha256').update(v6Source).digest('hex'),'0d5092281c0a2446cce6bd7350b0ec635659dea98851fd940d7e58738aeeff69');
  const {V2OperationsControl:V6Control}=await import(url(compile(v6Source)));
  const v6=new V6Control(targetStorage,targetArchive,history,targetConfig,legacy,qproof,checkpoint);assert.equal((await v6.status()).legacyUnresolved,14);
  await assert.rejects(observer.prepareRetiredCheckpoint({lease:{...lease,capability:'cap:v1:'+'d'.repeat(64)},proof}));
  const archivePut=targetArchive.put;let blocked=true;targetArchive.put=async(...args)=>{if(blocked){blocked=false;throw Error('lost before write');}return archivePut(...args);};
  await assert.rejects(observer.prepareRetiredCheckpoint({lease,proof}),/journal write unavailable/);targetArchive.put=archivePut;
  const otherFields=[...fields];otherFields[6]='different-final-cursor';const otherSignature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},verifierKeys.privateKey,new TextEncoder().encode(JSON.stringify(otherFields)))).toString('hex');
  await assert.rejects(observer.prepareRetiredCheckpoint({lease,proof:JSON.stringify([...otherFields,otherSignature])}),/pending differs/);
  await assert.rejects(observer.prepareRetiredCheckpoint({lease:{...lease,capability:'cap:v1:'+'d'.repeat(64)},proof}));
  const prepared=await observer.prepareRetiredCheckpoint({lease,proof});assert.equal(prepared.prepared,true);assert.equal(prepared.seq,captured.seq+1);assert.equal(prepared.activationAuthorized,false);
  await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}),/final unavailable/);
  await assert.rejects(v6.status(),/current event differs/);
  assert.deepEqual(await observer.assertRetiredPrepared({lease,proof}),prepared);
  assert.deepEqual(await observer.assertQuarantineImported({lease,retirementId,sourceNamespace:start.sourceNamespace,targetNamespace:targetConfig.targetNamespace,commitment:start.quarantineCommitment,unresolvedAdmissions:start.unresolvedAdmissions}),{matched:true,quiescenceVerified:false,activationAuthorized:false});
  const afterPrepareBundle={...legacyBundle,operationsSnapshot:JSON.stringify(['cygnus.v1-ledger-inventory.v2',[['admissions',[{id:'after-prepare',epoch:1,kind:'scheduler-history-recovery',completed:0}]]]])};
  await assert.rejects(observer.importLegacyAdmissions({...legacyRequest,bundle:afterPrepareBundle}),/fenced|unavailable|differs/);
  await assert.rejects(previous.status());await assert.rejects(old.status());
  let seal={proof,objectId:pin,exportId,projection,importHead,preparedSeq:prepared.seq,preparedHead:prepared.head,activationAuthorized:false,restoreAuthorized:false};checkpoint.observe=async()=>seal;
  seal={...seal,projection:'hmac-sha256:v2:'+'1'.repeat(64)};await assert.rejects(observer.completeRetiredCheckpoint({lease,exportId}),/seal differs/);
  seal={...seal,projection,preparedHead:'hmac-sha256:v2:'+'0'.repeat(64)};await assert.rejects(observer.completeRetiredCheckpoint({lease,exportId}),/seal differs/);
  seal={...seal,preparedHead:prepared.head};await assert.rejects(observer.completeRetiredCheckpoint({lease:{...lease,capability:'cap:v1:'+'d'.repeat(64)},exportId}));
  blocked=true;targetArchive.put=async(...args)=>{if(blocked){blocked=false;throw Error('lost before write');}return archivePut(...args);};
  await assert.rejects(observer.completeRetiredCheckpoint({lease,exportId}),/journal write unavailable/);targetArchive.put=archivePut;
  targetArchive.put=async(...args)=>{await archivePut(...args);throw Error('acknowledgement lost after durable write');};
  const completed=await observer.completeRetiredCheckpoint({lease,exportId});assert.equal(completed.completed,true);assert.equal(completed.seq,prepared.seq+1);assert.equal(completed.activationAuthorized,false);
  targetArchive.put=archivePut;
  assert.deepEqual(await observer.completeRetiredCheckpoint({lease,exportId}),completed);await assert.rejects(observer.assertRetiredPrepared({lease,proof}));
  const finalBefore=targetStorage.db.prepare('SELECT state FROM v2_control').get().state,finalArchive=[...targetArchive.map];
  const observedFinal=await observer.observeRetiredCheckpointFinal({lease,exportId});
  assert.deepEqual(observedFinal,{completed:true,seq:completed.seq,head:completed.head,proof,objectId:pin,exportId,projection,importHead,preparedSeq:prepared.seq,preparedHead:prepared.head,activationAuthorized:false,restoreAuthorized:false});
  assert.equal(targetStorage.db.prepare('SELECT state FROM v2_control').get().state,finalBefore);assert.deepEqual([...targetArchive.map],finalArchive);
  await assert.rejects(observer.observeRetiredCheckpointFinal({lease:{...lease,capability:'cap:v1:'+'d'.repeat(64)},exportId}));
  await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId:'44444444-4444-4444-8444-444444444444'}));
  for(const change of [{proof:proof+' '},{objectId:'2'.repeat(64)},{projection:'hmac-sha256:v2:'+'0'.repeat(64)},{importHead:'hmac-sha256:v2:'+'0'.repeat(64)},{preparedSeq:prepared.seq+1},{preparedHead:'hmac-sha256:v2:'+'0'.repeat(64)},{activationAuthorized:true}]){
   const saved=seal;seal={...saved,...change};await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}));seal=saved;
  }
  const finalKey=`v2-control/${targetConfig.controlId}/${String(completed.seq).padStart(16,'0')}.json`,savedFinal=targetArchive.map.get(finalKey);
  targetArchive.map.delete(finalKey);await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}));targetArchive.map.set(finalKey,savedFinal);
  const preparedKey=`v2-control/${targetConfig.controlId}/${String(prepared.seq).padStart(16,'0')}.json`,savedPrepared=targetArchive.map.get(preparedKey);
  assert.ok(savedPrepared);
  const rejectMissingPrepare=async()=>{
   await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}),/prepared event/);
   await assert.rejects(observer.completeRetiredCheckpoint({lease,exportId}),/prepared event/);
  };
  targetArchive.map.delete(preparedKey);await rejectMissingPrepare();
  targetArchive.map.set(preparedKey,savedPrepared+' ');await rejectMissingPrepare();
  targetArchive.map.set(preparedKey,savedFinal);await rejectMissingPrepare();
  const alteredPrepare=JSON.parse(savedPrepared);alteredPrepare[6].id='different-lease';
  const historyKey=await crypto.subtle.importKey('raw',Buffer.from(targetConfig.historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  alteredPrepare[8]='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',historyKey,new TextEncoder().encode(JSON.stringify(alteredPrepare.slice(0,8))))).toString('hex');
  targetArchive.map.set(preparedKey,JSON.stringify(alteredPrepare));await rejectMissingPrepare();
  targetArchive.map.set(preparedKey,savedPrepared);
  checkpoint.observe=async()=>{targetArchive.map.delete(preparedKey);return seal;};
  await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}),/prepared event/);
  targetArchive.map.set(preparedKey,savedPrepared);checkpoint.observe=async()=>seal;
  targetArchive.map.set(`v2-control/${targetConfig.controlId}/${String(completed.seq+1).padStart(16,'0')}.json`,'unexpected later event');
  await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}));targetArchive.map.delete(`v2-control/${targetConfig.controlId}/${String(completed.seq+1).padStart(16,'0')}.json`);
  checkpoint.observe=async()=>{targetStorage.db.prepare("UPDATE v2_control_admissions SET kind='changed' WHERE id='z'").run();return seal;};
  await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}));targetStorage.db.prepare("UPDATE v2_control_admissions SET kind='old-writer' WHERE id='z'").run();checkpoint.observe=async()=>seal;
  pin='2'.repeat(64);await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}));pin='1'.repeat(64);
  // Simulate an older target DO snapshot while the independent journal retains the later event.
  targetStorage.db.prepare('UPDATE v2_control SET state=?').run(previousState);
  for(const id of [...ids.slice(8),'separate-legacy'])targetStorage.db.prepare('DELETE FROM v2_control_admissions WHERE id=?').run(id);
  await assert.rejects(gate.importQuarantinedAdmissions({...request,offset:8}),/rollback/);
  await assert.rejects(observer.captureRetiredCheckpointContext({lease,exportId}));
  await assert.rejects(observer.observeRetiredCheckpointFinal({lease,exportId}));
 }finally{f.opStore.db.close();f.vaultStore.db.close();targetStorage.db.close();}
});

test('Scheduler index claim binds signed history to the exact bound Vault and Ledger source',async()=>{
 const source=await fixture(),targetStorage=storage('target'),targetArchive=archive();
 const controlConfig={controlId:'identity-link-control',targetNamespace:names.targetLedgerNamespace,historyKey:Buffer.alloc(32,31).toString('base64'),admissionKey:Buffer.alloc(32,32).toString('base64')};
 const history={async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor-one',restoreAuthorized:false};}};
 const gate=new V2OperationsControl(targetStorage,targetArchive,history,controlConfig);await gate.bootstrap();
 const gateBinding={acquire:x=>gate.acquireMigration(x),assert:x=>gate.assertMigration(x),bindEvidence:x=>gate.bindMigrationEvidence(x),reconcileEvidence:x=>gate.reconcileMigrationEvidence(x),assertEvidence:x=>gate.assertMigrationEvidence(x),assertRetirementEvidence:x=>gate.assertRetirementEvidence(x),claimSchedulerIndex:x=>gate.claimSchedulerIndex(x),completeSchedulerIndex:x=>gate.completeSchedulerIndex(x)};
 const env={MIGRATION_NAMES:JSON.stringify(names),SOURCE_LEASE_ID:source.config.sourceLease.id,SOURCE_LEASE_EPOCH:String(source.config.sourceLease.epoch),CONTEXT_KEY:Buffer.alloc(32,33).toString('base64'),SIGNER_KEY_ID:'signer-key-one',SIGNER_PUBLIC_KEY:publicKey,TARGET_LEDGER_PUBLIC_KEY:targetPublicKeys[0],TARGET_VAULT_PUBLIC_KEY:targetPublicKeys[1],GATE:gateBinding,INDEX_GATE:gateBinding,SOURCE_OPS:source.operationsMigration,SOURCE_VAULT:source.vaultSource,TARGET_LEDGER_IDENTITY:{async targetIdentity(){return names.targetLedgerNamespace;}},TARGET_VAULT_IDENTITY:{async targetIdentity(){return names.targetVaultNamespace;}}};
 const admin=new V2MigrationAdmin({},env), proof=new V2MigrationProof({},env), capability='cap:v1:'+'a'.repeat(64),opened=await admin.acquire({id:'target-migration',capability}),lease={id:opened.id,epoch:opened.epoch,capability};
 const signer=new V2MigrationSigner(source.operationsMigration,source.vaultSource,proof,archive(),{...source.config,targetLease:lease}),bundle=await signer.capture();await admin.bindEvidence({lease,bundle});
 const anchorPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),receiptPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const spki=async pair=>Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'), historyKey=Buffer.alloc(32,55).toString('base64');
 Object.assign(env,{SOURCE_NAMESPACE:'sha256:'+'a'.repeat(64),TARGET_NAMESPACE:'sha256:'+'b'.repeat(64),MIGRATION_ID:names.migrationId,SOURCE_EPOCH:String(source.config.sourceLease.epoch),HISTORY_KEY_ID:'scheduler-key',HISTORY_KEY:historyKey,ANCHOR_ID:'anchor-one',ANCHOR_KEY_ID:'anchor-key',ANCHOR_PUBLIC_KEY:await spki(anchorPair),RECEIPT_KEY_ID:'receipt-key',RECEIPT_PUBLIC_KEY:await spki(receiptPair)});
 const enc=new TextEncoder(),sign=async (pair,fields)=>'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,enc.encode(JSON.stringify(fields)))).toString('hex');
 const macKey=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const mac=async fields=>'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',macKey,enc.encode(JSON.stringify(fields)))).toString('hex');
 const keyCommitment=await mac(['cygnus.scheduler-migration.history-key-commitment.v1',env.SOURCE_NAMESPACE,env.TARGET_NAMESPACE,env.MIGRATION_ID,env.HISTORY_KEY_ID]);
 async function evidence(identity=names.sourceOpsNamespace,bookmark=bundle.fields.operationsBookmark){
  const a=['cygnus.scheduler-migration.high-water-anchor.v2',env.ANCHOR_ID,env.ANCHOR_KEY_ID,env.SOURCE_NAMESPACE,env.TARGET_NAMESPACE,env.MIGRATION_ID,Number(env.SOURCE_EPOCH),env.HISTORY_KEY_ID,keyCommitment,1,bookmark,'scheduler-bookmark',source.config.sourceLease.id,identity],as=await sign(anchorPair,a);
  const r=['cygnus.scheduler-migration.completion-receipt.v1',env.ANCHOR_ID,env.SOURCE_NAMESPACE,env.TARGET_NAMESPACE,env.MIGRATION_ID,Number(env.SOURCE_EPOCH),env.HISTORY_KEY_ID,1,'hmac-sha256:v2:'+'d'.repeat(64),as,env.RECEIPT_KEY_ID];
  return {anchor:JSON.stringify([...a,as]),receipt:JSON.stringify([...r,await sign(receiptPair,r)])};
 }
 const claim=new V2SchedulerIndexClaim({},env),good=await evidence(),input={lease,bundle,...good,indexClaimId:'operation-one',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};
 await assert.rejects(claim.claim({...input,...await evidence('sha256:'+'f'.repeat(64))}),/unavailable/);
 await assert.rejects(claim.claim({...input,...await evidence(names.sourceOpsNamespace,'wrong-bookmark')}),/unavailable/);
 await assert.rejects(claim.claim({...input,bundle:{...bundle,vaultSnapshot:bundle.vaultSnapshot+' '}}),/unavailable/);
 await assert.rejects(claim.claim({...input,lease:{...lease,capability:'cap:v1:'+'b'.repeat(64)}}),/unavailable/);
 const old=JSON.parse(good.anchor);old[0]='cygnus.scheduler-migration.high-water-anchor.v1';old.splice(13,1);await assert.rejects(claim.claim({...input,anchor:JSON.stringify(old)}),/evidence invalid/);
 assert.deepEqual(await claim.claim(input),{claimed:true,activationAuthorized:false});
 await assert.rejects(claim.claim(input),/already consumed/);
 const postPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);env.SCHEDULER_OBJECT_ID='c'.repeat(64);env.INDEX_POST_PUBLIC_KEY=await spki(postPair);
 const postFields=['cygnus.index-poststate.evidence.v1',env.SCHEDULER_OBJECT_ID,input.indexClaimId,'a'.repeat(64),'hmac-sha256:v2:'+'b'.repeat(64),'hmac-sha256:v2:'+'c'.repeat(64),'hmac-sha256:v2:'+'d'.repeat(64),true,false,false,false,false],postProof=JSON.stringify([...postFields,await sign(postPair,postFields)]),completion={...input,postProof};
 const forged=JSON.parse(postProof);forged[5]='hmac-sha256:v2:'+'e'.repeat(64);await assert.rejects(claim.complete({...completion,postProof:JSON.stringify(forged)}),/unavailable/);
 await assert.rejects(claim.complete({...completion,indexClaimId:'other'}),/unavailable/);
 await assert.rejects(claim.complete({...completion,lease:{...lease,capability:'cap:v1:'+'b'.repeat(64)}}),/unavailable/);
 env.INDEX_POST_PUBLIC_KEY=publicKey;await assert.rejects(claim.complete(completion),/unavailable/);env.INDEX_POST_PUBLIC_KEY=await spki(postPair);
 const completed=await claim.complete(completion);assert.equal(completed.completed,true);assert.equal(completed.activationAuthorized,false);assert.match(completed.postDigest,/^hmac-sha256:v2:/);assert.deepEqual(await claim.complete(completion),completed);
 const next={...input,indexClaimId:'operation-two',indexGuardTag:'hmac-sha256:v2:'+'e'.repeat(64),priorIndexClaimId:input.indexClaimId,priorIndexPostDigest:completed.postDigest};
 await assert.rejects(claim.claim({...next,priorIndexPostDigest:'hmac-sha256:v2:'+'0'.repeat(64)}),/predecessor differs/);
 assert.deepEqual(await claim.claim(next),{claimed:true,activationAuthorized:false});

 targetStorage.db.close();source.opStore.db.close();source.vaultStore.db.close();
});

test('retained inventory composes authentic retired admission witness and real Ledger history without authorizing handoff',async()=>{
 const {migrationImports}=await import('./migration-test-imports.mjs');
 const load=async path=>import(url(compile(migrationImports(await loadText(path)))));
 const {RetainedInventoryObserver}=await load('../services/v2-copy-journal/src/inventory.ts');
 const {V2LedgerAuthority}=await load('../services/ledger-v2/src/history-authority.ts');
 const {V2Ledger}=await load('../services/ledger-v2/src/ledger.ts');
 const {captureQuarantinedRetirement:capture,readQuarantinedRetirement:read}=await import(url(compile((await loadText('../services/v2-retirement-witness/src/quarantine.ts')).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`))));
 const f=await fixture(),retirementId='11111111-1111-4111-8111-111111111111',journal=archive(),ledgerStore=storage('ledger'),authorityStore=storage('ledger-authority'),ledgerArchive=archive(),authorityArchive=archive();
 try {
  const ids=Array.from({length:12},(_,i)=>`legacy-${String(i).padStart(2,'0')}`);for(const id of ids)f.opStore.db.prepare('INSERT INTO admissions VALUES (?,1,?,0)').run(id,'legacy');ids.push(f.config.sourceLease.id);ids.sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b)));
  await f.state.retire({id:retirementId,expectedAdmissionIds:ids,reason:'test',operator:'test',requestId:'test',confirm:true});
  const source=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>f.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}}),qconfig={sourceNamespace:names.sourceOpsNamespace,privateKey,publicKey,commitKey:Buffer.alloc(32,51).toString('base64'),encryptionKey:Buffer.alloc(32,52).toString('base64')};
  await capture({retirementId},source,journal,qconfig);const quarantine={read:x=>read(x,journal,qconfig)},q=await quarantine.read({retirementId});
  const stateKey=Buffer.alloc(32,61).toString('base64'),historyKey=Buffer.alloc(32,62).toString('base64'),admission={id:'one',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},gate={async assertEpoch(x){assert.deepEqual(x,admission);},async assertReconcile(){throw Error('paused');}},authority=new V2LedgerAuthority(authorityStore,authorityArchive,gate,names.targetLedgerNamespace,historyKey,publicKey),ledger=new V2Ledger(ledgerStore,gate,authority,ledgerArchive,names.targetLedgerNamespace,stateKey,privateKey);
  await ledger.bootstrapEmpty(admission);
  const op={operationId:'operation',path:'example',version:1,itemId:'item',digest:'hmac-sha256:v2:'+'a'.repeat(64),admission,expectedRevision:1},intent='sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1','vault-prepare-publication',op.operationId,op.path,op.version,op.itemId,op.digest])).digest('hex');
  await ledger.preparePublication({...op,intentDigest:intent});
  const streamArchive={async get(k){const v=ledgerArchive.map.get(k);return v===undefined?null:{size:Buffer.byteLength(v),body:new ReadableStream({start(c){c.enqueue(new TextEncoder().encode(v));c.close();}})};}},config={sourceOperationsNamespace:q.sourceNamespace,retirementId,quarantineCommitment:q.commitment,expectedUnresolvedCount:13,ledgerNamespace:names.targetLedgerNamespace,ledgerStateKey:stateKey},observer=new RetainedInventoryObserver({quarantine,history:authority,archive:streamArchive},config);
  const result=await observer.observe();assert.deepEqual(result.operations.unresolvedAdmissions.map(a=>a.id),ids);assert(result.operations.unresolvedAdmissions.every(a=>a.pathKnown===false));assert.equal(result.vaultWideQuarantine,true);assert.equal(result.ledger.revision,1);assert.equal(result.ledger.tables.find(x=>x[0]==='ledger_publications')[1][0].operation_id,'operation');assert.equal(result.ledger.tables.find(x=>x[0]==='ledger_operation_intents')[1][0].intent_digest,intent);for(const flag of ['operationsCurrentVerified','ledgerCurrentVerified','controlInventoryVerified','externalWriterFenceVerified','closureVerified','dispatchAuthorized','activationAuthorized'])assert.equal(result[flag],false);
  assert.equal(result.ledger.observedHistoryDigest,(await authority.current()).digest);assert.equal(result.ledger.historyDigest,undefined);
  // Mutating a binding or config after the first await must not redirect a later read.
  let redirected=0;const originalArchive={...streamArchive},originalHistory={current:authority.current.bind(authority)},mutatedConfig={...config},boundDeps={quarantine:null,history:originalHistory,archive:originalArchive};
  boundDeps.quarantine={calls:0,async read(input){const value=await quarantine.read(input);if(++this.calls===1){mutatedConfig.ledgerStateKey=Buffer.alloc(32,99).toString('base64');mutatedConfig.retirementId='22222222-2222-4222-8222-222222222222';boundDeps.history.current=async()=>{redirected++;throw Error('redirected');};boundDeps.archive.get=async()=>{redirected++;throw Error('redirected');};boundDeps.quarantine.read=async()=>{redirected++;throw Error('redirected');};boundDeps.history={current:async()=>{redirected++;throw Error('redirected');}};boundDeps.archive={get:async()=>{redirected++;throw Error('redirected');}};}return value;}};
  const pinned=await new RetainedInventoryObserver(boundDeps,mutatedConfig).observe();assert.equal(redirected,0);assert.equal(pinned.operations.retirementId,retirementId);assert.equal(pinned.ledger.observedHistoryDigest,result.ledger.observedHistoryDigest);
  const changedQuarantine={calls:0,async read(x){const a=await quarantine.read(x);if(++this.calls===2)a.unresolvedAdmissions[0].kind='changed';return a;}};await assert.rejects(new RetainedInventoryObserver({quarantine:changedQuarantine,history:authority,archive:streamArchive},config).observe());
  const changedHistory={calls:0,async current(){const a=await authority.current();if(++this.calls===2)a.digest='hmac-sha256:v2:'+'0'.repeat(64);return a;}};await assert.rejects(new RetainedInventoryObserver({quarantine,history:changedHistory,archive:streamArchive},config).observe());
  const oversized={async read(){return {...q,extra:'sensitive-sentinel'.repeat(3000)};}};await assert.rejects(new RetainedInventoryObserver({quarantine:oversized,history:authority,archive:streamArchive},config).observe(),e=>!String(e).includes('sensitive-sentinel'));
  const failing={async current(){throw Error('sensitive-sentinel');}};await assert.rejects(new RetainedInventoryObserver({quarantine,history:failing,archive:streamArchive},config).observe(),e=>!String(e).includes('sensitive-sentinel'));
  const wrongSize={async get(k){const x=await streamArchive.get(k);return {...x,size:1};}};await assert.rejects(new RetainedInventoryObserver({quarantine,history:authority,archive:wrongSize},config).observe());
  const key=`v2-ledger-snapshots/${names.targetLedgerNamespace}/0000000000000001.json`,saved=ledgerArchive.map.get(key);ledgerArchive.map.set(key,saved+' ');await assert.rejects(observer.observe());ledgerArchive.map.set(key,saved);
  const savedQ=journal.map.get('v1-quarantine-provisional/'+retirementId+'.json');journal.map.set('v1-quarantine-provisional/'+retirementId+'.json',savedQ+' ');await assert.rejects(observer.observe());journal.map.set('v1-quarantine-provisional/'+retirementId+'.json',savedQ);
  await assert.rejects(new RetainedInventoryObserver({quarantine,history:authority,archive:streamArchive},{...config,expectedUnresolvedCount:12}).observe());
  const historyGet=authorityArchive.map.get(`v2-ledger-history/${names.targetLedgerNamespace}/0000000000000001.json`);authorityArchive.map.set(`v2-ledger-history/${names.targetLedgerNamespace}/0000000000000001.json`,historyGet+' ');await assert.rejects(observer.observe());
 } finally {f.opStore.db.close();f.vaultStore.db.close();ledgerStore.db.close();authorityStore.db.close();}
});
