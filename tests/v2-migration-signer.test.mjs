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
const integrityUrl=url(compile(await loadText('../services/shared/integrity.ts')));
globalThis.MigrationDOBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const replaceWorkers=source=>source.replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.MigrationDOBase;const WorkerEntrypoint=globalThis.MigrationDOBase;');
const opsJs=compile(replaceWorkers((await loadText('../services/operations/src/index.ts')).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
const {OperationsState,OperationsMigration}=await import(url(opsJs));
const kvJs=compile(replaceWorkers((await loadText('../services/kv/src/index.ts')).replace("'../../shared/integrity'",`'${integrityUrl}'`).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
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
test('independent signer excludes the designated credential payload from a nonempty capture',async()=>{
 const f=await fixture(),bundle=await f.signer.capture();
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,bundle),true);
 assert.deepEqual(await f.signer.capture(),bundle);
 assert.equal(JSON.stringify(bundle).includes('never-return-this-secret'),false);
 assert.equal(JSON.stringify(bundle).includes(f.config.targetLease.capability),false);
 assert.equal(JSON.parse(bundle.vaultSnapshot)[1].find(x=>x[0]==='versions')[1].length,1);
 assert.equal(await verifyMigrationBundle(publicKey,{...f.expected,names:{...names,targetVaultNamespace:'sha256:'+'5'.repeat(64)}},bundle),false);
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,{...bundle,vaultSnapshot:bundle.vaultSnapshot+' '}),false);
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,{...bundle,extra:'unverified'}),false);
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,{...bundle,fields:{...bundle.fields,extra:'unverified'}}),false);
 const other=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 assert.equal(await verifyMigrationBundle(Buffer.from(await crypto.subtle.exportKey('spki',other.publicKey)).toString('base64'),f.expected,bundle),false);
});
test('anchor write readback reconciles loss and never signs a changed source over an existing anchor',async()=>{
 const f=await fixture(),put=f.anchorArchive.put;
 f.anchorArchive.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement');};
 const first=await f.signer.capture();assert.equal(await verifyMigrationBundle(publicKey,f.expected,first),true);
 f.vaultStore.getCurrentBookmark=async()=> 'different-vault-bookmark';
 await assert.rejects(f.signer.capture(),/anchor differs/);
});
test('signer refuses altered 1Password bytes and revocation of either lease',async()=>{
 let f=await fixture();f.items.set('operation-one',{value:'tampered'});await assert.rejects(f.signer.capture(),/item mismatch/);
 f=await fixture();f.failTargetAt(2);await assert.rejects(f.signer.capture(),/target lease unavailable/);
 f=await fixture();f.state.finishRecovery({id:f.config.sourceLease.id});await assert.rejects(f.signer.capture(),/fence changed/);
});
test('signer rejects unrecognized archive evidence and does not sign caller supplied state',async()=>{
 const f=await fixture();await f.archiveBucket.put('publications/unknown/completed.json','{}');
 await assert.rejects(f.signer.capture(),/unreconciled archive evidence/);
 assert.equal(f.signer.sign,undefined);
});
test('the full captured admission table must agree with the source recovery lease',async()=>{
 const changes=[
  rows=>rows.splice(0,rows.length),
  rows=>{rows.find(x=>x.id==='source-migration').id='other';},
  rows=>{rows.find(x=>x.id==='source-migration').kind='issuer';},
  rows=>{rows.find(x=>x.id==='source-migration').completed=1;},
  rows=>rows.push({id:'other',epoch:1,kind:'issuer',completed:0}),
  rows=>rows.push({id:'future',epoch:999,kind:'issuer',completed:1}),
  rows=>rows.push({id:'invalid',epoch:1,kind:'issuer',completed:2}),
  rows=>rows.push({id:'invalid',epoch:1,kind:'',completed:1}),
 ];
 for(const change of changes) {
  const f=await fixture(),source=f.operationsMigration;
  const wrapper={sourceIdentity:()=>source.sourceIdentity(),sourceState:x=>source.sourceState(x),vaultLedgerArchive:x=>source.vaultLedgerArchive(x),async vaultLedgerSnapshot(x){
   const data=JSON.parse(await source.vaultLedgerSnapshot(x));const rows=data[1].find(([name])=>name==='admissions')[1];change(rows);rows.sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);return JSON.stringify(data);
  }};
  const signer=new V2MigrationSigner(wrapper,f.vaultSource,f.target,f.anchorArchive,f.config);
  await assert.rejects(signer.capture(),/source admission/);
  assert.equal(f.anchorArchive.map.size,0);
 }
});
test('a valid signer signature cannot bypass the captured admission consistency check',async()=>{
 const f=await fixture(),bundle=await f.signer.capture(),data=JSON.parse(bundle.operationsSnapshot);
 data[1].find(([name])=>name==='admissions')[1].find(x=>x.id==='source-migration').completed=1;
 bundle.operationsSnapshot=JSON.stringify(data);
 bundle.fields.operationsDigest='sha256:'+createHash('sha256').update(bundle.operationsSnapshot).digest('hex');
 const x=bundle.fields,n=x.names;
 const payload=['cygnus.v2-vault-ledger-migration.v1',n.migrationId,n.sourceOpsNamespace,n.sourceVaultNamespace,n.targetLedgerNamespace,n.targetVaultNamespace,x.sourceLease.id,x.sourceLease.epoch,x.targetLeaseId,x.targetLeaseEpoch,x.operationsBookmark,x.vaultBookmark,x.operationsDigest,x.archiveDigest,x.vaultDigest];
 const signed=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},keyPair.privateKey,new TextEncoder().encode(JSON.stringify(payload)));
 bundle.signature='ecdsa-p256-sha256:'+Buffer.from(signed).toString('hex');
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,bundle),false);
});
test('unresolved source work cannot be certified and late target-lease loss returns no bundle',async()=>{
 let f=await fixture();
 f.vaultStore.db.prepare("INSERT INTO paths VALUES ('pending',0,0)").run();
 f.vaultStore.db.prepare("INSERT INTO pending VALUES ('pending',1,'waiting','hmac-sha256:v2:'||?, 'write','2026-01-01')").run('a'.repeat(64));
 await assert.rejects(f.signer.capture(),/unresolved source work/);
 f=await fixture();f.failTargetAt(4);
 await assert.rejects(f.signer.capture(),/target lease unavailable/);
 assert.equal(f.anchorArchive.map.size,1); // exact anchor survives an uncertain response
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,await f.signer.capture()),true);
});
test('configured source identity must match the actual bound Durable Object',async()=>{
 const f=await fixture(),badNames={...names,sourceOpsNamespace:'sha256:'+'9'.repeat(64)};
 const signer=new V2MigrationSigner(f.operationsMigration,f.vaultSource,{async assertMigration(){}},archive(),{...f.config,names:badNames});
 await assert.rejects(signer.capture(),/source identity differs/);
});
test('source captures reject extra plaintext or generated columns without returning their values',async()=>{
 for (const source of ['vault','operations','generated']) {
   const f=await fixture(),db=source==='operations'?f.opStore.db:f.vaultStore.db;
   if(source==='operations') {
     db.exec("ALTER TABLE vault_publications ADD COLUMN exposed_secret TEXT");
     db.prepare('UPDATE vault_publications SET exposed_secret=?').run('private-should-not-escape');
   } else if(source==='vault') {
     db.exec("ALTER TABLE versions ADD COLUMN exposed_secret TEXT");
     db.prepare('UPDATE versions SET exposed_secret=?').run('private-should-not-escape');
   } else {
     db.exec("ALTER TABLE versions ADD COLUMN exposed_secret TEXT GENERATED ALWAYS AS ('private-should-not-escape') VIRTUAL");
   }
   let error;
   try {await f.signer.capture();} catch (caught) {error=caught;}
   assert.match(String(error),/schema differs/);
   assert.equal(String(error).includes('private-should-not-escape'),false);
   assert.equal(f.anchorArchive.map.size,0);
 }
});
