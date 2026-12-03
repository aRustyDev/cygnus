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
const {OperationsState,OperationsMigration,OperationsRetiredMigration}=await import(url(opsJs));
const kvJs=compile(replaceWorkers((await loadText('../services/kv/src/index.ts')).replace("'../../shared/integrity'",`'${integrityUrl}'`).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`)));
const {Vault,default:KV,VaultMigrationSource}=await import(url(kvJs));
const keyPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keyPair.privateKey)).toString('base64');
const publicKey=Buffer.from(await crypto.subtle.exportKey('spki',keyPair.publicKey)).toString('base64');
const objectIdentity=(kind,value)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v1-migration-source.v1',kind,value])).digest('hex');
const names={migrationId:'migration',sourceOpsNamespace:objectIdentity('operations','1'.repeat(64)),sourceVaultNamespace:objectIdentity('vault','2'.repeat(64)),targetLedgerNamespace:'sha256:'+'3'.repeat(64),targetVaultNamespace:'sha256:'+'4'.repeat(64)};
function storage(bookmark){const db=new DatabaseSync(':memory:');let alarm=null;return {db,async list(){return new Map();},async getCurrentBookmark(){return bookmark;},async getAlarm(){return alarm;},async setAlarm(x){alarm=x;},sql:{exec(query,...args){const s=db.prepare(query),rows=s.columns().length?s.all(...args):(s.run(...args),[]);return {toArray:()=>rows,one:()=>{if(rows.length!==1)throw Error('not one');return rows[0];}};}},transactionSync(f){db.exec('BEGIN');try{const r=f();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};}
function archive(){const map=new Map();return {map,async put(k,v){if(map.has(k))return null;map.set(k,v);return {};},async get(k){const v=map.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async readAnchor({migrationId}){const value=map.get(`v2-migration-anchors/${encodeURIComponent(migrationId)}.json`);if(value===undefined)throw Error('unavailable');return value;},async head(k){return map.has(k)?{}:null;},async list({prefix,limit}){const keys=[...map.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key,size:Buffer.byteLength(map.get(key))})),truncated:keys.length>limit};}};}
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
test('signed source capture preserves token registry and fails closed on unresolved token writers',async()=>{
 const f=await fixture(),id='a'.repeat(64);
 f.opStore.db.prepare('INSERT INTO token_registry VALUES (?,?)').run(id,7);
 f.opStore.db.prepare('UPDATE token_replay SET cursor=?,next_generation=? WHERE id=1').run(id,7);
 const bundle=await f.signer.capture(),tables=JSON.parse(bundle.operationsSnapshot)[1];
 assert.deepEqual(tables.find(([name])=>name==='token_registry')[1],[{id,generation:7}]);
 assert.deepEqual(tables.find(([name])=>name==='token_replay')[1],[{id:1,cursor:id,next_generation:7}]);
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,bundle),true);
 const {planLegacyLedgerImport}=await import(reconcileUrl);assert.throws(()=>planLegacyLedgerImport(bundle),/unsupported identity token state import/);
 const second=await fixture();second.opStore.db.prepare('INSERT INTO token_writers VALUES (?,?)').run(id,'unresolved');
 await assert.rejects(second.signer.capture(),/unsupported unresolved token writers/);assert.equal(second.anchorArchive.map.size,0);
});
test('new inventory contract rejects validly signed old format and cannot reuse its anchor',async()=>{
 const f=await fixture(),bundle=await f.signer.capture(),legacy=structuredClone(bundle),inventory=JSON.parse(legacy.operationsSnapshot);
 inventory[0]='cygnus.v1-ledger-inventory.v1';inventory[1]=inventory[1].slice(0,-4);legacy.operationsSnapshot=JSON.stringify(inventory);
 legacy.fields.operationsDigest='sha256:'+createHash('sha256').update(legacy.operationsSnapshot).digest('hex');
 const x=legacy.fields,n=x.names,payload=['cygnus.v2-vault-ledger-migration.v1',n.migrationId,n.sourceOpsNamespace,n.sourceVaultNamespace,n.targetLedgerNamespace,n.targetVaultNamespace,x.sourceLease.id,x.sourceLease.epoch,x.targetLeaseId,x.targetLeaseEpoch,x.operationsBookmark,x.vaultBookmark,x.operationsDigest,x.archiveDigest,x.vaultDigest];
 legacy.signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},keyPair.privateKey,new TextEncoder().encode(JSON.stringify(payload)))).toString('hex');
 assert.equal(await verifyMigrationBundle(publicKey,f.expected,legacy),false);
 const anchor=JSON.stringify([...payload,legacy.signature]);f.anchorArchive.map.set('v2-migration-anchors/migration.json',anchor);
 await assert.rejects(f.signer.capture(),/anchor differs/);assert.equal(f.anchorArchive.map.get('v2-migration-anchors/migration.json'),anchor);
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
test('independent retirement witness compares exact real v1 state and preserves unresolved admission',async()=>{
 const witnessJs=compile((await loadText('../services/v2-retirement-witness/src/witness.ts')).replace("'../../ledger-v2/src/migration-signer'",`'${url(signerJs)}'`).replace("'../../shared/migration-inventory-schema'",`'${schemaUrl}'`));
 const {observeRetirement}=await import(url(witnessJs)),f=await fixture(),bundle=await f.signer.capture(),retirementId='11111111-1111-4111-8111-111111111111';
 const postSource=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>f.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}});
 const anchorWorkerJs=compile((await loadText('../services/v2-migration-signer/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.MigrationDOBase;const WorkerEntrypoint=globalThis.MigrationDOBase;').replace("'../../ledger-v2/src/migration-signer'",`'${url(signerJs)}'`));
 const {V2SignerAnchorRead}=await import(url(anchorWorkerJs)),anchorReader=new V2SignerAnchorRead({}, {SIGNER_ARCHIVE:f.anchorArchive,MIGRATION_NAMES:JSON.stringify(names)});
 assert.equal(await anchorReader.readAnchor({migrationId:names.migrationId}),f.anchorArchive.map.get('v2-migration-anchors/migration.json'));
 await assert.rejects(anchorReader.readAnchor({migrationId:'different'}));assert.equal(anchorReader.put,undefined);
 const witnessKeys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const config={expected:f.expected,prePublicKey:publicKey,publicKey:Buffer.from(await crypto.subtle.exportKey('spki',witnessKeys.publicKey)).toString('base64'),privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',witnessKeys.privateKey)).toString('base64'),commitKey:Buffer.alloc(32,21).toString('base64')};
 const journal=archive(),input={retirementId,bundle};
 await assert.rejects(observeRetirement(input,postSource,f.anchorArchive,journal,config));
 await f.state.retire({id:retirementId,expectedAdmissionIds:[f.config.sourceLease.id],reason:'migration',operator:'operator',requestId:'request',confirm:true});
 const put=journal.put;journal.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement');};
 const result=await observeRetirement(input,postSource,f.anchorArchive,journal,config);
 assert.deepEqual(result,{observed:true,unresolvedAdmissions:1,topologyVerified:false,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false});
 assert.deepEqual(await observeRetirement(input,postSource,f.anchorArchive,journal,config),result);
 const retired=f.state.retirementStatus();assert.equal(retired.preserved,1);assert.equal(retired.outstanding,1);
 await assert.rejects(f.operationsMigration.sourceState(f.config.sourceLease),/retired/);
 const changed={sourceIdentity:()=>postSource.sourceIdentity(),async observe(x){const value=await postSource.observe(x);const data=JSON.parse(value.snapshot);data[1].find(([name])=>name==='admissions')[1].find(x=>x.id==='source-migration').completed=1;value.snapshot=JSON.stringify(data);return value;}};
 await assert.rejects(observeRetirement(input,changed,f.anchorArchive,journal,config));
 for(const alter of [
   value=>{value.epoch++;},
   value=>{value.retirementArchive+=' ';},
   value=>{const data=JSON.parse(value.snapshot);data[1].find(([name])=>name==='retirement_admissions')[1][0].kind='issuer';value.snapshot=JSON.stringify(data);},
   value=>{const data=JSON.parse(value.snapshot);data[1].find(([name])=>name==='vault_publications')[1][0].item_id='other';value.snapshot=JSON.stringify(data);},
   value=>{const data=JSON.parse(value.snapshot);data[1].find(([name])=>name==='token_registry')[1].push({id:'a'.repeat(64),generation:1});value.snapshot=JSON.stringify(data);},
   value=>{const data=JSON.parse(value.snapshot);data[1].find(([name])=>name==='control')[1][0].epoch++;value.snapshot=JSON.stringify(data);},
 ]) {
   const bad={sourceIdentity:()=>postSource.sourceIdentity(),async observe(x){const value=await postSource.observe(x);alter(value);return value;}},empty=archive();
   await assert.rejects(observeRetirement(input,bad,f.anchorArchive,empty,config));assert.equal(empty.map.size,0);
 }
 const noAnchor=archive();await assert.rejects(observeRetirement(input,postSource,noAnchor,archive(),config));
 const wrongBundle={...bundle,signature:'ecdsa-p256-sha256:'+'0'.repeat(128)};
 await assert.rejects(observeRetirement({retirementId,bundle:wrongBundle},postSource,f.anchorArchive,archive(),config));
 await assert.rejects(observeRetirement(input,postSource,f.anchorArchive,journal,{...config,publicKey}));
 const spki=Buffer.from(publicKey,'base64');const compressed=Buffer.concat([Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200','hex'),Buffer.from([2+(spki.at(-1)&1)]),spki.subarray(-64,-32)]).toString('base64');
 await assert.rejects(observeRetirement(input,postSource,f.anchorArchive,archive(),{...config,publicKey:compressed,privateKey}));
 let count=0;const disappear={sourceIdentity:()=>postSource.sourceIdentity(),async observe(x){const value=await postSource.observe(x);if(++count===3)f.anchorArchive.map.clear();return value;}};
 const fresh=archive();await assert.rejects(observeRetirement(input,disappear,f.anchorArchive,fresh,config));assert.equal(fresh.map.size,1);
 assert.equal(journal.map.size,1);
});
test('workerd retirement witness uses private RPC and retained journals',async()=>{
 const {Miniflare,convertV4MiniflareOptions}=await import('miniflare'),{mkdtemp,rm}=await import('node:fs/promises'),{tmpdir}=await import('node:os'),{join}=await import('node:path');
 const f=await fixture(),bundle=await f.signer.capture(),retirementId='11111111-1111-4111-8111-111111111111';
 await f.state.retire({id:retirementId,expectedAdmissionIds:[f.config.sourceLease.id],reason:'migration',operator:'operator',requestId:'request',confirm:true});
 const source=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>f.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}}),observation=await source.observe({id:retirementId});
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const witnessPublic=Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64'),witnessPrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64');
 const module=async(path,replacements=[])=>{let content=await loadText(path);for(const [a,b] of replacements)content=content.replace(a,b);return compile(content);};
 const modules=[
  {type:'ESModule',path:'services/v2-retirement-witness/src/index.js',contents:await module('../services/v2-retirement-witness/src/index.ts',[["'./witness'","'./witness.js'"],["'./quarantine'","'./quarantine.js'"]])},
  {type:'ESModule',path:'services/v2-retirement-witness/src/witness.js',contents:await module('../services/v2-retirement-witness/src/witness.ts',[["'../../ledger-v2/src/migration-signer'","'../../ledger-v2/src/migration-signer.js'"],["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/ledger-v2/src/migration-signer.js',contents:await module('../services/ledger-v2/src/migration-signer.ts',[["'./reconcile-source'","'./reconcile-source.js'"],["'../../shared/v2-migration-rpc'","'../../shared/v2-migration-rpc.js'"]])},
  {type:'ESModule',path:'services/ledger-v2/src/reconcile-source.js',contents:await module('../services/ledger-v2/src/reconcile-source.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/shared/migration-inventory-schema.js',contents:await module('../services/shared/migration-inventory-schema.ts')},
  {type:'ESModule',path:'services/shared/v2-migration-rpc.js',contents:await module('../services/shared/v2-migration-rpc.ts')},
  {type:'ESModule',path:'services/v2-retirement-witness/src/quarantine.js',contents:await module('../services/v2-retirement-witness/src/quarantine.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
 ];
 const signerModules=[{type:'ESModule',path:'services/v2-migration-signer/src/index.js',contents:await module('../services/v2-migration-signer/src/index.ts',[["'../../ledger-v2/src/migration-signer'","'../../ledger-v2/src/migration-signer.js'"]])},...modules.slice(2)];
 const directory=await mkdtemp(join(tmpdir(),'cygnus-retirement-rpc-'));let mf;
 try{
  mf=new Miniflare(convertV4MiniflareOptions({r2Persist:join(directory,'r2'),workers:[
   {name:'source',compatibilityDate:'2026-11-30',modules:true,script:`import {WorkerEntrypoint} from 'cloudflare:workers';export class Source extends WorkerEntrypoint {sourceIdentity(){return this.env.ID;} observe(){return JSON.parse(this.env.OBS);}} export default {fetch(){return new Response(null,{status:404})}};`,bindings:{ID:names.sourceOpsNamespace,OBS:JSON.stringify(observation)}},
   {name:'signer',compatibilityDate:'2026-11-30',modules:signerModules,r2Buckets:{SIGNER_ARCHIVE:'pre'},bindings:{MIGRATION_NAMES:JSON.stringify(names)}},
   {name:'witness',compatibilityDate:'2026-11-30',modules,r2Buckets:{WITNESS_JOURNAL:'journal'},serviceBindings:{SOURCE:{name:'source',entrypoint:'Source'},PRE_ANCHORS:{name:'signer',entrypoint:'V2SignerAnchorRead'}},bindings:{MIGRATION_NAMES:JSON.stringify(names),SOURCE_LEASE_ID:f.expected.sourceLease.id,SOURCE_LEASE_EPOCH:String(f.expected.sourceLease.epoch),TARGET_LEASE_ID:f.expected.targetLeaseId,TARGET_LEASE_EPOCH:String(f.expected.targetLeaseEpoch),PRE_PUBLIC_KEY:publicKey,WITNESS_PUBLIC_KEY:witnessPublic,WITNESS_PRIVATE_KEY:witnessPrivate,WITNESS_COMMIT_KEY:Buffer.alloc(32,22).toString('base64'),QUARANTINE_CAPTURE_ENABLED:'true',QUARANTINE_SOURCE_NAMESPACE:names.sourceOpsNamespace,QUARANTINE_PUBLIC_KEY:witnessPublic,QUARANTINE_PRIVATE_KEY:witnessPrivate,QUARANTINE_COMMIT_KEY:Buffer.alloc(32,23).toString('base64'),QUARANTINE_ENCRYPTION_KEY:Buffer.alloc(32,24).toString('base64')}},
   {name:'client',compatibilityDate:'2026-11-30',modules:true,script:`export default {async fetch(req,env){try{const x=await req.json();return Response.json({ok:true,result:x.quarantine?await env.QUARANTINE.capture(x.quarantine):x.method?await env.PRE[x.method](x.input):await env.WITNESS.observe(x)});}catch(e){return Response.json({ok:false,error:String(e)});}}};`,serviceBindings:{WITNESS:{name:'witness',entrypoint:'RetirementWitness'},QUARANTINE:{name:'witness',entrypoint:'QuarantineWitness'},PRE:{name:'signer',entrypoint:'V2SignerAnchorRead'}}},
  ]}));
  const pre=await mf.getR2Bucket('SIGNER_ARCHIVE','signer');await pre.put('v2-migration-anchors/migration.json',f.anchorArchive.map.get('v2-migration-anchors/migration.json'));
  const client=await mf.getWorker('client'),call=async()=>await (await client.fetch('http://local/',{method:'POST',body:JSON.stringify({retirementId,bundle})})).json();
  const first=await call();assert.equal(first.ok,true,first.error);assert.equal(first.result.quiescenceVerified,false);assert.equal(first.result.importAuthorized,false);
  for(const request of [{method:'readAnchor',input:{migrationId:'other'}},{method:'put',input:{}},{method:'delete',input:{}}]) {const response=await (await client.fetch('http://local/',{method:'POST',body:JSON.stringify(request)})).json();assert.equal(response.ok,false);}
  const journal=await mf.getR2Bucket('WITNESS_JOURNAL','witness');const retained=await journal.get('v2-retirement-witness/migration.json');assert.ok(retained);
  const quarantined=await (await client.fetch('http://local/',{method:'POST',body:JSON.stringify({quarantine:{retirementId}})})).json();assert.equal(quarantined.ok,true,quarantined.error);assert.equal(quarantined.result.unresolvedAdmissions.length,1);assert.equal(quarantined.result.importAuthorized,false);
  assert.ok(await journal.get('v1-quarantine-provisional/'+retirementId+'.json'));

  assert.deepEqual(await call(),first);await retained.text();
  await pre.delete('v2-migration-anchors/migration.json');assert.equal((await call()).ok,false);
 }finally{if(mf)await mf.dispose();await rm(directory,{recursive:true,force:true});}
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

test('read-only quarantine capture retains all thirteen admissions and reconciles exact retries',async()=>{
 const code=compile((await loadText('../services/v2-retirement-witness/src/quarantine.ts')).replace("'../../shared/migration-inventory-schema'","'"+schemaUrl+"'"));
 const {captureQuarantinedRetirement:capture}=await import(url(code));
 const f=await fixture(),retirementId='11111111-1111-4111-8111-111111111111';
 for(let i=0;i<12;i++)f.opStore.db.prepare('INSERT INTO admissions VALUES (?,1,?,0)').run('unresolved-'+String(i).padStart(2,'0'),'old-writer');
 const ids=[f.config.sourceLease.id,...Array.from({length:12},(_,i)=>'unresolved-'+String(i).padStart(2,'0'))];
 await f.state.retire({id:retirementId,expectedAdmissionIds:ids,reason:'migration',operator:'operator',requestId:'request',confirm:true});
 const source=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>f.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}});
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const config={sourceNamespace:names.sourceOpsNamespace,privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64'),publicKey:Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64'),commitKey:Buffer.alloc(32,51).toString('base64'),encryptionKey:Buffer.alloc(32,52).toString('base64')};
 const journal=archive(),put=journal.put;
 journal.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement');};
 const captured=await capture({retirementId},source,journal,config);
 assert.deepEqual(captured.unresolvedAdmissions.map(x=>x.id),ids.slice().sort());
 assert.equal(captured.provisional,true);assert.equal(captured.quiescenceVerified,false);assert.equal(captured.importAuthorized,false);assert.equal(captured.currentSourceVerified,false);assert.equal(captured.activationAuthorized,false);
 const saved=journal.map.get('v1-quarantine-provisional/'+retirementId+'.json');
 assert.ok(saved);assert.equal(saved.includes('old-writer'),false);assert.equal(saved.includes('source-migration'),false);
 const record=JSON.parse(saved);assert.equal(record[7].provisional,true);assert.equal(record[7].importAuthorized,false);
 const decryptKey=await crypto.subtle.importKey('raw',Buffer.from(config.encryptionKey,'base64'),{name:'AES-GCM'},false,['decrypt']);
 const plaintext=await crypto.subtle.decrypt({name:'AES-GCM',iv:Buffer.from(record[8],'hex'),additionalData:new TextEncoder().encode(JSON.stringify(record.slice(0,8)))},decryptKey,Buffer.from(record[9],'hex'));
 const retained=JSON.parse(new TextDecoder().decode(plaintext)),tables=JSON.parse(retained[3].snapshot)[1],retainedAdmissions=tables.find(x=>x[0]==='retirement_admissions')[1];
 assert.deepEqual(retainedAdmissions.map(x=>x.id),ids.slice().sort());assert.equal(retained[3].retirementArchive.includes('unresolved-00'),true);
 const verifyKey=await crypto.subtle.importKey('spki',Buffer.from(config.publicKey,'base64'),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},verifyKey,Buffer.from(record[10].slice('ecdsa-p256-sha256:'.length),'hex'),new TextEncoder().encode(JSON.stringify(record.slice(0,10)))),true);

 assert.deepEqual(await capture({retirementId},source,journal,config),captured);
 const results=await Promise.all([capture({retirementId},source,journal,config),capture({retirementId},source,journal,config)]);
 assert.deepEqual(results,[captured,captured]);assert.equal(journal.map.size,1);
 await assert.rejects(capture({retirementId},source,journal,{...config,encryptionKey:Buffer.alloc(32,53).toString('base64')}));
 await assert.rejects(capture({retirementId},source,journal,{...config,commitKey:config.encryptionKey}));
 journal.map.set('v1-quarantine-provisional/'+retirementId+'.json',saved.replace(/.$/,' '));await assert.rejects(capture({retirementId},source,journal,config));journal.map.set('v1-quarantine-provisional/'+retirementId+'.json',saved);
 // A legacy writer that changes retained source evidence cannot turn an old observation into current authority.
 f.opStore.db.prepare("UPDATE admissions SET completed=1 WHERE id='unresolved-00'").run();
 await assert.rejects(capture({retirementId},source,journal,config));assert.equal(journal.map.get('v1-quarantine-provisional/'+retirementId+'.json'),saved);
});
test('quarantine capture rejects source changes during journal publication',async()=>{
 const code=compile((await loadText('../services/v2-retirement-witness/src/quarantine.ts')).replace("'../../shared/migration-inventory-schema'","'"+schemaUrl+"'"));
 const {captureQuarantinedRetirement:capture}=await import(url(code));const f=await fixture(),id='22222222-2222-4222-8222-222222222222';
 await f.state.retire({id,expectedAdmissionIds:[f.config.sourceLease.id],reason:'migration',operator:'operator',requestId:'request',confirm:true});
 const source=new OperationsRetiredMigration({}, {OPERATIONS:{getByName:()=>f.state,idFromName:()=>({toString:()=> '1'.repeat(64)})}}),journal=archive(),put=journal.put;
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const config={sourceNamespace:names.sourceOpsNamespace,privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64'),publicKey:Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64'),commitKey:Buffer.alloc(32,51).toString('base64'),encryptionKey:Buffer.alloc(32,52).toString('base64')};
 journal.put=async(...args)=>{const result=await put(...args);f.opStore.db.prepare("UPDATE admissions SET completed=1 WHERE id='source-migration'").run();return result;};
 await assert.rejects(capture({retirementId:id},source,journal,config));assert.equal(journal.map.size,1);
});

for(const emptyHistory of [false,true]) for(const useSeed of (emptyHistory?[false]:[false,true])) test(`workerd retired import composes real quarantine and ${emptyHistory?'empty':'nonempty'} history${useSeed?' with quarantine seed':''}`,async()=>{
 const {Miniflare,convertV4MiniflareOptions}=await import('miniflare'),{mkdtemp,rm}=await import('node:fs/promises'),{tmpdir}=await import('node:os'),{join}=await import('node:path');
 const module=async(path,replacements=[])=>{let content=await loadText(path);for(const [a,b] of replacements)content=content.replace(a,b);return compile(content);};
 const schema={type:'ESModule',path:'services/shared/migration-inventory-schema.js',contents:await module('../services/shared/migration-inventory-schema.ts')};
 const ops=[{type:'ESModule',path:'services/operations/src/index.js',contents:await module('../services/operations/src/index.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"],["currentBookmark(): Promise<string> { return this.ctx.storage.getCurrentBookmark(); }","currentBookmark(): Promise<string> { return Promise.resolve('test-only-stable-bookmark'); }"]])},schema];
 const witness=[
  {type:'ESModule',path:'services/v2-retirement-witness/src/index.js',contents:await module('../services/v2-retirement-witness/src/index.ts',[["'./witness'","'./witness.js'"],["'./quarantine'","'./quarantine.js'"]])},
  {type:'ESModule',path:'services/v2-retirement-witness/src/quarantine.js',contents:await module('../services/v2-retirement-witness/src/quarantine.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/v2-retirement-witness/src/witness.js',contents:await module('../services/v2-retirement-witness/src/witness.ts',[["'../../ledger-v2/src/migration-signer'","'../../ledger-v2/src/migration-signer.js'"],["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/ledger-v2/src/migration-signer.js',contents:await module('../services/ledger-v2/src/migration-signer.ts',[["'./reconcile-source'","'./reconcile-source.js'"],["'../../shared/v2-migration-rpc'","'../../shared/v2-migration-rpc.js'"]])},
  {type:'ESModule',path:'services/ledger-v2/src/reconcile-source.js',contents:await module('../services/ledger-v2/src/reconcile-source.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/shared/v2-migration-rpc.js',contents:await module('../services/shared/v2-migration-rpc.ts')},schema];
 const control=[{type:'ESModule',path:'services/v2-control/src/index.js',contents:await module('../services/v2-control/src/index.ts',[["'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'"]])},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await module('../services/shared/v2-operations-control.ts')}];
 const exportModule=[{type:'ESModule',path:'services/retired-history-export/src/index.js',contents:await module('../services/retired-history-export/src/index.ts')}];
 const seedModule=[{type:'ESModule',path:'services/v2-quarantine-seed/src/index.js',contents:await module('../services/v2-quarantine-seed/src/index.ts',[["'./seed'","'./seed.js'"],["'./multi-seed'","'./multi-seed.js'"]])},{type:'ESModule',path:'services/v2-quarantine-seed/src/seed.js',contents:await module('../services/v2-quarantine-seed/src/seed.ts')},{type:'ESModule',path:'services/v2-quarantine-seed/src/multi-seed.js',contents:await module('../services/v2-quarantine-seed/src/multi-seed.ts')}];
 seedModule[0].contents=seedModule[0].contents.replace('export class QuarantineSeedReader extends WorkerEntrypoint {\n    current() { return seed(this.env).current(); }',"export class QuarantineSeedReader extends WorkerEntrypoint {\n    counts(x){const n=globalThis.__seedReads||0;if(x.reset)globalThis.__seedReads=0;return n;}\n    current() { globalThis.__seedReads=(globalThis.__seedReads||0)+1;return seed(this.env).current(); }");
 const controlFenceModule=[{type:'ESModule',path:'services/v2-control-retirement-fence/src/index.js',contents:await module('../services/v2-control-retirement-fence/src/index.ts',[["'./fence'","'./fence.js'"]])},{type:'ESModule',path:'services/v2-control-retirement-fence/src/fence.js',contents:await module('../services/v2-control-retirement-fence/src/fence.ts')}];
 const historyObserverModule=[{type:'ESModule',path:'services/v2-history-retirement-observer/src/index.js',contents:await module('../services/v2-history-retirement-observer/src/index.ts',[["'./observer'","'./observer.js'"]])},{type:'ESModule',path:'services/v2-history-retirement-observer/src/observer.js',contents:await module('../services/v2-history-retirement-observer/src/observer.ts')}];
 const closureModule=[{type:'ESModule',path:'services/v2-journal-closure/src/index.js',contents:await module('../services/v2-journal-closure/src/index.ts',[["'./closure'","'./closure.js'"]])},{type:'ESModule',path:'services/v2-journal-closure/src/closure.js',contents:await module('../services/v2-journal-closure/src/closure.ts')}];
 const seedClosureModule=[{type:'ESModule',path:'services/v2-seed-closure/src/index.js',contents:await module('../services/v2-seed-closure/src/index.ts',[["'./closure'","'./closure.js'"]])},{type:'ESModule',path:'services/v2-seed-closure/src/closure.js',contents:await module('../services/v2-seed-closure/src/closure.ts')}];
 const fullReplayModule=[{type:'ESModule',path:'services/retired-full-replay/src/index.js',contents:await module('../services/retired-full-replay/src/index.ts',[["'./replay'","'./replay.js'"]])},{type:'ESModule',path:'services/retired-full-replay/src/replay.js',contents:await module('../services/retired-full-replay/src/replay.ts',[["'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'"]])},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:await module('../services/shared/scheduler-history-target.ts',[["'./scheduler-history-v2'","'./scheduler-history-v2.js'"],["'./scheduler-history-receipt'","'./scheduler-history-receipt.js'"]])},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await module('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await module('../services/shared/scheduler-history-receipt.ts')}];
 const rootModule=[{type:'ESModule',path:'services/v2-retired-successor-history/src/index.js',contents:await module('../services/v2-retired-successor-history/src/index.ts',[["'./root'","'./root.js'"]])},{type:'ESModule',path:'services/v2-retired-successor-history/src/root.js',contents:await module('../services/v2-retired-successor-history/src/root.ts')}];
 const choiceModule=[{type:'ESModule',path:'services/v2-successor-choice/src/index.js',contents:await module('../services/v2-successor-choice/src/index.ts',[["'./choice'","'./choice.js'"],["'./retired'","'./retired.js'"]])},{type:'ESModule',path:'services/v2-successor-choice/src/choice.js',contents:await module('../services/v2-successor-choice/src/choice.ts')},{type:'ESModule',path:'services/v2-successor-choice/src/retired.js',contents:await module('../services/v2-successor-choice/src/retired.ts')}];
 controlFenceModule[0].contents=controlFenceModule[0].contents.replace('export class OperationsRetirementProof extends WorkerEntrypoint {','export class OperationsRetirementProof extends WorkerEntrypoint { counts(x){const n=globalThis.__opProofReads||0;if(x.reset)globalThis.__opProofReads=0;return n;}').replace('observe(input) { return fence(this.env).observeBound','observe(input) { globalThis.__opProofReads=(globalThis.__opProofReads||0)+1;return fence(this.env).observeBound');
 seedClosureModule[0].contents=seedClosureModule[0].contents.replace('export class SeedClosureEvidence extends WorkerEntrypoint {','export class SeedClosureEvidence extends WorkerEntrypoint { counts(x){const n=globalThis.__seedClosureReads||0;if(x.reset)globalThis.__seedClosureReads=0;return n;}').replace('observeContext(x) { return closure(this.env).observeContext','observeContext(x) { globalThis.__seedClosureReads=(globalThis.__seedClosureReads||0)+1;return closure(this.env).observeContext');
 choiceModule[0].contents=choiceModule[0].contents.replace('export class RetiredCheckpointArchiveProof extends WorkerEntrypoint {','export class RetiredCheckpointArchiveProof extends WorkerEntrypoint { counts(x){const n=globalThis.__retiredProofReads||0;if(x.reset)globalThis.__retiredProofReads=0;return n;}').replace('observe(x) { const e = this.env;','observe(x) { globalThis.__retiredProofReads=(globalThis.__retiredProofReads||0)+1;const e = this.env;');
 const genesisModule=[{type:'ESModule',path:'services/retired-history-genesis/src/index.js',contents:await module('../services/retired-history-genesis/src/index.ts')}];
 const authorityModule=[{type:'ESModule',path:'services/v2-history-authority/src/index.js',contents:await module('../services/v2-history-authority/src/index.ts',[["'../../shared/v2-history-authority'","'../../shared/v2-history-authority.js'"],["'../../shared/v2-authority-config'","'../../shared/v2-authority-config.js'"]])},{type:'ESModule',path:'services/shared/v2-history-authority.js',contents:await module('../services/shared/v2-history-authority.ts',[["'./scheduler-history-receipt'","'./scheduler-history-receipt.js'"],["'./scheduler-history-v2'","'./scheduler-history-v2.js'"],["'./scheduler-history-v2'","'./scheduler-history-v2.js'"]])},{type:'ESModule',path:'services/shared/v2-authority-config.js',contents:await module('../services/shared/v2-authority-config.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await module('../services/shared/scheduler-history-receipt.ts')},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await module('../services/shared/scheduler-history-v2.ts')}];
 authorityModule[0].contents=authorityModule[0].contents.replace("export class V2HistoryReader extends WorkerEntrypoint {\n    current() { return this.env.AUTHORITY.getByName('authority').current(); }", "export class V2HistoryReader extends WorkerEntrypoint {\n    counts(x){const n=globalThis.__historyReads||0;if(x.reset)globalThis.__historyReads=0;return n;}\n    current() {globalThis.__historyReads=(globalThis.__historyReads||0)+1;return this.env.AUTHORITY.getByName('authority').current();}");
 const verifierModule=[{type:'ESModule',path:'services/retired-checkpoint-verifier/src/index.js',contents:await module('../services/retired-checkpoint-verifier/src/index.ts',[["'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'"]])},{type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:await module('../services/shared/scheduler-history-target.ts',[["'./scheduler-history-v2'","'./scheduler-history-v2.js'"],["'./scheduler-history-receipt'","'./scheduler-history-receipt.js'"]])},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await module('../services/shared/scheduler-history-v2.ts')},{type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await module('../services/shared/scheduler-history-receipt.ts')}];
 const scheduler=[
  {type:'ESModule',path:'services/rotation-v2/src/index.js',contents:await module('../services/rotation-v2/src/index.ts',[["'../../rotation/src/index'","'../../rotation/src/index.js'"],["'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'"],["'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'"],["'../../shared/v2-replay-receipt'","'../../shared/v2-replay-receipt.js'"],["'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'"],["'../../shared/scheduler-index-proof'","'../../shared/scheduler-index-proof.js'"]])},
  {type:'ESModule',path:'services/rotation/src/index.js',contents:await module('../services/rotation/src/index.ts')},
  {type:'ESModule',path:'services/shared/scheduler-index-proof.js',contents:await module('../services/shared/scheduler-index-proof.ts')},
  {type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await module('../services/shared/scheduler-history-v2.ts')},
  {type:'ESModule',path:'services/shared/scheduler-history-receipt.js',contents:await module('../services/shared/scheduler-history-receipt.ts')},
  {type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:await module('../services/shared/v2-replay-receipt.ts',[["'./scheduler-history-v2'","'./scheduler-history-v2.js'"]])},
  {type:'ESModule',path:'services/shared/scheduler-history-target.js',contents:await module('../services/shared/scheduler-history-target.ts',[["'./scheduler-history-v2'","'./scheduler-history-v2.js'"],["'./scheduler-history-receipt'","'./scheduler-history-receipt.js'"]])}
 ];
 witness[0].contents=witness[0].contents.replace('export class QuarantineReader extends WorkerEntrypoint {','export class QuarantineReader extends WorkerEntrypoint { counts(x){const n=globalThis.__quarantineReads||0;if(x.reset)globalThis.__quarantineReads=0;return n;}').replace('    read(input) {\n        if (this.env.QUARANTINE_READ_ENABLED','    read(input) {\n        globalThis.__quarantineReads=(globalThis.__quarantineReads||0)+1;\n        if (this.env.QUARANTINE_READ_ENABLED');
 exportModule[0].contents=exportModule[0].contents.replace('export class RetiredHistoryExport extends WorkerEntrypoint {','export class RetiredHistoryExport extends WorkerEntrypoint { counts(x){const n=globalThis.__exportCounts||{start:0,next:0};if(x.reset)globalThis.__exportCounts={start:0,next:0};return n;}').replace('    readStart(x) { return this.safe', '    readStart(x) { (globalThis.__exportCounts??={start:0,next:0}).start++;return this.safe').replace('    readNext(x) { return this.safe', '    readNext(x) { (globalThis.__exportCounts??={start:0,next:0}).next++;return this.safe');
 const oldScheduler=[...scheduler];oldScheduler[0]={...scheduler[0],contents:await module('./fixtures/rotation-v2-before-retired-import.ts',[["'../../rotation/src/index'","'../../rotation/src/index.js'"],["'../../shared/scheduler-history-receipt'","'../../shared/scheduler-history-receipt.js'"],["'../../shared/scheduler-history-v2'","'../../shared/scheduler-history-v2.js'"],["'../../shared/v2-replay-receipt'","'../../shared/v2-replay-receipt.js'"],["'../../shared/scheduler-history-target'","'../../shared/scheduler-history-target.js'"],["'../../shared/scheduler-index-proof'","'../../shared/scheduler-index-proof.js'"]])};
 oldScheduler[0].contents+='\nexport class SchedulerV2RetiredImport extends WorkerEntrypoint {}\nexport class SchedulerV2RetiredProjection extends WorkerEntrypoint {}\nexport class SchedulerV2RetiredSeal extends WorkerEntrypoint {}\nexport class SchedulerV2RetiredSealObservation extends WorkerEntrypoint {}';
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const historyAnchor=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),historyReceipt=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const historyKey=Buffer.alloc(32,65).toString('base64'),historyAnchorPublic=Buffer.from(await crypto.subtle.exportKey('spki',historyAnchor.publicKey)).toString('base64'),historyReceiptPublic=Buffer.from(await crypto.subtle.exportKey('spki',historyReceipt.publicKey)).toString('base64');
 const historySource='sha256:'+'9'.repeat(64),historyTarget='sha256:'+'a'.repeat(64),historyId='test-history',historyKeyId='history-key';
 const macKey=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const mac=async x=>'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',macKey,new TextEncoder().encode(JSON.stringify(x)))).toString('hex');
 const sign=async(k,x)=>'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.privateKey,new TextEncoder().encode(JSON.stringify(x)))).toString('hex');
 const historyKeyCommit=await mac(['cygnus.scheduler-migration.history-key-commitment.v1',historySource,historyTarget,historyId,historyKeyId]);
 const anchorFields=['cygnus.scheduler-migration.high-water-anchor.v2','anchor','anchor-key',historySource,historyTarget,historyId,1,historyKeyId,historyKeyCommit,1,'ops-bookmark','scheduler-bookmark','admission','sha256:'+'7'.repeat(64)],anchorSig=await sign(historyAnchor,anchorFields),historyAnchorEvidence=JSON.stringify([...anchorFields,anchorSig]);
 const receiptFields=['cygnus.scheduler-migration.completion-receipt.v1','anchor',historySource,historyTarget,historyId,1,historyKeyId,1,'hmac-sha256:v2:'+'d'.repeat(64),anchorSig,'receipt-key'],historyReceiptEvidence=JSON.stringify([...receiptFields,await sign(historyReceipt,receiptFields)]);
 const checkpointKeys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const checkpointPrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',checkpointKeys.privateKey)).toString('base64'),checkpointPublic=Buffer.from(await crypto.subtle.exportKey('spki',checkpointKeys.publicKey)).toString('base64');
 const keyConfig={QUARANTINE_PUBLIC_KEY:Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64'),QUARANTINE_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64'),QUARANTINE_COMMIT_KEY:Buffer.alloc(32,31).toString('base64'),QUARANTINE_ENCRYPTION_KEY:Buffer.alloc(32,32).toString('base64'),QUARANTINE_CAPTURE_ENABLED:'true',QUARANTINE_READ_ENABLED:'true'};
 const dir=await mkdtemp(join(tmpdir(),'cygnus-quarantine-real-'));let mf;
 let schedulerObjectId='',historyObjectId='';
 const targetObj=n=>({worker:'worker-'+n,className:'Class'+n,objectId:n.repeat(64),versionId:'11111111-1111-4111-8111-111111111111'});
 const successorTargets=()=>({accountId:'1'.repeat(32),scheduler:targetObj('1'),operations:targetObj('2'),history:{...targetObj('3'),objectId:historyObjectId},vault:targetObj('4')});
 const optionsFor=(namespace,old=false,retirementEnabled=true,terminalHead=null)=>convertV4MiniflareOptions({unsafeInspectDurableObjects:true,durableObjectsPersist:join(dir,'do'),r2Persist:join(dir,'r2'),workers:[
  {name:'source-real',compatibilityDate:'2026-11-30',modules:ops,durableObjects:{OPERATIONS:{className:'OperationsState',useSQLite:true,uniqueKey:'quarantine-test'}},r2Buckets:{OPERATIONS_ARCHIVE:'source-archive'}},
  {name:'witness-real',compatibilityDate:'2026-11-30',modules:witness,r2Buckets:{WITNESS_JOURNAL:'quarantine'},bindings:{...keyConfig,QUARANTINE_SOURCE_NAMESPACE:namespace},serviceBindings:{SOURCE:{name:'source-real',entrypoint:'OperationsRetiredMigration'}}},
  {name:'export-real',compatibilityDate:'2026-11-30',modules:exportModule,r2Buckets:{EXPORT_ARCHIVE:'retired-export'},bindings:{EXPORT_ENABLED:'true',SOURCE_NAMESPACE:namespace,EXPORT_KEY:Buffer.alloc(32,61).toString('base64'),EXPORT_ENCRYPTION_KEY:Buffer.alloc(32,62).toString('base64')},serviceBindings:{SOURCE:{name:'source-real',entrypoint:'OperationsRetiredMigration'},QUARANTINE:{name:'witness-real',entrypoint:'QuarantineExportProof'}}},
  {name:'history-real',compatibilityDate:'2026-11-30',modules:authorityModule,durableObjects:{AUTHORITY:{className:'AuthorityState',useSQLite:true}},r2Buckets:{HISTORY_ARCHIVE:'history-archive'},bindings:{SOURCE_NAMESPACE:historySource,TARGET_NAMESPACE:historyTarget,MIGRATION_ID:historyId,SOURCE_EPOCH:'1',HISTORY_KEY_ID:historyKeyId,HISTORY_KEY:historyKey,ANCHOR_ID:'anchor',ANCHOR_KEY_ID:'anchor-key',ANCHOR_PUBLIC_KEY:historyAnchorPublic,RECEIPT_KEY_ID:'receipt-key',RECEIPT_PUBLIC_KEY:historyReceiptPublic,RETIREMENT_ENABLED:retirementEnabled?'true':'false'},serviceBindings:{RETIREMENT_GATE:{name:'control-real',entrypoint:'V2MigrationGate'}}},
  {name:'seed-real',compatibilityDate:'2026-11-30',modules:seedModule,r2Buckets:{JOURNAL:'quarantine-seed-journal'},bindings:{ENABLED:useSeed?'true':'false',CONTROL_ID:'control',TARGET_NAMESPACE:historyTarget,SOURCE_NAMESPACE:namespace,RETIREMENT_ID:'33333333-3333-4333-8333-333333333333',ANCHOR_ID:'quarantine-seed',SEED_KEY:Buffer.alloc(32,69).toString('base64')},serviceBindings:{WITNESS:{name:'witness-real',entrypoint:'QuarantineReader'}}},
  {name:'control-real',compatibilityDate:'2026-11-30',modules:control,durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-journal'},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:'sha256:'+'a'.repeat(64),HISTORY_KEY:Buffer.alloc(32,41).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,42).toString('base64'),QUARANTINE_IMPORT_ENABLED:'true',QUARANTINE_SEED_ENABLED:useSeed?'true':'false',QUARANTINE_SEED_RETIREMENT_ID:'33333333-3333-4333-8333-333333333333',QUARANTINE_SOURCE_NAMESPACE:namespace,RETIRED_CHECKPOINT_ENABLED:'true',RETIRED_CHECKPOINT_SCHEDULER_ID:schedulerObjectId,RETIRED_CHECKPOINT_PUBLIC_KEY:checkpointPublic},serviceBindings:{HISTORY:useSeed?{name:'seed-real',entrypoint:'QuarantineSeedReader'}:{name:'history-real',entrypoint:'V2HistoryReader'},QUARANTINE_WITNESS:{name:'witness-real',entrypoint:'QuarantineReader'},RETIRED_CHECKPOINT_EXPORT:{name:'export-real',entrypoint:'RetiredHistoryExport'},RETIRED_CHECKPOINT_SEAL:{name:'scheduler-real',entrypoint:'SchedulerV2RetiredSealObservation'}}},
  {name:'control-fence',compatibilityDate:'2026-11-30',modules:controlFenceModule,r2Buckets:{CONTROL_JOURNAL:'control-journal'},bindings:{ENABLED:terminalHead?'true':'false',CONTROL_ID:'control',TARGET_NAMESPACE:historyTarget,PREDECESSOR_SEQ:String(terminalHead?.seq??1),PREDECESSOR_HEAD:terminalHead?.head??('hmac-sha256:v2:'+'0'.repeat(64)),FENCE_ID:'test-fence',CONTROL_KEY:Buffer.alloc(32,41).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,42).toString('base64'),FENCE_KEY:Buffer.alloc(32,67).toString('base64')}},
  {name:'history-observer',compatibilityDate:'2026-11-30',modules:historyObserverModule,r2Buckets:{HISTORY_ARCHIVE:'history-archive'},bindings:{ENABLED:terminalHead?'true':'false',SOURCE_NAMESPACE:historySource,TARGET_NAMESPACE:historyTarget,MIGRATION_ID:historyId,SEQUENCE:'1',HISTORY_KEY:historyKey}},
  {name:'journal-closure',compatibilityDate:'2026-11-30',modules:closureModule,r2Buckets:{JOURNAL:'combined-closure'},bindings:{ENABLED:terminalHead?'true':'false',CONTROL_ID:'control',TARGET_NAMESPACE:historyTarget,FENCE_ID:'test-fence',HISTORY_MIGRATION_ID:historyId,CLOSURE_KEY:Buffer.alloc(32,68).toString('base64')},serviceBindings:{OPERATIONS:{name:'control-fence',entrypoint:'OperationsRetirementProof'},HISTORY:{name:'history-observer',entrypoint:'HistoryRetirementProof'}}},
  {name:'retired-proof',compatibilityDate:'2026-11-30',modules:choiceModule,r2Buckets:{GENESIS_ARCHIVE:'retired-genesis-journal',CONTROL_JOURNAL:'control-journal'},bindings:{ENABLED:terminalHead?'true':'false',SOURCE_NAMESPACE:historyTarget,SOURCE_CONTROL_ID:'control',RETIRED_SCHEDULER_ID:schedulerObjectId,CHOICE_KEY:Buffer.alloc(32,72).toString('base64'),GENESIS_KEY:Buffer.alloc(32,66).toString('base64'),CONTROL_KEY:Buffer.alloc(32,41).toString('base64'),CHECKPOINT_PUBLIC_KEY:checkpointPublic}},
  {name:'seed-closure',compatibilityDate:'2026-11-30',modules:seedClosureModule,r2Buckets:{JOURNAL:'seed-closure-journal'},bindings:{ENABLED:terminalHead?'true':'false',TARGET_NAMESPACE:historyTarget,CONTROL_ID:'control',FENCE_ID:'test-fence',CLOSURE_KEY:Buffer.alloc(32,71).toString('base64')},serviceBindings:{OPERATIONS:{name:'control-fence',entrypoint:'OperationsRetirementProof'},SEED:{name:'seed-real',entrypoint:'QuarantineSeedReader'},RETIRED:{name:'retired-proof',entrypoint:'RetiredCheckpointArchiveProof'}}},
  ...[false,true].map(other=>({name:other?'choice-other':'choice-real',compatibilityDate:'2026-11-30',modules:choiceModule,r2Buckets:{JOURNAL:'successor-choice-journal'},bindings:{ENABLED:terminalHead?'true':'false',SOURCE_NAMESPACE:historyTarget,SOURCE_CONTROL_ID:'control',SOURCE_GENERATION:'1',CLOSURE_FENCE_ID:'test-fence',CLOSURE_SCOPE:'control-slot-and-quarantine-seed',RETIRED_SCHEDULER_ID:schedulerObjectId,TARGET_IDENTITIES:JSON.stringify(other?{...successorTargets(),vault:targetObj('5')}:successorTargets()),CHOICE_KEY:Buffer.alloc(32,72).toString('base64')},serviceBindings:{CLOSURE:{name:'seed-closure',entrypoint:'SeedClosureEvidence'},RETIRED:{name:'retired-proof',entrypoint:'RetiredCheckpointArchiveProof'}}})),
  {name:'full-replay',compatibilityDate:'2026-11-30',modules:fullReplayModule,r2Buckets:{TARGET_JOURNAL:'scheduler-import-journal',PROGRESS:'full-replay-progress'},bindings:{ENABLED:terminalHead?'true':'false',TARGET_NAMESPACE:historyTarget,SOURCE_NAMESPACE:namespace,OBJECT_ID:schedulerObjectId,EXPORT_ID:'22222222-2222-4222-8222-222222222222',IMPORT_KEY:Buffer.alloc(32,63).toString('base64'),REPLAY_KEY:Buffer.alloc(32,74).toString('base64'),ENCRYPTION_KEY:Buffer.alloc(32,75).toString('base64')},serviceBindings:{SOURCE:{name:'export-real',entrypoint:'RetiredHistoryExport'},CHOICE:{name:'choice-real',entrypoint:'SuccessorChoiceReader'}}},
  {name:'successor-history',compatibilityDate:'2026-11-30',modules:rootModule,durableObjects:{HISTORY:{className:'RetiredSuccessorHistory',useSQLite:true}},r2Buckets:{JOURNAL:'successor-root-journal'},bindings:{ENABLED:terminalHead?'true':'false',SOURCE_NAMESPACE:historyTarget,SOURCE_CONTROL_ID:'control',SOURCE_GENERATION:'1',ACCOUNT_ID:'1'.repeat(32),HISTORY_TARGET:JSON.stringify(successorTargets().history),ROOT_KEY:Buffer.alloc(32,73).toString('base64')},serviceBindings:{REPLAY:{name:'full-replay',entrypoint:'RetiredFullReplayObservation'}}},
  {name:'scheduler-real',compatibilityDate:'2026-11-30',modules:old?oldScheduler:scheduler,durableObjects:{SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true}},r2Buckets:{RETIRED_IMPORT_JOURNAL:'scheduler-import-journal'},bindings:{RETIRED_IMPORT_ENABLED:'true',RETIRED_TARGET_OBJECT_ID:schedulerObjectId,RETIRED_SOURCE_NAMESPACE:namespace,RETIRED_CONTROL_TARGET:'sha256:'+'a'.repeat(64),RETIRED_IMPORT_KEY:Buffer.alloc(32,63).toString('base64'),RETIRED_CHECKPOINT_ENABLED:'true',RETIRED_CHECKPOINT_PUBLIC_KEY:checkpointPublic},serviceBindings:{RETIRED_EXPORT:{name:'export-real',entrypoint:'RetiredHistoryExport'},RETIRED_GATE:{name:'control-real',entrypoint:'V2QuarantineImport'},RETIRED_CHECKPOINT_PREPARED:{name:'control-real',entrypoint:'V2RetiredCheckpointPrepared'}}},
  {name:'checkpoint-verifier',compatibilityDate:'2026-11-30',modules:verifierModule,durableObjects:{VERIFIER:{className:'Verifier',useSQLite:true}},r2Buckets:{JOURNAL:'checkpoint-journal'},bindings:{ENABLED:'true',TARGET_OBJECT_ID:schedulerObjectId,SOURCE_NAMESPACE:namespace,CONTROL_TARGET:'sha256:'+'a'.repeat(64),JOURNAL_KEY:Buffer.alloc(32,64).toString('base64'),PRIVATE_KEY:checkpointPrivate,PUBLIC_KEY:checkpointPublic},serviceBindings:{SOURCE:{name:'export-real',entrypoint:'RetiredHistoryExport'},TARGET:{name:'scheduler-real',entrypoint:'SchedulerV2RetiredProjection'},GATE:{name:'control-real',entrypoint:'V2RetiredCheckpointContext'}}},
  {name:'retired-genesis',compatibilityDate:'2026-11-30',modules:genesisModule,durableObjects:{GENESIS:{className:'RetiredHistoryGenesis',useSQLite:true}},r2Buckets:{JOURNAL:'retired-genesis-journal'},bindings:{ENABLED:'true',TARGET_OBJECT_ID:schedulerObjectId,TARGET_NAMESPACE:'sha256:'+'a'.repeat(64),GENESIS_KEY:Buffer.alloc(32,66).toString('base64'),CHECKPOINT_PUBLIC_KEY:checkpointPublic},serviceBindings:{CONTROL:{name:'control-real',entrypoint:'V2RetiredCheckpointFinal'},TARGET:{name:'scheduler-real',entrypoint:'SchedulerV2RetiredSealObservation'},SOURCE:{name:'export-real',entrypoint:'RetiredHistoryExport'}}},
  {name:'client-control',compatibilityDate:'2026-11-30',modules:true,script:`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,result:await env[x.binding][x.method](x.input)});}catch(e){return Response.json({ok:false,error:String(e)});}}};`,serviceBindings:{ROOT:{name:'successor-history',entrypoint:'RetiredSuccessorHistoryAdmin'},REPORT:{name:'full-replay',entrypoint:'RetiredFullReplayObservation'},REPLAY:{name:'full-replay',entrypoint:'RetiredFullReplayEvidence'},SEED:{name:'seed-real',entrypoint:'QuarantineSeedAdmin'},SEEDREAD:{name:'seed-real',entrypoint:'QuarantineSeedReader'},BOOT:{name:'control-real',entrypoint:'V2OperationsBootstrap'},GATE:{name:'control-real',entrypoint:'V2MigrationGate'},IMPORT:{name:'control-real',entrypoint:'V2QuarantineImport'},RESTORE:{name:'control-real',entrypoint:'V2OperationsRestore'},READER:{name:'witness-real',entrypoint:'QuarantineReader'},EXPORT:{name:'export-real',entrypoint:'RetiredHistoryExport'},SCHEDULER:{name:'scheduler-real',entrypoint:'SchedulerV2RetiredImport'},HISTORY:{name:'history-real',entrypoint:'V2HistoryReader'},HISTORYADMIN:{name:'history-real',entrypoint:'V2HistoryAuthorityAdmin'},RETIRE:{name:'history-real',entrypoint:'V2HistoryRetirement'},OPFENCE:{name:'control-fence',entrypoint:'OperationsRetirementFence'},OPPROOF:{name:'control-fence',entrypoint:'OperationsRetirementProof'},RETIREDPROOF:{name:'retired-proof',entrypoint:'RetiredCheckpointArchiveProof'},CLOSURE:{name:'journal-closure',entrypoint:'JournalClosureEvidence'},SEEDCLOSURE:{name:'seed-closure',entrypoint:'SeedClosureEvidence'},CHOICE:{name:'choice-real',entrypoint:'SuccessorChoiceAdmin'},CHOICE2:{name:'choice-other',entrypoint:'SuccessorChoiceAdmin'},VERIFY:{name:'checkpoint-verifier',entrypoint:'RetiredCheckpointVerifier'},CHECKPOINT:{name:'control-real',entrypoint:'V2RetiredCheckpointAdmin'},SEAL:{name:'scheduler-real',entrypoint:'SchedulerV2RetiredSeal'},SEALED:{name:'scheduler-real',entrypoint:'SchedulerV2RetiredSealObservation'},GENESIS:{name:'retired-genesis',entrypoint:'RetiredHistoryGenesisAdmin'}}},
  {name:'client-real',compatibilityDate:'2026-11-30',modules:true,script:`export default {async fetch(req,env){try{return Response.json({ok:true,result:await env.WITNESS.capture(await req.json())})}catch(e){return Response.json({ok:false,error:String(e)})}}}`,serviceBindings:{WITNESS:{name:'witness-real',entrypoint:'QuarantineWitness'}}}
 ]});
 try {
  mf=new Miniflare(optionsFor('sha256:'+'0'.repeat(64)));
  let ns=await mf.getDurableObjectNamespace('OPERATIONS','source-real');const id=ns.idFromName('control').toString(),namespace=objectIdentity('operations',id);
  schedulerObjectId=(await mf.getDurableObjectNamespace('SCHEDULER_V2','scheduler-real')).idFromName('rotation-scheduler').toString();
  historyObjectId=(await mf.getDurableObjectNamespace('HISTORY','successor-history')).idFromName('authority').toString();
  await mf.setOptions(optionsFor(namespace));ns=await mf.getDurableObjectNamespace('OPERATIONS','source-real');const state=ns.get(ns.idFromName('control'));
  const ids=['legacy-00','\uFEFFleading-id','bad space','z','z\0tail','é','e\u0301','\uE000','🧪','x'.repeat(256),'alpha\tbeta','案','legacy-12'].sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b)));
  const consumers=[{role:'reader',subject:'consumer'}],job=(id,state)=>({id,path:'access/test',state,job:JSON.stringify({jobId:id,path:'access/test',state,accountId:'account',serviceTokenId:'token',...(id==='job3'?{consumers}:{})})});
  const schedule={path:'access/test',config:JSON.stringify({path:'access/test'}),next_due:42},pendingSchedule={path:schedule.path,config:schedule.config};
  const adoption={path:schedule.path,version:1,job_id:'job3',deadline:123,consumers:JSON.stringify(consumers),acknowledgements:'[]'};
  const snaps=emptyHistory?[]:[JSON.stringify({schedules:[],pendingSchedules:[],jobs:[job('job1','complete'),job('job2','needs_recovery')],adoption:[]}),JSON.stringify({schedules:[schedule],pendingSchedules:[pendingSchedule],jobs:[job('job1','superseded'),job('job3','complete')],adoption:[adoption]})];
  for(let i=0;i<snaps.length;i++)await state.recordSchedulerHistory({revision:i+1,snapshot:snaps[i]});
  for(const admissionId of ids)await state.begin({id:admissionId,kind:admissionId==='\uFEFFleading-id'?'\uFEFFold-writer':'old-writer'});
  await state.pause();const retirementId='33333333-3333-4333-8333-333333333333';
  const retired=await state.retire({id:retirementId,expectedAdmissionIds:ids,reason:'migration',operator:'operator',requestId:'request',confirm:true});
  const retried=await state.retire({id:retirementId,expectedAdmissionIds:[...ids].reverse(),reason:'migration',operator:'operator',requestId:'request',confirm:true});
  assert.equal(retried.id,retired.id);assert.equal(retried.epoch,retired.epoch);assert.equal(retried.preserved,retired.preserved);
  // Miniflare PITR is unsupported; this fixture replaces only currentBookmark with a constant.
  assert.equal(await state.currentBookmark(),'test-only-stable-bookmark');
  const client=await mf.getWorker('client-real'),call=async()=>await(await client.fetch('http://local/',{method:'POST',body:JSON.stringify({retirementId})})).json();
  const result=await call();assert.equal(result.ok,true,result.error);assert.deepEqual(result.result.unresolvedAdmissions.map(x=>x.id),ids);assert.equal(result.result.importAuthorized,false);
  assert.deepEqual(await call(),result);const archive=await mf.getR2Bucket('WITNESS_JOURNAL','witness-real');assert.ok(await archive.get('v1-quarantine-provisional/'+retirementId+'.json'));
  const otherRetirement='44444444-4444-4444-8444-444444444444';
  if(useSeed){
   // Simulate an out-of-band rollback of the same retired source, and capture
   // a second fully authenticated retirement before restoring the first one.
   // This is synthetic local SQLite manipulation, not Cloudflare PITR.
   const st=await mf.unsafeGetDurableObjectStorage('source-real','OperationsState',{name:'control'}),original=[...(await st.exec('SELECT id,epoch,reason,operator,request_id,created_at,state,evidence FROM retirement'))][0],rows=[...(await st.exec('SELECT id,epoch,kind FROM retirement_admissions'))];
   await st.exec('DELETE FROM retirement_admissions');await st.exec('DELETE FROM retirement');await st.exec('UPDATE control SET epoch=? WHERE id=1',retired.epoch-1);
   await state.retire({id:otherRetirement,expectedAdmissionIds:ids,reason:'migration',operator:'operator',requestId:'other',confirm:true});
   const other=await(await client.fetch('http://local/',{method:'POST',body:JSON.stringify({retirementId:otherRetirement})})).json();assert.equal(other.ok,true,other.error);assert.equal(other.result.unresolvedAdmissions.length,13);assert.ok(await archive.get('v1-quarantine-provisional/'+otherRetirement+'.json'));
   await st.exec('DELETE FROM retirement_admissions');await st.exec('DELETE FROM retirement');await st.exec('UPDATE control SET epoch=? WHERE id=1',retired.epoch);
   await st.exec('INSERT INTO retirement (id,epoch,reason,operator,request_id,created_at,state,evidence) VALUES (?,?,?,?,?,?,?,?)',original.id,original.epoch,original.reason,original.operator,original.request_id,original.created_at,original.state,original.evidence);
   for(const row of rows)await st.exec('INSERT INTO retirement_admissions (id,epoch,kind) VALUES (?,?,?)',row.id,row.epoch,row.kind);
  }
  const rpc=async(binding,method,input)=>await(await (await mf.getWorker('client-control')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json();
  const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};
  const authority=useSeed?await rpc('SEED','initialize',{}):await rpc('HISTORYADMIN','bootstrap',{anchor:historyAnchorEvidence,receipt:historyReceiptEvidence});assert.equal(authority.ok,true,authority.error);
  assert.equal((await rpc('BOOT','bootstrap',{})).ok,true);if(useSeed){const initial=await rpc('RESTORE','status',{});assert.equal(initial.result.maintenanceOnly,true);assert.equal(initial.result.quiescenceVerified,false);}
  assert.equal((await rpc('GATE','acquire',lease)).ok,true);assert.equal((await rpc('GATE','bindEvidence',lease)).ok,true);
  if(useSeed){const alternate=await rpc('READER','read',{retirementId:otherRetirement});assert.equal(alternate.ok,true,alternate.error);assert.equal(alternate.result.retirementId,otherRetirement);assert.equal((await rpc('IMPORT','import',{lease,retirementId:otherRetirement,offset:0})).ok,false);}
  assert.equal((await rpc('READER','capture',{retirementId})).ok,false);
  const exportId='22222222-2222-4222-8222-222222222222';
  assert.equal((await rpc('EXPORT','begin',{exportId,retirementId})).ok,true);
  for(let i=1;i<=snaps.length;i++)assert.equal((await rpc('EXPORT','copy',{exportId,revision:i})).ok,true);
  let start=await rpc('EXPORT','verifyStart',{exportId});assert.equal(start.ok,true,start.error);
  for(let i=1;i<=snaps.length;i++){start=await rpc('EXPORT','verifyNext',{exportId,cursor:start.result.cursor});assert.equal(start.ok,true,start.error);}
  assert.equal((await rpc('EXPORT','seal',{exportId,cursor:start.result.cursor})).ok,true);
  const read=await rpc('EXPORT','readStart',{exportId});assert.equal(read.ok,true,read.error);
  assert.equal(read.result.sourceNamespace,namespace);assert.equal(read.result.retirementId,retirementId);
  const bound={lease,retirementId,sourceNamespace:read.result.sourceNamespace,targetNamespace:'sha256:'+'a'.repeat(64),commitment:read.result.quarantineCommitment,unresolvedAdmissions:read.result.unresolvedAdmissions};
  assert.equal((await rpc('IMPORT','assertImported',bound)).ok,false);
  const first=await rpc('IMPORT','import',{lease,retirementId,offset:0});assert.equal(first.ok,true,first.error);assert.equal(first.result.nextOffset,8);
  assert.equal((await rpc('IMPORT','assertImported',bound)).ok,false);
  const last=await rpc('IMPORT','import',{lease,retirementId,offset:8});assert.equal(last.ok,true,last.error);assert.equal(last.result.complete,true);assert.equal(last.result.activationAuthorized,false);
  const attested=await rpc('IMPORT','assertImported',bound);assert.equal(attested.ok,true,attested.error);assert.deepEqual(attested.result,{matched:true,quiescenceVerified:false,activationAuthorized:false});
  const wrongNs=await mf.getDurableObjectNamespace('SCHEDULER_V2','scheduler-real');
  await assert.rejects(async()=>await wrongNs.get(wrongNs.idFromName('wrong-target')).retiredBegin({exportId,lease}),/target differs/);
  const beforeJournal=await(await mf.getR2Bucket('RETIRED_IMPORT_JOURNAL','scheduler-real')).list();assert.equal(beforeJournal.objects.length,0);
  // A mixed restored target must not create even a genesis claim.
  const pinned=wrongNs.get(wrongNs.idFromName('rotation-scheduler'));await assert.rejects(async()=>await pinned.retiredStatus({lease}));
  const emptyStorage=await mf.unsafeGetDurableObjectStorage('scheduler-real','RotationSchedulerV2',{name:'rotation-scheduler'});
  for(const [dirty,clean] of [
    ["UPDATE history_revision SET revision=1","UPDATE history_revision SET revision=0"],
    ["UPDATE history_revision SET rebased=1","UPDATE history_revision SET rebased=0"],
    ["UPDATE history_revision SET base_revision=1","UPDATE history_revision SET base_revision=0"],
    ["UPDATE v2_scheduler_control SET acknowledged_digest='bad'","UPDATE v2_scheduler_control SET acknowledged_digest=NULL"],
    ["INSERT INTO v2_scheduler_admission VALUES (1,'a','b','c',1,'beginning')","DELETE FROM v2_scheduler_admission"],
    ["INSERT INTO v2_scheduler_dispatch VALUES (1,'a',1,1,'b','c','d')","DELETE FROM v2_scheduler_dispatch"],
    ["CREATE TABLE foreign_restore_marker(x TEXT)","DROP TABLE foreign_restore_marker"]]){
    await emptyStorage.exec(dirty);assert.equal((await rpc('SCHEDULER','begin',{exportId,lease})).ok,false);await emptyStorage.exec(clean);
    assert.equal((await(await mf.getR2Bucket('RETIRED_IMPORT_JOURNAL','scheduler-real')).list()).objects.length,0);
  }
  const imported=await rpc('SCHEDULER','begin',{exportId,lease});assert.equal(imported.ok,true,imported.error);
  if(emptyHistory){assert.equal(imported.result.phase,'no_history');assert.equal(imported.result.capturedSnapshotImported,false);const status=await rpc('SCHEDULER','status',{lease});assert.equal(status.ok,true,status.error);assert.equal(status.result.phase,'no_history');assert.equal(status.result.capturedSnapshotImported,false);assert.equal((await rpc('SCHEDULER','next',{lease})).ok,false);assert.equal((await rpc('SCHEDULER','historicalJob',{lease,jobId:'job1'})).ok,false);return;}

  await mf.setOptions(optionsFor(namespace,true));
  const oldNs=await mf.getDurableObjectNamespace('SCHEDULER_V2','scheduler-real');
  await assert.rejects(async()=>await oldNs.get(oldNs.idFromName('rotation-scheduler')).getSchedule('access/test'),/schema incomplete/);
  await mf.setOptions(optionsFor(namespace));

  for(const binding of ['READER','EXPORT','HISTORY'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
  let progress=await rpc('SCHEDULER','next',{lease});assert.equal(progress.ok,true,progress.error);assert.equal(progress.result.phase,'prepared');
  if(!useSeed){assert.equal((await rpc('READER','counts',{})).result,2);assert.equal((await rpc('HISTORY','counts',{})).result,4);assert.deepEqual((await rpc('EXPORT','counts',{})).result,{start:2,next:1});}
  // Simulate a crash after persisting the pending guard but before its claim.
  assert.equal((await rpc('SCHEDULER','status',{lease})).ok,false);
  const claimBucket=await mf.getR2Bucket('RETIRED_IMPORT_JOURNAL','scheduler-real'),firstKey='retired-scheduler-import/'+schedulerObjectId+'/00000001.json';
  assert.ok(await claimBucket.get(firstKey));await claimBucket.delete(firstKey);
  assert.equal((await rpc('SCHEDULER','commit',{lease})).ok,false);
  assert.equal((await rpc('SCHEDULER','next',{lease})).ok,true);


  for(const binding of ['READER','EXPORT','HISTORY'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
  progress=await rpc('SCHEDULER','commit',{lease});assert.equal(progress.ok,true,progress.error);assert.equal(progress.result.revision,1);
  if(!useSeed){assert.equal((await rpc('READER','counts',{})).result,2);assert.equal((await rpc('HISTORY','counts',{})).result,4);assert.deepEqual((await rpc('EXPORT','counts',{})).result,{start:2,next:0});}

  const schedulerStorage=await mf.unsafeGetDurableObjectStorage('scheduler-real','RotationSchedulerV2',{name:'rotation-scheduler'});
  const savedState=[...(await schedulerStorage.exec('SELECT state FROM v2_retired_import'))][0].state;
  const savedRows=[...(await schedulerStorage.exec('SELECT id,path,state,job,identity FROM v2_retired_jobs ORDER BY id'))].map(x=>({...x}));
  progress=await rpc('SCHEDULER','next',{lease});assert.equal(progress.ok,true,progress.error);assert.equal(progress.result.phase,'prepared');
  progress=await rpc('SCHEDULER','commit',{lease});assert.equal(progress.ok,true,progress.error);assert.equal(progress.result.phase,'complete');
  const statusImport=await rpc('SCHEDULER','status',{lease});assert.equal(statusImport.ok,true,statusImport.error);assert.equal(statusImport.result.jobs,3);assert.equal(statusImport.result.capturedSnapshotImported,true);assert.equal(statusImport.result.activationAuthorized,false);
  const captured={schedules:[...(await schedulerStorage.exec('SELECT path,config,next_due FROM schedules ORDER BY path'))].map(x=>({...x})),pendingSchedules:[...(await schedulerStorage.exec('SELECT path,config FROM pending_schedules ORDER BY path'))].map(x=>({...x})),jobs:[...(await schedulerStorage.exec('SELECT id,path,state,job FROM jobs ORDER BY id'))].map(x=>({...x})),adoption:[...(await schedulerStorage.exec('SELECT path,version,job_id,deadline,consumers,acknowledgements FROM adoption ORDER BY path'))].map(x=>({...x}))};assert.equal(JSON.stringify(captured),snaps[1]);
  await schedulerStorage.exec("UPDATE schedules SET next_due=43");assert.equal((await rpc('SCHEDULER','status',{lease})).ok,false);await schedulerStorage.exec("UPDATE schedules SET next_due=42");
  const oldJob=await rpc('SCHEDULER','historicalJob',{lease,jobId:'job2'});assert.equal(oldJob.ok,true,oldJob.error);assert.equal(oldJob.result.job.state,'needs_recovery');
  const recentJob=await rpc('SCHEDULER','historicalJob',{lease,jobId:'job1'});assert.equal(recentJob.ok,true,recentJob.error);assert.equal(recentJob.result.job.state,'superseded');
  assert.equal((await rpc('SCHEDULER','status',{lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)}})).ok,false);
  const finalState=[...(await schedulerStorage.exec('SELECT state FROM v2_retired_import'))][0].state;
  const finalRows=[...(await schedulerStorage.exec('SELECT id,path,state,job,identity FROM v2_retired_jobs ORDER BY id'))].map(x=>({...x}));
  const journal=await mf.getR2Bucket('RETIRED_IMPORT_JOURNAL','scheduler-real'),schedulerNs=await mf.getDurableObjectNamespace('SCHEDULER_V2','scheduler-real');
  const prefix='retired-scheduler-import/'+schedulerNs.idFromName('rotation-scheduler').toString()+'/';
  const claim=await(await journal.get(prefix+'00000002.json')).text();
  const pending={before:JSON.parse(savedState),after:JSON.parse(finalState),rows:finalRows,claim};
  const rollback=async(p)=>{await schedulerStorage.exec('UPDATE v2_retired_import SET state=?,pending=?',savedState,p===null?null:JSON.stringify(p));await schedulerStorage.exec('DELETE FROM v2_retired_jobs');for(const table of ['jobs','schedules','pending_schedules','adoption'])await schedulerStorage.exec(`DELETE FROM ${table}`);for(const row of savedRows)await schedulerStorage.exec('INSERT INTO v2_retired_jobs VALUES (?,?,?,?,?)',row.id,row.path,row.state,row.job,row.identity);};
  // A persisted guard and exact retained claim can safely finish a lost acknowledgement.
  await rollback(pending);assert.equal((await rpc('SCHEDULER','status',{lease})).ok,false);assert.equal((await rpc('SCHEDULER','next',{lease})).ok,true);assert.equal((await rpc('SCHEDULER','commit',{lease})).ok,true);
  // Tampering with a pending target or a later retained event blocks replay.
  await rollback({...pending,rows:pending.rows.slice(1)});assert.equal((await rpc('SCHEDULER','next',{lease})).ok,false);
  await rollback(pending);await journal.put(prefix+'00000003.json','later');assert.equal((await rpc('SCHEDULER','next',{lease})).ok,false);await journal.delete(prefix+'00000003.json');
  await rollback(null);assert.equal((await rpc('SCHEDULER','status',{lease})).ok,false);assert.equal((await rpc('SCHEDULER','next',{lease})).ok,false);

  assert.equal((await rpc('IMPORT','assertImported',{...bound,commitment:'hmac-sha256:v2:'+'0'.repeat(64)})).ok,false);
  assert.equal((await rpc('IMPORT','assertImported',{...bound,sourceNamespace:'sha256:'+'0'.repeat(64)})).ok,false);
  assert.equal((await rpc('IMPORT','assertImported',{...bound,unresolvedAdmissions:bound.unresolvedAdmissions.slice(1)})).ok,false);
  assert.equal((await rpc('IMPORT','assertImported',{...bound,lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)}})).ok,false);

  const status=await rpc('RESTORE','status',{});assert.equal(status.result.legacyUnresolved,13);assert.equal(status.result.quiescenceVerified,false);
  const controlStorage=await mf.unsafeGetDurableObjectStorage('control-real','ControlState',{name:'control'});
  assert.deepEqual([...(await controlStorage.exec("SELECT id,kind FROM v2_control_admissions WHERE owner='legacy-v1-quarantine' ORDER BY id COLLATE BINARY"))].map(row=>({...row})),ids.map(id=>({id,kind:id==='\uFEFFleading-id'?'\uFEFFold-writer':'old-writer'})));
  await controlStorage.exec('UPDATE v2_control_admissions SET kind=? WHERE id=?','altered',ids[0]);
  assert.equal((await rpc('IMPORT','assertImported',bound)).ok,false);
  await controlStorage.exec('UPDATE v2_control_admissions SET kind=? WHERE id=?',ids[0]==='\uFEFFleading-id'?'\uFEFFold-writer':'old-writer',ids[0]);
  assert.equal((await rpc('IMPORT','assertImported',bound)).ok,true);
  // Restore the exact final import after the adversarial rollback checks above.
  await rollback(pending);assert.equal((await rpc('SCHEDULER','commit',{lease})).ok,true);
  const counts=async()=>({export:(await rpc('EXPORT','counts',{})).result,witness:(await rpc('READER','counts',{})).result,history:(await rpc('HISTORY','counts',{})).result,seed:useSeed?(await rpc('SEEDREAD','counts',{})).result:0});
  const measured=async(binding,method,input)=>{for(const name of ['EXPORT','READER','HISTORY',...(useSeed?['SEEDREAD']:[])])assert.equal((await rpc(name,'counts',{reset:true})).ok,true);const value=await rpc(binding,method,input),c=await counts();assert.equal(value.ok,true,`${binding}.${method}: ${value.error}`);const nested=c.export.start+c.export.next+c.witness+c.history;const expected={'VERIFY.begin':[9,13],'VERIFY.next':[6,7],'VERIFY.prepare':[9,13],'VERIFY.finish':[9,13],'CHECKPOINT.prepare':[5,6],'SEAL.seal':[6,13],'SEALED.observe':[0,3],'CHECKPOINT.complete':[2,9],'GENESIS.begin':[4,17],'GENESIS.commit':[4,17],'GENESIS.current':[2,10]}[`${binding}.${method}`];assert.ok(expected,`${binding}.${method} accounting missing`);if(!useSeed)assert.equal(nested,expected[0],`${binding}.${method} nested calls`);assert.ok(nested+expected[1]+c.seed<=32,`${binding}.${method} conservative invocation bound: ${nested}+${expected[1]}+${c.seed}`);return {value:value.result,nested};};
  assert.equal((await rpc('VERIFY','finish',{exportId,lease})).ok,false);
  const begin=await measured('VERIFY','begin',{exportId,lease});assert.equal(begin.value.activationAuthorized,false);assert.equal((await rpc('VERIFY','prepare',{exportId,lease})).ok,false);
  for(let revision=1;revision<=snaps.length;revision++){const next=await measured('VERIFY','next',{exportId,lease});assert.equal(next.value.revision,revision);}
  await measured('VERIFY','prepare',{exportId,lease});const verified=await measured('VERIFY','finish',{exportId,lease});assert.equal(verified.value.activationAuthorized,false);
  // Earlier verifier journal entries are not rescanned by finish(). This
  // limitation does not grant activation or establish complete retention.
  const verifierJournal=await mf.getR2Bucket('JOURNAL','checkpoint-verifier'),verifierFirst=`retired-checkpoint-verifier/${schedulerObjectId}/${exportId}/00000001.json`,verifierFirstBody=await(await verifierJournal.get(verifierFirst)).text();
  for(const replacement of [null,'altered']){
   if(replacement===null)await verifierJournal.delete(verifierFirst);else await verifierJournal.put(verifierFirst,replacement);
   const repeated=await rpc('VERIFY','finish',{exportId,lease});assert.equal(repeated.ok,true,repeated.error);assert.equal(repeated.result.restoreAuthorized,false);assert.equal(repeated.result.activationAuthorized,false);await verifierJournal.put(verifierFirst,verifierFirstBody);
  }
  const proof=verified.value.proof,parsed=JSON.parse(proof);assert.equal(parsed[1],schedulerObjectId);assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},checkpointKeys.publicKey,Buffer.from(parsed.at(-1).slice(18),'hex'),new TextEncoder().encode(JSON.stringify(parsed.slice(0,-1)))),true);
  assert.equal((await rpc('SEAL','seal',{lease,proof})).ok,false);
  assert.equal((await rpc('CHECKPOINT','complete',{lease,exportId})).ok,false);
  const stale=structuredClone(parsed);stale[3].seq--;stale[8]=await sign(checkpointKeys,stale.slice(0,8));assert.equal((await rpc('CHECKPOINT','prepare',{lease,proof:JSON.stringify(stale)})).ok,false);
  assert.equal((await rpc('GENESIS','begin',{lease,exportId})).ok,false);
  const prepared=await measured('CHECKPOINT','prepare',{lease,proof});assert.equal(prepared.value.activationAuthorized,false);
  const controlPreparedState=[...(await controlStorage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state;
  assert.equal((await rpc('CHECKPOINT','complete',{lease,exportId})).ok,false);
  await schedulerStorage.exec('UPDATE schedules SET next_due=43');assert.equal((await rpc('SEAL','seal',{lease,proof})).ok,false);await schedulerStorage.exec('UPDATE schedules SET next_due=42');
  const seal=await measured('SEAL','seal',{lease,proof});assert.equal(seal.value.sealed,true);const observed=await measured('SEALED','observe',{exportId});assert.equal(observed.value.preparedSeq,prepared.value.seq);assert.equal(observed.value.preparedHead,prepared.value.head);
  // Model an interruption after the seal journal write but before its local SQL transaction.
  // Only the identical retained record may be reconciled under the still-prepared lease.
  const sealKey=prefix+'00000003.json',sealJournal=await(await journal.get(sealKey)).text();
  await schedulerStorage.exec('DROP TABLE v2_retired_seal');
  await journal.put(sealKey,sealJournal+' ');assert.equal((await rpc('SEAL','seal',{lease,proof})).ok,false);
  await journal.put(sealKey,sealJournal);await journal.put(prefix+'00000004.json','later');assert.equal((await rpc('SEAL','seal',{lease,proof})).ok,false);await journal.delete(prefix+'00000004.json');
  assert.equal((await rpc('SEAL','seal',{lease,proof})).ok,true);
  assert.deepEqual((await rpc('SEALED','observe',{exportId})).result,observed.value);
  assert.equal((await rpc('SEAL','seal',{lease,proof})).ok,true);
  const completed=await measured('CHECKPOINT','complete',{lease,exportId});assert.equal(completed.value.completed,true);assert.equal(completed.value.restoreAuthorized,false);
  assert.equal((await rpc('SEAL','seal',{lease,proof})).ok,false); // Prepared-only retry is closed after control completion.
  const controlArchive=await mf.getR2Bucket('CONTROL_ARCHIVE','control-real'),preparedKey=`v2-control/control/${String(prepared.value.seq).padStart(16,'0')}.json`,preparedEvent=await(await controlArchive.get(preparedKey)).text();
  await controlArchive.delete(preparedKey);assert.equal((await rpc('GENESIS','begin',{lease,exportId})).ok,false);assert.equal((await rpc('CHECKPOINT','complete',{lease,exportId})).ok,false);await controlArchive.put(preparedKey,preparedEvent);
  assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);
  const controlFinalState=[...(await controlStorage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state;
  await controlStorage.exec('UPDATE v2_control SET state=? WHERE id=1',controlPreparedState);assert.equal((await rpc('GENESIS','begin',{lease,exportId})).ok,false);await controlStorage.exec('UPDATE v2_control SET state=? WHERE id=1',controlFinalState);
  const genesisBegin=(await measured('GENESIS','begin',{lease,exportId})).value;assert.equal(genesisBegin.activationAuthorized,false);
  const genesisStorage=await mf.unsafeGetDurableObjectStorage('retired-genesis','RetiredHistoryGenesis',{name:schedulerObjectId}),pendingGenesis=[...(await genesisStorage.exec('SELECT state FROM retired_history_genesis WHERE id=1'))][0].state;
  // Model a lost response before the genesis SQL write: the exact pending record
  // can be reused, but an altered or extra retained record must fail closed.
  const genesisJournal=await mf.getR2Bucket('JOURNAL','retired-genesis'),genesisPrefix=`retired-history-genesis/${schedulerObjectId}/`,genesis0=await(await genesisJournal.get(genesisPrefix+'0.json')).text();
  await genesisStorage.exec('DELETE FROM retired_history_genesis WHERE id=1');
  await genesisJournal.put(genesisPrefix+'0.json',genesis0+' ');assert.equal((await rpc('GENESIS','begin',{lease,exportId})).ok,false);
  await genesisJournal.put(genesisPrefix+'0.json',genesis0);await genesisJournal.put(genesisPrefix+'2.json','unexpected');assert.equal((await rpc('GENESIS','begin',{lease,exportId})).ok,false);
  await genesisJournal.delete(genesisPrefix+'2.json');assert.equal((await rpc('GENESIS','begin',{lease,exportId})).ok,true);
  assert.equal([...(await genesisStorage.exec('SELECT state FROM retired_history_genesis WHERE id=1'))][0].state,pendingGenesis);
  await schedulerStorage.exec('UPDATE schedules SET next_due=43');assert.equal((await rpc('GENESIS','commit',{lease,exportId})).ok,false);await schedulerStorage.exec('UPDATE schedules SET next_due=42');
  const genesisCommit=(await measured('GENESIS','commit',{lease,exportId})).value;assert.equal(genesisCommit.revision,snaps.length);assert.equal(genesisCommit.restoreAuthorized,false);
  const genesisCurrent=(await measured('GENESIS','current',{lease,exportId})).value;assert.deepEqual(genesisCurrent,genesisCommit);assert.equal((await rpc('GENESIS','current',{lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)},exportId})).ok,false);
  const retainedGenesis1=await(await genesisJournal.get(genesisPrefix+'1.json')).text();
  await genesisJournal.delete(genesisPrefix+'0.json');assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);await genesisJournal.put(genesisPrefix+'0.json',genesis0);
  await genesisJournal.delete(genesisPrefix+'1.json');assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);await genesisJournal.put(genesisPrefix+'1.json',retainedGenesis1);
  await controlArchive.put(preparedKey,preparedEvent+' ');assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);await controlArchive.put(preparedKey,preparedEvent);
  await genesisStorage.exec('UPDATE retired_history_genesis SET state=? WHERE id=1',pendingGenesis);assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);
  const genesis1=await(await genesisJournal.get(genesisPrefix+'1.json')).text();
  await genesisJournal.put(genesisPrefix+'1.json',genesis1+' ');assert.equal((await rpc('GENESIS','commit',{lease,exportId})).ok,false);
  await genesisJournal.put(genesisPrefix+'1.json',genesis1);assert.deepEqual((await rpc('GENESIS','commit',{lease,exportId})).result,genesisCommit);
  const exportBucket=await mf.getR2Bucket('EXPORT_ARCHIVE','export-real'),manifestKey=`retired-scheduler-export/${exportId}/manifest.json`,manifest=await(await exportBucket.get(manifestKey)).text();await exportBucket.put(manifestKey,'changed');assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);await exportBucket.put(manifestKey,manifest);
  // current() observes the seal and final page, but does not scan earlier pages.
  // An explicit replay checks every retained page and its linked cursor.
  const replay=async()=>{let page=await rpc('EXPORT','readStart',{exportId});if(!page.ok)return page;for(let i=0;i<snaps.length;i++){page=await rpc('EXPORT','readNext',{exportId,cursor:page.result.cursor});if(!page.ok)return page;assert.equal(page.result.record.revision,i+1);}return page;};
  assert.equal((await replay()).ok,true);
  for(const part of ['revision-000001','accepted-000001']){
   const key=`retired-scheduler-export/${exportId}/${part}.json`,original=await(await exportBucket.get(key)).text();
   for(const replacement of [null,'altered']){
    if(replacement===null)await exportBucket.delete(key);else await exportBucket.put(key,replacement);
    const observed=await rpc('GENESIS','current',{lease,exportId});assert.equal(observed.ok,true,observed.error);assert.equal(observed.result.restoreAuthorized,false);assert.equal(observed.result.activationAuthorized,false);
    assert.equal((await replay()).ok,false);await exportBucket.put(key,original);
   }
  }
  assert.equal((await replay()).ok,true);
  if(useSeed){const seedState=JSON.parse([...(await controlStorage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state);assert.equal(seedState.quarantineSeed.identity.count,13);assert.equal(JSON.parse(seedState.lastBody)[0],'cygnus.v2-operations.control-event.v8-quarantine-seed');assert.equal((await rpc('RESTORE','acquire',{id:'restore',expectedRevision:1,expectedDigest:authority.result.digest})).ok,false);
   await mf.setOptions(optionsFor(namespace,false,true,{seq:seedState.seq,head:seedState.head}));assert.equal((await rpc('OPFENCE','fence',{})).ok,true);
   for(const binding of ['READER','SEEDREAD'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
   const closed=await rpc('SEEDCLOSURE','record',lease);assert.equal(closed.ok,true,closed.error);assert.equal(closed.result.scope,'control-slot-and-quarantine-seed');assert.equal(closed.result.activationAuthorized,false);
   assert.equal((await rpc('SEEDREAD','counts',{})).result,2);assert.equal((await rpc('READER','counts',{})).result,4);
   for(const binding of ['READER','SEEDREAD','SEEDCLOSURE','OPPROOF','RETIREDPROOF'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
   const selected=await rpc('CHOICE','select',lease);assert.equal(selected.ok,true,selected.error);assert.equal(selected.result.activationAuthorized,false);assert.equal(selected.result.restoreAuthorized,false);assert.equal(selected.result.quiescenceVerified,false);
   const measuredCalls={closure:(await rpc('SEEDCLOSURE','counts',{})).result,operations:(await rpc('OPPROOF','counts',{})).result,seed:(await rpc('SEEDREAD','counts',{})).result,witness:(await rpc('READER','counts',{})).result,retired:(await rpc('RETIREDPROOF','counts',{})).result};
   assert.deepEqual(measuredCalls,{closure:2,operations:4,seed:4,witness:8,retired:6});
   // Add the client and choice Workers to the measured bound-service calls.
   // Workerd does not enforce Cloudflare's deployed invocation accounting.
   assert.equal(2+Object.values(measuredCalls).reduce((a,b)=>a+b,0),26);
   assert.equal((await rpc('CHOICE2','select',lease)).ok,false);assert.deepEqual((await rpc('CHOICE','observe',lease)).result,selected.result);
   for(const binding of ['READER','SEEDREAD','SEEDCLOSURE','OPPROOF','RETIREDPROOF','EXPORT'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
   assert.equal((await rpc('ROOT','record',lease)).ok,false);
   for(const binding of ['READER','SEEDREAD','SEEDCLOSURE','OPPROOF','RETIREDPROOF','EXPORT'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
   const started=await rpc('REPLAY','begin',lease);assert.equal(started.ok,true,started.error);assert.equal(started.result.revision,0);
   const replayCounts={closure:(await rpc('SEEDCLOSURE','counts',{})).result,operations:(await rpc('OPPROOF','counts',{})).result,seed:(await rpc('SEEDREAD','counts',{})).result,witness:(await rpc('READER','counts',{})).result,retired:(await rpc('RETIREDPROOF','counts',{})).result,source:(await rpc('EXPORT','counts',{})).result.start};
   assert.deepEqual(replayCounts,{closure:2,operations:4,seed:4,witness:8,retired:6,source:1});assert.equal(3+Object.values(replayCounts).reduce((a,b)=>a+b,0),28);
   // The replay reads only retained archives, not the restored Scheduler DO.
   const erasedScheduler=await mf.unsafeGetDurableObjectStorage('scheduler-real','RotationSchedulerV2',{name:'rotation-scheduler'});await erasedScheduler.exec('DELETE FROM v2_retired_jobs');await erasedScheduler.exec('DELETE FROM v2_retired_import');
   const sourceArchive=await mf.getR2Bucket('EXPORT_ARCHIVE','export-real'),acceptKey=`retired-scheduler-export/${exportId}/accepted-000001.json`,acceptBytes=await(await sourceArchive.get(acceptKey)).text();await sourceArchive.put(acceptKey,acceptBytes+' ');assert.equal((await rpc('REPLAY','next',{revision:1,lease})).ok,false);await sourceArchive.put(acceptKey,acceptBytes);
   const importedArchive=await mf.getR2Bucket('TARGET_JOURNAL','full-replay'),firstTarget=`retired-scheduler-import/${schedulerObjectId}/00000001.json`,targetBytes=await(await importedArchive.get(firstTarget)).text();await importedArchive.put(firstTarget,targetBytes+' ');assert.equal((await rpc('REPLAY','next',{revision:1,lease})).ok,false);await importedArchive.put(firstTarget,targetBytes);
   assert.equal((await rpc('REPLAY','next',{revision:2,lease})).ok,false);assert.equal((await rpc('REPLAY','next',{revision:1,lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)}})).ok,false);
   assert.equal((await rpc('REPLAY','next',{revision:1,lease})).ok,true);assert.equal((await rpc('REPLAY','next',{revision:2,lease})).ok,true);
   const targetSeal=`retired-scheduler-import/${schedulerObjectId}/00000003.json`,targetSealBytes=await(await importedArchive.get(targetSeal)).text();await importedArchive.put(targetSeal,targetSealBytes+' ');assert.equal((await rpc('REPLAY','finish',lease)).ok,false);await importedArchive.put(targetSeal,targetSealBytes);
   for(const binding of ['READER','SEEDREAD','SEEDCLOSURE','OPPROOF','RETIREDPROOF'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
   const finished=await rpc('REPLAY','finish',lease);assert.equal(finished.ok,true,finished.error);assert.equal(finished.result.capturedExportReplayed,true);assert.equal(finished.result.targetJournalReplayed,true);assert.equal(finished.result.retentionVerified,false);assert.equal(finished.result.sourceCurrentVerified,false);assert.equal(finished.result.activationAuthorized,false);
   const finishCounts={closure:(await rpc('SEEDCLOSURE','counts',{})).result,operations:(await rpc('OPPROOF','counts',{})).result,seed:(await rpc('SEEDREAD','counts',{})).result,witness:(await rpc('READER','counts',{})).result,retired:(await rpc('RETIREDPROOF','counts',{})).result};assert.equal(3+Object.values(finishCounts).reduce((a,b)=>a+b,0),27);
   assert.deepEqual(await rpc('REPLAY','finish',lease),finished);
   for(const binding of ['READER','SEEDREAD','SEEDCLOSURE','OPPROOF','RETIREDPROOF'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
   const report=await rpc('REPORT','observeReport',lease);assert.equal(report.ok,true,report.error);assert.equal(report.result.reportDigest,finished.result.reportDigest);assert.deepEqual(report.result.choiceContext.targets,successorTargets());assert.equal(report.result.retentionVerified,false);assert.equal(report.result.choiceCurrentVerified,false);assert.equal(report.result.activationAuthorized,false);
   const observationCounts={closure:(await rpc('SEEDCLOSURE','counts',{})).result,operations:(await rpc('OPPROOF','counts',{})).result,seed:(await rpc('SEEDREAD','counts',{})).result,witness:(await rpc('READER','counts',{})).result,retired:(await rpc('RETIREDPROOF','counts',{})).result};assert.deepEqual(observationCounts,{closure:2,operations:4,seed:4,witness:8,retired:6});assert.equal(3+Object.values(observationCounts).reduce((a,b)=>a+b,0),27);
   assert.equal((await rpc('REPORT','observeReport',{...lease,capability:'cap:v1:'+'f'.repeat(64)})).ok,false);
   const reportBucket=await mf.getR2Bucket('PROGRESS','full-replay'),reportBody=await(await reportBucket.get(finished.result.reportKey)).text();await reportBucket.put(finished.result.reportKey,reportBody+' ');assert.equal((await rpc('REPORT','observeReport',lease)).ok,false);await reportBucket.put(finished.result.reportKey,reportBody);


   for(const binding of ['READER','SEEDREAD','SEEDCLOSURE','OPPROOF','RETIREDPROOF'])assert.equal((await rpc(binding,'counts',{reset:true})).ok,true);
   const successorRoot=await rpc('ROOT','record',lease);assert.equal(successorRoot.ok,true,successorRoot.error);assert.equal(successorRoot.result.format,'cygnus.retired-successor-history.root.v2');assert.equal(successorRoot.result.sourceRevision,snaps.length);assert.equal(successorRoot.result.projection,parsed[4]);assert.equal(successorRoot.result.reportDigest,finished.result.reportDigest);assert.equal(successorRoot.result.capturedExportReplayed,true);assert.equal(successorRoot.result.targetJournalReplayed,true);assert.equal(successorRoot.result.retentionVerified,false);assert.equal(successorRoot.result.choiceCurrentVerified,false);assert.equal(successorRoot.result.historyComplete,false);assert.equal(successorRoot.result.sourceCurrentVerified,false);assert.equal(successorRoot.result.activationAuthorized,false);assert.equal(successorRoot.result.restoreAuthorized,false);assert.equal(successorRoot.result.revision,undefined);
   const rootCounts={closure:(await rpc('SEEDCLOSURE','counts',{})).result,operations:(await rpc('OPPROOF','counts',{})).result,seed:(await rpc('SEEDREAD','counts',{})).result,witness:(await rpc('READER','counts',{})).result,retired:(await rpc('RETIREDPROOF','counts',{})).result};assert.deepEqual(rootCounts,{closure:2,operations:4,seed:4,witness:8,retired:6});assert.equal(4+Object.values(rootCounts).reduce((a,b)=>a+b,0),28);
   // The replay report is historical: an intermediate target object can become
   // unavailable after finish without the root claiming current retention.
   await importedArchive.delete(firstTarget);const afterLoss=await rpc('ROOT','current',lease);assert.equal(afterLoss.ok,true,afterLoss.error);assert.equal(afterLoss.result.retentionVerified,false);assert.equal(afterLoss.result.activationAuthorized,false);await importedArchive.put(firstTarget,targetBytes);
   await reportBucket.put(finished.result.reportKey,reportBody+' ');assert.equal((await rpc('ROOT','current',lease)).ok,false);await reportBucket.put(finished.result.reportKey,reportBody);
   await mf.unsafeEvictDurableObject('successor-history','RetiredSuccessorHistory',{name:'authority'});assert.deepEqual((await rpc('ROOT','current',lease)).result,successorRoot.result);
   const seedBucket=await mf.getR2Bucket('JOURNAL','seed-real'),seedKey=`v2-quarantine-seed/${historyTarget}/control.json`,seedBody=await(await seedBucket.get(seedKey)).text();await seedBucket.put(seedKey,seedBody+' ');assert.equal((await rpc('CHOICE','observe',lease)).ok,false);await seedBucket.put(seedKey,seedBody);
   const restored=await mf.unsafeGetDurableObjectStorage('control-real','ControlState',{name:'control'});await restored.exec('DELETE FROM v2_control');assert.deepEqual((await rpc('CHOICE','observe',lease)).result,selected.result);assert.deepEqual((await rpc('ROOT','current',lease)).result,successorRoot.result);return;}
  // The real precheck calls control -> history, then the history DO closes the slot.
  // A marker cannot prove the gate remained held, and intentionally makes the
  // old control graph fail closed. Exact retry needs only retained marker bytes.
  const closed=await rpc('RETIRE','seal',lease);assert.equal(closed.ok,true,closed.error);
  assert.equal(closed.result.leaseCurrent,false);assert.equal(closed.result.quiescenceVerified,false);assert.equal(closed.result.restoreAuthorized,false);assert.equal(closed.result.activationAuthorized,false);
  assert.deepEqual(await rpc('RETIRE','seal',lease),closed);
  assert.equal((await rpc('RETIRE','seal',{...lease,capability:'cap:v1:'+'f'.repeat(64)})).ok,false);
  assert.equal((await rpc('GATE','assert',lease)).ok,false);assert.equal((await rpc('HISTORY','current',{})).ok,false);assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);
  const retainedHead=await mf.getR2Bucket('HISTORY_ARCHIVE','history-real');const key=`v2-history-authority/${historyTarget}/${historyId}/0000000000000001.json`;const body=await(await retainedHead.get(key)).text();await retainedHead.put(key,'changed');assert.equal((await rpc('RETIRE','seal',lease)).ok,false);await retainedHead.put(key,body);assert.deepEqual(await rpc('RETIRE','seal',lease),closed);
  assert.equal((await rpc('SCHEDULER','next',{lease})).ok,false);await schedulerStorage.exec('DROP TABLE v2_retired_seal');assert.equal((await rpc('GENESIS','current',{lease,exportId})).ok,false);assert.equal((await rpc('SCHEDULER','status',{lease})).ok,false);assert.equal((await rpc('CHECKPOINT','complete',{lease,exportId})).ok,false);assert.equal((await rpc('RESTORE','acquire',{id:'restore',expectedRevision:1,expectedDigest:authority.result.digest})).ok,false);
  await mf.setOptions(optionsFor(namespace,false,false));assert.equal((await rpc('RETIRE','seal',lease)).ok,false);
  await mf.setOptions(optionsFor(namespace));assert.deepEqual(await rpc('RETIRE','seal',lease),closed);
  // Only after history is sealed do we close Operations and retain their
  // capability-bound joint evidence in the separately journaled verifier.
  const terminalPin=JSON.parse(controlFinalState);await mf.setOptions(optionsFor(namespace,false,true,{seq:terminalPin.seq,head:terminalPin.head}));
  assert.equal((await rpc('CLOSURE','record',lease)).ok,false);assert.equal((await rpc('OPFENCE','fence',{})).ok,true);
  const joint=await rpc('CLOSURE','record',lease);assert.equal(joint.ok,true,joint.error);assert.equal(joint.result.bootstrapVerified,false);assert.equal(joint.result.historyComplete,false);assert.equal(joint.result.leaseCurrent,false);assert.equal(joint.result.quiescenceVerified,false);assert.equal(joint.result.topologyVerified,false);assert.equal(joint.result.providerStateVerified,false);assert.equal(joint.result.restoreAuthorized,false);assert.equal(joint.result.activationAuthorized,false);
  assert.deepEqual(await rpc('CLOSURE','observe',lease),joint);assert.deepEqual(await rpc('CLOSURE','record',lease),joint);
  // Restoring/removing the local history DO cannot erase the retained closure.
  const historyStorage=await mf.unsafeGetDurableObjectStorage('history-real','AuthorityState',{name:'authority'});await historyStorage.exec('DELETE FROM v2_history_authority');assert.deepEqual(await rpc('CLOSURE','observe',lease),joint);
  const restoredControl=await mf.unsafeGetDurableObjectStorage('control-real','ControlState',{name:'control'});await restoredControl.exec('DELETE FROM v2_control');assert.deepEqual(await rpc('CLOSURE','observe',lease),joint);
  assert.equal((await rpc('CLOSURE','observe',{...lease,capability:'cap:v1:'+'f'.repeat(64)})).ok,false);
  const controlBucket=await mf.getR2Bucket('CONTROL_JOURNAL','control-fence'),controlMarker=`v2-control/control/${String(terminalPin.seq+1).padStart(16,'0')}.json`,controlBytes=await(await controlBucket.get(controlMarker)).text();
  const historyBucket=await mf.getR2Bucket('HISTORY_ARCHIVE','history-real'),historyBytes=await(await historyBucket.get(key)).text();
  const closureBucket=await mf.getR2Bucket('JOURNAL','journal-closure'),closureKey=`v2-journal-closure/${historyTarget}/control/test-fence.json`,closureBytes=await(await closureBucket.get(closureKey)).text();assert.equal(closureBytes.includes(lease.capability),false);
  const controlPredecessor=`v2-control/control/${String(terminalPin.seq).padStart(16,'0')}.json`,controlPredecessorBytes=await(await controlBucket.get(controlPredecessor)).text();
  const historyPredecessor=`v2-history-authority/${historyTarget}/${historyId}/0000000000000000.json`,historyPredecessorBytes=await(await historyBucket.get(historyPredecessor)).text();
  for(const [bucket,name,bytes] of [[controlBucket,controlMarker,controlBytes],[controlBucket,controlPredecessor,controlPredecessorBytes],[historyBucket,key,historyBytes],[historyBucket,historyPredecessor,historyPredecessorBytes],[closureBucket,closureKey,closureBytes]]){
    await bucket.put(name,bytes+' ');assert.equal((await rpc('CLOSURE','observe',lease)).ok,false);await bucket.delete(name);assert.equal((await rpc('CLOSURE','observe',lease)).ok,false);await bucket.put(name,bytes);assert.deepEqual(await rpc('CLOSURE','observe',lease),joint);
  }
  await mf.setOptions(optionsFor(namespace));assert.equal((await rpc('CLOSURE','observe',lease)).ok,false);
  await mf.setOptions(optionsFor(namespace,false,true,{seq:terminalPin.seq,head:terminalPin.head}));assert.deepEqual(await rpc('CLOSURE','observe',lease),joint);
 } finally {if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});}
});
