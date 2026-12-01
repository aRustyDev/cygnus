import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import sourceConfig from '../services/v1-migration-vault/cloudflare.config.ts';
import opsConfig from '../services/operations/cloudflare.config.ts';

const compile = source => ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const load = async (path, replacements=[]) => { let source=await readFile(new URL(path,import.meta.url),'utf8'); for(const [a,b] of replacements) source=source.replace(a,b); return compile(source); };
const shared = [
  {type:'ESModule',path:'services/shared/migration-inventory-schema.js',contents:await load('../services/shared/migration-inventory-schema.ts')},
  {type:'ESModule',path:'services/shared/v2-source-manifest.js',contents:await load('../services/shared/v2-source-manifest.ts')},
  {type:'ESModule',path:'services/shared/integrity.js',contents:await load('../services/shared/integrity.ts')},
];
// workerd local PITR is unsupported; substitute deterministic bookmarks only.
let kv = (await load('../services/kv/src/index.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"],["'../../shared/integrity'","'../../shared/integrity.js'"],["'../../shared/v2-source-manifest'","'../../shared/v2-source-manifest.js'"]])).replace('return this.ctx.storage.getCurrentBookmark();', "return Promise.resolve('test-vault-bookmark');");
kv += `\nexport class TestSourceVault extends Vault { clearFixtureAlarm(){return this.ctx.storage.deleteAlarm();} addFixtureKV(){return this.ctx.storage.put('unexpected','x');} addFixtureTable(){this.ctx.storage.sql.exec('CREATE TABLE unexpected (value TEXT)');} }`;
const operations = (await load('../services/operations/src/index.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])).replace('return this.ctx.storage.getCurrentBookmark();', "return Promise.resolve('test-ops-bookmark');");
const adapter=`import {WorkerEntrypoint} from 'cloudflare:workers';const items=new Map();export class Adapter extends WorkerEntrypoint { stageVersion(i){items.set(i.operationId,structuredClone(i.data));return {itemId:i.operationId};} findStagedVersion(i){return items.has(i.operationId)?{itemId:i.operationId}:null;} readVersion(i){if(!items.has(i.itemId))throw Error('missing');return {data:structuredClone(items.get(i.itemId))};} } export default {fetch(){return new Response(null,{status:404})}};`;
const client=`export default {async fetch(req,env){try{const {binding,method,input}=await req.json();const target=binding==='RAW'?env.VAULT.getByName('default'):env[binding];const value=await target[method](input);return Response.json({ok:true,value:value??null});}catch(e){return Response.json({ok:false,error:String(e)});}}};`;

test('source template is private, placeholder-bound, and uses fence-only proof',()=>{
 const w=sourceConfig.worker;assert.equal(w.workersDev,false);assert.equal(w.previewUrls,false);assert.equal(w.triggers,undefined);
 assert.match(w.name,/-unconfigured$/);assert.equal(w.exports.VaultMigrationSource.type,'worker');assert.equal(w.exports.VaultMigrationObservation.type,'worker');
 assert.equal(w.env.MIGRATION_OPERATIONS.exportName,'OperationsMigrationFence');
 assert.match(w.env.MIGRATION_OPERATIONS.worker,/-unconfigured$/);assert.equal(opsConfig.worker.exports.OperationsMigrationFence.type,'worker');
 for(const binding of Object.values(w.env)){if(binding.type==='worker'||binding.type==='durableObject')assert.match(binding.worker,/-unconfigured$/);}
});

test('legacy Vault captures only behind its real Operations fence over narrow RPC',async()=>{
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'ops',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/operations/src/index.js',contents:operations},...shared],durableObjects:{OPERATIONS:{className:'OperationsState',useSQLite:true}},r2Buckets:{OPERATIONS_ARCHIVE:'ops-archive'}},
  {name:'adapter',compatibilityDate:'2026-11-30',modules:true,script:adapter},
  {name:'vault',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/kv/src/index.js',contents:kv},...shared],durableObjects:{VAULT:{className:'TestSourceVault',useSQLite:true}},bindings:{INTEGRITY_KEY:Buffer.alloc(32,7).toString('base64'),V2_SOURCE_MANIFEST_KEY:Buffer.alloc(32,9).toString('base64')},serviceBindings:{ADAPTER:{name:'adapter',entrypoint:'Adapter'},OPERATIONS:{name:'ops'},RECOVERY_OPERATIONS:{name:'ops',entrypoint:'OperationsRecovery'},MIGRATION_OPERATIONS:{name:'ops',entrypoint:'OperationsMigrationFence'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,durableObjects:{VAULT:{className:'TestSourceVault',scriptName:'vault'}},serviceBindings:{KV:{name:'vault'},SOURCE:{name:'vault',entrypoint:'VaultMigrationSource'},OBSERVATION:{name:'vault',entrypoint:'VaultMigrationObservation'},PROOF:{name:'ops',entrypoint:'OperationsMigrationFence'},MIGRATION:{name:'ops',entrypoint:'OperationsMigration'},ADMIN:{name:'ops',entrypoint:'OperationsAdmin'},RECOVERY:{name:'ops',entrypoint:'OperationsRecovery'}}},
 ]}));
 const call=async(binding,method,input={})=>(await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json();
 try{
  const write=await call('KV','write',{path:'test/legacy',data:{token:'private-test-value'},requestId:'test-write'});assert.equal(write.ok,true,write.error);
  const read=await call('KV','read',{path:'test/legacy'});assert.equal(read.ok,true,read.error);assert.equal(read.value.data.token,'private-test-value');
  for(const method of ['sourceIdentity','vaultLedgerSnapshot','vaultLedgerArchive','historyPage','pause','finish']) assert.equal((await call('PROOF',method)).ok,false,method);
  for(const method of ['write','read','getByName','migrationSnapshot','observeState']) assert.equal((await call('SOURCE',method)).ok,false,method);
  assert.equal((await call('SOURCE','capture',{id:'source',epoch:1,operationsBookmark:'missing'})).ok,false);
  const paused=await call('ADMIN','pause');assert.equal(paused.ok,true,paused.error);
  const begin=await call('RECOVERY','beginSchedulerHistoryRecovery',{id:'source'});assert.equal(begin.ok,true,begin.error);
  const sourceLease={id:'source',epoch:begin.value.epoch};
  const state=await call('PROOF','sourceState',sourceLease);assert.equal(state.ok,true,state.error);assert.equal(state.value.maintenance,true);
  const identity=await call('SOURCE','sourceIdentity');assert.equal(identity.ok,true,identity.error);assert.match(identity.value,/^sha256:[0-9a-f]{64}$/);
  assert.equal((await call('SOURCE','capture',{...sourceLease,operationsBookmark:'wrong'})).ok,false);
  const capture=await call('SOURCE','capture',{...sourceLease,operationsBookmark:state.value.bookmark});assert.equal(capture.ok,true,capture.error);
  assert.equal(capture.value.snapshot.includes('private-test-value'),false);assert.equal(JSON.parse(capture.value.snapshot)[1].find(([name])=>name==='versions')[1].length,1);
  assert.equal((await call('SOURCE','capture',{...sourceLease,epoch:sourceLease.epoch+1,operationsBookmark:state.value.bookmark})).ok,false);
  const request={...sourceLease,operationsBookmark:state.value.bookmark,expectedSourceIdentity:identity.value};
  // Normal writes schedule an alarm; observation must refuse it, not ignore it.
  assert.equal((await call('OBSERVATION','observeState',request)).ok,false);
  assert.equal((await call('RAW','clearFixtureAlarm')).ok,true);
  // Workerd retains inaccessible _cf_METADATA after clearing the alarm.
  const unsupported=await call('OBSERVATION','observeState',request);assert.equal(unsupported.ok,false);assert.match(unsupported.error,/_cf_METADATA is inaccessible/);

 }finally{await mf.dispose();}
});


test('fresh legacy Vault returns diagnostic evidence only under its real source fence',async()=>{
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'ops',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/operations/src/index.js',contents:operations},...shared],durableObjects:{OPERATIONS:{className:'OperationsState',useSQLite:true}},r2Buckets:{OPERATIONS_ARCHIVE:'ops-archive'}},
  {name:'adapter',compatibilityDate:'2026-11-30',modules:true,script:adapter},
  {name:'vault',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/kv/src/index.js',contents:kv},...shared],durableObjects:{VAULT:{className:'TestSourceVault',useSQLite:true}},bindings:{INTEGRITY_KEY:Buffer.alloc(32,7).toString('base64'),V2_SOURCE_MANIFEST_KEY:Buffer.alloc(32,9).toString('base64')},serviceBindings:{ADAPTER:{name:'adapter',entrypoint:'Adapter'},OPERATIONS:{name:'ops'},RECOVERY_OPERATIONS:{name:'ops',entrypoint:'OperationsRecovery'},MIGRATION_OPERATIONS:{name:'ops',entrypoint:'OperationsMigrationFence'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,durableObjects:{VAULT:{className:'TestSourceVault',scriptName:'vault'}},serviceBindings:{SOURCE:{name:'vault',entrypoint:'VaultMigrationSource'},OBSERVATION:{name:'vault',entrypoint:'VaultMigrationObservation'},PROOF:{name:'ops',entrypoint:'OperationsMigrationFence'},ADMIN:{name:'ops',entrypoint:'OperationsAdmin'},RECOVERY:{name:'ops',entrypoint:'OperationsRecovery'}}},
 ]}));
 const call=async(binding,method,input={})=>(await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json();
 try {
  assert.equal((await call('ADMIN','pause')).ok,true);
  const lease=(await call('RECOVERY','beginSchedulerHistoryRecovery',{id:'source'})).value;
  const sourceLease={id:'source',epoch:lease.epoch};
  const state=(await call('PROOF','sourceState',sourceLease)).value,identity=(await call('SOURCE','sourceIdentity')).value;
  const request={...sourceLease,operationsBookmark:state.bookmark,expectedSourceIdentity:identity};
  const observed=await call('OBSERVATION','observeState',request);assert.equal(observed.ok,true,observed.error);
  assert.equal(observed.value.identity,identity);assert.equal(observed.value.activationAuthorized,false);assert.match(observed.value.tag,/^hmac-sha256:v1:[0-9a-f]{64}$/);
  assert.equal((await call('OBSERVATION','observeState',{...request,expectedSourceIdentity:'sha256:'+'0'.repeat(64)})).ok,false);
  assert.equal((await call('OBSERVATION','observeState',{...request,epoch:request.epoch+1})).ok,false);
  assert.equal((await call('OBSERVATION','observeState',{...request,operationsBookmark:'other'})).ok,false);
  assert.equal((await call('RAW','addFixtureTable')).ok,true);assert.equal((await call('OBSERVATION','observeState',request)).ok,false);
 }finally{await mf.dispose();}
});
