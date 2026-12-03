import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

const compile=source=>ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const load=async(path,replacements=[])=>{let value=await readFile(new URL(path,import.meta.url),'utf8');for(const [a,b] of replacements)value=value.replace(a,b);return compile(value);};
const identity=id=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v1-migration-source.v1','operations',id])).digest('hex');

test('retired export seals exact committed history and quarantine, independent of subsequent source changes',async()=>{
 const schema={type:'ESModule',path:'services/shared/migration-inventory-schema.js',contents:await load('../services/shared/migration-inventory-schema.ts')};
 const source=[{type:'ESModule',path:'services/operations/src/index.js',contents:await load('../services/operations/src/index.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"],["currentBookmark(): Promise<string> { return this.ctx.storage.getCurrentBookmark(); }","currentBookmark(): Promise<string> { return Promise.resolve('test-only-stable-bookmark'); } async testKv(on:boolean){if(on)await this.ctx.storage.put('test-unaccounted','value');else await this.ctx.storage.delete('test-unaccounted');} async alarm(){} async testAlarm(on:boolean){if(on)await this.ctx.storage.setAlarm(Date.now()+3600000);else await this.ctx.storage.deleteAlarm();}"]])},schema];
 const witness=[
  {type:'ESModule',path:'services/v2-retirement-witness/src/index.js',contents:await load('../services/v2-retirement-witness/src/index.ts',[["'./witness'","'./witness.js'"],["'./quarantine'","'./quarantine.js'"]])},
  {type:'ESModule',path:'services/v2-retirement-witness/src/quarantine.js',contents:await load('../services/v2-retirement-witness/src/quarantine.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/v2-retirement-witness/src/witness.js',contents:await load('../services/v2-retirement-witness/src/witness.ts',[["'../../ledger-v2/src/migration-signer'","'../../ledger-v2/src/migration-signer.js'"],["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/ledger-v2/src/migration-signer.js',contents:await load('../services/ledger-v2/src/migration-signer.ts',[["'./reconcile-source'","'./reconcile-source.js'"],["'../../shared/v2-migration-rpc'","'../../shared/v2-migration-rpc.js'"]])},
  {type:'ESModule',path:'services/ledger-v2/src/reconcile-source.js',contents:await load('../services/ledger-v2/src/reconcile-source.ts',[["'../../shared/migration-inventory-schema'","'../../shared/migration-inventory-schema.js'"]])},
  {type:'ESModule',path:'services/shared/v2-migration-rpc.js',contents:await load('../services/shared/v2-migration-rpc.ts')},schema];
 const exporter=[{type:'ESModule',path:'services/retired-history-export/src/index.js',contents:await load('../services/retired-history-export/src/index.ts')}];
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const qkeys={QUARANTINE_PUBLIC_KEY:Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'),QUARANTINE_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),QUARANTINE_COMMIT_KEY:Buffer.alloc(32,31).toString('base64'),QUARANTINE_ENCRYPTION_KEY:Buffer.alloc(32,32).toString('base64'),QUARANTINE_CAPTURE_ENABLED:'true',QUARANTINE_READ_ENABLED:'true'};
 const dir=await mkdtemp(join(tmpdir(),'cygnus-retired-history-'));let mf;
 const client=`export default {async fetch(req,env){try{const x=await req.json();return Response.json({ok:true,result:await env[x.binding][x.method](x.input)})}catch(e){return Response.json({ok:false,error:String(e)})}}}`;
 const spec=namespace=>convertV4MiniflareOptions({unsafeInspectDurableObjects:true,durableObjectsPersist:join(dir,'do'),r2Persist:join(dir,'r2'),workers:[
  {name:'source',compatibilityDate:'2026-11-30',modules:source,durableObjects:{OPERATIONS:{className:'OperationsState',useSQLite:true,uniqueKey:'retired-history'}},r2Buckets:{OPERATIONS_ARCHIVE:'source-archive'}},
  {name:'witness',compatibilityDate:'2026-11-30',modules:witness,r2Buckets:{WITNESS_JOURNAL:'quarantine'},bindings:{...qkeys,QUARANTINE_SOURCE_NAMESPACE:namespace},serviceBindings:{SOURCE:{name:'source',entrypoint:'OperationsRetiredMigration'}}},
  {name:'export',compatibilityDate:'2026-11-30',modules:exporter,r2Buckets:{EXPORT_ARCHIVE:'retired-export'},bindings:{EXPORT_ENABLED:'true',SOURCE_NAMESPACE:namespace,EXPORT_KEY:Buffer.alloc(32,41).toString('base64'),EXPORT_ENCRYPTION_KEY:Buffer.alloc(32,42).toString('base64')},serviceBindings:{SOURCE:{name:'source',entrypoint:'OperationsRetiredMigration'},QUARANTINE:{name:'witness',entrypoint:'QuarantineExportProof'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{CAPTURE:{name:'witness',entrypoint:'QuarantineWitness'},EXPORT:{name:'export',entrypoint:'RetiredHistoryExport'}}}
 ]});
 try{
  mf=new Miniflare(spec('sha256:'+'0'.repeat(64)));let ns=await mf.getDurableObjectNamespace('OPERATIONS','source');const sourceId=identity(ns.idFromName('control').toString());await mf.setOptions(spec(sourceId));ns=await mf.getDurableObjectNamespace('OPERATIONS','source');const state=ns.get(ns.idFromName('control'));
  const snapshots=['{"secret":"history-secret-one"}','{"secret":"history-secret-two"}'];for(let i=0;i<snapshots.length;i++)await state.recordSchedulerHistory({revision:i+1,snapshot:snapshots[i]});
  const ids=['private-admission-00','private-admission-01','z','z\0tail','é','e\u0301','\uE000','🧪','x'.repeat(256),'alpha\tbeta','案','\uFEFFleading','private-admission-12'].sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b)));for(const id of ids)await state.begin({id,kind:id==='\uFEFFleading'?'\uFEFFprivate-kind':'private-kind'});await state.pause();const retirementId='ABCDEF12-ABCD-4ABC-8ABC-ABCDEF123456',exportId='22222222-2222-4222-8222-222222222222';
  await state.retire({id:retirementId,expectedAdmissionIds:ids,reason:'test',operator:'operator',requestId:'request',confirm:true});
  const clientWorker=await mf.getWorker('client'),rpc=async(binding,method,input)=>await(await clientWorker.fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json(),call=(method,input)=>rpc('EXPORT',method,input);
  const sourceStorage=await mf.unsafeGetDurableObjectStorage('source','OperationsState',{name:'control'});
  await sourceStorage.exec('CREATE TABLE extra_migration_state (id TEXT)');
  assert.equal((await rpc('CAPTURE','capture',{retirementId})).ok,false);
  await assert.rejects(state.retiredSchedulerHistoryState({id:retirementId}),/migration schema unavailable/);
  await sourceStorage.exec('DROP TABLE extra_migration_state');
  await sourceStorage.exec('CREATE TRIGGER extra_migration_trigger AFTER INSERT ON admissions BEGIN SELECT 1; END');
  assert.equal((await rpc('CAPTURE','capture',{retirementId})).ok,false);
  await sourceStorage.exec('DROP TRIGGER extra_migration_trigger');
  for(const method of ['testKv','testAlarm']){
    await state[method](true);
    assert.equal((await rpc('CAPTURE','capture',{retirementId})).ok,false);
    await assert.rejects(state.retiredSchedulerHistoryState({id:retirementId}),/non-SQL state requires reconciliation/);
    await state[method](false);
  }
  for(const table of ['scheduler_history','scheduler_history_dispatch']){
    await sourceStorage.exec(`ALTER TABLE ${table} ADD COLUMN extra_state TEXT`);
    assert.equal((await rpc('CAPTURE','capture',{retirementId})).ok,false);
    await assert.rejects(state.retiredSchedulerHistoryState({id:retirementId}),/migration schema unavailable/);
    await sourceStorage.exec(`ALTER TABLE ${table} DROP COLUMN extra_state`);
  }
  // A restored or delayed marker can share an outstanding ID without changing
  // the aggregate count. Neither a capture nor source history may ignore it.
  await sourceStorage.exec("INSERT INTO scheduler_history_dispatch VALUES (?,?,NULL,NULL,'legacy')",ids[0],1);
  assert.equal((await state.status()).outstanding,13);assert.equal((await rpc('CAPTURE','capture',{retirementId})).ok,false);
  await assert.rejects(state.retiredSchedulerHistoryState({id:retirementId}),/dispatch requires reconciliation/);
  await sourceStorage.exec('DELETE FROM scheduler_history_dispatch');
  assert.equal((await rpc('CAPTURE','capture',{retirementId})).ok,true);
  const start=await call('begin',{exportId,retirementId});assert.equal(start.ok,true,start.error);assert.equal(start.result.end,2);assert.equal(start.result.unresolved,13);assert.equal(start.result.quiescenceVerified,false);assert.equal(start.result.activationAuthorized,false);
  assert.equal((await call('copy',{exportId,revision:2})).ok,false);
  await sourceStorage.exec('DELETE FROM scheduler_history WHERE revision=2');assert.equal((await call('copy',{exportId,revision:1})).ok,false);await sourceStorage.exec('INSERT INTO scheduler_history VALUES (?,?)',2,snapshots[1]);
  await sourceStorage.exec('UPDATE admissions SET kind=? WHERE id=?','changed',ids[0]);assert.equal((await call('copy',{exportId,revision:1})).ok,false);await sourceStorage.exec('UPDATE admissions SET kind=? WHERE id=?','private-kind',ids[0]);
  const first=await call('copy',{exportId,revision:1});assert.equal(first.ok,true,first.error);assert.deepEqual(await call('copy',{exportId,revision:1}),first);
  const sourceArchive=await mf.getR2Bucket('OPERATIONS_ARCHIVE','source');await sourceArchive.put('scheduler-history/2.json','{}');assert.equal((await call('copy',{exportId,revision:2})).ok,false);await sourceArchive.put('scheduler-history/2.json',JSON.stringify({revision:2,snapshot:snapshots[1]}));
  const second=await call('copy',{exportId,revision:2});assert.equal(second.ok,true,second.error);
  let verify=await call('verifyStart',{exportId});assert.equal(verify.ok,true,verify.error);assert.equal((await call('seal',{exportId,cursor:verify.result.cursor})).ok,false);
  const forged=JSON.parse(verify.result.cursor);forged[3]=2;assert.equal((await call('seal',{exportId,cursor:JSON.stringify(forged)})).ok,false);
  for(let revision=1;revision<=2;revision++){verify=await call('verifyNext',{exportId,cursor:verify.result.cursor});assert.equal(verify.ok,true,verify.error);assert.equal(verify.result.revision,revision);}
  const sealed=await call('seal',{exportId,cursor:verify.result.cursor});assert.equal(sealed.ok,true,sealed.error);assert.equal(sealed.result.sealed,true);assert.equal(sealed.result.activationAuthorized,false);assert.equal((await call('copy',{exportId,revision:1})).ok,false);
  const bucket=await mf.getR2Bucket('EXPORT_ARCHIVE','export');for(const object of (await bucket.list({prefix:`retired-scheduler-export/${exportId}/`})).objects){const text=await(await bucket.get(object.key)).text();assert.equal(text.includes('history-secret'),false);assert.equal(text.includes('private-admission'),false);assert.equal(text.includes('private-kind'),false);}
  // The sealed export remains readable when both source history and original witness are changed.
  await sourceStorage.exec('DELETE FROM scheduler_history');await sourceArchive.delete('scheduler-history/1.json');const qbucket=await mf.getR2Bucket('WITNESS_JOURNAL','witness');await qbucket.delete(`v1-quarantine-provisional/${retirementId}.json`);
  let reader=await call('readStart',{exportId});assert.equal(reader.ok,true,reader.error);assert.deepEqual(reader.result.unresolvedAdmissions,ids.map(id=>({id,epoch:1,kind:id==='\uFEFFleading'?'\uFEFFprivate-kind':'private-kind'})));assert.equal(reader.result.quiescenceVerified,false);
  for(let revision=1;revision<=2;revision++){reader=await call('readNext',{exportId,cursor:reader.result.cursor});assert.equal(reader.ok,true,reader.error);assert.deepEqual(reader.result.record,{revision,snapshot:snapshots[revision-1],archive:JSON.stringify({revision,snapshot:snapshots[revision-1]})});}
  const key=`retired-scheduler-export/${exportId}/revision-000001.json`,saved=await(await bucket.get(key)).text();await bucket.put(key,saved.replace(/.$/,' '));const replay=await call('readStart',{exportId});assert.equal(replay.ok,true);assert.equal((await call('readNext',{exportId,cursor:replay.result.cursor})).ok,false);
 }finally{if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});}
});
