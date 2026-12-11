import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {migrationImports} from './migration-test-imports.mjs';
import {namespace,sourceNamespace,controlNamespace,lease,retirementId,observation} from './fixtures/retired-ledger-stage-data.mjs';

const code=await readFile(new URL('../services/ledger-v2/src/ledger.ts',import.meta.url),'utf8');
const js=ts.transpileModule(migrationImports(code),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {V2Ledger}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const key=Buffer.alloc(32,9).toString('base64');
const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64');
function storage(){
 const db=new DatabaseSync(':memory:');
 return {db,async getAlarm(){return null},async list(){return new Map()},sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows,one:()=>{if(rows.length!==1)throw Error('not one');return rows[0]}}}},transactionSync(fn){db.exec('BEGIN');try{const value=fn();db.exec('COMMIT');return value}catch(e){db.exec('ROLLBACK');throw e}}};
}
function bucket(){
 const objects=new Map();return {objects,async get(key){const body=objects.get(key);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body}},async head(key){return objects.has(key)?{}:null},async put(key,body,options){assert.equal(options.onlyIf.get('If-None-Match'),'*');if(objects.has(key))return null;objects.set(key,body);return {}},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit}}};
}
function fixture(){
 const s=storage(),archive=bucket(),current=observation(),gate={async assertEpoch(){},async assertReconcile(){}},history={async assertBootstrapReady(){},async current(){throw Error('unused')},async bootstrap(){throw Error('unused')},async bootstrapReconcile(){throw Error('unused')},async record(){throw Error('unused')},async recordReconcile(){throw Error('unused')}};
 let allowed=true;
 const retired={sourceNamespace,controlNamespace,async actualTargetIdentity(){return namespace},async read(input,target){if(!allowed || target!==namespace || JSON.stringify(input.lease)!==JSON.stringify(lease))throw Error('lease');return structuredClone(current)},async assertBound(input,value,target){if(!allowed || target!==namespace || JSON.stringify(input.lease)!==JSON.stringify(lease) || JSON.stringify(value)!==JSON.stringify(current))throw Error('binding');return {matched:true,targetNamespace:target,sourceNamespace,controlNamespace,retirementId,captureCommitment:current.captureCommitment,currentSourceVerified:false,quiescenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false}}};
 const ledger=new V2Ledger(s,gate,history,archive,namespace,key,privateKey,undefined,retired);
 return {s,archive,ledger,current,retired,deny(){allowed=false}};
}
const input={lease,retirementId};
const vaultAdmission={id:'vault',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'e'.repeat(64)};
test('read-only inspection distinguishes interrupted and restored states without authorizing retry',async()=>{
 const f=fixture(),put=f.archive.put;
 try{
  const empty=await f.ledger.inspectRetiredStage(input);assert.equal(empty.phase,'empty');assert.equal(empty.safeToRetry,false);assert.equal(f.s.db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE type='table'").get().n,0);
  await f.ledger.prepareRetired(input);assert.equal((await f.ledger.inspectRetiredStage(input)).phase,'pending');
  f.archive.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement')};await assert.rejects(f.ledger.commitRetired(input),/outcome unknown/);
  assert.equal((await f.ledger.inspectRetiredStage(input)).phase,'pending_with_stage');f.archive.put=put;
  await f.ledger.commitRetired(input);const matched=await f.ledger.inspectRetiredStage(input);assert.equal(matched.phase,'staged');assert.equal(matched.safeToRetry,false);assert.equal(matched.restoreAuthorized,false);assert.equal(matched.activationAuthorized,false);
  f.s.db.exec('DELETE FROM ledger_publications; DELETE FROM ledger_attempts; DELETE FROM ledger_migration_intent');
  assert.equal((await f.ledger.inspectRetiredStage(input)).phase,'local_missing');
  await assert.rejects(f.ledger.bootstrapEmpty(vaultAdmission),/retired staging exists/);
 }finally{f.s.db.close()}
});
test('inspection detects intent-only state and rejects changed evidence or journal',async()=>{
 const f=fixture(),put=f.archive.put;
 try{
  f.archive.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement')};await assert.rejects(f.ledger.prepareRetired(input),/intent write outcome unknown/);f.archive.put=put;
  assert.equal((await f.ledger.inspectRetiredStage(input)).phase,'intent_only');
  f.archive.objects.set(`v2-ledger-retired-staging/${namespace}/intent.json`,'tampered');await assert.rejects(f.ledger.inspectRetiredStage(input),/differs/);
  f.deny();await assert.rejects(f.ledger.inspectRetiredStage(input));
 }finally{f.s.db.close()}
});
test('inspection remains read-only and rejects a journal change during the bound check',async()=>{
 const f=fixture();try{
  await f.ledger.prepareRetired(input);await f.ledger.commitRetired(input);
  const changes=f.s.db.prepare('SELECT total_changes() n').get().n,before=[...f.archive.objects.entries()];
  assert.equal((await f.ledger.inspectRetiredStage(input)).phase,'staged');
  assert.equal(f.s.db.prepare('SELECT total_changes() n').get().n,changes);assert.deepEqual([...f.archive.objects.entries()],before);
  const proof=f.retired.assertBound;f.retired.assertBound=async(...args)=>{const result=await proof(...args);f.archive.objects.delete(`v2-ledger-retired-staging/${namespace}/stage.json`);return result};
  await assert.rejects(f.ledger.inspectRetiredStage(input));
 }finally{f.s.db.close()}
});
test('retired ledger stages native rows but cannot create a live head or bootstrap',async()=>{
 const f=fixture();
 try{
  await assert.rejects(f.ledger.verifyRetiredStage(input),/unavailable/);
  await f.ledger.prepareRetired(input);
  const result=await f.ledger.commitRetired(input);
  assert.deepEqual(result,{staged:true,sourceAuthenticated:false,currentSourceVerified:false,quiescenceVerified:false,identityImported:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false});
  assert.equal(f.s.db.prepare('SELECT COUNT(*) n FROM ledger_publications').get().n,1);
  assert.equal(f.s.db.prepare('SELECT COUNT(*) n FROM ledger_attempts WHERE settled=1').get().n,1);
  assert.equal(f.s.db.prepare('SELECT COUNT(*) n FROM ledger_head').get().n,0);
  assert.equal(f.s.db.prepare('SELECT phase FROM ledger_migration_intent').get().phase,'retired_staged');
  const body=f.archive.objects.get(`v2-ledger-retired-staging/${namespace}/stage.json`);assert.equal(body.includes(lease.capability),false);assert.equal(body.includes('item'),false);
  const checked=await f.ledger.verifyRetiredStage(input);assert.equal(checked.matched,true);assert.equal(checked.activationAuthorized,false);
  assert.equal(f.archive.objects.get(`v2-ledger-retired-staging/${namespace}/stage.json`),body);
  await assert.rejects(f.ledger.bootstrapEmpty(vaultAdmission),/retired staging exists/);
  assert.deepEqual(await f.ledger.commitRetired(input),result);
  f.deny();await assert.rejects(f.ledger.commitRetired(input));
 }finally{f.s.db.close()}
});
test('preparation is resumable without committing or authorizing a Ledger head',async()=>{
 const f=fixture();
 try{
  await assert.rejects(f.ledger.commitRetired(input),/unavailable/);
  const prepared=await f.ledger.prepareRetired(input);
  assert.equal(prepared.prepared,true);assert.equal(prepared.activationAuthorized,false);
  assert.equal(f.archive.objects.size,1);
  assert.equal(f.s.db.prepare('SELECT phase FROM ledger_migration_intent').get().phase,'retired_pending');
  assert.equal(f.s.db.prepare('SELECT COUNT(*) n FROM ledger_head').get().n,0);
  await assert.rejects(f.ledger.verifyRetiredStage(input),/unavailable/);
  assert.deepEqual(await f.ledger.prepareRetired(input),prepared);
  assert.equal((await f.ledger.commitRetired(input)).staged,true);
 }finally{f.s.db.close()}
});
test('a lost intent acknowledgement before local preparation stops instead of reinitializing',async()=>{
 const f=fixture(),put=f.archive.put;try{
  f.archive.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement')};
  await assert.rejects(f.ledger.prepareRetired(input),/intent write outcome unknown/);
  f.archive.put=put;
  assert.equal(f.s.db.prepare('SELECT COUNT(*) n FROM ledger_migration_intent').get().n,0);
  await assert.rejects(f.ledger.prepareRetired(input),/not fresh/);
  await assert.rejects(f.ledger.bootstrapEmpty(vaultAdmission),/retired staging exists/);
 }finally{f.s.db.close()}
});
test('a rollback after preparation remains fenced by the independent intent',async()=>{
 const f=fixture();try{
  await f.ledger.prepareRetired(input);
  f.s.db.exec('DELETE FROM ledger_publications; DELETE FROM ledger_attempts; DELETE FROM ledger_migration_intent');
  await assert.rejects(f.ledger.prepareRetired(input),/not fresh/);
  await assert.rejects(f.ledger.bootstrapEmpty(vaultAdmission),/retired staging exists/);
 }finally{f.s.db.close()}
});
test('each Ledger phase performs one observation and one binding check',async()=>{
 const f=fixture();let reads=0,proofs=0;const read=f.retired.read,proof=f.retired.assertBound;
 f.retired.read=async(...args)=>{reads++;return read(...args)};
 f.retired.assertBound=async(...args)=>{proofs++;return proof(...args)};
 try{
  for(const method of ['prepareRetired','commitRetired','verifyRetiredStage']){
   reads=proofs=0;await f.ledger[method](input);assert.equal(reads,1);assert.equal(proofs,1);
  }
 }finally{f.s.db.close()}
});
test('lost archive acknowledgement resumes exactly, while a restored empty target stays stopped',async()=>{
 const f=fixture(),put=f.archive.put;
 try{
  await f.ledger.prepareRetired(input);
  f.archive.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement')};
  await assert.rejects(f.ledger.commitRetired(input),/outcome unknown/);
  assert.equal(f.s.db.prepare('SELECT phase FROM ledger_migration_intent').get().phase,'retired_pending');
  await assert.rejects(f.ledger.verifyRetiredStage(input),/unavailable/);
  assert.equal(f.archive.objects.size,2);
  f.archive.put=put;assert.equal((await f.ledger.commitRetired(input)).staged,true);
  f.s.db.exec('DELETE FROM ledger_publications; DELETE FROM ledger_attempts; DELETE FROM ledger_migration_intent');
  await assert.rejects(f.ledger.prepareRetired(input),/not fresh/);
  await assert.rejects(f.ledger.bootstrapEmpty(vaultAdmission),/retired staging exists/);
 }finally{f.s.db.close()}
});
test('retired staging rejects changed lease, local rows, source evidence and a missing retained record',async()=>{
 for(const mutate of [
  f=>{f.s.db.exec("UPDATE ledger_publications SET item_id='changed'")},
  f=>{f.s.db.exec('UPDATE ledger_migration_intent SET state_digest=NULL')},
  f=>{f.current.vaultSnapshot=f.current.vaultSnapshot+' '},
  f=>{f.retired.controlNamespace='sha256:'+'f'.repeat(64)},
  f=>{f.archive.objects.clear()},
 ]){
  const f=fixture();try{await f.ledger.prepareRetired(input);await f.ledger.commitRetired(input);mutate(f);await assert.rejects(f.ledger.commitRetired(input));}finally{f.s.db.close()}
 }
 const f=fixture();try{await f.ledger.prepareRetired(input);await f.ledger.commitRetired(input);await assert.rejects(f.ledger.commitRetired({...input,lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)}}));}finally{f.s.db.close()}
});
test('an uncertain issuer attempt is never installed into the native Ledger',async()=>{
 const f=fixture();
 try{
  const snapshot=JSON.parse(f.current.operationsSnapshot),tables=new Map(snapshot[1]);
  tables.get('issuer_attempts')[0].settled=0;
  f.current.operationsSnapshot=JSON.stringify(snapshot);
  await assert.rejects(f.ledger.prepareRetired(input),/retired projection unavailable/);
  assert.equal(f.s.db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE type='table'").get().n,0);
  assert.equal(f.archive.objects.size,0);
 }finally{f.s.db.close()}
});
test('retired staging rejects a proof for a different target before writing',async()=>{
 const f=fixture(),assertBound=f.retired.assertBound;
 try{
  f.retired.assertBound=async(...args)=>({...await assertBound(...args),targetNamespace:'sha256:'+'f'.repeat(64)});
  await assert.rejects(f.ledger.prepareRetired(input),/retired proof unavailable/);
  assert.equal(f.s.db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE type='table'").get().n,0);
  assert.equal(f.archive.objects.size,0);
 }finally{f.s.db.close()}
});
