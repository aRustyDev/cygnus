import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const schemaSource=await readFile(new URL('../services/shared/migration-inventory-schema.ts',import.meta.url),'utf8');
const schemaJs=ts.transpileModule(schemaSource,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const schemaUrl=`data:text/javascript;base64,${Buffer.from(schemaJs).toString('base64')}`;
const source=(await readFile(new URL('../services/ledger-v2/src/reconcile-source.ts',import.meta.url),'utf8')).replace("'../../shared/migration-inventory-schema'",JSON.stringify(schemaUrl));
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {reconcileLegacySource,planLegacyLedgerImport,validateTargetIdentifiers,planRetiredLedgerProjection}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const domain=(name,t)=>JSON.stringify([name,Object.entries(t)]);
const digest='hmac-sha256:v2:'+'a'.repeat(64);
const pub={operation_id:'op',path:'p',version:1,item_id:'item',digest};
const proof={operationId:'op',path:'p',version:1,itemId:'item',digest};
function fixture(){
  const operations={vault_publications:[{...pub,completed:1}],vault_deletions:[],issuer_attempts:[],quarantined_targets:[],bootstrap_sessions:[],admissions:[],retirement:[],retirement_admissions:[],bridge_cutovers:[],restore_previews:[],recovery_manifests:[],control:[{id:1,epoch:1,maintenance:1}],token_registry:[],token_writers:[],token_replay:[{id:1,cursor:'',next_generation:0}]};
  const vault={paths:[{path:'p',current_version:1,managed:0}],versions:[{path:'p',version:1,item_id:'item',digest,created_at:'t',deleted_at:null}],pending:[],audit_outbox:[],operations:[{operation_id:'op',path:'p',version:1,digest}],stage_attempts:[],rotation_receipts:[],publication_outbox:[],deletion_outbox:[],quarantined_paths:[]};
  const archive=[['publications/op/prepared.json',JSON.stringify({...proof,phase:'prepared'})],['publications/op/completed.json',JSON.stringify({...proof,phase:'completed'})]];
  return {operations,vault,archive,encode(){return {operationsSnapshot:domain('cygnus.v1-ledger-inventory.v2',operations),operationsArchive:JSON.stringify(['cygnus.v1-ledger-archive.v1',archive]),vaultSnapshot:domain('cygnus.v2-vault-state.v1',vault)};}};
}
test('direct publications, receipt-only archives and unknown outcomes reconcile as metadata',()=>{
  const f=fixture();
  f.operations.admissions.push({id:'admission',epoch:4,kind:'issuer',completed:1});
  f.operations.issuer_attempts.push({job_id:'job',path:'p',account_id:'a',token_id:'t',admission_id:'admission',created_at:'2026-01-01',settled:0,version:2});
  f.vault.rotation_receipts.push({operation_id:'job',path:'p',version:2,digest});
  f.archive.push(['issuance/job/attempt.json',JSON.stringify({jobId:'job',path:'p',version:2,accountId:'a',serviceTokenId:'t',admissionId:'admission',epoch:4})],['issuance/job/receipt.json',JSON.stringify({jobId:'job',digest})]);
  assert.equal(reconcileLegacySource(f.encode()).unresolvedAttempts,1);
  const plan=planLegacyLedgerImport(f.encode());
  assert.equal(plan.attempts[0].settled,0);assert.equal(plan.attempts[0].receipt,digest);assert.equal(plan.publications[0].item_id,'item');
  f.archive[3][1]=JSON.stringify({jobId:'job',digest:'changed'});
  assert.throws(()=>reconcileLegacySource(f.encode()),/archive record differs/);
});
test('unsupported local records and malformed receipt fail closed before planning',()=>{
  for(const table of ['retirement','retirement_admissions','restore_previews','recovery_manifests','bridge_cutovers']) {
    const f=fixture();f.operations[table].push({id:'not-imported'});
    assert.throws(()=>planLegacyLedgerImport(f.encode()),/unsupported nonempty|schema differs/);
  }
  for(const table of ['publication_outbox','deletion_outbox','audit_outbox']) {
    const f=fixture();f.vault[table].push({id:'not-imported'});
    assert.throws(()=>planLegacyLedgerImport(f.encode()),/unsupported nonempty|schema differs/);
  }
  const f=fixture();f.operations.admissions.push({id:'a',epoch:1,kind:'issuer',completed:1});f.operations.issuer_attempts.push({job_id:'j',path:'p',account_id:'a',token_id:'t',admission_id:'a',created_at:'2026-01-01',settled:0,version:2});
  f.vault.rotation_receipts.push({operation_id:'j',path:'p',version:2,digest:'not-keyed'});
  f.archive.push(['issuance/j/attempt.json',JSON.stringify({jobId:'j',path:'p',version:2,accountId:'a',serviceTokenId:'t',admissionId:'a',epoch:1})]);
  assert.throws(()=>planLegacyLedgerImport(f.encode()),/valid issuer attempt/);
});
test('bootstrap archive is an alternate proof for old publications and deletions',()=>{
  const f=fixture(),snap={path:'p',currentVersion:1,managed:false,versions:[{operationId:'op',version:1,itemId:'item',digest,createdAt:'t',deletedAt:'2026-01-01'}]};
  f.vault.versions[0].deleted_at='2026-01-01';
  f.operations.vault_deletions.push({operation_id:'bootstrap-delete:id:1',path:'p',version:1,deleted_at:'2026-01-01',completed:1});
  f.operations.bootstrap_sessions.push({id:'id',path:'p',evidence:'e',reason:'r',operator:'a',request_id:'q',epoch:1,state:'committed',snapshot:JSON.stringify(snap),commit_operator:'b',commit_request_id:'z'});
  f.archive.splice(0,2,['bootstraps/id/preview.json',JSON.stringify({id:'id',evidence:'e',reason:'r',operator:'a',requestId:'q',epoch:1,snapshot:snap})],['bootstraps/id/commit.json',JSON.stringify({id:'id',evidence:'e',reason:'r',epoch:1,operator:'b',requestId:'z',attested:true,snapshot:snap})]);
  assert.equal(reconcileLegacySource(f.encode()).quarantines,0);
  f.vault.versions[0].item_id='different';assert.throws(()=>reconcileLegacySource(f.encode()),/publication differs/);
});
test('unexplained archive evidence and unrecorded tombstones fail closed',()=>{
  const f=fixture();f.archive.push(['publications/unknown/completed.json','{}']);
  assert.throws(()=>reconcileLegacySource(f.encode()),/unreconciled/);f.archive.pop();
  f.vault.versions[0].deleted_at='2026-01-01';assert.throws(()=>reconcileLegacySource(f.encode()),/tombstone/);
});
test('pending rotations fail closed until v2 capacity reservations can be reconstructed',()=>{
  const f=fixture();f.vault.paths.push({path:'managed',current_version:0,managed:1});
  f.vault.pending.push({path:'managed',version:1,operation_id:'pending',digest:null,kind:'rotation',created_at:'2026-01-01'});
  assert.throws(()=>planLegacyLedgerImport(f.encode()),/unsupported pending rotation capacity/);
});
test('token state is retained in capture but unsupported identity import stays closed',()=>{
  const f=fixture(),id='a'.repeat(64);
  f.operations.token_registry.push({id,generation:1});f.operations.token_replay[0].next_generation=1;
  assert.equal(reconcileLegacySource(f.encode()).unresolvedAttempts,0);
  assert.throws(()=>planLegacyLedgerImport(f.encode()),/unsupported identity token state import/);
  assert.throws(()=>validateTargetIdentifiers(f.encode()),/unsupported identity token state import/);
  f.operations.token_registry[0].generation=2;assert.throws(()=>reconcileLegacySource(f.encode()),/invalid token registry generation/);
  f.operations.token_registry[0].generation=1;f.operations.token_writers.push({token_id:id,admission_id:'unresolved'});
  assert.throws(()=>reconcileLegacySource(f.encode()),/unsupported unresolved token writers/);
  f.operations.token_writers=[];f.operations.token_registry=[];assert.throws(()=>planLegacyLedgerImport(f.encode()),/unsupported identity token state import/);
});
test('source preflight rejects token identifiers the v2 issuer cannot use',()=>{
  const f=fixture();
  f.operations.issuer_attempts.push({job_id:'job',path:'p',account_id:'a'.repeat(32),token_id:'b'.repeat(36),admission_id:'issuer:job',created_at:'2026-01-01',settled:1,version:2});
  assert.throws(()=>validateTargetIdentifiers(f.encode()),/target issuer token unavailable/);
  f.operations.issuer_attempts[0].token_id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  assert.doesNotThrow(()=>validateTargetIdentifiers(f.encode()));
});
test('signed inventory parser rejects unexpected fields instead of retaining their contents',()=>{
  const f=fixture();f.vault.versions[0].extra_secret='never-include-this';
  assert.throws(()=>planLegacyLedgerImport(f.encode()),error=>/schema differs/.test(String(error)) && !String(error).includes('never-include-this'));
});

function retiredFixture(){
  const f=fixture(),retirementId='33333333-3333-4333-8333-333333333333';
  const unresolved=Array.from({length:13},(_,i)=>({id:`legacy-${String(i).padStart(2,'0')}`,epoch:1,kind:'gateway'}));
  const retired={id:retirementId,epoch:2,reason:'retired',operator:'operator',requestId:'request',createdAt:'2026-01-01',admissions:unresolved,disposition:'unresolved',resumeAuthorized:false};
  const evidence=JSON.stringify(retired);f.operations.control[0].epoch=2;
  f.operations.admissions.push(...unresolved.map(x=>({...x,completed:0})),{id:'issuer-admission',epoch:1,kind:'issuer',completed:1});
  f.operations.retirement.push({id:retirementId,epoch:2,reason:'retired',operator:'operator',request_id:'request',created_at:'2026-01-01',state:'archived',evidence});
  f.operations.retirement_admissions.push(...unresolved);
  f.operations.token_registry.push(...Array.from({length:7},(_,i)=>({id:String(i+1).repeat(64),generation:i+1})));
  f.operations.token_replay[0].next_generation=14;
  f.operations.issuer_attempts.push({job_id:'job',path:'p',account_id:'a'.repeat(32),token_id:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admission_id:'issuer-admission',created_at:'2026-01-01',settled:1,version:1});
  f.vault.rotation_receipts.push({operation_id:'job',path:'p',version:1,digest});
  f.archive.push(['issuance/job/attempt.json',JSON.stringify({jobId:'job',path:'p',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admissionId:'issuer-admission',epoch:1})],['issuance/job/receipt.json',JSON.stringify({jobId:'job',digest})],[`retirements/${retirementId}.json`,evidence]);
  return {...f,retirementId,unresolved,input(){return {...f.encode(),retirementId,unresolvedAdmissions:unresolved};}};
}

test('retired projection validates Vault and archive while preserving unresolved admissions and identity history as non-authorizing evidence',()=>{
  const f=retiredFixture(),result=planRetiredLedgerProjection(f.input());
  assert.equal(result.projection.publications.length,1);assert.equal(result.projection.attempts.length,1);
  assert.equal(result.projection.attempts[0].receipt,digest);assert.equal(result.unresolvedAdmissions,13);
  assert.equal(result.legacyRegistryEntries,7);assert.equal(result.legacyGenerationHighWater,14);
  for(const key of ['sourceAuthenticated','identityImported','quiescenceVerified','importAuthorized','restoreAuthorized','activationAuthorized'])assert.equal(result[key],false);
  assert.throws(()=>planLegacyLedgerImport(f.encode()),/unsupported nonempty retirement/);
});

test('retired projection rejects changed admissions, missing evidence, active token writers and mismatched Vault state',()=>{
  for(const mutate of [
    f=>{f.unresolved.pop();},
    f=>{f.operations.retirement_admissions[0].kind='changed';},
    f=>{f.archive.pop();},
    f=>{f.operations.token_writers.push({token_id:'1'.repeat(64),admission_id:'uncertain'});},
    f=>{f.operations.token_registry[0].generation=15;},
    f=>{f.vault.versions[0].item_id='different';},
    f=>{f.archive[0][1]='{}';},
  ]){
    const f=retiredFixture();mutate(f);assert.throws(()=>planRetiredLedgerProjection(f.input()));
  }
});

test('retired projection retains an uncertain issuer attempt without authorizing its import',()=>{
  const f=retiredFixture();f.operations.issuer_attempts[0].settled=0;
  const result=planRetiredLedgerProjection(f.input());
  assert.equal(result.projection.attempts[0].settled,0);
  assert.equal(result.importAuthorized,false);assert.equal(result.activationAuthorized,false);
});
