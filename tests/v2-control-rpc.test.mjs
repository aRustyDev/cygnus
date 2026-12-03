import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

// This fixture injects only a synthetic activation journal entry; production has
// no activation RPC. All admissions and named Worker entrypoints are real.
test('real v2 control Worker enforces exclusive capability admissions over RPC', async () => {
  const opts = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
  const load = async file => ts.transpileModule(await readFile(new URL(file, import.meta.url), 'utf8'), opts).outputText;
  const main = (await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'", "'../../shared/v2-operations-control.js'");
  const historyKey = Buffer.alloc(32, 11).toString('base64'), admissionKey = Buffer.alloc(32, 12).toString('base64');
  const targetNamespace = 'sha256:' + 'b'.repeat(64);
  const fakeHistory = `import {WorkerEntrypoint} from 'cloudflare:workers'; export class History extends WorkerEntrypoint { current(){return {revision:12,digest:'hmac-sha256:v2:'+ 'e'.repeat(64),anchorId:'anchor-one',restoreAuthorized:false};}} export default {fetch(){return new Response('test')}};`;
  const client = `export default {async fetch(req,env){const {binding,method,input}=await req.json(); try{return Response.json({value:(await env[binding][method](input))??null});}catch(e){return Response.json({error:String(e)},{status:409});}}}`;
  const mf = new Miniflare(convertV4MiniflareOptions({ unsafeInspectDurableObjects:true, workers:[
    {name:'history',modules:true,script:fakeHistory,compatibilityDate:'2026-11-30'},
    {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}], durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey,ADMISSION_INDEX_KEY:Buffer.alloc(32,13).toString('base64'),ADMISSION_COMPACTION_ENABLED:'true'},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},COMPACTOR:{name:'control',entrypoint:'V2AdmissionCompactor'},ADMISSIONS:{name:'control',entrypoint:'V2SchedulerAdmissions'},PROOF:{name:'control',entrypoint:'V2SchedulerProof'},ISSUER:{name:'control',entrypoint:'V2IssuerAdmissions'},ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},VAULT:{name:'control',entrypoint:'V2VaultAdmissions'},VAULT_PROOF:{name:'control',entrypoint:'V2VaultProof'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'}}}
  ]}));
  const call = async (binding,method,input) => {const worker=await mf.getWorker('client'); const res=await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input:method==='begin' && ['ADMISSIONS','ISSUER','VAULT','IA','VA'].includes(binding) ? {...input,expectedEpoch:input?.expectedEpoch??2} : input})}); return {status:res.status,body:await res.json()};};
  try {
    assert.equal((await call('ADMIN','bootstrap',{})).status,200);
    const cap='cap:v1:'+'a'.repeat(64), other='cap:v1:'+'b'.repeat(64);
    assert.equal((await call('ADMISSIONS','begin',{id:'one',kind:'scheduler-start',capability:cap})).status,409);
    const storage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'});
    const before=JSON.parse([...(await storage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state);
    const fields=['cygnus.v2-operations.control-event.v2','control-one',targetNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
    const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
    const body=JSON.stringify([...fields,digest]);
    await (await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/control-one/0000000000000001.json',body);
    await storage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    // Inject only a test crash boundary: persisted pending action, before R2 write.
    const pendingCapability='cap:v1:'+'d'.repeat(64);
    const verifierKey=await crypto.subtle.importKey('raw',Buffer.from(admissionKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const verifier='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',verifierKey,new TextEncoder().encode(JSON.stringify(['cygnus.v2-operations.admission-verifier.v1','control-one','scheduler-v2','scheduler-start','reconcile-one',2,pendingCapability])))).toString('hex');
    const running=JSON.parse([...(await storage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state);
    const pending={kind:'begin',id:'reconcile-one',admissionKind:'scheduler-start',owner:'scheduler-v2',admissionEpoch:2,verifier};
    await storage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...running,pending}));
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    const pendingReq={id:'reconcile-one',kind:'scheduler-start',capability:pendingCapability};
    assert.equal((await call('ADMISSIONS','lookup',pendingReq)).status,409);
    assert.equal((await call('ADMISSIONS','reconcile',{...pendingReq,capability:cap})).status,409);
    assert.deepEqual((await call('ADMISSIONS','reconcile',pendingReq)).body.value,{state:'active',epoch:2});
    assert.equal((await call('ADMISSIONS','finish',{...pendingReq,epoch:2})).status,200);
    const input={id:'one',kind:'scheduler-start',capability:cap};
    const begin=await call('ADMISSIONS','begin',input); assert.equal(begin.status,200); const admission=begin.body.value;
    assert.deepEqual(admission,{...input,epoch:2});
    assert.equal((await call('ADMISSIONS','begin',{...input,capability:other})).status,409);
    assert.equal((await call('ADMISSIONS','begin',{id:'two',kind:'scheduler-v2-history-drain',capability:other})).status,409);
    assert.equal((await call('PROOF','assertHistory',admission)).status,409);
    assert.equal((await call('ADMISSIONS','finish',{...admission,capability:other})).status,409);
    assert.equal((await call('ISSUER','begin',{id:'issuer-one',kind:'issuer-v2-dispatch',capability:other})).status,409);
    assert.equal((await call('ISSUER','finish',admission)).status,409);
    assert.equal((await call('ISSUER_PROOF','assertEpoch',admission)).status,409);
    assert.equal((await call('ADMISSIONS','finish',admission)).status,200);
    const activeVaultRequest={id:'vault-active',kind:'vault-v2-mutation',capability:cap};
    const activeVault=(await call('VAULT','begin',activeVaultRequest)).body.value;
    assert.equal((await call('VAULT_PROOF','assertEpoch',activeVault)).status,200);
    assert.equal((await call('ISSUER','begin',{id:'blocked-issuer',kind:'issuer-v2-dispatch',capability:other})).status,409);
    assert.equal((await call('ISSUER','finish',activeVault)).status,409);
    assert.equal((await call('VAULT','finish',activeVault)).status,200);
    const issuerRequest={id:'issuer-one',kind:'issuer-v2-dispatch',capability:other};
    // Simulate losing the committed begin response: retain only request data.
    assert.equal((await call('ISSUER','begin',issuerRequest)).status,200);
    const issuer={...issuerRequest,epoch:2};
    assert.equal((await call('ISSUER_PROOF','assertEpoch',issuer)).status,200);
    const vaultRequest={id:'vault-one',kind:'vault-v2-mutation',capability:cap};
    assert.equal((await call('VAULT','begin',vaultRequest)).status,409);
    assert.equal((await call('VAULT_PROOF','assertEpoch',issuer)).status,409);
    assert.equal((await call('VAULT','finish',issuer)).status,409);
    assert.equal((await call('ISSUER_PROOF','finish',issuer)).status,409);
    assert.equal((await call('ADMISSIONS','finish',issuer)).status,409);
    assert.equal((await call('ADMISSIONS','begin',{id:'three',kind:'scheduler-start',capability:cap})).status,409);
    assert.equal((await call('RESTORE','pause',{})).body.value.outstanding,1);
    assert.equal((await call('ISSUER_PROOF','assertEpoch',issuer)).status,409);
    assert.equal((await call('ISSUER','begin',{...issuerRequest,capability:cap})).status,409);
    assert.equal((await call('ISSUER','begin',{...issuerRequest,id:'new-after-pause'})).status,409);
    const recovered=await call('ISSUER','begin',issuerRequest);
    assert.equal(recovered.status,200); assert.deepEqual(recovered.body.value,issuer);
    assert.equal((await call('RESTORE','acquireRestore',{id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).status,409);
    assert.equal((await call('ISSUER','finish',recovered.body.value)).status,200);
    assert.equal((await call('ISSUER','finish',issuer)).status,200);
    assert.deepEqual((await call('VAULT','lookup',vaultRequest)).body.value,{state:'absent'});
    assert.deepEqual((await call('VAULT','cancel',vaultRequest)).body.value,{state:'cancelled',epoch:3});
    assert.equal((await call('VAULT','begin',vaultRequest)).status,409);
    assert.equal((await call('VAULT_PROOF','cancel',vaultRequest)).status,409);
    assert.equal((await call('RESTORE','status',{})).body.value.outstanding,0);
    assert.deepEqual((await call('ISSUER','lookup',issuerRequest)).body.value,{state:'completed',epoch:2});
    assert.equal((await call('ISSUER','cancel',issuerRequest)).status,409);
    const absent={id:'never-started',kind:'issuer-v2-dispatch',capability:cap};
    assert.deepEqual((await call('ISSUER','lookup',absent)).body.value,{state:'absent'});
    assert.deepEqual((await call('ISSUER','cancel',absent)).body.value,{state:'cancelled',epoch:3});
    assert.deepEqual((await call('ISSUER','cancel',absent)).body.value,{state:'cancelled',epoch:3});
    assert.deepEqual((await call('ISSUER','lookup',absent)).body.value,{state:'cancelled',epoch:3});
    assert.equal((await call('ISSUER','begin',absent)).status,409);
    assert.equal((await call('ISSUER_PROOF','lookup',absent)).status,409);
    assert.equal((await call('ISSUER','begin',issuerRequest)).status,409);
    assert.equal((await call('ADMISSIONS','compact',input)).status,409);
    assert.equal((await call('COMPACTOR','enable',{})).status,200);
    assert.deepEqual((await call('COMPACTOR','compact',{id:'one'})).body.value,{compacted:true,quiescenceVerified:false});
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    assert.deepEqual((await call('ADMISSIONS','lookup',input)).body.value,{state:'completed',epoch:2});
    assert.equal((await call('ADMISSIONS','finish',admission)).status,200);
    assert.equal((await call('COMPACTOR','compact',{id:'one'})).status,200);
    const lease=(await call('RESTORE','acquireRestore',{id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).body.value;
    const duringRestore={id:'restore-intent',kind:'issuer-v2-dispatch',capability:cap,restoreId:lease.id,restoreEpoch:lease.epoch};
    assert.equal((await call('ISSUER','cancel',duringRestore)).status,409);
    assert.equal((await call('ISSUER','cancelUnderRestore',{...duringRestore,restoreId:'wrong'})).status,409);
    assert.deepEqual((await call('ISSUER','cancelUnderRestore',duringRestore)).body.value,{state:'cancelled',epoch:lease.epoch});
    assert.equal((await call('ISSUER','begin',duringRestore)).status,409);
    assert.deepEqual((await call('RESTORE','assertRestore',{id:lease.id,epoch:lease.epoch})).body.value,lease);
  } finally { await mf.dispose(); }
});

test('real v2 control stages legacy tombstones through a reentrant gate proof over RPC',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),opts).outputText;
 const main=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
 const ctx='hmac-sha256:v2:'+'c'.repeat(64),evidence='hmac-sha256:v2:'+'d'.repeat(64),capability='cap:v1:'+'a'.repeat(64),lease={id:'lease',epoch:1,capability};
 const sourceRows=Array.from({length:17},(_,i)=>({id:'legacy-'+String(i).padStart(2,'0'),epoch:1,kind:'old',completed:1}));sourceRows.push({id:'source-migration',epoch:2,kind:'scheduler-history-recovery',completed:0});
 const bundle={fields:{operationsDigest:'sha256:'+'1'.repeat(64)},operationsSnapshot:JSON.stringify(['cygnus.v1-ledger-inventory.v2',[['admissions',sourceRows]]])};
 const proof=`import {WorkerEntrypoint} from 'cloudflare:workers';export class Proof extends WorkerEntrypoint{async assertRetiredBound(x){if(JSON.stringify(x.bundle)!==this.env.BUNDLE)throw Error('bundle');await this.env.GATE.assertRetirementEvidence({...x.lease,contextDigest:this.env.CONTEXT,evidenceDigest:this.env.EVIDENCE});}} export class Witness extends WorkerEntrypoint{observe(x){if(JSON.stringify(x.bundle)!==this.env.BUNDLE)throw Error('bundle');return {observed:true,unresolvedAdmissions:1,topologyVerified:false,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};}} export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}} export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,result:await env[x.binding][x.method](x.input)});}catch(e){return Response.json({ok:false,error:String(e)});}}};`;
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'proof',compatibilityDate:'2026-11-30',modules:true,script:proof,bindings:{BUNDLE:JSON.stringify(bundle),CONTEXT:ctx,EVIDENCE:evidence},serviceBindings:{GATE:{name:'control',entrypoint:'V2MigrationGate'}}},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:'sha256:'+'b'.repeat(64),HISTORY_KEY:Buffer.alloc(32,11).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,12).toString('base64')},serviceBindings:{HISTORY:{name:'proof',entrypoint:'History'},RETIRED_PROOF:{name:'proof',entrypoint:'Proof'},RETIREMENT_WITNESS:{name:'proof',entrypoint:'Witness'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{BOOT:{name:'control',entrypoint:'V2OperationsBootstrap'},GATE:{name:'control',entrypoint:'V2MigrationGate'},IMPORT:{name:'control',entrypoint:'V2LegacyAdmissionImport'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'}}},
 ]}));
 try{
  const worker=await mf.getWorker('client'),call=async(binding,method,input)=>await (await worker.fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json();
  assert.equal((await call('BOOT','bootstrap',{})).ok,true);
  assert.equal((await call('GATE','acquire',{id:lease.id,capability,contextDigest:ctx})).ok,true);
  assert.equal((await call('GATE','bindEvidence',{...lease,contextDigest:ctx,evidenceDigest:evidence})).ok,true);
  const request={lease,bundle,retirementId:'11111111-1111-4111-8111-111111111111',offset:0};
  const first=await call('IMPORT','stage',request);assert.equal(first.ok,true,first.error);assert.equal(first.result.nextOffset,8);assert.equal(first.result.activationAuthorized,false);
  const partial=await call('RESTORE','status',{});assert.equal(partial.result.quiescenceVerified,false);assert.equal(partial.result.migrationActive,true);
  await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});assert.deepEqual(await call('IMPORT','stage',request),first);
  let offset=first.result.nextOffset,last=first.result;while(offset<first.result.total){const result=await call('IMPORT','stage',{...request,offset});assert.equal(result.ok,true,result.error);last=result.result;offset=last.nextOffset;}
  assert.equal(last.complete,true);assert.equal(last.unresolved,1);const status=await call('RESTORE','status',{});assert.equal(status.result.legacyUnresolved,1);assert.equal(status.result.quiescenceVerified,false);
  for(const method of ['activate','release','resolve'])assert.equal((await call('IMPORT',method,request)).ok,false);
 } finally {await mf.dispose();}
});

test('closed control imports the full retired Operations inventory through private RPC',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),opts).outputText;
 const main=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
 const sourceNamespace='sha256:'+'a'.repeat(64),targetNamespace='sha256:'+'b'.repeat(64),commitment='hmac-sha256:v2:'+'c'.repeat(64),retirementId='33333333-3333-4333-8333-333333333333';
 const rows=Array.from({length:13},(_,i)=>({id:'legacy-'+String(i).padStart(2,'0'),epoch:1,kind:'gateway'}));
 const capture={retained:true,provisional:true,sourceNamespace,retirementId,commitment,unresolvedAdmissions:rows,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};
 const inventoryNames=['vault_publications','vault_deletions','issuer_attempts','quarantined_targets','bootstrap_sessions','admissions','retirement','retirement_admissions','bridge_cutovers','restore_previews','recovery_manifests','control','token_registry','token_writers','token_replay'];
 const registry=[{id:'1'.repeat(64),generation:3},{id:'2'.repeat(64),generation:5}];
 const inventory=inventoryNames.map(name=>[name,name==='token_registry'?registry:name==='token_replay'?[{id:1,cursor:'',next_generation:5}]:[]]);
 const observation={bookmark:'bookmark',epoch:2,maintenance:true,outstanding:13,snapshot:JSON.stringify(['cygnus.v1-ledger-inventory.v2',inventory]),retirementArchive:'private archive'};
 const fake=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}} export class Witness extends WorkerEntrypoint{read(){return JSON.parse(this.env.CAPTURE)}} export class Inventory extends WorkerEntrypoint{read(){return {capture:JSON.parse(this.env.CAPTURE),observation:JSON.parse(this.env.OBSERVATION)}}} export class Source extends WorkerEntrypoint{sourceIdentity(){return this.env.SOURCE} observe(){return JSON.parse(this.env.OBSERVATION)}} export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,result:await env[x.binding][x.method](x.input)});}catch{return Response.json({ok:false});}}};`;
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'fake',compatibilityDate:'2026-11-30',modules:true,script:fake,bindings:{CAPTURE:JSON.stringify(capture),OBSERVATION:JSON.stringify(observation),SOURCE:sourceNamespace}},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control',LEGACY_INVENTORY_JOURNAL:'inventory'},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:targetNamespace,HISTORY_KEY:Buffer.alloc(32,11).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,12).toString('base64'),ADMISSION_INDEX_KEY:Buffer.alloc(32,13).toString('base64'),QUARANTINE_IMPORT_ENABLED:'true',QUARANTINE_SOURCE_NAMESPACE:sourceNamespace,LEGACY_INVENTORY_ENABLED:'true',LEGACY_INVENTORY_KEY:Buffer.alloc(32,14).toString('base64')},serviceBindings:{HISTORY:{name:'fake',entrypoint:'History'},QUARANTINE_WITNESS:{name:'fake',entrypoint:'Witness'},LEGACY_INVENTORY_CAPTURE:{name:'fake',entrypoint:'Inventory'},LEGACY_INVENTORY_SOURCE:{name:'fake',entrypoint:'Source'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{BOOT:{name:'control',entrypoint:'V2OperationsBootstrap'},GATE:{name:'control',entrypoint:'V2MigrationGate'},QUARANTINE:{name:'control',entrypoint:'V2QuarantineImport'},INVENTORY:{name:'control',entrypoint:'V2LegacyOperationsInventory'},STATUS:{name:'control',entrypoint:'V2OperationsRestore'}}},
 ]}));
 try{
  const worker=await mf.getWorker('client'),call=async(binding,method,input)=>await(await worker.fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json();
  const lease={id:'lease',epoch:1,capability:'cap:v1:'+'d'.repeat(64),contextDigest:commitment,evidenceDigest:commitment};
  assert.equal((await call('BOOT','bootstrap',{})).ok,true);
  assert.equal((await call('GATE','acquire',lease)).ok,true);
  assert.equal((await call('GATE','bindEvidence',lease)).ok,true);
  assert.equal((await call('INVENTORY','import',{lease,retirementId})).ok,false);
  const unavailable=await call('INVENTORY','importWithStatus',{lease,retirementId});
  assert.equal(unavailable.result.imported,false);assert.equal(unavailable.result.activationAuthorized,false);
  for(const offset of [0,8])assert.equal((await call('QUARANTINE','import',{lease,retirementId,offset})).ok,true);
  assert.equal((await call('INVENTORY','import',{lease,retirementId})).result.imported,true);
  await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
  assert.equal((await call('INVENTORY','verify',{lease,retirementId})).result.matched,true);
  const context=await call('INVENTORY','context',{lease,retirementId});
  assert.equal(context.ok,true);assert.equal(context.result.sourceNamespace,sourceNamespace);assert.equal(context.result.controlNamespace,targetNamespace);assert.equal(context.result.captureCommitment,commitment);assert.deepEqual(context.result.capture,capture);assert.deepEqual(context.result.observation,observation);assert.equal(context.result.activationAuthorized,false);
  assert.equal((await call('INVENTORY','context',{lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)},retirementId})).ok,false);
  const identity=await call('INVENTORY','identityRegistry',{lease,retirementId,after:'',limit:1});
  assert.equal(identity.ok,true);assert.deepEqual(identity.result.entries,[registry[0]]);assert.equal(identity.result.nextAfter,registry[0].id);assert.equal(identity.result.legacyCredentialsUsable,false);
  assert.equal((await call('INVENTORY','identityRegistry',{lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)},retirementId,after:'',limit:1})).ok,false);
  assert.equal((await call('INVENTORY','verify',{lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)},retirementId})).ok,false);
  const storage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'});
  await storage.exec('UPDATE v2_control_admissions SET kind=? WHERE id=?','changed',rows[0].id);
  assert.equal((await call('INVENTORY','verify',{lease,retirementId})).ok,false);
  await storage.exec('UPDATE v2_control_admissions SET kind=? WHERE id=?',rows[0].kind,rows[0].id);
  assert.equal((await call('INVENTORY','verify',{lease,retirementId})).result.matched,true);
  // Model a restored SQLite snapshot from before import, while R2 still retains the journal.
  const savedInventory=[...(await storage.exec('SELECT state FROM v2_legacy_operations_inventory WHERE id=1'))][0].state;
  await storage.exec('DELETE FROM v2_legacy_operations_inventory WHERE id=1');
  await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
  assert.equal((await call('INVENTORY','verify',{lease,retirementId})).ok,false);
  const replay=await call('INVENTORY','importWithStatus',{lease,retirementId});
  assert.equal(replay.result.imported,false);assert.equal(replay.result.activationAuthorized,false);
  assert.equal([...(await storage.exec('SELECT state FROM v2_legacy_operations_inventory WHERE id=1'))].length,0);
  await storage.exec('INSERT INTO v2_legacy_operations_inventory (id,state) VALUES (1,?)',savedInventory);
  assert.equal((await call('INVENTORY','verify',{lease,retirementId})).result.matched,true);
  const status=await call('STATUS','status',{});assert.equal(status.result.maintenance,true);assert.equal(status.result.legacyUnresolved,13);
 }finally{await mf.dispose();}
});
