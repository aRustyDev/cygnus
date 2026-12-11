import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

test('private ledger RPC enforces scoped capabilities with real control, ledger and authority',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
 const module=async p=>({type:'ESModule',path:p.replace(/\.ts$/,'.js'),contents:ts.transpileModule(await readFile(new URL(`../${p}`,import.meta.url),'utf8'),opts).outputText.replace(/(from ['"])(\.{1,2}\/[^'"]+)(['"])/g,'$1$2.js$3')});
 const fenceSource=ts.transpileModule(await readFile(new URL('../services/ledger-writer-fence/src/index.ts',import.meta.url),'utf8'),opts).outputText;
 const files=['services/ledger-v2/src/index.ts','services/ledger-v2/src/ledger.ts','services/ledger-v2/src/history-authority.ts','services/ledger-v2/src/reconcile-source.ts','services/shared/v2-migration-target.ts','services/shared/migration-inventory-schema.ts','services/shared/v2-migration-rpc.ts'];
 const modules=[{type:'ESModule',path:'entry.js',contents:`export * from './services/ledger-v2/src/index.js';export default {fetch(){return new Response('not found',{status:404})}};`},...await Promise.all(files.map(module))];
 const vaultFiles=['services/kv-v2/src/index.ts','services/shared/v2-retired-vault-capture.ts','services/kv/src/index.ts','services/shared/v2-source-manifest.ts','services/shared/integrity.ts','services/shared/v2-migration-target.ts','services/shared/migration-inventory-schema.ts','services/ledger-v2/src/reconcile-source.ts'];
 const vaultModules=[{type:'ESModule',path:'vault-entry.js',contents:`export * from './services/kv-v2/src/index.js';export {default as KVWorkerV2} from './services/kv-v2/src/index.js';export default {fetch(){return new Response(null,{status:404})}};`},...await Promise.all(vaultFiles.map(module))];
 const stageModules=await Promise.all(['services/adapter/src/stage-fence-worker.ts','services/adapter/src/stage-fence.ts','services/shared/integrity.ts'].map(module));
 const controlModules=await Promise.all(['services/v2-control/src/index.ts','services/shared/v2-operations-control.ts'].map(module));
 const dispatchModules=await Promise.all(['services/v2-issuer-dispatch/src/index.ts'].map(module));
 const issuerModules=await Promise.all(['services/v2-issuer/src/index.ts','services/shared/integrity.ts','services/shared/v2-issuer-ledger-intent.ts'].map(module));
 // Substitute the hard gate and external transport for this synthetic issuer fixture.
 issuerModules[0].contents=issuerModules[0].contents.replace(/#dispatchGraphVerified\(\)\s*\{\s*return false;\s*\}/,'#dispatchGraphVerified(){return true;}').replaceAll('await fetch(', 'await this.env.TEST_FETCH.fetch(');
 const gateSource=ts.transpileModule(await readFile(new URL('../services/issuer-gate/src/index.ts',import.meta.url),'utf8'),opts).outputText.replace('#activate(', 'activate(')+`\nexport class TestGateAdmin extends WorkerEntrypoint {activate(input){return this.env.GATE.getByName('issuance').activate(input)}}`;
 const external=`export default {async fetch(req){const url=new URL(req.url);if(url.hostname==='api.cloudflare.com'&&req.method==='GET')return Response.json({success:true,result:{id:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',enabled:true,duration:'forever'}});if(url.hostname==='api.cloudflare.com'&&req.method==='POST')return Response.json({success:true,result:{client_id:'synthetic-id',client_secret:'synthetic-secret'}});if(url.hostname==='probe.example')return new Response(null,{status:req.headers.get('CF-Access-Client-Secret')==='synthetic-secret'?200:403});return new Response(null,{status:404})}}`;
 const historyProxy=`import {WorkerEntrypoint} from 'cloudflare:workers';let armed=false,busy=false;export class Proxy extends WorkerEntrypoint{async invoke(rpc){if(armed&&rpc.method==='record'){armed=false;busy=true;await new Promise(r=>setTimeout(r,750));busy=false;}return this.env.HISTORY.invoke(rpc)}}export class Control extends WorkerEntrypoint{arm(){armed=true}ready(){return busy}}`;
 const schedulerProof=`import {WorkerEntrypoint} from 'cloudflare:workers';export class SchedulerProof extends WorkerEntrypoint{assertIssuance(){}}export default {fetch(){return new Response(null,{status:404})}}`;
 const history=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false}}} export default {fetch(){return new Response('ok')}}`;
 const vaultFixture=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';let receiptArmed=false,receiptBusy=false;
export class State extends DurableObject {async bootstrap(x){const h={revision:0,digest:'hmac-sha256:v2:'+'1'.repeat(64),stateDigest:x.stateDigest};await this.ctx.storage.put('head',h);return h}current(){return this.ctx.storage.get('head')}async record(x){const h={revision:x.revision,digest:'hmac-sha256:v2:'+'2'.repeat(64),stateDigest:x.stateDigest};await this.ctx.storage.put('head',h);return h}}
export class History extends WorkerEntrypoint{assertEmptyReady(){}assertRecoveryReady(){}bootstrap(x){return this.env.S.getByName('default').bootstrap(x)}current(){return this.env.S.getByName('default').current()}async record(x){if(receiptArmed){receiptArmed=false;receiptBusy=true;await new Promise(r=>setTimeout(r,750));receiptBusy=false;}return this.env.S.getByName('default').record(x)}arm(){receiptArmed=true}ready(){return receiptBusy}}
export class Provider extends DurableObject {async fetch(req){const path=new URL(req.url).pathname,input=await req.json();if(path==='/stage'){const item={...input};await this.ctx.storage.put('item:'+input.operationId,item);await this.ctx.storage.put('count',(await this.ctx.storage.get('count')??0)+1);if(await this.ctx.storage.get('fail')){await this.ctx.storage.delete('fail');throw Error('provider response lost')}return Response.json({itemId:input.operationId})}if(path==='/read-staged'){return Response.json(await this.ctx.storage.get('item:'+input.itemId))}if(path==='/read'){return Response.json({data:(await this.ctx.storage.get('item:'+input.itemId)).data})}if(path==='/find'){return Response.json(await this.ctx.storage.get('item:'+input.operationId)?{itemId:input.operationId}:null)}throw Error('unexpected provider request')}failNext(){return this.ctx.storage.put('fail',true)}count(){return this.ctx.storage.get('count')}}
export class Adapter extends WorkerEntrypoint{async request(path,data){const r=await this.env.P.getByName('vault').fetch('http://local/'+path,{method:'POST',body:JSON.stringify(data)});return r.json()}findStagedVersion(x){return this.request('find',x)}readVersion(x){return this.request('read',x)}ensureReady(){}}
export default {fetch(){return new Response(null,{status:404})}};`;

 const client=`export default {async fetch(req,env){const {binding,method,input}=await req.json();try{const target=binding==='RAW'?env.LEDGER.getByName('default'):binding==='RAW_HISTORY'?env.LEDGER_HISTORY.getByName('default'):binding==='RAW_VAULT'?env.VAULT_DO.getByName('default'):binding==='RAW_PROVIDER'?env.PROVIDER.getByName('vault'):env[binding];return Response.json({value:(await target[method](...(binding==='ISSUER_IMPL'&&method==='verify'?input:[input])))??null});}catch(e){return Response.json({error:String(e)},{status:409});}}}`;
 const hkey=Buffer.alloc(32,11).toString('base64'),akey=Buffer.alloc(32,12).toString('base64'), namespace='sha256:'+'f'.repeat(64),controlNamespace='sha256:'+'b'.repeat(64);
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
 const keys={VAULT_RPC_KEY:Buffer.alloc(32,21).toString('base64'),ISSUER_RPC_KEY:Buffer.alloc(32,22).toString('base64'),VAULT_RECOVERY_RPC_KEY:Buffer.alloc(32,23).toString('base64'),ISSUER_RECOVERY_RPC_KEY:Buffer.alloc(32,24).toString('base64'),MIGRATION_RPC_KEY:Buffer.alloc(32,25).toString('base64'),HISTORY_RPC_KEY:Buffer.alloc(32,26).toString('base64')};
 const fingerprint=async bytes=>'sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',bytes)).toString('hex');
 const protectedFingerprints={VAULT_INTEGRITY_KEY_FINGERPRINT:await fingerprint(Buffer.alloc(32,36)),ISSUER_INTEGRITY_KEY_FINGERPRINT:await fingerprint(Buffer.alloc(32,36)),VAULT_STATE_KEY_FINGERPRINT:await fingerprint(Buffer.alloc(32,35))};
 const directory=await mkdtemp(join(tmpdir(),'cygnus-ledger-rpc-'));
 const spec={unsafeInspectDurableObjects:true,durableObjectsPersist:join(directory,'do'),r2Persist:join(directory,'r2'),workers:[
  {name:'control-history',modules:true,script:history,compatibilityDate:'2026-11-30'},
  {name:'control',modules:controlModules,compatibilityDate:'2026-11-30',durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{CONTROL_ID:'ledger-test',TARGET_NAMESPACE:controlNamespace,HISTORY_KEY:hkey,ADMISSION_KEY:akey},serviceBindings:{HISTORY:{name:'control-history',entrypoint:'History'}}},
  {name:'ledger-history',modules,compatibilityDate:'2026-11-30',durableObjects:{LEDGER_HISTORY:{className:'LedgerHistoryV2',useSQLite:true}},r2Buckets:{HISTORY_ARCHIVE:'ledger-history'},bindings:{NAMESPACE:namespace,HISTORY_KEY:Buffer.alloc(32,31).toString('base64'),HISTORY_RPC_KEY:keys.HISTORY_RPC_KEY,PROOF_PUBLIC_KEY:publicKey},serviceBindings:{VAULT_PROOF:{name:'control',entrypoint:'V2VaultProof'},ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'}}},
  {name:'ledger-fence',script:fenceSource,modules:true,compatibilityDate:'2026-11-30',durableObjects:{FENCE:{className:'LedgerWriterFence',useSQLite:true}},r2Buckets:{FENCE_ARCHIVE:'ledger-fence-archive'},bindings:{FENCE_ENABLED:'true',FENCE_NAMESPACE:'sha256:'+'c'.repeat(64),FENCE_KEY:Buffer.alloc(32,54).toString('base64')},serviceBindings:{ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'}}},
  {name:'history-proxy',script:historyProxy,modules:true,compatibilityDate:'2026-11-30',serviceBindings:{HISTORY:{name:'ledger-history',entrypoint:'LedgerHistoryWriterV2'}}},
  {name:'ledger',modules,compatibilityDate:'2026-11-30',durableObjects:{LEDGER:{className:'LedgerStateV2',useSQLite:true}},r2Buckets:{ARCHIVE:'ledger-archive'},bindings:{NAMESPACE:namespace,STATE_KEY:Buffer.alloc(32,32).toString('base64'),PROOF_PRIVATE_KEY:privateKey,...keys},serviceBindings:{ISSUER_WRITER_FENCE:{name:'ledger-fence',entrypoint:'LedgerWriterFenceMutation'},LEDGER_HISTORY:{name:'history-proxy',entrypoint:'Proxy'},VAULT_PROOF:{name:'control',entrypoint:'V2VaultProof'},ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'}}},
  {name:'vault-fixture',modules:true,script:vaultFixture,compatibilityDate:'2026-11-30',durableObjects:{S:{className:'State',useSQLite:true},P:{className:'Provider',useSQLite:true}}},
  {name:'stage',modules:stageModules,compatibilityDate:'2026-11-30',durableObjects:{STAGE_FENCE:{className:'StageFenceState',useSQLite:true},BRIDGE:{className:'Provider',scriptName:'vault-fixture'}},r2Buckets:{ARCHIVE:'stage-history'},bindings:{BRIDGE_NAMESPACE:'sha256:'+'0'.repeat(64),BRIDGE_STATE_KEY:Buffer.alloc(32,37).toString('base64'),STAGE_ENABLED:'true',...protectedFingerprints},serviceBindings:{ISSUER_WRITER_FENCE:{name:'ledger-fence',entrypoint:'LedgerWriterFenceMutation'},VAULT_CONTROL:{name:'control',entrypoint:'V2VaultProof'},ISSUER_CONTROL:{name:'control',entrypoint:'V2IssuerProof'},VAULT_STAGE_PROOF:{name:'vault',entrypoint:'OrdinaryStageProof'},ISSUER_STAGE_PROOF:{name:'vault',entrypoint:'IssuerStageProof'}}},
  {name:'vault',modules:vaultModules,compatibilityDate:'2026-11-30',durableObjects:{VAULT:{className:'VaultV2',useSQLite:true}},bindings:{V2_VAULT_NAMESPACE:'sha256:'+'1'.repeat(64),V2_VAULT_STATE_KEY:Buffer.alloc(32,35).toString('base64'),INTEGRITY_KEY:Buffer.alloc(32,36).toString('base64'),V2_VAULT_RECEIPT_SIGNING_KEY:privateKey},serviceBindings:{ISSUER_WRITER_FENCE:{name:'ledger-fence',entrypoint:'LedgerWriterFenceMutation'},V2_VAULT_HISTORY:{name:'vault-fixture',entrypoint:'History'},ADAPTER:{name:'vault-fixture',entrypoint:'Adapter'},V2_LEDGER:{name:'ledger',entrypoint:'LedgerVaultV2'},V2_ISSUER_LEDGER:{name:'ledger',entrypoint:'LedgerIssuerV2'},V2_STAGE:{name:'stage',entrypoint:'VaultStageWriter'},V2_STAGE_RECEIPT:{name:'stage',entrypoint:'IssuerStageReceipt'},V2_LEDGER_RECOVERY:{name:'ledger',entrypoint:'LedgerVaultRecoveryV2'},V2_VAULT_ADMISSIONS:{name:'control',entrypoint:'V2VaultAdmissions'},V2_VAULT_RECONCILE_PROOF:{name:'control',entrypoint:'V2VaultProof'},V2_ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},V2_ISSUER_RECONCILE_PROOF:{name:'control',entrypoint:'V2IssuerProof'}}},
  {name:'external',modules:true,script:external,compatibilityDate:'2026-11-30'},
  {name:'scheduler-proof',modules:true,script:schedulerProof,compatibilityDate:'2026-11-30'},
  {name:'gate',modules:true,script:gateSource,compatibilityDate:'2026-11-30',durableObjects:{GATE:{className:'IssuanceGate',useSQLite:true}},r2Buckets:{ISSUER_DISPATCH_JOURNAL:'issuer-dispatch-journal',ISSUER_TARGET_JOURNAL:'issuer-target-journal'},bindings:{ISSUER_TARGET_FENCE_KEY:Buffer.alloc(32,40).toString('base64'),ISSUER_GENERATION:'1',ISSUER_GATE_PROOF_KEY:Buffer.alloc(32,39).toString('base64')},serviceBindings:{V2_ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},PROVIDER_V2:{name:'issuer',entrypoint:'V2Issuer'}}},
  {name:'issuer',modules:issuerModules,compatibilityDate:'2026-11-30',bindings:{ISSUER_ENABLED:'true',CLOUDFLARE_API_TOKEN:'synthetic-api-token',INTEGRITY_KEY:Buffer.alloc(32,36).toString('base64'),ALLOWED_PROBE_HOSTS:'probe.example'},serviceBindings:{ISSUER_GATE_PROOF:{name:'gate',entrypoint:'IssuerGateProof'},TEST_FETCH:'external',V2_ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},SCHEDULER_PROOF:{name:'scheduler-proof',entrypoint:'SchedulerProof'},RECEIPT_INTENTS:{name:'dispatch',entrypoint:'V2IssuerReceiptIntents'},LEDGER_INTENTS:{name:'dispatch',entrypoint:'V2IssuerLedgerIntents'},V2_LEDGER:{name:'ledger',entrypoint:'LedgerIssuerV2'},ADAPTER:{name:'vault-fixture',entrypoint:'Adapter'},V2_STAGE:{name:'stage',entrypoint:'IssuerStageWriter'},RECEIPTS:{name:'vault',entrypoint:'IssuerKVV2'}}},
  {name:'dispatch',modules:dispatchModules,compatibilityDate:'2026-11-30',durableObjects:{DISPATCH:{className:'Dispatch',useSQLite:true}},bindings:{DISPATCH_ENABLED:'true'},serviceBindings:{ADMISSIONS:{name:'control',entrypoint:'V2IssuerAdmissions'},SCHEDULER_PROOF:{name:'scheduler-proof',entrypoint:'SchedulerProof'},GUARDED_ISSUER:{name:'gate',entrypoint:'GuardedIssuerV2'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{LEDGER:{className:'LedgerStateV2',scriptName:'ledger'},LEDGER_HISTORY:{className:'LedgerHistoryV2',scriptName:'ledger-history'},VAULT_DO:{className:'VaultV2',scriptName:'vault'},PROVIDER:{className:'Provider',scriptName:'vault-fixture'}},serviceBindings:{VAULT_HISTORY_CONTROL:{name:'vault-fixture',entrypoint:'History'},FENCE_SEAL:{name:'ledger-fence',entrypoint:'LedgerWriterFenceSeal'},HISTORY_PROXY:{name:'history-proxy',entrypoint:'Control'},GATE_ADMIN:{name:'gate',entrypoint:'TestGateAdmin'},DISPATCHER:{name:'dispatch',entrypoint:'V2IssuerDispatch'},ISSUER_IMPL:{name:'issuer',entrypoint:'V2Issuer'},ROTATION:{name:'vault',entrypoint:'RotationKVV2'},ISSUER_KV:{name:'vault',entrypoint:'IssuerKVV2'},STAGE_VAULT:{name:'stage',entrypoint:'VaultStageWriter'},STAGE_ISSUER:{name:'stage',entrypoint:'IssuerStageWriter'},KV:{name:'vault',entrypoint:'KVWorkerV2'},HISTORY_WRITER:{name:'ledger-history',entrypoint:'LedgerHistoryWriterV2'},ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},VA:{name:'control',entrypoint:'V2VaultAdmissions'},IA:{name:'control',entrypoint:'V2IssuerAdmissions'},VAULT:{name:'ledger',entrypoint:'LedgerVaultV2'},ISSUER:{name:'ledger',entrypoint:'LedgerIssuerV2'},VREC:{name:'ledger',entrypoint:'LedgerVaultRecoveryV2'},IREC:{name:'ledger',entrypoint:'LedgerIssuerRecoveryV2'}}},
 ]};
 const options=convertV4MiniflareOptions(spec);
 const mf=new Miniflare(options);
 const call=async(binding,method,input)=>{const res=await (await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input:method==='begin' && ['ADMISSIONS','ISSUER','VAULT','IA','VA'].includes(binding) ? {...input,expectedEpoch:input?.expectedEpoch??2} : input})});return {status:res.status,body:await res.json()};};
 const action=async(step,id,fields)=>'sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,id,...fields])))).toString('hex');
 try{
  assert.equal((await call('ADMIN','bootstrap',{})).status,200);
 assert.equal((await call('GATE_ADMIN','activate',{id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',expectedGeneration:0,expectedEpoch:0})).status,200);
  const storage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'}),before=JSON.parse([...(await storage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state);
  const fields=['cygnus.v2-operations.control-event.v2','ledger-test',controlNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]], key=await crypto.subtle.importKey('raw',Buffer.from(hkey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
  await (await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/ledger-test/0000000000000001.json',body);await storage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
  // Inspection creates a synthetic metadata table. Disable it before the real
  // ledger initializes so namespace preflight sees the actual runtime state.
  const stageId=(await mf.getDurableObjectNamespace('STAGE_FENCE','stage')).idFromName('vault').toString();
  const stageHash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v2-bridge-target.v1',stageId])));
  spec.workers.find(x=>x.name==='stage').bindings.BRIDGE_NAMESPACE='sha256:'+Buffer.from(stageHash).toString('hex');
  await mf.setOptions(convertV4MiniflareOptions({...spec,unsafeInspectDurableObjects:false}));
  const identity={id:'vault-bootstrap',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)};
  const adm=(await call('VA','begin',identity)).body.value;assert.ok(adm);
  assert.equal((await call('RAW','invoke',{role:'vault',method:'bootstrapEmpty',input:adm,mac:'0'.repeat(64)})).status,409);
  assert.equal((await call('RAW','bootstrapMigration',{})).status,409);
  const fakeHistory={role:'history',method:'bootstrap',input:{stateDigest:'hmac-sha256:v2:'+'0'.repeat(64),admission:adm},mac:'0'.repeat(64)};
  assert.equal((await call('RAW_HISTORY','invoke',fakeHistory)).status,409);
  assert.equal((await call('HISTORY_WRITER','invoke',fakeHistory)).status,409);
  assert.equal((await call('RAW_HISTORY','bootstrap',fakeHistory.input)).status,409);
  assert.equal((await call('ISSUER','nextRevision',{admission:adm})).status,409);
  const boot=await call('VAULT','bootstrapEmpty',adm);assert.equal(boot.status,200,JSON.stringify(boot));assert.equal((await call('VA','finish',adm)).status,200);
  const vaultBoot=await call('RAW_VAULT','bootstrapEmpty',{});assert.equal(vaultBoot.status,200,JSON.stringify(vaultBoot));
  for (const [method,input] of [
    ['reserve',{path:'raw',operationId:'raw-write',digest:null,kind:'write'}],
    ['commit',{path:'raw',operationId:'raw-write',itemId:'raw-item',digest:'hmac-sha256:v2:'+'c'.repeat(64)}],
    ['beginStage',{path:'raw',operationId:'raw-write'}],
    ['cancelUnstarted',{path:'raw',operationId:'raw-write'}],
    ['recoverValue',{path:'raw'}],
  ]) {
    const rejected=await call('RAW_VAULT',method,input);
    assert.equal(rejected.status,409,method);
    assert.match(rejected.body.error,/legacy .*disabled/,method);
  }
  const valueWrite=await call('KV','write',{path:'application',requestId:'kv-operation',data:{value:'secret'}});assert.equal(valueWrite.status,200,JSON.stringify(valueWrite));
  const valueRead=await call('KV','read',{path:'application'});assert.equal(valueRead.status,200,JSON.stringify(valueRead));assert.equal(valueRead.body.value.data.value,'secret');
  const write=(await call('VA','begin',{...identity,id:'vault-write'})).body.value;
  const pub={admission:write,operationId:'write',path:'secret',version:1,itemId:'item',digest:'hmac-sha256:v2:'+'c'.repeat(64)};
  let revision=(await call('VAULT','nextRevision',{admission:write})).body.value;
  let x=await call('VAULT','preparePublication',{...pub,expectedRevision:revision,intentDigest:await action('vault-prepare-publication','write',['secret',1,'item',pub.digest])});assert.equal(x.status,200,JSON.stringify(x));
  revision=(await call('VAULT','nextRevision',{admission:write})).body.value;
  x=await call('VAULT','completePublication',{...pub,expectedRevision:revision,intentDigest:await action('vault-complete-publication','write',['secret',1,'item',pub.digest])});assert.equal(x.status,200,JSON.stringify(x));
  assert.equal((await call('VAULT','publicationHighWater',{admission:write,path:'secret'})).body.value,1);
  const deletion={admission:write,operationId:'deletion',path:'secret',version:1,deletedAt:'2026-11-30T00:00:00.000Z'};
  revision=(await call('VAULT','nextRevision',{admission:write})).body.value;
  x=await call('VAULT','prepareDeletion',{...deletion,expectedRevision:revision,intentDigest:await action('vault-prepare-deletion','deletion',['secret',1,deletion.deletedAt])});assert.equal(x.status,200,JSON.stringify(x));
  revision=(await call('VAULT','nextRevision',{admission:write})).body.value;
  const deleteIntent=await action('vault-complete-deletion','deletion',['secret',1,deletion.deletedAt]);
  assert.equal((await call('VAULT','completeDeletion',{...deletion,expectedRevision:revision+1,intentDigest:deleteIntent})).status,409);
  x=await call('VAULT','completeDeletion',{...deletion,expectedRevision:revision,intentDigest:deleteIntent});assert.equal(x.status,200,JSON.stringify(x));
  assert.equal((await call('VA','finish',write)).status,200);
  await mf.setOptions(convertV4MiniflareOptions({...spec,unsafeInspectDurableObjects:false}));
  assert.equal((await call('ROTATION','markManaged',{path:'managed',requestId:'manage'})).status,200);
  assert.equal((await call('ROTATION','reserveRotation',{path:'managed',jobId:'job'})).status,200);
  const issuer=(await call('IA','begin',{id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'b'.repeat(64)})).body.value;
  assert.equal((await call('VAULT','nextRevision',{admission:issuer})).status,409);
  const credential={client_id:'id',client_secret:'issuer-secret'},integrity=await crypto.subtle.importKey('raw',Buffer.alloc(32,36),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const secretDigest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',integrity,new TextEncoder().encode(JSON.stringify(['cygnus-secret-integrity-v2','managed',1,'rotation-receipt:job',credential])))).toString('hex');
  assert.equal((await call('VAULT_HISTORY_CONTROL','arm',{})).status,200);
  const receiptPending=call('ISSUER_KV','recordIssuerReceipt',{admission:issuer,path:'managed',jobId:'job',version:1,digest:secretDigest});
  let receiptHeld=false;for(let n=0;n<100;n++){if((await call('VAULT_HISTORY_CONTROL','ready',{})).body.value){receiptHeld=true;break;}await new Promise(r=>setTimeout(r,5));}assert.equal(receiptHeld,true);
  assert.equal((await call('FENCE_SEAL','seal',{admission:issuer})).status,409);
  const receipt=await receiptPending;assert.equal(receipt.status,200,JSON.stringify(receipt));
  assert.equal((await call('ISSUER','reserveIssuerCapacity',{admission:issuer,jobId:'other',path:'managed',version:1,expectedRevision:3,intentDigest:'sha256:'+'0'.repeat(64)})).status,409);
  revision=(await call('ISSUER','nextRevision',{admission:issuer})).body.value;
  const capacity={admission:issuer,jobId:'job',path:'managed',version:1,expectedRevision:revision,intentDigest:await action('capacity','job',['managed',1])};
  x=await call('ISSUER','reserveIssuerCapacity',capacity);assert.equal(x.status,200,JSON.stringify(x));
  revision=(await call('ISSUER','nextRevision',{admission:issuer})).body.value;
  const claim={admission:issuer,jobId:'job',path:'managed',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',expectedRevision:revision,intentDigest:await action('claim','job',['managed',1,'a'.repeat(32),'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'])};
  x=await call('ISSUER','claimIssue',claim);assert.equal(x.status,200,JSON.stringify(x));assert.equal(x.body.value,true);
  const staged={admission:issuer,operationId:'job',path:'managed',version:1,data:credential};
  assert.equal((await call('STAGE_VAULT','stage',staged)).status,409);
  assert.equal((await call('STAGE_ISSUER','stage',{...staged,data:{...credential,client_secret:'altered'}})).status,409);
  x=await call('STAGE_ISSUER','stage',staged);assert.equal(x.status,200,JSON.stringify(x));assert.equal(x.body.value.itemId,'job');
  x=await call('STAGE_ISSUER','stage',staged);assert.equal(x.status,200,JSON.stringify(x));assert.equal((await call('RAW_PROVIDER','count',{})).body.value,2);
  revision=(await call('ISSUER','nextRevision',{admission:issuer})).body.value;
  x=await call('ISSUER','recordReceipt',{admission:issuer,jobId:'job',digest:secretDigest,expectedRevision:revision,intentDigest:await action('receipt','job',[secretDigest])});assert.equal(x.status,200,JSON.stringify(x));
  revision=(await call('ISSUER','nextRevision',{admission:issuer})).body.value;
  x=await call('ISSUER','completeIssue',{admission:issuer,jobId:'job',expectedRevision:revision,intentDigest:await action('complete','job',[])});assert.equal(x.status,200,JSON.stringify(x));
  assert.equal((await call('IA','finish',issuer)).status,200);
  const itemDigest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',integrity,new TextEncoder().encode(JSON.stringify(['cygnus-secret-integrity-v2','managed',1,'job',credential])))).toString('hex');
  x=await call('ROTATION','promoteRotation',{path:'managed',jobId:'job',itemId:'job',digest:itemDigest});assert.equal(x.status,200,JSON.stringify(x));
  x=await call('KV','read',{path:'managed'});assert.equal(x.status,200,JSON.stringify(x));assert.deepEqual(x.body.value.data,credential);

  // Real issuer and dispatch, with synthetic Cloudflare and bridge provider.
  const actualJob='12345678-1234-1234-1234-123456789abc', actualPath='actual-issuer';
  assert.equal((await call('ROTATION','markManaged',{path:actualPath,requestId:'manage-actual'})).status,200);
  assert.equal((await call('ROTATION','reserveRotation',{path:actualPath,jobId:actualJob})).status,200);
  const issuance={jobId:actualJob,path:actualPath,version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://probe.example/',previousExpiresAt:Date.now()+300000,refreshSeconds:60};
  x=await call('DISPATCHER','issue',issuance);assert.equal(x.status,200,JSON.stringify(x));
  const issued=x.body.value;assert.equal(issued.itemId,actualJob);
  x=await call('ISSUER_IMPL','verify',[issuance,issued.itemId]);assert.equal(x.status,200,JSON.stringify(x));assert.equal(x.body.value.digest,issued.digest);
  assert.equal((await call('DISPATCHER','issue',issuance)).status,409);
  assert.equal((await call('RAW_PROVIDER','count',{})).body.value,3);
  x=await call('ROTATION','promoteRotation',{path:actualPath,jobId:actualJob,itemId:issued.itemId,digest:issued.digest});assert.equal(x.status,200,JSON.stringify(x));
  x=await call('KV','read',{path:actualPath});assert.equal(x.status,200,JSON.stringify(x));assert.deepEqual(x.body.value.data,{client_id:'synthetic-id',client_secret:'synthetic-secret'});

  // A separate unresolved job exercises maintenance reconciliation without
  // altering the successfully promoted rotation above.
  assert.equal((await call('ROTATION','markManaged',{path:'managed-2',requestId:'manage-2'})).status,200);
  assert.equal((await call('ROTATION','reserveRotation',{path:'managed-2',jobId:'job-2'})).status,200);
  const pendingIssuer=(await call('IA','begin',{id:'issuer:job-2',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'d'.repeat(64)})).body.value;
  revision=(await call('ISSUER','nextRevision',{admission:pendingIssuer})).body.value;
  x=await call('ISSUER','reserveIssuerCapacity',{admission:pendingIssuer,jobId:'job-2',path:'managed-2',version:1,expectedRevision:revision,intentDigest:await action('capacity','job-2',['managed-2',1])});assert.equal(x.status,200,JSON.stringify(x));
  revision=(await call('ISSUER','nextRevision',{admission:pendingIssuer})).body.value;
  const pendingClaim={admission:pendingIssuer,jobId:'job-2',path:'managed-2',version:1,accountId:'a'.repeat(32),serviceTokenId:'cccccccc-cccc-cccc-cccc-cccccccccccc',expectedRevision:revision,intentDigest:await action('claim','job-2',['managed-2',1,'a'.repeat(32),'cccccccc-cccc-cccc-cccc-cccccccccccc'])};
  assert.equal((await call('HISTORY_PROXY','arm',{})).status,200);
  const pendingWrite=call('ISSUER','claimIssue',pendingClaim);let held=false;for(let n=0;n<100;n++){if((await call('HISTORY_PROXY','ready',{})).body.value){held=true;break;}await new Promise(r=>setTimeout(r,5));}assert.equal(held,true);
  assert.equal((await call('FENCE_SEAL','seal',{admission:pendingIssuer})).status,409);
  x=await pendingWrite;assert.equal(x.status,200,JSON.stringify(x));assert.equal(x.body.value,true);
  const sealed=await call('FENCE_SEAL','seal',{admission:pendingIssuer});assert.equal(sealed.status,200,JSON.stringify(sealed.body));assert.deepEqual(sealed.body.value,{issuerLedgerWritesDrained:true,quiescenceProven:false,successorAuthorized:false});
  const blockedReceipt=await call('ISSUER_KV','recordIssuerReceipt',{admission:pendingIssuer,path:'managed-2',jobId:'job-2',version:1,digest:secretDigest});assert.equal(blockedReceipt.status,409);assert.match(blockedReceipt.body.error,/ledger writer fence unavailable/);
  const afterSeal=await call('ISSUER','recordReceipt',{admission:pendingIssuer,jobId:'job-2',digest:secretDigest,expectedRevision:revision+1,intentDigest:await action('receipt','job-2',[secretDigest])});assert.equal(afterSeal.status,409);assert.match(afterSeal.body.error,/ledger writer fence unavailable/);
  assert.equal((await call('RAW','invoke',{role:'issuer',method:'completeIssue',input:{admission:issuer,jobId:'job'},mac:'0'.repeat(64)})).status,409);
  assert.equal((await call('VREC','reconcile',{admission:pendingIssuer,expectedRevision:revision,step:'claim',intentDigest:pendingClaim.intentDigest})).status,409);
  assert.equal((await call('ISSUER','reconcile',{admission:pendingIssuer,expectedRevision:revision,step:'claim',intentDigest:pendingClaim.intentDigest})).status,409);
  assert.equal((await call('RESTORE','pause',{})).status,200);
  x=await call('IREC','reconcile',{admission:pendingIssuer,expectedRevision:revision,step:'claim',intentDigest:pendingClaim.intentDigest});assert.equal(x.status,200,JSON.stringify(x));
  assert.equal((await call('IREC','reconcile',{admission:pendingIssuer,expectedRevision:revision,step:'claim',intentDigest:'sha256:'+'0'.repeat(64)})).status,409);
  assert.equal((await call('RESTORE','status',{})).body.value.outstanding,1);
 }finally{await mf.dispose();await rm(directory,{recursive:true,force:true});}
});
