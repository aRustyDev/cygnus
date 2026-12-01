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
    {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}], durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},ADMISSIONS:{name:'control',entrypoint:'V2SchedulerAdmissions'},PROOF:{name:'control',entrypoint:'V2SchedulerProof'},ISSUER:{name:'control',entrypoint:'V2IssuerAdmissions'},ISSUER_PROOF:{name:'control',entrypoint:'V2IssuerProof'},VAULT:{name:'control',entrypoint:'V2VaultAdmissions'},VAULT_PROOF:{name:'control',entrypoint:'V2VaultProof'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'}}}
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
    const lease=(await call('RESTORE','acquireRestore',{id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).body.value;
    const duringRestore={id:'restore-intent',kind:'issuer-v2-dispatch',capability:cap,restoreId:lease.id,restoreEpoch:lease.epoch};
    assert.equal((await call('ISSUER','cancel',duringRestore)).status,409);
    assert.equal((await call('ISSUER','cancelUnderRestore',{...duringRestore,restoreId:'wrong'})).status,409);
    assert.deepEqual((await call('ISSUER','cancelUnderRestore',duringRestore)).body.value,{state:'cancelled',epoch:lease.epoch});
    assert.equal((await call('ISSUER','begin',duringRestore)).status,409);
    assert.deepEqual((await call('RESTORE','assertRestore',{id:lease.id,epoch:lease.epoch})).body.value,lease);
  } finally { await mf.dispose(); }
});
