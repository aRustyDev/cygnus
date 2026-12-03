import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

// This fixture injects only a synthetic activation journal entry; production has
// no activation RPC. All admissions and named Worker entrypoints are real.
test('real v2 Operations migration lease is private, durable and non-activating', async () => {
  const opts = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
  const load = async file => ts.transpileModule(await readFile(new URL(file, import.meta.url), 'utf8'), opts).outputText;
  const main = (await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'", "'../../shared/v2-operations-control.js'");
  const historyKey = Buffer.alloc(32, 11).toString('base64'), admissionKey = Buffer.alloc(32, 12).toString('base64');
  const targetNamespace = 'sha256:' + 'b'.repeat(64);
  const fakeHistory = `import {WorkerEntrypoint} from 'cloudflare:workers'; export class History extends WorkerEntrypoint { current(){return {revision:12,digest:'hmac-sha256:v2:'+ 'e'.repeat(64),anchorId:'anchor-one',restoreAuthorized:false};}} export default {fetch(){return new Response('test')}};`;
  const client = `export default {async fetch(req,env){const {binding,method,input}=await req.json(); try{const service=binding==='RAW'?env.RAW.getByName('control'):env[binding];return Response.json({value:(await service[method](input))??null});}catch(e){return Response.json({error:String(e)},{status:409});}}}`;
  const mf = new Miniflare(convertV4MiniflareOptions({ unsafeInspectDurableObjects:true, workers:[
    {name:'history',modules:true,script:fakeHistory,compatibilityDate:'2026-11-30'},
    {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}], durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{RAW:{className:'ControlState',scriptName:'control'}},serviceBindings:{MIGRATION:{name:'control',entrypoint:'V2MigrationGate'},ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},ADMISSIONS:{name:'control',entrypoint:'V2SchedulerAdmissions'},ISSUER:{name:'control',entrypoint:'V2IssuerAdmissions'},VAULT:{name:'control',entrypoint:'V2VaultAdmissions'},PROOF:{name:'control',entrypoint:'V2SchedulerProof'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'}}}
  ]}));
  const call = async (binding,method,input) => {const worker=await mf.getWorker('client'); const res=await worker.fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})}); return {status:res.status,body:await res.json()};};
  try {
    assert.equal((await call('ADMIN','bootstrap',{})).status,200);
    const id='migration-lease',capability='cap:v1:'+'a'.repeat(64), contextDigest='hmac-sha256:v2:'+'c'.repeat(64),evidenceDigest='hmac-sha256:v2:'+'d'.repeat(64);
    const acquired=await call('MIGRATION','acquire',{id,capability,contextDigest}); assert.equal(acquired.status,200,JSON.stringify(acquired.body));
    const lease={id,capability,contextDigest,epoch:acquired.body.value.epoch};
    assert.equal((await call('MIGRATION','assert',lease)).status,200);
    assert.equal((await call('MIGRATION','assert',{...lease,capability:'cap:v1:'+'b'.repeat(64)})).status,409);
    assert.equal((await call('MIGRATION','assert',{...lease,contextDigest:'hmac-sha256:v2:'+'f'.repeat(64)})).status,409);
    assert.equal((await call('RESTORE','assertRestore',{id,epoch:lease.epoch})).status,409);
    assert.equal((await call('ADMISSIONS','begin',{id:'other',kind:'scheduler-configure',capability:'cap:v1:'+'b'.repeat(64)})).status,409);
    assert.equal((await call('MIGRATION','bindEvidence',{...lease,evidenceDigest})).status,200);
    assert.equal((await call('MIGRATION','assertEvidence',{...lease,evidenceDigest})).status,200);
    assert.equal((await call('MIGRATION','bindEvidence',{...lease,evidenceDigest:'hmac-sha256:v2:'+'f'.repeat(64)})).status,409);
    await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
    assert.equal((await call('MIGRATION','assertEvidence',{...lease,evidenceDigest})).status,200);
    // Signed migration evidence and a held lease are never release authority.
    for (const method of ['release','activate','resume','unseal','clear','consumeRelease']) {
      const forbidden=await call('MIGRATION',method,{...lease,evidenceDigest,attested:true});
      assert.equal(forbidden.status,409,method);
      assert.match(forbidden.body.error,/not a function|does not implement|not implemented|not found|not exist/i,method);
    }
    // The owning raw Durable Object has no hidden release method either. An
    // invented proof or a wrong-scope Worker binding cannot unlock admissions.
    for (const method of ['releaseMigration','consumeMigrationRelease','activate','resume','release']) {
      const forbidden=await call('RAW',method,{...lease,evidenceDigest,topologyVerified:true,revocationVerified:true});
      assert.equal(forbidden.status,409,method);
      assert.match(forbidden.body.error,/not a function|does not implement|not implemented|not found|not exist/i,method);
    }
    assert.equal((await call('MIGRATION','assertEvidence',{...lease,evidenceDigest})).status,200);
    assert.equal((await call('ISSUER','begin',{id:'issuer-race',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'9'.repeat(64)})).status,409);
    assert.equal((await call('VAULT','begin',{id:'vault-race',kind:'vault-v2-mutation',capability:'cap:v1:'+'8'.repeat(64)})).status,409);
    assert.equal((await call('MIGRATION','acquire',{id:'different',capability,contextDigest})).status,409);
    const status=await call('RESTORE','status',{}); assert.equal(status.body.value.maintenance,true); assert.equal(status.body.value.restoreLease,null);
  } finally { await mf.dispose(); }
});
