import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

// The synthetic activation is test-only: production has no activation RPC.
// The Dispatch and Operations implementations and inter-Worker RPCs are real.
test('maintenance reconciles lost issuer begin and failed pre-dispatch proof against real Operations', async () => {
  const opts = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
  const load = async p => ts.transpileModule(await readFile(new URL(p, import.meta.url), 'utf8'), opts).outputText;
  const main = (await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'", "'../../shared/v2-operations-control.js'");
  const control = await load('../services/shared/v2-operations-control.ts');
  const dispatch = (await load('../services/v2-issuer-dispatch/src/index.ts')) + `\nexport class TestDispatch extends Dispatch {debugState(){return this.ctx.storage.get('state')} async simulateLegacy(){const s=await this.ctx.storage.get('state');delete s.expectedEpoch;s.phase='beginning';await this.ctx.storage.put('state',s)}} export class Inspect extends WorkerEntrypoint {read(input){return this.env.DISPATCH.getByName(input.jobId).debugState()} legacy(input){return this.env.DISPATCH.getByName(input.jobId).simulateLegacy()}}`;
  const historyKey = Buffer.alloc(32, 11).toString('base64'), admissionKey = Buffer.alloc(32, 12).toString('base64'), targetNamespace = 'sha256:'+'b'.repeat(64);
  const history = `import {WorkerEntrypoint} from 'cloudflare:workers'; export class History extends WorkerEntrypoint {current(){return {revision:12,digest:'hmac-sha256:v2:'+ 'e'.repeat(64),anchorId:'anchor-one',restoreAuthorized:false}}} export default {fetch(){return new Response('test')}}`;
  const shim = `import {WorkerEntrypoint} from 'cloudflare:workers'; export class Admissions extends WorkerEntrypoint {runningEpoch(){return this.env.REAL.runningEpoch()} fencedAbsent(x){return this.env.REAL.fencedAbsent(x)} async begin(x){if(this.env.LOSE_BEGIN==='before')throw Error('lost begin reply');const r=await this.env.REAL.begin(x); if(this.env.LOSE_BEGIN==='yes') throw Error('lost begin reply'); return r;} assertEpoch(x){return this.env.REAL.assertEpoch(x)} async finish(x){const r=await this.env.REAL.finish(x);if(this.env.LOSE_FINISH==='yes')throw Error('lost finish reply');return r} reconcile(x){return this.env.REAL.reconcile(x)} lookup(x){return this.env.REAL.lookup(x)} cancel(x){return this.env.REAL.cancel(x)} cancelUnderRestore(x){return this.env.REAL.cancelUnderRestore(x)}} export default {fetch(){return new Response('test')}}`;
  const proof = `import {WorkerEntrypoint} from 'cloudflare:workers'; export class Proof extends WorkerEntrypoint {assertIssuance(){if(!['provider','success','ledger','receipt-absent'].includes(this.env.MODE))throw Error('proof failed')}} export class Issuer extends WorkerEntrypoint {async issue({issuance,admission}){if(this.env.MODE==='ledger'){await this.env.INTENTS.prepare({jobId:issuance.jobId,admission,step:'capacity',revision:1,intentDigest:'sha256:'+'f'.repeat(64)});throw Error('ledger outcome unknown')}if(this.env.MODE==='receipt-absent'){for(const [step,revision] of [['capacity',1],['claim',2]]){const intent={jobId:issuance.jobId,admission,step,revision,intentDigest:'sha256:'+'f'.repeat(64)};await this.env.INTENTS.prepare(intent);await this.env.INTENTS.acknowledge(intent)}await this.env.RECEIPTS.prepare({jobId:issuance.jobId,admission,path:issuance.path,version:issuance.version,digest:'hmac-sha256:v2:'+'a'.repeat(64)});throw Error('receipt delivery unknown')}if(this.env.MODE!=='success')throw Error('provider outcome unknown');for(const [step,revision] of [['capacity',1],['claim',2],['receipt',3],['complete',4]]){if(step==='receipt'){const r={jobId:issuance.jobId,admission,path:issuance.path,version:issuance.version,digest:'hmac-sha256:v2:'+'a'.repeat(64)};await this.env.RECEIPTS.prepare(r);await this.env.RECEIPTS.acknowledge(r);}const intent={jobId:issuance.jobId,admission,step,revision,intentDigest:'sha256:'+'f'.repeat(64)};await this.env.INTENTS.prepare(intent);await this.env.INTENTS.acknowledge(intent)}return {itemId:'item',digest:'hmac-sha256:v2:'+'a'.repeat(64)}}} let receiptFenced=false; export class ReceiptRecovery extends WorkerEntrypoint {inspectIssuerReceiptRecovery(input){if(!receiptFenced)throw Error('receipt missing');return {outcome:'absent',revision:3}} reconcileIssuerReceipt(){throw Error('receipt missing')} fenceAbsentIssuerReceipt(input){receiptFenced=true;return {revision:3}}} export class LedgerRecovery extends WorkerEntrypoint {reconcile(input){if(input.expectedRevision!==1||input.admission.kind!=='issuer-v2-dispatch')throw Error('revision differs')}} export default {fetch(){return new Response('test')}}`;
  const client = `export default {async fetch(req,env){const {binding,method,input}=await req.json(); try{return Response.json({value:(await env[binding][method](input))??null});}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
  for (const mode of ['begin', 'absent', 'proof', 'finish', 'provider', 'ledger', 'receipt-absent', 'success']) {
    const directory=await mkdtemp(join(tmpdir(),'cygnus-dispatch-rpc-'));
    const runtimeOptions=convertV4MiniflareOptions({ unsafeInspectDurableObjects:true, durableObjectsPersist:join(directory,'do'), r2Persist:join(directory,'r2'), workers: [
      {name:'history',modules:true,script:history,compatibilityDate:'2026-11-30'},
      {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:control}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
      {name:'shim',modules:true,script:shim,compatibilityDate:'2026-11-30',bindings:{LOSE_BEGIN:mode==='begin'?'yes':mode==='absent'?'before':'no',LOSE_FINISH:mode==='finish'?'yes':'no'},serviceBindings:{REAL:{name:'control',entrypoint:'V2IssuerAdmissions'}}},
      {name:'proof',modules:true,script:proof,compatibilityDate:'2026-11-30',bindings:{MODE:mode},serviceBindings:{INTENTS:{name:'dispatch',entrypoint:'V2IssuerLedgerIntents'},RECEIPTS:{name:'dispatch',entrypoint:'V2IssuerReceiptIntents'}}},
      {name:'dispatch',modules:true,script:dispatch,compatibilityDate:'2026-11-30',durableObjects:{DISPATCH:{className:'TestDispatch',useSQLite:true}},bindings:{DISPATCH_ENABLED:'true'},serviceBindings:{ADMISSIONS:{name:'shim',entrypoint:'Admissions'},OPERATIONS_RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},ISSUER_LEDGER:{name:'proof',entrypoint:'LedgerRecovery'},VAULT_RECEIPT_RECOVERY:{name:'proof',entrypoint:'ReceiptRecovery'},SCHEDULER_PROOF:{name:'proof',entrypoint:'Proof'},GUARDED_ISSUER:{name:'proof',entrypoint:'Issuer'}}},
      {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{ADMIN:{name:'control',entrypoint:'V2OperationsBootstrap'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},ISSUER:{name:'control',entrypoint:'V2IssuerAdmissions'},DISPATCH:{name:'dispatch',entrypoint:'V2IssuerDispatch'},RECOVERY:{name:'dispatch',entrypoint:'V2IssuerDispatchRecovery'},INSPECT:{name:'dispatch',entrypoint:'Inspect'}}},
    ]});
    const mf=new Miniflare(runtimeOptions);
    const call = async (binding,method,input) => {const w=await mf.getWorker('client'),res=await w.fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})}); return {status:res.status,body:await res.json()};};
    try {
      assert.equal((await call('ADMIN','bootstrap',{})).status,200);
      const storage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'});
      const before=JSON.parse([...(await storage.exec('SELECT state FROM v2_control WHERE id=1'))][0].state);
      const fields=['cygnus.v2-operations.control-event.v2','control-one',targetNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
      const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
      const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
      const body=JSON.stringify([...fields,digest]);
      await (await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/control-one/0000000000000001.json',body);
      await storage.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
      await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
      const jobId='11111111-1111-4111-8111-111111111111', input={jobId,path:'test',version:1,accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example',previousExpiresAt:2e12,refreshSeconds:300};
      const failed=await call('DISPATCH','issue',input);
      if (mode === 'success') {
        assert.equal(failed.status,200); assert.equal(failed.body.value.itemId,'item');
        assert.equal((await call('RESTORE','status',{})).body.value.outstanding,0);
        continue;
      }
      assert.equal(failed.status,409); assert.match(failed.body.error,['begin','absent'].includes(mode)?/lost begin reply/:mode==='provider'?/provider outcome unknown/:mode==='ledger'?/ledger outcome unknown/:mode==='receipt-absent'?/receipt delivery unknown/:/proof failed/);
      assert.equal((await call('RESTORE','status',{})).body.value.outstanding,mode==='absent'?0:1);
      assert.equal((await call('ISSUER','finish',{id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:2,capability:'cap:v1:'+'0'.repeat(64)})).status,409);
      if (mode === 'receipt-absent') {
        await mf.setOptions(runtimeOptions);
        assert.deepEqual((await call('RECOVERY','reconcileReceipt',{jobId})).body.value,{outcome:'absent',requiresRecovery:true});
        assert.equal((await call('RESTORE','status',{})).body.value.outstanding,1);
        assert.equal((await call('DISPATCH','issue',input)).status,409);
        continue;
      }
      if (mode === 'ledger') {
        assert.deepEqual((await call('RECOVERY','reconcileLedger',{jobId})).body.value,{reconciled:true,requiresRecovery:true});
        assert.equal((await call('RESTORE','status',{})).body.value.outstanding,1);
        assert.equal((await call('RECOVERY','reconcileUndispatched',{jobId})).status,409);
        assert.equal((await call('RESTORE','acquireRestore',{id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).status,409);
        continue;
      }
      if (mode === 'provider') {
        assert.equal((await call('RECOVERY','reconcileUndispatched',{jobId})).status,409);
        assert.equal((await call('RESTORE','pause',{})).body.value.outstanding,1);
        assert.equal((await call('RESTORE','acquireRestore',{id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).status,409);
        assert.equal((await call('DISPATCH','issue',input)).status,409);
        continue;
      }
      if (mode === 'finish') assert.match((await call('RECOVERY','reconcileUndispatched',{jobId})).body.error, /lost finish reply/);
      if(mode==='absent') {const retained=(await call('INSPECT','read',{jobId})).body.value;assert.equal(retained.phase,'beginning');assert.equal(retained.expectedEpoch,2);}
      assert.deepEqual((await call('RECOVERY','reconcileUndispatched',{jobId})).body.value,{drained:true});
      if(mode==='absent') {const retained=(await call('INSPECT','read',{jobId})).body.value;assert.equal(retained.phase,'epoch-fenced');assert.equal(retained.expectedEpoch,2);assert.equal((await storage.exec('SELECT COUNT(*) AS n FROM v2_control_admissions WHERE id=?',`issuer:${jobId}`))[0].n,0);assert.equal((await call('ISSUER','begin',{id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',capability:retained.capability,expectedEpoch:2})).status,409);assert.equal((await call('INSPECT','legacy',{jobId})).status,200);assert.deepEqual((await call('RECOVERY','reconcileUndispatched',{jobId})).body.value,{drained:true});assert.equal((await storage.exec('SELECT COUNT(*) AS n FROM v2_control_admissions WHERE id=? AND completed=2',`issuer:${jobId}`))[0].n,1);}
      const status=(await call('RESTORE','status',{})).body.value; assert.equal(status.maintenance,true); assert.equal(status.outstanding,0);
      assert.deepEqual((await call('RECOVERY','reconcileUndispatched',{jobId})).body.value,{drained:true});
      assert.equal((await call('RESTORE','acquireRestore',{id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).status,200);
      assert.equal((await call('DISPATCH','issue',input)).status,409);
    } finally { await mf.dispose(); await rm(directory,{recursive:true,force:true}); }
  }
});
