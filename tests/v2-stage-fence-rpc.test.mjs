import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';

test('workerd stage RPC fences owner, replays acknowledged item, and retains lost provider result after restart',async()=>{
 const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
 const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),options).outputText;
 const stage=(await load('../services/adapter/src/stage-fence-worker.ts')).replace("'./stage-fence'","'./stage-fence.js'").replace("'../../shared/integrity'","'./integrity.js'"),fence=await load('../services/adapter/src/stage-fence.ts');
 const fake=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
export class Provider extends DurableObject{hold=false;entered=false;releaseCall;async fetch(req){const method=new URL(req.url).pathname,value=await req.json();if(method==='/stage'){if(this.hold){this.entered=true;await new Promise(resolve=>this.releaseCall=resolve);this.hold=false;this.entered=false}await this.ctx.storage.put('item:'+value.operationId,value);await this.ctx.storage.put('count',(await this.ctx.storage.get('count')??0)+1);if(await this.ctx.storage.get('fail')){await this.ctx.storage.delete('fail');throw Error('lost provider response')}return Response.json({itemId:value.operationId})}if(method==='/find'){const item=await this.ctx.storage.get('item:'+value.operationId);return Response.json(item?{itemId:value.operationId}:null)}if(method==='/read-staged')return Response.json(await this.ctx.storage.get('item:'+value.itemId));throw Error('unknown');}holdNext(){this.hold=true}release(){if(!this.releaseCall)throw Error('not entered');this.releaseCall()}status(){return this.entered}failNext(){return this.ctx.storage.put('fail',true)}count(){return this.ctx.storage.get('count')}}
export class Proof extends WorkerEntrypoint{assertEpoch(a){if(!['vault-v2-mutation','issuer-v2-dispatch'].includes(a.kind)||a.epoch!==1||a.capability!=='cap:v1:'+'a'.repeat(64))throw Error('invalid gate')}assertStage(x){this.assertEpoch(x.admission);if(x.path!=='path'||x.version!==1)throw Error('invalid reservation')}assertReconcile(a){this.assertEpoch(a)}assertPrepared(x){this.assertEpoch(x.admission)}assertConsumed(x){this.assertEpoch(x.admission)}}
export default {fetch(){return new Response(null,{status:404})}};`;
 const writer=await load('../services/ledger-writer-fence/src/index.ts');
 const client=`export default {async fetch(req,env){const {binding,method,input}=await req.json();try{const target=binding==='PROVIDER'?env.PROVIDER.getByName('vault'):env[binding];return Response.json({value:(await target[method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}};`;
 const dir=await mkdtemp(join(tmpdir(),'cygnus-stage-rpc-')),stageKey=Buffer.alloc(32,71),fp=async b=>'sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',b)).toString('hex');
 const stageBinding={BRIDGE_NAMESPACE:'sha256:'+'0'.repeat(64),BRIDGE_STATE_KEY:stageKey.toString('base64'),STAGE_ENABLED:'true',PREPARED_STAGE_ENABLED:'true',RECOVERY_INTEGRITY_ENABLED:'true',RECOVERY_INTEGRITY_KEY:Buffer.alloc(32,72).toString('base64'),VAULT_INTEGRITY_KEY_FINGERPRINT:await fp(Buffer.alloc(32,72)),ISSUER_INTEGRITY_KEY_FINGERPRINT:await fp(Buffer.alloc(32,72)),VAULT_STATE_KEY_FINGERPRINT:await fp(Buffer.alloc(32,74))};
 const spec={durableObjectsPersist:join(dir,'do'),r2Persist:join(dir,'r2'),workers:[
  {name:'ledger-fence',modules:true,script:writer,compatibilityDate:'2026-11-30',durableObjects:{FENCE:{className:'LedgerWriterFence',useSQLite:true}},r2Buckets:{FENCE_ARCHIVE:'fence-journal'},bindings:{FENCE_ENABLED:'true',FENCE_NAMESPACE:'sha256:'+'c'.repeat(64),FENCE_KEY:Buffer.alloc(32,77).toString('base64')},serviceBindings:{ISSUER_PROOF:{name:'fake',entrypoint:'Proof'}}},
  {name:'fake',modules:true,script:fake,compatibilityDate:'2026-11-30',durableObjects:{PROVIDER:{className:'Provider',useSQLite:true}}},
  {name:'stage',modules:[{type:'ESModule',path:'stage.js',contents:stage},{type:'ESModule',path:'stage-fence.js',contents:fence},{type:'ESModule',path:'integrity.js',contents:await load('../services/shared/integrity.ts')}],compatibilityDate:'2026-11-30',durableObjects:{STAGE_FENCE:{className:'StageFenceState',useSQLite:true},BRIDGE:{className:'Provider',scriptName:'fake'}},r2Buckets:{ARCHIVE:'stage-history'},bindings:stageBinding,serviceBindings:{ISSUER_WRITER_FENCE:{name:'ledger-fence',entrypoint:'LedgerWriterFenceMutation'},VAULT_CONTROL:{name:'fake',entrypoint:'Proof'},ISSUER_CONTROL:{name:'fake',entrypoint:'Proof'},VAULT_STAGE_PROOF:{name:'fake',entrypoint:'Proof'},ISSUER_STAGE_PROOF:{name:'fake',entrypoint:'Proof'},PREPARED_PERMIT:{name:'fake',entrypoint:'Proof'},ISSUER_GATE_PROOF:{name:'fake',entrypoint:'Proof'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{PROVIDER:{className:'Provider',scriptName:'fake'}},serviceBindings:{FENCE:{name:'ledger-fence',entrypoint:'LedgerWriterFenceSeal'},VAULT:{name:'stage',entrypoint:'VaultStageWriter'},ISSUER:{name:'stage',entrypoint:'IssuerStageWriter'},PREPARED:{name:'stage',entrypoint:'PreparedIssuerStage'},RECOVERY:{name:'stage',entrypoint:'IssuerStageRecovery'},PROMOTION:{name:'stage',entrypoint:'IssuerStageReceipt'}}},
 ]};
 const mf=new Miniflare(convertV4MiniflareOptions(spec));
 const call=async(binding,method,input)=>{const res=await (await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:res.status,body:await res.json()};};
 try{
  const id=(await mf.getDurableObjectNamespace('STAGE_FENCE','stage')).idFromName('vault').toString();
  stageBinding.BRIDGE_NAMESPACE=await fp(new TextEncoder().encode(JSON.stringify(['cygnus.v2-bridge-target.v1',id])));
  await mf.setOptions(convertV4MiniflareOptions(spec));
  const admission={id:'vault',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},request={admission,operationId:'success',path:'path',version:1,data:{value:'never-persist-this'}};
  assert.equal((await call('ISSUER','stage',request)).status,409);
  assert.equal((await call('VAULT','stage',request)).status,200);
  assert.equal((await call('VAULT','stage',request)).status,200);
  assert.equal((await call('PROVIDER','count',{})).body.value,1);
  assert.equal((await call('PROVIDER','failNext',{})).status,200);
  const lost={...request,operationId:'lost'};
  assert.equal((await call('VAULT','stage',lost)).status,409);
  assert.equal((await call('PROVIDER','count',{})).body.value,2);
  await mf.setOptions(convertV4MiniflareOptions(spec));
  assert.equal((await call('VAULT','stage',lost)).status,409);
  assert.equal((await call('PROVIDER','count',{})).body.value,2);
  const objects=(await (await mf.getR2Bucket('ARCHIVE','stage')).list()).objects;
  for(const item of objects){const text=await (await (await mf.getR2Bucket('ARCHIVE','stage')).get(item.key)).text();assert.equal(text.includes('never-persist-this'),false);assert.equal(text.includes(admission.capability),false);}
  // A real registry holds an issuer stage across its remote bridge call.
  const delayedJob='22222222-2222-4222-8222-222222222222',delayedAdmission={id:`issuer:${delayedJob}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},delayed={admission:delayedAdmission,operationId:delayedJob,path:'path',version:1,data:{value:'secret-in-flight'}};
  await call('PROVIDER','holdNext',{});const running=call('ISSUER','stage',delayed);
  let entered=false;for(let n=0;n<100&&!entered;n++){entered=(await call('PROVIDER','status',{})).body.value===true;if(!entered)await new Promise(r=>setTimeout(r,10));}assert.equal(entered,true);
  assert.equal((await call('FENCE','seal',{admission:delayedAdmission})).status,409);
  await call('PROVIDER','release',{});assert.equal((await running).status,200);
  const sealed=await call('FENCE','seal',{admission:delayedAdmission});assert.equal(sealed.status,200);assert.equal(sealed.body.value.issuerLedgerWritesDrained,true);assert.equal(sealed.body.value.quiescenceProven,false);
  assert.equal((await call('ISSUER','stage',delayed)).status,409);
  // A thrown provider result leaves an outstanding writer even when the item exists.
  const lostJob='33333333-3333-4333-8333-333333333333',lostAdmission={id:`issuer:${lostJob}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'a'.repeat(64)};
  await call('PROVIDER','failNext',{});assert.equal((await call('ISSUER','stage',{...delayed,admission:lostAdmission,operationId:lostJob})).status,409);
  assert.equal((await call('FENCE','seal',{admission:lostAdmission})).status,409);
  const journal=await mf.getR2Bucket('FENCE_ARCHIVE','ledger-fence');for(const o of (await journal.list()).objects){const v=await(await journal.get(o.key)).text();assert.ok(!v.includes('secret-in-flight'));assert.ok(!v.includes(delayedAdmission.capability));}
  const jobId='11111111-1111-4111-8111-111111111111',issuer={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},prepared={request:{issuance:{jobId,path:'path',version:1},admission:issuer,gateProof:{}},data:{client_id:'synthetic-id',client_secret:'synthetic-secret'}};
  await call('PROVIDER','holdNext',{});const preparedRunning=call('PREPARED','stage',prepared);
  let preparedEntered=false;for(let n=0;n<100&&!preparedEntered;n++){preparedEntered=(await call('PROVIDER','status',{})).body.value===true;if(!preparedEntered)await new Promise(r=>setTimeout(r,10));}assert.equal(preparedEntered,true);
  assert.equal((await call('FENCE','seal',{admission:issuer})).status,409);await call('PROVIDER','release',{});
  assert.equal((await preparedRunning).status,200);assert.equal((await call('FENCE','seal',{admission:issuer})).status,200);assert.equal((await call('PREPARED','stage',prepared)).status,409);
  const proof={admission,operationId:jobId,path:'path',version:1,itemId:jobId,data:prepared.data};assert.equal((await call('PROMOTION','assertIssuerReceipt',proof)).status,409);
  const observed=await call('RECOVERY','observe',{admission:issuer,operationId:jobId,path:'path',version:1});assert.equal(observed.status,200);assert.equal(observed.body.value.quiescenceProven,false);assert.equal(observed.body.value.promotionAuthorized,false);assert.ok(!JSON.stringify(observed).includes('synthetic-secret'));
  assert.match(observed.body.value.receiptDigest,/^hmac-sha256:v2:/);assert.match(observed.body.value.itemDigest,/^hmac-sha256:v2:/);stageBinding.RECOVERY_INTEGRITY_ENABLED='false';await mf.setOptions(convertV4MiniflareOptions(spec));assert.equal((await call('RECOVERY','observe',{admission:issuer,operationId:jobId,path:'path',version:1})).status,409);stageBinding.RECOVERY_INTEGRITY_ENABLED='true';stageBinding.RECOVERY_INTEGRITY_KEY=Buffer.alloc(32,75).toString('base64');await mf.setOptions(convertV4MiniflareOptions(spec));assert.equal((await call('RECOVERY','observe',{admission:issuer,operationId:jobId,path:'path',version:1})).status,409);
  stageBinding.STAGE_ENABLED='false';await mf.setOptions(convertV4MiniflareOptions(spec));
  assert.equal((await call('VAULT','stage',{...request,operationId:'disabled'})).status,409);
  stageBinding.STAGE_ENABLED='true';stageBinding.VAULT_INTEGRITY_KEY_FINGERPRINT=await fp(stageKey);await mf.setOptions(convertV4MiniflareOptions(spec));
  assert.equal((await call('VAULT','stage',{...request,operationId:'same-key'})).status,409);
  assert.equal((await call('PROVIDER','count',{})).body.value,5);
 }finally{await mf.dispose();await rm(dir,{recursive:true,force:true});}
});
