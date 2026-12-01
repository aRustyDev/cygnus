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
 const stage=(await load('../services/adapter/src/stage-fence-worker.ts')).replace("'./stage-fence'","'./stage-fence.js'"),fence=await load('../services/adapter/src/stage-fence.ts');
 const fake=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
export class Provider extends DurableObject{async fetch(req){const method=new URL(req.url).pathname,value=await req.json();if(method==='/stage'){await this.ctx.storage.put('item:'+value.operationId,value);await this.ctx.storage.put('count',(await this.ctx.storage.get('count')??0)+1);if(await this.ctx.storage.get('fail')){await this.ctx.storage.delete('fail');throw Error('lost provider response')}return Response.json({itemId:value.operationId})}if(method==='/read-staged')return Response.json(await this.ctx.storage.get('item:'+value.itemId));throw Error('unknown');}failNext(){return this.ctx.storage.put('fail',true)}count(){return this.ctx.storage.get('count')}}
export class Proof extends WorkerEntrypoint{assertEpoch(a){if(!['vault-v2-mutation','issuer-v2-dispatch'].includes(a.kind)||a.epoch!==1||a.capability!=='cap:v1:'+'a'.repeat(64))throw Error('invalid gate')}assertStage(x){this.assertEpoch(x.admission);if(x.path!=='path'||x.version!==1)throw Error('invalid reservation')}}
export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const {binding,method,input}=await req.json();try{const target=binding==='PROVIDER'?env.PROVIDER.getByName('vault'):env[binding];return Response.json({value:(await target[method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}};`;
 const dir=await mkdtemp(join(tmpdir(),'cygnus-stage-rpc-')),stageKey=Buffer.alloc(32,71),fp=async b=>'sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',b)).toString('hex');
 const stageBinding={BRIDGE_NAMESPACE:'sha256:'+'0'.repeat(64),BRIDGE_STATE_KEY:stageKey.toString('base64'),STAGE_ENABLED:'true',VAULT_INTEGRITY_KEY_FINGERPRINT:await fp(Buffer.alloc(32,72)),ISSUER_INTEGRITY_KEY_FINGERPRINT:await fp(Buffer.alloc(32,73)),VAULT_STATE_KEY_FINGERPRINT:await fp(Buffer.alloc(32,74))};
 const spec={durableObjectsPersist:join(dir,'do'),r2Persist:join(dir,'r2'),workers:[
  {name:'fake',modules:true,script:fake,compatibilityDate:'2026-11-30',durableObjects:{PROVIDER:{className:'Provider',useSQLite:true}}},
  {name:'stage',modules:[{type:'ESModule',path:'stage.js',contents:stage},{type:'ESModule',path:'stage-fence.js',contents:fence}],compatibilityDate:'2026-11-30',durableObjects:{STAGE_FENCE:{className:'StageFenceState',useSQLite:true},BRIDGE:{className:'Provider',scriptName:'fake'}},r2Buckets:{ARCHIVE:'stage-history'},bindings:stageBinding,serviceBindings:{VAULT_CONTROL:{name:'fake',entrypoint:'Proof'},ISSUER_CONTROL:{name:'fake',entrypoint:'Proof'},VAULT_STAGE_PROOF:{name:'fake',entrypoint:'Proof'},ISSUER_STAGE_PROOF:{name:'fake',entrypoint:'Proof'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{PROVIDER:{className:'Provider',scriptName:'fake'}},serviceBindings:{VAULT:{name:'stage',entrypoint:'VaultStageWriter'},ISSUER:{name:'stage',entrypoint:'IssuerStageWriter'}}},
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
  stageBinding.STAGE_ENABLED='false';await mf.setOptions(convertV4MiniflareOptions(spec));
  assert.equal((await call('VAULT','stage',{...request,operationId:'disabled'})).status,409);
  stageBinding.STAGE_ENABLED='true';stageBinding.VAULT_INTEGRITY_KEY_FINGERPRINT=await fp(stageKey);await mf.setOptions(convertV4MiniflareOptions(spec));
  assert.equal((await call('VAULT','stage',{...request,operationId:'same-key'})).status,409);
  assert.equal((await call('PROVIDER','count',{})).body.value,2);
 }finally{await mf.dispose();await rm(dir,{recursive:true,force:true});}
});
