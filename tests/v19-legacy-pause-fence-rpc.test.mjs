import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('legacy pause rejects synthetic v19 running state before calling any stop or seal',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
 const load=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),opts).outputText;
 const control=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'")+`
 export class SyntheticControl extends DurableObject {
  async setMode(mode){await this.ctx.storage.put('mode',mode)}
  async schedulerStopStatus(){const mode=await this.ctx.storage.get('mode');return {enabled:true,triggerEnabled:true,generationEnabled:true,vaultStopEnabled:true,guardedSealEnabled:true,completedClaimsSealEnabled:true,epoch:7,maintenance:false,...(mode==='v19'?{drainedClaimsSealEnabled:true}:{})}}
  async pauseAfterVaultAndGuardedGeneration(vault,stop,seal){if(vault.marker!=='vault'||stop.marker!=='trigger'||seal.marker!=='seal')throw Error('unexpected synthetic values');return {maintenance:true,epoch:8}}
 }
 `;
 const probes=`import {WorkerEntrypoint} from 'cloudflare:workers';
 export class Vault extends WorkerEntrypoint {async stop(input){await this.env.AUDIT.put('vault',JSON.stringify(input));return {marker:'vault'}}}
 export class Trigger extends WorkerEntrypoint {async stop(input){await this.env.AUDIT.put('trigger',JSON.stringify(input));return {marker:'trigger'}}}
 export class LegacyStop extends WorkerEntrypoint {async stop(input){await this.env.AUDIT.put('legacy-stop',JSON.stringify(input));return {marker:'legacy-stop'}}}
 export class Seal extends WorkerEntrypoint {async sealGuardedCompletedClaims(input){await this.env.AUDIT.put('seal',JSON.stringify(input));return {marker:'seal'}}}
 export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(request,env){try{return Response.json({value:await env.RESTORE.pause()})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const spec={workers:[
  {name:'probes',modules:true,script:probes,compatibilityDate:'2026-11-30',r2Buckets:{AUDIT:'synthetic-pause-calls'}},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'SyntheticControl',useSQLite:true}},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:'sha256:'+'b'.repeat(64)},serviceBindings:{VAULT_LOCAL_FENCE:{name:'probes',entrypoint:'Vault'},SCHEDULER_TRIGGER_FENCE:{name:'probes',entrypoint:'Trigger'},SCHEDULER_LOCAL_FENCE:{name:'probes',entrypoint:'LegacyStop'},GENERATION_SEAL:{name:'probes',entrypoint:'Seal'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{RESTORE:{name:'control',entrypoint:'V2OperationsRestore'}}}
 ]};
 const mf=new Miniflare(convertV4MiniflareOptions(spec));
 try{
  const control=(await mf.getDurableObjectNamespace('CONTROL','control')).getByName('control'),audit=await mf.getR2Bucket('AUDIT','probes'),client=await mf.getWorker('client');
  await control.setMode('v19');
  const denied=await client.fetch('https://client.invalid/');
  assert.equal(denied.status,409);assert.match((await denied.json()).error,/drained claims pause requires dedicated coordinator/);
  assert.deepEqual((await audit.list()).objects,[]);
  // The same real wrapper remains wired for a synthetic v17 status; this
  // positive control makes an unbound or broken probe unable to pass silently.
  await control.setMode('v17');
  const old=await client.fetch('https://client.invalid/');assert.equal(old.status,200);assert.equal((await old.json()).value.maintenance,true);
  assert.deepEqual((await audit.list()).objects.map(x=>x.key).sort(),['seal','trigger','vault']);
 }finally{await mf.dispose()}
});
