import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('v19 private control facade and raw Durable Object are default-disabled',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),opts).outputText;
 const source=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'"),core=await load('../services/shared/v2-operations-control.ts');
 const history=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:${'e'.repeat(64)}',anchorId:'anchor',restoreAuthorized:false}}}export default {fetch(){return new Response(null,{status:404})}}`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({value:await env.PIN[x.method](x.input)})}catch{return Response.json({denied:true},{status:409})}}}`;
 const spec={workers:[
  {name:'history',modules:true,script:history,compatibilityDate:'2026-11-30'},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:source},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:core}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:'sha256:'+'b'.repeat(64),HISTORY_KEY:Buffer.alloc(32,11).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,12).toString('base64'),DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED:'false'},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{PIN:{name:'control',entrypoint:'V2DrainedClaimsSeal'}}}
 ]};let mf;
 try{mf=new Miniflare(convertV4MiniflareOptions(spec));for(const method of ['enable','pause']){const r=await(await mf.getWorker('client')).fetch('https://client.invalid',{method:'POST',body:JSON.stringify({method,input:{vault:{},stop:{},seal:{}}})});assert.equal(r.status,409);assert.equal((await r.json()).denied,true);}const raw=(await mf.getDurableObjectNamespace('CONTROL','control')).getByName('control');await assert.rejects(raw.enableDrainedClaimsSeal(),/disabled/);await assert.rejects(raw.pauseAfterDrainedGeneration({},{},{}),/disabled/);}
 finally{if(mf)await mf.dispose();}
});
