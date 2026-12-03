import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';
test('workerd exposes only disabled replacement observation, not private helpers',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),opts).outputText;
 const observer=(await load('../services/v2-replacement-observer/src/index.ts')).replace("'../../shared/integrity'","'../../shared/integrity.js'"),integrity=await load('../services/shared/integrity.ts');
 const caller=`export default {async fetch(req,env){const {method}=await req.json();try{return Response.json({value:await env.OBSERVER[method]({})})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'client',modules:true,script:caller,compatibilityDate:'2026-11-30',serviceBindings:{OBSERVER:{name:'observer',entrypoint:'ReplacementObservation'}}},
  {name:'observer',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-replacement-observer/src/index.js',contents:observer},{type:'ESModule',path:'services/shared/integrity.js',contents:integrity}],bindings:{OBSERVATION_ENABLED:'false'}}
 ]}));
 try{const call=async method=>{const w=await mf.getWorker('client'),r=await w.fetch('http://localhost/',{method:'POST',body:JSON.stringify({method})});return (await r.json()).error;};
 assert.match(await call('observe'),/observation disabled/);
 for(const method of ['context','provider','release','activate','sign'])assert.match(await call(method),/does not implement|not a function|not exist|no such|not found/i);
 }finally{await mf.dispose();}
});
