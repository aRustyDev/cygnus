import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';
test('workerd admission and seal compete for the same immutable event',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),opts).outputText;
 const main=(await load('../services/v2-admission-fence/src/index.ts')).replace("'./journal'","'./journal.js'"),journal=await load('../services/v2-admission-fence/src/journal.ts');
 const client=`export default{async fetch(req,env){const x=await req.json();try{return Response.json({value:await env[x.binding][x.method](x.input)})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'fence',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:main},{type:'ESModule',path:'journal.js',contents:journal}],r2Buckets:{JOURNAL:'admissions'},bindings:{ENABLED:'true',NAMESPACE:'test',KEY:Buffer.alloc(32,16).toString('base64'),MAX_EVENTS:'12'}},{name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{ADMIN:{name:'fence',entrypoint:'AdmissionAdmin'},INGRESS:{name:'fence',entrypoint:'AdmissionIngress'},SINK:{name:'fence',entrypoint:'AdmissionSink'}}}]}));
 const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://test',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:res.status,body:await res.json()};};
 const request={id:'job-one',operation:'issue',epoch:1,details:'hmac-sha256:v2:'+'b'.repeat(64),capability:'cap:v1:'+'a'.repeat(64)};
 try{assert.equal((await call('ADMIN','bootstrap')).status,200);const [admit,seal]=await Promise.all([call('INGRESS','admit',request),call('ADMIN','seal')]);assert.ok(admit.status===200||seal.status===200);if(seal.status!==200)assert.equal((await call('ADMIN','seal')).status,200);const state=(await call('ADMIN','status')).body.value;assert.equal(state.sealed,true);assert.equal(state.admissions.length,admit.status===200?1:0);assert.equal((await call('INGRESS','admit',request)).status,409);assert.equal((await call('SINK','claim',request)).status,409);const bucket=await mf.getR2Bucket('JOURNAL','fence'),list=await bucket.list({prefix:'v2-admission-fence/test/'});for(const item of list.objects)assert.ok(!(await(await bucket.get(item.key)).text()).includes(request.capability));}finally{await mf.dispose();}
});
