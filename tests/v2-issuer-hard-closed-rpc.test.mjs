import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';

// The actual, unmodified hard gates are tested separately from synthetic
// issuance exercises that deliberately replace them.
test('both enabled v2 issuers refuse provider dispatch before any network call',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
 const load=async path=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),opts).outputText;
 const normal=(await load('../services/v2-issuer/src/index.ts')).replace("'../../shared/integrity'","'./integrity.js'").replace("'../../shared/v2-issuer-ledger-intent'","'./ledger-intent.js'").replaceAll('await fetch(', 'await this.env.TEST_FETCH.fetch(');
 const prepared=(await load('../services/v2-prepared-issuer/src/index.ts')).replace("'../../shared/integrity'","'./integrity.js'").replaceAll('await fetch(', 'await this.env.TEST_FETCH.fetch(');
 const transport=`import {WorkerEntrypoint} from 'cloudflare:workers';let calls=0;export class Count extends WorkerEntrypoint{count(){return calls}}export default{fetch(){calls++;throw Error('unexpected provider call')}}`;
 const client=`export default{async fetch(req,env){const x=await req.json();try{return Response.json({value:(await env[x.binding][x.method](x.input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const integrity=await load('../services/shared/integrity.ts'),intent=await load('../services/shared/v2-issuer-ledger-intent.ts');
 const spec={workers:[
  {name:'transport',modules:true,script:transport,compatibilityDate:'2026-11-30'},
  {name:'normal',modules:[{type:'ESModule',path:'normal.js',contents:normal},{type:'ESModule',path:'integrity.js',contents:integrity},{type:'ESModule',path:'ledger-intent.js',contents:intent}],compatibilityDate:'2026-11-30',bindings:{ISSUER_ENABLED:'true'},serviceBindings:{TEST_FETCH:'transport'}},
  {name:'prepared',modules:[{type:'ESModule',path:'prepared.js',contents:prepared},{type:'ESModule',path:'integrity.js',contents:integrity}],compatibilityDate:'2026-11-30',bindings:{PREPARED_ISSUER_ENABLED:'true'},serviceBindings:{TEST_FETCH:'transport'}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{NORMAL:{name:'normal',entrypoint:'V2Issuer'},PREPARED:{name:'prepared',entrypoint:'PreparedIssuerDispatch'},COUNT:{name:'transport',entrypoint:'Count'}}}
 ]};
 const mf=new Miniflare(convertV4MiniflareOptions(spec));const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://test',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:res.status,body:await res.json()};};
 try{
  const jobId='11111111-1111-4111-8111-111111111111',issuance={jobId,path:'secret',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://probe.example',previousExpiresAt:Date.now()+3600000,refreshSeconds:300},admission={id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},request={issuance,admission,gateProof:{gate:{jobId,generation:1,epoch:1},signature:'hmac-sha256:v2:'+'f'.repeat(64)}};
  for(const binding of ['NORMAL','PREPARED']){const result=await call(binding,'issue',request);assert.equal(result.status,409);assert.match(result.body.error,/graph not verified/);}
  assert.equal((await call('COUNT','count',{})).body.value,0);
 }finally{await mf.dispose();}
});
