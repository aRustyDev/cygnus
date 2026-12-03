import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
test('private preparation RPC persists exact input and runs its proof stages against real R2',async()=>{
 const src=await readFile(new URL('../services/v2-issuer-permit/src/index.ts',import.meta.url),'utf8');
 const script=ts.transpileModule(src,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const fixture=`import{WorkerEntrypoint}from'cloudflare:workers';let paused=false,checks=[];export class Proof extends WorkerEntrypoint{assertEpoch(){checks.push('epoch');if(paused)throw Error('paused')}assert(input){checks.push('gate');if(input.issuance.path!=='stage/test')throw Error('wrong path')}assertIssuerClaim(input){checks.push('claim');if(input.path!=='stage/test')throw Error('wrong claim')}assertIssuance(input){checks.push('scheduler');if(input.issuance.path!=='stage/test')throw Error('wrong scheduler')}pause(){paused=true}checks(){return checks}}`;
 const client=`export default{async fetch(req,env){const x=await req.json();try{return Response.json({value:await env[x.binding][x.method](x.input)})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'proof',compatibilityDate:'2026-11-30',modules:true,script:fixture},
  {name:'permit',compatibilityDate:'2026-11-30',modules:true,script,durableObjects:{PREPARATIONS:{className:'IssuerPreparation',useSQLite:true}},r2Buckets:{PERMIT_JOURNAL:'permit-journal'},bindings:{PERMIT_ENABLED:'true',PERMIT_NAMESPACE:'sha256:'+'e'.repeat(64),PERMIT_KEY:Buffer.alloc(32,7).toString('base64')},serviceBindings:{PERMIT:{name:'permit',entrypoint:'IssuerPrePostPermit'},ISSUER_PROOF:{name:'proof',entrypoint:'Proof'},GATE_PROOF:{name:'proof',entrypoint:'Proof'},CLAIM_PROOF:{name:'proof',entrypoint:'Proof'},SCHEDULER_PROOF:{name:'proof',entrypoint:'Proof'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{PREP:{name:'permit',entrypoint:'IssuerPreparationV2'},PROOF:{name:'proof',entrypoint:'Proof'}}}
 ]}));
 const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://test',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:res.status,body:await res.json()};};
 const jobId='11111111-1111-4111-8111-111111111111',input={issuance:{jobId,path:'stage/test',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://probe.example',previousExpiresAt:2000000000000,refreshSeconds:60},admission:{id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:2,capability:'cap:v1:'+'c'.repeat(64)},gateProof:{gate:{jobId,generation:1,epoch:2},signature:'hmac-sha256:v2:'+'d'.repeat(64)}};
 try{
  assert.equal((await call('PREP','begin',input)).status,200);assert.equal((await call('PREP','prepare',{jobId})).status,409);
  assert.equal((await call('PREP','claim',{jobId})).status,200);assert.equal((await call('PREP','prepare',{jobId})).status,200);
  assert.equal((await call('PREP','begin',{...input,issuance:{...input.issuance,path:'other'}})).status,409);
  const bucket=await mf.getR2Bucket('PERMIT_JOURNAL','permit'),list=await bucket.list();assert.equal(list.objects.length,2);
  for(const o of list.objects){const body=await(await bucket.get(o.key)).text();assert.ok(!body.includes(input.admission.capability));assert.ok(!body.includes(input.issuance.path));}
  const checks=(await call('PROOF','checks',{})).body.value;assert.ok(checks.indexOf('claim')<checks.indexOf('scheduler'));
  await call('PROOF','pause',{});assert.equal((await call('PREP','prepare',{jobId})).status,409);
 }finally{await mf.dispose();}
});
