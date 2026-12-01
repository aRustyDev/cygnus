import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('workerd R2 evidence remains exact across requests and rejects conflicting creates',async()=>{
 const code=ts.transpileModule(await readFile(new URL('../services/shared/v2-pitr-evidence.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const worker=`import {PitrEvidenceJournal} from './journal.js'; export default {async fetch(req,env){try{const x=await req.json(),j=new PitrEvidenceJournal(env.ARCHIVE,env.KEY);if(x.method==='capture')return Response.json(await j.recordCapture(x.input));if(x.method==='arm'){await j.armDispatch(x.input);return Response.json({});}if(x.method==='consume'){await j.consumePermit(x.input);return Response.json({});}if(x.method==='dispatch')return Response.json(await j.recordDispatch(x.input,x.baseline));if(x.method==='undo')return Response.json(await j.recordUndo(x.input,x.baseline,x.undo));if(x.method==='assert')return Response.json(await j.assertUndo(x.input,x.baseline,x.undo));return new Response(null,{status:404});}catch{return new Response(null,{status:409});}}};`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'test',modules:[{type:'ESModule',path:'index.js',contents:worker},{type:'ESModule',path:'journal.js',contents:code}],compatibilityDate:'2026-11-30',r2Buckets:{ARCHIVE:'pitr-evidence'},bindings:{KEY:Buffer.alloc(32,5).toString('base64')}}]}));
 const input={rootId:'11111111-1111-4111-8111-111111111111',operationId:'22222222-2222-4222-8222-222222222222',target:'a'.repeat(32),gateGeneration:2,gateEpoch:3,selected:'0001-original',before:'0002-original',operationsEpoch:3,operationsRevision:7,operationsDigest:'hmac-sha256:v2:'+'e'.repeat(64),operationsAnchorId:'anchor'},baseline='0003-baseline',undo='0004-provider-undo';
 const call=async(method,value=input)=>{const response=await (await mf.getWorker('test')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({method,input:value,baseline,undo})});return response.status;};
 try{
  assert.equal(await call('capture'),200);assert.equal(await call('capture',{...input,before:'0002-different'}),409);
  assert.equal(await call('arm'),200);assert.equal(await call('arm'),409);
  assert.equal(await call('consume'),200);assert.equal(await call('consume'),409);
  assert.equal(await call('dispatch'),200);assert.equal(await call('undo'),200);assert.equal(await call('assert'),200);
  const bucket=await mf.getR2Bucket('ARCHIVE'),object=await bucket.get(`v2-pitr-evidence/${input.operationId}/undo.json`),body=await object.text();
  assert.ok(body.includes(undo));assert.ok(body.includes('hmac-sha256:v2:'));assert.ok(!body.includes(Buffer.alloc(32,5).toString('base64')));
  await bucket.put(`v2-pitr-evidence/${input.operationId}/undo.json`,body.replace(undo,'0004-other'));
  assert.equal(await call('assert'),409);
 }finally{await mf.dispose();}
});
