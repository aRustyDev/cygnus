import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
globalThis.ClientTestBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const source=(await readFile(new URL('../services/adapter-generation-client/src/index.ts',import.meta.url),'utf8')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.ClientTestBase;');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {GenerationStageClient}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const input={admission:{id:'admission',kind:'vault-v2-mutation',epoch:2,capability:'cap:v1:'+'a'.repeat(64)},operationId:'op-1',path:'secret/app',version:1,data:{credential:'synthetic'}};
const proof=x=>({authorityId:'authority',generation:1,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'a'.repeat(26),operationId:x.operationId,path:x.path,version:x.version,commitment:'hmac-sha256:v2:'+'3'.repeat(64),admission:{id:x.admission.id,kind:x.admission.kind,epoch:x.admission.epoch},signature:'ecdsa-p256-sha256:'+'4'.repeat(128)});
test('private client uses signer and sends only the action proof and frozen data to bridge',async()=>{
 let signerInput,bridgeBody,release,started;const entered=new Promise(r=>started=r),wait=new Promise(r=>release=r);
 const client=new GenerationStageClient({}, {GENERATION_CLIENT_ENABLED:'true',SIGNER:{async signStage(x){signerInput=x;started();await wait;return proof(x)}},BRIDGE:{getByName(name){assert.equal(name,'vault');return {async fetch(url,init){assert.equal(url,'http://container/stage-generation');bridgeBody=JSON.parse(init.body);return Response.json({itemId:'immutable'})}}}}});
 const x=structuredClone(input),pending=client.stage(x);await entered;x.data.credential='changed';x.operationId='changed';release();assert.deepEqual(await pending,{itemId:'immutable'});assert.equal(signerInput.operationId,'op-1');assert.equal(bridgeBody.data.credential,'synthetic');assert.equal(bridgeBody.proof.operationId,'op-1');assert.ok(!JSON.stringify(bridgeBody).includes(input.admission.capability));
});
test('disabled, wrong-owner or altered signer result fail before bridge dispatch',async()=>{
 let signCalls=0,bridgeCalls=0;const env={GENERATION_CLIENT_ENABLED:'false',SIGNER:{async signStage(x){signCalls++;return {...proof(x),path:'other'}}},BRIDGE:{getByName(){bridgeCalls++;throw Error('unexpected')}}},client=new GenerationStageClient({},env);
 await assert.rejects(client.stage(input),/unavailable/);assert.equal(signCalls,0);env.GENERATION_CLIENT_ENABLED='true';await assert.rejects(client.stage({...input,admission:{...input.admission,kind:'issuer-v2-dispatch'}}),/unavailable/);await assert.rejects(client.stage(input),/unavailable/);assert.equal(signCalls,1);assert.equal(bridgeCalls,0);
});
test('ambiguous bridge outcome is surfaced once without a client retry or sensitive error',async()=>{
 let calls=0;const client=new GenerationStageClient({}, {GENERATION_CLIENT_ENABLED:'true',SIGNER:{async signStage(x){return proof(x)}},BRIDGE:{getByName(){return {async fetch(){calls++;throw Error('synthetic-secret-value')}}}}});await assert.rejects(client.stage(input),err=>!err.message.includes('synthetic-secret-value')&&/requires reconciliation/.test(err.message));assert.equal(calls,1);
});
test('client rejects oversized or malformed provider acknowledgements',async()=>{
 let body=JSON.stringify({itemId:'x'.repeat(5000)});const client=new GenerationStageClient({}, {GENERATION_CLIENT_ENABLED:'true',SIGNER:{async signStage(x){return proof(x)}},BRIDGE:{getByName(){return {async fetch(){return new Response(body)}}}}});await assert.rejects(client.stage(input),/requires reconciliation/);body=JSON.stringify({itemId:'ok',unexpected:'value'});await assert.rejects(client.stage(input),/requires reconciliation/);
});
