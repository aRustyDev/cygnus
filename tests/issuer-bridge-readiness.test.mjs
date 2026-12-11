import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';

globalThis.ReadinessTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
const adapterSource=await readFile(new URL('../services/adapter/src/index.ts',import.meta.url),'utf8');
const adapterJs=ts.transpileModule(adapterSource.replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";','const DurableObject=globalThis.ReadinessTestBase, WorkerEntrypoint=globalThis.ReadinessTestBase;'),options).outputText;
const {default:Adapter,PasswordBridge,PasswordReadAdapter,GenerationPasswordBridge}=await import('data:text/javascript;base64,'+Buffer.from(adapterJs).toString('base64'));
const legacySource=await readFile(new URL('./fixtures/adapter-before-write-readiness.ts',import.meta.url),'utf8');
const legacyJs=ts.transpileModule(legacySource.replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";','const DurableObject=globalThis.ReadinessTestBase, WorkerEntrypoint=globalThis.ReadinessTestBase;'),options).outputText;
const {PasswordBridge:LegacyBridge}=await import('data:text/javascript;base64,'+Buffer.from(legacyJs).toString('base64'));
const issuerSource=await readFile(new URL('../services/issuer/src/index.ts',import.meta.url),'utf8');
const issuerJs=ts.transpileModule(issuerSource.replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.ReadinessTestBase;').replace("'../../shared/integrity'",JSON.stringify(new URL('../services/shared/integrity.ts',import.meta.url).href)),options).outputText;
const {default:Issuer}=await import('data:text/javascript;base64,'+Buffer.from(issuerJs).toString('base64'));

test('issuer checks the actual bridge write readiness while read-only observations remain available',async()=>{
  const originalFetch=globalThis.fetch, bridgeEnv={OP_BRIDGE_READ_ONLY:'true'};
  let providerCalls=0, forwardedStages=0;
  const container={running:true,async setInactivityTimeout(){},getTcpPort(){return {async fetch(request){
    if(typeof request==='string')return new Response(null,{status:200});
    const path=new URL(request.url).pathname;
    if(path==='/health')return new Response(null,{status:200,headers:{'x-cygnus-bridge-write-ready':'1'}});
    if(path==='/stage'){forwardedStages++;return Response.json({itemId:'synthetic-item'});}
    if(path==='/read')return Response.json({data:{value:'synthetic'}});
    if(path==='/find'||path==='/find-after-local-stage')return Response.json({itemId:'synthetic-item'});
    return new Response(null,{status:404});
  }}}};
  const bridge=new PasswordBridge({container},bridgeEnv);
  // Deliberately omit the flag from the adapter environment: only the actual
  // bridge's setting can answer the preflight.
  const adapterEnv={BRIDGE:{getByName(name){
    assert.equal(name,'vault');
    return {writeReadiness(){return bridge.writeReadiness();},fetch(url,init){return bridge.fetch(new Request(url,init));}};
  }}};
  const adapter=new Adapter({},adapterEnv),reader=new PasswordReadAdapter({},adapterEnv);
  const issuer=new Issuer({}, {INTEGRITY_KEY:Buffer.alloc(32,7).toString('base64'),CLOUDFLARE_API_TOKEN:'synthetic',ALLOWED_PROBE_HOSTS:'probe.example.com',ADAPTER:adapter,
    OPERATIONS:{async publicationHighWater(){return 0;},async begin({id}){return {id,epoch:1};},async claimIssue(){return true;},async assertEpoch(){},async recordReceipt(){},async completeIssue(){}},
    RECEIPTS:{async recordReceipt(){}}});
  const input={accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example.com/',previousExpiresAt:Date.now()+3600000,refreshSeconds:300,path:'staging/test',jobId:'job',version:1};
  try{
    globalThis.fetch=async(_url,init)=>{providerCalls++;return Response.json({success:true,result:init.method==='GET'?{enabled:true,duration:'forever'}:{client_id:'synthetic-id',client_secret:'synthetic-secret'}});};
    await assert.rejects(issuer.issue(input),/issuer bridge unavailable before rotation/);
    assert.equal(providerCalls,0);
    await assert.rejects(adapter.stageVersion({operationId:'job',path:'staging/test',version:1,data:{value:'synthetic'}}),/readiness unavailable/);
    assert.equal(forwardedStages,0);
    await reader.ensureReady();
    assert.deepEqual(await reader.readVersion({itemId:'synthetic-item'}),{data:{value:'synthetic'}});
    assert.deepEqual(await reader.findStagedVersion({operationId:'job'}),{itemId:'synthetic-item'});
    assert.deepEqual(await reader.findAfterLocalStage({operationId:'job'}),{itemId:'synthetic-item'});
    bridgeEnv.OP_BRIDGE_READ_ONLY='';
    const issued=await issuer.issue(input);
    assert.equal(issued.itemId,'synthetic-item');assert.equal(providerCalls,2);assert.equal(forwardedStages,1);
  }finally{globalThis.fetch=originalFetch;}
});

test('an older bridge without the write-readiness RPC cannot authorize issuer work',async()=>{
  const originalFetch=globalThis.fetch;let providerCalls=0;
  const container={running:true,async setInactivityTimeout(){},getTcpPort(){return {async fetch(){return new Response(null,{status:200,headers:{'x-cygnus-bridge-write-ready':'1'}});}}}};
  try{
    globalThis.fetch=async()=>{providerCalls++;throw Error('unexpected provider call');};
    for(const mode of ['true','']){
      const legacy=new LegacyBridge({container},{OP_BRIDGE_READ_ONLY:mode});
      const adapter=new Adapter({}, {BRIDGE:{getByName(){return {fetch(url,init){return legacy.fetch(new Request(url,init));}};}}});
      const issuer=new Issuer({}, {INTEGRITY_KEY:Buffer.alloc(32,8).toString('base64'),CLOUDFLARE_API_TOKEN:'synthetic',ALLOWED_PROBE_HOSTS:'probe.example.com',ADAPTER:adapter});
      const input={accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example.com/',previousExpiresAt:Date.now()+3600000,refreshSeconds:300,path:'staging/test',jobId:'job',version:1};
      // The legacy container even emits a forged HTTP acknowledgement header;
      // it cannot supply a Durable Object RPC method.
      assert.equal((await legacy.fetch(new Request('http://container/health'))).status,200);
      await assert.rejects(issuer.issue(input),/issuer bridge unavailable before rotation/);
      assert.equal(providerCalls,0);
    }
  }finally{globalThis.fetch=originalFetch;}
});

test('a generation-only bridge cannot authorize the legacy issuer',async()=>{
  const originalFetch=globalThis.fetch;let providerCalls=0;
  const bridge=new GenerationPasswordBridge({},{});
  const adapter=new Adapter({}, {BRIDGE:{getByName(){return {writeReadiness(){return bridge.writeReadiness();}};}}});
  const issuer=new Issuer({}, {INTEGRITY_KEY:Buffer.alloc(32,9).toString('base64'),CLOUDFLARE_API_TOKEN:'synthetic',ALLOWED_PROBE_HOSTS:'probe.example.com',ADAPTER:adapter});
  const input={accountId:'a'.repeat(32),serviceTokenId:'b'.repeat(36),probeUrl:'https://probe.example.com/',previousExpiresAt:Date.now()+3600000,refreshSeconds:300,path:'staging/test',jobId:'job',version:1};
  try{
    globalThis.fetch=async()=>{providerCalls++;throw Error('unexpected provider call');};
    await assert.rejects(issuer.issue(input),/issuer bridge unavailable before rotation/);
    assert.equal(providerCalls,0);
  }finally{globalThis.fetch=originalFetch;}
});
