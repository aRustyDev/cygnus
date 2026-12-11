import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {signSecret} from '../services/shared/integrity.ts';
globalThis.ReplacementObserverBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const source=(await readFile(new URL('../services/v2-replacement-observer/src/index.ts',import.meta.url),'utf8')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.ReplacementObserverBase;').replace("'../../shared/integrity'",JSON.stringify(new URL('../services/shared/integrity.ts',import.meta.url).href));
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {ReplacementObservation}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const root='11111111-1111-4111-8111-111111111111',operation='22222222-2222-4222-8222-222222222222',claimId='33333333-3333-4333-8333-333333333333',manifestId='44444444-4444-4444-8444-444444444444',jobId='55555555-5555-4555-8555-555555555555',oldId='66666666-6666-4666-8666-666666666666',newId='77777777-7777-4777-8777-777777777777',account='a'.repeat(32),target='b'.repeat(32),hmac='hmac-sha256:v2:'+'c'.repeat(64),challenge='d'.repeat(64);
async function fixture(){
 const consumer=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),history=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),key=Buffer.alloc(32,3).toString('base64');
 const b64=async(f,k)=>Buffer.from(await crypto.subtle.exportKey(f,k)).toString('base64');
 const roster=[{role:'workload',subject:'consumer'}],manifest={id:manifestId,epoch:1,createdAt:'2026-01-01T00:00:00.000Z',path:'old/path',accountId:account,serviceTokenId:oldId,probeUrl:'https://probe.example/',consumers:roster,schedulerRevision:4,schedulerBookmark:'0001'};
 const job={jobId,path:'new/path',accountId:account,serviceTokenId:newId,probeUrl:manifest.probeUrl,intervalSeconds:3600,graceSeconds:3600,refreshSeconds:60,consumers:roster,state:'complete'};
 const facts={job,adoption:{version:1,jobId,deadline:Date.now()+300000,consumers:roster,acknowledgements:roster},revision:5,digest:hmac};
 const claim={rootId:root,claimId,operationId:operation,target,generation:2,epoch:4,operationsEpoch:3,operationsRevision:4,operationsDigest:hmac,anchorId:'source-anchor',restored:'0004',undo:'0005'};
 const claimDigest='sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.issuer-gate.restore-release-claim.v1',root,claimId,operation,target,2,4,'0004','0005',3,4,hmac,'source-anchor'])))).toString('hex');
 const frozen={rootId:root,operationId:operation,target,claim,claimDigest,activationAuthorized:false,selected:'0001',before:'0003',restored:'0004',undo:'0005'};
 const sh={revision:5,digest:hmac,anchorId:'target-anchor',restoreAuthorized:false},vh={revision:7,digest:hmac,stateDigest:hmac},data={client_id:'replacement-client',client_secret:'never-log-this-secret'},receipt=await signSecret(key,job.path,data,1,`rotation-receipt:${jobId}`);
 let probes=0, providerReads=0, dirty=false;
 const env={OBSERVATION_ENABLED:'true',RESTORE_ROOT_ID:root,SOURCE_MANIFEST_ID:manifestId,REPLACEMENT_JOB_ID:jobId,TARGET_NAMESPACE:target,ALLOWED_PROBE_HOSTS:'probe.example',CONSUMER_KEY_ID:'consumer-key',CONSUMER_PRIVATE_KEY:await b64('pkcs8',consumer.privateKey),CONSUMER_PUBLIC_KEY:await b64('spki',consumer.publicKey),HISTORY_PUBLIC_KEY:await b64('spki',history.publicKey),INTEGRITY_KEY:key,CLOUDFLARE_API_TOKEN:'never-log-api-token',
  SOURCE_GATE:{async status(){return {generation:2,epoch:4,paused:true,outstanding:0,drained:true};}},SOURCE_GATE_RESTORE:{async lease(){return {id:root,target,generation:2,epoch:4,selected:'0001',before:'0003',state:'held'};},async claim(){return {claim:structuredClone(claim),claimDigest};}},SOURCE_CONTROL:{async assertRestore(){return {id:root,epoch:3,revision:4,digest:hmac,anchorId:'source-anchor'};}},SOURCE_HISTORY:{async current(){return {revision:4,digest:hmac,anchorId:'source-anchor',restoreAuthorized:false};}},SOURCE_SCHEDULER:{async currentBookmark(){return '0004';}},
  RESTORE_EVIDENCE:{async frozen(){return structuredClone(frozen);}},SOURCE_MANIFEST:{async recoveryManifest(){return structuredClone(manifest);}},TARGET_SCHEDULER:{async observe(){return structuredClone(facts);}},TARGET_HISTORY:{async current(){return {...sh,revision:dirty?6:sh.revision};}},TARGET_VAULT_HISTORY:{async current(){return {...vh};}},TARGET_VAULT:{async read(){return {data:structuredClone(data),metadata:{version:1,deletion_time:'',destroyed:false}};}},TARGET_RECEIPTS:{async getReceipt(){return receipt;}}};
 const fetcher=async(url,options)=>{if(String(url).startsWith('https://api.cloudflare.com/')){providerReads++;return Response.json({success:true,result:{id:newId,client_id:data.client_id,created_at:'2026-01-02T00:00:00.000Z',duration:'forever',enabled:true}});}probes++;return new Response(null,{status:options.headers?.['CF-Access-Client-Secret']===data.client_secret?200:403});};
 return {env,manifest,job,facts,frozen,sh,vh,data,fetcher,consumer,observer:new ReplacementObservation({},env),counts:()=>({probes,providerReads}),dirty:()=>{dirty=true;}};
}
test('independent replacement observation binds live provider identity and all consumer acknowledgements',async()=>{
 const f=await fixture(),orig=globalThis.fetch;globalThis.fetch=f.fetcher;
 try{const proof=await f.observer.observe({id:operation,challenge}),a=JSON.parse(proof);assert.equal(a[0],'cygnus.v2-restore.replacement-observation.v1');assert.equal(a[1],root);assert.equal(a[2],operation);assert.equal(a[14],jobId);assert.equal(a[17],1);assert.equal(a.at(-2),false);assert.equal(a.at(-3),false);assert.ok(!proof.includes(f.data.client_secret));assert.ok(!proof.includes(f.env.CLOUDFLARE_API_TOKEN));assert.deepEqual(f.counts(),{probes:3,providerReads:2});const sig=Buffer.from(a.at(-1).slice('ecdsa-p256-sha256:'.length),'hex');assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.consumer.publicKey,sig,new TextEncoder().encode(JSON.stringify(a.slice(0,-1)))),true);}
 finally{globalThis.fetch=orig;}
});
test('missing acknowledgement, old token reuse and altered source fence fail closed',async()=>{
 const f=await fixture(),orig=globalThis.fetch;globalThis.fetch=f.fetcher;
 try{f.facts.adoption.acknowledgements=[];await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);f.facts.adoption.acknowledgements=f.manifest.consumers;f.job.serviceTokenId=oldId;await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);f.job.serviceTokenId=newId;f.frozen.rootId=oldId;await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);}finally{globalThis.fetch=orig;}
});
test('mismatched provider client id and altered target heads cannot yield evidence',async()=>{
 const f=await fixture(),orig=globalThis.fetch;globalThis.fetch=async(url,options)=>String(url).startsWith('https://api.cloudflare.com/')?Response.json({success:true,result:{id:newId,client_id:'different',created_at:'2026-01-02T00:00:00.000Z',duration:'forever',enabled:true}}):f.fetcher(url,options);
 try{await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);globalThis.fetch=f.fetcher;f.dirty();await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);}finally{globalThis.fetch=orig;}
});
test('open probe and shared signing authorities are rejected',async()=>{
 const f=await fixture(),orig=globalThis.fetch;
 try{globalThis.fetch=async(url,options)=>String(url).startsWith('https://api.cloudflare.com/')?f.fetcher(url,options):new Response(null,{status:200});await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);globalThis.fetch=f.fetcher;f.env.HISTORY_PUBLIC_KEY=f.env.CONSUMER_PUBLIC_KEY;await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);}finally{globalThis.fetch=orig;}
});
test('disabled observation has no provider access',async()=>{const f=await fixture();f.env.OBSERVATION_ENABLED='false';await assert.rejects(f.observer.observe({id:operation,challenge}),/disabled/);assert.deepEqual(f.counts(),{probes:0,providerReads:0});});
test('source lease drift or tampered frozen claim rejects the observation',async()=>{
 const f=await fixture(),orig=globalThis.fetch;globalThis.fetch=f.fetcher;
 try{f.env.SOURCE_CONTROL.assertRestore=async()=>({id:root,epoch:9,revision:4,digest:hmac,anchorId:'source-anchor'});await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);f.env.SOURCE_CONTROL.assertRestore=async()=>({id:root,epoch:3,revision:4,digest:hmac,anchorId:'source-anchor'});f.frozen.claimDigest='sha256:'+'f'.repeat(64);await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);}finally{globalThis.fetch=orig;}
});
test('target history change during live provider probe rejects before signing',async()=>{
 const f=await fixture(),orig=globalThis.fetch;let observed=0;
 f.env.TARGET_HISTORY.current=async()=>({...f.sh,revision:++observed===1?5:6});globalThis.fetch=f.fetcher;
 try{await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);assert.equal(f.counts().probes,3);}finally{globalThis.fetch=orig;}
});
test('provider expiry or creation before source manifest rejects replacement',async()=>{
 const f=await fixture(),orig=globalThis.fetch;
 try{globalThis.fetch=async(url,options)=>String(url).startsWith('https://api.cloudflare.com/')?Response.json({success:true,result:{id:newId,client_id:f.data.client_id,created_at:'2025-01-01T00:00:00Z',duration:'forever',enabled:true}}):f.fetcher(url,options);await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);
 globalThis.fetch=async(url,options)=>String(url).startsWith('https://api.cloudflare.com/')?Response.json({success:true,result:{id:newId,client_id:f.data.client_id,created_at:'2026-01-02T00:00:00Z',expires_at:new Date(Date.now()+1000).toISOString(),enabled:true}}):f.fetcher(url,options);await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);}finally{globalThis.fetch=orig;}
});

test('signed replacement observation is never accepted as a gate release receipt',async()=>{
 const f=await fixture(),original=globalThis.fetch;globalThis.fetch=f.fetcher;
 try{
  const proof=await f.observer.observe({id:operation,challenge});
  globalThis.GateTestBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
  const gateSource=(await readFile(new URL('../services/issuer-gate/src/index.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.GateTestBase,WorkerEntrypoint=globalThis.GateTestBase;')+'\nexport { verifyRestoreReceipt };';
  const gateJs=ts.transpileModule(gateSource,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
  const gate=await import(`data:text/javascript;base64,${Buffer.from(gateJs).toString('base64')}`);
  await assert.rejects(gate.verifyRestoreReceipt(proof,{}),/invalid restore receipt/);
 }finally{globalThis.fetch=original;}
});
test('provider change between live observations rejects signed output',async()=>{
 const f=await fixture(),original=globalThis.fetch;let reads=0;
 globalThis.fetch=async(url,options)=>{if(String(url).startsWith('https://api.cloudflare.com/')){reads++;return Response.json({success:true,result:{id:newId,client_id:reads===1?f.data.client_id:'changed',created_at:'2026-01-02T00:00:00.000Z',duration:'forever',enabled:true}});}return f.fetcher(url,options);};
 try{await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);assert.equal(reads,2);}finally{globalThis.fetch=original;}
});
test('a successful probe cannot distinguish accepted secret generations',async()=>{
 const f=await fixture(),original=globalThis.fetch;globalThis.fetch=f.fetcher;
 try{
  const first=JSON.parse(await f.observer.observe({id:operation,challenge}));
  f.data.client_secret='another-accepted-generation';
  const newerReceipt=await signSecret(f.env.INTEGRITY_KEY,f.job.path,f.data,1,`rotation-receipt:${jobId}`);
  f.env.TARGET_RECEIPTS.getReceipt=async()=>newerReceipt;
  const second=JSON.parse(await f.observer.observe({id:operation,challenge}));
  assert.equal(first.at(-2),false);assert.equal(second.at(-2),false);
  assert.equal(first.at(-3),false);assert.equal(second.at(-3),false);
  assert.notEqual(first[21],second[21]);
 }finally{globalThis.fetch=original;}
});

test('upstream failures cannot leak credential material through RPC errors',async()=>{
 const f=await fixture(),orig=globalThis.fetch;globalThis.fetch=f.fetcher;f.env.TARGET_VAULT.read=async()=>{throw Error('upstream contains never-log-this-secret');};
 try{let error;try{await f.observer.observe({id:operation,challenge});}catch(e){error=String(e);}assert.match(error,/replacement observation unavailable/);assert.ok(!error.includes('never-log-this-secret'));}finally{globalThis.fetch=orig;}
});
test('probe that accepts an invalid credential cannot produce evidence',async()=>{
 const f=await fixture(),original=globalThis.fetch;
 globalThis.fetch=async(url,options)=>String(url).startsWith('https://api.cloudflare.com/')?f.fetcher(url,options):new Response(null,{status:options.headers?200:403});
 try{await assert.rejects(f.observer.observe({id:operation,challenge}),/observation unavailable/);}finally{globalThis.fetch=original;}
});
