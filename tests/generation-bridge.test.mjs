import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import { stageInBoundVault } from '../services/adapter/container/bound-stage.mjs';
globalThis.BridgeTestBase=class {constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const src=await readFile(new URL('../services/adapter/src/index.ts',import.meta.url),'utf8');
const js=ts.transpileModule(src.replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";','const DurableObject=globalThis.BridgeTestBase, WorkerEntrypoint=globalThis.BridgeTestBase;'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {GenerationPasswordBridge}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const bytes=Buffer.alloc(32,49),keyText=bytes.toString('base64'),containerKey=Buffer.alloc(32,50).toString('base64'),enc=new TextEncoder(),vault='abcdefghijklmnopqrstuvwx12',bridgeId='4'.repeat(64),vaultObjectId='5'.repeat(64);
const base={authorityId:'authority',generation:2,bridgeObjectId:bridgeId,vaultObjectId,vaultId:vault,operationId:'op-1',path:'secret/app',version:1,admission:{id:'admission-1',kind:'vault-v2-mutation',epoch:2}};
const data={credential:'example-secret'};
const fields=p=>['cygnus.generation.stage-proof.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,p.commitment,p.admission.id,p.admission.kind,p.admission.epoch];
const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const receiptKeys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const receiptPublic=Buffer.from(await crypto.subtle.exportKey('spki',receiptKeys.publicKey)).toString('base64'),receiptPrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',receiptKeys.privateKey)).toString('base64');
async function proofFor(changes={},payload=data){const p={...structuredClone(base),...changes},k=await crypto.subtle.importKey('raw',bytes,{name:'HMAC',hash:'SHA-256'},false,['sign']);p.commitment='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,enc.encode(JSON.stringify(['cygnus.generation.payload.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,JSON.stringify(payload)])))).toString('hex');p.signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},keys.privateKey,enc.encode(JSON.stringify(fields(p))))).toString('hex');return p;}
function fixture(options={}){
 let claims=0,stages=0,seen=new Set(),stageBodies=[],paused=false,allow,arrived;
 const arrivedPromise=new Promise(r=>{arrived=r}),release=new Promise(r=>{allow=r});
 let serial=Promise.resolve(); const authority={claim(p){const operation=serial.then(async()=>{claims++;if(paused||seen.has(p.operationId)||!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},keys.publicKey,Buffer.from(p.signature.slice('ecdsa-p256-sha256:'.length),'hex'),enc.encode(JSON.stringify(fields(p)))))throw Error('denied');seen.add(p.operationId);if(options.lostClaim)throw Error('claim acknowledgement lost');return {claimed:true,dispatchAuthorized:true,bridgeReceiptPublicKey:receiptPublic};});serial=operation.catch(()=>{});return operation;},async complete({proof:p,itemId,signature}){const f=['cygnus.generation.stage-observation.v1',...fields(p).slice(1),p.signature,itemId];if(paused||!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},receiptKeys.publicKey,Buffer.from(signature.slice('ecdsa-p256-sha256:'.length),'hex'),enc.encode(JSON.stringify(f))))throw Error('denied');return {authorityId:p.authorityId,sourceRoot:'sha256:'+'a'.repeat(64),generation:p.generation,bridgeObjectId:p.bridgeObjectId,vaultObjectId:p.vaultObjectId,vaultId:p.vaultId,operationId:p.operationId,path:p.path,version:p.version,itemId,commitment:p.commitment,admission:p.admission,sequence:2,head:'hmac-sha256:v2:'+'a'.repeat(64),signature:'ecdsa-p256-sha256:'+'a'.repeat(128),publicationAuthorized:false};}};
 const container={running:true,async setInactivityTimeout(){},getTcpPort(){return {async fetch(request){const url=new URL(typeof request==='string'?request:request.url);if(url.pathname==='/health')return new Response(null,{status:200});if(url.pathname==='/read-staged-bound'){const read=await request.json();assert.equal(read.expectedVaultId,vault);const value=stageBodies[0];return Response.json({operationId:value.operationId,path:value.path,version:value.version,data:options.corrupt?{credential:'tampered'}:value.data});}if(url.pathname!=='/stage-bound')throw Error('unexpected path');stages++;stageBodies.push(await request.json());arrived();if(options.delay)await release;return Response.json({itemId:'item'});}}}};
 const env={GENERATION_STAGE_ENABLED:'true',GENERATION_COMPLETION_ENABLED:'true',GENERATION_BRIDGE_RECEIPT_PRIVATE_KEY:receiptPrivate,GENERATION_COMPLETION:authority,GENERATION_AUTHORITY_ID:'authority',GENERATION:'2',GENERATION_PAYLOAD_KEY:keyText,GENERATION_CONTAINER_KEY:containerKey,GENERATION_AUTHORITY:authority,OP_VAULT_ID:vault,OP_SERVICE_ACCOUNT_TOKEN:'synthetic'};
 const doObj=new GenerationPasswordBridge({id:{toString:()=>bridgeId},container},env);
 return {doObj,env,arrivedPromise,release:()=>allow(),seal:()=>{paused=true},get claims(){return claims},get stages(){return stages},get stageBodies(){return stageBodies}};
}
const call=(f,body,path='/stage-generation-completed')=>f.doObj.fetch(new Request('http://container'+path,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}));
test('generation sink binds actual object, vault, payload and one-use proof before forwarding',async()=>{const f=fixture(),proof=await proofFor();assert.equal((await call(f,{proof,data})).status,200);assert.equal(f.claims,1);assert.equal(f.stages,1);assert.equal(f.stageBodies[0].expectedVaultId,vault);assert.equal((await call(f,{proof,data})).status,503);assert.equal(f.stages,1);});
test('raw legacy stage, disabled mode, altered data and mismatched target never dispatch',async()=>{const f=fixture(),proof=await proofFor();for(const path of ['/stage','/stage-bound','/read-staged-bound','/read','/read-staged','/find','/find-after-local-stage','/stage-generation','/stage-generation?x=1','/other'])assert.equal((await call(f,{proof,data},path)).status,503);assert.equal((await call(f,{proof,data:{credential:'changed'}})).status,503);assert.equal((await call(f,{proof:await proofFor({bridgeObjectId:'7'.repeat(64)}),data})).status,503);assert.equal((await call(f,{proof:await proofFor({vaultId:'abcdefghijklmnopqrstuvwx34'}),data})).status,503);f.env.GENERATION_STAGE_ENABLED='false';assert.equal((await call(f,{proof,data})).status,503);assert.equal(f.claims,0);assert.equal(f.stages,0);});
test('invalid signature and post-seal claims do not dispatch',async()=>{const f=fixture(),proof=await proofFor();proof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);assert.equal((await call(f,{proof,data})).status,503);assert.equal(f.stages,0);f.seal();assert.equal((await call(f,{proof:await proofFor(),data})).status,503);assert.equal(f.stages,0);});
test('missing completion binding or signing key does not consume a claim',async()=>{for(const name of ['GENERATION_COMPLETION','GENERATION_BRIDGE_RECEIPT_PRIVATE_KEY']){const f=fixture(),proof=await proofFor();delete f.env[name];assert.equal((await call(f,{proof,data})).status,503);assert.equal(f.claims,0);assert.equal(f.stages,0);}});
test('already claimed provider request can complete after seal but is not acknowledged',async()=>{const f=fixture({delay:true}),proof=await proofFor();const pending=call(f,{proof,data});await f.arrivedPromise;f.seal();f.release();assert.equal((await pending).status,503);assert.equal(f.stages,1);});
test('container compares its startup vault before SDK access',async()=>{let calls=0;const stage=async()=>{calls++;return {itemId:'ok'}};await assert.rejects(stageInBoundVault('oldvault',{expectedVaultId:vault},stage),/vault differs/);assert.equal(calls,0);assert.deepEqual(await stageInBoundVault(vault,{expectedVaultId:vault},stage),{itemId:'ok'});assert.equal(calls,1);});

test('concurrent duplicates and lost claim responses never cause another dispatch',async()=>{
 const f=fixture(),proof=await proofFor();const responses=await Promise.all(Array.from({length:8},()=>call(f,{proof,data})));assert.equal(responses.filter(r=>r.status===200).length,1);assert.equal(f.stages,1);
 const lost=fixture({lostClaim:true});assert.equal((await call(lost,{proof,data})).status,503);assert.equal((await call(lost,{proof,data})).status,503);assert.equal(lost.stages,0);
});
test('issuer proofs remain unavailable without an issuer-specific signer',async()=>{
 const f=fixture(),proof=await proofFor({admission:{id:'issuer:op-1',kind:'issuer-v2-dispatch',epoch:2}});assert.equal((await call(f,{proof,data})).status,503);assert.equal(f.claims,0);assert.equal(f.stages,0);
});

test('the actual container handler rejects a stale runtime vault before any SDK operation',async()=>{
 const {createStageQueue}=await import('../services/adapter/container/stage-queue.mjs');
 const {readStagedMetadata}=await import('../services/adapter/container/item-metadata.mjs');
 let handler, lists=0,creates=0,gets=0;
 const {timingSafeEqual}=await import('node:crypto');
 globalThis.testBridgeDependencies={
  timingSafeEqual,createServer:fn=>{handler=fn;return {listen(){}}},
  sdk:{ItemCategory:{SecureNote:'secure'},ItemFieldType:{Text:'text',Concealed:'concealed'},async createClient(){
   return {items:{async list(){lists++;return []},async create(){creates++;return {id:'item'}},async get(){gets++;return {id:'item',title:'cygnus:op-1',tags:['cygnus-managed'],fields:[{id:'operationId',fieldType:'text',value:'op-1'},{id:'path',fieldType:'text',value:'p'},{id:'version',fieldType:'text',value:'1'},{id:'data',fieldType:'concealed',value:JSON.stringify({x:'y'})}]}}}};
  }},readJsonBody:async request=>request.input,createStageQueue,readStagedMetadata,stageInBoundVault};
 let source=await readFile(new URL('../services/adapter/container/server.mjs',import.meta.url),'utf8');
 const imports=['import { createServer } from "node:http";','import { timingSafeEqual } from "node:crypto";','import sdk from "@1password/sdk";','import { readJsonBody } from "./body.mjs";','import { createStageQueue } from "./stage-queue.mjs";','import { readStagedMetadata } from "./item-metadata.mjs";','import { stageInBoundVault } from "./bound-stage.mjs";'];
 for(const line of imports){assert.ok(source.includes(line));source=source.replace(line,'');}
 source='const {createServer,timingSafeEqual,sdk,readJsonBody,createStageQueue,readStagedMetadata,stageInBoundVault}=globalThis.testBridgeDependencies;\n'+source.replace('process.env.OP_VAULT_ID',JSON.stringify(vault)).replace('process.env.OP_SERVICE_ACCOUNT_TOKEN',JSON.stringify('synthetic')).replace('process.env.OP_GENERATION_PROTECTED',JSON.stringify('true')).replace('process.env.OP_GENERATION_CONTAINER_KEY',JSON.stringify(containerKey));
 try{
  await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
  const send=async expectedVaultId=>{const response={status:0,setHeader(){},writeHead(n){this.status=n;return this},end(){}};await handler({method:'POST',url:'/stage-bound',headers:{'x-cygnus-container-key':containerKey},input:{expectedVaultId,operationId:'op-1',path:'p',version:1,data:{x:'y'}}},response);return response.status;};
  const legacy={status:0,setHeader(){},writeHead(n){this.status=n;return this},end(){}};await handler({method:'POST',url:'/stage',headers:{},input:{operationId:'op-1',path:'p',version:1,data:{x:'y'}}},legacy);assert.equal(legacy.status,404);assert.equal(lists,0);assert.equal(creates,0);
  const direct={status:0,setHeader(){},writeHead(n){this.status=n;return this},end(){}};await handler({method:'POST',url:'/stage-bound',headers:{},input:{expectedVaultId:vault,operationId:'op-1',path:'p',version:1,data:{x:'y'}}},direct);assert.equal(direct.status,404);assert.equal(lists,0);assert.equal(creates,0);
  assert.equal(await send('other-vault'),503);assert.equal(lists,0);assert.equal(creates,0);
  assert.equal(await send(vault),200);assert.equal(lists,1);assert.equal(creates,1);
  const read=async(expectedVaultId,key)=>{const response={status:0,setHeader(){},writeHead(n){this.status=n;return this},end(){}};await handler({method:'POST',url:'/read-staged-bound',headers:{'x-cygnus-container-key':key},input:{expectedVaultId,itemId:'item'}},response);return response.status;};
  assert.equal(await read(vault,'bad'),404);assert.equal(await read('old-vault',containerKey),503);assert.equal(gets,0);assert.equal(await read(vault,containerKey),200);assert.equal(gets,1);
 }finally{delete globalThis.testBridgeDependencies;}
});

test('tampered provider readback is not acknowledged or retried',async()=>{
 const f=fixture({corrupt:true}),proof=await proofFor();assert.equal((await call(f,{proof,data})).status,503);assert.equal((await call(f,{proof,data})).status,503);assert.equal(f.stages,1);
});
