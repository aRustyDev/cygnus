import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
globalThis.GenerationTestBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
async function load(path,replace){let source=await readFile(new URL(path,import.meta.url),'utf8');if(replace)source=source.replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";','const DurableObject=globalThis.GenerationTestBase, WorkerEntrypoint=globalThis.GenerationTestBase;');const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);}
const {GenerationPasswordBridge}=await load('../services/adapter/src/index.ts',true),{GenerationAuthority}=await load('../services/v2-generation-authority/src/journal.ts');
const enc=new TextEncoder(),macKey=Buffer.alloc(32,6).toString('base64'),root='sha256:'+'f'.repeat(64),namespace='sha256:'+'e'.repeat(64),controlId='ops',authId='authority';
async function pair(){const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);return {privateKey:key.privateKey,publicKey:Buffer.from(await crypto.subtle.exportKey('spki',key.publicKey)).toString('base64'),privateB64:Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64')};}
async function sign(target, key, payloadKey, operationId, data, path='app/token'){const p={authorityId:authId,generation:target.generation,bridgeObjectId:target.bridgeObjectId,vaultObjectId:target.vaultObjectId,vaultId:target.vaultId,operationId,path,version:1,admission:{id:'admission-'+operationId,kind:'vault-v2-mutation',epoch:target.controlEpoch}};const h=await crypto.subtle.importKey('raw',Buffer.from(payloadKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);p.commitment='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',h,enc.encode(JSON.stringify(['cygnus.generation.payload.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,JSON.stringify(data)])))).toString('hex');const f=['cygnus.generation.stage-proof.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,p.commitment,p.admission.id,p.admission.kind,p.admission.epoch];p.signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,enc.encode(JSON.stringify(f)))).toString('hex');return p;}
function archive(){const objects=new Map();return {async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v}},async put(k,v,{onlyIf}){assert.equal(onlyIf.get('If-None-Match'),'*');if(objects.has(k))return null;objects.set(k,v);return {}},async list({prefix,limit}){const keys=[...objects.keys()].filter(x=>x.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit}}};}
function sink(target,key,authority,delayed=false){let release,arrived;const ready=new Promise(r=>arrived=r),wait=new Promise(r=>release=r),writes=[];const container={running:true,async setInactivityTimeout(){},getTcpPort(){return {async fetch(request){const url=new URL(typeof request==='string'?request:request.url);if(url.pathname==='/health')return new Response(null,{status:200});if(url.pathname!=='/stage-bound')throw Error('unexpected');const body=await request.json();arrived();if(delayed)await wait;writes.push(body);return Response.json({itemId:'item'})}}}};const instance=new GenerationPasswordBridge({id:{toString:()=>target.bridgeObjectId},container},{GENERATION_STAGE_ENABLED:'true',GENERATION_AUTHORITY_ID:authId,GENERATION:String(target.generation),GENERATION_PAYLOAD_KEY:key,GENERATION_CONTAINER_KEY:Buffer.alloc(32,9).toString('base64'),GENERATION_AUTHORITY:authority,OP_VAULT_ID:target.vaultId,OP_SERVICE_ACCOUNT_TOKEN:'synthetic'});return {ready,release:()=>release(),writes,call:body=>instance.fetch(new Request('http://container/stage-generation',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}))};}

test('real generation journal fences old proofs and keeps late old writes in the isolated old vault',async()=>{
 const first=await pair(),second=await pair(),seal=await pair(),data={credential:'synthetic'};
 const target1={generation:1,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'abcdefghijklmnopqrstuvwx12',stagePublicKey:first.publicKey,controlId,targetNamespace:namespace,controlEpoch:3};
 const target2={generation:2,bridgeObjectId:'3'.repeat(64),vaultObjectId:'4'.repeat(64),vaultId:'abcdefghijklmnopqrstuvwx34',stagePublicKey:second.publicKey,controlId,targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:4};
 // Synthetic verifier: this test does not prove isolation or current source.
 const verifier={async assertTarget(input){return {...input,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}};
 const authority=new GenerationAuthority(archive(),verifier,authId,root,macKey,seal.privateB64);
 await authority.activate({target:target1,evidence:'hmac-sha256:v2:'+'a'.repeat(64),pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});
 const key1=Buffer.alloc(32,7).toString('base64'),key2=Buffer.alloc(32,8).toString('base64'),old=sink(target1,key1,authority,true),successor=sink(target2,key2,authority);
 const oldProof=await sign(target1,first,key1,'op-old',data),lateProof=await sign(target1,first,key1,'op-late',data),inFlight=old.call({proof:oldProof,data});await old.ready;
 // A second operation cannot race the still-unresolved first path.
 assert.equal((await old.call({proof:lateProof,data})).status,503);
 await authority.seal({controlId,targetNamespace:namespace,controlEpoch:3});
 assert.equal((await old.call({proof:lateProof,data})).status,503);
 await authority.activate({target:target2,evidence:'hmac-sha256:v2:'+'b'.repeat(64),pauseEvidence:'hmac-sha256:v2:'+'c'.repeat(64),quarantinedOperationIds:['op-uncertain'],quarantinedPaths:['app/legacy']});
 assert.equal((await successor.call({proof:lateProof,data})).status,503);
 const quarantined=await sign(target2,second,key2,'op-unique',data);assert.equal((await successor.call({proof:quarantined,data})).status,503);
 const legacyPath=await sign(target2,second,key2,'op-other-legacy',data,'app/legacy');assert.equal((await successor.call({proof:legacyPath,data})).status,503);
 const newProof=await sign(target2,second,key2,'op-new',data,'app/other');assert.equal((await successor.call({proof:newProof,data})).status,200);
 old.release();assert.equal((await inFlight).status,200);
 assert.equal(old.writes.length,1);assert.equal(old.writes[0].expectedVaultId,target1.vaultId);
 assert.equal(successor.writes.length,1);assert.equal(successor.writes[0].expectedVaultId,target2.vaultId);
});
