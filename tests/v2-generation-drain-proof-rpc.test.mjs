import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('private drain proof RPC is separately gated and observes only a retained terminal',async()=>{
 const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async f=>ts.transpileModule(await readFile(new URL(f,import.meta.url),'utf8'),options).outputText;
 const source=(await load('../services/v2-generation-authority/src/index.ts')).replace("'./journal'","'./journal.js'"),journal=await load('../services/v2-generation-authority/src/journal.ts');
 const key=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),stage=await key(),bridge=await key(),stop=await key(),seal=await key(),b64=async(k,f)=>Buffer.from(await crypto.subtle.exportKey(f,f==='spki'?k.publicKey:k.privateKey)).toString('base64'),root='sha256:'+'a'.repeat(64),namespace='sha256:'+'b'.repeat(64);
 const verifier=`import {WorkerEntrypoint} from 'cloudflare:workers';export class V extends WorkerEntrypoint{assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}}export default {fetch(){return new Response(null,{status:404})}}`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({value:await env[x.binding][x.method](x.input)})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const spec={workers:[{name:'verifier',modules:true,script:verifier,compatibilityDate:'2026-11-30'},{name:'authority',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:source},{type:'ESModule',path:'journal.js',contents:journal}],r2Buckets:{GENERATION_ARCHIVE:'generation-archive'},bindings:{GENERATION_ADMIN_ENABLED:'true',GENERATION_DRAIN_ENABLED:'false',GENERATION_DRAIN_PROOF_ENABLED:'false',GENERATION_ID:'authority',GENERATION_SOURCE_ROOT:root,GENERATION_JOURNAL_KEY:Buffer.alloc(32,19).toString('base64'),GENERATION_SEAL_PRIVATE_KEY:await b64(seal,'pkcs8')},serviceBindings:{GENERATION_VERIFIER:{name:'verifier',entrypoint:'V'}}},{name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{ADMIN:{name:'authority',entrypoint:'GenerationAdmin'},DRAIN:{name:'authority',entrypoint:'GenerationDrain'},PROOF:{name:'authority',entrypoint:'GenerationDrainProof'}}}]};
 const mf=new Miniflare(convertV4MiniflareOptions(spec)),call=async(binding,method,input)=>{const r=await(await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()};};
 try{
  const target={generation:1,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'a'.repeat(26),stagePublicKey:await b64(stage,'spki'),bridgeReceiptPublicKey:await b64(bridge,'spki'),vaultStopPublicKey:await b64(stop,'spki'),controlId:'control',targetNamespace:namespace,controlEpoch:2};
  assert.equal((await call('ADMIN','activate',{target,evidence:'hmac-sha256:v2:'+'c'.repeat(64),pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]})).status,200);
  const identity={authorityId:'authority',sourceRoot:root,generation:1,bridgeObjectId:target.bridgeObjectId,vaultObjectId:target.vaultObjectId,vaultId:target.vaultId,controlId:'control',targetNamespace:namespace,controlEpoch:2};
  assert.equal((await call('PROOF','proveDrained',identity)).status,409);assert.equal((await call('DRAIN','drain',identity)).status,409);assert.equal((await call('DRAIN','sealDrained',{})).status,409);
  spec.workers[1].bindings.GENERATION_DRAIN_ENABLED='true';await mf.setOptions(convertV4MiniflareOptions(spec));
  spec.workers[1].bindings.GENERATION_DRAIN_PROOF_ENABLED='true';await mf.setOptions(convertV4MiniflareOptions(spec));assert.equal((await call('PROOF','proveDrained',identity)).status,409);const result=await call('DRAIN','drain',identity);assert.equal(result.status,200);assert.equal(result.body.value.activationAuthorized,false);assert.equal(result.body.value.quiescenceVerified,false);
  const vaultStop={controlId:'control',targetNamespace:namespace,vaultObjectId:target.vaultObjectId,epoch:2};
  const fields=['cygnus.v2-vault.local-stop.v1',vaultStop.controlId,vaultStop.targetNamespace,vaultStop.vaultObjectId,vaultStop.epoch];
  vaultStop.signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},stop.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  const terminal=await call('DRAIN','sealDrained',{...identity,vaultStop});assert.equal(terminal.status,200);assert.equal(terminal.body.value.activationAuthorized,false);assert.equal(terminal.body.value.quiescenceVerified,false);
  spec.workers[1].bindings.GENERATION_DRAIN_ENABLED='false';await mf.setOptions(convertV4MiniflareOptions(spec));assert.equal((await call('DRAIN','drain',identity)).status,409);const proof=await call('PROOF','proveDrained',identity);assert.equal(proof.status,200);assert.equal(proof.body.value.vaultStopSignature,vaultStop.signature);assert.equal(proof.body.value.activationAuthorized,false);assert.equal(proof.body.value.quiescenceVerified,false);spec.workers[1].bindings.GENERATION_DRAIN_PROOF_ENABLED='false';await mf.setOptions(convertV4MiniflareOptions(spec));assert.equal((await call('PROOF','proveDrained',identity)).status,409);
 }finally{await mf.dispose();}
});
