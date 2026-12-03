import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const source=await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8');
const {GenerationAuthority}=await import('data:text/javascript;base64,'+Buffer.from(ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText).toString('base64'));
const e=new TextEncoder(),root='sha256:'+'a'.repeat(64),namespace='sha256:'+'b'.repeat(64),authority='authority-one',secret=Buffer.alloc(32,71).toString('base64');
const keys=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const b64=async(key,kind)=>Buffer.from(await crypto.subtle.exportKey(kind,kind==='spki'?key.publicKey:key.privateKey)).toString('base64');
const keyId=async key=>'sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',key.publicKey))).toString('hex');
const sign=async(key,fields)=>'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,e.encode(JSON.stringify(fields)))).toString('hex');
function archive(){const values=new Map();return {values,async get(k){const v=values.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}}},async put(k,v,o){assert.equal(o.onlyIf.get('if-none-match'),'*');if(values.has(k))return null;values.set(k,v);return {};},async list({prefix,limit}){const names=[...values.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:names.slice(0,limit).map(key=>({key})),truncated:names.length>limit};}};}
async function fixture(){
 const store=archive(),stage=await keys(),bridge=await keys(),vault=await keys(),seal=await keys(),verify={async assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true};}};
 const sk=await b64(seal,'pkcs8'),make=()=>new GenerationAuthority(store,verify,authority,root,secret,sk,128,true);
 const target={generation:1,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'a'.repeat(26),stagePublicKey:await b64(stage,'spki'),bridgeReceiptPublicKey:await b64(bridge,'spki'),vaultStopPublicKey:await b64(vault,'spki'),controlId:'control-one',targetNamespace:namespace,controlEpoch:7};
 await make().activate({target,evidence:'hmac-sha256:v2:'+'c'.repeat(64),pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});
 const identity={authorityId:authority,sourceRoot:root,generation:1,bridgeObjectId:target.bridgeObjectId,vaultObjectId:target.vaultObjectId,vaultId:target.vaultId,controlId:target.controlId,targetNamespace:namespace,controlEpoch:7};
 const stop={controlId:target.controlId,targetNamespace:namespace,vaultObjectId:target.vaultObjectId,epoch:7};stop.signature=await sign(vault,['cygnus.v2-vault.local-stop.v1',stop.controlId,stop.targetNamespace,stop.vaultObjectId,stop.epoch]);
 return {store,stage,bridge,vault,seal,make,target,identity,stop};
}
const fields=r=>['cygnus.generation.seal-proof.v5-drained-claims',r.authorityId,r.sourceRoot,r.generation,r.bridgeObjectId,r.vaultObjectId,r.vaultId,r.controlId,r.targetNamespace,r.controlEpoch,r.stageKeyId,r.bridgeReceiptKeyId,r.vaultStopKeyId,r.drainSequence,r.drainHead,r.sealSequence,r.sealHead,r.vaultStopSignature,r.recordedClaimsCompleted,r.quiescenceVerified,r.activationAuthorized];
test('signed v5 proof observes an exact existing terminal and binds all identities and key IDs',async()=>{
 const f=await fixture();await assert.rejects(f.make().proveDrained(f.identity),/unavailable/);await f.make().drain(f.identity);await assert.rejects(f.make().proveDrained(f.identity),/unavailable/);await f.make().sealDrained({...f.identity,vaultStop:f.stop});
 const count=f.store.values.size,p=await f.make().proveDrained(f.identity);assert.equal(f.store.values.size,count);assert.equal(p.recordedClaimsCompleted,true);assert.equal(p.activationAuthorized,false);assert.equal(p.quiescenceVerified,false);assert.equal(p.vaultStopSignature,f.stop.signature);
 assert.equal(p.stageKeyId,await keyId(f.stage));assert.equal(p.bridgeReceiptKeyId,await keyId(f.bridge));assert.equal(p.vaultStopKeyId,await keyId(f.vault));assert.ok(p.drainSequence<p.sealSequence);
 const sig=Buffer.from(p.signature.slice('ecdsa-p256-sha256:'.length),'hex');assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.seal.publicKey,sig,e.encode(JSON.stringify(fields(p)))),true);
 for(const changed of [{bridgeObjectId:'3'.repeat(64)},{vaultId:'b'.repeat(26)},{stageKeyId:'sha256:'+'d'.repeat(64)},{vaultStopSignature:'ecdsa-p256-sha256:'+'0'.repeat(128)},{sealHead:'hmac-sha256:v2:'+'e'.repeat(64)},{recordedClaimsCompleted:false},{quiescenceVerified:true},{activationAuthorized:true}])assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.seal.publicKey,sig,e.encode(JSON.stringify(fields({...p,...changed})))),false);
 for(const change of [{authorityId:'other'},{sourceRoot:'sha256:'+'f'.repeat(64)},{generation:2},{bridgeObjectId:'3'.repeat(64)},{vaultObjectId:'4'.repeat(64)},{vaultId:'b'.repeat(26)},{controlId:'other'},{targetNamespace:'sha256:'+'d'.repeat(64)},{controlEpoch:8},{extra:true}])await assert.rejects(f.make().proveDrained({...f.identity,...change}),/unavailable/);
 const retry=await f.make().proveDrained(f.identity);assert.deepEqual(fields(retry),fields(p));assert.equal(retry.vaultStopSignature,f.stop.signature);assert.equal(f.store.values.size,count);
});
test('proof fails if a retained terminal changes or disappears while being observed',async()=>{
 const f=await fixture();await f.make().drain(f.identity);await f.make().sealDrained({...f.identity,vaultStop:f.stop});const path=[...f.store.values.keys()].sort().at(-1),saved=f.store.values.get(path),get=f.store.get.bind(f.store);let hits=0;
 f.store.get=async k=>{if(k===path&&++hits===3)f.store.values.delete(path);return get(k);};await assert.rejects(f.make().proveDrained(f.identity),/unavailable/);f.store.get=get;f.store.values.set(path,saved);assert.equal((await f.make().proveDrained(f.identity)).vaultStopSignature,f.stop.signature);
 f.store.values.delete(path);await assert.rejects(f.make().proveDrained(f.identity),/unavailable/);
});
test('proof entrypoint is private, defaults off and only the disabled Vault quarantine binds it',async()=>{
 const {readdir}=await import('node:fs/promises'),services=new URL('../services/',import.meta.url),authorityConfig=await readFile(new URL('v2-generation-authority/cloudflare.config.ts',services),'utf8');
 assert.match(authorityConfig,/GenerationDrainProof:exports\.worker\(\)/);assert.match(authorityConfig,/GENERATION_DRAIN_PROOF_ENABLED:bindings\.text\('false'\)/);assert.match(authorityConfig,/workersDev:false/);assert.match(authorityConfig,/previewUrls:false/);
 for(const entry of await readdir(services,{withFileTypes:true})){if(!entry.isDirectory())continue;let config;try{config=await readFile(new URL(`${entry.name}/cloudflare.config.ts`,services),'utf8');}catch(error){if(error.code==='ENOENT')continue;throw error;}if(entry.name==='kv-v2'){assert.match(config,/V2_VAULT_DRAIN_REPAIR_ENABLED:bindings\.text\(''\)/);assert.match(config,/V2_VAULT_DRAIN_PROOF:bindings\.worker\(\{worker:'cygnus-v2-generation-unconfigured',exportName:'GenerationDrainProof'\}\)/);}else assert.doesNotMatch(config,/exportName:\s*['"]GenerationDrainProof['"]/);}
});
test('historical replay binds all prior public targets and returns isolated snapshots',async()=>{
 const f=await fixture();await f.make().sealGuardedCompletedClaims({controlId:f.target.controlId,targetNamespace:f.target.targetNamespace,controlEpoch:f.target.controlEpoch,vaultStop:f.stop});
 const stage=await keys(),bridge=await keys(),vault=await keys(),target={...f.target,generation:2,bridgeObjectId:'3'.repeat(64),vaultObjectId:'4'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8,stagePublicKey:await b64(stage,'spki'),bridgeReceiptPublicKey:await b64(bridge,'spki'),vaultStopPublicKey:await b64(vault,'spki')};
 await f.make().activate({target,evidence:'hmac-sha256:v2:'+'c'.repeat(64),pauseEvidence:'hmac-sha256:v2:'+'e'.repeat(64),quarantinedOperationIds:[],quarantinedPaths:[]});
 const identity={authorityId:authority,sourceRoot:root,generation:2,bridgeObjectId:target.bridgeObjectId,vaultObjectId:target.vaultObjectId,vaultId:target.vaultId,controlId:target.controlId,targetNamespace:target.targetNamespace,controlEpoch:8},stop={controlId:target.controlId,targetNamespace:target.targetNamespace,vaultObjectId:target.vaultObjectId,epoch:8};stop.signature=await sign(vault,['cygnus.v2-vault.local-stop.v1',stop.controlId,stop.targetNamespace,stop.vaultObjectId,stop.epoch]);
 await f.make().drain(identity);await f.make().sealDrained({...identity,vaultStop:stop});const history=await f.make().observeDrainedHistory();assert.deepEqual(history.target,target);assert.deepEqual(history.targets,[f.target,target]);assert.deepEqual(history.observation,await f.make().observeDrained());
 history.target.stagePublicKey='changed';history.targets[0].vaultId='changed';const again=await f.make().observeDrainedHistory();assert.deepEqual(again.target,target);assert.deepEqual(again.targets,[f.target,target]);
});
test('even authenticated terminal bytes cannot substitute an invalid Vault stop',async()=>{
 const f=await fixture();await f.make().drain(f.identity);await f.make().sealDrained({...f.identity,vaultStop:f.stop});const path=[...f.store.values.keys()].sort().at(-1),event=JSON.parse(f.store.values.get(path));event[5].vaultStop.signature='ecdsa-p256-sha256:'+'0'.repeat(128);
 const key=await crypto.subtle.importKey('raw',Buffer.from(secret,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);event[6]='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,e.encode(JSON.stringify(event.slice(0,6))))).toString('hex');f.store.values.set(path,JSON.stringify(event));
 await assert.rejects(f.make().proveDrained(f.identity),/unavailable/);await assert.rejects(f.make().observeDrainedHistory(),/unavailable/);
});
