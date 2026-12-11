import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const transpile=async path=>import('data:text/javascript;base64,'+Buffer.from(ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText).toString('base64'));
const {GenerationAuthority,observationFields,completionFields}=await transpile('../services/v2-generation-authority/src/journal.ts');
const {GenerationAuthority:Old}=await transpile('./fixtures/v2-generation-before-completion.ts');
const authority='gen-root',sourceRoot='sha256:'+'a'.repeat(64),ns='sha256:'+'b'.repeat(64),key=Buffer.alloc(32,41).toString('base64'),evidence='hmac-sha256:v2:'+'c'.repeat(64),e=new TextEncoder();
const keys=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const pub=async k=>Buffer.from(await crypto.subtle.exportKey('spki',k.publicKey)).toString('base64'),priv=async k=>Buffer.from(await crypto.subtle.exportKey('pkcs8',k.privateKey)).toString('base64');
const sign=async(k,v)=>'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.privateKey,e.encode(JSON.stringify(v)))).toString('hex');
function archive(){const objects=new Map();return {objects,async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}}},async put(k,v,o){assert.equal(o.onlyIf.get('if-none-match'),'*');if(objects.has(k))return null;objects.set(k,v);return {};},async list({prefix,limit}){const ks=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:ks.slice(0,limit).map(key=>({key})),truncated:ks.length>limit};}}}
async function fixture({v2=true,v3=false,max=128,reserve=false}={}){const a=archive(),stage=await keys(),bridge=await keys(),stop=await keys(),seal=await keys(),sealKey=await priv(seal),v={async assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true};}},make=()=>new GenerationAuthority(a,v,authority,sourceRoot,key,sealKey,max,reserve),target={generation:1,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'a'.repeat(26),stagePublicKey:await pub(stage),...(v2?{bridgeReceiptPublicKey:await pub(bridge)}:{}),...(v3?{vaultStopPublicKey:await pub(stop)}:{}),controlId:'control',targetNamespace:ns,controlEpoch:7},control={controlId:'control',targetNamespace:ns,controlEpoch:7};await make().activate({target,evidence,pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});return {a,stage,bridge,stop,seal,sealKey,v,make,target,control};}
async function proof(f){const p={authorityId:authority,generation:1,bridgeObjectId:f.target.bridgeObjectId,vaultObjectId:f.target.vaultObjectId,vaultId:f.target.vaultId,operationId:'job-one',path:'secret/path',version:1,commitment:'hmac-sha256:v2:'+'d'.repeat(64),admission:{id:'admission-one',kind:'vault-v2-mutation',epoch:7}};const fields=['cygnus.generation.stage-proof.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,p.commitment,p.admission.id,p.admission.kind,p.admission.epoch];return {...p,signature:await sign(f.stage,fields)};}
async function observed(f,p,id='item-id'){return {proof:p,itemId:id,signature:await sign(f.bridge,observationFields(p,id))};}
test('completion authenticates exact readback, retains a keyed event, and never grants publication',async()=>{const f=await fixture(),p=await proof(f);await f.make().claim(p);const x=await observed(f,p),r=await f.make().complete(x);assert.equal(r.publicationAuthorized,false);assert.equal(r.itemId,'item-id');assert.deepEqual(r.admission,p.admission);assert.equal(r.bridgeObjectId,p.bridgeObjectId);assert.equal(r.vaultObjectId,p.vaultObjectId);assert.equal(r.vaultId,p.vaultId);assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.seal.publicKey,Buffer.from(r.signature.slice(18),'hex'),e.encode(JSON.stringify(completionFields(r)))),true);assert.equal((await f.make().complete(x)).head,r.head);for(const body of f.a.objects.values()){assert.equal(body.includes('secret/path'),false);assert.equal(body.includes('item-id'),false);}await f.make().seal(f.control);await assert.rejects(f.make().complete(x),/unavailable/);});
test('forged or changed readback, unknown claims and v1 targets cannot complete',async()=>{const f=await fixture(),p=await proof(f),x=await observed(f,p);await assert.rejects(f.make().complete(x),/unavailable/);await f.make().claim(p);for(const bad of [{...x,itemId:'other'},{...x,proof:{...p,version:2}},{...x,signature:'ecdsa-p256-sha256:'+'0'.repeat(128)}])await assert.rejects(f.make().complete(bad),/unavailable/);const old=await fixture({v2:false}),q=await proof(old);await old.make().claim(q);await assert.rejects(old.make().complete(await observed(old,q)),/unavailable/);});
test('seal wins the next event slot and fences a delayed completion',async()=>{const f=await fixture(),p=await proof(f);await f.make().claim(p);const x=await observed(f,p);let release,pending;try{const put=f.a.put;let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.a.put=async(k,v,o)=>{if(v.includes('"kind":"complete"')){entered();await hold;}return put(k,v,o)};pending=f.make().complete(x);await ready;await f.make().seal(f.control);release();await assert.rejects(pending,/unavailable/);await assert.rejects(f.make().complete(x),/unavailable/);}finally{release?.();await pending?.catch(()=>{});}});
test('completion winning the slot still cannot authorize publication or clear path quarantine',async()=>{const f=await fixture(),p=await proof(f);await f.make().claim(p);const x=await observed(f,p);let release,pending;try{const put=f.a.put;let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.a.put=async(k,v,o)=>{if(v.includes('"kind":"seal"')){entered();await hold;}return put(k,v,o)};pending=f.make().seal(f.control);await ready;const r=await f.make().complete(x);assert.equal(r.publicationAuthorized,false);release();await assert.rejects(pending,/unavailable/);await f.make().seal(f.control);await assert.rejects(f.make().complete(x),/unavailable/);assert.equal((await f.make().status()).claims,1);}finally{release?.();await pending?.catch(()=>{});}});
test('lost completion acknowledgement retries only the exact signed observation while running',async()=>{const f=await fixture(),p=await proof(f);await f.make().claim(p);const x=await observed(f,p),put=f.a.put;f.a.put=async(k,v,o)=>{const out=await put(k,v,o);if(v.includes('"kind":"complete"'))throw Error('lost');return out};await assert.rejects(f.make().complete(x),/unavailable/);f.a.put=put;await assert.rejects(f.make().complete(await observed(f,p,'different')),/unavailable/);assert.equal((await f.make().complete(x)).publicationAuthorized,false);});
test('v2 marker rejects the exact previous binary and reserves the last event for sealing',async()=>{const f=await fixture({max:4}),old=new Old(f.a,f.v,authority,sourceRoot,key,f.sealKey,4),p=await proof(f);await assert.rejects(old.status(),/unavailable/);await f.make().claim(p);await f.make().complete(await observed(f,p));await f.make().seal(f.control);assert.equal((await f.make().status()).sealed,true);});
test('capacity reserves completions, current seal, successor activation and successor seal',async()=>{
 const f=await fixture({v3:true,max:6}),first=await proof(f),second=await newProof(f,'job-two','secret/other');
 await f.make().claim(first);
 await assert.rejects(f.make().claim(second),/unavailable/);
 await assert.rejects(f.make().cancel(await abort(f,second)),/unavailable/);
 await f.make().complete(await observed(f,first));
 await f.make().sealGuardedCompletedClaims({...f.control,vaultStop:await signedVaultStop(f)});
 assert.equal((await f.make().observeSealed()).completedClaimsSealVerified,true);
 const stage=await keys(),bridge=await keys(),stop=await keys(),target={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8,stagePublicKey:await pub(stage),bridgeReceiptPublicKey:await pub(bridge),vaultStopPublicKey:await pub(stop)};
 await f.make().activate({target,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]});
 const successorStop={controlId:target.controlId,targetNamespace:target.targetNamespace,vaultObjectId:target.vaultObjectId,epoch:target.controlEpoch};successorStop.signature=await sign(stop,['cygnus.v2-vault.local-stop.v1',successorStop.controlId,successorStop.targetNamespace,successorStop.vaultObjectId,successorStop.epoch]);
 await f.make().sealGuardedCompletedClaims({controlId:target.controlId,targetNamespace:target.targetNamespace,controlEpoch:target.controlEpoch,vaultStop:successorStop});
 assert.equal((await f.make().observeSealed()).target.generation,2);
});
test('concurrent claims cannot both consume completion capacity',async()=>{
 const f=await fixture({v3:true,max:6}),first=await proof(f),second=await newProof(f,'job-two','secret/other'),put=f.a.put.bind(f.a);
 let release,entered,held=false;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
 f.a.put=async(k,v,o)=>{if(v.includes('"kind":"claim"')&&!held){held=true;entered();await hold;}return put(k,v,o);};
 const delayed=f.make().claim(first);
 try{await ready;await f.make().claim(second);release();await assert.rejects(delayed,/unavailable/);await assert.rejects(f.make().claim(first),/unavailable/);await f.make().complete(await observed(f,second));await f.make().sealGuardedCompletedClaims({...f.control,vaultStop:await signedVaultStop(f)});}finally{release();await delayed.catch(()=>{});}
});
test('an older overcommitted journal remains readable and permits available completions',async()=>{
 const f=await fixture({v3:true,max:6}),first=await proof(f),second=await newProof(f,'job-two','secret/other'),third=await newProof(f,'job-three','secret/third'),Previous=await transpile('./fixtures/v2-generation-before-completed-claims.ts');
 const old=new Previous.GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey,6);
 await old.claim(first);await old.claim(second);await old.claim(third);
 assert.equal((await f.make().status()).claims,3);
 await assert.rejects(f.make().cancel(await abort(f,await newProof(f,'job-four','secret/fourth'))),/unavailable/);
 await assert.rejects(f.make().sealGuardedCompletedClaims({...f.control,vaultStop:await signedVaultStop(f)}),/unavailable/);
 await f.make().complete(await observed(f,first));
 // The old writer consumed slots already: the last slot remains reserved for a seal.
 await assert.rejects(f.make().complete(await observed(f,second)),/unavailable/);
});
test('bridge, Vault and authority keys must be distinct',async()=>{const f=await fixture({v2:false});await f.make().seal(f.control);const k=await keys(),target={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),stagePublicKey:await pub(k),bridgeReceiptPublicKey:await pub(k),controlEpoch:8};await assert.rejects(f.make().activate({target,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]}),/unavailable/);});

test('v1-to-v2 handoff fences the previous binary and cannot downgrade later',async()=>{const f=await fixture({v2:false});await f.make().seal(f.control);const vault=await keys(),bridge=await keys(),t={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8,stagePublicKey:await pub(vault),bridgeReceiptPublicKey:await pub(bridge)};await f.make().activate({target:t,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]});const old=new Old(f.a,f.v,authority,sourceRoot,key,f.sealKey);await assert.rejects(old.status(),/unavailable/);await f.make().seal({controlId:'control',targetNamespace:t.targetNamespace,controlEpoch:8});const vault3=await keys(),next={...t,generation:3,bridgeObjectId:'6'.repeat(64),vaultObjectId:'7'.repeat(64),vaultId:'c'.repeat(26),targetNamespace:'sha256:'+'e'.repeat(64),controlEpoch:9,stagePublicKey:await pub(vault3)};delete next.bridgeReceiptPublicKey;await assert.rejects(f.make().activate({target:next,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]}),/unavailable/);assert.equal((await f.make().status()).generation,2);});

async function abort(f,p){const x={authorityId:p.authorityId,generation:p.generation,bridgeObjectId:p.bridgeObjectId,vaultObjectId:p.vaultObjectId,vaultId:p.vaultId,operationId:p.operationId,path:p.path,version:p.version,admission:p.admission},fields=['cygnus.generation.abort-proof.v1',x.authorityId,x.generation,x.bridgeObjectId,x.vaultObjectId,x.vaultId,x.operationId,x.path,x.version,x.admission.id,x.admission.kind,x.admission.epoch];return {...x,signature:await sign(f.stage,fields)};}
async function newProof(f,operationId,path='secret/path'){const p=await proof(f);p.operationId=operationId;p.path=path;const fields=['cygnus.generation.stage-proof.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,p.commitment,p.admission.id,p.admission.kind,p.admission.epoch];p.signature=await sign(f.stage,fields);return p;}
test('v2 cancellation beats a delayed claim, burns its ID and allows a new operation on the path',async()=>{const f=await fixture(),p=await proof(f),a=await abort(f,p);let release,pending;try{const put=f.a.put;let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.a.put=async(k,v,o)=>{if(v.includes('"kind":"claim"')){entered();await hold;}return put(k,v,o)};pending=f.make().claim(p);await ready;const r=await f.make().cancel(a);release();await assert.rejects(pending,/unavailable/);await assert.rejects(f.make().claim(p),/unavailable/);const fields=['cygnus.generation.abort-receipt.v1',r.authorityId,r.sourceRoot,r.generation,r.controlId,r.targetNamespace,r.controlEpoch,r.bridgeObjectId,r.vaultObjectId,r.vaultId,r.operationId,r.path,r.version,r.admission.id,r.admission.kind,r.admission.epoch,r.cancelSequence,r.cancelHead];assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.seal.publicKey,Buffer.from(r.cancelSignature.slice(18),'hex'),e.encode(JSON.stringify(fields))),true);assert.equal((await f.make().claim(await newProof(f,'new-op'))).dispatchAuthorized,true);}finally{release?.();await pending?.catch(()=>{});}});
test('claim wins delayed cancellation, including after completion',async()=>{const f=await fixture(),p=await proof(f),a=await abort(f,p);let release,pending;try{const put=f.a.put;let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.a.put=async(k,v,o)=>{if(v.includes('"kind":"cancel"')){entered();await hold;}return put(k,v,o)};pending=f.make().cancel(a);await ready;await f.make().claim(p);release();await assert.rejects(pending,/unavailable/);await f.make().complete(await observed(f,p));await assert.rejects(f.make().cancel(a),/unavailable/);}finally{release?.();await pending?.catch(()=>{});}});
test('seal wins a delayed new cancellation, but an exact committed cancellation can be recovered after seal',async()=>{const f=await fixture(),p=await proof(f),a=await abort(f,p);let release,pending;try{const put=f.a.put;let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.a.put=async(k,v,o)=>{if(v.includes('"kind":"cancel"')){entered();await hold;}return put(k,v,o)};pending=f.make().cancel(a);await ready;await f.make().seal(f.control);release();await assert.rejects(pending,/unavailable/);await assert.rejects(f.make().cancel(a),/unavailable/);}finally{release?.();await pending?.catch(()=>{});}const g=await fixture(),q=await proof(g),b=await abort(g,q),put=g.a.put;g.a.put=async(k,v,o)=>{const x=await put(k,v,o);if(v.includes('"kind":"cancel"'))throw Error('lost');return x};await assert.rejects(g.make().cancel(b),/unavailable/);g.a.put=put;const first=await g.make().cancel(b);await g.make().seal(g.control);const retry=await g.make().cancel(b);assert.equal(retry.cancelHead,first.cancelHead);});
test('v1 targets deny cancellation and prior binary rejects the v2 event stream',async()=>{const f=await fixture({v2:false}),p=await proof(f);await assert.rejects(f.make().cancel(await abort(f,p)),/unavailable/);const v2=await fixture(),q=await proof(v2);await v2.make().cancel(await abort(v2,q));const old=new Old(v2.a,v2.v,authority,sourceRoot,key,v2.sealKey);await assert.rejects(old.status(),/unavailable/);});
test('old cancellation receipt remains recoverable across an isolated v2 successor',async()=>{const f=await fixture(),p=await proof(f),a=await abort(f,p),prior=await f.make().cancel(a);await f.make().seal(f.control);const stage2=await keys(),bridge2=await keys(),t={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8,stagePublicKey:await pub(stage2),bridgeReceiptPublicKey:await pub(bridge2)};await f.make().activate({target:t,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]});assert.equal((await f.make().cancel(a)).cancelHead,prior.cancelHead);await assert.rejects(f.make().claim(p),/unavailable/);});

test('current completion observation authenticates the retained receipt and denies after seal',async()=>{
 const f=await fixture({v3:true}),p=await proof(f);await f.make().claim(p);const receipt=await f.make().complete(await observed(f,p));
 assert.deepEqual(await f.make().assertCompletion(receipt),{completionVerified:true,generationRunning:true,activationAuthorized:false});
 for(const altered of [{...receipt,itemId:'changed'},{...receipt,sequence:receipt.sequence+1},{...receipt,commitment:'hmac-sha256:v2:'+'e'.repeat(64)},{...receipt,signature:'ecdsa-p256-sha256:'+'0'.repeat(128)}])await assert.rejects(f.make().assertCompletion(altered),/unavailable/);
 const stop=await signedVaultStop(f);await f.make().sealGuarded({...f.control,vaultStop:stop});await assert.rejects(f.make().assertCompletion(receipt),/unavailable/);
});

test('completion observation detects seal arriving across its asynchronous check',async()=>{
 const f=await fixture({v3:true}),p=await proof(f);await f.make().claim(p);const receipt=await f.make().complete(await observed(f,p));const get=f.a.get.bind(f.a);let release,entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);let calls=0;
 f.a.get=async key=>{const result=await get(key);if(++calls===1){entered();await hold;}return result;};const pending=f.make().assertCompletion(receipt);await ready;await f.make().sealGuarded({...f.control,vaultStop:await signedVaultStop(f)});release();await assert.rejects(pending,/unavailable/);
});

async function signedVaultStop(f,changes={}){const p={controlId:f.control.controlId,targetNamespace:f.control.targetNamespace,vaultObjectId:f.target.vaultObjectId,epoch:f.control.controlEpoch,...changes};return {...p,signature:await sign(f.stop,['cygnus.v2-vault.local-stop.v1',p.controlId,p.targetNamespace,p.vaultObjectId,p.epoch])};}

test('v3 seal rejects unsigned, forged, wrong-target and stale-epoch stops at the actual journal sink',async()=>{
 const f=await fixture({v3:true}),stop=await signedVaultStop(f);await assert.rejects(f.make().seal(f.control),/unavailable/);
 for(const bad of [{...stop,signature:'ecdsa-p256-sha256:'+'0'.repeat(128)},await signedVaultStop(f,{vaultObjectId:'9'.repeat(64)}),await signedVaultStop(f,{epoch:8})])await assert.rejects(f.make().sealGuarded({...f.control,vaultStop:bad}),/unavailable/);
 const result=await f.make().sealGuarded({...f.control,vaultStop:stop});assert.equal(result.generation,1);assert.equal((await f.make().status()).sealed,true);await assert.rejects(f.make().seal(f.control),/unavailable/);
});

test('a v2 completion remains diagnostic and cannot authorize current publication',async()=>{const f=await fixture(),p=await proof(f);await f.make().claim(p);const r=await f.make().complete(await observed(f,p));await assert.rejects(f.make().assertCompletion(r),/unavailable/);});

test('v3 marker excludes the exact prior completion binary and cannot downgrade at succession',async()=>{
 const Previous=await transpile('./fixtures/v2-generation-before-vault-stop.ts'),f=await fixture({v3:true});const old=new Previous.GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey);await assert.rejects(old.status(),/unavailable/);
 await f.make().sealGuarded({...f.control,vaultStop:await signedVaultStop(f)});const stage2=await keys(),bridge2=await keys(),t={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8,stagePublicKey:await pub(stage2),bridgeReceiptPublicKey:await pub(bridge2)};delete t.vaultStopPublicKey;
 await assert.rejects(f.make().activate({target:t,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]}),/unavailable/);
});

test('a claim and guarded seal compete for the same retained slot',async()=>{
 const f=await fixture({v3:true}),p=await proof(f),stop=await signedVaultStop(f),put=f.a.put;let release,entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
 f.a.put=async(k,v,o)=>{if(v.includes('"kind":"claim"')){entered();await hold;}return put(k,v,o)};const delayed=f.make().claim(p);await ready;await f.make().sealGuarded({...f.control,vaultStop:stop});release();await assert.rejects(delayed,/unavailable/);await assert.rejects(f.make().claim(p),/unavailable/);
});

test('a previously signed stop is historical evidence and cannot detect an independently restored Vault',async()=>{
 const f=await fixture({v3:true}),stop=await signedVaultStop(f);let localStop=true;localStop=false;assert.equal(localStop,false);
 // This simulates a Vault PITR after signing. The authority cannot observe it;
 // the signature still verifies and seal succeeds, so restore isolation is mandatory.
 assert.equal((await f.make().sealGuarded({...f.control,vaultStop:stop})).generation,1);
});

test('retirement observation requires a positive matching v3 seal and never infers running from its absence',async()=>{
 const f=await fixture({v3:true}),request={authorityId:authority,sourceRoot,generation:1,vaultObjectId:f.target.vaultObjectId,controlId:f.control.controlId,targetNamespace:ns};
 await assert.rejects(f.make().observeVaultRetirement(request),/unavailable/);
 let release,pending;try{
  const put=f.a.put.bind(f.a);let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
  f.a.put=async(k,v,o)=>{if(v.includes('"kind":"seal"')){entered();await hold;}return put(k,v,o)};
  pending=f.make().sealGuarded({...f.control,vaultStop:await signedVaultStop(f)});await ready;
  await assert.rejects(f.make().observeVaultRetirement(request),/unavailable/);
  release();await pending;
  const observed=await f.make().observeVaultRetirement(request);
  assert.equal(observed.retired,true);assert.equal(observed.activationAuthorized,false);assert.equal(observed.controlEpoch,7);
  for(const change of [{authorityId:'other'},{sourceRoot:'sha256:'+'e'.repeat(64)},{generation:2},{vaultObjectId:'9'.repeat(64)},{controlId:'other'},{targetNamespace:'sha256:'+'f'.repeat(64)}])await assert.rejects(f.make().observeVaultRetirement({...request,...change}),/unavailable/);
  const prior=await transpile('./fixtures/v2-generation-before-vault-stop.ts');assert.equal(typeof (new prior.GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey)).observeVaultRetirement,'undefined');
  f.a.objects.delete(`v2-generation/${sourceRoot}/${authority}/00000001.json`);
  // After deletion the ordinary status sees an active prefix. The recovery
  // observer requires a positive seal and refuses to authorize startup.
  assert.equal((await f.make().status()).sealed,false);await assert.rejects(f.make().observeVaultRetirement(request),/unavailable/);
 }finally{release?.();await pending?.catch(()=>{});}
});

test('retirement observation remains positive after a distinct successor starts',async()=>{
 const f=await fixture({v3:true}),request={authorityId:authority,sourceRoot,generation:1,vaultObjectId:f.target.vaultObjectId,controlId:f.control.controlId,targetNamespace:ns};
 await f.make().sealGuarded({...f.control,vaultStop:await signedVaultStop(f)});const old=await f.make().observeVaultRetirement(request),stage2=await keys(),bridge2=await keys(),stop2=await keys(),next={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8,stagePublicKey:await pub(stage2),bridgeReceiptPublicKey:await pub(bridge2),vaultStopPublicKey:await pub(stop2)};
 await f.make().activate({target:next,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]});assert.deepEqual(await f.make().observeVaultRetirement(request),old);
 await assert.rejects(f.make().observeVaultRetirement({...request,generation:2,vaultObjectId:next.vaultObjectId,targetNamespace:next.targetNamespace}),/unavailable/);
});

// Simulate the documented S3 bucket-lock error; this does not exercise a live
// locked bucket or establish the Workers binding's exact error representation.
// https://developers.cloudflare.com/r2/api/s3/conditional-operations/
test('locked existing journal slot fences a delayed claim even when R2 throws instead of returning a failed condition',async()=>{
 const f=await fixture({v3:true}),p=await proof(f),put=f.a.put;let release,entered,conflicts=0;const hold=new Promise(r=>release=r),ready=new Promise(r=>entered=r);
 f.a.put=async(k,v,o)=>{if(v.includes('"kind":"claim"')){entered();await hold;}if(f.a.objects.has(k)){conflicts++;throw Error('ObjectLockedByBucketPolicy');}return put(k,v,o);};
 const pending=f.make().claim(p);try{await ready;await f.make().sealGuarded({...f.control,vaultStop:await signedVaultStop(f)});release();await assert.rejects(pending,/unavailable/);assert.equal(conflicts,1);await assert.rejects(f.make().claim(p),/unavailable/);const status=await f.make().status();assert.equal(status.sealed,true);assert.equal(status.claims,0);}finally{release();await pending.catch(()=>{});}
});

test('locked completion race rejects the loser and reconciles only the exact observation',async()=>{
 const f=await fixture({v3:true}),p=await proof(f),put=f.a.put;await f.make().claim(p);const observation=await observed(f,p);
 let release,entered,heldOnce=false,conflicts=0;const hold=new Promise(r=>release=r),ready=new Promise(r=>entered=r);
 f.a.put=async(k,v,o)=>{if(v.includes('"kind":"complete"')&&!heldOnce){heldOnce=true;entered();await hold;}if(f.a.objects.has(k)){conflicts++;throw Error('ObjectLockedByBucketPolicy');}return put(k,v,o);};
 const delayed=f.make().complete(observation);try{
  await ready;const winner=await f.make().complete(observation);release();await assert.rejects(delayed,/unavailable/);assert.equal(conflicts,1);
  await assert.rejects(f.make().complete(await observed(f,p,'different-item')),/unavailable/);
  const completed=await f.make().complete(observation);assert.equal(completed.publicationAuthorized,false);assert.equal(completed.itemId,'item-id');assert.equal(completed.head,winner.head);
  await assert.rejects(f.make().claim(p),/unavailable/);
 }finally{release();await delayed.catch(()=>{});}
});

test('completed-claims seal refuses unresolved claim and legacy seal cannot become a v4 proof',async()=>{
 const f=await fixture({v3:true}),p=await proof(f),stop=await signedVaultStop(f),input={...f.control,vaultStop:stop};await f.make().claim(p);
 await assert.rejects(f.make().sealGuardedCompletedClaims(input),/unavailable/);
 const done=await f.make().complete(await observed(f,p));assert.equal(done.publicationAuthorized,false);
 const seal=await f.make().sealGuardedCompletedClaims(input);assert.equal(seal.generation,1);
 const fields=['cygnus.generation.seal-proof.v4-completed-claims',seal.authorityId,seal.sourceRoot,seal.controlId,seal.targetNamespace,seal.controlEpoch,seal.generation,seal.sealSequence,seal.sealHead,seal.vaultObjectId,seal.vaultStopKeyId];
 assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.seal.publicKey,Buffer.from(seal.signature.slice(18),'hex'),e.encode(JSON.stringify(fields))),true);
 assert.equal(JSON.parse([...f.a.objects.values()].at(-1))[0],'cygnus.generation.event.v4-completed-claims');
 const Previous=await transpile('./fixtures/v2-generation-before-completed-claims.ts');await assert.rejects(new Previous.GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey).status(),/unavailable/);
 await assert.rejects(f.make().sealGuarded(input),/unavailable/);
 const legacy=await fixture({v3:true}),prior=await signedVaultStop(legacy);await legacy.make().sealGuarded({...legacy.control,vaultStop:prior});
 assert.equal((await legacy.make().status()).sealed,true);await assert.rejects(legacy.make().sealGuardedCompletedClaims({...legacy.control,vaultStop:prior}),/unavailable/);
 const withoutCompletion=await fixture({v2:false});await assert.rejects(withoutCompletion.make().sealGuardedCompletedClaims({...withoutCompletion.control,vaultStop:await signedVaultStop(withoutCompletion)}),/unavailable/);
});

test('completed-claims seal and an uncommitted claim compete for the retained slot',async()=>{
 for(const winner of ['seal','claim']){
  const f=await fixture({v3:true}),p=await proof(f),input={...f.control,vaultStop:await signedVaultStop(f)},put=f.a.put.bind(f.a);let release,entered;
  const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r),delayedKind=winner==='seal'?'claim':'completed-claims-seal';
  f.a.put=async(k,v,o)=>{if(v.includes(`"kind":"${delayedKind}"`)){entered();await hold;}return put(k,v,o);};
  const pending=winner==='seal'?f.make().claim(p):f.make().sealGuardedCompletedClaims(input);
  try{await ready;if(winner==='seal'){await f.make().sealGuardedCompletedClaims(input);release();await assert.rejects(pending,/unavailable/);await assert.rejects(f.make().claim(p),/unavailable/);}else{await f.make().claim(p);release();await assert.rejects(pending,/unavailable/);await assert.rejects(f.make().sealGuardedCompletedClaims(input),/unavailable/);await f.make().complete(await observed(f,p));await f.make().sealGuardedCompletedClaims(input);}}finally{release();await pending.catch(()=>{});}
 }
});

test('v4 replay rejects an authenticated seal with an unresolved claim',async()=>{
 const f=await fixture({v3:true}),p=await proof(f),stop=await signedVaultStop(f);await f.make().claim(p);const legacy=await f.make().sealGuarded({...f.control,vaultStop:stop});
 const lastKey=[...f.a.objects.keys()].sort().at(-1),body=JSON.parse(f.a.objects.get(lastKey));body[0]='cygnus.generation.event.v4-completed-claims';body[5].kind='completed-claims-seal';
 const k=await crypto.subtle.importKey('raw',Buffer.from(key,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);body[6]='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,e.encode(JSON.stringify(body.slice(0,6))))).toString('hex');f.a.objects.set(lastKey,JSON.stringify(body));
 assert.equal(legacy.generation,1);await assert.rejects(f.make().status(),/unavailable/);
});

test('completed-claims seal reconciles a lost append acknowledgement without a second seal',async()=>{
 const f=await fixture({v3:true}),input={...f.control,vaultStop:await signedVaultStop(f)},put=f.a.put.bind(f.a);let lost=false;
 f.a.put=async(k,v,o)=>{const value=await put(k,v,o);if(!lost&&v.includes('"kind":"completed-claims-seal"')){lost=true;throw Error('lost acknowledgement');}return value;};
 await assert.rejects(f.make().sealGuardedCompletedClaims(input),/unavailable/);f.a.put=put;const count=f.a.objects.size,proof=await f.make().sealGuardedCompletedClaims(input);assert.equal(f.a.objects.size,count);assert.equal((await f.make().status()).sealed,true);assert.equal(proof.generation,1);await assert.rejects(f.make().sealGuarded(input),/unavailable/);
});

test('v4 seal covers only current claims after an earlier permissive generation',async()=>{
 const f=await fixture({v3:true}),old=await proof(f);await f.make().claim(old);await f.make().sealGuarded({...f.control,vaultStop:await signedVaultStop(f)});
 const stage=await keys(),bridge=await keys(),stop=await keys(),t={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8,stagePublicKey:await pub(stage),bridgeReceiptPublicKey:await pub(bridge),vaultStopPublicKey:await pub(stop)};
 await f.make().activate({target:t,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]});
 const next={...old,generation:2,bridgeObjectId:t.bridgeObjectId,vaultObjectId:t.vaultObjectId,vaultId:t.vaultId,operationId:'next-job',admission:{...old.admission,epoch:8}};next.signature=await sign(stage,['cygnus.generation.stage-proof.v1',next.authorityId,next.generation,next.bridgeObjectId,next.vaultObjectId,next.vaultId,next.operationId,next.path,next.version,next.commitment,next.admission.id,next.admission.kind,next.admission.epoch]);
 await assert.rejects(f.make().claim(next),/unavailable/);const stopProof={controlId:t.controlId,targetNamespace:t.targetNamespace,vaultObjectId:t.vaultObjectId,epoch:t.controlEpoch};stopProof.signature=await sign(stop,['cygnus.v2-vault.local-stop.v1',stopProof.controlId,stopProof.targetNamespace,stopProof.vaultObjectId,stopProof.epoch]);
 assert.equal((await f.make().sealGuardedCompletedClaims({controlId:t.controlId,targetNamespace:t.targetNamespace,controlEpoch:t.controlEpoch,vaultStop:stopProof})).generation,2);
});

function drainIdentity(f){return {authorityId:authority,sourceRoot,generation:f.target.generation,bridgeObjectId:f.target.bridgeObjectId,vaultObjectId:f.target.vaultObjectId,vaultId:f.target.vaultId,...f.control};}

test('opt-in retained drain rejects new work and legacy seals, while pending authenticated completion remains possible',async()=>{
 const f=await fixture({v3:true,reserve:true}),p=await proof(f),identity=drainIdentity(f),observation=await observed(f,p),old=await transpile('./fixtures/v2-generation-before-drain.ts');
 await f.make().claim(p);const recorded=await f.make().drain(identity);assert.equal(recorded.pendingClaims,1);assert.equal(recorded.quiescenceVerified,false);assert.equal(recorded.activationAuthorized,false);
 await assert.rejects(new old.GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey).status(),/unavailable/);
 await assert.rejects(f.make().claim(await newProof(f,'new-operation','different/path')),/unavailable/);
 await assert.rejects(f.make().cancel(await abort(f,await newProof(f,'other-operation','different/path'))),/unavailable/);
 const input={...identity,vaultStop:await signedVaultStop(f)};
 for(const seal of [()=>f.make().seal(f.control),()=>f.make().sealGuarded({...f.control,vaultStop:input.vaultStop}),()=>f.make().sealGuardedCompletedClaims({...f.control,vaultStop:input.vaultStop}),()=>f.make().sealDrained(input)])await assert.rejects(seal(),/unavailable/);
 const completion=await f.make().complete(observation);assert.equal(completion.publicationAuthorized,false);await assert.rejects(f.make().assertCompletion(completion),/unavailable/);
 const resumed=await f.make().drain(identity);assert.equal(resumed.sequence,recorded.sequence);assert.equal(resumed.head,recorded.head);assert.equal(resumed.pendingClaims,0);
 const terminal=await f.make().sealDrained(input);assert.equal(terminal.quiescenceVerified,false);assert.equal(terminal.activationAuthorized,false);await assert.rejects(f.make().observeSealed(),/unavailable/);await assert.rejects(f.make().observeVaultRetirement({authorityId:authority,sourceRoot,generation:1,vaultObjectId:f.target.vaultObjectId,controlId:f.control.controlId,targetNamespace:ns}),/unavailable/);
 const retry=await f.make().drain(identity);assert.equal(retry.sealed,true);assert.deepEqual(await f.make().sealDrained(input),terminal);
 const next={...f.target,generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:8};
 await assert.rejects(f.make().activate({target:next,evidence,pauseEvidence:evidence,quarantinedOperationIds:[],quarantinedPaths:[]}),/unavailable/);
});

test('drain requires exact current target identity and is disabled without explicit capacity reservation',async()=>{
 const f=await fixture({v3:true,reserve:true}),identity=drainIdentity(f);
 for(const changed of [{authorityId:'other'},{sourceRoot:'sha256:'+'f'.repeat(64)},{generation:2},{bridgeObjectId:'8'.repeat(64)},{vaultObjectId:'9'.repeat(64)},{vaultId:'b'.repeat(26)},{controlId:'other'},{targetNamespace:'sha256:'+'e'.repeat(64)},{controlEpoch:8},{extra:true}])await assert.rejects(f.make().drain({...identity,...changed}),/unavailable/);
 assert.equal(f.a.objects.size,1);const legacy=await fixture({v3:true});await assert.rejects(legacy.make().drain(drainIdentity(legacy)),/unavailable/);
});

test('claim and drain compete for the same retained slot, in both orders',async()=>{
 for(const winner of ['drain','claim']){
  const f=await fixture({v3:true,reserve:true}),p=await proof(f),identity=drainIdentity(f),put=f.a.put.bind(f.a);let release,entered;
  const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r),delayed=winner==='drain'?'claim':'drain';
  f.a.put=async(k,v,o)=>{if(v.includes(`"kind":"${delayed}"`)){entered();await hold;}return put(k,v,o);};
  const pending=winner==='drain'?f.make().claim(p):f.make().drain(identity);
  try{await ready;if(winner==='drain'){assert.equal((await f.make().drain(identity)).pendingClaims,0);release();await assert.rejects(pending,/unavailable/);await assert.rejects(f.make().claim(p),/unavailable/);}else{await f.make().claim(p);release();await assert.rejects(pending,/unavailable/);assert.equal((await f.make().drain(identity)).pendingClaims,1);await assert.rejects(f.make().sealDrained({...identity,vaultStop:await signedVaultStop(f)}),/unavailable/);await f.make().complete(await observed(f,p));await f.make().sealDrained({...identity,vaultStop:await signedVaultStop(f)});}}finally{release();await pending.catch(()=>{});}
 }
});

test('drain before the final claim read suppresses a grant and leaves the claim unresolved',async()=>{
 const f=await fixture({v3:true,reserve:true}),p=await proof(f),identity=drainIdentity(f),put=f.a.put.bind(f.a);let entered,release;
 const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
 f.a.put=async(k,v,o)=>{const out=await put(k,v,o);if(v.includes('"kind":"claim"')){entered();await hold;}return out;};
 const pending=f.make().claim(p);try{await ready;assert.equal((await f.make().drain(identity)).pendingClaims,1);await assert.rejects(f.make().sealDrained({...identity,vaultStop:await signedVaultStop(f)}),/unavailable/);release();await assert.rejects(pending,/unavailable/);assert.equal((await f.make().drain(identity)).pendingClaims,1);await assert.rejects(f.make().claim(p),/unavailable/);}finally{release();await pending.catch(()=>{});}
});

test('ambiguous final claim read suppresses the grant without cancelling the retained claim',async()=>{
 const f=await fixture({v3:true,reserve:true}),p=await proof(f),list=f.a.list.bind(f.a);let calls=0;
 f.a.list=async options=>{calls++;if(calls===2)throw Error('unavailable read');return list(options);};
 await assert.rejects(f.make().claim(p),/unavailable read/);f.a.list=list;
 assert.equal((await f.make().status()).claims,1);assert.equal((await f.make().drain(drainIdentity(f))).pendingClaims,1);await assert.rejects(f.make().claim(p),/unavailable/);
});

test('completion observed before the final claim read suppresses a duplicate grant',async()=>{
 const f=await fixture({v3:true,reserve:true}),p=await proof(f),put=f.a.put.bind(f.a);let entered,release;
 const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
 f.a.put=async(k,v,o)=>{const out=await put(k,v,o);if(v.includes('"kind":"claim"')){entered();await hold;}return out;};
 const pending=f.make().claim(p);
 try{await ready;const completion=await f.make().complete(await observed(f,p));assert.equal(completion.publicationAuthorized,false);release();await assert.rejects(pending,/unavailable/);assert.equal((await f.make().drain(drainIdentity(f))).pendingClaims,0);await assert.rejects(f.make().claim(p),/unavailable/);}finally{release();await pending.catch(()=>{});}
});

test('non-opted-in writer still returns a claim grant after the drain marker',async()=>{
 const f=await fixture({v3:true,reserve:false}),p=await proof(f),put=f.a.put.bind(f.a);let entered,release;
 const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
 f.a.put=async(k,v,o)=>{const out=await put(k,v,o);if(v.includes('"kind":"claim"')){entered();await hold;}return out;};
 const pending=f.make().claim(p),drainer=new GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey,128,true);
 try{await ready;assert.equal((await drainer.drain(drainIdentity(f))).pendingClaims,1);release();assert.equal((await pending).dispatchAuthorized,true);assert.equal((await drainer.drain(drainIdentity(f))).pendingClaims,1);}finally{release();await pending.catch(()=>{});}
});

test('lost drain and completion acknowledgements reconcile exact retained events during drain',async()=>{
 const f=await fixture({v3:true,reserve:true}),p=await proof(f),identity=drainIdentity(f),put=f.a.put.bind(f.a);await f.make().claim(p);let lostDrain=false,lostCompletion=false;
 f.a.put=async(k,v,o)=>{const out=await put(k,v,o);if(!lostDrain&&v.includes('"kind":"drain"')){lostDrain=true;throw Error('lost');}if(!lostCompletion&&v.includes('"kind":"complete"')){lostCompletion=true;throw Error('lost');}return out;};
 await assert.rejects(f.make().drain(identity),/unavailable/);const drain=await f.make().drain(identity);assert.equal(drain.pendingClaims,1);const x=await observed(f,p);await assert.rejects(f.make().complete(x),/unavailable/);
 const done=await f.make().complete(x);assert.equal(done.publicationAuthorized,false);assert.equal((await f.make().drain(identity)).head,drain.head);await f.make().sealDrained({...identity,vaultStop:await signedVaultStop(f)});
});

test('opt-in reserves drain capacity and rejects overcommitted older histories',async()=>{
 const f=await fixture({v3:true,reserve:true,max:7}),p=await proof(f),q=await newProof(f,'second','other/path');await f.make().claim(p);await assert.rejects(f.make().claim(q),/unavailable/);
 await f.make().drain(drainIdentity(f));await f.make().complete(await observed(f,p));await f.make().sealDrained({...drainIdentity(f),vaultStop:await signedVaultStop(f)});
 const g=await fixture({v3:true,reserve:true,max:6}),old=await transpile('./fixtures/v2-generation-before-completed-claims.ts'),prior=new old.GenerationAuthority(g.a,g.v,authority,sourceRoot,key,g.sealKey,6);await prior.claim(await proof(g));await prior.claim(await newProof(g,'second','other/path'));await prior.claim(await newProof(g,'third','third/path'));await assert.rejects(g.make().drain(drainIdentity(g)),/unavailable/);assert.equal((await g.make().status()).sealed,false);
});

test('a pre-drain binary cannot append a delayed claim or legacy seal after v5 wins',async()=>{
 const Previous=await transpile('./fixtures/v2-generation-before-drain.ts');
 for(const kind of ['claim','seal']){
  const f=await fixture({v3:true,reserve:true}),identity=drainIdentity(f),p=await proof(f),old=new Previous.GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey),put=f.a.put.bind(f.a);let entered,release;
  const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r),needle=kind==='seal'?'completed-claims-seal':'claim';
  f.a.put=async(k,v,o)=>{if(v.includes(`"kind":"${needle}"`)){entered();await hold;}return put(k,v,o);};
  const pending=kind==='claim'?old.claim(p):old.sealGuardedCompletedClaims({...f.control,vaultStop:await signedVaultStop(f)});
  try{await ready;await f.make().drain(identity);release();await assert.rejects(pending,/unavailable/);await assert.rejects(old.status(),/unavailable/);}finally{release();await pending.catch(()=>{});}
 }
 const f=await fixture({v3:true,reserve:true}),identity=drainIdentity(f),old=new Previous.GenerationAuthority(f.a,f.v,authority,sourceRoot,key,f.sealKey);await old.sealGuardedCompletedClaims({...f.control,vaultStop:await signedVaultStop(f)});await assert.rejects(f.make().drain(identity),/unavailable/);
});

test('drained terminal retry requires the identical previously recorded stop proof',async()=>{
 const f=await fixture({v3:true,reserve:true}),identity=drainIdentity(f),stop=await signedVaultStop(f),input={...identity,vaultStop:stop};await f.make().drain(identity);
 const put=f.a.put.bind(f.a);let lost=false;f.a.put=async(k,v,o)=>{const out=await put(k,v,o);if(!lost&&v.includes('"kind":"drained-seal"')){lost=true;throw Error('lost');}return out;};
 await assert.rejects(f.make().sealDrained(input),/unavailable/);f.a.put=put;const result=await f.make().sealDrained(input);assert.equal(result.activationAuthorized,false);
 const equivalent=await signedVaultStop(f);assert.notEqual(equivalent.signature,stop.signature);await assert.rejects(f.make().sealDrained({...identity,vaultStop:equivalent}),/unavailable/);
});

test('a completion observation in progress rejects when drain wins before its final check',async()=>{
 const f=await fixture({v3:true,reserve:true}),p=await proof(f);await f.make().claim(p);const receipt=await f.make().complete(await observed(f,p)),get=f.a.get.bind(f.a);let release,entered,calls=0;
 const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.a.get=async key=>{const result=await get(key);if(++calls===1){entered();await hold;}return result;};
 const pending=f.make().assertCompletion(receipt);try{await ready;await f.make().drain(drainIdentity(f));release();await assert.rejects(pending,/unavailable/);}finally{release();await pending.catch(()=>{});}
});
