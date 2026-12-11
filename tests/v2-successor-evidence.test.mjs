import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
globalThis.SuccessorBase=class {constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const source=(await readFile(new URL('../services/v2-successor-evidence/src/index.ts',import.meta.url),'utf8')).replace("import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';",'const DurableObject=globalThis.SuccessorBase,WorkerEntrypoint=globalThis.SuccessorBase;');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {SuccessorEvidence}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const h='hmac-sha256:v2:'+'a'.repeat(64),old='11111111-1111-4111-8111-111111111111';
function request(jobId){return {admission:{id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:5,capability:'cap:v1:'+'c'.repeat(64)},issuance:{jobId,path:'sensitive/path',version:2,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://probe.example',previousExpiresAt:2000000000000,refreshSeconds:60},previousJobId:old,previousVersion:1};}
function fixture(){
 const objects=new Map(), states=new Map();let paused=false,lose=false;
 const env={ENABLED:'true',KEY:Buffer.alloc(32,7).toString('base64'),NAMESPACE:'sha256:'+'e'.repeat(64),STATE:{idFromName(x){return {toString:()=>x};}},
 JOURNAL:{async get(k){let v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}};},async put(k,v,o){assert.equal(o.onlyIf.get('If-None-Match'),'*');if(objects.has(k))return null;objects.set(k,v);if(lose){lose=false;throw Error('lost acknowledgement');}return {}; }},
 CONTROL:{async assertEpoch(){if(paused)throw Error('paused');}},
 SCHEDULER:{async observe(x){return {revision:3,digest:h,previousJobId:x.previousJobId,previousVersion:x.previousVersion,consumerCount:1,historyVerified:true,quiescenceProven:false,successorAuthorized:false};}},
 VAULT:{async observe(){return {itemId:'item-123',itemDigest:h,receiptDigest:h,historyVerified:true,providerCurrentVerified:false,quiescenceProven:false,successorAuthorized:false};}},
 TARGET:{async observe(){return {targetId:'d'.repeat(64),claimTag:h,quiescenceProven:false,successorAuthorized:false};},async assertPriorCompletion(){return {completionVerified:true,quiescenceProven:false,successorAuthorized:false};}}};
 function instance(id){const ctx={id:{toString:()=>id},storage:{async get(){return structuredClone(states.get(id));},async put(_k,v){states.set(id,structuredClone(v));}}};return new SuccessorEvidence(ctx,env);}
 return {env,objects,states,instance,pause(){paused=true;},lose(){lose=true;}};
}
const id='22222222-2222-4222-8222-222222222222',other='33333333-3333-4333-8333-333333333333';
async function prepare(f,id){const p=f.instance(id);await p.begin(request(id));await p.scheduler();await p.vault();return p;}
test('retains exact evidence across lost acknowledgements without disclosing capability or authorizing',async()=>{
 const f=fixture(),p=f.instance(id);f.lose();await p.begin(request(id));await assert.rejects(p.vault());f.lose();await p.scheduler();f.lose();await p.vault();f.lose();assert.deepEqual(await p.reserve(),{evidenceSlotReserved:true,currentStateVerified:false,providerCurrentVerified:false,quiescenceProven:false,successorAuthorized:false});await p.reserve();
 assert.equal([...f.objects.keys()].filter(k=>k.startsWith('v2-successor-slots/')).length,1);for(const body of f.objects.values())assert.ok(!body.includes(request(id).admission.capability));
 await assert.rejects(p.begin({...request(id),issuance:{...request(id).issuance,path:'different'}}));
});
test('one conditional slot survives competing jobs and local state rollback',async()=>{
 const f=fixture(),a=await prepare(f,id),b=await prepare(f,other),saved=structuredClone(f.states.get(id));const results=await Promise.allSettled([a.reserve(),b.reserve()]);assert.equal(results.filter(x=>x.status==='fulfilled').length,1);assert.equal(results.filter(x=>x.status==='rejected').length,1);assert.equal([...f.objects.keys()].filter(k=>k.startsWith('v2-successor-slots/')).length,1);
 if(results[0].status==='fulfilled'){f.states.set(id,saved);await a.reserve();await assert.rejects(b.reserve());}else{await assert.rejects(a.reserve());await b.reserve();}
});
test('invalid inputs, tampered journal and pause fail closed',async()=>{
 const f=fixture(),p=f.instance(id),r=request(id);await assert.rejects(p.begin({...r,secret:'must not persist'}));await assert.rejects(p.begin({...r,issuance:{...r.issuance,extra:'secret'}}));assert.equal(f.objects.size,0);await p.begin(r);await p.scheduler();const k=[...f.objects.keys()].find(k=>k.endsWith('scheduler.json'));f.objects.set(k,'{}');await assert.rejects(p.vault());
 const g=fixture(),q=await prepare(g,id);g.pause();await assert.rejects(q.reserve(),/paused/);assert.equal([...g.objects.keys()].filter(k=>k.startsWith('v2-successor-slots/')).length,0);
});

test('earlier evidence can become stale and the slot never asserts current state',async()=>{
 const f=fixture(),p=await prepare(f,id);f.env.SCHEDULER.observe=async()=>{throw Error('state changed');};f.env.VAULT.observe=async()=>{throw Error('state changed');};const result=await p.reserve();assert.equal(result.currentStateVerified,false);assert.equal(result.successorAuthorized,false);
});
test('delayed slot write after pause cannot authorize release',async()=>{
 const f=fixture(),p=await prepare(f,id);let entered,release;const waiting=new Promise(r=>{release=r;}),seen=new Promise(r=>{entered=r;});const put=f.env.JOURNAL.put;f.env.JOURNAL.put=async(k,...rest)=>{if(k.startsWith('v2-successor-slots/')){entered();await waiting;}return put(k,...rest);};const pending=p.reserve();await seen;f.pause();release();await assert.rejects(pending,/paused/);assert.equal([...f.objects.keys()].filter(k=>k.startsWith('v2-successor-slots/')).length,1);await assert.rejects(p.reserve(),/paused/);
});
test('versioned target observation chain binds each unique child to its retained predecessor',async()=>{
 const f=fixture(),first=await prepare(f,id);const expected={generationObserved:true,currentStateVerified:false,providerCurrentVerified:false,quiescenceProven:false,successorAuthorized:false};
 assert.deepEqual(await first.reserveGeneration({anchorJobId:old,ancestors:[]}),expected);await first.reserveGeneration({anchorJobId:old,ancestors:[]});
 const next=request(other);next.previousJobId=id;next.previousVersion=2;next.issuance.version=3;const second=f.instance(other);await second.begin(next);await second.scheduler();await second.vault();
 await assert.rejects(second.reserveGeneration({anchorJobId:old,ancestors:[]}));assert.deepEqual(await second.reserveGeneration({anchorJobId:old,ancestors:[old]}),expected);
 const changed='44444444-4444-4444-8444-444444444444',competing=request(changed);competing.previousJobId=id;competing.previousVersion=2;competing.issuance.version=3;const p=f.instance(changed);await p.begin(competing);await p.scheduler();await p.vault();await assert.rejects(p.reserveGeneration({anchorJobId:old,ancestors:[old]}));
 const firstSlot=[...f.objects.keys()].find(k=>k.startsWith('v2-successor-generations/'));f.objects.set(firstSlot,'[]');await assert.rejects(second.reserveGeneration({anchorJobId:old,ancestors:[old]}));
});
test('generation records cannot establish provider or writer drain, even after late writes',async()=>{
 const f=fixture(),p=await prepare(f,id);let entered,release;const waiting=new Promise(r=>{release=r;}),seen=new Promise(r=>{entered=r;});const put=f.env.JOURNAL.put;f.env.JOURNAL.put=async(k,...rest)=>{if(k.startsWith('v2-successor-generations/')){entered();await waiting;}return put(k,...rest);};const pending=p.reserveGeneration({anchorJobId:old,ancestors:[]});await seen;f.pause();release();await assert.rejects(pending,/paused/);assert.equal([...f.objects.keys()].filter(k=>k.startsWith('v2-successor-generations/')).length,1);await assert.rejects(p.reserveGeneration({anchorJobId:old,ancestors:[]}),/paused/);
});
test('legacy and generation first-child operations share the same unique slot',async()=>{
 const f=fixture(),a=await prepare(f,id),b=await prepare(f,other);await a.reserve();await assert.rejects(b.reserveGeneration({anchorJobId:old,ancestors:[]}));assert.equal((await a.reserveGeneration({anchorJobId:old,ancestors:[]})).successorAuthorized,false);
 const g=fixture(),c=await prepare(g,id),d=await prepare(g,other);await c.reserveGeneration({anchorJobId:old,ancestors:[]});await assert.rejects(d.reserve());assert.equal((await c.reserve()).successorAuthorized,false);
 const h=fixture(),e=await prepare(h,id),j=await prepare(h,other);const outcomes=await Promise.allSettled([e.reserve(),j.reserveGeneration({anchorJobId:old,ancestors:[]})]);assert.equal(outcomes.filter(x=>x.status==='fulfilled').length,1);
});
test('generation rejects missing, swapped, wrong-version and excessive ancestry',async()=>{
 const f=fixture(),a=await prepare(f,id);for(const bad of [{anchorJobId:old,ancestors:[old]},{anchorJobId:old,ancestors:[old,old]},{anchorJobId:old,ancestors:Array(33).fill(old)},{anchorJobId:old,ancestors:[],secret:'unexpected'}])await assert.rejects(a.reserveGeneration(bad));await a.reserveGeneration({anchorJobId:old,ancestors:[]});
 const next=request(other);next.previousJobId=id;next.previousVersion=3;next.issuance.version=4;const p=f.instance(other);await p.begin(next);await p.scheduler();await p.vault();await assert.rejects(p.reserveGeneration({anchorJobId:old,ancestors:[old]}));
});
