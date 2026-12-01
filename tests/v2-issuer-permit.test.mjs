import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
globalThis.PermitBase=class {constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const source=(await readFile(new URL('../services/v2-issuer-permit/src/index.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.PermitBase, WorkerEntrypoint=globalThis.PermitBase;');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {IssuerPrePostPermit,IssuerPreparation}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const jobId='11111111-1111-4111-8111-111111111111', request={issuance:{jobId,path:'sensitive/path',version:2,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://probe.example',previousExpiresAt:2000000000000,refreshSeconds:60},admission:{id:`issuer:${jobId}`,kind:'issuer-v2-dispatch',epoch:5,capability:'cap:v1:'+'c'.repeat(64)},gateProof:{gate:{jobId,generation:1,epoch:4},signature:'hmac-sha256:v2:'+'d'.repeat(64)}};
function fixture(){
 const objects=new Map(),events=[];let paused=false,lose=false;
 const env={PERMIT_ENABLED:'true',PERMIT_NAMESPACE:'sha256:'+'e'.repeat(64),PERMIT_KEY:Buffer.alloc(32,7).toString('base64'),
  PERMIT_JOURNAL:{async get(k){let v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}};},async put(k,v,o){assert.equal(o.onlyIf.get('If-None-Match'),'*');if(objects.has(k))return null;objects.set(k,v);if(lose){lose=false;throw Error('lost acknowledgement');}return {}; }},
  ISSUER_PROOF:{async assertEpoch(x){events.push('ops');assert.deepEqual(x,request.admission);if(paused)throw Error('paused');}},
  GATE_PROOF:{async assert(x){events.push('gate');assert.deepEqual(x,request);}},
  CLAIM_PROOF:{async assertIssuerClaim(x){events.push('claim');assert.equal(x.jobId,jobId);assert.equal(x.accountId,request.issuance.accountId);}},
  SCHEDULER_PROOF:{async assertIssuance(x){events.push('scheduler');assert.deepEqual(x.issuance,request.issuance);}},
 };
 return {p:new IssuerPrePostPermit({},env),env,objects,events,pause(){paused=true;},lose(){lose=true;}};
}
test('exact held claim and Scheduler proof precede retained permit; journal contains no secrets',async()=>{
 const f=fixture();await assert.rejects(f.p.prepare(request));await f.p.claim(request);await f.p.prepare(request);await f.p.assertPrepared(request);
 assert.ok(f.events.indexOf('claim')<f.events.indexOf('scheduler'));assert.equal(f.objects.size,2);
 for(const [key,body] of f.objects){assert.ok(!key.includes(jobId));for(const v of [request.admission.capability,request.issuance.path,request.issuance.accountId,request.gateProof.signature])assert.ok(!body.includes(v));}
 for(const altered of [{...request,issuance:{...request.issuance,path:'other'}},{...request,admission:{...request.admission,capability:'cap:v1:'+'e'.repeat(64)}},{...request,gateProof:{...request.gateProof,signature:'hmac-sha256:v2:'+'e'.repeat(64)}}])await assert.rejects(f.p.assertPrepared(altered));
});
test('lost acknowledgement of observations can be reconciled only after proofs rerun',async()=>{
 const f=fixture();f.lose();await f.p.claim(request);f.lose();await f.p.prepare(request);await f.p.assertPrepared(request);
 await f.p.claim(request);await f.p.prepare(request);assert.equal(f.events.filter(x=>x==='claim').length,2);assert.equal(f.events.filter(x=>x==='scheduler').length,2);
});
test('pause or corrupt retained evidence prevents the permit from authorizing progress',async()=>{
 const f=fixture();await f.p.claim(request);await f.p.prepare(request);const key=[...f.objects.keys()].find(x=>x.endsWith('claim.json'));f.objects.set(key,'{}');await assert.rejects(f.p.assertPrepared(request));
 const g=fixture();await g.p.claim(request);await g.p.prepare(request);g.pause();await assert.rejects(g.p.assertPrepared(request),/paused/);await assert.rejects(g.p.claim(request));
});
test('disabled or malformed configuration never writes a journal',async()=>{
 const f=fixture();f.env.PERMIT_ENABLED='false';await assert.rejects(f.p.claim(request));assert.equal(f.objects.size,0);f.env.PERMIT_ENABLED='true';f.env.PERMIT_KEY='invalid';await assert.rejects(f.p.claim(request));assert.equal(f.objects.size,0);
});

test('durable preparation resumes exact observations after lost acknowledgements',async()=>{
 const f=fixture();let state;const storage={async get(){return structuredClone(state);},async put(_k,v){state=structuredClone(v);}};
 f.env.PERMIT={claim:x=>f.p.claim(x),prepare:x=>f.p.prepare(x)};const coordinator=new IssuerPreparation({storage},f.env);
 await coordinator.begin(request);assert.equal(state.phase,'initialized');await assert.rejects(coordinator.begin({...request,issuance:{...request.issuance,path:'other'}}));
 let first=true,real=f.env.PERMIT.claim;f.env.PERMIT.claim=async x=>{await real(x);if(first){first=false;throw Error('lost');}};
 await assert.rejects(coordinator.claim(),/lost/);assert.equal(state.phase,'claiming');await coordinator.claim();assert.equal(state.phase,'claimed');
 first=true;real=f.env.PERMIT.prepare;f.env.PERMIT.prepare=async x=>{await real(x);if(first){first=false;throw Error('lost');}};
 await assert.rejects(coordinator.prepare(),/lost/);assert.equal(state.phase,'preparing');await coordinator.prepare();assert.equal(state.phase,'prepared');
 f.pause();await assert.rejects(coordinator.prepare(),/paused/);assert.equal(state.phase,'prepared');
});
test('extra fields and invalid proof are rejected before sensitive preparation state is written',async()=>{
 const f=fixture();let writes=0;const storage={async get(){return undefined;},async put(){writes++;}};const coordinator=new IssuerPreparation({storage},f.env);
 for(const changed of [{...request,secret:'must-not-persist'},{...request,issuance:{...request.issuance,extra:'secret'}},{...request,admission:{...request.admission,extra:'secret'}},{...request,gateProof:{...request.gateProof,extra:'secret'}},{...request,gateProof:{...request.gateProof,gate:{...request.gateProof.gate,extra:'secret'}}},{...request,gateProof:{...request.gateProof,signature:'bad'}}])await assert.rejects(coordinator.begin(changed));
 f.env.GATE_PROOF.assert=async()=>{throw Error('bad gate proof');};await assert.rejects(coordinator.begin(request));assert.equal(writes,0);
});
test('a delayed claim journal write after pause does not authorize progress',async()=>{
 const f=fixture();let release,entered;const atPut=new Promise(r=>{entered=r;}),wait=new Promise(r=>{release=r;});const put=f.env.PERMIT_JOURNAL.put;
 f.env.PERMIT_JOURNAL.put=async(...args)=>{entered();await wait;return put(...args);};
 const pending=f.p.claim(request);await atPut;f.pause();release();await assert.rejects(pending,/paused/);assert.equal(f.objects.size,1);await assert.rejects(f.p.prepare(request));await assert.rejects(f.p.assertPrepared(request));
});
