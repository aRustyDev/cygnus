import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
globalThis.ObservationBase=class {constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const source=(await readFile(new URL('../services/v2-restore-evidence/src/index.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.ObservationBase, WorkerEntrypoint=globalThis.ObservationBase;');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {HistoryObservationSigner,ConsumerObservationSigner,ObservationVerifier}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const root='11111111-1111-4111-8111-111111111111',op='22222222-2222-4222-8222-222222222222',claimId='33333333-3333-4333-8333-333333333333',target='a'.repeat(32),digest='hmac-sha256:v2:'+'e'.repeat(64);
function storage(){const db=new DatabaseSync(':memory:');return {db,sql:{exec(q,...args){const s=db.prepare(q),rows=s.columns().length?s.all(...args):(s.run(...args),[]);return {toArray:()=>rows};}},transactionSync(f){db.exec('BEGIN');try{const r=f();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};}
async function fixture(){
 const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),other=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const base64=async(format,k)=>Buffer.from(await crypto.subtle.exportKey(format,k)).toString('base64');
 const claim={rootId:root,claimId,operationId:op,target,generation:2,epoch:4,restored:'0004',undo:'0005',operationsEpoch:3,operationsRevision:7,operationsDigest:digest,anchorId:'anchor'};
 const claimDigest='sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.issuer-gate.restore-release-claim.v1',claim.rootId,claim.claimId,claim.operationId,claim.target,claim.generation,claim.epoch,claim.restored,claim.undo,claim.operationsEpoch,claim.operationsRevision,claim.operationsDigest,claim.anchorId])))).toString('hex');
 const frozen={rootId:root,operationId:op,target,selected:'0001',before:'0003',restored:'0004',undo:'0005',claim,claimDigest,activationAuthorized:false};
 const gate={generation:2,epoch:4,paused:true,outstanding:0,drained:true},lease={id:root,generation:2,epoch:4,target,selected:'0001',before:'0003',state:'held'},ops={id:root,epoch:3,revision:7,digest,anchorId:'anchor'},history={revision:7,digest,anchorId:'anchor',restoreAuthorized:false};
 let reads=0,changed=false;
 const archive=new Map();
 const env={OBSERVATION_NAMESPACE:'test-verifier',OBSERVATION_ARCHIVE:{async put(k,v){if(archive.has(k))return null;archive.set(k,v);return {};},async head(k){return archive.has(k)?{}:null;}},TARGET_NAMESPACE:target,HISTORY_KEY_ID:'history-key',HISTORY_PRIVATE_KEY:await base64('pkcs8',key.privateKey),HISTORY_PUBLIC_KEY:await base64('spki',key.publicKey),CONSUMER_PUBLIC_KEY:await base64('spki',other.publicKey),
  RESTORE_EVIDENCE:{async frozen(){return structuredClone(frozen);}},GATE_ADMIN:{async status(){return {...gate};}},GATE_RESTORE:{async lease(){return {...lease};},async claim(){return {claim:{...claim},claimDigest};}},OPERATIONS_CONTROL:{async assertRestore(){return {...ops};}},OPERATIONS_AUTHORITY:{async current(){return {...history};}},SCHEDULER:{async currentBookmark(){reads++;return changed && reads>1?'0007':'0004';}}};
 const db=storage(),signer=new HistoryObservationSigner({},env),verify=new ObservationVerifier({storage:db},env);
 return {env,db,signer,verify,gate,history,claim,archive,change:()=>{reads=0;changed=true;}};
}
test('signed history observation is bound to frozen leases and one-use challenge',async()=>{
 const f=await fixture();try{const challenge=f.verify.issue({operationId:op}), proof=await f.signer.observe({id:op,challenge:challenge.challenge});
 const value=await f.verify.verify({id:challenge.id,evidence:proof});assert.equal(value.verified,true);assert.equal(value.activationAuthorized,false);
 await assert.rejects(f.verify.verify({id:challenge.id,evidence:proof}),/challenge unavailable/);
 assert.throws(()=>new ConsumerObservationSigner({},f.env).observe(),/provider and consumer evidence unavailable/);
 }finally{f.db.db.close();}
});
test('tampering, replay to another challenge, and shared authority keys are rejected',async()=>{
 const f=await fixture();try{const first=f.verify.issue({operationId:op}),other=f.verify.issue({operationId:op}), proof=await f.signer.observe({id:op,challenge:first.challenge});
 await assert.rejects(f.verify.verify({id:other.id,evidence:proof}),/differs/);
 const values=JSON.parse(proof);values[8]='0000';await assert.rejects(f.verify.verify({id:first.id,evidence:JSON.stringify(values)}),/signature invalid/);
 const original=f.env.CONSUMER_PUBLIC_KEY;f.env.CONSUMER_PUBLIC_KEY=f.env.HISTORY_PUBLIC_KEY;await assert.rejects(f.verify.verify({id:first.id,evidence:proof}),/independent/);f.env.CONSUMER_PUBLIC_KEY=original;
 assert.equal((await f.verify.verify({id:first.id,evidence:proof})).verified,true);
 }finally{f.db.db.close();}
});
test('parallel verification consumes at most one challenge',async()=>{
 const f=await fixture();try{const c=f.verify.issue({operationId:op}),proof=await f.signer.observe({id:op,challenge:c.challenge});const result=await Promise.allSettled([f.verify.verify({id:c.id,evidence:proof}),f.verify.verify({id:c.id,evidence:proof})]);assert.equal(result.filter(r=>r.status==='fulfilled').length,1);assert.equal(result.filter(r=>r.status==='rejected').length,1);}finally{f.db.db.close();}
});
test('signer refuses changed history, stale gate, bookmarks and unknown restore',async()=>{
 const f=await fixture();try{const c=f.verify.issue({operationId:op});f.history.revision++;await assert.rejects(f.signer.observe({id:op,challenge:c.challenge}),/evidence changed/);f.history.revision--;
 f.gate.outstanding=1;await assert.rejects(f.signer.observe({id:op,challenge:c.challenge}),/evidence changed/);f.gate.outstanding=0;
 await assert.rejects(f.signer.observe({id:root,challenge:c.challenge}),/target differs/);f.change();await assert.rejects(f.signer.observe({id:op,challenge:c.challenge}),/evidence changed/);
 }finally{f.db.db.close();}
});

test('restoring verifier SQLite cannot replay an externally consumed challenge',async()=>{
 const f=await fixture();try{
   const c=f.verify.issue({operationId:op}),proof=await f.signer.observe({id:op,challenge:c.challenge});
   assert.equal((await f.verify.verify({id:c.id,evidence:proof})).verified,true);
   // Simulate PITR of the verifier metadata to the pre-consumption row while
   // its separately protected create-only archive remains current.
   f.db.db.prepare('UPDATE restore_observation_challenges SET consumed=0 WHERE id=?').run(c.id);
   const restarted=new ObservationVerifier({storage:f.db},f.env);
   await assert.rejects(restarted.verify({id:c.id,evidence:proof}),/already consumed/);
   assert.equal(f.archive.size,1);
 }finally{f.db.db.close();}
});
test('ambiguous external marker acknowledgement fails closed across restart',async()=>{
 const f=await fixture();try{
  const c=f.verify.issue({operationId:op}),proof=await f.signer.observe({id:op,challenge:c.challenge}),put=f.env.OBSERVATION_ARCHIVE.put;
  f.env.OBSERVATION_ARCHIVE.put=async(...args)=>{await put(...args);throw Error('marker acknowledgement lost');};
  await assert.rejects(f.verify.verify({id:c.id,evidence:proof}),/acknowledgement lost/);
  f.env.OBSERVATION_ARCHIVE.put=put;
  await assert.rejects(new ObservationVerifier({storage:f.db},f.env).verify({id:c.id,evidence:proof}),/already consumed/);
 }finally{f.db.db.close();}
});
