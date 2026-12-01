import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
async function load(path){const js=ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),options).outputText;return import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));}
const {V2OperationsControl}=await load('../services/shared/v2-operations-control.ts');
const {V2OperationsControl:OldControl}=await load('./fixtures/v2-operations-control-before-retired-checkpoint.ts');
const {ControlRetirementFence}=await load('../services/v2-control-retirement-fence/src/fence.ts');
function storage(){const db=new DatabaseSync(':memory:');return {db,sql:{exec(q,...a){const s=db.prepare(q),r=s.columns().length?s.all(...a):(s.run(...a),[]);return {toArray:()=>r};}},transactionSync(fn){db.exec('BEGIN');try{const v=fn();db.exec('COMMIT');return v;}catch(e){db.exec('ROLLBACK');throw e;}}};}
function archive(){const objects=new Map();return {objects,async head(k){return objects.has(k)?{}:null;},async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async put(k,v,o){assert.equal(o.onlyIf.get('if-none-match'),'*');if(objects.has(k))return null;objects.set(k,v);return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};}
const tag='hmac-sha256:v2:'+'b'.repeat(64),config={controlId:'control-one',targetNamespace:'sha256:'+'a'.repeat(64),historyKey:Buffer.alloc(32,11).toString('base64'),admissionKey:Buffer.alloc(32,12).toString('base64')};
const request={id:'migration-one',capability:'cap:v1:'+'a'.repeat(64),contextDigest:tag};
async function fixture(){const s=storage(),a=archive(),history={async current(){return {revision:12,digest:tag,anchorId:'anchor-one',restoreAuthorized:false};}},control=new V2OperationsControl(s,a,history,config);await control.bootstrap();const lease=await control.acquireMigration(request),snapshot=s.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,parsed=JSON.parse(snapshot);const fc={controlId:config.controlId,targetNamespace:config.targetNamespace,predecessorSeq:parsed.seq,predecessorHead:parsed.head,controlKey:config.historyKey,fenceKey:Buffer.alloc(32,13).toString('base64'),fenceId:'retire-one'};return {s,a,history,control,lease,snapshot,fc,make:c=>new ControlRetirementFence(a,c??fc)};}
const result={fenced:true,quiescenceProven:false,restoreAuthorized:false,activationAuthorized:false};
test('fence wins against an already dispatched conditional Operations PUT after rollback',async()=>{
  const f=await fixture();let release,write;
  try{const put=f.a.put;let enter;const entered=new Promise(r=>enter=r),wait=new Promise(r=>release=r);
    f.a.put=async(k,v,o)=>{if(k.endsWith('0000000000000002.json')&&!v.includes('retirement-fence')){enter();await wait;}return put(k,v,o);};
    write=f.control.bindMigrationEvidence({...request,epoch:f.lease.epoch,evidenceDigest:tag});await entered;
    f.s.sql.exec('UPDATE v2_control SET state=? WHERE id=1',f.snapshot);
    assert.equal((await f.control.status()).outstanding,0);
    assert.deepEqual(await f.make().fence(),result);assert.deepEqual(await f.make().observe(),result);
    release();await assert.rejects(write,/journal write unavailable|differs/);
    await assert.rejects(f.control.status(),/rollback|missing event/);
    await assert.rejects(new OldControl(f.s,f.a,f.history,config).status(),/rollback|missing event/);
    await assert.rejects(f.control.bindMigrationEvidence({...request,epoch:f.lease.epoch,evidenceDigest:tag}),/rollback|missing event/);
  }finally{release?.();await write?.catch(()=>{});f.s.db.close();}
});
test('delayed Operations PUT wins first and the retirement fence fails',async()=>{
  const f=await fixture();let releaseWrite,releaseFence,write,barrier;try{const put=f.a.put;let enteredWrite,enteredFence;const startedWrite=new Promise(r=>enteredWrite=r),startedFence=new Promise(r=>enteredFence=r),waitWrite=new Promise(r=>releaseWrite=r),waitFence=new Promise(r=>releaseFence=r);
    f.a.put=async(k,v,o)=>{if(k.endsWith('0000000000000002.json')){if(v.includes('retirement-fence')){enteredFence();await waitFence;}else{enteredWrite();await waitWrite;}}return put(k,v,o);};
    write=f.control.bindMigrationEvidence({...request,epoch:f.lease.epoch,evidenceDigest:tag});await startedWrite;
    // A stale local snapshot exposes the old predecessor while the write is in flight.
    f.s.sql.exec('UPDATE v2_control SET state=? WHERE id=1',f.snapshot);
    barrier=f.make().fence();await startedFence;releaseWrite();await assert.rejects(write,/state changed/);releaseFence();await assert.rejects(barrier,/unavailable/);
    await assert.rejects(f.make().observe(),/unavailable/);await assert.rejects(f.control.status(),/rollback|missing event/);
  }finally{releaseWrite?.();releaseFence?.();await write?.catch(()=>{});await barrier?.catch(()=>{});f.s.db.close();}
});
test('exact retry handles a lost acknowledgement; tampering, changed pins and later objects fail closed',async()=>{
  const f=await fixture();try{const put=f.a.put;let lose=true;f.a.put=async(...args)=>{const x=await put(...args);if(lose){lose=false;throw Error('lost response');}return x;};assert.deepEqual(await f.make().fence(),result);assert.deepEqual(await f.make().fence(),result);
    await assert.rejects(f.make({...f.fc,fenceId:'another'}).fence(),/unavailable/);await assert.rejects(f.make({...f.fc,predecessorHead:tag}).observe(),/unavailable/);
    const key='v2-control/control-one/0000000000000002.json',v=f.a.objects.get(key);f.a.objects.set(key,v.replace('retire-one','retire-two'));await assert.rejects(f.make().observe(),/unavailable/);f.a.objects.set(key,v);
    const pred='v2-control/control-one/0000000000000001.json',p=f.a.objects.get(pred);f.a.objects.set(pred,p.replace('migration-one','migration-two'));await assert.rejects(f.make().observe(),/unavailable/);f.a.objects.set(pred,p);
    f.a.objects.set('v2-control/control-one/0000000000000003.json','later');await assert.rejects(f.make().observe(),/unavailable/);
  }finally{f.s.db.close();}
});
test('a downstream side effect already dispatched can finish after this fence',async()=>{
  const f=await fixture();let release;try{let writes=0;const later=new Promise(r=>release=r).then(()=>{writes++;});assert.deepEqual(await f.make().fence(),result);release();await later;assert.equal(writes,1);}finally{release?.();f.s.db.close();}
});

test('bound observation verifies the retained lease capability and both exact Operations objects',async()=>{
  const f=await fixture();try{
    await f.make().fence();const input={...request,epoch:f.lease.epoch};
    const proof=await f.make().observeBound(input,config.admissionKey);
    assert.equal(proof.historyRevision,12);assert.equal(proof.historyDigest,tag);assert.equal(proof.historyAnchorId,'anchor-one');assert.equal(proof.leaseCurrent,false);assert.equal(proof.activationAuthorized,false);
    for(const bad of [{...input,capability:'cap:v1:'+'f'.repeat(64)},{...input,id:'other'},{...input,epoch:2},{...input,contextDigest:'hmac-sha256:v2:'+'f'.repeat(64)}])await assert.rejects(f.make().observeBound(bad,config.admissionKey),/unavailable/);
    await assert.rejects(f.make().observeBound(input,config.historyKey),/unavailable/);
    const marker='v2-control/control-one/0000000000000002.json',original=f.a.objects.get(marker);f.a.objects.set(marker,original+' ');await assert.rejects(f.make().observeBound(input,config.admissionKey),/unavailable/);f.a.objects.set(marker,original);
    const predecessor='v2-control/control-one/0000000000000001.json',old=f.a.objects.get(predecessor);f.a.objects.set(predecessor,old+' ');await assert.rejects(f.make().observeBound(input,config.admissionKey),/unavailable/);f.a.objects.set(predecessor,old);
    assert.deepEqual(await f.make().observeBound(input,config.admissionKey),proof);
  }finally{f.s.db.close();}
});
