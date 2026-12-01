import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const source=await readFile(new URL('../services/shared/v2-pitr-evidence.ts',import.meta.url),'utf8');
const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {PitrEvidenceJournal}=await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
const input={rootId:'11111111-1111-4111-8111-111111111111',operationId:'22222222-2222-4222-8222-222222222222',target:'a'.repeat(32),gateGeneration:2,gateEpoch:3,selected:'0001-original',before:'0002-original',operationsEpoch:3,operationsRevision:7,operationsDigest:'hmac-sha256:v2:'+'e'.repeat(64),operationsAnchorId:'anchor'};
const key=Buffer.alloc(32,5).toString('base64');
function fixture(){
 const map=new Map();let lose=false,creates=0;
 const archive={async get(key){const body=map.get(key);return body===undefined?null:{size:Buffer.byteLength(body),async text(){return body;}};},async put(key,body,options){assert.equal(options.onlyIf.get('If-None-Match'),'*');if(map.has(key))return null;map.set(key,body);creates++;if(lose){lose=false;throw Error('lost acknowledgement');}return {};}};
 return {map,archive,journal:new PitrEvidenceJournal(archive,key),lose(){lose=true;},get creates(){return creates;}};
}
test('exact signed capture, dispatch evidence and provider undo replay without authorizing dispatch or activation',async()=>{
 const f=fixture(), j=f.journal;
 assert.deepEqual(await j.recordCapture(input),{dispatchAuthorized:false});
 await j.armDispatch(input); await j.consumePermit(input);
 assert.deepEqual(await j.recordDispatch(input,'0003-baseline'),{dispatchAuthorized:false});
 assert.deepEqual(await j.recordUndo(input,'0003-baseline','0004-provider-undo'),{dispatchAuthorized:false,activationAuthorized:false});
 assert.deepEqual(await j.assertUndo(input,'0003-baseline','0004-provider-undo'),{activationAuthorized:false});
 assert.deepEqual(await new PitrEvidenceJournal(f.archive,key).readUndo(input,'0003-baseline'),{undo:'0004-provider-undo',activationAuthorized:false});
 const before=f.creates;await j.recordCapture(input);await j.recordDispatch(input,'0003-baseline');await j.recordUndo(input,'0003-baseline','0004-provider-undo');assert.equal(f.creates,before);
 const records=[...f.map.values()].map(JSON.parse);assert.equal(records[0][7],input.selected);assert.equal(records[0][8],input.before);assert.equal(records[4][9],'0003-baseline');assert.equal(records[4][10],'0004-provider-undo');
});
test('unknown acknowledgement remains an error; an explicit exact retry only reconciles evidence',async()=>{
 const f=fixture();f.lose();await assert.rejects(f.journal.recordCapture(input),/unavailable/);assert.equal(f.creates,1);
 assert.deepEqual(await f.journal.recordCapture(input),{dispatchAuthorized:false});assert.equal(f.creates,1);
 await f.journal.armDispatch(input);await f.journal.consumePermit(input);
 f.lose();await assert.rejects(f.journal.recordDispatch(input,'0003-baseline'),/unavailable/);assert.deepEqual(await f.journal.recordDispatch(input,'0003-baseline'),{dispatchAuthorized:false});
 f.lose();await assert.rejects(f.journal.recordUndo(input,'0003-baseline','0004-provider-undo'),/unavailable/);assert.deepEqual(await f.journal.recordUndo(input,'0003-baseline','0004-provider-undo'),{dispatchAuthorized:false,activationAuthorized:false});assert.equal(f.creates,5);
});
test('out of order, altered context, mismatched bookmarks, corrupt archives and keys fail closed',async()=>{
 const f=fixture(),j=f.journal;
 await assert.rejects(j.recordDispatch(input,'0003-baseline'),/unavailable/);await assert.rejects(j.recordUndo(input,'0003-baseline','0004-undo'),/unavailable/);
 await j.recordCapture(input);
 for(const bad of [{...input,rootId:'33333333-3333-4333-8333-333333333333'},{...input,selected:'0001-different'},{...input,before:'0002-different'},{...input,target:'b'.repeat(32)},{...input,gateEpoch:4},{...input,selected:undefined},{...input,selected:input.before}]) await assert.rejects(j.recordCapture(bad),/unavailable/);
 await assert.rejects(j.recordDispatch(input,'0002-original'),/unavailable/);
 await j.armDispatch(input);await j.consumePermit(input);
 await j.recordDispatch(input,'0003-baseline');await assert.rejects(j.recordUndo(input,'0003-other','0004-undo'),/unavailable/);await assert.rejects(j.recordUndo(input,'0003-baseline','0002-invalid'),/unavailable/);
 await j.recordUndo(input,'0003-baseline','0004-undo');await assert.rejects(j.assertUndo(input,'0003-baseline','0004-other'),/unavailable/);
 const captureKey=[...f.map.keys()].find(s=>s.endsWith('/capture.json'));f.map.set(captureKey,f.map.get(captureKey).replace('0001-original','0001-tampered'));
 await assert.rejects(j.assertUndo(input,'0003-baseline','0004-undo'),/unavailable/);await assert.rejects(j.readUndo(input,'0003-baseline'),/unavailable/);await assert.rejects(new PitrEvidenceJournal(f.archive,Buffer.alloc(32,9).toString('base64')).recordCapture(input),/unavailable/);
 assert.throws(()=>new PitrEvidenceJournal(f.archive,'invalid'),/unavailable/);
});
test('concurrent conflicting evidence cannot replace the first create-only record',async()=>{
 const f=fixture();const results=await Promise.allSettled([f.journal.recordCapture(input),f.journal.recordCapture({...input,before:'0002-other'})]);
 assert.equal(results.filter(x=>x.status==='fulfilled').length,1);assert.equal(f.creates,1);
});

test('scheduling permit is independently consumed exactly once and uncertain writes remain fenced',async()=>{
 for(const lost of [false,true]){
  const f=fixture(),j=f.journal;await j.recordCapture(input);await j.armDispatch(input);await j.consumePermit(input);await j.recordDispatch(input,'0003-baseline');
  if(lost)f.lose();
  const attempts=await Promise.allSettled([j.consumeScheduling(input,'0003-baseline'),j.consumeScheduling(input,'0003-baseline')]);
  assert.equal(attempts.filter(x=>x.status==='fulfilled').length,lost?0:1);
  await j.assertScheduling(input,'0003-baseline');await assert.rejects(new PitrEvidenceJournal(f.archive,key).consumeScheduling(input,'0003-baseline'),/unavailable/);
  await assert.rejects(j.consumeScheduling(input,'0004-different'),/unavailable/);
 }
});
