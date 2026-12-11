import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const source=await readFile(new URL('../services/v2-quarantine-seed/src/multi-seed.ts',import.meta.url),'utf8');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {MultiQuarantineSeed}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
const tag=x=>'hmac-sha256:v2:'+x.repeat(64),ns=x=>'sha256:'+x.repeat(64),sourceId='c'.repeat(64),head=tag('3'),retirementId='11111111-1111-1111-1111-111111111111';
function fixture(rows=[{id:'shared-id',epoch:2,kind:'issuer-v2-dispatch',owner:'issuer',verifier:tag('4'),completed:0}]){
 const objects=new Map(),archive={objects,async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async put(k,v,o){assert.equal(o.onlyIf.get('if-none-match'),'*');if(objects.has(k))return null;objects.set(k,v);return {};}};
 let src={controlId:'source-control',targetNamespace:ns('2'),objectId:sourceId,pauseSequence:5,pauseHead:head,epoch:3,admissionSet:tag('5'),rows,indexPresent:true,indexRoot:tag('6'),indexKeyId:tag('7'),historical:true,currentSourceVerified:false,quiescenceVerified:false,activationAuthorized:false};
 let legacy={retained:true,provisional:true,sourceNamespace:ns('1'),retirementId,commitment:tag('8'),unresolvedAdmissions:[{id:'shared-id',epoch:1,kind:'gateway'}],quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};
 let sourceAvailable=true,closureAvailable=true;const source={async observe(){if(!sourceAvailable)throw Error('private upstream details');return structuredClone(src);}},closure={async observe(){if(!closureAvailable)throw Error('private upstream details');return {retained:true,sourceCurrentVerified:false,quiescenceVerified:false,activationAuthorized:false};}},witness={async read(){return structuredClone(legacy);}},candidate={pauseEvidence:head,priorTarget:{controlId:'source-control',targetNamespace:ns('2'),controlEpoch:2}},config={controlId:'target-control',targetNamespace:ns('9'),legacyNamespace:ns('1'),retirementId,anchorId:'anchor',sourceControlId:'source-control',sourceNamespace:ns('2'),sourceObjectId:sourceId,pauseSequence:5,pauseHead:head,candidate,key:Buffer.alloc(32,11).toString('base64'),encryptionKey:Buffer.alloc(32,12).toString('base64'),rowsKey:Buffer.alloc(32,13).toString('base64')};
 return {archive,config,make:()=>new MultiQuarantineSeed(archive,witness,source,closure,config),setSource:x=>{src=x;},getSource:()=>structuredClone(src),setSourceAvailable:x=>{sourceAvailable=x;},setClosureAvailable:x=>{closureAvailable=x;},setLegacy:x=>{legacy=x;}};
}
test('multi-source seed retains encrypted v2 rows and supports source-offline exact replay',async()=>{
 const f=fixture(),seed=f.make(),result=await seed.initialize();assert.equal(result.activationAuthorized,false);assert.equal(result.identity.count,1);assert.equal(result.identity.v2.count,1);assert.equal(result.identity.v2.indexRoot,tag('6'));
 assert.ok([...f.archive.objects.values()].every(x=>!x.includes('shared-id')&&!x.includes(tag('4'))));
 f.setSourceAvailable(false);assert.deepEqual(await seed.initialize(),result);assert.deepEqual(await seed.current(),result);const rows=await seed.readV2();assert.equal(rows.rows[0].id,'shared-id');assert.equal(rows.currentSourceVerified,false);assert.equal(rows.activationAuthorized,false);
 f.setClosureAvailable(false);await assert.rejects(seed.readV2(),/multi-source quarantine seed unavailable/);
});
test('changed source after marker leaves no completion and cannot be read offline',async()=>{
 const f=fixture(),seed=f.make(),original=f.getSource();const old=f.archive.put.bind(f.archive);f.archive.put=async(k,v,o)=>{const x=await old(k,v,o);if(k.endsWith('-multi.json'))f.setSource({...original,admissionSet:tag('9')});return x;};
 await assert.rejects(seed.initialize(),/multi-source quarantine seed unavailable/);assert.equal([...f.archive.objects.keys()].some(k=>k.endsWith('-multi-complete.json')),false);f.setSourceAvailable(false);await assert.rejects(seed.current(),/multi-source quarantine seed unavailable/);await assert.rejects(seed.initialize(),/multi-source quarantine seed unavailable/);
 f.setSourceAvailable(true);f.setSource(original);f.archive.put=old;assert.equal((await seed.initialize()).activationAuthorized,false);
});
test('retained seed fails closed on tampering and accepts a zero-row source',async()=>{
 const f=fixture([]),seed=f.make(),result=await seed.initialize();assert.equal(result.identity.v2.count,0);const path=[...f.archive.objects.keys()].find(k=>k.endsWith('-multi-rows.json')),saved=f.archive.objects.get(path);f.archive.objects.set(path,saved.slice(0,-3)+'00]');await assert.rejects(seed.current(),/multi-source quarantine seed unavailable/);f.archive.objects.set(path,saved);
 const completion=[...f.archive.objects.keys()].find(k=>k.endsWith('-multi-complete.json'));f.archive.objects.delete(completion);await assert.rejects(seed.current(),/multi-source quarantine seed unavailable/);
});
test('seed requires three distinct valid secret keys',()=>{
 const f=fixture();for(const rowsKey of [f.config.key,f.config.encryptionKey,'','not-base64']){const c={...f.config,rowsKey};assert.throws(()=>new MultiQuarantineSeed(f.archive,{},{},{},c),/unavailable/);}
});
