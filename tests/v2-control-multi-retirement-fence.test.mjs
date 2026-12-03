import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const code=ts.transpileModule(await readFile(new URL('../services/v2-control-retirement-fence/src/fence.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {ControlRetirementFence}=await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'));
const enc=new TextEncoder(),tag=x=>'hmac-sha256:v2:'+x.repeat(64),ns=x=>'sha256:'+x.repeat(64),controlKey=Buffer.alloc(32,11).toString('base64'),admissionKey=Buffer.alloc(32,12).toString('base64'),fenceKey=Buffer.alloc(32,13).toString('base64'),controlId='control-one',targetNamespace=ns('a'),request={id:'migration-one',epoch:3,capability:'cap:v1:'+'a'.repeat(64),contextDigest:tag('b')};
async function mac(key,fields){const k=await crypto.subtle.importKey('raw',Buffer.from(key,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,enc.encode(JSON.stringify(fields)))).toString('hex');}
function archive(){const objects=new Map();return {objects,async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async put(k,v,o){assert.equal(o.onlyIf.get('if-none-match'),'*');if(objects.has(k))return null;objects.set(k,v);return {};}};}
async function fixture(){
 const a=archive(),pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const identity={legacyRowsCommitment:tag('1'),sourceNamespace:ns('b'),targetNamespace,retirementId:'11111111-1111-4111-8111-111111111111',commitment:tag('2'),count:1,inventory:tag('3'),v2:{controlId:'source-control',targetNamespace:ns('c'),objectId:'d'.repeat(64),pauseSequence:5,pauseHead:tag('4'),epoch:3,admissionSet:tag('5'),indexPresent:false,indexRoot:null,indexKeyId:null,count:0,rowsCommitment:tag('6'),candidateCommitment:tag('7')}};
 const lease={id:request.id,epoch:request.epoch,revision:1,digest:tag('8'),anchorId:'anchor-one',kind:'migration',contextDigest:request.contextDigest,migrationVerifier:await mac(admissionKey,['cygnus.v2-operations.migration-lease.v1',controlId,targetNamespace,request.id,request.epoch,request.capability,request.contextDigest]),evidenceDigest:tag('9')};
 const pin={kind:'quarantine-seed-v2',digest:lease.digest,anchorId:lease.anchorId,identity},priorSummary=[lease.epoch,true,0,1,lease,tag('b'),pin],priorFields=['cygnus.v2-operations.control-event.v15-multi-source-quarantine',controlId,targetNamespace,8,tag('a'),'migration-evidence',{kind:'migration-evidence'},priorSummary],priorHead=await mac(controlKey,priorFields);
 a.objects.set('v2-control/control-one/0000000000000008.json',JSON.stringify([...priorFields,priorHead]));
 const context={controlId,targetNamespace,schedulerObjectId:'e'.repeat(64),leaseId:lease.id,leaseEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,seq:8,head:priorHead,admissionSet:tag('b'),totalAdmissions:1,sourceNamespace:identity.sourceNamespace,retirementId:identity.retirementId,sourceBookmark:'bookmark',sourceEpoch:2,quarantineCommitment:identity.commitment,manifestTag:tag('c'),exportId:'22222222-2222-4222-8222-222222222222',exportEnd:1,quiescenceVerified:false,activationAuthorized:false,multiSeedDigest:pin.digest,multiSeedIdentity:identity,sourceCurrentVerified:false,indexEnforced:false,issuerInventoryVerified:false,restoreAuthorized:false};
 const signed=async fields=>JSON.stringify([...fields,'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,enc.encode(JSON.stringify(fields)))).toString('hex')]);
 const proof=await signed(['cygnus.retired-scheduler.checkpoint.multi.v1',context.schedulerObjectId,context.exportId,context,tag('d'),tag('e'),'cursor',1]),preparedHead=tag('f');
 const checkpoint={proof,phase:'completed',preparedSeq:9,preparedHead},summary=[lease.epoch,true,0,1,lease,context.admissionSet,checkpoint,pin];
 const action={kind:'retired-complete',id:lease.id,admissionEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,baseSeq:9,baseHead:preparedHead,checkpointAdmissionSet:context.admissionSet,checkpointProof:proof};
 const fields=['cygnus.v2-operations.control-event.v18-multi-checkpoint',controlId,targetNamespace,10,preparedHead,'retired-complete',action,summary];
 const config={controlId,targetNamespace,predecessorSeq:10,predecessorHead:'',controlKey,fenceKey,fenceId:'retire-one',multiCheckpoint:true,checkpointPublicKey:Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64')},path='v2-control/control-one/0000000000000010.json';
 async function write(){const preparedAction={kind:'retired-prepare',id:lease.id,admissionEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,baseSeq:8,baseHead:priorHead,checkpointAdmissionSet:context.admissionSet,checkpointProof:checkpoint.proof},preparedSummary=[...priorSummary.slice(0,-1),{proof:checkpoint.proof,phase:'prepared'},pin],prepared=['cygnus.v2-operations.control-event.v18-multi-checkpoint',controlId,targetNamespace,9,priorHead,'retired-prepare',preparedAction,preparedSummary],head=await mac(controlKey,prepared);a.objects.set('v2-control/control-one/0000000000000009.json',JSON.stringify([...prepared,head]));checkpoint.preparedHead=head;action.baseHead=head;fields[4]=head;config.predecessorHead=await mac(controlKey,fields);a.objects.set(path,JSON.stringify([...fields,config.predecessorHead]));}
 await write();return {a,pair,identity,lease,pin,context,proof,checkpoint,summary,action,fields,config,path,write,signed,make:()=>new ControlRetirementFence(a,config)};
}
const result={fenced:true,quiescenceProven:false,restoreAuthorized:false,activationAuthorized:false};
test('v18 retained fence requires an exact held migration capability and rejects legacy mode',async()=>{
 const f=await fixture();await assert.rejects(new ControlRetirementFence(f.a,{...f.config,multiCheckpoint:false}).fence(),/unavailable/);assert.deepEqual(await f.make().fence(),result);
 const observed=await f.make().observeBound(request,admissionKey);assert.equal(observed.leaseCurrent,false);assert.equal(observed.activationAuthorized,false);
 for(const bad of [{...request,capability:'cap:v1:'+'f'.repeat(64)},{...request,id:'other'},{...request,epoch:4},{...request,contextDigest:tag('f')}])await assert.rejects(f.make().observeBound(bad,admissionKey),/unavailable/);
});
test('v18 fence rejects old-domain, altered summary, malformed proof and mismatched multi identity even with valid event MAC',async()=>{
 for(const change of ['domain','summary','proof','identity','flags','count','digest','lease','proof-domain']){const f=await fixture();
  if(change==='domain')f.fields[0]='cygnus.v2-operations.control-event.v8-quarantine-seed';
  if(change==='summary')f.summary[2]=1;
  if(change==='proof'){f.action.checkpointProof='not-a-checkpoint';f.checkpoint.proof='not-a-checkpoint';}
  if(['identity','flags','count','digest','lease','proof-domain'].includes(change)){const p=JSON.parse(f.proof);if(change==='identity')p[3].multiSeedIdentity.v2.pauseHead=tag('f');if(change==='flags')p[3].indexEnforced=true;if(change==='count')p[3].totalAdmissions++;if(change==='digest')p[3].multiSeedDigest=tag('f');if(change==='lease')p[3].evidenceDigest=tag('f');if(change==='proof-domain')p[0]='cygnus.retired-scheduler.checkpoint.v1';const altered=await f.signed(p.slice(0,8));f.action.checkpointProof=altered;f.checkpoint.proof=altered;}
  await f.write();await assert.rejects(f.make().fence(),/unavailable/,change);assert.equal(f.a.objects.has('v2-control/control-one/0000000000000011.json'),false);
 }
});
test('v18 fence and a delayed write compete for the same immutable successor slot',async()=>{
 for(const winner of ['fence','write']){const f=await fixture(),put=f.a.put.bind(f.a),path='v2-control/control-one/0000000000000011.json';let release,entered;const ready=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.a.put=async(k,v,o)=>{if((winner==='fence'&&v==='late-write')||(winner==='write'&&v.includes('retirement-fence'))){entered();await held;}return put(k,v,o);};
  const pending=winner==='fence'?f.a.put(path,'late-write',{onlyIf:new Headers({'If-None-Match':'*'})}):f.make().fence();
  try{await ready;if(winner==='fence'){assert.deepEqual(await f.make().fence(),result);release();assert.equal(await pending,null);assert.deepEqual(await f.make().observe(),result);}else{assert.ok(await f.a.put(path,'late-write',{onlyIf:new Headers({'If-None-Match':'*'})}));release();await assert.rejects(pending,/unavailable/);await assert.rejects(f.make().observe(),/unavailable/);}}finally{release();await pending.catch(()=>{});}
 }
});
test('v18 refuses missing or wrong signer and missing or altered retained ancestors',async()=>{
 for(const change of ['missing-key','wrong-key','bad-signature','missing-predecessor','altered-predecessor','missing-prepare','altered-prepare']){const f=await fixture();
  if(change==='missing-key'){assert.throws(()=>new ControlRetirementFence(f.a,{...f.config,checkpointPublicKey:undefined}),/unavailable/);continue;}
  if(change==='wrong-key'){const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.config.checkpointPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',key.publicKey)).toString('base64');}
  if(change==='bad-signature'){const p=JSON.parse(f.proof);p[8]='ecdsa-p256-sha256:'+'0'.repeat(128);f.checkpoint.proof=JSON.stringify(p);f.action.checkpointProof=f.checkpoint.proof;await f.write();}
  if(change==='missing-predecessor')f.a.objects.delete('v2-control/control-one/0000000000000008.json');
  if(change==='altered-predecessor')f.a.objects.set('v2-control/control-one/0000000000000008.json','changed');
  if(change==='missing-prepare')f.a.objects.delete('v2-control/control-one/0000000000000009.json');
  if(change==='altered-prepare')f.a.objects.set('v2-control/control-one/0000000000000009.json','changed');
  await assert.rejects(f.make().fence(),/unavailable/,change);assert.equal(f.a.objects.has('v2-control/control-one/0000000000000011.json'),false);
 }
});
