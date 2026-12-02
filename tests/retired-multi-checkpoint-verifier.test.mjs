import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import ts from 'typescript';
const compile=s=>ts.transpileModule(s,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const read=async p=>await readFile(new URL(p,import.meta.url),'utf8');
const url=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const history=url(compile(await read('../services/shared/scheduler-history-v2.ts'))),receipt=url(compile(await read('../services/shared/scheduler-history-receipt.ts')));
const target=url(compile((await read('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'",JSON.stringify(history)).replace("'./scheduler-history-receipt'",JSON.stringify(receipt))));
globalThis.CheckpointTestDO=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const code=compile((await read('../services/retired-multi-checkpoint-verifier/src/index.ts')).replace("import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';",'const DurableObject=globalThis.CheckpointTestDO,WorkerEntrypoint=globalThis.CheckpointTestDO;').replace("'../../shared/scheduler-history-target'",JSON.stringify(target)));
const {MultiVerifier}=await import(url(code));
function store(){const db=new DatabaseSync(':memory:');return {db,sql:{exec(q,...a){const s=db.prepare(q),rows=s.columns().length?s.all(...a):(s.run(...a),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};}
function journal(){const map=new Map();return {map,async put(k,v){if(map.has(k))return null;map.set(k,v);return {};},async get(k){const v=map.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async list({prefix,limit}){const keys=[...map.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};}
async function fixture(){
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),priv=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),pub=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
 const objectId='a'.repeat(64),exportId='22222222-2222-4222-8222-222222222222',source='sha256:'+'b'.repeat(64),target='sha256:'+'c'.repeat(64),tag=x=>'hmac-sha256:v2:'+x.repeat(64),lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:tag('d'),evidenceDigest:tag('e')};
 const flags={provisional:true,quiescenceVerified:false,currentSourceVerified:false,topologyVerified:false,archiveInventoryComplete:false,restoreAuthorized:false,activationAuthorized:false};
 const start={cursor:'cursor-0',end:2,sourceNamespace:source,retirementId:'33333333-3333-4333-8333-333333333333',bookmark:'bookmark',epoch:2,quarantineCommitment:tag('1'),manifestTag:tag('2'),unresolvedAdmissions:[{id:'old',kind:'writer',epoch:1}],...flags};
 const job=(id,state)=>({id,path:'access/test',state,job:JSON.stringify({jobId:id,path:'access/test',state,accountId:'account',serviceTokenId:'token'})});
 const j1=job('a','complete'),j2=job('a','superseded'),j3=job('b','complete'),snap=x=>JSON.stringify({schedules:[],pendingSchedules:[],jobs:x,adoption:[]}),snaps=[snap([j1]),snap([j2,j3])];
 const leaseNoCap={id:lease.id,epoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest};
 const projected={state:{version:'cygnus.retired-scheduler-import.multi.v1',multiSeedDigest:tag('f'),objectId,exportId,binding:start,lease:leaseNoCap,seq:2,cursor:'cursor-2',revision:2,head:tag('3'),snapshot:snaps[1]},rows:[{...j2,identity:tag('4')},{...j3,identity:tag('5')}],projection:tag('6'),activationAuthorized:false,restoreAuthorized:false};
 const control={controlId:'control',targetNamespace:target,schedulerObjectId:objectId,leaseId:lease.id,leaseEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,seq:3,head:tag('7'),admissionSet:tag('8'),totalAdmissions:1,sourceNamespace:source,retirementId:start.retirementId,sourceBookmark:start.bookmark,sourceEpoch:start.epoch,quarantineCommitment:start.quarantineCommitment,manifestTag:start.manifestTag,exportId,exportEnd:2,quiescenceVerified:false,activationAuthorized:false};
 control.multiSeedDigest=tag('f');control.multiSeedIdentity={legacyRowsCommitment:tag('9'),sourceNamespace:source,targetNamespace:target,retirementId:start.retirementId,commitment:start.quarantineCommitment,count:1,inventory:tag('a'),v2:{controlId:'source-control',targetNamespace:'sha256:'+'d'.repeat(64),objectId:'d'.repeat(64),pauseSequence:7,pauseHead:tag('b'),epoch:2,admissionSet:tag('c'),indexPresent:false,indexRoot:null,indexKeyId:null,count:0,rowsCommitment:tag('d'),candidateCommitment:tag('e')}};Object.assign(control,{sourceCurrentVerified:false,indexEnforced:false,issuerInventoryVerified:false,restoreAuthorized:false});
 const archive=journal(),storage=store();const env={MULTI_VERIFIER:{idFromName(){return {toString(){return 'test-verifier-id';}};}},MULTI_ENABLED:'true',MULTI_TARGET_OBJECT_ID:objectId,MULTI_SOURCE_NAMESPACE:source,MULTI_CONTROL_TARGET:target,MULTI_JOURNAL_KEY:Buffer.alloc(32,11).toString('base64'),MULTI_PRIVATE_KEY:priv,MULTI_PUBLIC_KEY:pub,MULTI_JOURNAL:archive,MULTI_SOURCE:{async readStart(){return structuredClone(start);},async readNext({cursor}){const revision=Number(cursor.slice(7))+1;return {cursor:'cursor-'+revision,record:{revision,snapshot:snaps[revision-1],archive:JSON.stringify({revision,snapshot:snaps[revision-1]})},...flags};}},MULTI_TARGET:{async observe(){return structuredClone(projected);}},MULTI_GATE:{async context(){return structuredClone(control);}}};
 return {verifier:new MultiVerifier({storage,id:{toString(){return 'test-verifier-id';}}},env),storage,archive,env,start,control,projected,lease,exportId,pair,snaps};
}
test('multi verifier reconstructs source and signs the exact combined context in its distinct domain',async()=>{
 const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.prepare({lease:f.lease});const result=await f.verifier.finish({lease:f.lease}),p=JSON.parse(result.proof);
 assert.equal(p.length,9);assert.equal(p[0],'cygnus.retired-scheduler.checkpoint.multi.v1');assert.deepEqual(p[3],f.control);assert.equal(p[3].multiSeedDigest,f.projected.state.multiSeedDigest);assert.equal(result.activationAuthorized,false);assert.equal(result.restoreAuthorized,false);
 assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.pair.publicKey,Buffer.from(p[8].slice(18),'hex'),new TextEncoder().encode(JSON.stringify(p.slice(0,8)))),true);assert.deepEqual(await f.verifier.finish({lease:f.lease}),result);
 assert.ok([...f.archive.map.keys()].every(k=>k.startsWith('retired-multi-checkpoint-verifier/')));
});
test('multi verifier refuses old format, mismatched seed and unsupported authorization claims',async()=>{
 for(const changed of ['old','digest','source','commitment','v2','flags','extra','count']){const f=await fixture();
  if(changed==='old')f.projected.state.version='cygnus.retired-scheduler-import.v1';
  if(changed==='digest')f.control.multiSeedDigest='hmac-sha256:v2:'+'0'.repeat(64);
  if(changed==='source')f.control.multiSeedIdentity.sourceNamespace='sha256:'+'0'.repeat(64);
  if(changed==='commitment')f.control.multiSeedIdentity.commitment='hmac-sha256:v2:'+'0'.repeat(64);
  if(changed==='v2')f.control.multiSeedIdentity.v2.pauseHead='bad';
  if(changed==='flags')f.control.indexEnforced=true;
  if(changed==='count')f.control.totalAdmissions++;
  if(changed==='extra')f.control.multiSeedIdentity.v2.unexpected=true;
  await assert.rejects(f.verifier.begin({exportId:f.exportId,lease:f.lease}),/unavailable/);assert.equal(f.archive.map.size,0);
 }
});
test('changed source, target or multi identity blocks signing after reconstruction starts',async()=>{
 for(const changed of ['source','target','identity']){const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});
  if(changed==='source')f.start.bookmark='changed';if(changed==='target')f.projected.rows[0].state='changed';if(changed==='identity')f.control.multiSeedIdentity.v2.pauseSequence++;
  await assert.rejects(f.verifier.prepare({lease:f.lease}),/unavailable/);
 }
});
test('restored verifier state cannot pass a later retained journal event',async()=>{
 const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});const saved=f.storage.db.prepare('SELECT state FROM multi_retired_checkpoint').get().state;await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});f.storage.db.prepare('UPDATE multi_retired_checkpoint SET state=?').run(saved);await assert.rejects(f.verifier.next({lease:f.lease}),/unavailable/);
});
test('a changed multi-source context while the proof is retained prevents returning it',async()=>{
 const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.prepare({lease:f.lease});
 const put=f.archive.put;let release,entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
 f.archive.put=async(k,v,o)=>{if(k.endsWith('/proof.json')){entered();await hold;}return put(k,v,o);};const pending=f.verifier.finish({lease:f.lease});
 try{await ready;f.control.multiSeedIdentity.v2.pauseSequence++;release();await assert.rejects(pending,/unavailable/);f.control.multiSeedIdentity.v2.pauseSequence--;f.archive.put=put;assert.equal((await f.verifier.finish({lease:f.lease})).activationAuthorized,false);}finally{release();await pending.catch(()=>{});}
});
