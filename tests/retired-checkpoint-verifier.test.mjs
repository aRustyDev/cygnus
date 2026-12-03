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
const code=compile((await read('../services/retired-checkpoint-verifier/src/index.ts')).replace("import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';",'const DurableObject=globalThis.CheckpointTestDO,WorkerEntrypoint=globalThis.CheckpointTestDO;').replace("'../../shared/scheduler-history-target'",JSON.stringify(target)));
const {Verifier}=await import(url(code));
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
 const projected={state:{version:'cygnus.retired-scheduler-import.v1',objectId,exportId,binding:start,lease:leaseNoCap,seq:2,cursor:'cursor-2',revision:2,head:tag('3'),snapshot:snaps[1]},rows:[{...j2,identity:tag('4')},{...j3,identity:tag('5')}],projection:tag('6'),activationAuthorized:false,restoreAuthorized:false};
 const control={controlId:'control',targetNamespace:target,schedulerObjectId:objectId,leaseId:lease.id,leaseEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,seq:3,head:tag('7'),admissionSet:tag('8'),totalAdmissions:1,sourceNamespace:source,retirementId:start.retirementId,sourceBookmark:start.bookmark,sourceEpoch:start.epoch,quarantineCommitment:start.quarantineCommitment,manifestTag:start.manifestTag,exportId,exportEnd:2,quiescenceVerified:false,activationAuthorized:false};
 const archive=journal(),storage=store();const env={VERIFIER:{idFromName(){return {toString(){return 'test-verifier-id';}};}},ENABLED:'true',TARGET_OBJECT_ID:objectId,SOURCE_NAMESPACE:source,CONTROL_TARGET:target,JOURNAL_KEY:Buffer.alloc(32,11).toString('base64'),PRIVATE_KEY:priv,PUBLIC_KEY:pub,JOURNAL:archive,SOURCE:{async readStart(){return structuredClone(start);},async readNext({cursor}){const revision=Number(cursor.slice(7))+1;return {cursor:'cursor-'+revision,record:{revision,snapshot:snaps[revision-1],archive:JSON.stringify({revision,snapshot:snaps[revision-1]})},...flags};}},TARGET:{async observe(){return structuredClone(projected);}},GATE:{async context(){return structuredClone(control);}}};
 return {verifier:new Verifier({storage,id:{toString(){return 'test-verifier-id';}}},env),storage,archive,env,start,control,projected,lease,exportId,pair,snaps};
}
test('independent reconstruction signs complete source and target under the sampled context',async()=>{const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.prepare({lease:f.lease});const result=await f.verifier.finish({lease:f.lease});assert.equal(result.activationAuthorized,false);assert.equal(result.restoreAuthorized,false);const p=JSON.parse(result.proof);assert.deepEqual(p[3],f.control);assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},f.pair.publicKey,Buffer.from(p.at(-1).slice(18),'hex'),new TextEncoder().encode(JSON.stringify(p.slice(0,-1)))),true);assert.deepEqual(await f.verifier.finish({lease:f.lease}),result);});
test('v1 verifier rejects multi-source and unknown Scheduler formats before retaining or signing',async()=>{for(const change of ['multi','future','seed-on-v1']){const f=await fixture();if(change==='multi'){f.projected.state.version='cygnus.retired-scheduler-import.multi.v1';f.projected.state.multiSeedDigest='hmac-sha256:v2:'+'f'.repeat(64);}if(change==='future')f.projected.state.version='cygnus.retired-scheduler-import.v2';if(change==='seed-on-v1')f.projected.state.multiSeedDigest='hmac-sha256:v2:'+'f'.repeat(64);await assert.rejects(f.verifier.begin({exportId:f.exportId,lease:f.lease}),/unavailable/);assert.equal(f.storage.db.prepare('SELECT count(*) n FROM retired_checkpoint').get().n,0);assert.equal(f.archive.map.size,0);await assert.rejects(f.verifier.prepare({lease:f.lease}),/unavailable/);}});
test('changed target, held context and retained journal refuse a signed result',async()=>{for(const change of ['target','context','journal']){const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.prepare({lease:f.lease});if(change==='target')f.projected.rows[0].state='complete';if(change==='context')f.control.seq++;if(change==='journal')f.archive.map.set([...f.archive.map.keys()].sort().at(-1),'changed');await assert.rejects(f.verifier.finish({lease:f.lease}),/unavailable/);}});
test('reconstructed source rejects a changed historical identity',async()=>{const f=await fixture();const second=JSON.parse(f.snaps[1]);const job=JSON.parse(second.jobs[0].job);job.serviceTokenId='other';second.jobs[0].job=JSON.stringify(job);f.snaps[1]=JSON.stringify(second);await f.verifier.begin({exportId:f.exportId,lease:f.lease});await f.verifier.next({lease:f.lease});await assert.rejects(f.verifier.next({lease:f.lease}),/unavailable/);});
test('lost immutable event acknowledgement can reconcile only exact source output',async()=>{const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});const put=f.archive.put;f.archive.put=async(...args)=>{await put(...args);throw Error('lost');};await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.prepare({lease:f.lease});assert.equal((await f.verifier.finish({lease:f.lease})).activationAuthorized,false);});
test('delayed export reads cannot overlap verifier progress',async()=>{const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});const read=f.env.SOURCE.readNext;let release,entered;const started=new Promise(r=>{entered=r;}),waiting=new Promise(r=>{release=r;});f.env.SOURCE.readNext=async x=>{entered();await waiting;return read(x);};const first=f.verifier.next({lease:f.lease});await started;await assert.rejects(f.verifier.next({lease:f.lease}),/unavailable/);release();assert.equal((await first).revision,1);});
test('rollback to an earlier verifier state does not permit a divergent next event',async()=>{const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});const saved=f.storage.db.prepare('SELECT state FROM retired_checkpoint').get().state;await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});f.storage.db.prepare('UPDATE retired_checkpoint SET state=?').run(saved);await assert.rejects(f.verifier.next({lease:f.lease}),/unavailable/);});
test('genesis can be recovered only from exact retained evidence',async()=>{const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});f.storage.db.exec('DELETE FROM retired_checkpoint');assert.equal((await f.verifier.begin({exportId:f.exportId,lease:f.lease})).revision,0);await f.verifier.next({lease:f.lease});f.storage.db.exec('DELETE FROM retired_checkpoint');await assert.rejects(f.verifier.begin({exportId:f.exportId,lease:f.lease}),/unavailable/);});

test('begin resumes an exact immutable genesis after a local transaction failure',async()=>{
 const f=await fixture(),transaction=f.storage.transactionSync;let interrupted=true;
 f.storage.transactionSync=fn=>{if(interrupted){interrupted=false;throw Error('local transaction interrupted');}return transaction(fn);};
 await assert.rejects(f.verifier.begin({exportId:f.exportId,lease:f.lease}),/local transaction interrupted/);
 assert.equal(f.storage.db.prepare('SELECT count(*) n FROM retired_checkpoint').get().n,0);
 const genesis=[...f.archive.map.entries()];assert.equal(genesis.length,1);
 assert.equal((await f.verifier.begin({exportId:f.exportId,lease:f.lease})).revision,0);
 assert.deepEqual([...f.archive.map.entries()],genesis);
 await assert.rejects(f.verifier.begin({exportId:f.exportId,lease:f.lease}),/unavailable/);
 assert.equal((await f.verifier.next({lease:f.lease})).revision,1);
});

test('interrupted next reconciles only the exact recorded source revision',async()=>{
 const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});
 const transaction=f.storage.transactionSync;let interrupted=true;
 f.storage.transactionSync=fn=>{if(interrupted){interrupted=false;throw Error('local transaction interrupted');}return transaction(fn);};
 await assert.rejects(f.verifier.next({lease:f.lease}),/local transaction interrupted/);
 assert.equal(JSON.parse(f.storage.db.prepare('SELECT state FROM retired_checkpoint').get().state).revision,0);
 const retained=[...f.archive.map.entries()],original=f.snaps[0],changed=JSON.parse(original);changed.jobs[0].state='superseded';const updated=JSON.parse(changed.jobs[0].job);updated.state='superseded';changed.jobs[0].job=JSON.stringify(updated);f.snaps[0]=JSON.stringify(changed);
 await assert.rejects(f.verifier.next({lease:f.lease}),/unavailable/);
 assert.deepEqual([...f.archive.map.entries()],retained);
 f.snaps[0]=original;assert.equal((await f.verifier.next({lease:f.lease})).revision,1);
 assert.deepEqual([...f.archive.map.entries()],retained);
});

test('lost prepare and finish responses recover only the original signed proof',async()=>{
 const f=await fixture();await f.verifier.begin({exportId:f.exportId,lease:f.lease});await f.verifier.next({lease:f.lease});await f.verifier.next({lease:f.lease});
 await f.verifier.prepare({lease:f.lease}); // The caller loses this acknowledgement.
 const pending=f.storage.db.prepare('SELECT pending_proof FROM retired_checkpoint').get().pending_proof;
 await assert.rejects(f.verifier.prepare({lease:f.lease}),/unavailable/);
 const finished=await f.verifier.finish({lease:f.lease}); // The caller loses this response too.
 assert.equal(finished.proof,pending);assert.deepEqual(await f.verifier.finish({lease:f.lease}),finished);
 const key=[...f.archive.map.keys()].find(k=>k.endsWith('/proof.json'));assert.ok(key);
 f.archive.map.set(key,'conflicting proof');await assert.rejects(f.verifier.finish({lease:f.lease}),/unavailable/);
 assert.equal(f.storage.db.prepare('SELECT pending_proof FROM retired_checkpoint').get().pending_proof,pending);
});
