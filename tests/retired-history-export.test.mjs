import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';

globalThis.RetiredHistoryExportBase=class{constructor(_ctx,env){this.env=env;}};
const source=(await readFile(new URL('../services/retired-history-export/src/index.ts',import.meta.url),'utf8')).replace("import {WorkerEntrypoint} from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.RetiredHistoryExportBase;');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {RetiredHistoryExport}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const retirementId='ABCDEF12-ABCD-4ABC-8ABC-ABCDEF123456',exportId='22222222-2222-4222-8222-222222222222',ns='sha256:'+'a'.repeat(64),commitment='hmac-sha256:v2:'+'c'.repeat(64);
function fixture(){
 const objects=new Map(),rows=Array.from({length:13},(_,i)=>({id:`admission-${String(i).padStart(2,'0')}`,epoch:1,kind:'old-writer'})),observation={bookmark:'old-bookmark',epoch:2,maintenance:true,outstanding:13,snapshot:'retired-snapshot',retirementArchive:'archive'};
 const snapshots=['secret-one','secret-two'],bucket={objects,async put(key,body){if(objects.has(key))return null;objects.set(key,body);return {};},async get(key){const body=objects.get(key);return body===undefined?null:{size:Buffer.byteLength(body),async text(){return body;}};}};
 const source={async sourceIdentity(){return ns;},async observe(){return structuredClone(observation);},async historyState(){return {retirementId,epoch:2,bookmark:'old-bookmark',end:2};},async historyRecord({revision}){const snapshot=snapshots[revision-1];return {revision,snapshot,archive:JSON.stringify({revision,snapshot})};}};
 const q={async verify({retirementId:id,observation:seen}){assert.equal(id,retirementId);assert.deepEqual(seen,observation);return {sourceNamespace:ns,retirementId,bookmark:'old-bookmark',epoch:2,commitment,unresolvedAdmissions:structuredClone(rows),quiescenceVerified:false,currentSourceVerified:false,activationAuthorized:false};}};
 const env={EXPORT_ENABLED:'true',SOURCE_NAMESPACE:ns,EXPORT_KEY:Buffer.alloc(32,41).toString('base64'),EXPORT_ENCRYPTION_KEY:Buffer.alloc(32,42).toString('base64'),EXPORT_ARCHIVE:bucket,SOURCE:source,QUARANTINE:q};
 return {worker:new RetiredHistoryExport({},env),env,bucket,source,rows};
}
test('begin snapshots caller intent and resolves an exact lost manifest acknowledgement',async()=>{
 const f=fixture(),put=f.bucket.put;f.bucket.put=async(...args)=>{await put(...args);throw Error('lost');};const request={exportId,retirementId},pending=f.worker.begin(request);request.exportId='33333333-3333-4333-8333-333333333333';request.retirementId='44444444-4444-4444-8444-444444444444';const value=await pending;
 assert.equal(value.exportId,exportId);assert.equal(value.unresolved,13);assert.equal(value.activationAuthorized,false);assert.equal(value.quiescenceVerified,false);
 f.bucket.put=put;assert.deepEqual(await f.worker.begin({exportId,retirementId}),value);assert.equal(f.bucket.objects.size,2);
});
test('concurrent copy and a delayed rejected write converge only on the exact immutable data',async()=>{
 const f=fixture();await f.worker.begin({exportId,retirementId});const put=f.bucket.put;let release,late,first=true;const wait=new Promise(r=>release=r);
 f.bucket.put=async(key,body,options)=>{if(first&&key.endsWith('revision-000001.json')){first=false;late=(async()=>{await wait;return put(key,body,options);})();throw Error('unknown');}return put(key,body,options);};
 await assert.rejects(f.worker.copy({exportId,revision:1}),/retired history export unavailable/);const winner=await f.worker.copy({exportId,revision:1});release();assert.equal(await late,null);assert.equal(winner.copied,true);
 const [a,b]=await Promise.all([f.worker.copy({exportId,revision:2}),f.worker.copy({exportId,revision:2})]);assert.deepEqual(a,b);let c=await f.worker.verifyStart({exportId});c=await f.worker.verifyNext({exportId,cursor:c.cursor});c=await f.worker.verifyNext({exportId,cursor:c.cursor});assert.equal((await f.worker.seal({exportId,cursor:c.cursor})).sealed,true);
 f.source.observe=async()=>{throw Error('private-source-error');};let r=await f.worker.readStart({exportId});assert.equal(r.unresolvedAdmissions.length,13);r=await f.worker.readNext({exportId,cursor:r.cursor});assert.equal(r.record.snapshot,'secret-one');
});
test('source errors are redacted, mismatches and forged cursors never seal',async()=>{
 const f=fixture();await f.worker.begin({exportId,retirementId});f.source.historyRecord=async()=>{throw Error('private-source-error');};await assert.rejects(f.worker.copy({exportId,revision:1}),e=>!String(e).includes('private-source-error'));
 f.source.historyRecord=async()=>({revision:1,snapshot:'x',archive:'different'});await assert.rejects(f.worker.copy({exportId,revision:1}));const cursor=(await f.worker.verifyStart({exportId})).cursor,forged=JSON.parse(cursor);forged[3]=2;await assert.rejects(f.worker.seal({exportId,cursor:JSON.stringify(forged)}));assert.equal(f.bucket.objects.has(`retired-scheduler-export/${exportId}/seal.json`),false);
});
test('a copied row is not accepted if the quarantine-bound source changes before its receipt',async()=>{
 const f=fixture();await f.worker.begin({exportId,retirementId});const put=f.bucket.put,observe=f.source.observe;let changed=false;
 f.bucket.put=async(key,body,options)=>{const result=await put(key,body,options);if(key.endsWith('revision-000001.json'))changed=true;return result;};
 f.source.observe=async()=>{if(changed)throw Error('changed source');return observe();};
 await assert.rejects(f.worker.copy({exportId,revision:1}));assert.equal(f.bucket.objects.has(`retired-scheduler-export/${exportId}/revision-000001.json`),true);assert.equal(f.bucket.objects.has(`retired-scheduler-export/${exportId}/accepted-000001.json`),false);
 const cursor=(await f.worker.verifyStart({exportId})).cursor;await assert.rejects(f.worker.verifyNext({exportId,cursor}));
 changed=false;f.bucket.put=put;assert.equal((await f.worker.copy({exportId,revision:1})).copied,true);assert.equal((await f.worker.verifyNext({exportId,cursor})).revision,1);
});

test('a zero-revision manifest cannot be sealed if begin fails the final source recheck',async()=>{
 const f=fixture(),put=f.bucket.put,observe=f.source.observe;let changed=false;f.source.historyState=async()=>({retirementId,epoch:2,bookmark:'old-bookmark',end:0});
 f.bucket.put=async(key,body,options)=>{const result=await put(key,body,options);if(key.endsWith('/manifest.json'))changed=true;return result;};
 f.source.observe=async()=>{if(changed)throw Error('source changed');return observe();};
 await assert.rejects(f.worker.begin({exportId,retirementId}));assert.equal(f.bucket.objects.has(`retired-scheduler-export/${exportId}/manifest.json`),true);assert.equal(f.bucket.objects.has(`retired-scheduler-export/${exportId}/manifest-accepted.json`),false);
 await assert.rejects(f.worker.verifyStart({exportId}));await assert.rejects(f.worker.copy({exportId,revision:1}));await assert.rejects(f.worker.readStart({exportId}));
 // Even a correctly authenticated cursor cannot bypass the acceptance record.
 const saved=JSON.parse(f.bucket.objects.get(`retired-scheduler-export/${exportId}/manifest.json`)),fields=['cygnus.retired-scheduler-export.cursor.v1',exportId,saved[12],0,null];
 const key=await crypto.subtle.importKey('raw',Buffer.from(f.env.EXPORT_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const signature='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),cursor=JSON.stringify([...fields,signature]);
 await assert.rejects(f.worker.seal({exportId,cursor}));await assert.rejects(f.worker.readNext({exportId,cursor}));assert.equal(f.bucket.objects.has(`retired-scheduler-export/${exportId}/seal.json`),false);
});

test('concurrent empty exports and a delayed lost acceptance converge without granting authority',async()=>{
 const f=fixture(),put=f.bucket.put;f.source.historyState=async()=>({retirementId,epoch:2,bookmark:'old-bookmark',end:0});let first=true,release,late;const wait=new Promise(r=>release=r);
 f.bucket.put=async(key,body,options)=>{if(first&&key.endsWith('/manifest-accepted.json')){first=false;late=(async()=>{await wait;return put(key,body,options);})();throw Error('lost acknowledgement');}return put(key,body,options);};
 await assert.rejects(f.worker.begin({exportId,retirementId}));await assert.rejects(f.worker.verifyStart({exportId}));
 const [a,b]=await Promise.all([f.worker.begin({exportId,retirementId}),f.worker.begin({exportId,retirementId})]);assert.deepEqual(a,b);assert.equal(a.activationAuthorized,false);assert.equal(a.quiescenceVerified,false);
 release();assert.equal(await late,null);const start=await f.worker.verifyStart({exportId});const sealed=await f.worker.seal({exportId,cursor:start.cursor});assert.equal(sealed.sealed,true);assert.equal(sealed.currentSourceVerified,false);assert.equal((await f.worker.readStart({exportId})).unresolvedAdmissions.length,13);
});
