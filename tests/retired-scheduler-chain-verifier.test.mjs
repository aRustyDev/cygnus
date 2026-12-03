import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {verifyRetiredSchedulerChain} from '../scripts/verify-retired-scheduler-chain.mjs';

function fixture(){
 const key=Buffer.alloc(32,7),keyText=key.toString('base64'),mac=x=>'hmac-sha256:v2:'+createHmac('sha256',key).update(JSON.stringify(x)).digest('hex');
 const objectId='a'.repeat(64),exportId='11111111-1111-4111-8111-111111111111',jobId='22222222-2222-4222-8222-222222222222',tag='hmac-sha256:v2:'+'b'.repeat(64);
 const lease={id:'held',epoch:1,capability:'not needed by offline verifier',contextDigest:tag,evidenceDigest:tag};
 const start={cursor:'zero',end:2,sourceNamespace:'sha256:'+'c'.repeat(64),retirementId:'33333333-3333-4333-8333-333333333333',bookmark:'bookmark',epoch:2,quarantineCommitment:tag,manifestTag:tag,unresolvedAdmissions:[{id:'old',epoch:1,kind:'gateway'}],provisional:true,quiescenceVerified:false,currentSourceVerified:false,topologyVerified:false,archiveInventoryComplete:false,restoreAuthorized:false,activationAuthorized:false};
 const row=state=>({id:jobId,path:'app',state,job:JSON.stringify({jobId,path:'app',state,accountId:'account',serviceTokenId:'token'})});
 const snap=state=>JSON.stringify({schedules:[],pendingSchedules:[],jobs:[row(state)],adoption:[]});
 const records=['reserved','complete'].map((state,i)=>{const snapshot=snap(state),record={revision:i+1,snapshot,archive:JSON.stringify({revision:i+1,snapshot})};return {cursor:`cursor-${i+1}`,record,provisional:true,quiescenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,activationAuthorized:false}});
 let state={version:'cygnus.retired-scheduler-import.v1',objectId,exportId,binding:start,lease:{id:lease.id,epoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest},seq:0,cursor:start.cursor,revision:0,head:null,snapshot:null},rows=[];
 const projection=(s,r)=>mac(['cygnus.retired-scheduler-import.projection.v1',s,r]);const root=['cygnus.retired-scheduler-import.genesis.v1',objectId,projection(state,rows)],journal=[JSON.stringify([...root,mac(root)])];
 for(const [i,item] of records.entries()){
  const revision=i+1,job=JSON.parse(item.record.snapshot).jobs[0],details=JSON.parse(job.job),identity=mac(['cygnus.retired-scheduler-import.job.v1',job.id,job.path,details.accountId.toLowerCase(),details.serviceTokenId.toLowerCase()]),nextRows=[{...job,identity}],head=mac(['cygnus.retired-scheduler-import.head.v1',state.head,revision,exportId,item.cursor]),after={...state,seq:revision,revision,cursor:item.cursor,head,snapshot:revision===2?item.record.snapshot:null},fields=['cygnus.retired-scheduler-import.event.v1',objectId,revision,state.head,projection(state,rows),projection(after,nextRows),head];
  journal.push(JSON.stringify([...fields,mac(fields)]));state=after;rows=nextRows;
 }
 return {key:keyText,objectId,exportId,start,lease,records,sourceRecords:records.map(x=>structuredClone(x.record)),journal,target:{state,rows,projection:projection(state,rows),activationAuthorized:false,restoreAuthorized:false}};
}
test('audits every source record, target journal link and final projection without authorizing activation',()=>{
 const value=verifyRetiredSchedulerChain(fixture());assert.deepEqual(value,{matched:true,historyRecords:2,historicalJobs:1,unresolvedAdmissions:1,sourceAuthenticated:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false});
});
test('rejects a changed source record, intermediate journal, target, key and non-provisional source',()=>{
 for(const mutate of [
  x=>{x.sourceRecords[0].snapshot+=' '},x=>{x.journal[1]=x.journal[1].replace('event.v1','event.v2')},x=>{x.target.rows[0].state='reserved'},x=>{x.key=Buffer.alloc(32,8).toString('base64')},x=>{x.records[0].quiescenceVerified=true},x=>{x.journal.splice(1,1)},x=>{x.target.activationAuthorized=true}
 ]){const x=fixture();mutate(x);assert.throws(()=>verifyRetiredSchedulerChain(x),/verification unavailable/)}
});

test('CLI emits only a non-authorizing summary and suppresses malformed secret-bearing input',()=>{
 const good=spawnSync(process.execPath,['scripts/verify-retired-scheduler-chain.mjs'],{input:JSON.stringify(fixture()),encoding:'utf8'});
 assert.equal(good.status,0);assert.equal(JSON.parse(good.stdout).matched,true);
 const marker='private-value-must-not-be-logged',bad=spawnSync(process.execPath,['scripts/verify-retired-scheduler-chain.mjs'],{input:JSON.stringify({key:marker}),encoding:'utf8'});
 assert.notEqual(bad.status,0);assert.equal(bad.stdout,'');assert.equal(bad.stderr.includes(marker),false);
});
