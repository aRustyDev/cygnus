import {createHmac, timingSafeEqual} from 'node:crypto';
import {pathToFileURL} from 'node:url';

// Administrative, offline comparison only. Caller supplies records read from
// the source and target; this verifier cannot authenticate their provenance or
// authorize recovery, restore, credential use, or activation.
export function verifyRetiredSchedulerChain(input) {
 const fail=()=>{throw Error('retired Scheduler history verification unavailable')};
 const json=x=>JSON.stringify(x), bytes=x=>Buffer.byteLength(x,'utf8');
 const tag=x=>typeof x==='string'&&/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x);
 const id=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
 const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x);
 const keyText=input?.key;
 if(typeof keyText!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(keyText))fail();
 const key=Buffer.from(keyText,'base64');if(key.length!==32||key.toString('base64')!==keyText)fail();
 const mac=x=>'hmac-sha256:v2:'+createHmac('sha256',key).update(json(x),'utf8').digest('hex');
 const same=(a,b)=>{const x=Buffer.from(json(a)),y=Buffer.from(json(b));return x.length===y.length&&timingSafeEqual(x,y)};
 const {objectId,exportId,start,lease,records,sourceRecords,journal,target}=input;
 if(!id(objectId)||!uuid(exportId)||!start||!Number.isSafeInteger(start.end)||start.end<1||start.end>4096||typeof start.cursor!=='string'||!start.cursor||bytes(start.cursor)>16384||!/^sha256:[0-9a-f]{64}$/.test(start.sourceNamespace)||!uuid(start.retirementId)||typeof start.bookmark!=='string'||!start.bookmark||bytes(start.bookmark)>1024||!Number.isSafeInteger(start.epoch)||start.epoch<1||!tag(start.quarantineCommitment)||!tag(start.manifestTag)||!Array.isArray(start.unresolvedAdmissions)||start.unresolvedAdmissions.length<1||start.unresolvedAdmissions.length>100||start.provisional!==true||['quiescenceVerified','currentSourceVerified','topologyVerified','archiveInventoryComplete','restoreAuthorized','activationAuthorized'].some(k=>start[k]!==false))fail();
 for(const [index,row] of start.unresolvedAdmissions.entries()){if(!row||Object.keys(row).sort().join(',')!=='epoch,id,kind'||typeof row.id!=='string'||!row.id||bytes(row.id)>256||!Number.isSafeInteger(row.epoch)||row.epoch<1||typeof row.kind!=='string'||!row.kind||bytes(row.kind)>256||(index&&Buffer.compare(Buffer.from(start.unresolvedAdmissions[index-1].id),Buffer.from(row.id))>=0))fail();}
 if(!lease||typeof lease.id!=='string'||!lease.id||!Number.isSafeInteger(lease.epoch)||lease.epoch<1||!tag(lease.contextDigest)||!tag(lease.evidenceDigest)||!Array.isArray(records)||!Array.isArray(sourceRecords)||!Array.isArray(journal)||records.length!==start.end||sourceRecords.length!==start.end||journal.length!==start.end+1||!target)fail();
 let state={version:'cygnus.retired-scheduler-import.v1',objectId,exportId,binding:start,lease:{id:lease.id,epoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest},seq:0,cursor:start.cursor,revision:0,head:null,snapshot:null},rows=[];
 const project=(s,r)=>mac(['cygnus.retired-scheduler-import.projection.v1',s,r]);
 const genesis=['cygnus.retired-scheduler-import.genesis.v1',objectId,project(state,rows)];
 if(typeof journal[0]!=='string'||!same(journal[0],json([...genesis,mac(genesis)])))fail();
 for(let index=0;index<records.length;index++){
  const item=records[index],revision=index+1,record=item?.record,source=sourceRecords[index];
  if(!item||typeof item.cursor!=='string'||!item.cursor||bytes(item.cursor)>16384||item.provisional!==true||['quiescenceVerified','currentSourceVerified','restoreAuthorized','activationAuthorized'].some(k=>item[k]!==false)||!record||record.revision!==revision||typeof record.snapshot!=='string'||bytes(record.snapshot)>2_000_000||record.archive!==json({revision,snapshot:record.snapshot})||!same(record,source))fail();
  let snapshot;try{snapshot=JSON.parse(record.snapshot)}catch{fail()}
  if(!snapshot||json(snapshot)!==record.snapshot||!Array.isArray(snapshot.jobs)||snapshot.jobs.length>10000)fail();
  const merged=new Map(rows.map(row=>[row.id,row]));
  for(const job of snapshot.jobs){
   if(!job||Object.keys(job).join(',')!=='id,path,state,job'||!uuid(job.id)||typeof job.path!=='string'||!job.path||typeof job.state!=='string'||typeof job.job!=='string'||bytes(job.job)>16384)fail();
   let data;try{data=JSON.parse(job.job)}catch{fail()}
   if(!data||json(data)!==job.job||data.jobId!==job.id||data.path!==job.path||data.state!==job.state||typeof data.accountId!=='string'||!data.accountId||typeof data.serviceTokenId!=='string'||!data.serviceTokenId)fail();
   const identity=mac(['cygnus.retired-scheduler-import.job.v1',job.id,job.path,data.accountId.toLowerCase(),data.serviceTokenId.toLowerCase()]),previous=merged.get(job.id);
   if(previous&&previous.identity!==identity)fail();merged.set(job.id,{...job,identity});
  }
  const nextRows=[...merged.values()].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
  if(nextRows.length>10000||bytes(json(nextRows))>512*1024)fail();
  const head=mac(['cygnus.retired-scheduler-import.head.v1',state.head,revision,exportId,item.cursor]);
  const after={...state,seq:revision,revision,cursor:item.cursor,head,snapshot:revision===start.end?record.snapshot:null};
  const fields=['cygnus.retired-scheduler-import.event.v1',objectId,revision,state.head,project(state,rows),project(after,nextRows),head];
  if(typeof journal[revision]!=='string'||bytes(journal[revision])>8192||!same(journal[revision],json([...fields,mac(fields)])))fail();
  state=after;rows=nextRows;
 }
 if(!same(target.state,state)||!same(target.rows,rows)||target.projection!==project(state,rows)||target.activationAuthorized!==false||target.restoreAuthorized!==false)fail();
 return {matched:true,historyRecords:records.length,historicalJobs:rows.length,unresolvedAdmissions:start.unresolvedAdmissions.length,sourceAuthenticated:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{
  const chunks=[];let size=0;for await(const chunk of process.stdin){size+=chunk.length;if(size>32*1024*1024)throw Error('oversized');chunks.push(chunk)}
  const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));process.stdout.write(JSON.stringify(verifyRetiredSchedulerChain(input))+'\n');
 }catch{process.stderr.write('retired Scheduler history verification unavailable\n');process.exitCode=1}
}
