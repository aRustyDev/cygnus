import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { verifyRestoreHistory, type Local } from '../../shared/scheduler-restore-validation';
import { verifyMigrationEvidence, type ExpectedMigrationEvidence } from '../../shared/scheduler-history-receipt';

type Capture={rootId:string;operationId:string;target:string;gateGeneration:number;gateEpoch:number;selected:string;before:string;operationsEpoch:number;operationsRevision:number;operationsDigest:string;operationsAnchorId:string;baseline:string;undo:string;undoOf:string|null;schedulerObjectId:string;verifierPublicKey:string;restoreAuthorized:false;activationAuthorized:false};
type Page={id:string;objectId:string;revision:number;commitment:string;total:number;offset:number;next:number|null;data:string;restoreAuthorized:false};
type ArchiveKey={kind:'migration'|'history';key:string};
type ArchiveHead={revision:number;digest:string;anchorId:string;restoreAuthorized:false};
type ArchiveReader={get(key:string):Promise<{size:number;body:string}|null>;list(input:{prefix:string;limit:number}):Promise<{objects:Array<{key:string}>;truncated:boolean}>};
type State={id:string;capture:Capture;captureTag:string;offset:number;commitment:string|null;total:number|null;revision:number|null;phase:'collecting'|'collected'|'audited'|'archive_collecting'|'archive_captured'|'archive_inventoried'|'candidate'|'inventory_confirmed'|'source_confirmed'|'diagnostic_prepared'|'compared';auditOffset:number;auditHead:string;archiveKeys:ArchiveKey[];archiveOffset:number;archiveHead:ArchiveHead|null;result:string|null};
interface Env {
 VERIFIER:DurableObjectNamespace<RestoreVerifier>;
 CAPTURE:{capture(input:{id:string}):Promise<Capture>};
 SOURCE:{observePage(input:{id:string;offset:number;commitment:string|null}):Promise<Page>};
 DELTA_AUTHORITY:{current():Promise<{revision:number;digest:string;anchorId:string;restoreAuthorized:false}>};
 MIGRATION_ARCHIVE:ArchiveReader;RESTORE_HISTORY_ARCHIVE:ArchiveReader;VERIFIER_JOURNAL:R2Bucket;
 RESTORE_OBSERVATION_KEY:string;VERIFIER_JOURNAL_KEY:string;VERIFIER_SIGNING_KEY:string;VERIFIER_PUBLIC_KEY:string;MIGRATION_HISTORY_KEY:string;
 MIGRATION_SOURCE:string;MIGRATION_TARGET:string;MIGRATION_ID:string;MIGRATION_EPOCH:string;MIGRATION_KEY_ID:string;MIGRATION_ANCHOR_ID:string;MIGRATION_ANCHOR_KEY_ID:string;MIGRATION_ANCHOR_PUBLIC_KEY:string;MIGRATION_RECEIPT_KEY_ID:string;MIGRATION_RECEIPT_PUBLIC_KEY:string;
}
const uuid=(s:unknown):s is string=>typeof s==='string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s);
const tagPattern=/^hmac-sha256:v2:[0-9a-f]{64}$/;
const encode=new TextEncoder();
function fail(message:string):never {throw new Error(`conflict: verifier ${message}`);}
async function mac(secret:string,fields:unknown[]):Promise<string>{
 if(typeof secret!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret))return fail('key unavailable');
 const raw=atob(secret);if(raw.length!==32 || btoa(raw)!==secret)return fail('key invalid');
 const key=await crypto.subtle.importKey('raw',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,encode.encode(JSON.stringify(fields)))),b=>b.toString(16).padStart(2,'0')).join('');
}
function keyBytes(value:string):Uint8Array<ArrayBuffer>{
 if(typeof value!=='string' || value.length>2048 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value))return fail('signing key invalid');let raw:string;try{raw=atob(value);}catch{return fail('signing key invalid');}if(btoa(raw)!==value)return fail('signing key invalid');return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function verifyDiagnostic(publicKey:string,fields:unknown[],signature:unknown):Promise<boolean>{
 if(typeof signature!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(signature))return false;
 try{const key=await crypto.subtle.importKey('spki',keyBytes(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const tag=Uint8Array.from(signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,tag,encode.encode(JSON.stringify(fields)));}catch{return false;}
}
async function signDiagnostic(privateKey:string,fields:unknown[]):Promise<string>{
 const key=await crypto.subtle.importKey('pkcs8',keyBytes(privateKey),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,encode.encode(JSON.stringify(fields)));return 'ecdsa-p256-sha256:'+Array.from(new Uint8Array(signature),x=>x.toString(16).padStart(2,'0')).join('');
}
function validCapture(c:Capture,id:string):void{
 if(!c || Object.keys(c).sort().join(',')!=='activationAuthorized,baseline,before,gateEpoch,gateGeneration,operationId,operationsAnchorId,operationsDigest,operationsEpoch,operationsRevision,restoreAuthorized,rootId,schedulerObjectId,selected,target,undo,undoOf,verifierPublicKey' || c.operationId!==id || !uuid(c.rootId) || !/^[0-9a-f]{32}$/.test(c.target) || !/^[0-9a-f]{64}$/.test(c.schedulerObjectId) || typeof c.verifierPublicKey!=='string' || c.verifierPublicKey.length>2048 || c.restoreAuthorized!==false || c.activationAuthorized!==false || (c.undoOf!==null && !uuid(c.undoOf)) || ![c.gateGeneration,c.gateEpoch,c.operationsEpoch,c.operationsRevision].every(x=>Number.isSafeInteger(x)&&x>=0) || c.operationsEpoch<1 || !/^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(c.operationsDigest) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(c.operationsAnchorId) || ![c.selected,c.before,c.baseline,c.undo].every(x=>typeof x==='string' && /^[A-Za-z0-9-]{1,1024}$/.test(x)) || !(c.selected<c.before && c.before<c.baseline && c.baseline<=c.undo)) fail('capture invalid');
}
export class RestoreVerifier extends DurableObject<Env>{
 #busy=false;
 constructor(ctx:DurableObjectState,env:Env){
  super(ctx,env);const sql=ctx.storage.sql;
  const objects=sql.exec<{name:string;type:string;sql:string|null}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").toArray();
  if(objects.some(row=>(row.name==='__cf_kv'||row.name==='_cf_METADATA')&&row.type!=='table'))fail('schema incompatible');
  const present=objects.filter(row=>row.name!=='__cf_kv' && row.name!=='_cf_METADATA');
  const definitions:Record<string,string>={v2_observation_state:'CREATE TABLE v2_observation_state (id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL)',v2_observation_pages:'CREATE TABLE v2_observation_pages (offset INTEGER PRIMARY KEY, page TEXT NOT NULL)'};
  if(present.length===0){ctx.storage.transactionSync(()=>{for(const ddl of Object.values(definitions))sql.exec(ddl);});}
  else if(present.length!==2||present.some(row=>row.type!=='table'||!Object.hasOwn(definitions,row.name)||row.sql!==definitions[row.name]))fail('schema incompatible');
  if(sql.exec('SELECT id FROM v2_observation_state LIMIT 2').toArray().length>1)fail('state invalid');this.#read();
 }
 #identity(id:string):void {if(!uuid(id) || this.ctx.id.toString()!==this.env.VERIFIER.idFromName(id).toString())fail('object identity differs');}
 #read():State|null {
  const r=this.ctx.storage.sql.exec<{state:string}>('SELECT state FROM v2_observation_state WHERE id=1').toArray()[0];if(!r)return null;
  if(typeof r.state!=='string'||encode.encode(r.state).length>65536)fail('state invalid');let state:State;try{state=JSON.parse(r.state) as State;}catch{return fail('state invalid');}
  if(!state || Object.keys(state).sort().join(',')!=='archiveHead,archiveKeys,archiveOffset,auditHead,auditOffset,capture,captureTag,commitment,id,offset,phase,result,revision,total' || !uuid(state.id) || !tagPattern.test(state.captureTag) || !tagPattern.test(state.auditHead) || !Number.isSafeInteger(state.offset)||state.offset<0||state.offset>2*1024*1024 || !Number.isSafeInteger(state.auditOffset)||state.auditOffset<0||state.auditOffset>state.offset || !Number.isSafeInteger(state.archiveOffset)||state.archiveOffset<0 || !Array.isArray(state.archiveKeys)||state.archiveKeys.length>40||state.archiveOffset>state.archiveKeys.length || !['collecting','collected','audited','archive_collecting','archive_captured','archive_inventoried','candidate','inventory_confirmed','source_confirmed','diagnostic_prepared','compared'].includes(state.phase) || (state.commitment!==null&&!tagPattern.test(state.commitment)) || (state.total!==null&&(!Number.isSafeInteger(state.total)||state.total<1||state.total>2*1024*1024||state.offset>state.total)) || (state.revision!==null&&(!Number.isSafeInteger(state.revision)||state.revision<1)) || (state.result!==null&&(typeof state.result!=='string'||encode.encode(state.result).length>16384)))fail('state invalid');
  validCapture(state.capture,state.id);this.#identity(state.id);
  if(state.archiveKeys.some(item=>!item||Object.keys(item).sort().join(',')!=='key,kind'||!['migration','history'].includes(item.kind)||typeof item.key!=='string'||item.key.length>512))fail('archive plan invalid');
  if(state.archiveHead!==null&&(!state.archiveHead||Object.keys(state.archiveHead).sort().join(',')!=='anchorId,digest,restoreAuthorized,revision'||!Number.isSafeInteger(state.archiveHead.revision)||state.archiveHead.revision<1||!tagPattern.test(state.archiveHead.digest)||typeof state.archiveHead.anchorId!=='string'||state.archiveHead.restoreAuthorized!==false))fail('archive head invalid');
  if((state.offset===0 && (state.commitment!==null||state.total!==null||state.revision!==null)) || (state.offset>0 && (!state.commitment||state.total===null||state.revision===null)) || (state.phase!=='collecting' && (state.total===null||state.offset!==state.total)) || (!['collecting','collected'].includes(state.phase) && state.auditOffset!==state.total))fail('state inconsistent');
  if(['archive_collecting','archive_captured','archive_inventoried','candidate','inventory_confirmed','source_confirmed','diagnostic_prepared','compared'].includes(state.phase) && (!state.archiveHead||state.archiveKeys.length===0))fail('archive plan unavailable');
  if(['archive_captured','archive_inventoried','candidate','inventory_confirmed','source_confirmed','diagnostic_prepared','compared'].includes(state.phase) && state.archiveOffset!==state.archiveKeys.length)fail('archive collection incomplete');
  if(['candidate','inventory_confirmed','source_confirmed','diagnostic_prepared','compared'].includes(state.phase) && state.result===null)fail('result unavailable');
  return state;
 }
 #write(previous:State|null,next:State,page?:{offset:number;body:string}):void{this.ctx.storage.transactionSync(()=>{if(JSON.stringify(this.#read())!==JSON.stringify(previous))fail('state changed');if(page)this.ctx.storage.sql.exec('INSERT INTO v2_observation_pages VALUES (?,?)',page.offset,page.body);this.ctx.storage.sql.exec('INSERT OR REPLACE INTO v2_observation_state VALUES (1,?)',JSON.stringify(next));});}
 async #guard(s:State):Promise<void>{const c=await this.env.CAPTURE.capture({id:s.id});validCapture(c,s.id);if(c.verifierPublicKey!==this.env.VERIFIER_PUBLIC_KEY)fail('verifier pin differs');if(JSON.stringify(c)!==JSON.stringify(s.capture) || await mac(this.env.VERIFIER_JOURNAL_KEY,['cygnus.restore-verifier.capture.v1',c])!==s.captureTag)fail('capture changed');}
 async #journal(path:string,body:string,max=32768):Promise<void>{if(encode.encode(body).length>max)fail('journal exceeds bound');const bucket=this.env.VERIFIER_JOURNAL;const exact=async()=>{const item=await bucket.get(path);if(!item)return false;if(item.size!==encode.encode(body).length || item.size>max || await item.text()!==body)fail('journal differs');return true;};if(await exact())return;try{await bucket.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* lost acknowledgement is resolved by exact readback */}if(!await exact())fail('journal unavailable');}
 async #assertJournal(path:string,body:string):Promise<void>{const item=await this.env.VERIFIER_JOURNAL.get(path);if(!item||item.size!==encode.encode(body).length||item.size>32768||await item.text()!==body)fail('journal unavailable');}
 async #assertManifest(s:State):Promise<void>{await this.#assertJournal(`v2-restore-verifier/${s.id}/manifest.json`,JSON.stringify(['cygnus.restore-verifier.manifest.v1',s.capture,s.captureTag]));}
 async #retainedInventory(s:State,final:boolean):Promise<void>{
  if(s.total===null || s.archiveKeys.length===0)fail('journal inventory unavailable');
  const prefix=`v2-restore-verifier/${s.id}/`,required=new Set<string>(['manifest.json','audit-complete.json','archive-plan.json','archive-inventory.json'].map(x=>prefix+x));
  for(let offset=0;offset<s.total;offset+=8192){required.add(`${prefix}page-${String(offset).padStart(8,'0')}.json`);required.add(`${prefix}audit-${String(offset).padStart(8,'0')}.json`);}
  for(let index=0;index<s.archiveKeys.length;index++)required.add(`${prefix}archive-${String(index).padStart(4,'0')}.json`);
  const later=['candidate.json','inventory-confirmed.json','source-confirmed.json','diagnostic.json'].map(x=>prefix+x),allowed=new Set([...required,...later]);if(final)for(const key of later)required.add(key);
  const page=await this.env.VERIFIER_JOURNAL.list({prefix,limit:1000});if(!page||page.truncated!==false||!Array.isArray(page.objects)||new Set(page.objects.map(x=>x.key)).size!==page.objects.length||page.objects.some(x=>!allowed.has(x.key))||[...required].some(key=>!page.objects.some(x=>x.key===key)))fail('journal inventory differs');
 }
 async #run<T>(f:()=>Promise<T>):Promise<T>{if(this.#busy)fail('request in flight');this.#busy=true;try{return await f();}finally{this.#busy=false;}}
 async begin(input:{id:string}):Promise<void>{return this.#run(async()=>{
  if(!input || !uuid(input.id))fail('request invalid');this.#identity(input.id);
  if(new Set([this.env.RESTORE_OBSERVATION_KEY,this.env.VERIFIER_JOURNAL_KEY,this.env.MIGRATION_HISTORY_KEY]).size!==3 || !this.env.VERIFIER_PUBLIC_KEY || this.env.VERIFIER_PUBLIC_KEY===this.env.MIGRATION_ANCHOR_PUBLIC_KEY || this.env.VERIFIER_PUBLIC_KEY===this.env.MIGRATION_RECEIPT_PUBLIC_KEY)fail('independent keys required');
  await mac(this.env.RESTORE_OBSERVATION_KEY,['cygnus.restore-verifier.key-check.v1']);await mac(this.env.VERIFIER_JOURNAL_KEY,['cygnus.restore-verifier.key-check.v1']);await mac(this.env.MIGRATION_HISTORY_KEY,['cygnus.restore-verifier.key-check.v1']);
  const c=await this.env.CAPTURE.capture(input);validCapture(c,input.id);if(c.verifierPublicKey!==this.env.VERIFIER_PUBLIC_KEY)fail('verifier pin differs');
  const captureTag=await mac(this.env.VERIFIER_JOURNAL_KEY,['cygnus.restore-verifier.capture.v1',c]);const before=this.#read();
  if(before){if(before.id!==input.id || JSON.stringify(before.capture)!==JSON.stringify(c) || before.captureTag!==captureTag)fail('operation differs');await this.#assertManifest(before);return;}
  if(this.ctx.storage.sql.exec('SELECT offset FROM v2_observation_pages LIMIT 1').toArray().length)fail('orphan pages');
  const state:State={id:input.id,capture:c,captureTag,offset:0,commitment:null,total:null,revision:null,phase:'collecting',auditOffset:0,auditHead:captureTag,archiveKeys:[],archiveOffset:0,archiveHead:null,result:null};
  const body=JSON.stringify(['cygnus.restore-verifier.manifest.v1',c,captureTag]);await this.#journal(`v2-restore-verifier/${input.id}/manifest.json`,body);
  this.#write(null,state);
 });}
 async next(input:{id:string}):Promise<{offset:number;complete:boolean}>{return this.#run(async()=>{
  const s=this.#read();if(!input || !s || !uuid(input.id) || s.id!==input.id || s.phase!=='collecting')return fail('page unavailable');
  const p=await this.env.SOURCE.observePage({id:s.id,offset:s.offset,commitment:s.commitment});
  if(!p || Object.keys(p).sort().join(',')!=='commitment,data,id,next,objectId,offset,restoreAuthorized,revision,total' || p.id!==s.id || p.objectId!==s.capture.schedulerObjectId || p.offset!==s.offset || p.restoreAuthorized!==false || !Number.isSafeInteger(p.revision) || p.revision<1 || !Number.isSafeInteger(p.total) || p.total<1 || p.total>2*1024*1024 || !tagPattern.test(p.commitment) || (s.commitment!==null && (p.commitment!==s.commitment || p.total!==s.total || p.revision!==s.revision)))fail('page differs');
  let raw:string;try{raw=atob(p.data);}catch{return fail('page invalid');}const end=Math.min(s.offset+8192,p.total);
  if(btoa(raw)!==p.data || raw.length!==end-s.offset || p.next!==(end<p.total?end:null))fail('page invalid');
  const fields=['cygnus.restore-verifier.page.v1',s.id,s.captureTag,p];const signature=await mac(this.env.VERIFIER_JOURNAL_KEY,fields);const body=JSON.stringify([...fields,signature]);
  await this.#journal(`v2-restore-verifier/${s.id}/page-${String(s.offset).padStart(8,'0')}.json`,body);
  this.#write(s,{...s,offset:end,commitment:p.commitment,total:p.total,revision:p.revision,phase:p.next===null?'collected':'collecting'},{offset:s.offset,body});
  return {offset:end,complete:p.next===null};
 });}
 async auditNext(input:{id:string}):Promise<{offset:number;complete:boolean}>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='collected'||s.total===null||s.commitment===null||s.auditOffset>=s.total) return fail('page audit unavailable');
  const row=this.ctx.storage.sql.exec<{page:string}>('SELECT page FROM v2_observation_pages WHERE offset=?',s.auditOffset).toArray()[0];if(!row)fail('page missing');
  await this.#assertJournal(`v2-restore-verifier/${s.id}/page-${String(s.auditOffset).padStart(8,'0')}.json`,row.page);
  const fields=['cygnus.restore-verifier.audit-page.v1',s.id,s.captureTag,s.commitment,s.auditOffset,s.auditHead,row.page];const head=await mac(this.env.VERIFIER_JOURNAL_KEY,fields);
  await this.#journal(`v2-restore-verifier/${s.id}/audit-${String(s.auditOffset).padStart(8,'0')}.json`,JSON.stringify([...fields,head]));
  const next=Math.min(s.auditOffset+8192,s.total);if(next===s.total){const final=['cygnus.restore-verifier.audit-complete.v1',s.id,s.captureTag,s.commitment,s.total,head];await this.#journal(`v2-restore-verifier/${s.id}/audit-complete.json`,JSON.stringify([...final,await mac(this.env.VERIFIER_JOURNAL_KEY,final)]));}
  this.#write(s,{...s,auditOffset:next,auditHead:head,phase:next===s.total?'audited':'collected'});return {offset:next,complete:next===s.total};
 });}
 async #observation(s:State):Promise<unknown[]> {
  if(s.total===null || s.commitment===null || s.revision===null) return fail('observation unavailable');
  const rows=this.ctx.storage.sql.exec<{offset:number;page:string}>('SELECT offset,page FROM v2_observation_pages ORDER BY offset').toArray();
  if(rows.length!==Math.ceil(s.total/8192))fail('pages missing');const chunks:Uint8Array[]=[];
  for(let i=0;i<rows.length;i++){const row=rows[i];if(row.offset!==i*8192)fail('page order');let parsed:unknown;try{parsed=JSON.parse(row.page);}catch{return fail('page invalid');}if(!Array.isArray(parsed)||parsed.length!==5 || parsed[0]!=='cygnus.restore-verifier.page.v1' || parsed[1]!==s.id || parsed[2]!==s.captureTag || !parsed[3] || await mac(this.env.VERIFIER_JOURNAL_KEY,parsed.slice(0,4))!==parsed[4])fail('page authentication failed');const p=parsed[3] as Page;if(p.id!==s.id||p.offset!==row.offset||p.objectId!==s.capture.schedulerObjectId||p.commitment!==s.commitment||p.total!==s.total||p.revision!==s.revision)fail('page changed');const raw=atob(p.data);if(btoa(raw)!==p.data || raw.length!==Math.min(8192,s.total-row.offset))fail('page invalid');chunks.push(Uint8Array.from(raw,c=>c.charCodeAt(0)));}
  const bytes=new Uint8Array(s.total);let cursor=0;for(const part of chunks){bytes.set(part,cursor);cursor+=part.length;}let body:string;try{body=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{return fail('observation encoding invalid');}
  if(await mac(this.env.RESTORE_OBSERVATION_KEY,['cygnus.scheduler.restore-observation.commitment.v1',body])!==s.commitment)fail('observation authentication failed');
  let observation:unknown;try{observation=JSON.parse(body);}catch{return fail('observation invalid');}
  if(!Array.isArray(observation)||observation.length!==4||JSON.stringify(observation)!==body||observation[0]!=='cygnus.scheduler.restore-observation.v1'||observation[1]!==s.id||observation[2]!==s.capture.schedulerObjectId)fail('observation differs');
  return observation;
 }
 #expected():ExpectedMigrationEvidence {return {sourceNamespace:this.env.MIGRATION_SOURCE,targetNamespace:this.env.MIGRATION_TARGET,migrationId:this.env.MIGRATION_ID,epoch:Number(this.env.MIGRATION_EPOCH),keyId:this.env.MIGRATION_KEY_ID,anchorId:this.env.MIGRATION_ANCHOR_ID,anchorKeyId:this.env.MIGRATION_ANCHOR_KEY_ID,anchorPublicKey:this.env.MIGRATION_ANCHOR_PUBLIC_KEY,receiptKeyId:this.env.MIGRATION_RECEIPT_KEY_ID,receiptPublicKey:this.env.MIGRATION_RECEIPT_PUBLIC_KEY,historyKey:this.env.MIGRATION_HISTORY_KEY};}
 async archiveBegin(input:{id:string}):Promise<void>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='audited'||s.total===null||s.commitment===null||s.revision===null) return fail('archive preparation unavailable');
  const audit=['cygnus.restore-verifier.audit-complete.v1',s.id,s.captureTag,s.commitment,s.total,s.auditHead];await this.#assertJournal(`v2-restore-verifier/${s.id}/audit-complete.json`,JSON.stringify([...audit,await mac(this.env.VERIFIER_JOURNAL_KEY,audit)]));
  const observation=await this.#observation(s),local=observation[3] as {bootstrap:string};let bootstrap:{anchor:string;receipt:string};try{bootstrap=JSON.parse(local.bootstrap);}catch{return fail('bootstrap invalid');}
  const evidence=await verifyMigrationEvidence(bootstrap.anchor,bootstrap.receipt,this.#expected());const high=await this.env.DELTA_AUTHORITY.current();
  if(!high || high.restoreAuthorized!==false || high.anchorId!==evidence.anchorId || high.revision!==s.revision || high.revision<evidence.end || evidence.end<1 || evidence.end>16 || high.revision-evidence.end>32 || high.revision+5>40 || !tagPattern.test(high.digest))fail('archive head invalid');
  const migration=`scheduler-history-v2/${evidence.targetNamespace}/${evidence.migrationId}/`,history=`v2-history-authority/${evidence.targetNamespace}/${evidence.migrationId}/`;
  const keys:ArchiveKey[]=[...Array.from({length:evidence.end},(_,i)=>({kind:'migration' as const,key:`${migration}${i+1}.json`})),...Array.from({length:high.revision-evidence.end+1},(_,i)=>({kind:'history' as const,key:`${history}${String(i).padStart(16,'0')}.json`}))];
  const fields=['cygnus.restore-verifier.archive-plan.v1',s.id,s.captureTag,s.commitment,high,keys];await this.#journal(`v2-restore-verifier/${s.id}/archive-plan.json`,JSON.stringify([...fields,await mac(this.env.VERIFIER_JOURNAL_KEY,fields)]));
  this.#write(s,{...s,phase:'archive_collecting',archiveKeys:keys,archiveHead:high,archiveOffset:0});
 });}
 async #assertPlan(s:State):Promise<void>{if(!s.archiveHead||!s.commitment)fail('archive plan unavailable');const fields=['cygnus.restore-verifier.archive-plan.v1',s.id,s.captureTag,s.commitment,s.archiveHead,s.archiveKeys];await this.#assertJournal(`v2-restore-verifier/${s.id}/archive-plan.json`,JSON.stringify([...fields,await mac(this.env.VERIFIER_JOURNAL_KEY,fields)]));}
 async archiveNext(input:{id:string}):Promise<{offset:number;complete:boolean}>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='archive_collecting'||!s.archiveHead||s.archiveOffset>=s.archiveKeys.length) return fail('archive page unavailable');
  await this.#assertPlan(s);const entry=s.archiveKeys[s.archiveOffset];const reader=entry.kind==='migration'?this.env.MIGRATION_ARCHIVE:this.env.RESTORE_HISTORY_ARCHIVE;const value=await reader.get(entry.key);
  const max=entry.kind==='migration'?8*1024*1024:512*1024+4096;
  if(!value||!Number.isSafeInteger(value.size)||value.size<1||value.size>max||typeof value.body!=='string'||encode.encode(value.body).length!==value.size)fail('archive unavailable');
  const fields=['cygnus.restore-verifier.archive-object.v1',s.id,s.captureTag,s.commitment,s.archiveOffset,entry,value.body];const body=JSON.stringify([...fields,await mac(this.env.VERIFIER_JOURNAL_KEY,fields)]);
  await this.#journal(`v2-restore-verifier/${s.id}/archive-${String(s.archiveOffset).padStart(4,'0')}.json`,body,20*1024*1024);
  const next=s.archiveOffset+1;this.#write(s,{...s,archiveOffset:next,phase:next===s.archiveKeys.length?'archive_captured':'archive_collecting'});return {offset:next,complete:next===s.archiveKeys.length};
 });}
 async #inventory(s:State):Promise<void>{
  const migration=s.archiveKeys.filter(x=>x.kind==='migration').map(x=>x.key),history=s.archiveKeys.filter(x=>x.kind==='history').map(x=>x.key);
  if(!migration.length||!history.length)fail('archive plan invalid');
  for(const [reader,keys] of [[this.env.MIGRATION_ARCHIVE,migration],[this.env.RESTORE_HISTORY_ARCHIVE,history]] as Array<[ArchiveReader,string[]]>){
   const prefix=keys[0].slice(0,keys[0].lastIndexOf('/')+1),result=await reader.list({prefix,limit:keys.length+1}),expected=new Set(keys);
   if(!result||result.truncated!==false||!Array.isArray(result.objects)||result.objects.length!==keys.length||new Set(result.objects.map(x=>x.key)).size!==keys.length||result.objects.some(x=>!expected.has(x.key)))fail('archive inventory differs');
  }
 }
 async archiveInventory(input:{id:string}):Promise<void>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='archive_captured'||!s.archiveHead||s.archiveOffset!==s.archiveKeys.length) return fail('archive inventory unavailable');
  await this.#assertPlan(s);await this.#inventory(s);const fields=['cygnus.restore-verifier.archive-inventory.v1',s.id,s.captureTag,s.commitment,s.archiveHead,s.archiveKeys];await this.#journal(`v2-restore-verifier/${s.id}/archive-inventory.json`,JSON.stringify([...fields,await mac(this.env.VERIFIER_JOURNAL_KEY,fields)]));this.#write(s,{...s,phase:'archive_inventoried'});
 });}
 async #copiedArchive(s:State,kind:'migration'|'history',key:string):Promise<{size:number;text():Promise<string>}|null>{
  const index=s.archiveKeys.findIndex(x=>x.kind===kind && x.key===key);if(index<0)fail('archive key differs');
  const item=await this.env.VERIFIER_JOURNAL.get(`v2-restore-verifier/${s.id}/archive-${String(index).padStart(4,'0')}.json`);if(!item||!Number.isSafeInteger(item.size)||item.size<1||item.size>20*1024*1024)fail('archive copy unavailable');
  const body=await item.text();if(encode.encode(body).length!==item.size)fail('archive copy differs');let fields:unknown;try{fields=JSON.parse(body);}catch{return fail('archive copy invalid');}
  if(!Array.isArray(fields)||fields.length!==8||JSON.stringify(fields)!==body||fields[0]!=='cygnus.restore-verifier.archive-object.v1'||fields[1]!==s.id||fields[2]!==s.captureTag||fields[3]!==s.commitment||fields[4]!==index||JSON.stringify(fields[5])!==JSON.stringify(s.archiveKeys[index])||typeof fields[6]!=='string'||await mac(this.env.VERIFIER_JOURNAL_KEY,fields.slice(0,7))!==fields[7])fail('archive copy invalid');
  const value=fields[6] as string;return {size:encode.encode(value).length,text:async()=>value};
 }
 #copyReader(s:State,kind:'migration'|'history'):R2Bucket {
  return {get:(key:string)=>this.#copiedArchive(s,kind,key),list:async()=>({objects:s.archiveKeys.filter(x=>x.kind===kind).map(x=>({key:x.key})),truncated:false})} as unknown as R2Bucket;
 }
 async compare(input:{id:string}):Promise<{candidate:true;restoreAuthorized:false}>{return this.#run(async()=>{
  const s=this.#read();if(!input || !s || !uuid(input.id) || s.id!==input.id || s.phase!=='archive_inventoried' || s.total===null || s.commitment===null || s.revision===null || s.offset!==s.total) return fail('comparison unavailable');
  // This stage is provisional. Finalization brackets its result with held-fence checks.
  await this.#assertPlan(s);await this.#retainedInventory(s,false);
  const inventory=['cygnus.restore-verifier.archive-inventory.v1',s.id,s.captureTag,s.commitment,s.archiveHead,s.archiveKeys];await this.#assertJournal(`v2-restore-verifier/${s.id}/archive-inventory.json`,JSON.stringify([...inventory,await mac(this.env.VERIFIER_JOURNAL_KEY,inventory)]));
  if(s.auditOffset!==s.total)fail('page audit incomplete');const audit=['cygnus.restore-verifier.audit-complete.v1',s.id,s.captureTag,s.commitment,s.total,s.auditHead];await this.#assertJournal(`v2-restore-verifier/${s.id}/audit-complete.json`,JSON.stringify([...audit,await mac(this.env.VERIFIER_JOURNAL_KEY,audit)]));
  const observation=await this.#observation(s);
  const expected=this.#expected();
  const result=await verifyRestoreHistory(observation[3] as Local,expected,{MIGRATION_HISTORY_KEY:this.env.MIGRATION_HISTORY_KEY,MIGRATION_ARCHIVE:this.#copyReader(s,'migration'),RESTORE_HISTORY_ARCHIVE:this.#copyReader(s,'history'),DELTA_AUTHORITY:{current:async()=>s.archiveHead!},checkFence:async()=>{if(JSON.stringify(this.#read())!==JSON.stringify(s))fail('state changed');}});
  if(result.revision!==s.revision || JSON.stringify(result)!==JSON.stringify(s.archiveHead))fail('revision differs');
  const fields=['cygnus.restore-verifier.candidate.v1',s.captureTag,s.commitment,result];const signature=await mac(this.env.VERIFIER_JOURNAL_KEY,fields);const candidate=JSON.stringify([...fields,signature]);
  await this.#journal(`v2-restore-verifier/${s.id}/candidate.json`,candidate);this.#write(s,{...s,phase:'candidate',result:candidate});
  return {candidate:true,restoreAuthorized:false};
 });}
 async confirmInventory(input:{id:string}):Promise<void>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='candidate'||!s.result)return fail('inventory confirmation unavailable');await this.#assertPlan(s);await this.#inventory(s);
  const fields=['cygnus.restore-verifier.inventory-confirmed.v1',s.id,s.captureTag,s.commitment,s.result,s.archiveKeys];await this.#journal(`v2-restore-verifier/${s.id}/inventory-confirmed.json`,JSON.stringify([...fields,await mac(this.env.VERIFIER_JOURNAL_KEY,fields)]));this.#write(s,{...s,phase:'inventory_confirmed'});
 });}
 async confirmSource(input:{id:string}):Promise<void>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='inventory_confirmed'||!s.result) return fail('source confirmation unavailable');
  const row=this.ctx.storage.sql.exec<{page:string}>('SELECT page FROM v2_observation_pages WHERE offset=0').toArray()[0];if(!row)fail('first page missing');
  let saved:unknown;try{saved=JSON.parse(row.page);}catch{return fail('first page invalid');}
  if(!Array.isArray(saved)||saved.length!==5||saved[0]!=='cygnus.restore-verifier.page.v1'||saved[1]!==s.id||saved[2]!==s.captureTag||await mac(this.env.VERIFIER_JOURNAL_KEY,saved.slice(0,4))!==saved[4])fail('first page invalid');
  const first=await this.env.SOURCE.observePage({id:s.id,offset:0,commitment:null});
  if(JSON.stringify(first)!==JSON.stringify(saved[3]))fail('source changed');
  const fields=['cygnus.restore-verifier.source-confirmed.v1',s.captureTag,s.commitment,s.result];const signature=await mac(this.env.VERIFIER_JOURNAL_KEY,fields);
  await this.#journal(`v2-restore-verifier/${s.id}/source-confirmed.json`,JSON.stringify([...fields,signature]));
  this.#write(s,{...s,phase:'source_confirmed'});
 });}
 async prepareDiagnostic(input:{id:string}):Promise<{prepared:true;restoreAuthorized:false}>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='source_confirmed'||!s.result||!s.commitment) return fail('diagnostic unavailable');
  await this.#guard(s);
  const inventory=['cygnus.restore-verifier.inventory-confirmed.v1',s.id,s.captureTag,s.commitment,s.result,s.archiveKeys];await this.#assertJournal(`v2-restore-verifier/${s.id}/inventory-confirmed.json`,JSON.stringify([...inventory,await mac(this.env.VERIFIER_JOURNAL_KEY,inventory)]));
  const confirmation=['cygnus.restore-verifier.source-confirmed.v1',s.captureTag,s.commitment,s.result];await this.#assertJournal(`v2-restore-verifier/${s.id}/source-confirmed.json`,JSON.stringify([...confirmation,await mac(this.env.VERIFIER_JOURNAL_KEY,confirmation)]));
  await this.#assertJournal(`v2-restore-verifier/${s.id}/candidate.json`,s.result);
  let candidate:unknown;try{candidate=JSON.parse(s.result);}catch{return fail('candidate invalid');}
  if(!Array.isArray(candidate)||candidate.length!==5||candidate[0]!=='cygnus.restore-verifier.candidate.v1'||candidate[1]!==s.captureTag||candidate[2]!==s.commitment||await mac(this.env.VERIFIER_JOURNAL_KEY,candidate.slice(0,4))!==candidate[4])fail('candidate differs');
  const result=candidate[3] as {revision:number;digest:string;anchorId:string;restoreAuthorized:false};const current=await this.env.DELTA_AUTHORITY.current();
  if(!result || result.restoreAuthorized!==false || JSON.stringify(current)!==JSON.stringify(result))fail('authority changed');
  const fields=['cygnus.restore-verifier.business-diagnostic.v1',s.capture,s.commitment,result];const path=`v2-restore-verifier/${s.id}/diagnostic.json`;
  const existing=await this.env.VERIFIER_JOURNAL.get(path);let diagnostic:string;
  if(existing){if(!Number.isSafeInteger(existing.size)||existing.size<1||existing.size>16384)fail('diagnostic invalid');diagnostic=await existing.text();let saved:unknown;try{saved=JSON.parse(diagnostic);}catch{return fail('diagnostic invalid');}if(!Array.isArray(saved)||saved.length!==5||JSON.stringify(saved)!==diagnostic||JSON.stringify(saved.slice(0,4))!==JSON.stringify(fields)||!await verifyDiagnostic(this.env.VERIFIER_PUBLIC_KEY,fields,saved[4]))fail('diagnostic differs');}
  else {const signature=await signDiagnostic(this.env.VERIFIER_SIGNING_KEY,fields);if(!await verifyDiagnostic(this.env.VERIFIER_PUBLIC_KEY,fields,signature))fail('signing key differs');diagnostic=JSON.stringify([...fields,signature]);}
  await this.#journal(path,diagnostic);this.#write(s,{...s,phase:'diagnostic_prepared',result:diagnostic});
  return {prepared:true,restoreAuthorized:false};
 });}
 async finish(input:{id:string}):Promise<{diagnostic:string;restoreAuthorized:false;activationAuthorized:false}>{return this.#run(async()=>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='diagnostic_prepared'||!s.result||!s.commitment) return fail('diagnostic unavailable');
  await this.#assertManifest(s);await this.#retainedInventory(s,true);await this.#assertJournal(`v2-restore-verifier/${s.id}/diagnostic.json`,s.result);
  let fields:unknown;try{fields=JSON.parse(s.result);}catch{return fail('diagnostic invalid');}
  if(!Array.isArray(fields)||fields.length!==5||fields[0]!=='cygnus.restore-verifier.business-diagnostic.v1'||JSON.stringify(fields[1])!==JSON.stringify(s.capture)||fields[2]!==s.commitment||!await verifyDiagnostic(this.env.VERIFIER_PUBLIC_KEY,fields.slice(0,4),fields[4]))fail('diagnostic differs');
  const current=await this.env.DELTA_AUTHORITY.current();if(JSON.stringify(current)!==JSON.stringify(fields[3]))fail('authority changed');
  await this.#guard(s);this.#write(s,{...s,phase:'compared'});return {diagnostic:s.result,restoreAuthorized:false,activationAuthorized:false};
 });}
 async diagnostic(input:{id:string}):Promise<string>{
  const s=this.#read();if(!input||!s||s.id!==input.id||s.phase!=='compared'||!s.result) return fail('diagnostic unavailable');
  await this.#assertManifest(s);await this.#retainedInventory(s,true);await this.#assertJournal(`v2-restore-verifier/${s.id}/diagnostic.json`,s.result);
  if(JSON.stringify(this.#read())!==JSON.stringify(s))fail('state changed');return s.result;
 }
 status(input:{id:string}):{phase:string;offset:number;restoreAuthorized:false;activationAuthorized:false}|null {const s=this.#read();return s && s.id===input?.id?{phase:s.phase,offset:s.offset,restoreAuthorized:false,activationAuthorized:false}:null;}
}
export class RestoreVerifierAdmin extends WorkerEntrypoint<Env>{
 #state(input:{id:string}){if(!input || !uuid(input.id))fail('request invalid');return this.env.VERIFIER.getByName(input.id);}
 begin(input:{id:string}){return this.#state(input).begin(input);}next(input:{id:string}){return this.#state(input).next(input);}auditNext(input:{id:string}){return this.#state(input).auditNext(input);}archiveBegin(input:{id:string}){return this.#state(input).archiveBegin(input);}archiveNext(input:{id:string}){return this.#state(input).archiveNext(input);}archiveInventory(input:{id:string}){return this.#state(input).archiveInventory(input);}confirmInventory(input:{id:string}){return this.#state(input).confirmInventory(input);}compare(input:{id:string}){return this.#state(input).compare(input);}confirmSource(input:{id:string}){return this.#state(input).confirmSource(input);}prepareDiagnostic(input:{id:string}){return this.#state(input).prepareDiagnostic(input);}finish(input:{id:string}){return this.#state(input).finish(input);}status(input:{id:string}){return this.#state(input).status(input);}
}
export class RestoreVerifierEvidence extends WorkerEntrypoint<Env>{
 #state(input:{id:string}){if(!input || !uuid(input.id))fail('request invalid');return this.env.VERIFIER.getByName(input.id);}
 diagnostic(input:{id:string}){return this.#state(input).diagnostic(input);}
}
export default {fetch(){return new Response('Not Found',{status:404});}};
