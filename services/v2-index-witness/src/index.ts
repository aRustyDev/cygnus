import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

type Guard={id:string;objectId:string;operation:string;action:Record<string,unknown>;preCommitment:string;tag:string;revision:number;authorityDigest:string;anchorId:string;activationAuthorized:false};
type Head={revision:number;digest:string;anchorId:string;restoreAuthorized:false};
interface Env {
 INDEX_MULTI_STEP_ENABLED:string; WITNESS:DurableObjectNamespace<IndexWitness>;
 SOURCE:{guard():Promise<Guard>;page(input:{id:string;offset:number;commitment:string|null}):Promise<{id:string;objectId:string;operation:string;commitment:string;total:number;offset:number;next:number|null;data:string;activationAuthorized:false}>}; HISTORY:{current():Promise<Head>}; JOURNAL:R2Bucket;
 EXPECTED_SCHEDULER_OBJECT_ID:string; WITNESS_KEY:string;INDEX_OBSERVATION_KEY:string;
}
const uuid=(x:unknown):x is string=>typeof x==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x);
const tag=(x:unknown):x is string=>typeof x==='string'&&/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x);
const enc=new TextEncoder();
function fail():never{throw new Error('conflict: independent index witness unavailable');}
async function mac(secret:string,fields:unknown[]):Promise<string>{
 if(typeof secret!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(secret))return fail();const raw=atob(secret);if(raw.length!==32||btoa(raw)!==secret)return fail();
 const key=await crypto.subtle.importKey('raw',Uint8Array.from(raw,x=>x.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),x=>x.toString(16).padStart(2,'0')).join('');
}
function validate(g:Guard,h:Head,expected:string):void{
 if(!g||Object.keys(g).sort().join(',')!=='action,activationAuthorized,anchorId,authorityDigest,id,objectId,operation,preCommitment,revision,tag'||!uuid(g.id)||g.objectId!==expected||!['history-begin','history-next','lookup-begin','lookup-next'].includes(g.operation)||!g.action||typeof g.action!=='object'||Array.isArray(g.action)||!tag(g.preCommitment)||!tag(g.tag)||!Number.isSafeInteger(g.revision)||g.revision<1||!tag(g.authorityDigest)||typeof g.anchorId!=='string'||g.activationAuthorized!==false||!h||Object.keys(h).sort().join(',')!=='anchorId,digest,restoreAuthorized,revision'||!Number.isSafeInteger(h.revision)||h.revision<1||!tag(h.digest)||typeof h.anchorId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(h.anchorId)||h.restoreAuthorized!==false||h.revision!==g.revision||h.digest!==g.authorityDigest||h.anchorId!==g.anchorId)fail();
}
/** Permanent target lock. No method applies an index mutation or clears a guard. */
export class IndexWitness extends DurableObject<Env>{
 #busy=false;
 #prefix(objectId:string,id:string):string{return this.env.INDEX_MULTI_STEP_ENABLED==='true'?`v2-index-witness-v2/${objectId}/${id}/`:`v2-index-witness/${objectId}/`;}
 async #exact(path:string,body:string,create:boolean):Promise<void>{
  const read=async()=>{const object=await this.env.JOURNAL.get(path);if(!object)return false;if(object.size!==enc.encode(body).length||object.size>32768||await object.text()!==body)fail();return true;};
  if(await read())return;if(!create)fail();try{await this.env.JOURNAL.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* reconcile only identical evidence */}if(!await read())fail();
 }
 async lock(input?:{id:string}):Promise<{id:string;objectId:string;operation:string;locked:true;activationAuthorized:false}> {
  if(this.#busy)fail();this.#busy=true;
  try{
   const expected=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(typeof expected!=='string'||!/^[0-9a-f]{64}$/.test(expected))fail();
   const first=await this.env.SOURCE.guard(),head=await this.env.HISTORY.current();validate(first,head,expected);if(this.env.INDEX_MULTI_STEP_ENABLED==='true'&&(!input||input.id!==first.id))fail();
   if(this.env.INDEX_OBSERVATION_KEY===this.env.WITNESS_KEY || await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',expected,first.id,first.operation,first.action,first.preCommitment])!==first.tag)fail();
   const fields=['cygnus.index-witness.target-lock.v1',expected,first.id,first.operation,first.action,first.preCommitment,head];const signature=await mac(this.env.WITNESS_KEY,fields),body=JSON.stringify([...fields,signature]),path=`${this.#prefix(expected,first.id)}lock.json`;
   await this.#exact(path,body,true);
   // Provisional only: confirmation is a separate, bounded request.
   return {id:first.id,objectId:expected,operation:first.operation,locked:true,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
 async confirm(input?:{id:string}):Promise<{id:string;confirmed:true;currentSourceVerified:false;prestateVerified:false;activationAuthorized:false}>{
  if(this.#busy)fail();this.#busy=true;
  try{
   const expected=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(typeof expected!=='string'||!/^[0-9a-f]{64}$/.test(expected))fail();
   const guard=await this.env.SOURCE.guard(),head=await this.env.HISTORY.current();validate(guard,head,expected);if(this.env.INDEX_MULTI_STEP_ENABLED==='true'&&(!input||input.id!==guard.id))fail();
   if(this.env.INDEX_OBSERVATION_KEY===this.env.WITNESS_KEY || await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',expected,guard.id,guard.operation,guard.action,guard.preCommitment])!==guard.tag)fail();
   const fields=['cygnus.index-witness.target-lock.v1',expected,guard.id,guard.operation,guard.action,guard.preCommitment,head],body=JSON.stringify([...fields,await mac(this.env.WITNESS_KEY,fields)]);
   await this.#exact(`${this.#prefix(expected,guard.id)}lock.json`,body,false);
   const confirmed=['cygnus.index-witness.confirmed.v1',expected,guard.id,await mac(this.env.WITNESS_KEY,fields)];
   await this.#exact(`${this.#prefix(expected,guard.id)}confirmed.json`,JSON.stringify([...confirmed,await mac(this.env.WITNESS_KEY,confirmed)]),true);
   return {id:guard.id,confirmed:true,currentSourceVerified:false,prestateVerified:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
 async page(input:{id:string;offset:number;commitment:string|null}):Promise<{next:number|null;commitment:string;activationAuthorized:false}>{
  if(this.#busy)fail();this.#busy=true;
  try{
   const expected=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(!input||!uuid(input.id)||typeof expected!=='string'||!/^[0-9a-f]{64}$/.test(expected)||!Number.isSafeInteger(input.offset)||input.offset<0||input.offset%8192!==0||(input.offset===0?input.commitment!==null:!tag(input.commitment)))fail();
   const path=`${this.#prefix(expected,input.id)}lock.json`,lock=await this.env.JOURNAL.get(path);if(!lock||lock.size<1||lock.size>8192)fail();
   const body=await lock.text();if(enc.encode(body).length!==lock.size)fail();let fields:unknown;try{fields=JSON.parse(body);}catch{return fail();}
   if(!Array.isArray(fields)||fields.length!==8||JSON.stringify(fields)!==body||fields[0]!=='cygnus.index-witness.target-lock.v1'||fields[1]!==expected||fields[2]!==input.id||await mac(this.env.WITNESS_KEY,fields.slice(0,7))!==fields[7])fail();
   const confirmed=['cygnus.index-witness.confirmed.v1',expected,input.id,fields[7]];await this.#exact(`${this.#prefix(expected,input.id)}confirmed.json`,JSON.stringify([...confirmed,await mac(this.env.WITNESS_KEY,confirmed)]),false);
   const observed=await this.env.SOURCE.page(input);
   if(!observed||Object.keys(observed).sort().join(',')!=='activationAuthorized,commitment,data,id,next,objectId,offset,operation,total'||observed.id!==input.id||observed.objectId!==expected||observed.operation!==fields[3]||observed.offset!==input.offset||observed.activationAuthorized!==false||!tag(observed.commitment)||!Number.isSafeInteger(observed.total)||observed.total<1||observed.total>2*1024*1024||(input.commitment!==null&&observed.commitment!==input.commitment))fail();
   let raw:string;try{raw=atob(observed.data);}catch{return fail();}const end=Math.min(input.offset+8192,observed.total);if(input.offset>=observed.total||btoa(raw)!==observed.data||raw.length!==end-input.offset||observed.next!==(end<observed.total?end:null))fail();
   const header=['cygnus.index-witness.observation.v1',expected,input.id,fields[7],observed.commitment,observed.total],headerBody=JSON.stringify([...header,await mac(this.env.WITNESS_KEY,header)]);
   await this.#exact(`${this.#prefix(expected,input.id)}observation.json`,headerBody,input.offset===0);
   const page=['cygnus.index-witness.page.v1',expected,input.id,fields[7],observed],pageBody=JSON.stringify([...page,await mac(this.env.WITNESS_KEY,page)]);
   await this.#exact(`${this.#prefix(expected,input.id)}page-${String(input.offset).padStart(8,'0')}.json`,pageBody,true);
   await this.#exact(path,body,false);
   return {next:observed.next,commitment:observed.commitment,activationAuthorized:false};
  }finally{this.#busy=false;}
 }

 // Audit progresses one immutable page per request. The SQLite copy is a cache;
 // every row is reauthenticated before comparison, and external journals fence rollback.
 #auditDb() {
  const sql=this.ctx.storage.sql;
  const defs:Record<string,string>={index_audit_state:'CREATE TABLE index_audit_state (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)',index_audit_pages:'CREATE TABLE index_audit_pages (offset INTEGER PRIMARY KEY, page TEXT NOT NULL)'};
  const objects=sql.exec<{name:string;type:string;sql:string|null}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").toArray();
  if(objects.some(row=>(row.name==='__cf_kv'||row.name==='_cf_METADATA')&&row.type!=='table'))fail();
  const rows=objects.filter(row=>row.name!=='__cf_kv' && row.name!=='_cf_METADATA');
  if(rows.length===0)this.ctx.storage.transactionSync(()=>{for(const ddl of Object.values(defs))sql.exec(ddl);});
  else if(rows.length!==2||rows.some(row=>row.type!=='table'||!Object.hasOwn(defs,row.name)||row.sql!==defs[row.name]))fail();
  return sql;
 }
 async #readJournal(path:string,max=32768):Promise<string>{const obj=await this.env.JOURNAL.get(path);if(!obj||!Number.isSafeInteger(obj.size)||obj.size<1||obj.size>max)fail();const body=await obj.text();if(enc.encode(body).length!==obj.size)fail();return body;}
 async #context(id:string) {
  const expected=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(!uuid(id)||typeof expected!=='string'||!/^[0-9a-f]{64}$/.test(expected)||this.env.INDEX_OBSERVATION_KEY===this.env.WITNESS_KEY)fail();
  const prefix=this.#prefix(expected,id),body=await this.#readJournal(`${prefix}lock.json`,8192);let lock:unknown;try{lock=JSON.parse(body);}catch{return fail();}
  if(!Array.isArray(lock)||lock.length!==8||JSON.stringify(lock)!==body||lock[0]!=='cygnus.index-witness.target-lock.v1'||lock[1]!==expected||lock[2]!==id||!tag(lock[5])||await mac(this.env.WITNESS_KEY,lock.slice(0,7))!==lock[7])fail();
  const confirmed=['cygnus.index-witness.confirmed.v1',expected,id,lock[7]];await this.#exact(`${prefix}confirmed.json`,JSON.stringify([...confirmed,await mac(this.env.WITNESS_KEY,confirmed)]),false);
  const headerBody=await this.#readJournal(`${prefix}observation.json`);let header:unknown;try{header=JSON.parse(headerBody);}catch{return fail();}
  if(!Array.isArray(header)||header.length!==7||JSON.stringify(header)!==headerBody||header[0]!=='cygnus.index-witness.observation.v1'||header[1]!==expected||header[2]!==id||header[3]!==lock[7]||!tag(header[4])||!Number.isSafeInteger(header[5])||header[5]<1||header[5]>2*1024*1024||await mac(this.env.WITNESS_KEY,header.slice(0,6))!==header[6])fail();
  return {expected,prefix,lock,body,header,headerBody};
 }
 async #pageRecord(c:{expected:string;prefix:string;lock:unknown[];body:string;header:unknown[];headerBody:string},offset:number,body:string) {
  let fields:unknown;try{fields=JSON.parse(body);}catch{return fail();}
  if(!Array.isArray(fields)||fields.length!==6||JSON.stringify(fields)!==body||fields[0]!=='cygnus.index-witness.page.v1'||fields[1]!==c.expected||fields[2]!==c.lock[2]||fields[3]!==c.lock[7]||await mac(this.env.WITNESS_KEY,fields.slice(0,5))!==fields[5])fail();
  const p=fields[4];const total=c.header[5] as number;
  if(!p||Object.keys(p).sort().join(',')!=='activationAuthorized,commitment,data,id,next,objectId,offset,operation,total'||p.id!==c.lock[2]||p.objectId!==c.expected||p.operation!==c.lock[3]||p.offset!==offset||p.commitment!==c.header[4]||p.total!==total||p.activationAuthorized!==false)fail();
  let raw:string;try{raw=atob(p.data);}catch{return fail();}const end=Math.min(offset+8192,total);if(offset>=total||btoa(raw)!==p.data||raw.length!==end-offset||p.next!==(end<total?end:null))fail();return raw;
 }
 async #inventory(c:{prefix:string;header:unknown[]}) {
  const total=c.header[5] as number,required=new Set([`${c.prefix}lock.json`,`${c.prefix}confirmed.json`,`${c.prefix}observation.json`]);
  for(let offset=0;offset<total;offset+=8192){required.add(`${c.prefix}page-${String(offset).padStart(8,'0')}.json`);required.add(`${c.prefix}audit-${String(offset).padStart(8,'0')}.json`);}
  const allowed=new Set([...required,`${c.prefix}comparison.json`]),inventory=await this.env.JOURNAL.list({prefix:c.prefix,limit:1000});
  if(!inventory||inventory.truncated!==false||!Array.isArray(inventory.objects)||new Set(inventory.objects.map(x=>x.key)).size!==inventory.objects.length||inventory.objects.some(x=>!allowed.has(x.key))||[...required].some(key=>!inventory.objects.some(x=>x.key===key)))fail();
 }
 async auditNext(input:{id:string}):Promise<{offset:number;complete:boolean;activationAuthorized:false}> {
  if(this.#busy)fail();this.#busy=true;
  try{
   const c=await this.#context(input?.id),sql=this.#auditDb(),row=sql.exec<{state:string}>('SELECT state FROM index_audit_state WHERE id=1').toArray()[0];
   let state:{id:string;header:string;offset:number;head:string}|null=null;if(row){try{state=JSON.parse(row.state);}catch{return fail();}if(!state||Object.keys(state).sort().join(',')!=='head,header,id,offset'||state.id!==input.id||state.header!==c.headerBody||!Number.isSafeInteger(state.offset)||state.offset<0||state.offset>c.header[5]||!tag(state.head))fail();}
   const initial=await mac(this.env.WITNESS_KEY,['cygnus.index-witness.audit-start.v1',c.expected,input.id,c.lock[7],c.header[6]]);const offset=state?.offset??0,prior=state?.head??initial,total=c.header[5] as number;
   if(offset>=total||offset%8192!==0)fail();
   const page=await this.#readJournal(`${c.prefix}page-${String(offset).padStart(8,'0')}.json`);await this.#pageRecord(c,offset,page);
   const fields=['cygnus.index-witness.audit-page.v1',c.expected,input.id,c.lock[7],c.header[6],offset,prior,page];const nextHead=await mac(this.env.WITNESS_KEY,fields);const record=JSON.stringify([...fields,nextHead]);
   await this.#exact(`${c.prefix}audit-${String(offset).padStart(8,'0')}.json`,record,true);
   const end=Math.min(offset+8192,total),next={id:input.id,header:c.headerBody,offset:end,head:nextHead};
   this.ctx.storage.transactionSync(()=>{const current=sql.exec<{state:string}>('SELECT state FROM index_audit_state WHERE id=1').toArray()[0]?.state??null;if(current!==(row?.state??null))fail();sql.exec('INSERT INTO index_audit_pages VALUES (?,?)',offset,page);sql.exec('INSERT OR REPLACE INTO index_audit_state VALUES (1,?)',JSON.stringify(next));});
   return {offset:end,complete:end===total,activationAuthorized:false};
  }finally{this.#busy=false;}
 }

 async auditStatus(input:{id:string}):Promise<{offset:number;complete:boolean;activationAuthorized:false}> {
  const c=await this.#context(input?.id),sql=this.#auditDb(),row=sql.exec<{state:string}>('SELECT state FROM index_audit_state WHERE id=1').toArray()[0];if(!row)return {offset:0,complete:false,activationAuthorized:false};
  let state:{id:string;header:string;offset:number;head:string};try{state=JSON.parse(row.state);}catch{return fail();}
  if(!state||state.id!==input.id||state.header!==c.headerBody||!Number.isSafeInteger(state.offset)||state.offset<0||state.offset>(c.header[5] as number)||!tag(state.head))fail();
  return {offset:state.offset,complete:state.offset===c.header[5],activationAuthorized:false};
 }

 async compare(input:{id:string}):Promise<{capturedProjectionMatchesGuard:true;currentSourceVerified:false;activationAuthorized:false}> {
  if(this.#busy)fail();this.#busy=true;
  try {
   const c=await this.#context(input?.id),sql=this.#auditDb(),record=sql.exec<{state:string}>('SELECT state FROM index_audit_state WHERE id=1').toArray()[0];if(!record)fail();let state:{id:string;header:string;offset:number;head:string};try{state=JSON.parse(record.state);}catch{return fail();}
   const total=c.header[5] as number;if(!state||state.id!==input.id||state.header!==c.headerBody||state.offset!==total||!tag(state.head))fail();
   const rows=sql.exec<{offset:number;page:string}>('SELECT offset,page FROM index_audit_pages ORDER BY offset').toArray();if(rows.length!==Math.ceil(total/8192))fail();
   let head=await mac(this.env.WITNESS_KEY,['cygnus.index-witness.audit-start.v1',c.expected,input.id,c.lock[7],c.header[6]]);const data=new Uint8Array(total);let end=0,lastRecord='';
   for(let i=0;i<rows.length;i++){const row=rows[i];if(row.offset!==i*8192)fail();const raw=await this.#pageRecord(c,row.offset,row.page);data.set(Uint8Array.from(raw,x=>x.charCodeAt(0)),end);end+=raw.length;const fields=['cygnus.index-witness.audit-page.v1',c.expected,input.id,c.lock[7],c.header[6],row.offset,head,row.page];head=await mac(this.env.WITNESS_KEY,fields);lastRecord=JSON.stringify([...fields,head]);}
   if(end!==total||head!==state.head)fail();await this.#exact(`${c.prefix}audit-${String(rows[rows.length-1].offset).padStart(8,'0')}.json`,lastRecord,false);
   await this.#inventory(c);
   let body:string;try{body=new TextDecoder('utf-8',{fatal:true}).decode(data);}catch{return fail();}
   if(await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-observation.commitment.v1',body])!==c.header[4])fail();let observed:unknown;try{observed=JSON.parse(body);}catch{return fail();}
   if(!Array.isArray(observed)||observed.length!==8||JSON.stringify(observed)!==body||observed[0]!=='cygnus.scheduler.index-observation.v1'||observed[1]!==c.expected||observed[2]!==input.id||!observed[3]||typeof observed[3]!=='object'||Array.isArray(observed[3]))fail();
   const guarded=observed[3] as Record<string,unknown>,g=guarded.historyGuard as Record<string,unknown>;if(!g||Object.keys(g).join(',')!=='version,id,operation,action,preProjection,preCommitment,tag'||g.version!=='cygnus.scheduler.index-guard.v2'||g.id!==input.id||g.operation!==c.lock[3]||JSON.stringify(g.action)!==JSON.stringify(c.lock[4])||g.preCommitment!==c.lock[5]||typeof g.preProjection!=='string'||await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.pre-state.v2',g.preProjection])!==g.preCommitment||await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',c.expected,input.id,g.operation,g.action,g.preCommitment])!==g.tag)fail();
   const unguarded={...guarded};delete unguarded.historyGuard;const pre=JSON.stringify([observed[0],observed[1],observed[2],unguarded,...observed.slice(4)]);if(pre!==g.preProjection)fail();
   const guard=await this.env.SOURCE.guard(),high=await this.env.HISTORY.current();validate(guard,high,c.expected);
   if(guard.id!==input.id||guard.operation!==g.operation||JSON.stringify(guard.action)!==JSON.stringify(g.action)||guard.preCommitment!==g.preCommitment||guard.tag!==g.tag||JSON.stringify(high)!==JSON.stringify(c.lock[6]))fail();
   const fields=['cygnus.index-witness.prestate-comparison.v1',c.expected,input.id,c.lock[7],c.header[4],state.head,high];await this.#exact(`${c.prefix}comparison.json`,JSON.stringify([...fields,await mac(this.env.WITNESS_KEY,fields)]),true);
   return {capturedProjectionMatchesGuard:true,currentSourceVerified:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }


 async finish(input:{id:string}):Promise<{capturedProjectionMatchesGuard:true;currentSourceVerified:false;activationAuthorized:false}> {
  if(this.#busy)fail();this.#busy=true;
  try{
   const c=await this.#context(input?.id),body=await this.#readJournal(`${c.prefix}comparison.json`);let receipt:unknown;try{receipt=JSON.parse(body);}catch{return fail();}
   if(!Array.isArray(receipt)||receipt.length!==8||JSON.stringify(receipt)!==body||receipt[0]!=='cygnus.index-witness.prestate-comparison.v1'||receipt[1]!==c.expected||receipt[2]!==input.id||receipt[3]!==c.lock[7]||receipt[4]!==c.header[4]||!tag(receipt[5])||JSON.stringify(receipt[6])!==JSON.stringify(c.lock[6])||await mac(this.env.WITNESS_KEY,receipt.slice(0,7))!==receipt[7])fail();
   const guard=await this.env.SOURCE.guard(),head=await this.env.HISTORY.current();validate(guard,head,c.expected);
   if(guard.id!==input.id||guard.operation!==c.lock[3]||JSON.stringify(guard.action)!==JSON.stringify(c.lock[4])||guard.preCommitment!==c.lock[5]||JSON.stringify(head)!==JSON.stringify(c.lock[6])||await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',c.expected,guard.id,guard.operation,guard.action,guard.preCommitment])!==guard.tag)fail();
   await this.#exact(`${c.prefix}comparison.json`,body,false);await this.#inventory(c);
   return {capturedProjectionMatchesGuard:true,currentSourceVerified:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }


 /** Retained capture bytes, with no claim that they represent the current Scheduler. */
 async capture(input:{id:string}):Promise<{body:string;commitment:string;currentSourceVerified:false;activationAuthorized:false}> {
  await this.finish(input);if(this.#busy)fail();this.#busy=true;
  try{const c=await this.#context(input?.id),sql=this.#auditDb(),total=c.header[5] as number,rows=sql.exec<{offset:number;page:string}>('SELECT offset,page FROM index_audit_pages ORDER BY offset').toArray();
   if(rows.length!==Math.ceil(total/8192))fail();const bytes=new Uint8Array(total);let cursor=0;
   for(let i=0;i<rows.length;i++){if(rows[i].offset!==i*8192)fail();const raw=await this.#pageRecord(c,rows[i].offset,rows[i].page);bytes.set(Uint8Array.from(raw,x=>x.charCodeAt(0)),cursor);cursor+=raw.length;}
   let body:string;try{body=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{return fail();}
   if(cursor!==total||await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-observation.commitment.v1',body])!==c.header[4])fail();
   return {body,commitment:c.header[4] as string,currentSourceVerified:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }

}
/** A private read-and-lock capability; no release or mutation method. */
export class IndexWitnessAdmin extends WorkerEntrypoint<Env>{
 #state(id?:string){if(this.env.INDEX_MULTI_STEP_ENABLED==='true'&&!uuid(id))fail();return this.env.WITNESS.getByName(this.env.INDEX_MULTI_STEP_ENABLED==='true'?id!:'index-witness');}
 lock(input?:{id:string}){return this.#state(input?.id).lock(input);}
 confirm(input?:{id:string}){return this.#state(input?.id).confirm(input);}
 page(input:{id:string;offset:number;commitment:string|null}){return this.#state(input.id).page(input);}
 auditNext(input:{id:string}){return this.#state(input.id).auditNext(input);}
 auditStatus(input:{id:string}){return this.#state(input.id).auditStatus(input);}
 compare(input:{id:string}){return this.#state(input.id).compare(input);}
 finish(input:{id:string}){return this.#state(input.id).finish(input);}
}
export default {fetch(){return new Response('Not Found',{status:404});}};

/** Narrow capture access for the separately scoped archive verifier. */
export class IndexWitnessEvidence extends WorkerEntrypoint<Env>{
 #state(id:string){if(this.env.INDEX_MULTI_STEP_ENABLED==='true'&&!uuid(id))fail();return this.env.WITNESS.getByName(this.env.INDEX_MULTI_STEP_ENABLED==='true'?id:'index-witness');}
 capture(input:{id:string}){return this.#state(input.id).capture(input);}
}
