import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

type Guard={id:string;objectId:string;operation:string;action:Record<string,unknown>;preCommitment:string;tag:string;revision:number;authorityDigest:string;anchorId:string;activationAuthorized:false};
type Head={revision:number;digest:string;anchorId:string;restoreAuthorized:false};
interface Env {
 WITNESS:DurableObjectNamespace<IndexWitness>;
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
 async #exact(path:string,body:string,create:boolean):Promise<void>{
  const read=async()=>{const object=await this.env.JOURNAL.get(path);if(!object)return false;if(object.size!==enc.encode(body).length||object.size>32768||await object.text()!==body)fail();return true;};
  if(await read())return;if(!create)fail();try{await this.env.JOURNAL.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* reconcile only identical evidence */}if(!await read())fail();
 }
 async lock():Promise<{id:string;objectId:string;operation:string;locked:true;activationAuthorized:false}> {
  if(this.#busy)fail();this.#busy=true;
  try{
   const expected=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(typeof expected!=='string'||!/^[0-9a-f]{64}$/.test(expected))fail();
   const first=await this.env.SOURCE.guard(),head=await this.env.HISTORY.current();validate(first,head,expected);
   if(this.env.INDEX_OBSERVATION_KEY===this.env.WITNESS_KEY || await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',expected,first.id,first.operation,first.action,first.preCommitment])!==first.tag)fail();
   const fields=['cygnus.index-witness.target-lock.v1',expected,first.id,first.operation,first.action,first.preCommitment,head];const signature=await mac(this.env.WITNESS_KEY,fields),body=JSON.stringify([...fields,signature]),path=`v2-index-witness/${expected}/lock.json`;
   await this.#exact(path,body,true);
   // Provisional only: confirmation is a separate, bounded request.
   return {id:first.id,objectId:expected,operation:first.operation,locked:true,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
 async confirm():Promise<{id:string;confirmed:true;currentSourceVerified:false;prestateVerified:false;activationAuthorized:false}>{
  if(this.#busy)fail();this.#busy=true;
  try{
   const expected=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(typeof expected!=='string'||!/^[0-9a-f]{64}$/.test(expected))fail();
   const guard=await this.env.SOURCE.guard(),head=await this.env.HISTORY.current();validate(guard,head,expected);
   if(this.env.INDEX_OBSERVATION_KEY===this.env.WITNESS_KEY || await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',expected,guard.id,guard.operation,guard.action,guard.preCommitment])!==guard.tag)fail();
   const fields=['cygnus.index-witness.target-lock.v1',expected,guard.id,guard.operation,guard.action,guard.preCommitment,head],body=JSON.stringify([...fields,await mac(this.env.WITNESS_KEY,fields)]);
   await this.#exact(`v2-index-witness/${expected}/lock.json`,body,false);
   const confirmed=['cygnus.index-witness.confirmed.v1',expected,guard.id,await mac(this.env.WITNESS_KEY,fields)];
   await this.#exact(`v2-index-witness/${expected}/confirmed.json`,JSON.stringify([...confirmed,await mac(this.env.WITNESS_KEY,confirmed)]),true);
   return {id:guard.id,confirmed:true,currentSourceVerified:false,prestateVerified:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
 async page(input:{id:string;offset:number;commitment:string|null}):Promise<{next:number|null;commitment:string;activationAuthorized:false}>{
  if(this.#busy)fail();this.#busy=true;
  try{
   const expected=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(!input||!uuid(input.id)||typeof expected!=='string'||!/^[0-9a-f]{64}$/.test(expected)||!Number.isSafeInteger(input.offset)||input.offset<0||input.offset%8192!==0||(input.offset===0?input.commitment!==null:!tag(input.commitment)))fail();
   const path=`v2-index-witness/${expected}/lock.json`,lock=await this.env.JOURNAL.get(path);if(!lock||lock.size<1||lock.size>8192)fail();
   const body=await lock.text();if(enc.encode(body).length!==lock.size)fail();let fields:unknown;try{fields=JSON.parse(body);}catch{return fail();}
   if(!Array.isArray(fields)||fields.length!==8||JSON.stringify(fields)!==body||fields[0]!=='cygnus.index-witness.target-lock.v1'||fields[1]!==expected||fields[2]!==input.id||await mac(this.env.WITNESS_KEY,fields.slice(0,7))!==fields[7])fail();
   const confirmed=['cygnus.index-witness.confirmed.v1',expected,input.id,fields[7]];await this.#exact(`v2-index-witness/${expected}/confirmed.json`,JSON.stringify([...confirmed,await mac(this.env.WITNESS_KEY,confirmed)]),false);
   const observed=await this.env.SOURCE.page(input);
   if(!observed||Object.keys(observed).sort().join(',')!=='activationAuthorized,commitment,data,id,next,objectId,offset,operation,total'||observed.id!==input.id||observed.objectId!==expected||observed.operation!==fields[3]||observed.offset!==input.offset||observed.activationAuthorized!==false||!tag(observed.commitment)||!Number.isSafeInteger(observed.total)||observed.total<1||observed.total>2*1024*1024||(input.commitment!==null&&observed.commitment!==input.commitment))fail();
   let raw:string;try{raw=atob(observed.data);}catch{return fail();}const end=Math.min(input.offset+8192,observed.total);if(input.offset>=observed.total||btoa(raw)!==observed.data||raw.length!==end-input.offset||observed.next!==(end<observed.total?end:null))fail();
   const header=['cygnus.index-witness.observation.v1',expected,input.id,fields[7],observed.commitment,observed.total],headerBody=JSON.stringify([...header,await mac(this.env.WITNESS_KEY,header)]);
   await this.#exact(`v2-index-witness/${expected}/observation.json`,headerBody,input.offset===0);
   const page=['cygnus.index-witness.page.v1',expected,input.id,fields[7],observed],pageBody=JSON.stringify([...page,await mac(this.env.WITNESS_KEY,page)]);
   await this.#exact(`v2-index-witness/${expected}/page-${String(input.offset).padStart(8,'0')}.json`,pageBody,true);
   await this.#exact(path,body,false);
   return {next:observed.next,commitment:observed.commitment,activationAuthorized:false};
  }finally{this.#busy=false;}
 }

}
/** A private read-and-lock capability; no release or mutation method. */
export class IndexWitnessAdmin extends WorkerEntrypoint<Env>{
 #state(){return this.env.WITNESS.getByName('index-witness');}
 lock(){return this.#state().lock();}
 confirm(){return this.#state().confirm();}
 page(input:{id:string;offset:number;commitment:string|null}){return this.#state().page(input);}
}
export default {fetch(){return new Response('Not Found',{status:404});}};
