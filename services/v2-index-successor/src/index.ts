import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import type {SignedMigrationBundle} from '../../ledger-v2/src/migration-signer';
type Claim={id:string;objectId:string;operation:string;action:unknown;preCommitment:string;guardTag:string;anchor:string;receipt:string;bundle:SignedMigrationBundle;lease:{id:string;epoch:number;capability:string}};
interface Env {INDEX_APPLY_ENABLED:string;INDEX_OBSERVATION_KEY:string;LINK:{claim(x:{lease:Claim['lease'];bundle:SignedMigrationBundle;anchor:string;receipt:string;indexClaimId:string;indexGuardTag:string}):Promise<{claimed:true;activationAuthorized:false}>};SUCCESSOR:DurableObjectNamespace<IndexSuccessor>;ARCHIVE_EVIDENCE:{evidence(x:{id:string}):Promise<string>};POST_EVIDENCE:{evidence(x:{id:string}):Promise<string>};POST_PUBLIC_KEY:string;JOURNAL:R2Bucket;EXPECTED_SCHEDULER_OBJECT_ID:string;ARCHIVE_EVIDENCE_PUBLIC_KEY:string;SUCCESSOR_KEY:string;}
const encoder=new TextEncoder();
const uuid=(x:unknown):x is string=>typeof x==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x);
const tagged=(x:unknown):x is string=>typeof x==='string'&&/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x);
function fail():never{throw new Error('conflict: index successor unavailable');}
function b64(x:string):Uint8Array<ArrayBuffer>{if(typeof x!=='string'||x.length>2048||!/^[A-Za-z0-9+/]+={0,2}$/.test(x))fail();let raw:string;try{raw=atob(x);}catch{return fail();}if(btoa(raw)!==x)fail();return Uint8Array.from(raw,c=>c.charCodeAt(0));}
async function mac(secret:string,fields:unknown[]):Promise<string>{if(typeof secret!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(secret))fail();const raw=atob(secret);if(raw.length!==32||btoa(raw)!==secret)fail();const key=await crypto.subtle.importKey('raw',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(fields)))),x=>x.toString(16).padStart(2,'0')).join('');}
async function verifyMac(secret:string,fields:unknown[],signature:string):Promise<boolean>{
 if(typeof secret!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(secret)||!tagged(signature))return false;
 try{const raw=atob(secret);if(raw.length!==32||btoa(raw)!==secret)return false;const key=await crypto.subtle.importKey('raw',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['verify']);const bytes=Uint8Array.from(signature.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16));return await crypto.subtle.verify('HMAC',key,bytes,encoder.encode(JSON.stringify(fields)));}catch{return false;}
}
const p256Prefix=Uint8Array.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004'.match(/../g)!,x=>parseInt(x,16));
function publicBytes(value:string):Uint8Array<ArrayBuffer>{const raw=b64(value);if(raw.length!==91||!p256Prefix.every((byte,index)=>raw[index]===byte))fail();return raw;}
async function verify(publicKey:string,fields:unknown[],signature:unknown):Promise<boolean>{if(typeof signature!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(signature))return false;try{const key=await crypto.subtle.importKey('spki',publicBytes(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']),tag=Uint8Array.from(signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,tag,encoder.encode(JSON.stringify(fields)));}catch{return false;}}
/** Immutable single-successor reservation. Never authorizes mutation. */
export class IndexSuccessor extends DurableObject<Env>{
 #busy=false;
 async #exact(path:string,body:string):Promise<void>{const read=async()=>{const obj=await this.env.JOURNAL.get(path);if(!obj)return false;if(!Number.isSafeInteger(obj.size)||obj.size!==encoder.encode(body).length||obj.size>32768||await obj.text()!==body)fail();return true;};if(await read())return;try{await this.env.JOURNAL.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* resolve only an exact retained result */}if(!await read())fail();}
 async status(input:{id:string}):Promise<{state:'absent'|'pending'|'selected'|'orphaned';quiescenceProven:false;applyAuthorized:false;activationAuthorized:false}>{
  if(this.#busy)fail();this.#busy=true;try{const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(!input||!uuid(input.id)||typeof object!=='string'||!/^[0-9a-f]{64}$/.test(object))fail();const genesis=await mac(this.env.SUCCESSOR_KEY,['cygnus.index-successor.genesis.v1',object,this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY]),root=`v2-index-successor/${object}/`;
   const read=async(path:string)=>{const obj=await this.env.JOURNAL.get(path);if(!obj)return null;if(!Number.isSafeInteger(obj.size)||obj.size<1||obj.size>32768)fail();const body=await obj.text();if(encoder.encode(body).length!==obj.size)fail();let fields:unknown;try{fields=JSON.parse(body);}catch{return fail();}if(!Array.isArray(fields)||JSON.stringify(fields)!==body||await mac(this.env.SUCCESSOR_KEY,fields.slice(0,-1))!==fields.at(-1))fail();return fields;};
   const op=await read(`${root}operation-${input.id}.json`);if(!op)return {state:'absent',quiescenceProven:false,applyAuthorized:false,activationAuthorized:false};
   if(op.length!==6||op[0]!=='cygnus.index-successor.operation.v1'||op[1]!==object||op[2]!==input.id||op[3]!==genesis||typeof op[4]!=='string'||!/^[0-9a-f]{64}$/.test(op[4]))fail();
   const selected=await read(`${root}successor-${genesis.slice('hmac-sha256:v2:'.length)}.json`);if(!selected)return {state:'pending',quiescenceProven:false,applyAuthorized:false,activationAuthorized:false};
   if(selected.length!==18||selected[0]!=='cygnus.index-successor.prepared.v1'||selected[1]!==object||selected[2]!==genesis||!uuid(selected[3])||typeof selected[4]!=='string'||!/^[0-9a-f]{64}$/.test(selected[4])||selected[15]!==false||selected[16]!==false)fail();
   if(selected[3]===input.id){if(selected[4]!==op[4])fail();return {state:'selected',quiescenceProven:false,applyAuthorized:false,activationAuthorized:false};}
   return {state:'orphaned',quiescenceProven:false,applyAuthorized:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
 /** The only claim path is bound to the target Scheduler, never to an operator. */
 async claim(source:Claim):Promise<{claimed:true;activationAuthorized:false}>{
  let input:Claim;try{input=structuredClone(source);}catch{return fail();}
  if(this.env.INDEX_APPLY_ENABLED!=='true'||this.env.INDEX_OBSERVATION_KEY===this.env.SUCCESSOR_KEY||!input||!uuid(input.id)||input.objectId!==this.env.EXPECTED_SCHEDULER_OBJECT_ID||!tagged(input.preCommitment)||!tagged(input.guardTag)||typeof input.anchor!=='string'||typeof input.receipt!=='string'||!input.bundle||!input.lease)fail();
  if(!await verifyMac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',input.objectId,input.id,input.operation,input.action,input.preCommitment],input.guardTag))fail();
  const status=await this.status({id:input.id});if(status.state!=='selected')fail();if(this.#busy)fail();this.#busy=true;
  try{
   const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID,genesis=await mac(this.env.SUCCESSOR_KEY,['cygnus.index-successor.genesis.v1',object,this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY]);
   const item=await this.env.JOURNAL.get(`v2-index-successor/${object}/successor-${genesis.slice('hmac-sha256:v2:'.length)}.json`);
   if(!item||!Number.isSafeInteger(item.size)||item.size<1||item.size>32768)fail();const body=await item.text();if(encoder.encode(body).length!==item.size)fail();let selected:unknown;try{selected=JSON.parse(body);}catch{return fail();}
   if(!Array.isArray(selected)||selected.length!==18||JSON.stringify(selected)!==body||selected[0]!=='cygnus.index-successor.prepared.v1'||selected[1]!==object||selected[2]!==genesis||selected[3]!==input.id||selected[6]!==input.operation||JSON.stringify(selected[7])!==JSON.stringify(input.action)||selected[8]!==input.preCommitment||selected[15]!==false||selected[16]!==false||await mac(this.env.SUCCESSOR_KEY,selected.slice(0,-1))!==selected.at(-1))fail();
   const anchor=JSON.parse(input.anchor),receipt=JSON.parse(input.receipt);
   if(!Array.isArray(anchor)||!Array.isArray(receipt)||anchor[1]!==selected[9]||anchor[9]!==selected[10]||receipt[8]!==selected[11])fail();
   const claim=await this.env.LINK.claim({lease:input.lease,bundle:input.bundle,anchor:input.anchor,receipt:input.receipt,indexClaimId:input.id,indexGuardTag:input.guardTag});
   if(!claim||claim.claimed!==true||claim.activationAuthorized!==false)fail();return claim;
  }finally{this.#busy=false;}
 }
 /** Record signed observed poststate without authorizing the next successor. */
 async recordPoststate(input:{id:string}):Promise<{poststateRecorded:true;currentSourceVerified:false;quiescenceProven:false;applyAuthorized:false;activationAuthorized:false}>{
  if(!input||!uuid(input.id)||!this.env.POST_PUBLIC_KEY||this.env.POST_PUBLIC_KEY===this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY)fail();
  // Do not hold the DO busy across this call: post evidence itself checks this
  // service's read-only status and may reenter this object.
  const body=await this.env.POST_EVIDENCE.evidence(input);if(typeof body!=='string'||encoder.encode(body).length>16384)fail();let proof:unknown;try{proof=JSON.parse(body);}catch{return fail();}
  if(!Array.isArray(proof)||proof.length!==13||JSON.stringify(proof)!==body||proof[0]!=='cygnus.index-poststate.evidence.v1'||proof[1]!==this.env.EXPECTED_SCHEDULER_OBJECT_ID||proof[2]!==input.id||typeof proof[3]!=='string'||!/^[0-9a-f]{64}$/.test(proof[3])||!tagged(proof[4])||!tagged(proof[5])||!tagged(proof[6])||proof[7]!==true||proof[8]!==false||proof[9]!==false||proof[10]!==false||proof[11]!==false||!await verify(this.env.POST_PUBLIC_KEY,proof.slice(0,-1),proof.at(-1)))fail();
  const status=await this.status(input);if(status.state!=='selected'||status.quiescenceProven!==false)fail();if(this.#busy)fail();this.#busy=true;
  try{const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID,genesis=await mac(this.env.SUCCESSOR_KEY,['cygnus.index-successor.genesis.v1',object,this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY]),root=`v2-index-successor/${object}/`,item=await this.env.JOURNAL.get(`${root}successor-${genesis.slice('hmac-sha256:v2:'.length)}.json`);if(!item||item.size<1||item.size>32768)fail();const selected=await item.text();if(encoder.encode(selected).length!==item.size)fail();let r:unknown;try{r=JSON.parse(selected);}catch{return fail();}if(!Array.isArray(r)||r.length!==18||r[1]!==object||r[3]!==input.id||r[5]!==proof[4]||await mac(this.env.SUCCESSOR_KEY,r.slice(0,-1))!==r.at(-1))fail();const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(selected))),x=>x.toString(16).padStart(2,'0')).join('');if(hash!==proof[3])fail();
   const fields=['cygnus.index-successor.poststate.v1',object,input.id,hash,body],record=JSON.stringify([...fields,await mac(this.env.SUCCESSOR_KEY,fields)]);await this.#exact(`${root}post-${input.id}.json`,record);
   return {poststateRecorded:true,currentSourceVerified:false,quiescenceProven:false,applyAuthorized:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
 async reserve(input:{id:string}):Promise<{receipt:string;poststateVerified:false;applyAuthorized:false;activationAuthorized:false}>{
  if(this.#busy)fail();this.#busy=true;
  try{const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(!input||!uuid(input.id)||typeof object!=='string'||!/^[0-9a-f]{64}$/.test(object))fail();
   const body=await this.env.ARCHIVE_EVIDENCE.evidence(input);if(typeof body!=='string'||encoder.encode(body).length>16384)fail();let evidence:unknown;try{evidence=JSON.parse(body);}catch{return fail();}
   if(!Array.isArray(evidence)||evidence.length!==16||JSON.stringify(evidence)!==body||evidence[0]!=='cygnus.index-archive.evidence.v1'||evidence[1]!==object||evidence[2]!==input.id||!tagged(evidence[3])||!['history-begin','history-next','lookup-begin','lookup-next'].includes(evidence[4])||!evidence[5]||typeof evidence[5]!=='object'||Array.isArray(evidence[5])||!tagged(evidence[6])||typeof evidence[7]!=='string'||!Number.isSafeInteger(evidence[8])||evidence[8]<1||!tagged(evidence[9])||!tagged(evidence[10])||!tagged(evidence[11])||typeof evidence[12]!=='boolean'||evidence[13]!==true||evidence[14]!==false||!await verify(this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY,evidence.slice(0,-1),evidence[15]))fail();
   const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(body))),x=>x.toString(16).padStart(2,'0')).join('');
   const genesis=await mac(this.env.SUCCESSOR_KEY,['cygnus.index-successor.genesis.v1',object,this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY]);const root=`v2-index-successor/${object}/`;
   // Reserving the operation first prevents the same operation racing with a
   // different predecessor once a poststate protocol is added.
   const operation=['cygnus.index-successor.operation.v1',object,input.id,genesis,fingerprint],operationBody=JSON.stringify([...operation,await mac(this.env.SUCCESSOR_KEY,operation)]);await this.#exact(`${root}operation-${input.id}.json`,operationBody);
   const successor=['cygnus.index-successor.prepared.v1',object,genesis,input.id,fingerprint,evidence[3],evidence[4],evidence[5],evidence[6],evidence[7],evidence[8],evidence[9],evidence[10],evidence[11],evidence[12],false,false];const receipt=JSON.stringify([...successor,await mac(this.env.SUCCESSOR_KEY,successor)]);
   // Exactly one candidate may follow genesis; later successors remain closed
   // until a separately verified poststate and old-writer fence are available.
   await this.#exact(`${root}successor-${genesis.slice('hmac-sha256:v2:'.length)}.json`,receipt);
   await this.#exact(`${root}operation-${input.id}.json`,operationBody);
   return {receipt,poststateVerified:false,applyAuthorized:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
}
export class IndexSuccessorClaim extends WorkerEntrypoint<Env>{claim(x:Claim){return this.env.SUCCESSOR.getByName('successor').claim(x);}}
export class IndexSuccessorAdmin extends WorkerEntrypoint<Env>{#state(){return this.env.SUCCESSOR.getByName('successor');}reserve(x:{id:string}){return this.#state().reserve(x);}status(x:{id:string}){return this.#state().status(x);}recordPoststate(x:{id:string}){return this.#state().recordPoststate(x);}}
export default {fetch(){return new Response('Not Found',{status:404});}};
