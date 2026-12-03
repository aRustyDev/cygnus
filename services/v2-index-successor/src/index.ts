import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import type {SignedMigrationBundle} from '../../ledger-v2/src/migration-signer';
type Claim={id:string;objectId:string;operation:string;action:unknown;preCommitment:string;guardTag:string;anchor:string;receipt:string;bundle:SignedMigrationBundle;lease:{id:string;epoch:number;capability:string};priorIndexClaimId?:string;priorIndexPostDigest?:string};
interface Env {INDEX_MULTI_STEP_ENABLED:string;CAPTURE:{capture(x:{id:string}):Promise<{body:string;commitment:string;currentSourceVerified:false;activationAuthorized:false}>};INDEX_APPLY_ENABLED:string;INDEX_COMPLETION_ENABLED:string;INDEX_OBSERVATION_KEY:string;LINK:{claim(x:{lease:Claim['lease'];bundle:SignedMigrationBundle;anchor:string;receipt:string;indexClaimId:string;indexGuardTag:string;priorIndexClaimId?:string;priorIndexPostDigest?:string}):Promise<{claimed:true;activationAuthorized:false}>;complete(x:{lease:Claim['lease'];bundle:SignedMigrationBundle;anchor:string;receipt:string;indexClaimId:string;indexGuardTag:string;postProof:string}):Promise<{completed:true;postDigest:string;activationAuthorized:false}>};SUCCESSOR:DurableObjectNamespace<IndexSuccessor>;ARCHIVE_EVIDENCE:{evidence(x:{id:string}):Promise<string>};POST_EVIDENCE:{evidence(x:{id:string}):Promise<string>};POST_PUBLIC_KEY:string;JOURNAL:R2Bucket;EXPECTED_SCHEDULER_OBJECT_ID:string;ARCHIVE_EVIDENCE_PUBLIC_KEY:string;SUCCESSOR_KEY:string;}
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
 async #record(path:string):Promise<{body:string;fields:unknown[]}|null>{const item=await this.env.JOURNAL.get(path);if(!item)return null;if(!Number.isSafeInteger(item.size)||item.size<1||item.size>32768)fail();const body=await item.text();if(encoder.encode(body).length!==item.size)fail();let fields:unknown;try{fields=JSON.parse(body);}catch{return fail();}if(!Array.isArray(fields)||JSON.stringify(fields)!==body||!tagged(fields.at(-1))||!await verifyMac(this.env.SUCCESSOR_KEY,fields.slice(0,-1),fields.at(-1)))fail();return {body,fields};}
 async #selected(id:string):Promise<{state:'absent'|'pending'|'selected'|'orphaned';operation?:unknown[];receipt?:string;selected?:unknown[]}>{
  const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(!uuid(id)||typeof object!=='string'||!/^[0-9a-f]{64}$/.test(object))fail();const root=`v2-index-successor/${object}/`,op=await this.#record(`${root}operation-${id}.json`);if(!op)return {state:'absent'};
  const a=op.fields;if(a.length!==6||a[0]!=='cygnus.index-successor.operation.v1'||a[1]!==object||a[2]!==id||!tagged(a[3])||typeof a[4]!=='string'||!/^[0-9a-f]{64}$/.test(a[4]))fail();
  const slot=await this.#record(`${root}successor-${(a[3] as string).slice('hmac-sha256:v2:'.length)}.json`);if(!slot)return {state:'pending',operation:a};const v=slot.fields;
  if(v.length!==18||v[0]!=='cygnus.index-successor.prepared.v1'||v[1]!==object||v[2]!==a[3]||!uuid(v[3])||typeof v[4]!=='string'||!/^[0-9a-f]{64}$/.test(v[4])||v[15]!==false||v[16]!==false)fail();
  if(v[3]!==id)return {state:'orphaned',operation:a};if(v[4]!==a[4])fail();return {state:'selected',operation:a,receipt:slot.body,selected:v};
 }
 async status(input:{id:string}):Promise<{state:'absent'|'pending'|'selected'|'orphaned';quiescenceProven:false;applyAuthorized:false;activationAuthorized:false}>{
  if(this.#busy)fail();this.#busy=true;try{const result=await this.#selected(input?.id);return {state:result.state,quiescenceProven:false,applyAuthorized:false,activationAuthorized:false};}finally{this.#busy=false;}
 }
 /** The only claim path is bound to the target Scheduler, never to an operator. */
 async claim(source:Claim):Promise<{claimed:true;activationAuthorized:false}>{
  let input:Claim;try{input=structuredClone(source);}catch{return fail();}
  if(this.env.INDEX_APPLY_ENABLED!=='true'||this.env.INDEX_OBSERVATION_KEY===this.env.SUCCESSOR_KEY||!input||!uuid(input.id)||input.objectId!==this.env.EXPECTED_SCHEDULER_OBJECT_ID||!tagged(input.preCommitment)||!tagged(input.guardTag)||typeof input.anchor!=='string'||typeof input.receipt!=='string'||!input.bundle||!input.lease)fail();
  if(!await verifyMac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',input.objectId,input.id,input.operation,input.action,input.preCommitment],input.guardTag))fail();
  const status=await this.status({id:input.id});if(status.state!=='selected')fail();if(this.#busy)fail();this.#busy=true;
  try{
   const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID,chosen=await this.#selected(input.id),selected=chosen.selected;
   if(chosen.state!=='selected'||!selected||selected[6]!==input.operation||JSON.stringify(selected[7])!==JSON.stringify(input.action)||selected[8]!==input.preCommitment)fail();
   const anchor=JSON.parse(input.anchor),receipt=JSON.parse(input.receipt);
   if(!Array.isArray(anchor)||!Array.isArray(receipt)||anchor[1]!==selected[9]||anchor[9]!==selected[10]||receipt[8]!==selected[11])fail();
   const claim=await this.env.LINK.claim({lease:input.lease,bundle:input.bundle,anchor:input.anchor,receipt:input.receipt,indexClaimId:input.id,indexGuardTag:input.guardTag,...(input.priorIndexClaimId===undefined?{}:{priorIndexClaimId:input.priorIndexClaimId,priorIndexPostDigest:input.priorIndexPostDigest})});
   if(!claim||claim.claimed!==true||claim.activationAuthorized!==false)fail();return claim;
  }finally{this.#busy=false;}
 }
 /** Complete the held claim only with its independently signed, retained poststate. */
 async complete(source:Claim):Promise<{completed:true;postDigest:string;postProof:string;activationAuthorized:false}>{
  let input:Claim;try{input=structuredClone(source);}catch{return fail();}
  if(this.env.INDEX_COMPLETION_ENABLED!=='true'||this.env.INDEX_OBSERVATION_KEY===this.env.SUCCESSOR_KEY||!input||!uuid(input.id)||input.objectId!==this.env.EXPECTED_SCHEDULER_OBJECT_ID||!tagged(input.preCommitment)||!tagged(input.guardTag)||typeof input.anchor!=='string'||typeof input.receipt!=='string'||!input.bundle||!input.lease)fail();
  if(!await verifyMac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',input.objectId,input.id,input.operation,input.action,input.preCommitment],input.guardTag))fail();
  const status=await this.status({id:input.id});if(status.state!=='selected')fail();if(this.#busy)fail();this.#busy=true;
  try{
   const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID,root=`v2-index-successor/${object}/`,chosen=await this.#selected(input.id),r=chosen.selected;
   if(chosen.state!=='selected'||!r||!chosen.receipt||r[6]!==input.operation||JSON.stringify(r[7])!==JSON.stringify(input.action)||r[8]!==input.preCommitment)fail();
   const read=async(path:string)=>{const found=await this.#record(path);if(!found)fail();return {body:found.body,r:found.fields};};
   const post=await read(`${root}post-${input.id}.json`),p=post.r,hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(chosen.receipt))),x=>x.toString(16).padStart(2,'0')).join('');
   if(p.length!==6||p[0]!=='cygnus.index-successor.poststate.v1'||p[1]!==object||p[2]!==input.id||p[3]!==hash||typeof p[4]!=='string')fail();
   let proof:unknown;try{proof=JSON.parse(p[4]);}catch{return fail();}
   if(!Array.isArray(proof)||proof.length!==13||JSON.stringify(proof)!==p[4]||proof[0]!=='cygnus.index-poststate.evidence.v1'||proof[1]!==object||proof[2]!==input.id||proof[3]!==hash||proof[4]!==r[5]||!tagged(proof[5])||!tagged(proof[6])||proof[7]!==true||proof[8]!==false||proof[9]!==false||proof[10]!==false||proof[11]!==false||!await verify(this.env.POST_PUBLIC_KEY,proof.slice(0,-1),proof[12]))fail();
   const result=await this.env.LINK.complete({lease:input.lease,bundle:input.bundle,anchor:input.anchor,receipt:input.receipt,indexClaimId:input.id,indexGuardTag:input.guardTag,postProof:p[4]});
   if(!result||result.completed!==true||!tagged(result.postDigest)||result.activationAuthorized!==false)fail();return {...result,postProof:p[4]};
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
  try{const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID,root=`v2-index-successor/${object}/`,chosen=await this.#selected(input.id),r=chosen.selected;
   if(chosen.state!=='selected'||!r||!chosen.receipt||r[5]!==proof[4])fail();const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(chosen.receipt))),x=>x.toString(16).padStart(2,'0')).join('');if(hash!==proof[3])fail();
   const fields=['cygnus.index-successor.poststate.v1',object,input.id,hash,body],record=JSON.stringify([...fields,await mac(this.env.SUCCESSOR_KEY,fields)]);await this.#exact(`${root}post-${input.id}.json`,record);
   return {poststateRecorded:true,currentSourceVerified:false,quiescenceProven:false,applyAuthorized:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }
 async reserve(source:{id:string;predecessor?:{id:string;postDigest:string};lease?:Claim['lease'];bundle?:SignedMigrationBundle}):Promise<{receipt:string;poststateVerified:false;applyAuthorized:false;activationAuthorized:false}>{
  let input:typeof source;try{input=structuredClone(source);}catch{return fail();}
  if(this.#busy)fail();this.#busy=true;
  try{const object=this.env.EXPECTED_SCHEDULER_OBJECT_ID;if(!input||!uuid(input.id)||typeof object!=='string'||!/^[0-9a-f]{64}$/.test(object))fail();
   const body=await this.env.ARCHIVE_EVIDENCE.evidence({id:input.id});if(typeof body!=='string'||encoder.encode(body).length>16384)fail();let evidence:unknown;try{evidence=JSON.parse(body);}catch{return fail();}
   if(!Array.isArray(evidence)||evidence.length!==16||JSON.stringify(evidence)!==body||evidence[0]!=='cygnus.index-archive.evidence.v1'||evidence[1]!==object||evidence[2]!==input.id||!tagged(evidence[3])||!['history-begin','history-next','lookup-begin','lookup-next'].includes(evidence[4])||!evidence[5]||typeof evidence[5]!=='object'||Array.isArray(evidence[5])||!tagged(evidence[6])||typeof evidence[7]!=='string'||!Number.isSafeInteger(evidence[8])||evidence[8]<1||!tagged(evidence[9])||!tagged(evidence[10])||!tagged(evidence[11])||typeof evidence[12]!=='boolean'||evidence[13]!==true||evidence[14]!==false||!await verify(this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY,evidence.slice(0,-1),evidence[15]))fail();
   const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(body))),x=>x.toString(16).padStart(2,'0')).join(''),root=`v2-index-successor/${object}/`;
   const existing=await this.#selected(input.id);if(existing.state==='orphaned')fail();
   let predecessor:string;
   if(existing.operation){if(existing.operation[4]!==fingerprint)fail();predecessor=existing.operation[3] as string;}
   else if(this.env.INDEX_MULTI_STEP_ENABLED==='true'){
    if(this.env.INDEX_OBSERVATION_KEY===this.env.SUCCESSOR_KEY)fail();const capture=await this.env.CAPTURE.capture({id:input.id});
    if(!capture||capture.currentSourceVerified!==false||capture.activationAuthorized!==false||capture.commitment!==evidence[3]||typeof capture.body!=='string'||encoder.encode(capture.body).length>2*1024*1024||!await verifyMac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-observation.commitment.v1',capture.body],capture.commitment))fail();
    let view:unknown;try{view=JSON.parse(capture.body);}catch{return fail();}if(!Array.isArray(view)||view.length!==8||JSON.stringify(view)!==capture.body||view[1]!==object||view[2]!==input.id||!view[3]||view[3].historyGuard?.preCommitment!==evidence[6]||view[3].historyGuard?.id!==input.id||view[3].historyGuard?.operation!==evidence[4]||JSON.stringify(view[3].historyGuard?.action)!==JSON.stringify(evidence[5]))fail();
    const prior=view[3].indexPredecessor;
    if(prior===undefined){if(input.predecessor!==undefined)fail();predecessor=await mac(this.env.SUCCESSOR_KEY,['cygnus.index-successor.genesis.v1',object,this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY]);}
    else{
      if(!prior||!uuid(prior.id)||!tagged(prior.postDigest)||Object.keys(prior).sort().join(',')!=='id,postDigest'||JSON.stringify(prior)!==JSON.stringify(input.predecessor)||prior.id===input.id||!input.lease||!input.bundle)fail();
      const previous=await this.#selected(prior.id);if(previous.state!=='selected'||!previous.selected||!previous.receipt)fail();const post=await this.#record(`${root}post-${prior.id}.json`);
      const previousHash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(previous.receipt))),x=>x.toString(16).padStart(2,'0')).join('');
      if(!post||post.fields.length!==6||post.fields[0]!=='cygnus.index-successor.poststate.v1'||post.fields[1]!==object||post.fields[2]!==prior.id||post.fields[3]!==previousHash||typeof post.fields[4]!=='string')fail();
      const oldGuardTag=await mac(this.env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-guard.v2',object,prior.id,previous.selected[6],previous.selected[7],previous.selected[8]]);
      const completed=await this.env.LINK.complete({lease:input.lease,bundle:input.bundle,anchor:view[3].anchor,receipt:view[3].receipt,indexClaimId:prior.id,indexGuardTag:oldGuardTag,postProof:post.fields[4]});
      if(!completed||completed.completed!==true||completed.activationAuthorized!==false||completed.postDigest!==prior.postDigest)fail();
      predecessor=await mac(this.env.SUCCESSOR_KEY,['cygnus.index-successor.next.v1',object,previous.receipt,post.fields[4],prior.postDigest]);
    }
   }else {if(input.predecessor!==undefined)fail();predecessor=await mac(this.env.SUCCESSOR_KEY,['cygnus.index-successor.genesis.v1',object,this.env.ARCHIVE_EVIDENCE_PUBLIC_KEY]);}
   const operation=['cygnus.index-successor.operation.v1',object,input.id,predecessor,fingerprint],operationBody=JSON.stringify([...operation,await mac(this.env.SUCCESSOR_KEY,operation)]);await this.#exact(`${root}operation-${input.id}.json`,operationBody);
   const successor=['cygnus.index-successor.prepared.v1',object,predecessor,input.id,fingerprint,evidence[3],evidence[4],evidence[5],evidence[6],evidence[7],evidence[8],evidence[9],evidence[10],evidence[11],evidence[12],false,false];const receipt=JSON.stringify([...successor,await mac(this.env.SUCCESSOR_KEY,successor)]);
   await this.#exact(`${root}successor-${predecessor.slice('hmac-sha256:v2:'.length)}.json`,receipt);await this.#exact(`${root}operation-${input.id}.json`,operationBody);
   return {receipt,poststateVerified:false,applyAuthorized:false,activationAuthorized:false};
  }finally{this.#busy=false;}
 }

}
export class IndexSuccessorClaim extends WorkerEntrypoint<Env>{claim(x:Claim){return this.env.SUCCESSOR.getByName('successor').claim(x);}complete(x:Claim){return this.env.SUCCESSOR.getByName('successor').complete(x);}}
export class IndexSuccessorAdmin extends WorkerEntrypoint<Env>{#state(){return this.env.SUCCESSOR.getByName('successor');}reserve(x:{id:string;predecessor?:{id:string;postDigest:string};lease?:Claim['lease'];bundle?:SignedMigrationBundle}){return this.#state().reserve(x);}status(x:{id:string}){return this.#state().status(x);}recordPoststate(x:{id:string}){return this.#state().recordPoststate(x);}}
export default {fetch(){return new Response('Not Found',{status:404});}};
