import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import type { Issuance } from '../../v2-issuer/src/index';

type Admission={id:string;kind:'issuer-v2-dispatch';epoch:number;capability:string};
type GateProof={gate:{jobId:string;generation:number;epoch:number};signature:string};
type Request={issuance:Issuance;admission:Admission;gateProof:GateProof};
interface Env {
  PERMIT_ENABLED:string; PERMIT_KEY:string; PERMIT_NAMESPACE:string; PERMIT_JOURNAL:R2Bucket;
  ISSUER_PROOF:{assertEpoch(input:Admission):Promise<void>};
  GATE_PROOF:{assert(input:Request):Promise<void>};
  CLAIM_PROOF:{assertIssuerClaim(input:{admission:Admission;jobId:string;path:string;version:number;accountId:string;serviceTokenId:string}):Promise<void>};
  SCHEDULER_PROOF:{assertIssuance(input:{admission:Admission;issuance:Issuance}):Promise<void>};
  PREPARATIONS:DurableObjectNamespace<IssuerPreparation>;
  PERMIT:{claim(input:Request):Promise<void>;prepare(input:Request):Promise<void>};
}
const encoder=new TextEncoder();
function fail():never {throw new Error('conflict: issuer permit unavailable');}
const uuid=(x:unknown):x is string=>typeof x==='string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x);
function exact(x:unknown,keys:string):boolean{return !!x && typeof x==='object' && !Array.isArray(x) && Object.keys(x).sort().join(',')===keys;}
function validate(x:Request):void {
  if(!exact(x,'admission,gateProof,issuance') || !exact(x.issuance,'accountId,jobId,path,previousExpiresAt,probeUrl,refreshSeconds,serviceTokenId,version') ||
     !exact(x.admission,'capability,epoch,id,kind') || !exact(x.gateProof,'gate,signature') || !exact(x.gateProof.gate,'epoch,generation,jobId'))fail();
  const i=x.issuance,a=x.admission,g=x.gateProof.gate;
  if(!uuid(i.jobId) || typeof i.path!=='string' || !i.path || i.path.length>512 || !Number.isSafeInteger(i.version) || i.version<1 ||
     typeof i.accountId!=='string' || !/^[0-9a-f]{32}$/i.test(i.accountId) || typeof i.serviceTokenId!=='string' || !uuid(i.serviceTokenId.toLowerCase()) ||
     typeof i.probeUrl!=='string' || i.probeUrl.length>2048 || !Number.isSafeInteger(i.previousExpiresAt) || !Number.isFinite(new Date(i.previousExpiresAt).getTime()) ||
     !Number.isSafeInteger(i.refreshSeconds) || i.refreshSeconds<1 || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${i.jobId}` ||
     !Number.isSafeInteger(a.epoch) || a.epoch<1 || typeof a.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(a.capability) ||
     g.jobId!==i.jobId || !Number.isSafeInteger(g.epoch) || g.epoch<1 || !Number.isSafeInteger(g.generation) || g.generation<1 ||
     typeof x.gateProof.signature!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x.gateProof.signature))fail();
  try {const url=new URL(i.probeUrl);if(url.protocol!=='https:' || url.username || url.password || url.port)fail();}catch{return fail();}
}

/** Private proof service. It neither issues credentials nor releases admissions. */
export class IssuerPrePostPermit extends WorkerEntrypoint<Env> {
  fetch():Response{return new Response(null,{status:404});}
  async #mac(fields:unknown[]):Promise<string>{
    const raw=this.env.PERMIT_KEY;
    if(!/^[A-Za-z0-9+/]{43}=$/.test(raw))fail();
    let bytes:Uint8Array<ArrayBuffer>;try{bytes=Uint8Array.from(atob(raw),c=>c.charCodeAt(0));}catch{return fail();}
    if(bytes.length!==32 || btoa(String.fromCharCode(...bytes))!==raw)fail();
    const key=await crypto.subtle.importKey('raw',bytes,{name:'HMAC',hash:'SHA-256'},false,['sign']);
    return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(fields)))),b=>b.toString(16).padStart(2,'0')).join('');
  }
  async #capture(source:Request):Promise<{request:Request;root:string;body:string}> {
    if(this.env.PERMIT_ENABLED!=='true' || !/^sha256:[0-9a-f]{64}$/.test(this.env.PERMIT_NAMESPACE))fail();
    let request:Request,serialized:string;try{request=structuredClone(source);serialized=JSON.stringify(request);}catch{return fail();}
    if(!serialized || encoder.encode(serialized).length>32768)fail();validate(request);
    const op=await this.#mac(['cygnus.issuer-permit.operation.v1',this.env.PERMIT_NAMESPACE,request.issuance.jobId]);
    const commitment=await this.#mac(['cygnus.issuer-permit.request.v1',this.env.PERMIT_NAMESPACE,request]);
    return {request,root:`v2-issuer-permit/${this.env.PERMIT_NAMESPACE}/${op}/`,body:JSON.stringify(['cygnus.issuer-permit.v1',this.env.PERMIT_NAMESPACE,op,commitment])};
  }
  async #exact(key:string,body:string):Promise<boolean>{const obj=await this.env.PERMIT_JOURNAL.get(key);return !!obj && obj.size===encoder.encode(body).length && await obj.text()===body;}
  async #create(key:string,body:string):Promise<void>{
    try{await this.env.PERMIT_JOURNAL.put(key,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* This is an observation journal, never a one-shot dispatch permit. */}
    if(!await this.#exact(key,body))fail();
  }
  /** First independently journal the exact authenticated ledger claim. */
  async claim(source:Request):Promise<void>{
    const {request,root,body}=await this.#capture(source),i=request.issuance;
    await this.env.GATE_PROOF.assert(request);
    await this.env.CLAIM_PROOF.assertIssuerClaim({admission:request.admission,jobId:i.jobId,path:i.path,version:i.version,accountId:i.accountId,serviceTokenId:i.serviceTokenId});
    await this.env.ISSUER_PROOF.assertEpoch(request.admission);
    await this.#create(root+'claim.json',body);
    await this.env.ISSUER_PROOF.assertEpoch(request.admission);
  }
  /** Next bind the Scheduler/Vault proof to the very same claim and admission. */
  async prepare(source:Request):Promise<void>{
    const {request,root,body}=await this.#capture(source);
    if(!await this.#exact(root+'claim.json',body))fail();
    await this.env.GATE_PROOF.assert(request);
    await this.env.SCHEDULER_PROOF.assertIssuance({admission:request.admission,issuance:request.issuance});
    await this.env.ISSUER_PROOF.assertEpoch(request.admission);
    if(!await this.#exact(root+'claim.json',body))fail();
    await this.#create(root+'permit.json',body);
    await this.env.ISSUER_PROOF.assertEpoch(request.admission);
  }
  /** An exact retained permit is necessary but never sufficient for provider POST. */
  async assertPrepared(source:Request):Promise<void>{
    const {request,root,body}=await this.#capture(source);
    await this.env.ISSUER_PROOF.assertEpoch(request.admission);
    if(!await this.#exact(root+'claim.json',body) || !await this.#exact(root+'permit.json',body))fail();
    await this.env.ISSUER_PROOF.assertEpoch(request.admission);
  }
}

type Preparation={request:Request;phase:'initialized'|'claiming'|'claimed'|'preparing'|'prepared'};
/** Authenticate the gate and admission, then persist the exact issuance before claim checks.
 * Retries repeat observations only; no method here can call the provider. */
export class IssuerPreparation extends DurableObject<Env> {
  #busy=false;
  async begin(input:Request):Promise<{initialized:true}> {
    if(this.#busy || this.env.PERMIT_ENABLED!=='true')fail();this.#busy=true;
    try {
      let request:Request,bytes:string;try{request=structuredClone(input);bytes=JSON.stringify(request);}catch{return fail();}
      if(!bytes || encoder.encode(bytes).length>32768)fail();validate(request);
      await this.env.ISSUER_PROOF.assertEpoch(request.admission);
      await this.env.GATE_PROOF.assert(request);
      const prior=await this.ctx.storage.get<Preparation>('preparation');
      if(prior){if(JSON.stringify(prior.request)!==bytes)fail();return {initialized:true};}
      await this.ctx.storage.put('preparation',{request,phase:'initialized'} satisfies Preparation);
      await this.env.ISSUER_PROOF.assertEpoch(request.admission);
      return {initialized:true};
    } finally {this.#busy=false;}
  }
  async #step(kind:'claim'|'prepare'):Promise<{observed:true}> {
    if(this.#busy || this.env.PERMIT_ENABLED!=='true')fail();this.#busy=true;
    try {
      const saved=await this.ctx.storage.get<Preparation>('preparation');
      const from=kind==='claim'?['initialized','claiming','claimed']:['claimed','preparing','prepared'];
      if(!saved || !from.includes(saved.phase))fail();
      const before=JSON.stringify(saved.request), pending=kind==='claim'?'claiming':'preparing',done=kind==='claim'?'claimed':'prepared';
      if(saved.phase!==done){saved.phase=pending;await this.ctx.storage.put('preparation',saved);}
      // These calls are observation-only. Lost acknowledgements may rerun the
      // proofs; they never grant a second provider or bridge dispatch.
      await this.env.PERMIT[kind](saved.request);
      const current=await this.ctx.storage.get<Preparation>('preparation');
      if(!current || JSON.stringify(current.request)!==before || ![pending,done].includes(current.phase))fail();
      if(current.phase!==done){current.phase=done;await this.ctx.storage.put('preparation',current);}
      return {observed:true};
    } finally {this.#busy=false;}
  }
  claim(){return this.#step('claim');}
  prepare(){return this.#step('prepare');}
}
/** Only a private orchestration binding can initiate or resume observations. */
export class IssuerPreparationV2 extends WorkerEntrypoint<Env> {
  #owner(jobId:string){if(!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(jobId))fail();return this.env.PREPARATIONS.getByName(jobId);}
  begin(input:Request){return this.#owner(input?.issuance?.jobId).begin(input);}
  claim(input:{jobId:string}){return this.#owner(input?.jobId).claim();}
  prepare(input:{jobId:string}){return this.#owner(input?.jobId).prepare();}
}
export default {fetch():Response{return new Response(null,{status:404});}};
