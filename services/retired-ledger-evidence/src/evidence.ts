import {planRetiredLedgerProjection} from '../../ledger-v2/src/reconcile-source';
import type {RetiredLedgerInput,RetiredLedgerObservation} from '../../ledger-v2/src/ledger';

type Capture={retained:true;provisional:true;sourceNamespace:string;retirementId:string;commitment:string;unresolvedAdmissions:Array<{id:string;epoch:number;kind:string}>;currentSourceVerified:false;quiescenceVerified:false;externalWriterFenceVerified:false;credentialFenceVerified:false;importAuthorized:false;restoreAuthorized:false;activationAuthorized:false};
type Observation={bookmark:string;epoch:number;maintenance:true;outstanding:number;snapshot:string;retirementArchive:string};
type Context={matched:true;controlId:string;sourceNamespace:string;controlNamespace:string;retirementId:string;captureCommitment:string;currentSourceVerified:false;quiescenceVerified:false;importAuthorized:false;restoreAuthorized:false;activationAuthorized:false;capture:Capture;observation:Observation};
type Bucket={get(key:string):Promise<{size:number;text():Promise<string>}|null>;put(key:string,body:string,options:{onlyIf:Headers}):Promise<unknown>};
type Config={controlId:string;sourceNamespace:string;controlNamespace:string;targetNamespace:string;encryptionKey:string;commitmentKey:string};
type StageInput=RetiredLedgerInput & {vaultSnapshot:string;operationsArchive:string;targetNamespace:string};
const enc=new TextEncoder(),tag=/^hmac-sha256:v2:[0-9a-f]{64}$/,ns=/^sha256:[0-9a-f]{64}$/,uuid=/^[0-9a-f-]{36}$/i;
function fail():never{throw Error('retired Ledger evidence unavailable')}
function bytes(value:string):Uint8Array<ArrayBuffer>{try{if(!/^[A-Za-z0-9+/]{43}=$/.test(value)||atob(value).length!==32||btoa(atob(value))!==value)fail();return Uint8Array.from(atob(value),x=>x.charCodeAt(0));}catch{return fail()}}
function hex(data:Uint8Array):string{return Array.from(data,x=>x.toString(16).padStart(2,'0')).join('')}
function unhex(value:string):Uint8Array<ArrayBuffer>{if(typeof value!=='string'||value.length%2!==0||!/^[0-9a-f]+$/.test(value))fail();return Uint8Array.from(value.match(/../g)!,x=>parseInt(x,16))}
function same(a:unknown,b:unknown):boolean{return JSON.stringify(a)===JSON.stringify(b)}

/** Retained provisional evidence. It authenticates its own storage, not the operator-supplied Vault or archive source. */
export class RetiredLedgerEvidence {
 constructor(private journal:Bucket,private deps:{context:{context(input:RetiredLedgerInput):Promise<Context>}},private config:Config){
  if(!config||typeof config.controlId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(config.controlId)||![config.sourceNamespace,config.controlNamespace,config.targetNamespace].every(x=>ns.test(x))||new Set([config.sourceNamespace,config.controlNamespace,config.targetNamespace]).size!==3||config.encryptionKey===config.commitmentKey)fail();
  bytes(config.encryptionKey);bytes(config.commitmentKey);
 }
 private path(id:string){return `v2-retired-ledger-evidence/${this.config.targetNamespace}/${id}.json`}
 private async hmac(data:string){const k=await crypto.subtle.importKey('raw',bytes(this.config.commitmentKey),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+hex(new Uint8Array(await crypto.subtle.sign('HMAC',k,enc.encode(data))))}
 private async bound(input:RetiredLedgerInput,target:string){
  if(!input||!uuid.test(input.retirementId)||target!==this.config.targetNamespace)fail();
  const before=structuredClone(await this.deps.context.context(input)),item={capture:before?.capture,observation:before?.observation};
  const c=item.capture,o=item.observation;
  if(!before||before.matched!==true||before.controlId!==this.config.controlId||before.sourceNamespace!==this.config.sourceNamespace||before.controlNamespace!==this.config.controlNamespace||before.retirementId!==input.retirementId||!tag.test(before.captureCommitment)||before.currentSourceVerified!==false||before.quiescenceVerified!==false||before.importAuthorized!==false||before.restoreAuthorized!==false||before.activationAuthorized!==false||!c||c.retained!==true||c.provisional!==true||c.sourceNamespace!==before.sourceNamespace||c.retirementId!==input.retirementId||c.commitment!==before.captureCommitment||!Array.isArray(c.unresolvedAdmissions)||c.currentSourceVerified!==false||c.quiescenceVerified!==false||c.externalWriterFenceVerified!==false||c.credentialFenceVerified!==false||c.importAuthorized!==false||c.restoreAuthorized!==false||c.activationAuthorized!==false||!o||o.maintenance!==true||o.outstanding!==c.unresolvedAdmissions.length||typeof o.snapshot!=='string'||typeof o.retirementArchive!=='string')fail();
  return item;
 }
 private make(input:RetiredLedgerInput,item:{capture:Capture;observation:Observation},data:{vaultSnapshot:string;operationsArchive:string}):RetiredLedgerObservation{
  if(!data||typeof data.vaultSnapshot!=='string'||typeof data.operationsArchive!=='string'||enc.encode(data.vaultSnapshot).length>2_000_000||enc.encode(data.operationsArchive).length>2_000_000)fail();
  const value:RetiredLedgerObservation={operationsSnapshot:item.observation.snapshot,operationsArchive:data.operationsArchive,vaultSnapshot:data.vaultSnapshot,retirementId:input.retirementId,sourceNamespace:this.config.sourceNamespace,controlNamespace:this.config.controlNamespace,captureCommitment:item.capture.commitment,unresolvedAdmissions:item.capture.unresolvedAdmissions,sourceAuthenticated:false,currentSourceVerified:false,quiescenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
  const planned=planRetiredLedgerProjection(value);if(planned.importAuthorized!==false||planned.activationAuthorized!==false)fail();
  let snapshot:unknown;try{snapshot=JSON.parse(item.observation.snapshot)}catch{return fail()}
  if(!Array.isArray(snapshot)||!Array.isArray(snapshot[1]))fail();const retired=snapshot[1].find((x:unknown)=>Array.isArray(x)&&x[0]==='retirement');
  if(!retired||!Array.isArray(retired[1])||retired[1].length!==1||retired[1][0]?.evidence!==item.observation.retirementArchive)fail();return value;
 }
 private async stored(input:RetiredLedgerInput,item:{capture:Capture;observation:Observation}):Promise<{body:string;value:RetiredLedgerObservation}|null>{
  const object=await this.journal.get(this.path(input.retirementId));if(!object)return null;
  if(!Number.isSafeInteger(object.size)||object.size<1||object.size>12_000_000)fail();const body=await object.text();if(enc.encode(body).length!==object.size)fail();
  let record:unknown;try{record=JSON.parse(body)}catch{return fail()}
  if(!Array.isArray(record)||record.length!==9||JSON.stringify(record)!==body||record[0]!=='cygnus.v2-retired-ledger-evidence.v1'||record[1]!==this.config.sourceNamespace||record[2]!==this.config.controlNamespace||record[3]!==this.config.targetNamespace||record[4]!==input.retirementId||record[5]!==item.capture.commitment||typeof record[6]!=='string'||!tag.test(record[6])||typeof record[7]!=='string'||typeof record[8]!=='string')fail();
  const iv=unhex(record[7]),cipher=unhex(record[8]);if(iv.length!==12)fail();let raw:ArrayBuffer;
  try{const key=await crypto.subtle.importKey('raw',bytes(this.config.encryptionKey),'AES-GCM',false,['decrypt']);raw=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode(JSON.stringify(record.slice(0,7)))},key,cipher)}catch{return fail()}
  let plain:string;try{plain=new TextDecoder('utf-8',{fatal:true}).decode(raw)}catch{return fail()}
  if(await this.hmac(plain)!==record[6])fail();let data:unknown;try{data=JSON.parse(plain)}catch{return fail()}
  if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).join(',')!=='vaultSnapshot,operationsArchive'||JSON.stringify(data)!==plain)fail();
  const value=this.make(input,item,data as {vaultSnapshot:string;operationsArchive:string});const again=await this.journal.get(this.path(input.retirementId));if(!again||again.size!==object.size||await again.text()!==body)fail();return {body,value};
 }
 async stage(input:StageInput){
  input=structuredClone(input);const base={lease:input?.lease,retirementId:input?.retirementId},item=await this.bound(base,input?.targetNamespace);
  const data={vaultSnapshot:input.vaultSnapshot,operationsArchive:input.operationsArchive};this.make(base,item,data);
  let stored=await this.stored(base,item);
  if(!stored){
   const plain=JSON.stringify(data),digest=await this.hmac(plain),fields=['cygnus.v2-retired-ledger-evidence.v1',this.config.sourceNamespace,this.config.controlNamespace,this.config.targetNamespace,input.retirementId,item.capture.commitment,digest];
   const iv=crypto.getRandomValues(new Uint8Array(12)),key=await crypto.subtle.importKey('raw',bytes(this.config.encryptionKey),'AES-GCM',false,['encrypt']);const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(JSON.stringify(fields))},key,enc.encode(plain));
   const body=JSON.stringify([...fields,hex(iv),hex(new Uint8Array(cipher))]);
   try{await this.journal.put(this.path(input.retirementId),body,{onlyIf:new Headers({'If-None-Match':'*'})})}catch{/* Exact readback is required below. */}
   stored=await this.stored(base,item);
  }
  if(!stored||stored.value.vaultSnapshot!==data.vaultSnapshot||stored.value.operationsArchive!==data.operationsArchive)fail();
  const after=await this.bound(base,input.targetNamespace);if(!same(after,item))fail();
  return {staged:true as const,sourceAuthenticated:false as const,currentSourceVerified:false as const,quiescenceVerified:false as const,importAuthorized:false as const,restoreAuthorized:false as const,activationAuthorized:false as const};
 }
 async read(input:RetiredLedgerInput,targetNamespace:string):Promise<RetiredLedgerObservation>{
  input=structuredClone(input);const item=await this.bound(input,targetNamespace),stored=await this.stored(input,item);if(!stored)fail();return stored.value;
 }
 async assertBound(input:RetiredLedgerInput,observation:RetiredLedgerObservation,targetNamespace:string){
  input=structuredClone(input);observation=structuredClone(observation);const current=await this.read(input,targetNamespace);if(!same(current,observation))fail();
  return {matched:true as const,targetNamespace,sourceNamespace:this.config.sourceNamespace,controlNamespace:this.config.controlNamespace,retirementId:input.retirementId,captureCommitment:current.captureCommitment,currentSourceVerified:false as const,quiescenceVerified:false as const,importAuthorized:false as const,restoreAuthorized:false as const,activationAuthorized:false as const};
 }
}
