import {WorkerEntrypoint} from 'cloudflare:workers';

type Admission={id:string;epoch:number;kind:string};
type Observation={bookmark:string;epoch:number;maintenance:true;outstanding:number;snapshot:string;retirementArchive:string};
type Binding={sourceNamespace:string;retirementId:string;bookmark:string;epoch:number;commitment:string;unresolvedAdmissions:Admission[];quiescenceVerified:false;currentSourceVerified:false;activationAuthorized:false};
type SourceState={retirementId:string;epoch:number;bookmark:string;end:number};
type RecordValue={revision:number;snapshot:string;archive:string};
type Manifest={id:string;sourceNamespace:string;retirementId:string;bookmark:string;epoch:number;end:number;quarantine:string;admissions:Admission[];tag:string};
interface Env {
 EXPORT_ENABLED:string; SOURCE_NAMESPACE:string; EXPORT_KEY:string; EXPORT_ENCRYPTION_KEY:string; EXPORT_ARCHIVE:R2Bucket;
 SOURCE:{sourceIdentity():Promise<string>;observe(x:{id:string}):Promise<Observation>;historyState(x:{id:string}):Promise<SourceState>;historyRecord(x:{id:string;epoch:number;bookmark:string;end:number;revision:number}):Promise<RecordValue>};
 QUARANTINE:{verify(x:{retirementId:string;observation:Observation}):Promise<Binding>};
}
const enc=new TextEncoder(),uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/,tag=/^hmac-sha256:v2:[0-9a-f]{64}$/,namespace=/^sha256:[0-9a-f]{64}$/;
const flags={provisional:true,quiescenceVerified:false,currentSourceVerified:false,topologyVerified:false,archiveInventoryComplete:false,restoreAuthorized:false,activationAuthorized:false} as const;
function fail():never{throw Error('retired history export unavailable');}
function hex(data:ArrayBuffer|Uint8Array):string{return Array.from(new Uint8Array(data),x=>x.toString(16).padStart(2,'0')).join('');}
function unhex(value:unknown):Uint8Array<ArrayBuffer>{if(typeof value!=='string'||!/^([0-9a-f]{2})+$/.test(value))return fail();return Uint8Array.from(value.match(/../g)!,v=>parseInt(v,16));}
function keyBytes(value:string):Uint8Array<ArrayBuffer>{if(typeof value!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(value))return fail();let raw:string;try{raw=atob(value);}catch{return fail();}if(raw.length!==32||btoa(raw)!==value)return fail();return Uint8Array.from(raw,c=>c.charCodeAt(0));}
function identifier(id:unknown):id is string{return typeof id==='string'&&uuid.test(id);}
function retirementId(id:unknown):id is string{return typeof id==='string'&&/^[0-9a-f-]{36}$/i.test(id);}
function equal(a:unknown,b:unknown):boolean{return JSON.stringify(a)===JSON.stringify(b);}
function validAdmission(row:Admission):boolean{return !!row && Object.keys(row).sort().join(',')==='epoch,id,kind' && typeof row.id==='string' && !!row.id && row.id.length<=256 && Number.isSafeInteger(row.epoch) && row.epoch>0 && typeof row.kind==='string' && !!row.kind && row.kind.length<=256;}
class Exporter {
 private macKey!:CryptoKey;private encKey!:CryptoKey;
 constructor(private env:Env){}
 private async init(){
  if(this.env.EXPORT_ENABLED!=='true'||!namespace.test(this.env.SOURCE_NAMESPACE))fail();const mac=keyBytes(this.env.EXPORT_KEY),aes=keyBytes(this.env.EXPORT_ENCRYPTION_KEY);if(mac.every((v,i)=>v===aes[i]))fail();
  this.macKey=await crypto.subtle.importKey('raw',mac,{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);this.encKey=await crypto.subtle.importKey('raw',aes,{name:'AES-GCM'},false,['encrypt','decrypt']);
 }
 private async sign(value:unknown):Promise<string>{return 'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',this.macKey,enc.encode(JSON.stringify(value))));}
 private async check(value:unknown,signature:unknown):Promise<void>{if(typeof signature!=='string'||!tag.test(signature)||!await crypto.subtle.verify('HMAC',this.macKey,unhex(signature.slice(15)),enc.encode(JSON.stringify(value))))fail();}
 private path(id:string,part:string){return `retired-scheduler-export/${id}/${part}.json`;}
 private async read(key:string,max:number):Promise<string>{const object=await this.env.EXPORT_ARCHIVE.get(key);if(!object||!Number.isSafeInteger(object.size)||object.size<1||object.size>max)fail();const body=await object.text();if(enc.encode(body).length!==object.size)fail();const again=await this.env.EXPORT_ARCHIVE.get(key);if(!again||again.size!==object.size||await again.text()!==body)fail();return body;}
 private async encrypt(value:string,aad:unknown):Promise<[string,string]>{const iv=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(JSON.stringify(aad))},this.encKey,enc.encode(value));return [hex(iv),hex(cipher)];}
 private async decrypt(iv:unknown,cipher:unknown,aad:unknown):Promise<string>{const bytes=unhex(iv),payload=unhex(cipher);if(bytes.length!==12||payload.length>4*1024*1024+16)fail();try{return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes,additionalData:enc.encode(JSON.stringify(aad))},this.encKey,payload));}catch{return fail();}}
 private parse(body:string):unknown[]{let data:unknown;try{data=JSON.parse(body);}catch{return fail();}if(!Array.isArray(data)||JSON.stringify(data)!==body)fail();return data;}
 private async binding(retirementId:string):Promise<Binding>{
  const identity=await this.env.SOURCE.sourceIdentity();if(identity!==this.env.SOURCE_NAMESPACE)fail();const observation=await this.env.SOURCE.observe({id:retirementId});const proof=await this.env.QUARANTINE.verify({retirementId,observation});
  if(!proof||proof.sourceNamespace!==identity||proof.retirementId!==retirementId||proof.bookmark!==observation.bookmark||proof.epoch!==observation.epoch||!tag.test(proof.commitment)||proof.quiescenceVerified!==false||proof.currentSourceVerified!==false||proof.activationAuthorized!==false||!Array.isArray(proof.unresolvedAdmissions)||proof.unresolvedAdmissions.length<1||proof.unresolvedAdmissions.length>100||proof.unresolvedAdmissions.some(row=>!validAdmission(row))||new Set(proof.unresolvedAdmissions.map(row=>row.id)).size!==proof.unresolvedAdmissions.length)fail();
  if(await this.env.SOURCE.sourceIdentity()!==identity)fail();return structuredClone(proof);
 }
 private async write(key:string,body:string):Promise<void>{try{await this.env.EXPORT_ARCHIVE.put(key,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* A readback can establish the exact retained immutable bytes, not drain. */}if(await this.read(key,9*1024*1024)!==body)fail();}
 private async manifestAcceptance(m:Manifest):Promise<string>{const fields=['cygnus.retired-scheduler-export.manifest-accepted.v1',m.id,m.tag];return JSON.stringify([...fields,await this.sign(fields)]);}
 private async manifest(id:string,requireAcceptance=true):Promise<Manifest>{
  const d=this.parse(await this.read(this.path(id,'manifest'),9*1024*1024));
  if(d.length!==13||d[0]!=='cygnus.retired-scheduler-export.manifest.v1'||d[1]!==id||d[2]!==this.env.SOURCE_NAMESPACE||!retirementId(d[3])||typeof d[4]!=='string'||!d[4]||d[4].length>1024||!Number.isSafeInteger(d[5])||(d[5] as number)<1||!Number.isSafeInteger(d[6])||(d[6] as number)<0||(d[6] as number)>4096||typeof d[7]!=='string'||!tag.test(d[7])||typeof d[8]!=='string'||!tag.test(d[8])||!Number.isSafeInteger(d[9])||(d[9] as number)<1||(d[9] as number)>100)fail();
  await this.check(d.slice(0,12),d[12]);const plaintext=await this.decrypt(d[10],d[11],d.slice(0,10));let rows:unknown;try{rows=JSON.parse(plaintext);}catch{return fail();}
  if(!Array.isArray(rows)||JSON.stringify(rows)!==plaintext||rows.length!==d[9]||rows.some(x=>!validAdmission(x))||new Set(rows.map(x=>x.id)).size!==rows.length||await this.sign(['cygnus.retired-scheduler-export.inventory.v1',id,d[2],d[3],d[7],rows])!==d[8])fail();
  const result={id,sourceNamespace:d[2] as string,retirementId:d[3] as string,bookmark:d[4] as string,epoch:d[5] as number,end:d[6] as number,quarantine:d[7] as string,admissions:rows,tag:d[12] as string};
  if(requireAcceptance && await this.read(this.path(id,'manifest-accepted'),4096)!==await this.manifestAcceptance(result))fail();
  return result;
 }
 private async current(m:Manifest):Promise<void>{const binding=await this.binding(m.retirementId);if(binding.sourceNamespace!==m.sourceNamespace||binding.bookmark!==m.bookmark||binding.epoch!==m.epoch||binding.commitment!==m.quarantine||!equal(binding.unresolvedAdmissions,m.admissions))fail();const state=await this.env.SOURCE.historyState({id:m.retirementId});if(!state||state.retirementId!==m.retirementId||state.epoch!==m.epoch||state.bookmark!==m.bookmark||state.end!==m.end)fail();}
 private async receipt(m:Manifest,revision:number,commitment:string):Promise<string>{const fields=['cygnus.retired-scheduler-export.accepted.v1',m.id,m.tag,revision,commitment];return JSON.stringify([...fields,await this.sign(fields)]);}
 private async readRecord(m:Manifest,revision:number,requireReceipt=true):Promise<{value:RecordValue;previous:string|null;commitment:string}>{
  const d=this.parse(await this.read(this.path(m.id,`revision-${String(revision).padStart(6,'0')}`),9*1024*1024));
  if(d.length!==9||d[0]!=='cygnus.retired-scheduler-export.revision.v1'||d[1]!==m.id||d[2]!==m.tag||d[3]!==revision||(revision===1?d[4]!==null:typeof d[4]!=='string'||!tag.test(d[4]))||typeof d[5]!=='string'||!tag.test(d[5]))fail();await this.check(d.slice(0,8),d[8]);
  const plain=await this.decrypt(d[6],d[7],d.slice(0,6));let value:unknown;try{value=JSON.parse(plain);}catch{return fail();}
  if(!Array.isArray(value)||value.length!==4||JSON.stringify(value)!==plain||value[0]!=='cygnus.retired-scheduler-export.value.v1'||value[1]!==revision||typeof value[2]!=='string'||!value[2]||typeof value[3]!=='string'||value[3]!==JSON.stringify({revision,snapshot:value[2]})||await this.sign(['cygnus.retired-scheduler-export.commit.v1',m.tag,revision,d[4],plain])!==d[5])fail();
  if(requireReceipt && await this.read(this.path(m.id,`accepted-${String(revision).padStart(6,'0')}`),4096)!==await this.receipt(m,revision,d[5]))fail();
  return {value:{revision,snapshot:value[2],archive:value[3]},previous:d[4] as string|null,commitment:d[5]};
 }
 private async cursor(m:Manifest,revision:number,commitment:string|null):Promise<string>{const f=['cygnus.retired-scheduler-export.cursor.v1',m.id,m.tag,revision,commitment];return JSON.stringify([...f,await this.sign(f)]);}
 private async readCursor(m:Manifest,token:string):Promise<{revision:number;commitment:string|null}>{if(typeof token!=='string'||token.length>1024)fail();const d=this.parse(token);if(d.length!==6||d[0]!=='cygnus.retired-scheduler-export.cursor.v1'||d[1]!==m.id||d[2]!==m.tag||!Number.isSafeInteger(d[3])||(d[3] as number)<0||(d[3] as number)>m.end||((d[3] as number)===0?d[4]!==null:typeof d[4]!=='string'||!tag.test(d[4])))fail();await this.check(d.slice(0,5),d[5]);return {revision:d[3] as number,commitment:d[4] as string|null};}
 async begin(input:{exportId:string;retirementId:string}){
  input=structuredClone(input);await this.init();if(!input||!identifier(input.exportId)||!retirementId(input.retirementId))fail();
  const q=await this.binding(input.retirementId),state=await this.env.SOURCE.historyState({id:input.retirementId});if(!state||state.retirementId!==input.retirementId||state.epoch!==q.epoch||state.bookmark!==q.bookmark||!Number.isSafeInteger(state.end)||state.end<0||state.end>4096)fail();
  const again=await this.binding(input.retirementId);if(!equal(again,q)||!equal(await this.env.SOURCE.historyState({id:input.retirementId}),state))fail();
  const rows=q.unresolvedAdmissions,inventory=await this.sign(['cygnus.retired-scheduler-export.inventory.v1',input.exportId,q.sourceNamespace,input.retirementId,q.commitment,rows]),f=['cygnus.retired-scheduler-export.manifest.v1',input.exportId,q.sourceNamespace,input.retirementId,q.bookmark,q.epoch,state.end,q.commitment,inventory,rows.length],plain=JSON.stringify(rows);
  if(enc.encode(plain).length>256*1024)fail();const [iv,cipher]=await this.encrypt(plain,f),signed=[...f,iv,cipher],body=JSON.stringify([...signed,await this.sign(signed)]),path=this.path(input.exportId,'manifest');
  try{await this.env.EXPORT_ARCHIVE.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* A valid exact inventory may already be retained. */}
  const saved=await this.manifest(input.exportId,false);if(saved.retirementId!==input.retirementId||saved.sourceNamespace!==q.sourceNamespace||saved.bookmark!==q.bookmark||saved.epoch!==q.epoch||saved.end!==state.end||saved.quarantine!==q.commitment||!equal(saved.admissions,rows))fail();await this.current(saved);
  // A written manifest alone is not evidence that the final source check passed.
  await this.write(this.path(input.exportId,'manifest-accepted'),await this.manifestAcceptance(saved));
  return {exportId:input.exportId,end:saved.end,unresolved:saved.admissions.length,...flags};
 }
 async copy(input:{exportId:string;revision:number}){
  input=structuredClone(input);await this.init();if(!input||!identifier(input.exportId)||!Number.isSafeInteger(input.revision)||input.revision<1)fail();const m=await this.manifest(input.exportId);if(input.revision>m.end||await this.env.EXPORT_ARCHIVE.get(this.path(m.id,'seal')))fail();
  await this.current(m);const prior=input.revision===1?null:(await this.readRecord(m,input.revision-1)).commitment;
  const value=await this.env.SOURCE.historyRecord({id:m.retirementId,epoch:m.epoch,bookmark:m.bookmark,end:m.end,revision:input.revision});
  if(!value||value.revision!==input.revision||typeof value.snapshot!=='string'||!value.snapshot||typeof value.archive!=='string'||value.archive!==JSON.stringify({revision:input.revision,snapshot:value.snapshot}))fail();
  const plain=JSON.stringify(['cygnus.retired-scheduler-export.value.v1',value.revision,value.snapshot,value.archive]);if(enc.encode(plain).length>4*1024*1024)fail();const commitment=await this.sign(['cygnus.retired-scheduler-export.commit.v1',m.tag,input.revision,prior,plain]),fields=['cygnus.retired-scheduler-export.revision.v1',m.id,m.tag,input.revision,prior,commitment],encrypted=await this.encrypt(plain,fields),signed=[...fields,...encrypted],body=JSON.stringify([...signed,await this.sign(signed)]);
  try{await this.env.EXPORT_ARCHIVE.put(this.path(m.id,`revision-${String(input.revision).padStart(6,'0')}`),body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* Verify the unique retained value below. */}
  const saved=await this.readRecord(m,input.revision,false);if(saved.previous!==prior||saved.commitment!==commitment||!equal(saved.value,value))fail();await this.current(m);
  await this.write(this.path(m.id,`accepted-${String(input.revision).padStart(6,'0')}`),await this.receipt(m,input.revision,commitment));return {revision:input.revision,copied:true,...flags};
 }
 async verifyStart(input:{exportId:string}){input=structuredClone(input);await this.init();if(!input||!identifier(input.exportId))fail();const m=await this.manifest(input.exportId);return {cursor:await this.cursor(m,0,null),end:m.end,...flags};}
 async verifyNext(input:{exportId:string;cursor:string}){input=structuredClone(input);await this.init();if(!input||!identifier(input.exportId))fail();const m=await this.manifest(input.exportId),c=await this.readCursor(m,input.cursor);if(c.revision>=m.end)fail();const next=await this.readRecord(m,c.revision+1);if(next.previous!==c.commitment)fail();return {cursor:await this.cursor(m,c.revision+1,next.commitment),revision:c.revision+1,...flags};}
 async seal(input:{exportId:string;cursor:string}){input=structuredClone(input);await this.init();if(!input||!identifier(input.exportId))fail();const m=await this.manifest(input.exportId),c=await this.readCursor(m,input.cursor);if(c.revision!==m.end)fail();if(m.end>0&&(await this.readRecord(m,m.end)).commitment!==c.commitment)fail();const fields=['cygnus.retired-scheduler-export.seal.v1',m.id,m.tag,m.end,c.commitment],body=JSON.stringify([...fields,await this.sign(fields)]);await this.write(this.path(m.id,'seal'),body);return {sealed:true,end:m.end,unresolved:m.admissions.length,...flags};}
 private async assertSeal(m:Manifest){const d=this.parse(await this.read(this.path(m.id,'seal'),4096));if(d.length!==6||d[0]!=='cygnus.retired-scheduler-export.seal.v1'||d[1]!==m.id||d[2]!==m.tag||d[3]!==m.end||(m.end===0?d[4]!==null:typeof d[4]!=='string'||!tag.test(d[4])))fail();await this.check(d.slice(0,5),d[5]);if(m.end>0&&(await this.readRecord(m,m.end)).commitment!==d[4])fail();}
 async readStart(input:{exportId:string}){input=structuredClone(input);await this.init();if(!input||!identifier(input.exportId))fail();const m=await this.manifest(input.exportId);await this.assertSeal(m);return {cursor:await this.cursor(m,0,null),end:m.end,sourceNamespace:m.sourceNamespace,retirementId:m.retirementId,bookmark:m.bookmark,epoch:m.epoch,quarantineCommitment:m.quarantine,manifestTag:m.tag,unresolvedAdmissions:m.admissions,...flags};}
 async readNext(input:{exportId:string;cursor:string}){input=structuredClone(input);await this.init();if(!input||!identifier(input.exportId))fail();const m=await this.manifest(input.exportId);await this.assertSeal(m);const c=await this.readCursor(m,input.cursor);if(c.revision>=m.end)fail();const record=await this.readRecord(m,c.revision+1);if(record.previous!==c.commitment)fail();return {cursor:await this.cursor(m,c.revision+1,record.commitment),record:record.value,...flags};}
}
/** A private historical export only; it cannot authorize migration or release. */
export class RetiredHistoryExport extends WorkerEntrypoint<Env>{
 private async safe<T>(fn:()=>Promise<T>):Promise<T>{try{return await fn();}catch{return fail();}}
 begin(x:{exportId:string;retirementId:string}){return this.safe(()=>new Exporter(this.env).begin(x));}
 copy(x:{exportId:string;revision:number}){return this.safe(()=>new Exporter(this.env).copy(x));}
 verifyStart(x:{exportId:string}){return this.safe(()=>new Exporter(this.env).verifyStart(x));}
 verifyNext(x:{exportId:string;cursor:string}){return this.safe(()=>new Exporter(this.env).verifyNext(x));}
 seal(x:{exportId:string;cursor:string}){return this.safe(()=>new Exporter(this.env).seal(x));}
 readStart(x:{exportId:string}){return this.safe(()=>new Exporter(this.env).readStart(x));}
 readNext(x:{exportId:string;cursor:string}){return this.safe(()=>new Exporter(this.env).readNext(x));}
}
export default {fetch(){return new Response('Not Found',{status:404});}};
