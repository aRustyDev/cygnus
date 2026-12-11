import { WorkerEntrypoint } from 'cloudflare:workers';
import type { Identity, IdentityAdmission } from '../../identity/src/index';

type Request = {objectId:string;identity:Identity;admission:IdentityAdmission;proof:string;requestId?:string};
interface Env {
 LIFECYCLE_ENABLED:string;LIFECYCLE_JOURNAL:R2Bucket;LIFECYCLE_KEY:string;RESET_ISSUE_KEY:string;RESET_ACCESS_KEY:string;
 IDENTITY_PROOF:{assertEpoch(input:IdentityAdmission):Promise<void>};
}
const enc=new TextEncoder();
function fail():never {throw new Error('identity lifecycle unavailable');}
function bytes(value:string):Uint8Array<ArrayBuffer>{if(typeof value!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(value))fail();let raw:string;try{raw=atob(value);}catch{return fail();}if(raw.length!==32||btoa(raw)!==value)fail();return Uint8Array.from(raw,c=>c.charCodeAt(0));}
async function mac(secret:string,fields:unknown[]):Promise<string>{const key=await crypto.subtle.importKey('raw',bytes(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);const output=await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)));return 'hmac-sha256:v2:'+Array.from(new Uint8Array(output),x=>x.toString(16).padStart(2,'0')).join('');}
async function verify(secret:string,fields:unknown[],tag:string):Promise<boolean>{if(typeof tag!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(tag))return false;const key=await crypto.subtle.importKey('raw',bytes(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);const raw=Uint8Array.from(tag.slice(15).match(/../g)!,x=>parseInt(x,16));return crypto.subtle.verify('HMAC',key,raw,enc.encode(JSON.stringify(fields)));}
function validate(env:Env,request:Request,kinds:string[]):void {
 const a=request?.admission,i=request?.identity;
 if(env.LIFECYCLE_ENABLED!=='true'||!request||!/^([0-9a-f]{64})$/.test(request.objectId)||!a||!kinds.includes(a.kind)||typeof a.id!=='string'||!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(a.id)||!Number.isSafeInteger(a.epoch)||a.epoch<1||typeof a.capability!=='string'||!/^cap:v1:[0-9a-f]{64}$/.test(a.capability)||!i||Object.keys(i).sort().join(',')!=='epoch,expiresAt,role,subject'||typeof i.role!=='string'||!i.role||i.role.length>256||typeof i.subject!=='string'||!i.subject||i.subject.length>4096||!Number.isSafeInteger(i.expiresAt)||!Number.isSafeInteger(i.epoch)||i.epoch!==a.epoch)fail();
 const keys=[env.LIFECYCLE_KEY,env.RESET_ISSUE_KEY,env.RESET_ACCESS_KEY].map(bytes);for(let i=0;i<keys.length;i++)for(let j=i+1;j<keys.length;j++)if(keys[i].every((v,n)=>v===keys[j][n]))fail();
}
function issueFields(r:Request):unknown[]{const i=r.identity,a=r.admission;return ['cygnus.identity-reset.issue-proof.v1',r.objectId,i.role,i.subject,i.expiresAt,i.epoch??1,r.requestId,a.id,a.kind,a.epoch,a.capability];}
function accessFields(r:Request):unknown[]{const a=r.admission;return ['cygnus.identity-reset.access-proof.v1',r.objectId,a.id,a.kind,a.epoch,a.capability];}
function root(objectId:string):string{return `identity-lifecycle/${objectId}/`;}

/** Private narrowly scoped authority. Storage must be separately immutable and exclusively controlled. */
export class IdentityLifecycle extends WorkerEntrypoint<Env>{
 async keyId():Promise<string>{if(this.env.LIFECYCLE_ENABLED!=='true')fail();return mac(this.env.LIFECYCLE_KEY,['cygnus.identity-reset.lifecycle-key-id.v1']);}
 async #authorize(r:Request,kinds:string[],issue:boolean):Promise<void>{validate(this.env,r,kinds);const fields=issue?issueFields(r):accessFields(r);if(issue&&r.requestId!==r.admission.id)fail();if(!await verify(issue?this.env.RESET_ISSUE_KEY:this.env.RESET_ACCESS_KEY,fields,r.proof))fail();await this.env.IDENTITY_PROOF.assertEpoch(r.admission);}
 async #issueBody(r:Request,issueId:string):Promise<string>{const i=r.identity;const tag=await mac(this.env.LIFECYCLE_KEY,['cygnus.identity-lifecycle.issue.v1',r.objectId,i.role,i.subject,i.expiresAt,i.epoch,issueId]);return JSON.stringify(['cygnus.identity-lifecycle.issue.v1',r.objectId,issueId,tag]);}
 async #assertIssued(r:Request):Promise<void>{const item=await this.env.LIFECYCLE_JOURNAL.get(root(r.objectId)+'issue.json');if(!item||!Number.isSafeInteger(item.size)||item.size<1||item.size>1024)fail();const body=await item.text();let parsed:unknown;try{parsed=JSON.parse(body);}catch{return fail();}if(!Array.isArray(parsed)||parsed.length!==4||parsed[0]!=='cygnus.identity-lifecycle.issue.v1'||parsed[1]!==r.objectId||typeof parsed[2]!=='string'||!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(parsed[2])||body!==await this.#issueBody(r,parsed[2]))fail();}
 async issue(source:Request):Promise<void>{const r=structuredClone(source);await this.#authorize(r,['identity-reset-login'],true);if(await this.env.LIFECYCLE_JOURNAL.head(root(r.objectId)+'revoke.json'))fail();const body=await this.#issueBody(r,r.admission.id);const written=await this.env.LIFECYCLE_JOURNAL.put(root(r.objectId)+'issue.json',body,{onlyIf:new Headers({'If-None-Match':'*'})});if(!written)fail();await this.env.IDENTITY_PROOF.assertEpoch(r.admission);await this.#assertIssued(r);if(await this.env.LIFECYCLE_JOURNAL.head(root(r.objectId)+'revoke.json'))fail();}
 async live(source:Request):Promise<boolean>{const r=structuredClone(source);await this.#authorize(r,['identity-reset-lookup','identity-reset-revoke'],false);await this.#assertIssued(r);if(await this.env.LIFECYCLE_JOURNAL.head(root(r.objectId)+'revoke.json'))return false;await this.env.IDENTITY_PROOF.assertEpoch(r.admission);await this.#assertIssued(r);return !(await this.env.LIFECYCLE_JOURNAL.head(root(r.objectId)+'revoke.json'));}
 async revoke(source:Request):Promise<void>{const r=structuredClone(source);await this.#authorize(r,['identity-reset-revoke'],false);if(r.requestId!==r.admission.id)fail();await this.#assertIssued(r);if(await this.env.LIFECYCLE_JOURNAL.head(root(r.objectId)+'revoke.json'))fail();const a=r.admission,fields=['cygnus.identity-lifecycle.revoke.v1',r.objectId,a.id,a.epoch],body=JSON.stringify([...fields,await mac(this.env.LIFECYCLE_KEY,fields)]);const written=await this.env.LIFECYCLE_JOURNAL.put(root(r.objectId)+'revoke.json',body,{onlyIf:new Headers({'If-None-Match':'*'})});if(!written)fail();await this.env.IDENTITY_PROOF.assertEpoch(a);const item=await this.env.LIFECYCLE_JOURNAL.get(root(r.objectId)+'revoke.json');if(!item||item.size!==enc.encode(body).length||await item.text()!==body)fail();}
}
export default {fetch():Response{return new Response(null,{status:404});}};
