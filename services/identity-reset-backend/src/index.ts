import IdentityWorker, { IdentityPreMutationDenied, TokenRecord as BaseTokenRecord, type Env, type Identity, type IdentityAdmission } from '../../identity/src/index';

function keyBytes(value:unknown):Uint8Array<ArrayBuffer> {
  if(typeof value!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) throw new Error('identity reset unavailable');
  let raw:string;try{raw=atob(value);}catch{throw new Error('identity reset unavailable');}
  if(raw.length!==32 || btoa(raw)!==value) throw new Error('identity reset unavailable');
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function macKey(value:unknown,usage:KeyUsage[]):Promise<CryptoKey> {return crypto.subtle.importKey('raw',keyBytes(value),{name:'HMAC',hash:'SHA-256'},false,usage);}
const encode=(value:string)=>new TextEncoder().encode(JSON.stringify(['cygnus.identity-reset.bearer.v1',value]));
async function assert(env:Env,admission:IdentityAdmission|undefined,kinds:string[],requestId?:string):Promise<void> {
 if(env.RESET_ENABLED!=='true'||!env.IDENTITY_PROOF||!admission||!kinds.includes(admission.kind)||(requestId!==undefined&&requestId!==admission.id))throw new Error('identity reset unavailable');
 await env.IDENTITY_PROOF.assertEpoch(admission);
}
function issueFields(identity:Identity,objectId:string,requestId:string,admission:IdentityAdmission):unknown[]{return ['cygnus.identity-reset.issue-proof.v1',objectId,identity.role,identity.subject,identity.expiresAt,identity.epoch??1,requestId,admission.id,admission.kind,admission.epoch,admission.capability];}
function distinctKeys(env:Env):Uint8Array<ArrayBuffer>[] {const keys=[env.RESET_TOKEN_KEY,env.RESET_ISSUE_KEY,env.RESET_ACCESS_KEY,env.RESET_CLAIM_KEY,env.RESET_DENIAL_KEY].map(keyBytes);for(let i=0;i<keys.length;i++)for(let j=i+1;j<keys.length;j++)if(keys[i].every((v,n)=>v===keys[j][n]))throw new Error('identity reset unavailable');return keys;}
async function issueKey(env:Env,usage:KeyUsage[]):Promise<CryptoKey>{return crypto.subtle.importKey('raw',distinctKeys(env)[1],{name:'HMAC',hash:'SHA-256'},false,usage);}
function accessFields(objectId:string,admission:IdentityAdmission):unknown[]{return ['cygnus.identity-reset.access-proof.v1',objectId,admission.id,admission.kind,admission.epoch,admission.capability];}
async function verifyAccess(env:Env,objectId:string,admission:IdentityAdmission,proof:unknown):Promise<void>{if(typeof proof!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof))throw new Error('identity reset unavailable');const key=await crypto.subtle.importKey('raw',distinctKeys(env)[2],{name:'HMAC',hash:'SHA-256'},false,['verify']),tag=Uint8Array.from(proof.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16));if(!await crypto.subtle.verify('HMAC',key,tag,new TextEncoder().encode(JSON.stringify(accessFields(objectId,admission)))))throw new Error('identity reset unavailable');}
async function claim(env:Env,admission:IdentityAdmission,kind:string):Promise<void>{
 await assert(env,admission,[kind]);await ensureLifecycleKey(env);if(!env.RESET_CLAIMS||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(admission.id))throw new Error('identity reset unavailable');
 const claimKey=distinctKeys(env)[3];
 const key=await crypto.subtle.importKey('raw',claimKey,{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const tag=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.identity-reset.dispatch.v1',admission.id,admission.kind,admission.epoch,admission.capability])));
 const body=JSON.stringify(['cygnus.identity-reset.dispatch.v1',admission.id,admission.kind,admission.epoch,'hmac-sha256:v2:'+Array.from(new Uint8Array(tag),x=>x.toString(16).padStart(2,'0')).join('')]);
 // A lost create acknowledgement is never replayed: dispatch outcome stays
 // unresolved even if the object can later be found.
 const written=await env.RESET_CLAIMS.put(`identity-reset-dispatch/${admission.id}.json`,body,{onlyIf:new Headers({'If-None-Match':'*'})});
 if(!written)throw new Error('identity reset unavailable');await assert(env,admission,[kind]);
}
type LifecycleRequest={objectId:string;identity:Identity;admission:IdentityAdmission;proof:string;requestId?:string};
type Lifecycle={keyId():Promise<string>;issue(input:LifecycleRequest):Promise<void>;live(input:LifecycleRequest):Promise<boolean>;revoke(input:LifecycleRequest):Promise<void>};
function lifecycle(env:Env):Lifecycle{const service=(env as Env & {LIFECYCLE?:Lifecycle}).LIFECYCLE;if(!service)throw new Error('identity reset unavailable');return service;}
async function ensureLifecycleKey(env:Env):Promise<string>{const expected=await lifecycle(env).keyId();if(!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(expected))throw new Error('identity reset unavailable');for(const raw of distinctKeys(env)){const key=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']);const signed=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.identity-reset.lifecycle-key-id.v1'])));const id='hmac-sha256:v2:'+Array.from(new Uint8Array(signed),x=>x.toString(16).padStart(2,'0')).join('');if(id===expected)throw new Error('identity reset unavailable');}return expected;}

/** Every directly reachable object operation requires the same v2 admission. */
export class TokenRecord extends BaseTokenRecord {
 constructor(ctx:DurableObjectState,env:Env){super(ctx,env,false,false);}
 override async issue(identity:Identity,requestId:string,admission?:IdentityAdmission,proof?:string):Promise<void>{
  await ensureLifecycleKey(this.env);
  await assert(this.env,admission,['identity-reset-login'],requestId);
  if(!identity||typeof proof!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof))throw new Error('identity reset unavailable');
  const key=await issueKey(this.env,['verify']),tag=Uint8Array.from(proof.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16));
  if(!await crypto.subtle.verify('HMAC',key,tag,new TextEncoder().encode(JSON.stringify(issueFields(identity,this.ctx.id.toString(),requestId,admission!)))))throw new Error('identity reset unavailable');
  await assert(this.env,admission,['identity-reset-login'],requestId);
  await lifecycle(this.env).issue({objectId:this.ctx.id.toString(),identity,admission:admission!,proof,requestId});
  await assert(this.env,admission,['identity-reset-login'],requestId);await super.issue(identity,requestId,admission,proof);await assert(this.env,admission,['identity-reset-login'],requestId);
 }
 override async lookup(admission?:IdentityAdmission,proof?:string):Promise<Identity|null>{await ensureLifecycleKey(this.env);await assert(this.env,admission,['identity-reset-lookup','identity-reset-revoke']);await verifyAccess(this.env,this.ctx.id.toString(),admission!,proof);await assert(this.env,admission,['identity-reset-lookup','identity-reset-revoke']);const result=await super.lookup(admission,proof);if(result && result.epoch!==admission!.epoch)return null;if(result && !await lifecycle(this.env).live({objectId:this.ctx.id.toString(),identity:result,admission:admission!,proof:proof!}))return null;await assert(this.env,admission,['identity-reset-lookup','identity-reset-revoke']);return result;}
 override async revoke(requestId:string,admission?:IdentityAdmission,proof?:string):Promise<boolean>{await ensureLifecycleKey(this.env);await assert(this.env,admission,['identity-reset-revoke'],requestId);await verifyAccess(this.env,this.ctx.id.toString(),admission!,proof);await assert(this.env,admission,['identity-reset-revoke'],requestId);const prior=await super.lookup(admission,proof);if(!prior)return false;await lifecycle(this.env).revoke({objectId:this.ctx.id.toString(),identity:prior,admission:admission!,proof:proof!,requestId});await assert(this.env,admission,['identity-reset-revoke'],requestId);const result=await super.revoke(requestId,admission,proof);await assert(this.env,admission,['identity-reset-revoke'],requestId);return result;}
 // V2-gated outbox recovery is not implemented. Preserve the outbox and keep
 // activation closed rather than allowing inherited ungated mutation paths.
 override async alarm():Promise<void>{throw new Error('identity reset unavailable');}
 override async rearmOutbox(_generation:number):Promise<void>{throw new Error('identity reset unavailable');}
 override async bridgeCutoverState():Promise<never>{throw new Error('identity reset unavailable');}
}

/** Fresh namespace only: no v1 bearer is minted, accepted or embedded. */
export default class IdentityResetBackend extends IdentityWorker {
  constructor(ctx:ExecutionContext,env:Env){super(ctx,env,{
    preMutationDenial:true,
    async mint(){const key=await macKey(env.RESET_TOKEN_KEY,['sign']);const nonce=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');const tag=await crypto.subtle.sign('HMAC',key,encode(nonce));return `cyg2.${nonce}.${Array.from(new Uint8Array(tag),x=>x.toString(16).padStart(2,'0')).join('')}`;},
    async accepts(value){if(typeof value!=='string'||!/^cyg2\.[0-9a-f]{64}\.[0-9a-f]{64}$/.test(value))return false;const [,nonce,signature]=value.split('.'),key=await macKey(env.RESET_TOKEN_KEY,['verify']);return crypto.subtle.verify('HMAC',key,Uint8Array.from(signature.match(/../g)!,x=>parseInt(x,16)),encode(nonce));},
    async issueProof(identity,objectId,requestId,admission){await assert(env,admission,['identity-reset-login'],requestId);const key=await issueKey(env,['sign']),tag=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(issueFields(identity,objectId,requestId,admission!))));return 'hmac-sha256:v2:'+Array.from(new Uint8Array(tag),x=>x.toString(16).padStart(2,'0')).join('');},
    async accessProof(objectId,admission){await assert(env,admission,['identity-reset-lookup','identity-reset-revoke']);const key=await crypto.subtle.importKey('raw',distinctKeys(env)[2],{name:'HMAC',hash:'SHA-256'},false,['sign']),tag=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(accessFields(objectId,admission!))));return 'hmac-sha256:v2:'+Array.from(new Uint8Array(tag),x=>x.toString(16).padStart(2,'0')).join('');},
    async recordEpoch(_sourceEpoch,admission){await assert(env,admission,['identity-reset-login']);return admission!.epoch;},
    async matchesEpoch(tokenEpoch,_sourceEpoch,admission){await assert(env,admission,['identity-reset-lookup','identity-reset-revoke']);return tokenEpoch===admission!.epoch;},
  });}
  override async login():Promise<never>{throw new Error('identity reset unavailable');}
  override async lookup():Promise<never>{throw new Error('identity reset unavailable');}
  override async revoke():Promise<never>{throw new Error('identity reset unavailable');}
  override async verifyOperator():Promise<never>{throw new Error('identity reset unavailable');}
  override async bridgeCutoverState():Promise<never>{throw new Error('identity reset unavailable');}
  override async scheduled():Promise<never>{throw new Error('identity reset unavailable');}
  async checkConfiguration():Promise<string>{if(this.env.RESET_ENABLED!=='true')throw new Error('identity reset unavailable');return await ensureLifecycleKey(this.env);}
  async loginGated(role:string,jwt:string,requestId:string,admission:IdentityAdmission){
   await assert(this.env,admission,['identity-reset-login'],requestId);await claim(this.env,admission,'identity-reset-login');
   try {const result=await super.login(role,jwt,requestId,admission);await assert(this.env,admission,['identity-reset-login'],requestId);return {outcome:'issued' as const,auth:result};}
   catch(error){
    if(!(error instanceof IdentityPreMutationDenied))throw error;
    // This class is created only by local validation before token generation or
    // storage calls. A remote/ambiguous exception never becomes a denial.
    await assert(this.env,admission,['identity-reset-login'],requestId);
    const key=await crypto.subtle.importKey('raw',distinctKeys(this.env)[4],{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const tag=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.identity-reset.denial.v1',admission.id,admission.kind,admission.epoch,admission.capability,requestId])));
    return {outcome:'denied' as const,proof:'hmac-sha256:v2:'+Array.from(new Uint8Array(tag),x=>x.toString(16).padStart(2,'0')).join('')};
   }
  }
  async lookupGated(token:string,admission:IdentityAdmission){await claim(this.env,admission,'identity-reset-lookup');const result=await super.lookup(token,admission);await assert(this.env,admission,['identity-reset-lookup']);return result;}
  async revokeGated(token:string,requestId:string,admission:IdentityAdmission){await assert(this.env,admission,['identity-reset-revoke'],requestId);await claim(this.env,admission,'identity-reset-revoke');const identity=await super.lookup(token,admission);if(!identity)return false;const result=await super.revoke(token,requestId,admission);await assert(this.env,admission,['identity-reset-revoke'],requestId);return result;}
}
