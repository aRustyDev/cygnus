import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

type Identity={role:string;subject:string;expiresAt:number;epoch?:number};
type Admission={id:string;kind:string;capability:string;epoch:number};
type Input={id:string;action:'login'|'lookup'|'revoke';role?:string;jwt?:string;token?:string};
interface Env {
 REQUESTS:DurableObjectNamespace<IdentityResetRequests>; INTENTS:R2Bucket; INTENT_KEY:string; RESET_ENABLED:string; RESET_DENIAL_KEY:string;
 LIFECYCLE:{keyId():Promise<string>};
 GATE:{runningEpoch():Promise<{epoch:number}>;begin(input:{id:string;kind:string;capability:string;expectedEpoch:number}):Promise<Admission>;assertEpoch(input:Admission):Promise<void>;finish(input:Admission):Promise<void>;reconcile(input:{id:string;kind:string;capability:string}):Promise<unknown>};
 BACKEND:{checkConfiguration():Promise<string>;loginGated(role:string,jwt:string,requestId:string,admission:Admission):Promise<{outcome:'issued';auth:{client_token:string;lease_duration:number;renewable:boolean;policies:string[];metadata:{role:string;subject:string}}}|{outcome:'denied';proof:string}>;lookupGated(token:string,admission:Admission):Promise<Identity|null>;revokeGated(token:string,requestId:string,admission:Admission):Promise<boolean>};
}
const enc=new TextEncoder(),tokenPattern=/^cyg2\.[0-9a-f]{64}\.[0-9a-f]{64}$/;
const kindFor=(action:string)=>`identity-reset-${action}`;
function fail():never {throw new Error('identity reset unavailable');}
function keyBytes(value:string):Uint8Array<ArrayBuffer>{if(typeof value!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(value))fail();let raw:string;try{raw=atob(value);}catch{return fail();}if(raw.length!==32||btoa(raw)!==value)fail();return Uint8Array.from(raw,x=>x.charCodeAt(0));}
async function intentTag(key:string,input:Admission,action:string):Promise<string>{const k=await crypto.subtle.importKey('raw',keyBytes(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',k,enc.encode(JSON.stringify(['cygnus.identity-reset.intent.v1',input.id,input.epoch,input.kind,input.capability,action])))),x=>x.toString(16).padStart(2,'0')).join('');}
async function ensureLifecycleKey(env:Env):Promise<string>{const expected=await env.LIFECYCLE.keyId();if(!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(expected))fail();for(const value of [env.INTENT_KEY,env.RESET_DENIAL_KEY]){const key=await crypto.subtle.importKey('raw',keyBytes(value),{name:'HMAC',hash:'SHA-256'},false,['sign']);const signed=await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(['cygnus.identity-reset.lifecycle-key-id.v1'])));const id='hmac-sha256:v2:'+Array.from(new Uint8Array(signed),x=>x.toString(16).padStart(2,'0')).join('');if(id===expected)fail();}return expected;}
async function verifyDenial(env:Env,admission:Admission,proof:unknown):Promise<boolean>{if(typeof proof!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof))return false;const denial=keyBytes(env.RESET_DENIAL_KEY),intent=keyBytes(env.INTENT_KEY);if(denial.every((v,i)=>v===intent[i]))return false;const key=await crypto.subtle.importKey('raw',denial,{name:'HMAC',hash:'SHA-256'},false,['verify']),tag=Uint8Array.from(proof.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16));return crypto.subtle.verify('HMAC',key,tag,enc.encode(JSON.stringify(['cygnus.identity-reset.denial.v1',admission.id,admission.kind,admission.epoch,admission.capability,admission.id])));}
const randomCapability=()=>`cap:v1:${Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('')}`;
const idValid=(id:unknown):id is string=>typeof id==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id);

/** Owns private admission capabilities; never persists a JWT or bearer token. */
export class IdentityResetRequests extends DurableObject<Env> {
 #busy=false;
 constructor(ctx:DurableObjectState,env:Env){super(ctx,env);ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS reset_requests (id TEXT PRIMARY KEY, capability TEXT NOT NULL, epoch INTEGER NOT NULL, action TEXT NOT NULL, phase TEXT NOT NULL)');}
 async processAuth(input:Input):Promise<{status:number;bodyJson:string|null}> {
  try{input=structuredClone(input);}catch{return fail();}
  if(this.env.RESET_ENABLED!=='true'||this.#busy||!input||!idValid(input.id)||!['login','lookup','revoke'].includes(input.action) || (input.action==='login'?(typeof input.role!=='string'||!input.role||input.role.length>256||typeof input.jwt!=='string'||!input.jwt||input.jwt.length>16384):(typeof input.token!=='string'||!tokenPattern.test(input.token))))fail();
  this.#busy=true;
  try{
   const expected=await ensureLifecycleKey(this.env);if(await this.env.BACKEND.checkConfiguration()!==expected)fail();const sql=this.ctx.storage.sql,first=await this.env.GATE.runningEpoch();if(!first||!Number.isSafeInteger(first.epoch)||first.epoch<1)fail();
   const admission:Admission={id:input.id,kind:kindFor(input.action),capability:randomCapability(),epoch:first.epoch};
   const tag=await intentTag(this.env.INTENT_KEY,admission,input.action);
   const body=JSON.stringify(['cygnus.identity-reset.intent.v1',input.id,input.action,admission.epoch,tag]),key=`identity-reset-intents/${input.id}.json`;
   this.ctx.storage.transactionSync(()=>{if(sql.exec('SELECT id FROM reset_requests LIMIT 4097').toArray().length>=4096||sql.exec('SELECT id FROM reset_requests WHERE id=?',input.id).toArray().length)fail();sql.exec("INSERT INTO reset_requests VALUES (?,?,?,?, 'intent')",input.id,admission.capability,admission.epoch,input.action);});
   try{await this.env.INTENTS.put(key,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* Exact readback resolves a lost acknowledgement. */}
   const object=await this.env.INTENTS.get(key);if(!object||object.size!==enc.encode(body).byteLength||await object.text()!==body)fail();
   sql.exec("UPDATE reset_requests SET phase='gate-dispatched' WHERE id=? AND phase='intent'",input.id);
   const opened=await this.env.GATE.begin({...admission,expectedEpoch:admission.epoch});
   if(!opened||opened.id!==admission.id||opened.kind!==admission.kind||opened.epoch!==admission.epoch||opened.capability!==admission.capability)fail();
   await this.env.GATE.assertEpoch(admission);
   sql.exec("UPDATE reset_requests SET phase='backend-dispatched' WHERE id=? AND phase='gate-dispatched'",input.id);
   let status:number,bodyResult:unknown;
   if(input.action==='login') {
    const result=await this.env.BACKEND.loginGated(input.role!,input.jwt!,input.id,admission);
    if(result?.outcome==='denied') {if(Object.keys(result).sort().join(',')!=='outcome,proof'||!await verifyDenial(this.env,admission,result.proof))fail();status=403;bodyResult={errors:['permission denied']};}
    else {if(!result||result.outcome!=='issued'||Object.keys(result).sort().join(',')!=='auth,outcome')fail();const auth=result.auth;
     if(!auth||typeof auth.client_token!=='string'||!tokenPattern.test(auth.client_token)||!Number.isSafeInteger(auth.lease_duration)||auth.lease_duration<1||auth.lease_duration>3600||auth.renewable!==false||!Array.isArray(auth.policies)||auth.policies.length!==1||auth.policies[0]!==input.role||!auth.metadata||auth.metadata.role!==input.role||typeof auth.metadata.subject!=='string'||!auth.metadata.subject||auth.metadata.subject.length>4096)fail();
     status=200;bodyResult={auth:{client_token:auth.client_token,lease_duration:auth.lease_duration,renewable:false,policies:[auth.metadata.role],metadata:{role:auth.metadata.role,subject:auth.metadata.subject}}};}
   }else{
    const identity=input.action==='lookup'?await this.env.BACKEND.lookupGated(input.token!,admission):null;
    if(input.action==='revoke') {const revoked=await this.env.BACKEND.revokeGated(input.token!,input.id,admission);if(revoked!==true){status=403;bodyResult={errors:['permission denied']};}else{status=204;bodyResult=null;}}
    else if(!identity) {status=403;bodyResult={errors:['permission denied']};}
    else if(typeof identity.role!=='string'||!identity.role||identity.role.length>256||typeof identity.subject!=='string'||!identity.subject||identity.subject.length>4096||!Number.isFinite(identity.expiresAt)||identity.expiresAt<=Date.now())fail();
    else {status=200;bodyResult={data:{policies:[identity.role],meta:{role:identity.role,subject:identity.subject},expire_time:new Date(identity.expiresAt).toISOString()}};}
   }
   await this.env.GATE.assertEpoch(admission);await this.env.GATE.finish(admission);
   sql.exec("UPDATE reset_requests SET phase='gate-finished' WHERE id=? AND phase='backend-dispatched'",input.id);
   const end=await this.env.GATE.runningEpoch();if(!end||end.epoch!==admission.epoch)fail();
   return {status,bodyJson:bodyResult===null?null:JSON.stringify(bodyResult)};
  } finally {this.#busy=false;}
 }
 /** Local records and gate reports cannot prove the backend stopped. */
 async inspect(input:{id:string}):Promise<{id:string;localPhase:string;gate:unknown;quiescenceVerified:false;activationAuthorized:false}> {
  if(!input||!idValid(input.id))fail();const rows=this.ctx.storage.sql.exec<{id:string;capability:string;epoch:number;action:string;phase:string}>('SELECT id,capability,epoch,action,phase FROM reset_requests WHERE id=?',input.id).toArray();
  if(rows.length!==1)fail();const row=rows[0];
  if(!Number.isSafeInteger(row.epoch)||row.epoch<1||!/^cap:v1:[0-9a-f]{64}$/.test(row.capability)||!['login','lookup','revoke'].includes(row.action)||!['intent','gate-dispatched','backend-dispatched','gate-finished'].includes(row.phase))fail();
  const kind=kindFor(row.action),tag=await intentTag(this.env.INTENT_KEY,{id:row.id,kind,capability:row.capability,epoch:row.epoch},row.action),expected=JSON.stringify(['cygnus.identity-reset.intent.v1',row.id,row.action,row.epoch,tag]);
  const object=await this.env.INTENTS.get(`identity-reset-intents/${row.id}.json`);if(!object||object.size!==enc.encode(expected).byteLength||await object.text()!==expected)fail();
  const gate=await this.env.GATE.reconcile({id:row.id,kind,capability:row.capability});
  return {id:row.id,localPhase:row.phase,gate,quiescenceVerified:false,activationAuthorized:false};
 }
 list(input:{after?:string;limit:number}):{items:Array<{id:string;localPhase:string}>;more:boolean;quiescenceVerified:false} {
  if(!input||!Number.isSafeInteger(input.limit)||input.limit<1||input.limit>100||(input.after!==undefined&&!idValid(input.after)))fail();
  const rows=this.ctx.storage.sql.exec<{id:string;phase:string}>("SELECT id,phase FROM reset_requests WHERE id>? ORDER BY id LIMIT ?",input.after??'',input.limit+1).toArray();
  if(rows.some(row=>!idValid(row.id)||!['intent','gate-dispatched','backend-dispatched','gate-finished'].includes(row.phase)))fail();
  return {items:rows.slice(0,input.limit).map(row=>({id:row.id,localPhase:row.phase})),more:rows.length>input.limit,quiescenceVerified:false};
 }
}

async function jsonBounded(request:Request):Promise<Record<string,unknown>> {if(!request.body)fail();const reader=request.body.getReader(),chunks:Uint8Array[]=[];let size=0;for(;;){const chunk=await reader.read();if(chunk.done)break;size+=chunk.value.byteLength;if(size>20_000){await reader.cancel();fail();}chunks.push(chunk.value);}const bytes=new Uint8Array(size);let pos=0;for(const chunk of chunks){bytes.set(chunk,pos);pos+=chunk.length;}let value:unknown;try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{return fail();}if(!value||typeof value!=='object'||Array.isArray(value))fail();return value as Record<string,unknown>;}
function response(status:number,body?:unknown):Response{return new Response(status===204?null:JSON.stringify(body),{status,headers:{'content-type':'application/json','cache-control':'no-store'}});}
/** Private recovery interface; no completion, activation, or release methods. */
export class IdentityResetRecovery extends WorkerEntrypoint<Env> {inspect(input:{id:string}){return this.env.REQUESTS.getByName('default').inspect(input);} list(input:{after?:string;limit:number}){return this.env.REQUESTS.getByName('default').list(input);}}
export default {async fetch(request:Request,env:Env):Promise<Response>{
 const id=crypto.randomUUID();let input:Input;
 try{if(env.RESET_ENABLED!=='true')fail();const path=new URL(request.url).pathname;
  if(path==='/v1/auth/jwt/login'&&(request.method==='POST'||request.method==='PUT')){const body=await jsonBounded(request);if(typeof body.role!=='string'||!body.role||body.role.length>256||typeof body.jwt!=='string'||!body.jwt||body.jwt.length>16384)return response(400,{errors:['invalid request']});input={id,action:'login',role:body.role,jwt:body.jwt};}
  else if(path==='/v1/auth/token/lookup-self'&&request.method==='GET'){const token=request.headers.get('x-vault-token')??'';if(!tokenPattern.test(token))return response(403,{errors:['permission denied']});input={id,action:'lookup',token};}
  else if(path==='/v1/auth/token/revoke-self'&&['POST','PUT'].includes(request.method)){const token=request.headers.get('x-vault-token')??'';if(!tokenPattern.test(token))return response(403,{errors:['permission denied']});input={id,action:'revoke',token};}
  else return response(404,{errors:['unsupported path']});
  const result=await env.REQUESTS.getByName('default').processAuth(input);const body=result.bodyJson===null?undefined:JSON.parse(result.bodyJson) as Record<string,unknown>;return response(result.status,body===undefined?undefined:{request_id:id,lease_id:'',renewable:false,lease_duration:0,data:null,wrap_info:null,warnings:null,auth:null,...body});
 }catch{return response(503,{request_id:id,errors:['service unavailable']});}
}};
