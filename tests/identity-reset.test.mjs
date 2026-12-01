import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import ts from 'typescript';
import * as jose from 'jose';

globalThis.ResetBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},url=value=>`data:text/javascript;base64,${Buffer.from(value).toString('base64')}`;
const compile=source=>ts.transpileModule(source,options).outputText,read=async path=>await readFile(new URL(path,import.meta.url),'utf8');
const {publicKey,privateKey}=await jose.generateKeyPair('ES256',{extractable:true}),jwk=await jose.exportJWK(publicKey);jwk.kid='key';
globalThis.resetJose={...jose,createRemoteJWKSet:()=>jose.createLocalJWKSet({keys:[jwk]})};
const base=compile((await read('../services/identity/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.ResetBase,WorkerEntrypoint=globalThis.ResetBase;').replace("import { createRemoteJWKSet, jwtVerify } from 'jose';",'const {createRemoteJWKSet,jwtVerify}=globalThis.resetJose;'));
const {default:LegacyIdentity,TokenRecord:LegacyRecord}=await import(url(base));
const backendSource=compile((await read('../services/identity-reset-backend/src/index.ts')).replace("'../../identity/src/index'",`'${url(base)}'`));
const {default:Backend,TokenRecord:ResetRecord}=await import(url(backendSource));
const lifecycleSource=compile((await read('../services/identity-reset-lifecycle/src/index.ts')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.ResetBase;'));
const {IdentityLifecycle}=await import(url(lifecycleSource));
const routeSource=compile((await read('../services/identity-reset/src/index.ts')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.ResetBase,WorkerEntrypoint=globalThis.ResetBase;'));
const {default:route,IdentityResetRequests}=await import(url(routeSource));
const controlCode=compile(await read('../services/shared/v2-operations-control.ts'));
const {V2OperationsControl}=await import(url(controlCode));
function storage(){const db=new DatabaseSync(':memory:');return {db,sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows};}},transactionSync(fn){db.exec('BEGIN');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}},async setAlarm(){}};}
function bucket(){const map=new Map();return {map,async put(k,v){if(map.has(k))return null;map.set(k,v);return {};},async get(k){const body=map.get(k);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async head(k){return map.has(k)?{}:null;},async list({prefix}){return {objects:[...map.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};}};}
async function runningGate(){
 const store=storage(),archive=bucket(),historyKey=Buffer.alloc(32,11).toString('base64'),config={controlId:'control',targetNamespace:'sha256:'+'a'.repeat(64),historyKey,admissionKey:Buffer.alloc(32,12).toString('base64')};
 const history={async current(){return {revision:1,digest:'hmac-sha256:v2:'+'b'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}},control=new V2OperationsControl(store,archive,history,config);await control.bootstrap();
 // Synthetic activation for local tests only; production exposes no activation.
 const before=JSON.parse(store.db.prepare('SELECT state FROM v2_control WHERE id=1').get().state),fields=['cygnus.v2-operations.control-event.v2','control',config.targetNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
 const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
 archive.map.set('v2-control/control/0000000000000001.json',body);store.db.prepare('UPDATE v2_control SET state=? WHERE id=1').run(JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
 return {control,store,archive};
}
function operations(){const registry=new Set();return {async status(){return {epoch:1,maintenance:false};},async begin(){},async finish(){},async registerToken({id}){registry.add(id);},async registerExistingToken({id}){return registry.has(id);},async hasRegisteredToken({id}){return registry.has(id);},async endTokenWrite(){}};}
function namespace(Record,env){const map=new Map();return {map,idFromName:name=>({name,toString:()=>name}),get(id){return this.getByName(id.name);},getByName(name){if(!map.has(name))map.set(name,new Record({storage:storage(),id:{toString:()=>name}},env));return map.get(name);}};}
async function fixture(){
 const {control,store,archive}=await runningGate(),proof={assertEpoch:x=>control.assertIdentity(x)},ops=operations(),claims=bucket(),lifecycleJournal=bucket(),recordEnv={OPERATIONS:ops,AUDIT:{async record(){}},RESET_ENABLED:'true',IDENTITY_PROOF:proof,RESET_TOKEN_KEY:Buffer.alloc(32,21).toString('base64'),RESET_ISSUE_KEY:Buffer.alloc(32,23).toString('base64'),RESET_CLAIM_KEY:Buffer.alloc(32,24).toString('base64'),RESET_ACCESS_KEY:Buffer.alloc(32,25).toString('base64'),RESET_DENIAL_KEY:Buffer.alloc(32,26).toString('base64'),RESET_CLAIMS:claims};
 recordEnv.LIFECYCLE=new IdentityLifecycle({}, {LIFECYCLE_ENABLED:'true',LIFECYCLE_JOURNAL:lifecycleJournal,LIFECYCLE_KEY:Buffer.alloc(32,27).toString('base64'),RESET_ISSUE_KEY:recordEnv.RESET_ISSUE_KEY,RESET_ACCESS_KEY:recordEnv.RESET_ACCESS_KEY,IDENTITY_PROOF:proof});
 const tokens=namespace(ResetRecord,recordEnv),role={issuer:'https://issuer.example',audience:'cygnus',jwksUri:'https://issuer.example/jwks',boundClaims:{team:'ops'},ttlSeconds:300};
 const backend=new Backend({}, {...recordEnv,TOKENS:tokens,JWT_ROLES:JSON.stringify({ops:role}),OPERATOR_ROLES:'{}'});
 const gate={runningEpoch:()=>control.runningEpoch(),begin:x=>control.beginIdentity(x),assertEpoch:x=>control.assertIdentity(x),finish:x=>control.finishIdentity(x),reconcile:x=>control.reconcileIdentity(x)};
 const requestsStore=storage(),intents=bucket(),requestEnv={RESET_ENABLED:'true',INTENT_KEY:Buffer.alloc(32,22).toString('base64'),RESET_DENIAL_KEY:Buffer.alloc(32,26).toString('base64'),INTENTS:intents,LIFECYCLE:recordEnv.LIFECYCLE,GATE:gate,BACKEND:backend};
 const requests=new IdentityResetRequests({storage:requestsStore},requestEnv),env={...requestEnv,REQUESTS:{getByName:()=>requests}};
 const jwt=await new jose.SignJWT({team:'ops'}).setProtectedHeader({alg:'ES256',kid:'key'}).setIssuer(role.issuer).setAudience(role.audience).setSubject('worker').setExpirationTime('5m').sign(privateKey);
 const call=(path,method='GET',body,token)=>route.fetch(new Request('https://example.test'+path,{method,headers:token?{'X-Vault-Token':token}:{},...(body?{body:JSON.stringify(body)}:{})}),env);
 return {control,store,archive,backend,tokens,gate,requests,requestsStore,intents,claims,lifecycleJournal,requestEnv,env,jwt,call};
}

test('immutable lifecycle revocation fences a restored token row',async()=>{
 const f=await fixture();const login=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt});assert.equal(login.status,200);const token=(await login.json()).auth.client_token;
 const record=[...f.tokens.map.values()][0],saved=record.ctx.storage.db.prepare('SELECT id,role,subject,expires_at,epoch FROM token').get();
 assert.equal((await f.call('/v1/auth/token/revoke-self','POST',null,token)).status,204);
 record.ctx.storage.db.prepare('INSERT INTO token VALUES (?,?,?,?,?)').run(saved.id,saved.role,saved.subject,saved.expires_at,saved.epoch);
 assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,403);
 assert.equal(JSON.stringify([...f.lifecycleJournal.map.values()]).includes(token),false);
});

test('an unacknowledged lifecycle write never reissues or permits a restored revocation',async()=>{
 const f=await fixture(),put=f.lifecycleJournal.put;let first=true;
 f.lifecycleJournal.put=async(...args)=>{const result=await put(...args);if(first){first=false;throw Error('lost acknowledgement');}return result;};
 assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt})).status,503);
 assert.equal(f.lifecycleJournal.map.size,1);assert.equal((await f.control.status()).outstanding,1);
 assert.equal([...f.tokens.map.values()][0].ctx.storage.db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='token'").get().n,0);
 const g=await fixture(),login=await g.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:g.jwt});const token=(await login.json()).auth.client_token,original=g.lifecycleJournal.put;
 g.lifecycleJournal.put=async(...args)=>{const result=await original(...args);if(args[0].endsWith('/revoke.json'))throw Error('lost acknowledgement');return result;};
 assert.equal((await g.call('/v1/auth/token/revoke-self','POST',null,token)).status,503);
 assert.equal((await g.control.status()).outstanding,1);assert.equal([...g.lifecycleJournal.map.keys()].some(x=>x.endsWith('/revoke.json')),true);
 assert.equal([...g.tokens.map.values()][0].ctx.storage.db.prepare('SELECT count(*) n FROM token').get().n,1);
});

test('altered lifecycle issue evidence fails closed and an altered revocation never restores access',async()=>{
 const f=await fixture(),login=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt}),token=(await login.json()).auth.client_token;
 const issue=[...f.lifecycleJournal.map.keys()].find(x=>x.endsWith('/issue.json')),original=f.lifecycleJournal.map.get(issue);
 f.lifecycleJournal.map.set(issue,original.replace(/.$/,' '));assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,503);
 const g=await fixture(),next=await g.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:g.jwt}),nextToken=(await next.json()).auth.client_token;
 const record=[...g.tokens.map.values()][0],saved=record.ctx.storage.db.prepare('SELECT id,role,subject,expires_at,epoch FROM token').get();
 assert.equal((await g.call('/v1/auth/token/revoke-self','POST',null,nextToken)).status,204);
 const key=[...g.lifecycleJournal.map.keys()].find(x=>x.endsWith('/revoke.json'));g.lifecycleJournal.map.set(key,'corrupted');
 record.ctx.storage.db.prepare('INSERT INTO token VALUES (?,?,?,?,?)').run(saved.id,saved.role,saved.subject,saved.expires_at,saved.epoch);
 assert.equal((await g.call('/v1/auth/token/lookup-self','GET',null,nextToken)).status,403);
});

test('lifecycle key is distinct from each Identity key before allocating an admission',async()=>{
 for(const name of ['RESET_TOKEN_KEY','RESET_ISSUE_KEY','RESET_ACCESS_KEY','RESET_CLAIM_KEY','RESET_DENIAL_KEY','INTENT_KEY']){
  const f=await fixture(),key=name==='INTENT_KEY'?f.requestEnv.INTENT_KEY:f.backend.env[name];
  f.requestEnv.LIFECYCLE.env.LIFECYCLE_KEY=key;
  assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt})).status,503,name);
  assert.equal((await f.control.status()).outstanding,0,name);assert.equal(f.requestsStore.db.prepare('SELECT count(*) n FROM reset_requests').get().n,0,name);
 }
});

test('mismatched lifecycle bindings are rejected before admission',async()=>{
 const f=await fixture();f.requestEnv.LIFECYCLE=new IdentityLifecycle({}, {...f.backend.env.LIFECYCLE.env,LIFECYCLE_KEY:Buffer.alloc(32,28).toString('base64')});
 assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt})).status,503);
 assert.equal((await f.control.status()).outstanding,0);assert.equal(f.requestsStore.db.prepare('SELECT count(*) n FROM reset_requests').get().n,0);
});

test('lifecycle rejects an altered local identity and proofs for another token object',async()=>{
 const f=await fixture(),login=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt}),token=(await login.json()).auth.client_token;
 const record=[...f.tokens.map.values()][0],sql=record.ctx.storage.db;sql.prepare('UPDATE token SET role=?').run('admin');
 assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,503);
 const g=await fixture(),good=await g.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:g.jwt});await good.json();
 const obj=[...g.tokens.map.values()][0],row=obj.ctx.storage.db.prepare('SELECT role,subject,expires_at,epoch FROM token').get(),identity={role:row.role,subject:row.subject,expiresAt:row.expires_at,epoch:row.epoch};
 const id=crypto.randomUUID(),admission=await g.control.beginIdentity({id,kind:'identity-reset-lookup',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:2});
 const key=await crypto.subtle.importKey('raw',Buffer.alloc(32,25),{name:'HMAC',hash:'SHA-256'},false,['sign']),fields=['cygnus.identity-reset.access-proof.v1',obj.ctx.id.toString(),admission.id,admission.kind,admission.epoch,admission.capability],proof='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
 assert.equal(await g.requestEnv.LIFECYCLE.live({objectId:obj.ctx.id.toString(),identity,admission,proof}),true);
 await assert.rejects(g.requestEnv.LIFECYCLE.live({objectId:'f'.repeat(64),identity,admission,proof}),/unavailable/);
 await g.control.finishIdentity(admission);
});

test('fresh gated Identity route mints disjoint tokens and preserves v1 rejection',async()=>{
 const f=await fixture();
 for(const method of ['login','lookup','revoke','verifyOperator','bridgeCutoverState','scheduled'])await assert.rejects(f.backend[method](),/unavailable/);
 for(const method of ['mintToken','acceptsToken','verifyWorkload'])assert.equal(f.backend[method],undefined);
 let res=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt});assert.equal(res.status,200);const token=(await res.json()).auth.client_token;
 assert.match(token,/^cyg2\.[0-9a-f]{64}\.[0-9a-f]{64}$/);const nonce=token.split('.')[1];
 res=await f.call('/v1/auth/token/lookup-self','GET',null,token);assert.equal(res.status,200);assert.equal((await res.json()).data.meta.subject,'worker');
 assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,'hvs.'+nonce)).status,403);
 assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token.slice(0,-1)+(token.endsWith('0')?'1':'0'))).status,403);
 const legacyOps=operations(),legacyTokens=namespace(LegacyRecord,{OPERATIONS:legacyOps,AUDIT:{async record(){}}}),legacy=new LegacyIdentity({}, {TOKENS:legacyTokens,OPERATIONS:legacyOps});
 assert.equal(await legacy.lookup(token),null);assert.equal(await legacy.lookup('hvs.'+nonce),null);
 const record=[...f.tokens.map.values()][0];await assert.rejects(record.lookup(),/unavailable/);await assert.rejects(record.issue({role:'x',subject:'y',expiresAt:Date.now()+10000},'x'),/unavailable/);await assert.rejects(record.revoke('x'),/unavailable/);
 assert.equal((await f.call('/v1/auth/token/revoke-self','POST',null,token)).status,204);assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,403);
 const journal=JSON.stringify([...f.intents.map.values()]),db=JSON.stringify(f.requestsStore.db.prepare('SELECT * FROM reset_requests').all());
 assert.equal(journal.includes(token)||journal.includes(f.jwt)||db.includes(token)||db.includes(f.jwt),false);assert.equal((await f.control.status()).outstanding,0);
});

test('lost admission acknowledgement retains recoverable capability and never dispatches backend',async()=>{
 const f=await fixture(),begin=f.gate.begin;let calls=0;f.gate.begin=async x=>{await begin(x);throw Error('lost');};
 f.requestEnv.BACKEND={checkConfiguration:()=>f.backend.checkConfiguration(),async loginGated(){calls++;throw Error('unexpected');}};
 const response=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt}),result=await response.json();assert.equal(response.status,503);assert.equal(calls,0);
 const listed=f.requests.list({limit:10});assert.equal(listed.items.length,1);assert.equal(listed.items[0].id,result.request_id);assert.equal(listed.quiescenceVerified,false);
 const observed=await f.requests.inspect({id:result.request_id});assert.equal(observed.localPhase,'gate-dispatched');assert.equal(observed.gate.state,'active');assert.equal(observed.quiescenceVerified,false);assert.equal((await f.control.status()).outstanding,1);
 assert.equal(JSON.stringify(observed).includes('cap:v1:'),false);
});

test('identity actions and JWT-derived issuance are bound to an exact single-use admission',async()=>{
 const f=await fixture(),cap='cap:v1:'+'a'.repeat(64),id=crypto.randomUUID(),lookup=await f.control.beginIdentity({id,kind:'identity-reset-lookup',capability:cap,expectedEpoch:2});
 const object=f.tokens.getByName('f'.repeat(64));
 await assert.rejects(f.backend.loginGated('ops',f.jwt,id,lookup),/unavailable/);
 await assert.rejects(f.backend.revokeGated('cyg2.'+'a'.repeat(64)+'.'+'b'.repeat(64),id,lookup),/unavailable/);
 await assert.rejects(object.issue({role:'admin',subject:'forged',expiresAt:Date.now()+60000,epoch:1},id,lookup),/unavailable/);
 await f.control.finishIdentity(lookup);
 const loginId=crypto.randomUUID(),login=await f.control.beginIdentity({id:loginId,kind:'identity-reset-login',capability:cap,expectedEpoch:2});
 await assert.rejects(object.issue({role:'admin',subject:'forged',expiresAt:Date.now()+60000,epoch:1},loginId,login,'hmac-sha256:v2:'+'0'.repeat(64)),/unavailable/);
 await assert.rejects(f.backend.loginGated('ops',f.jwt,'wrong-request',login),/unavailable/);
 const issued=await f.backend.loginGated('ops',f.jwt,loginId,login);assert.equal(issued.outcome,'issued');assert.match(issued.auth.client_token,/^cyg2\./);
 await assert.rejects(f.backend.loginGated('ops',f.jwt,loginId,login),/unavailable/);
 assert.equal(f.claims.map.size,1);await f.control.finishIdentity(login);
});

test('lost dispatch claim acknowledgement never repeats backend issuance',async()=>{
 const f=await fixture(),cap='cap:v1:'+'b'.repeat(64),id=crypto.randomUUID(),admission=await f.control.beginIdentity({id,kind:'identity-reset-login',capability:cap,expectedEpoch:2}),put=f.claims.put;
 f.claims.put=async(...args)=>{await put(...args);throw Error('lost');};
 await assert.rejects(f.backend.loginGated('ops',f.jwt,id,admission));assert.equal(f.claims.map.size,1);assert.equal(f.tokens.map.size,0);
 f.claims.put=put;await assert.rejects(f.backend.loginGated('ops',f.jwt,id,admission),/unavailable/);assert.equal(f.tokens.map.size,0);assert.equal((await f.control.status()).outstanding,1);
});

test('lost backend acknowledgement preserves the admission without replaying issuance',async()=>{
 const f=await fixture(),login=f.backend.loginGated.bind(f.backend);let calls=0;
 f.requestEnv.BACKEND={checkConfiguration:()=>f.backend.checkConfiguration(),async loginGated(...args){calls++;await login(...args);throw Error('lost');}};
 const response=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt}),body=await response.json();assert.equal(response.status,503);assert.equal(calls,1);assert.equal(f.claims.map.size,1);assert.equal(f.tokens.map.size,1);
 const observed=await f.requests.inspect({id:body.request_id});assert.equal(observed.localPhase,'backend-dispatched');assert.equal(observed.gate.state,'active');assert.equal(observed.quiescenceVerified,false);assert.equal((await f.control.status()).outstanding,1);
});

test('a valid token-object proof cannot be replayed against another target',async()=>{
 const f=await fixture(),res=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt});assert.equal(res.status,200);
 const token=(await res.json()).auth.client_token,record=[...f.tokens.map.values()][0],other=f.tokens.getByName('f'.repeat(64)),capability='cap:v1:'+'c'.repeat(64);
 const proof=async admission=>{const key=await crypto.subtle.importKey('raw',Buffer.alloc(32,25),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.identity-reset.access-proof.v1',record.ctx.id.toString(),admission.id,admission.kind,admission.epoch,admission.capability])))).toString('hex');};
 for(const kind of ['identity-reset-lookup','identity-reset-revoke']) {
  const id=crypto.randomUUID(),admission=await f.control.beginIdentity({id,kind,capability,expectedEpoch:2}),tag=await proof(admission);
  if(kind==='identity-reset-lookup'){assert.equal((await record.lookup(admission,tag)).subject,'worker');await assert.rejects(other.lookup(admission,tag),/unavailable/);}
  else {await assert.rejects(other.revoke(id,admission,tag),/unavailable/);assert.equal(await record.revoke(id,admission,tag),true);}
  await f.control.finishIdentity(admission);
 }
 assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,403);
});

test('feature flags and journal rollback fail closed',async()=>{
 const f=await fixture();f.env.RESET_ENABLED='false';assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt})).status,503);assert.equal(f.requestsStore.db.prepare('SELECT count(*) AS n FROM reset_requests').get().n,0);
 f.env.RESET_ENABLED='true';f.archive.map.delete('v2-control/control/0000000000000001.json');assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt})).status,503);assert.equal(f.requestsStore.db.prepare('SELECT count(*) AS n FROM reset_requests').get().n,0);
});

test('authenticated pre-mutation JWT denial drains the gate; forged or uncertain denial does not',async()=>{
 const f=await fixture(),bad=await new jose.SignJWT({team:'other'}).setProtectedHeader({alg:'ES256',kid:'key'}).setIssuer('https://issuer.example').setAudience('cygnus').setSubject('worker').setExpirationTime('5m').sign(privateKey);
 assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:bad})).status,403);assert.equal((await f.control.status()).outstanding,0);assert.equal(f.tokens.map.size,0);
 const oversized=await new jose.SignJWT({team:'ops'}).setProtectedHeader({alg:'ES256',kid:'key'}).setIssuer('https://issuer.example').setAudience('cygnus').setSubject('s'.repeat(4097)).setExpirationTime('5m').sign(privateKey);
 assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:oversized})).status,403);assert.equal((await f.control.status()).outstanding,0);assert.equal(f.tokens.map.size,0);
 assert.equal((await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt})).status,200);assert.equal((await f.control.status()).outstanding,0);
 const forged=await fixture();forged.requestEnv.BACKEND={checkConfiguration:()=>forged.backend.checkConfiguration(),async loginGated(){return {outcome:'denied',proof:'hmac-sha256:v2:'+'0'.repeat(64)};}};
 assert.equal((await forged.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:forged.jwt})).status,503);assert.equal((await forged.control.status()).outstanding,1);
});

test('v2 epoch advance invalidates previously issued tokens even if private registry epoch stays unchanged',async()=>{
 const f=await fixture(),response=await f.call('/v1/auth/jwt/login','POST',{role:'ops',jwt:f.jwt});assert.equal(response.status,200);const token=(await response.json()).auth.client_token;
 assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,200);
 const paused=await f.control.pause();assert.equal(paused.epoch,3);assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,503);
 const before=JSON.parse(f.store.db.prepare('SELECT state FROM v2_control WHERE id=1').get().state),seq=before.seq+1;
 // Synthetic resume only; the real v2 control exposes no release operation.
 const fields=['cygnus.v2-operations.control-event.v2','control','sha256:'+'a'.repeat(64),seq,before.head,'test-activation',{},[before.epoch,false,before.outstanding,before.totalAdmissions,null,before.admissionSet]],key=await crypto.subtle.importKey('raw',Buffer.alloc(32,11),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
 f.archive.map.set(`v2-control/control/${String(seq).padStart(16,'0')}.json`,body);f.store.db.prepare('UPDATE v2_control SET state=? WHERE id=1').run(JSON.stringify({...before,seq,maintenance:false,head:digest,lastBody:body}));
 assert.equal((await f.call('/v1/auth/token/lookup-self','GET',null,token)).status,403);
});
