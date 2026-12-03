import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('workerd reset route uses the real control and denies direct backend and object RPCs',async()=>{
 const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async(path,replace=[])=>{let source=await readFile(new URL(path,import.meta.url),'utf8');for(const [from,to] of replace)source=source.replace(from,to);return ts.transpileModule(source,options).outputText;};
 const controlMain=await load('../services/v2-control/src/index.ts',[["'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'"]]);
 const identityMain=await load('../services/identity/src/index.ts',[["from 'jose'","from './fake-jose.js'"]]);
 const backendMain=await load('../services/identity-reset-backend/src/index.ts',[["'../../identity/src/index'","'../../identity/src/index.js'"]]);
 const lifecycleMain=await load('../services/identity-reset-lifecycle/src/index.ts');
 const fakeJose=`export function createRemoteJWKSet(){return null;} export async function jwtVerify(jwt){if(jwt!=='fixture-jwt'){const e=Error('invalid');e.code='ERR_JWT_EXPIRED';throw e;}return {payload:{iss:'https://issuer.example',aud:'cygnus',sub:'worker',exp:Math.floor(Date.now()/1000)+300,team:'ops'}};}`;
 const fake=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:'+'b'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}} export class Ops extends WorkerEntrypoint{status(){return {epoch:1,maintenance:false};}begin(){}finish(){}registerToken(){}registerExistingToken(){return true;}hasRegisteredToken(){return true;}endTokenWrite(){}} export class Audit extends WorkerEntrypoint{record(){}} export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{const target=x.object?env.TOKENS.getByName(x.objectName||'direct'):env[x.binding||'BACKEND'];return Response.json({ok:true,result:await target[x.method](...(x.args||[]))});}catch(e){return Response.json({ok:false,error:String(e)});}}};`;
 const historyKey=Buffer.alloc(32,11).toString('base64'),targetNamespace='sha256:'+'a'.repeat(64),role={issuer:'https://issuer.example',audience:'cygnus',jwksUri:'https://issuer.example/jwks',boundClaims:{team:'ops'},ttlSeconds:300};
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'fake',compatibilityDate:'2026-11-30',modules:true,script:fake},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:controlMain},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:Buffer.alloc(32,12).toString('base64')},serviceBindings:{HISTORY:{name:'fake',entrypoint:'History'}}},
  {name:'lifecycle',compatibilityDate:'2026-11-30',modules:true,script:lifecycleMain,r2Buckets:{LIFECYCLE_JOURNAL:'lifecycle'},bindings:{LIFECYCLE_ENABLED:'true',LIFECYCLE_KEY:Buffer.alloc(32,27).toString('base64'),RESET_ISSUE_KEY:Buffer.alloc(32,23).toString('base64'),RESET_ACCESS_KEY:Buffer.alloc(32,25).toString('base64')},serviceBindings:{IDENTITY_PROOF:{name:'control',entrypoint:'V2IdentityProof'}}},
  {name:'backend',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/identity-reset-backend/src/index.js',contents:backendMain},{type:'ESModule',path:'services/identity/src/index.js',contents:identityMain},{type:'ESModule',path:'services/identity/src/fake-jose.js',contents:fakeJose}],durableObjects:{TOKENS:{className:'TokenRecord',useSQLite:true}},r2Buckets:{RESET_CLAIMS:'reset-claims'},bindings:{RESET_ENABLED:'true',RESET_TOKEN_KEY:Buffer.alloc(32,21).toString('base64'),RESET_ISSUE_KEY:Buffer.alloc(32,23).toString('base64'),RESET_CLAIM_KEY:Buffer.alloc(32,24).toString('base64'),RESET_ACCESS_KEY:Buffer.alloc(32,25).toString('base64'),RESET_DENIAL_KEY:Buffer.alloc(32,26).toString('base64'),JWT_ROLES:JSON.stringify({ops:role}),OPERATOR_ROLES:'{}'},serviceBindings:{IDENTITY_PROOF:{name:'control',entrypoint:'V2IdentityProof'},LIFECYCLE:{name:'lifecycle',entrypoint:'IdentityLifecycle'},OPERATIONS:{name:'fake',entrypoint:'Ops'},AUDIT:{name:'fake',entrypoint:'Audit'}}},
  {name:'reset',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/identity-reset/src/index.js',contents:await load('../services/identity-reset/src/index.ts')}],durableObjects:{REQUESTS:{className:'IdentityResetRequests',useSQLite:true}},r2Buckets:{INTENTS:'identity-intents'},bindings:{RESET_ENABLED:'true',INTENT_KEY:Buffer.alloc(32,22).toString('base64'),RESET_DENIAL_KEY:Buffer.alloc(32,26).toString('base64')},serviceBindings:{LIFECYCLE:{name:'lifecycle',entrypoint:'IdentityLifecycle'},GATE:{name:'control',entrypoint:'V2IdentityAdmissions'},BACKEND:'backend'}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,durableObjects:{TOKENS:{className:'TokenRecord',scriptName:'backend'}},serviceBindings:{BACKEND:'backend',BOOT:{name:'control',entrypoint:'V2OperationsBootstrap'},GATE:{name:'control',entrypoint:'V2IdentityAdmissions'}}},
 ]}));
 try{
  const clientWorker=await mf.getWorker('client'),direct=async(method,args=[],object=false,binding,objectName)=>await(await clientWorker.fetch('http://local/',{method:'POST',body:JSON.stringify({method,args,object,binding,objectName})})).json();
  for(const method of ['login','lookup','revoke','verifyOperator','bridgeCutoverState','scheduled','mintToken','acceptsToken','verifyWorkload'])assert.equal((await direct(method)).ok,false,method);
  for(const method of ['issue','lookup','revoke','hasSchema','ensureSchema','rearmOutbox','bridgeCutoverState'])assert.equal((await direct(method,[],true)).ok,false,method);
  assert.equal((await direct('bootstrap',[],false,'BOOT')).ok,true);
  const gateStore=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'});
  const before=JSON.parse((await gateStore.exec('SELECT state FROM v2_control WHERE id=1'))[0].state),fields=['cygnus.v2-operations.control-event.v2','control',targetNamespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
  const k=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
  await (await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/control/0000000000000001.json',body);await gateStore.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
  const worker=await mf.getWorker('reset');let response=await worker.fetch('https://local/v1/auth/jwt/login',{method:'POST',body:JSON.stringify({role:'ops',jwt:'expired-jwt'})});assert.equal(response.status,403,await response.clone().text());
  response=await worker.fetch('https://local/v1/auth/jwt/login',{method:'POST',body:JSON.stringify({role:'ops',jwt:'fixture-jwt'})});assert.equal(response.status,200,await response.clone().text());const token=(await response.json()).auth.client_token;assert.match(token,/^cyg2\.[0-9a-f]{64}\.[0-9a-f]{64}$/);
  response=await worker.fetch('https://local/v1/auth/token/lookup-self',{headers:{'X-Vault-Token':token}});assert.equal(response.status,200,await response.clone().text());
  response=await worker.fetch('https://local/v1/auth/token/lookup-self',{headers:{'X-Vault-Token':'hvs.'+token.split('.')[1]}});assert.equal(response.status,403);
  const name=Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token))).toString('hex'),namespace=await mf.getDurableObjectNamespace('TOKENS','backend'),objectId=namespace.idFromName(name).toString(),capability='cap:v1:'+'c'.repeat(64);
  for(const kind of ['identity-reset-lookup','identity-reset-revoke']) {
   const id=crypto.randomUUID(),opened=await direct('begin',[{id,kind,capability,expectedEpoch:2}],false,'GATE');assert.equal(opened.ok,true,opened.error);const admission=opened.result;
   const key=await crypto.subtle.importKey('raw',Buffer.alloc(32,25),{name:'HMAC',hash:'SHA-256'},false,['sign']),tag='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.identity-reset.access-proof.v1',objectId,id,kind,admission.epoch,capability])))).toString('hex');
   if(kind==='identity-reset-lookup'){assert.equal((await direct('lookup',[admission,tag],true,undefined,name)).ok,true);assert.equal((await direct('lookup',[admission,tag],true,undefined,'other-target')).ok,false);assert.equal((await direct('loginGated',['ops','fixture-jwt',id,admission])).ok,false);}
   else assert.equal((await direct('revoke',[id,admission,tag],true,undefined,'other-target')).ok,false);
   assert.equal((await direct('finish',[admission],false,'GATE')).ok,true);
  }
  const loginId=crypto.randomUUID(),opened=await direct('begin',[{id:loginId,kind:'identity-reset-login',capability,expectedEpoch:2}],false,'GATE');assert.equal(opened.ok,true);
  assert.equal((await direct('issue',[{role:'admin',subject:'forged',expiresAt:Date.now()+60000,epoch:2},loginId,opened.result,'hmac-sha256:v2:'+'0'.repeat(64)],true,undefined,'other-target')).ok,false);
  assert.equal((await direct('finish',[opened.result],false,'GATE')).ok,true);
  const tokenStore=await mf.unsafeGetDurableObjectStorage('backend','TokenRecord',{name});const old=(await tokenStore.exec('SELECT id,role,subject,expires_at,epoch FROM token'))[0];
  response=await worker.fetch('https://local/v1/auth/token/revoke-self',{method:'POST',headers:{'X-Vault-Token':token}});assert.equal(response.status,204);
  await tokenStore.exec('INSERT INTO token VALUES (?,?,?,?,?)',old.id,old.role,old.subject,old.expires_at,old.epoch);await mf.unsafeEvictDurableObject('backend','TokenRecord',{name});
  response=await worker.fetch('https://local/v1/auth/token/lookup-self',{headers:{'X-Vault-Token':token}});assert.equal(response.status,403,await response.clone().text());
 }finally{await mf.dispose();}
});
