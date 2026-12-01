import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('workerd R2 create-only consumption survives verifier SQLite rollback',async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},source=ts.transpileModule(await readFile(new URL('../services/v2-restore-evidence/src/index.ts',import.meta.url),'utf8'),opts).outputText;
 const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),other=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const pub=async k=>Buffer.from(await crypto.subtle.exportKey('spki',k)).toString('base64');
 const client=`export default {async fetch(req,env){const {method,input}=await req.json();try{return Response.json({value:await env.VERIFY[method](input)})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{VERIFY:{name:'verify',entrypoint:'EvidenceVerification'}}},
  {name:'verify',modules:true,script:source,compatibilityDate:'2026-11-30',durableObjects:{VERIFIER:{className:'ObservationVerifier',useSQLite:true}},r2Buckets:{OBSERVATION_ARCHIVE:'observation'},bindings:{OBSERVATION_NAMESPACE:'isolated-test',TARGET_NAMESPACE:'a'.repeat(32),HISTORY_KEY_ID:'history-key',HISTORY_PUBLIC_KEY:await pub(key.publicKey),CONSUMER_PUBLIC_KEY:await pub(other.publicKey)}}
 ]}));
 const call=async(method,input)=>{const w=await mf.getWorker('client'),r=await w.fetch('http://localhost/',{method:'POST',body:JSON.stringify({method,input})});return {status:r.status,body:await r.json()};};
 try{
  const root='11111111-1111-4111-8111-111111111111',op='22222222-2222-4222-8222-222222222222',claim='33333333-3333-4333-8333-333333333333';
  const c=(await call('issue',{operationId:op})).body.value,now=Date.now();
  const claimDigest='sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.issuer-gate.restore-release-claim.v1',root,claim,op,'a'.repeat(32),2,4,'0004','0005',3,7,'hmac-sha256:v2:'+'e'.repeat(64),'anchor'])))).toString('hex');
  const body=['cygnus.v2-restore.history-observation.v1','history',root,op,claim,'a'.repeat(32),2,4,'0001','0003','0004','0005',3,7,'hmac-sha256:v2:'+'e'.repeat(64),'anchor',claimDigest,c.challenge,now,now+60000,'history-key',false];
  const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,new TextEncoder().encode(JSON.stringify(body))),proof=JSON.stringify([...body,'ecdsa-p256-sha256:'+Buffer.from(sig).toString('hex')]);
  const first=await call('verify',{id:c.id,evidence:proof});assert.equal(first.status,200);assert.equal(first.body.value.activationAuthorized,false);
  const store=await mf.unsafeGetDurableObjectStorage('verify','ObservationVerifier',{name:'verification'});
  await store.exec('UPDATE restore_observation_challenges SET consumed=0 WHERE id=?',c.id);
  await mf.unsafeEvictDurableObject('verify','ObservationVerifier',{name:'verification'});
  const replay=await call('verify',{id:c.id,evidence:proof});assert.equal(replay.status,409);assert.match(replay.body.error,/already consumed/);
 }finally{await mf.dispose();}
});
