import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const compile=async path=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;

test('real replay guard Worker persists session lock and requires a matching signed poststate',async()=>{
 const tmp=await mkdtemp(join(tmpdir(),'cygnus-replay-guard-'));let mf;
 try{
  const root='11111111-1111-4111-8111-111111111111',nextId='22222222-2222-4222-8222-222222222222',target='a'.repeat(32),object='c'.repeat(64),previous='hmac-sha256:v2:'+'d'.repeat(64),nextDigest='hmac-sha256:v2:'+'e'.repeat(64),commitment='hmac-sha256:v2:'+'f'.repeat(64);
  const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),pub=Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64');
  const capture={rootId:root,operationId:root,target,gateGeneration:1,gateEpoch:2,selected:'0001',before:'0010',operationsEpoch:1,operationsRevision:6,operationsDigest:'sha256:'+'d'.repeat(64),operationsAnchorId:'anchor-1',baseline:'0011',undo:'0012',undoOf:null,schedulerObjectId:object,verifierPublicKey:pub,restoreAuthorized:false,activationAuthorized:false};
  const high={revision:3,digest:nextDigest,anchorId:'anchor-1',restoreAuthorized:false},event=JSON.stringify({requestId:'job',path:'access/test',phase:'configured'}),changes=['audit_identities','audit_outbox'].map(table=>({table,op:'upsert',key:'job:configured',row:{id:'job:configured',event}})),delta=JSON.stringify({format:'cygnus-scheduler-delta-v3',revision:3,changes});
  const fields=['cygnus.restore-replay.receipt.v1',capture,commitment,2,previous,high,{revision:3,delta,digest:nextDigest,previousDigest:previous}];
  const sign=async x=>'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},keys.privateKey,new TextEncoder().encode(JSON.stringify(x)))).toString('hex');
  const receipt=JSON.stringify([...fields,await sign(fields)]),hash='sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(receipt))).toString('hex'),postFields=['cygnus.restore-replay.post.v1',capture,hash,2,3,nextDigest,commitment,high],proof=JSON.stringify([...postFields,await sign(postFields)]);
  const fixture=`import {WorkerEntrypoint} from 'cloudflare:workers';const capture=${JSON.stringify(capture)},high=${JSON.stringify(high)};export class Control extends WorkerEntrypoint{assert(x){if(x.id!==capture.operationId||JSON.stringify(x.capture)!==JSON.stringify(capture))throw Error('stale lease')}}export class Source extends WorkerEntrypoint{observePage(x){if(x.id!==capture.operationId||JSON.stringify(x.capture)!==JSON.stringify(capture))throw Error('stale source');return {id:x.id,objectId:capture.schedulerObjectId,revision:3,commitment:'${commitment}',restoreAuthorized:false}}}export class Authority extends WorkerEntrypoint{current(){return high}}export default {fetch(){return new Response(null,{status:404})}}`;
  const client=`export default {async fetch(req,env){try{const x=await req.json();return Response.json({value:(await env[x.binding][x.method](x.input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
  const guard=(await compile('../services/v2-replay-guard/src/index.ts')).replace("'../../shared/v2-replay-receipt'","'../../shared/v2-replay-receipt.js'"),receiptModule=(await compile('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'");
  const options=convertV4MiniflareOptions({resourcePersistencePath:tmp,workers:[
   {name:'fixture',compatibilityDate:'2026-11-30',modules:true,script:fixture},
   {name:'guard',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-replay-guard/src/index.js',contents:guard},{type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:receiptModule},{type:'ESModule',path:'services/shared/scheduler-history-v2.js',contents:await compile('../services/shared/scheduler-history-v2.ts')}],durableObjects:{GUARD:{className:'ReplayGuard',useSQLite:true}},r2Buckets:{JOURNAL:'journal'},bindings:{GUARD_KEY:Buffer.alloc(32,87).toString('base64'),REPLAY_PUBLIC_KEY:pub,TARGET_NAMESPACE:target,SCHEDULER_OBJECT_ID:object,REPLAY_ENABLED:'true'},serviceBindings:{RESTORE_CONTROL:{name:'fixture',entrypoint:'Control'},SOURCE:{name:'fixture',entrypoint:'Source'},DELTA_AUTHORITY:{name:'fixture',entrypoint:'Authority'}}},
   {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{ADMIN:{name:'guard',entrypoint:'ReplayGuardAdmin'},SESSION:{name:'guard',entrypoint:'ReplaySessionControl'},GUARD:{name:'guard',entrypoint:'ReplayGuardConsumer'}}},
  ]});mf=new Miniflare(options);
  const call=async(binding,method,input)=>{const r=await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()};};
  const ok=async(binding,method,input)=>{const r=await call(binding,method,input);assert.equal(r.status,200,JSON.stringify(r.body));return r.body.value;};
  await ok('ADMIN','bootstrap',{});await ok('SESSION','open',{rootId:root,operationId:root,target});await ok('GUARD','reserve',{receipt});
  assert.equal((await call('SESSION','advance',{rootId:root,operationId:root,nextOperationId:nextId})).status,409);
  await mf.dispose();mf=new Miniflare(options);assert.equal((await ok('GUARD','status',{})).session.replay.receiptDigest,hash);
  const forged=JSON.parse(proof);forged[5]='hmac-sha256:v2:'+'0'.repeat(64);assert.equal((await call('GUARD','complete',{receipt,proof:JSON.stringify(forged)})).status,409);
  assert.equal((await ok('GUARD','complete',{receipt,proof})).completed,true);assert.equal((await ok('GUARD','status',{})).session.replay,null);
  await ok('SESSION','advance',{rootId:root,operationId:root,nextOperationId:nextId});await ok('SESSION','check',{rootId:root,operationId:nextId});
  assert.equal((await call('GUARD','reserve',{receipt})).status,409);
 }finally{if(mf)await mf.dispose();await rm(tmp,{recursive:true,force:true});}
});
