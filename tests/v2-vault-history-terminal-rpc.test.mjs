import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('private Vault terminal requires a real bound migration lease and exact retained retry',async()=>{
 const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async path=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),options).outputText;
 const main=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'"),terminal=(await load('../services/v2-vault-history-terminal/src/index.ts')).replace("'./terminal'","'./terminal.js'");
 const namespace='sha256:'+'f'.repeat(64),historyKey=Buffer.alloc(32,4).toString('base64'),stateDigest='hmac-sha256:v2:'+'0'.repeat(64),fields=['cygnus.v2-vault-history.v1',namespace,0,null,stateDigest,{id:'genesis',kind:'vault-v2-mutation',epoch:1,verifier:'hmac-sha256:v2:'+'7'.repeat(64)}];
 const hmac=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',hmac,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
 const fakeHistory=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false}}}export default {fetch(){return new Response(null,{status:404})}};`;
 const badGate=`import {WorkerEntrypoint} from 'cloudflare:workers';export class Gate extends WorkerEntrypoint{assert(x){return x.id==='extra'?{id:x.id,epoch:x.epoch,authorized:false}:{id:x.id,epoch:x.epoch+1}}}export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,value:(await env[x.binding][x.method](x.input))??null});}catch(e){return Response.json({ok:false,error:String(e)})}}};`;
 const workerBindings={ENABLED:'true',NAMESPACE:namespace,REVISION:'0',DIGEST:digest,STATE_DIGEST:stateDigest,FENCE_ID:'retire-one',HISTORY_KEY:historyKey,TERMINAL_KEY:Buffer.alloc(32,5).toString('base64')};
 const terminalModules=[{type:'ESModule',path:'services/v2-vault-history-terminal/src/index.js',contents:terminal},{type:'ESModule',path:'services/v2-vault-history-terminal/src/terminal.js',contents:await load('../services/v2-vault-history-terminal/src/terminal.ts')}];
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'history',modules:true,script:fakeHistory,compatibilityDate:'2026-11-30'},
  {name:'bad-gate',modules:true,script:badGate,compatibilityDate:'2026-11-30'},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:main},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:await load('../services/shared/v2-operations-control.ts')}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:'sha256:'+'b'.repeat(64),HISTORY_KEY:Buffer.alloc(32,11).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,12).toString('base64')},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
  {name:'terminal',compatibilityDate:'2026-11-30',modules:terminalModules,r2Buckets:{ARCHIVE:'vault-archive'},bindings:workerBindings,serviceBindings:{RETIREMENT_GATE:{name:'control',entrypoint:'V2MigrationLeaseProof'}}},
  {name:'bad-terminal',compatibilityDate:'2026-11-30',modules:terminalModules,r2Buckets:{ARCHIVE:'bad-vault-archive'},bindings:workerBindings,serviceBindings:{RETIREMENT_GATE:{name:'bad-gate',entrypoint:'Gate'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{BOOT:{name:'control',entrypoint:'V2OperationsBootstrap'},GATE:{name:'control',entrypoint:'V2MigrationGate'},PROOF:{name:'control',entrypoint:'V2MigrationLeaseProof'},TERMINAL:{name:'terminal',entrypoint:'VaultHistoryRetirement'},BAD:{name:'bad-terminal',entrypoint:'VaultHistoryRetirement'}}}
 ]}));
 const call=async(binding,method,input)=>(await(await(await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json());
 const lease={id:'migration-one',epoch:1,capability:'cap:v1:'+'d'.repeat(64),contextDigest:'hmac-sha256:v2:'+'e'.repeat(64)},key=`v2-vault-history/${namespace}/0000000000000000.json`,slot=`v2-vault-history/${namespace}/0000000000000001.json`;
 try{
  const archive=await mf.getR2Bucket('ARCHIVE','terminal'),bad=await mf.getR2Bucket('ARCHIVE','bad-terminal');await archive.put(key,body);await bad.put(key,body);
  assert.equal((await call('BOOT','bootstrap',{})).ok,true);
  assert.equal((await call('TERMINAL','fence',lease)).ok,false);assert.equal(await archive.get(slot),null);
  assert.equal((await call('GATE','acquire',lease)).ok,true);assert.equal((await call('PROOF','assert',lease)).ok,true);assert.equal((await call('PROOF','acquire',lease)).ok,false);
  assert.equal((await call('TERMINAL','fence',{...lease,capability:'cap:v1:'+'a'.repeat(64)})).ok,false);assert.equal(await archive.get(slot),null);
  assert.equal((await call('BAD','fence',lease)).ok,false);assert.equal((await call('BAD','fence',{...lease,id:'extra'})).ok,false);assert.equal(await bad.get(slot),null);
  const fenced=await call('TERMINAL','fence',lease);assert.equal(fenced.ok,true,fenced.error);assert.equal(fenced.value.leaseCurrent,false);assert.equal(fenced.value.quiescenceVerified,false);assert.equal(fenced.value.activationAuthorized,false);
  const marker=await(await archive.get(slot)).text();assert.equal(marker.includes(lease.capability),false);
  assert.equal((await call('TERMINAL','fence',{...lease,id:'other'})).ok,false);assert.equal((await call('TERMINAL','observe',{...lease,epoch:2})).ok,false);
  // Make the control gate unavailable: only exact retained retries survive.
  const controlArchive=await mf.getR2Bucket('CONTROL_ARCHIVE','control');await controlArchive.delete('v2-control/control-one/0000000000000001.json');
  assert.equal((await call('GATE','assert',lease)).ok,false);assert.deepEqual(await call('TERMINAL','fence',lease),fenced);assert.deepEqual(await call('TERMINAL','observe',lease),fenced);
 }finally{await mf.dispose();}
});
