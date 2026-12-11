import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

// The Gate and History below are synthetic. The Gate deliberately returns a
// delayed success even after cancellation to test a stale acknowledgement.
// The Vault and RPC scheduling run in Workerd; this does not establish provider
// drain, Operations journal behavior, or PITR safety.
async function fixture(){
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),opts).outputText;
 const pair=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const [stop,recovery]=await Promise.all([pair(),pair()]);
 const privateKey=async k=>Buffer.from(await crypto.subtle.exportKey('pkcs8',k.privateKey)).toString('base64');
 const [stopKey,recoveryKey]=await Promise.all([privateKey(stop),privateKey(recovery)]),ns='sha256:'+'b'.repeat(64);
 const module=async p=>({type:'ESModule',path:p.replace(/\.ts$/,'.js'),contents:(await load(`../${p}`)).replace(/(from ['"])(\.{1,2}\/[^'"]+)(['"])/g,'$1$2.js$3')});
 const files=['services/kv-v2/src/index.ts','services/shared/v2-retired-vault-capture.ts','services/kv/src/index.ts','services/shared/v2-source-manifest.ts','services/shared/integrity.ts','services/shared/v2-migration-target.ts','services/shared/migration-inventory-schema.ts','services/ledger-v2/src/reconcile-source.ts'];
 const vaultModules=[{type:'ESModule',path:'vault-entry.js',contents:`export * from './services/kv-v2/src/index.js';export default {fetch(){return new Response(null,{status:404})}};`},...await Promise.all(files.map(module))];
 const gate=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
 export class Gate extends DurableObject {
  hold=false;entered=0;assertions=0;cancellations=0;finished=0;
  setHold(value){this.hold=value;this.entered=0;this.assertions=0;this.cancellations=0;this.finished=0;}
  status(){return {hold:this.hold,entered:this.entered,assertions:this.assertions,cancellations:this.cancellations,finished:this.finished};}
  release(){this.hold=false;}
  runningEpoch(){return {epoch:1};}
  async begin(i){this.entered++;while(this.hold)await new Promise(r=>setTimeout(r,10));return {id:i.id,kind:i.kind,capability:i.capability,epoch:i.expectedEpoch};}
  assertEpoch(){this.assertions++;}
  finish(){this.finished++;}
  fencedAbsent(){throw Error('synthetic running gate');}
  cancel(){this.cancellations++;return {state:'cancelled',epoch:1};}
 }
 export class Admission extends WorkerEntrypoint {g(){return this.env.GATE.getByName('gate')}runningEpoch(){return this.g().runningEpoch()}begin(i){return this.g().begin(i)}assertEpoch(i){return this.g().assertEpoch(i)}finish(i){return this.g().finish(i)}fencedAbsent(i){return this.g().fencedAbsent(i)}cancel(i){return this.g().cancel(i)}}
 export class IssuerProof extends WorkerEntrypoint {assertEpoch(){}}
 export class GateControl extends WorkerEntrypoint {g(){return this.env.GATE.getByName('gate')}setHold(x){return this.g().setHold(x)}status(){return this.g().status()}release(){return this.g().release()}}
 export default {fetch(){return new Response(null,{status:404})}};`;
 const history=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';export class HistoryState extends DurableObject {head=null;assertEmptyReady(){}assertRecoveryReady(){}bootstrap(i){return this.head={revision:0,digest:'hmac-sha256:v2:'+'1'.repeat(64),stateDigest:i.stateDigest}}current(){return this.head}record(i){return this.head={revision:i.revision,digest:'hmac-sha256:v2:'+(i.revision%10).toString().repeat(64),stateDigest:i.stateDigest}}}export class History extends WorkerEntrypoint {h(){return this.env.HISTORY.getByName('history')}assertEmptyReady(i){return this.h().assertEmptyReady(i)}assertRecoveryReady(i){return this.h().assertRecoveryReady(i)}bootstrap(i){return this.h().bootstrap(i)}current(){return this.h().current()}record(i){return this.h().record(i)}}export default {fetch(){return new Response(null,{status:404})}};`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{const target=x.binding==='VAULT'?env.VAULT.getByName('default'):env[x.binding];return Response.json({value:(await target[x.method](x.input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}};`;
 const spec={unsafeInspectDurableObjects:false,workers:[
  {name:'vault',compatibilityDate:'2026-11-30',modules:vaultModules,durableObjects:{VAULT:{className:'VaultV2',useSQLite:true}},bindings:{V2_VAULT_NAMESPACE:'sha256:'+'e'.repeat(64),INTEGRITY_KEY:Buffer.alloc(32,8).toString('base64'),V2_VAULT_STATE_KEY:Buffer.alloc(32,9).toString('base64'),V2_VAULT_RECEIPT_SIGNING_KEY:recoveryKey,V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:ns,V2_VAULT_STOP_PRIVATE_KEY:stopKey,V2_VAULT_RETIREMENT_REPAIR_ENABLED:'',V2_VAULT_DRAIN_REPAIR_ENABLED:'',V2_RETIRED_CAPTURE_ENABLED:''},serviceBindings:{V2_VAULT_ADMISSIONS:{name:'gate',entrypoint:'Admission'},V2_ISSUER_PROOF:{name:'gate',entrypoint:'IssuerProof'},V2_VAULT_HISTORY:{name:'history',entrypoint:'History'}}},
  {name:'gate',compatibilityDate:'2026-11-30',modules:true,script:gate,durableObjects:{GATE:{className:'Gate',useSQLite:true}}},
  {name:'history',compatibilityDate:'2026-11-30',modules:true,script:history,durableObjects:{HISTORY:{className:'HistoryState',useSQLite:true}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,durableObjects:{VAULT:{className:'VaultV2',scriptName:'vault'}},serviceBindings:{GATE:{name:'gate',entrypoint:'GateControl'}}}
 ]};
 const mf=new Miniflare(convertV4MiniflareOptions(spec));
 const call=async(binding,method,input)=>{const r=await(await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()};};
 const waitEntered=async()=>{for(let i=0;i<500;i++){const x=await call('GATE','status',{});if(x.body.value?.entered===1)return;await new Promise(r=>setTimeout(r,10));}throw Error('synthetic begin was not entered');};
 const inspect=async()=>{spec.unsafeInspectDurableObjects=true;await mf.setOptions(convertV4MiniflareOptions(spec));return mf.unsafeGetDurableObjectStorage('vault','VaultV2',{name:'default'});};
 return {mf,call,waitEntered,inspect};
}

test('Workerd Vault refuses stop while a compliant admission is in flight',async()=>{
 const {mf,call,waitEntered,inspect}=await fixture();let pending;
 try{
  const boot=await call('VAULT','bootstrapEmpty',{});assert.equal(boot.status,200,JSON.stringify(boot.body));
  assert.equal((await call('GATE','setHold',true)).status,200);
  pending=call('VAULT','markManaged',{path:'stopped',requestId:'workerd-stop-race'});await waitEntered();
  const during=await call('VAULT','stopLocalPublications',{epoch:1});assert.equal(during.status,409);assert.match(during.body.error,/vault operation in flight/);
  await call('GATE','release',{});const written=await pending;pending=undefined;assert.equal(written.status,200,JSON.stringify(written.body));
  const stopped=await call('VAULT','stopLocalPublications',{epoch:1});assert.equal(stopped.status,200,JSON.stringify(stopped.body));
  const after=await call('VAULT','markManaged',{path:'after',requestId:'workerd-after-stop'});assert.equal(after.status,409);assert.match(after.body.error,/vault local stop held/);
  const storage=await inspect();assert.deepEqual(await storage.exec("SELECT path FROM paths ORDER BY path"),[{path:'stopped'}]);
 }finally{await call('GATE','release',{}).catch(()=>{});await pending?.catch(()=>{});await mf.dispose();}
});

test('Workerd Vault rejects a delayed begin acknowledgment after cancellation and stop',async()=>{
 const {mf,call,waitEntered,inspect}=await fixture();let pending;
 try{
  const boot=await call('VAULT','bootstrapEmpty',{});assert.equal(boot.status,200,JSON.stringify(boot.body));
  assert.equal((await call('GATE','setHold',true)).status,200);
  pending=call('VAULT','markManaged',{path:'late',requestId:'workerd-late-begin'});await waitEntered();
  const admission={id:'issuer:job',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'a'.repeat(64)};
  const settle=await call('VAULT','assertIssuerReservation',{admission,path:'missing',operationId:'job',version:1});assert.equal(settle.status,409);assert.match(settle.body.error,/reservation/);
  const before=await call('GATE','status',{});assert.equal(before.body.value.cancellations,1);assert.equal(before.body.value.assertions,0);
  const stopped=await call('VAULT','stopLocalPublications',{epoch:1});assert.equal(stopped.status,200,JSON.stringify(stopped.body));
  await call('GATE','release',{});const late=await pending;pending=undefined;assert.equal(late.status,409);assert.match(late.body.error,/vault local stop held|beginning admission changed/);
  const after=await call('GATE','status',{});assert.equal(after.body.value.assertions,0);assert.equal(after.body.value.finished,0);
  const retry=await call('VAULT','markManaged',{path:'late',requestId:'workerd-late-retry'});assert.equal(retry.status,409);assert.match(retry.body.error,/vault local stop held/);
  const storage=await inspect();assert.deepEqual(await storage.exec("SELECT path FROM paths WHERE path='late'"),[]);assert.equal((await storage.exec('SELECT count(*) AS n FROM v2_vault_admission'))[0].n,0);
 }finally{await call('GATE','release',{}).catch(()=>{});await pending?.catch(()=>{});await mf.dispose();}
});
