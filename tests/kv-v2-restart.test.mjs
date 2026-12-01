import {stubMigrationImports} from './migration-test-imports.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
const transpile=source=>ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;

test('real workerd Vault v2 restarts after ordinary reservation and commit without a legacy alarm', async () => {
  const base=transpile(await readFile(new URL('../services/kv/src/index.ts',import.meta.url),'utf8'))
    .replace("import { observeSourceManifest } from '../../shared/v2-source-manifest';",'async function observeSourceManifest(){throw Error(\"unused\");}')
    .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'')
    .replace("import { signSecret, verifySecret } from '../../shared/integrity';",'async function signSecret(){return "tag";} async function verifySecret(){return true;}')
    .replace("import { captureMigrationRows, vaultMigrationSchema } from '../../shared/migration-inventory-schema';", 'function captureMigrationRows(){throw Error("unused");} const vaultMigrationSchema=[];')
    .replace('export default class KvWorker','class KvWorker').replaceAll('export class ','class ').replace('export const VAULT_SCHEMA','const VAULT_SCHEMA');
  const v2=transpile(stubMigrationImports(await readFile(new URL('../services/kv-v2/src/index.ts',import.meta.url),'utf8')))
    .replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'')
    .replace("import { Vault, VAULT_SCHEMA } from '../../kv/src/index';",'')
    .replace("import { signSecret, verifySecret } from '../../shared/integrity';",'')
    .replace('export default class KVWorkerV2','class KVWorkerV2').replaceAll('fail(','failV2(');
  const script=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';\n${base}\n${v2}\nexport class TestVault extends VaultV2 { inspectAlarm(){return this.ctx.storage.getAlarm();} fixtureReserve(x){return this.guardMutation('reserve',()=>this.reserveAdmitted(x),x)} fixtureCommit(x){return this.guardMutation('commit',()=>this.commitAdmitted(x),x)} createReserved(input){return this.ctx.storage.sql.exec("CREATE TABLE " + input.name + " (id INTEGER)").toArray();} } export default {fetch(){return new Response('ok')}};`;
  const mock=`import {WorkerEntrypoint,DurableObject} from 'cloudflare:workers';
    export class Admissions extends WorkerEntrypoint {runningEpoch(){return {epoch:1}} begin(i){return {id:i.id,kind:i.kind,capability:i.capability,epoch:1};} assertEpoch(){} assertReconcile(){} finish(){} }
    export class HistoryState extends DurableObject { async bootstrap({stateDigest}){const head={revision:0,digest:'hmac-sha256:v2:'+'1'.repeat(64),stateDigest};await this.ctx.storage.put('head',head);if(await this.ctx.storage.get('failGenesis')){await this.ctx.storage.delete('failGenesis');throw Error('lost genesis response');}return head;} setGenesisFail(){return this.ctx.storage.put('failGenesis',true);} async bootstrapReconcile({stateDigest}){const head=await this.ctx.storage.get('head');if(head?.revision!==0 || head.stateDigest!==stateDigest)throw Error('genesis differs');return head;} current(){return this.ctx.storage.get('head');} async record({revision,stateDigest}){const head={revision,digest:'hmac-sha256:v2:'+'2'.repeat(64),stateDigest};await this.ctx.storage.put('head',head);if(await this.ctx.storage.get('fail')){await this.ctx.storage.delete('fail');throw Error('lost history response');}return head;} async recordReconcile({revision,stateDigest}){const head=await this.ctx.storage.get('head');if(head.revision!==revision || head.stateDigest!==stateDigest)throw Error('head differs');return head;} setFail(){return this.ctx.storage.put('fail',true);} }
    export class History extends WorkerEntrypoint {assertEmptyReady(){} bootstrap(input){return this.env.HISTORY.getByName('history').bootstrap(input);} bootstrapReconcile(input){return this.env.HISTORY.getByName('history').bootstrapReconcile(input);} current(){return this.env.HISTORY.getByName('history').current();} record(input){return this.env.HISTORY.getByName('history').record(input);} recordReconcile(input){return this.env.HISTORY.getByName('history').recordReconcile(input);} }
    let ledgerRevision=0; export class Ledger extends WorkerEntrypoint {nextRevision(){return ledgerRevision+1;} publicationHighWater(){return 0;} publicationRecord(){return null;} preparePublication(){ledgerRevision++;} completePublication(){ledgerRevision++;} deletionStatus(){return null;} }
    export default {fetch(){return new Response('ok')}};`;
  const client=`export default {async fetch(req,env){const {method,input}=await req.json();try{const target=(method==='setFail'||method==='setGenesisFail')?env.HISTORY.getByName('history'):env.VAULT.getByName('default');const value=await target[method](input??{});return Response.json({ok:true,value:value??null});}catch(error){return Response.json({ok:false,error:String(error)});}}}`;
  const directory=await mkdtemp(join(tmpdir(),'cygnus-v2-restart-'));
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64');
  const options=convertV4MiniflareOptions({durableObjectsPersist:directory,workers:[
    {name:'mock',modules:true,script:mock,compatibilityDate:'2026-11-30',durableObjects:{HISTORY:{className:'HistoryState',useSQLite:true}}},
    {name:'vault',modules:true,script,compatibilityDate:'2026-11-30',bindings:{V2_VAULT_NAMESPACE:'sha256:'+'1'.repeat(64),V2_VAULT_STATE_KEY:btoa('x'.repeat(32)),V2_VAULT_RECEIPT_SIGNING_KEY:privateKey},durableObjects:{VAULT:{className:'TestVault',useSQLite:true}},serviceBindings:{V2_VAULT_ADMISSIONS:{name:'mock',entrypoint:'Admissions'},V2_VAULT_RECONCILE_PROOF:{name:'mock',entrypoint:'Admissions'},V2_VAULT_HISTORY:{name:'mock',entrypoint:'History'},V2_LEDGER:{name:'mock',entrypoint:'Ledger'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{VAULT:{className:'TestVault',scriptName:'vault'},HISTORY:{className:'HistoryState',scriptName:'mock'}}},
  ]});
  const mf=new Miniflare(options);
  try {
    let worker=await mf.getWorker('client');
    const call=async(method,input)=>await (await worker.fetch('http://local/',{method:'POST',body:JSON.stringify({method,input})})).json();
    assert.equal((await call('createReserved',{name:'_cf_METADATA'})).ok,false);
    assert.equal((await call('setGenesisFail')).ok,true);
    assert.equal((await call('bootstrapEmpty')).ok,false);
    await mf.setOptions(options);worker=await mf.getWorker('client');
    const recoveredGenesis=await call('reconcileEmptyGenesis');assert.equal(recoveredGenesis.ok,true,JSON.stringify(recoveredGenesis));
    assert.equal((await call('reserve',{path:'raw',kind:'write',operationId:'raw',digest:'pending'})).ok,false);
    assert.equal((await call('commit',{path:'raw',operationId:'raw',itemId:'item',digest:'tag'})).ok,false);
    assert.equal((await call('beginStage',{path:'raw',operationId:'raw'})).ok,false);
    assert.equal((await call('cancelUnstarted',{path:'raw',operationId:'raw'})).ok,false);
    const reserved=await call('fixtureReserve',{path:'key',kind:'write',operationId:'operation',digest:'pending'});
    assert.equal(reserved.ok,true,JSON.stringify(reserved));
    assert.equal((await call('fixtureCommit',{path:'key',operationId:'operation',itemId:'item',digest:'tag',pendingDigest:'pending'})).ok,true);
    assert.deepEqual(await call('inspectAlarm'),{ok:true,value:null});
    await mf.setOptions(options);
    worker=await mf.getWorker('client');
    assert.equal((await call('currentBookmark')).ok,true);
    assert.deepEqual(await call('listKeys',{path:''}),{ok:true,value:{keys:['key']}});
    assert.deepEqual(await call('inspectAlarm'),{ok:true,value:null});
    assert.equal((await call('setFail')).ok,true);
    const failed=await call('markManaged',{path:'managed',requestId:'manage'});
    assert.equal(failed.ok,false,JSON.stringify(failed));
    await mf.setOptions(options);worker=await mf.getWorker('client');
    const recovered=await call('reconcileCompletedV2Mutation');
    assert.equal(recovered.ok,true,JSON.stringify(recovered));
    assert.deepEqual(await call('inspectAlarm'),{ok:true,value:null});
    assert.equal((await call('createReserved',{name:'__cf_kv'})).ok,true);
    await mf.setOptions(options);worker=await mf.getWorker('client');
    const unsafe=await call('currentBookmark');assert.equal(unsafe.ok,false,JSON.stringify(unsafe));
  } finally {await mf.dispose();await rm(directory,{recursive:true,force:true});}
});
