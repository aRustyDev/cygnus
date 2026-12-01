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
    .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'')
    .replace("import { signSecret, verifySecret } from '../../shared/integrity';",'async function signSecret(){return "tag";} async function verifySecret(){return true;}')
    .replace("import { captureMigrationRows, vaultMigrationSchema } from '../../shared/migration-inventory-schema';", 'function captureMigrationRows(){throw Error("unused");} const vaultMigrationSchema=[];')
    .replace('export default class KvWorker','class KvWorker').replaceAll('export class ','class ').replace('export const VAULT_SCHEMA','const VAULT_SCHEMA');
  const v2=transpile(await readFile(new URL('../services/kv-v2/src/index.ts',import.meta.url),'utf8'))
    .replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'')
    .replace("import { Vault, VAULT_SCHEMA } from '../../kv/src/index';",'')
    .replace("import { signSecret, verifySecret } from '../../shared/integrity';",'')
    .replace('export default class KVWorkerV2','class KVWorkerV2').replaceAll('fail(','failV2(');
  const script=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';\n${base}\n${v2}\nexport class TestVault extends VaultV2 { inspectAlarm(){return this.ctx.storage.getAlarm();} } export default {fetch(){return new Response('ok')}};`;
  const mock=`import {WorkerEntrypoint,DurableObject} from 'cloudflare:workers';
    export class Admissions extends WorkerEntrypoint {begin(i){return {...i,epoch:1};} assertEpoch(){} finish(){} }
    export class HistoryState extends DurableObject { async bootstrap({stateDigest}){const head={revision:0,digest:'hmac-sha256:v2:'+'1'.repeat(64),stateDigest};await this.ctx.storage.put('head',head);return head;} current(){return this.ctx.storage.get('head');} async record({revision,stateDigest}){const head={revision,digest:'hmac-sha256:v2:'+'2'.repeat(64),stateDigest};await this.ctx.storage.put('head',head);return head;} }
    export class History extends WorkerEntrypoint {bootstrap(input){return this.env.HISTORY.getByName('history').bootstrap(input);} current(){return this.env.HISTORY.getByName('history').current();} record(input){return this.env.HISTORY.getByName('history').record(input);} }
    let ledgerRevision=0; export class Ledger extends WorkerEntrypoint {nextRevision(){return ledgerRevision+1;} publicationHighWater(){return 0;} publicationRecord(){return null;} preparePublication(){ledgerRevision++;} completePublication(){ledgerRevision++;} deletionStatus(){return null;} }
    export default {fetch(){return new Response('ok')}};`;
  const client=`export default {async fetch(req,env){const {method,input}=await req.json();try{const value=await env.VAULT.getByName('default')[method](input??{});return Response.json({ok:true,value:value??null});}catch(error){return Response.json({ok:false,error:String(error)});}}}`;
  const directory=await mkdtemp(join(tmpdir(),'cygnus-v2-restart-'));
  const options=convertV4MiniflareOptions({durableObjectsPersist:directory,workers:[
    {name:'mock',modules:true,script:mock,compatibilityDate:'2026-11-30',durableObjects:{HISTORY:{className:'HistoryState',useSQLite:true}}},
    {name:'vault',modules:true,script,compatibilityDate:'2026-11-30',bindings:{V2_VAULT_NAMESPACE:'sha256:'+'1'.repeat(64),V2_VAULT_STATE_KEY:btoa('x'.repeat(32))},durableObjects:{VAULT:{className:'TestVault',useSQLite:true}},serviceBindings:{V2_VAULT_ADMISSIONS:{name:'mock',entrypoint:'Admissions'},V2_VAULT_HISTORY:{name:'mock',entrypoint:'History'},V2_LEDGER:{name:'mock',entrypoint:'Ledger'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{VAULT:{className:'TestVault',scriptName:'vault'}}},
  ]});
  const mf=new Miniflare(options);
  try {
    let worker=await mf.getWorker('client');
    const call=async(method,input)=>await (await worker.fetch('http://local/',{method:'POST',body:JSON.stringify({method,input})})).json();
    assert.equal((await call('bootstrapEmpty')).ok,true);
    const reserved=await call('reserve',{path:'key',kind:'write',operationId:'operation',digest:'pending'});
    assert.equal(reserved.ok,true,JSON.stringify(reserved));
    assert.equal((await call('commit',{path:'key',operationId:'operation',itemId:'item',digest:'tag',pendingDigest:'pending'})).ok,true);
    assert.deepEqual(await call('inspectAlarm'),{ok:true,value:null});
    await mf.setOptions(options);
    worker=await mf.getWorker('client');
    assert.equal((await call('currentBookmark')).ok,true);
    assert.deepEqual(await call('listKeys',{path:''}),{ok:true,value:{keys:['key']}});
    assert.deepEqual(await call('inspectAlarm'),{ok:true,value:null});
  } finally {await mf.dispose();await rm(directory,{recursive:true,force:true});}
});
