import {stubMigrationImports} from './migration-test-imports.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),options).outputText;

test('real Vault and Operations RPC retain then epoch-fence an undelivered begin',async()=>{
 const base=(await load('../services/kv/src/index.ts')).replace("import { observeSourceManifest } from '../../shared/v2-source-manifest';",'async function observeSourceManifest(){throw Error("unused");}').replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'').replace("import { signSecret, verifySecret } from '../../shared/integrity';",'async function signSecret(){return "tag";} async function verifySecret(){return true;}').replace("import { captureMigrationRows, vaultMigrationSchema } from '../../shared/migration-inventory-schema';",'function captureMigrationRows(){throw Error("unused");} const vaultMigrationSchema=[];').replace('export default class KvWorker','class KvWorker').replaceAll('export class ','class ').replace('export const VAULT_SCHEMA','const VAULT_SCHEMA');
 const source=stubMigrationImports(await readFile(new URL('../services/kv-v2/src/index.ts',import.meta.url),'utf8'));
 const v2=ts.transpileModule(source,options).outputText.replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'').replace("import { Vault, VAULT_SCHEMA } from '../../kv/src/index';",'').replace("import { signSecret, verifySecret } from '../../shared/integrity';",'').replace('export default class KVWorkerV2','class KVWorkerV2').replaceAll('fail(','failV2(');
 const vault=`import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';\n${base}\n${v2}\nexport class TestVault extends VaultV2 {fixtureReserve(x){return this.guardMutation('reserve',()=>this.reserveAdmitted(x),x)}} export default {fetch(){return new Response(null,{status:404})}}`;
 const control=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
 const operations=await load('../services/shared/v2-operations-control.ts');
 const history=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false}}}export default{fetch(){return new Response(null,{status:404})}}`;
 const shim=`import {WorkerEntrypoint} from 'cloudflare:workers';let armed=true,saved;export class Admissions extends WorkerEntrypoint{runningEpoch(){return this.env.REAL.runningEpoch()}fencedAbsent(x){return this.env.REAL.fencedAbsent(x)}begin(x){if(armed){saved=x;throw Error('lost before begin')}return this.env.REAL.begin(x)}assertEpoch(x){return this.env.REAL.assertEpoch(x)}finish(x){return this.env.REAL.finish(x)}reconcile(x){if(armed)throw Error('recovery held');return this.env.REAL.reconcile(x)}cancel(x){if(armed)throw Error('recovery held');return this.env.REAL.cancel(x)}cancelUnderRestore(x){return this.env.REAL.cancelUnderRestore(x)}allow(){armed=false}replay(){return this.env.REAL.begin(saved)}}export default{fetch(){return new Response(null,{status:404})}}`;
 const client=`export default{async fetch(req,env){const {binding,method,input}=await req.json();try{const target=binding==='VAULT'?env.VAULT.getByName('default'):env[binding];return Response.json({value:(await target[method](input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const hkey=Buffer.alloc(32,11).toString('base64'),akey=Buffer.alloc(32,12).toString('base64'),ns='sha256:'+'b'.repeat(64);
 const mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
  {name:'history',compatibilityDate:'2026-11-30',modules:true,script:history},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:operations}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{CONTROL_ID:'control-one',TARGET_NAMESPACE:ns,HISTORY_KEY:hkey,ADMISSION_KEY:akey},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'}}},
  {name:'shim',compatibilityDate:'2026-11-30',modules:true,script:shim,serviceBindings:{REAL:{name:'control',entrypoint:'V2VaultAdmissions'}}},
  {name:'vault',compatibilityDate:'2026-11-30',modules:true,script:vault,durableObjects:{VAULT:{className:'TestVault',useSQLite:true}},bindings:{V2_VAULT_NAMESPACE:'sha256:'+'1'.repeat(64),V2_VAULT_STATE_KEY:btoa('x'.repeat(32))},serviceBindings:{V2_VAULT_ADMISSIONS:{name:'shim',entrypoint:'Admissions'}}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,durableObjects:{VAULT:{className:'TestVault',scriptName:'vault'}},serviceBindings:{BOOT:{name:'control',entrypoint:'V2OperationsBootstrap'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},SHIM:{name:'shim',entrypoint:'Admissions'}}},
 ]}));
 const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://test/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:res.status,body:await res.json()};};
 try{
  assert.equal((await call('BOOT','bootstrap',{})).status,200);
  const cs=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'}),before=JSON.parse((await cs.exec('SELECT state FROM v2_control WHERE id=1'))[0].state);
  const fields=['cygnus.v2-operations.control-event.v2','control-one',ns,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]],key=await crypto.subtle.importKey('raw',Buffer.from(hkey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,digest]);
  await(await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put('v2-control/control-one/0000000000000001.json',body);await cs.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
  const failed=await call('VAULT','fixtureReserve',{path:'test',kind:'write',operationId:'op',digest:'pending'});assert.equal(failed.status,409);assert.match(failed.body.error,/lost before begin/);
  const vs=await mf.unsafeGetDurableObjectStorage('vault','TestVault',{name:'default'}),row=(await vs.exec('SELECT id,epoch,phase FROM v2_vault_admission'))[0];assert.equal(row.epoch,2);assert.equal(row.phase,'beginning');
  assert.equal((await call('RESTORE','pause',{})).body.value.epoch,3);assert.equal((await call('SHIM','allow',{})).status,200);
  assert.equal((await call('VAULT','reconcileV2Admission')).status,200);assert.equal((await vs.exec('SELECT COUNT(*) AS n FROM v2_vault_admission'))[0].n,0);assert.equal((await cs.exec('SELECT COUNT(*) AS n FROM v2_control_admissions WHERE id=?',row.id))[0].n,0);assert.equal((await call('SHIM','replay',{})).status,409);
  await vs.exec("INSERT INTO v2_vault_admission VALUES (1,?,?,?,NULL,'beginning')",'legacy-vault','vault-v2-mutation','cap:v1:'+'a'.repeat(64));const legacy=await call('VAULT','reconcileV2Admission');assert.equal(legacy.status,200,JSON.stringify(legacy.body));assert.equal((await vs.exec('SELECT COUNT(*) AS n FROM v2_vault_admission'))[0].n,0);assert.equal((await cs.exec("SELECT COUNT(*) AS n FROM v2_control_admissions WHERE id='legacy-vault' AND completed=2"))[0].n,1);
 }finally{await mf.dispose();}
});
