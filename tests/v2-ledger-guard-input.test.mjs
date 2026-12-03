import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {ledgerRpcPayload,LEDGER_RPC_MAX_BYTES} from '../services/shared/v2-migration-rpc.ts';

globalThis.LedgerGuardBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
let delivered,retiredDependency;
globalThis.LedgerGuardStub=class{constructor(...args){retiredDependency=args[8];}async claimIssue(input){delivered=structuredClone(input);return true;}async inspectRetiredStage(input){delivered=structuredClone(input);return {phase:'staged',activationAuthorized:false};}async prepareRetired(){throw Error('unexpected mutation');}};
globalThis.LedgerGuardRpc={ledgerRpcPayload,LEDGER_RPC_MAX_BYTES};
let source=await readFile(new URL('../services/ledger-v2/src/index.ts',import.meta.url),'utf8');
for(const [from,to] of [
 ["import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.LedgerGuardBase,WorkerEntrypoint=globalThis.LedgerGuardBase;'],
 ["import { V2Ledger, type Admission, type RetiredLedgerInput, type RetiredLedgerObservation } from './ledger';",'const V2Ledger=globalThis.LedgerGuardStub;'],
 ["import { V2LedgerAuthority } from './history-authority';",'const V2LedgerAuthority=class {};'],
 ["import { targetIdentity, type BoundMigrationProof, type MigrationInput } from '../../shared/v2-migration-target';",'const targetIdentity=()=>"test";'],
 ["import { ledgerRpcPayload, LEDGER_RPC_MAX_BYTES } from '../../shared/v2-migration-rpc';",'const {ledgerRpcPayload,LEDGER_RPC_MAX_BYTES}=globalThis.LedgerGuardRpc;']
]){assert.ok(source.includes(from),from);source=source.replace(from,to);}
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {LedgerStateV2,LedgerRetiredStageV2,LedgerRetiredInspectionV2}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
test('the Ledger freezes RPC method and admission before a delayed writer registration',async()=>{
 const keys=Object.fromEntries(['VAULT_RPC_KEY','ISSUER_RPC_KEY','VAULT_RECOVERY_RPC_KEY','ISSUER_RECOVERY_RPC_KEY','MIGRATION_RPC_KEY','HISTORY_RPC_KEY'].map((name,n)=>[name,Buffer.alloc(32,n+1).toString('base64')]));
 let entered,release,registered,finished;const start=new Promise(r=>entered=r),wait=new Promise(r=>release=r);
 const env={...keys,STATE_KEY:Buffer.alloc(32,9).toString('base64'),NAMESPACE:'sha256:'+'a'.repeat(64),ISSUER_WRITER_FENCE:{async begin(x){registered=structuredClone(x);entered();await wait;},async complete(x){finished=structuredClone(x);}}};
 const ledger=new LedgerStateV2({storage:{},id:{toString:()=> 'id'}},env),admission={id:'issuer:job',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},input={admission,jobId:'job',path:'p',version:1};
 const data=ledgerRpcPayload('issuer','claimIssue',input),key=await crypto.subtle.importKey('raw',Buffer.alloc(32,2),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const signature=Buffer.from(await crypto.subtle.sign('HMAC',key,data)).toString('hex'),rpc={role:'issuer',method:'claimIssue',input,mac:signature},pending=ledger.invoke(rpc);await start;
 rpc.method='recordReceipt';rpc.input.jobId='changed';rpc.input.admission.capability='cap:v1:'+'b'.repeat(64);release();assert.equal(await pending,true);
 assert.equal(registered.method,'claimIssue');assert.equal(registered.admission.capability,'cap:v1:'+'a'.repeat(64));assert.equal(delivered.jobId,'job');assert.equal(delivered.admission.capability,'cap:v1:'+'a'.repeat(64));assert.deepEqual(finished,registered);
});

test('retired inspection uses a separate key and cannot invoke staging mutations',async()=>{
 const names=['VAULT_RPC_KEY','ISSUER_RPC_KEY','VAULT_RECOVERY_RPC_KEY','ISSUER_RECOVERY_RPC_KEY','MIGRATION_RPC_KEY','HISTORY_RPC_KEY','RETIRED_RPC_KEY','RETIRED_INSPECT_RPC_KEY'];
 const keys=Object.fromEntries(names.map((name,n)=>[name,Buffer.alloc(32,n+1).toString('base64')]));
 const env={...keys,STATE_KEY:Buffer.alloc(32,20).toString('base64'),NAMESPACE:'sha256:'+'a'.repeat(64),RETIRED_STAGE_ENABLED:'true',RETIRED_INSPECTION_ENABLED:'true'};
 const ledger=new LedgerStateV2({storage:{},id:{toString:()=> 'id'}},env);env.LEDGER={getByName(){return ledger}};const entry=new LedgerRetiredInspectionV2({},env),input={lease:{id:'held'},retirementId:'fixture'};
 assert.equal(typeof entry.prepare,'undefined');assert.equal(typeof entry.commit,'undefined');assert.equal(typeof new LedgerRetiredStageV2({},env).inspect,'undefined');
 assert.deepEqual(await entry.inspect(input),{phase:'staged',activationAuthorized:false});assert.deepEqual(delivered,input);
 async function rpc(role,method,keyText){const k=await crypto.subtle.importKey('raw',Buffer.from(keyText,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);const mac=Buffer.from(await crypto.subtle.sign('HMAC',k,ledgerRpcPayload(role,method,input))).toString('hex');return ledger.invoke({role,method,input,mac});}
 await assert.rejects(rpc('retiredInspect','inspectRetiredStage',keys.RETIRED_RPC_KEY),/authentication failed/);
 await assert.rejects(rpc('retiredInspect','prepareRetired',keys.RETIRED_INSPECT_RPC_KEY),/RPC unavailable/);
 await assert.rejects(rpc('retired','inspectRetiredStage',keys.RETIRED_RPC_KEY),/RPC unavailable/);
 env.RETIRED_INSPECT_RPC_KEY=env.RETIRED_RPC_KEY;await assert.rejects(entry.inspect(input),/authentication failed/);
 env.RETIRED_INSPECT_RPC_KEY=keys.RETIRED_INSPECT_RPC_KEY;env.RETIRED_INSPECTION_ENABLED='false';assert.throws(()=>entry.inspect(input),/inspection disabled/);
});

test('retired inspection remains available when staging mutations are disabled',async()=>{
 const names=['VAULT_RPC_KEY','ISSUER_RPC_KEY','VAULT_RECOVERY_RPC_KEY','ISSUER_RECOVERY_RPC_KEY','MIGRATION_RPC_KEY','HISTORY_RPC_KEY','RETIRED_RPC_KEY','RETIRED_INSPECT_RPC_KEY'];
 const keys=Object.fromEntries(names.map((name,n)=>[name,Buffer.alloc(32,n+1).toString('base64')]));
 const env={...keys,STATE_KEY:Buffer.alloc(32,20).toString('base64'),NAMESPACE:'sha256:'+'a'.repeat(64),RETIRED_STAGE_ENABLED:'false',RETIRED_INSPECTION_ENABLED:'true',RETIRED_SOURCE_NAMESPACE:'source',RETIRED_CONTROL_NAMESPACE:'control',RETIRED_EVIDENCE:{}};
 const ledger=new LedgerStateV2({storage:{},id:{toString:()=> 'id'}},env);env.LEDGER={getByName(){return ledger}};
 assert.ok(retiredDependency);const input={lease:{id:'held'},retirementId:'fixture'},inspection=new LedgerRetiredInspectionV2({},env),stage=new LedgerRetiredStageV2({},env);
 assert.deepEqual(await inspection.inspect(input),{phase:'staged',activationAuthorized:false});
 for(const method of ['prepare','commit','verify'])assert.throws(()=>stage[method](input),/staging disabled/);
 const k=await crypto.subtle.importKey('raw',Buffer.from(keys.RETIRED_RPC_KEY,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const mac=Buffer.from(await crypto.subtle.sign('HMAC',k,ledgerRpcPayload('retired','prepareRetired',input))).toString('hex');
 await assert.rejects(ledger.invoke({role:'retired',method:'prepareRetired',input,mac}),/staging disabled/);
 env.RETIRED_RPC_KEY=env.RETIRED_INSPECT_RPC_KEY;await assert.rejects(inspection.inspect(input),/authentication failed/);
});
