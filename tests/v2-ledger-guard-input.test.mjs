import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {ledgerRpcPayload,LEDGER_RPC_MAX_BYTES} from '../services/shared/v2-migration-rpc.ts';

globalThis.LedgerGuardBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
let delivered;
globalThis.LedgerGuardStub=class{async claimIssue(input){delivered=structuredClone(input);return true;}};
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
const {LedgerStateV2}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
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
