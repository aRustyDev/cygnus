import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
const source=await readFile(new URL('../services/shared/v2-migration-rpc.ts',import.meta.url),'utf8');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {LEDGER_RPC_MAX_BYTES,ledgerRpcPayload,assertMigrationRpcFits}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const lease={id:'target',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},signature='ecdsa-p256-sha256:'+'0'.repeat(128);
function input(pad){return {lease,bundle:{fields:{},operationsSnapshot:'x',operationsArchive:'x',vaultSnapshot:pad,signature}};}
function maximum(i){const proof='ecdsa-p256-sha256:'+'0'.repeat(128),stateDigest='hmac-sha256:v2:'+'0'.repeat(64);return Math.max(ledgerRpcPayload('migration','bootstrapMigration',i).byteLength,ledgerRpcPayload('history','assertMigrationReady',{...i,proof,stateDigest}).byteLength,ledgerRpcPayload('history','bootstrapMigration',{...i,stateDigest,proof}).byteLength);}
test('migration transport checks the precise maximum envelope at the byte boundary',()=>{
 let low=0,high=LEDGER_RPC_MAX_BYTES;
 while(low<high){const n=Math.ceil((low+high)/2);if(maximum(input('x'.repeat(n)))<=LEDGER_RPC_MAX_BYTES)low=n;else high=n-1;}
 assert.equal(maximum(input('x'.repeat(low))),LEDGER_RPC_MAX_BYTES);
 assert.doesNotThrow(()=>assertMigrationRpcFits(input('x'.repeat(low))));
 assert.throws(()=>assertMigrationRpcFits(input('x'.repeat(low+1))),/RPC capacity/);
});
test('migration transport measures JSON escapes and UTF-8 bytes, not JavaScript character counts',()=>{
 for(const value of ['\\"'.repeat(20_000),'🗝'.repeat(20_000)]) {
  const i=input(value);assert.ok(value.length<LEDGER_RPC_MAX_BYTES);assert.ok(maximum(i)>LEDGER_RPC_MAX_BYTES);
  assert.throws(()=>assertMigrationRpcFits(i),/RPC capacity/);
 }
});
