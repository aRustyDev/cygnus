import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
const source=await readFile(new URL('../services/ledger-v2/src/migration-evidence.ts',import.meta.url),'utf8');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {signMigrationCapture,verifyMigrationCapture}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const key=Buffer.alloc(32,6).toString('base64');
const capture={migrationId:'test',sourceOpsNamespace:'sha256:'+'1'.repeat(64),sourceVaultNamespace:'sha256:'+'2'.repeat(64),targetLedgerNamespace:'sha256:'+'3'.repeat(64),targetVaultNamespace:'sha256:'+'4'.repeat(64),sourceEpoch:2,operationsBookmark:'ops-bookmark',vaultBookmark:'vault-bookmark',operationsSnapshot:'[]',operationsArchive:'[]',vaultSnapshot:'[]'};
test('signed migration evidence binds both namespaces, target, bookmarks and inventories',async()=>{
  const evidence=await signMigrationCapture(key,capture);
  assert.equal(await verifyMigrationCapture(key,capture,evidence),true);
  for (const field of ['operationsSnapshot','operationsArchive','vaultSnapshot','operationsBookmark','vaultBookmark','migrationId']) assert.equal(await verifyMigrationCapture(key,{...capture,[field]:capture[field]+'x'},evidence),false);
  assert.equal(await verifyMigrationCapture(key,{...capture,sourceEpoch:3},evidence),false);
  assert.equal(await verifyMigrationCapture(key,{...capture,targetVaultNamespace:'sha256:'+'5'.repeat(64)},evidence),false);
  assert.equal(await verifyMigrationCapture(Buffer.alloc(32,7).toString('base64'),capture,evidence),false);
  assert.equal(await verifyMigrationCapture(key,capture,{...evidence,signature:'hmac-sha256:v2:'+'0'.repeat(64)}),false);
  await assert.rejects(signMigrationCapture(key,{...capture,targetVaultNamespace:capture.sourceVaultNamespace}),/invalid namespaces/);
});
