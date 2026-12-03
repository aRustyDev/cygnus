import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

// Exercise the actual entrypoint classes over workerd RPC. The replacement
// objects provide only deterministic synthetic return values; no network or
// production bindings are involved.
const transpile = source => ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const read = async path => transpile(await readFile(new URL(`../${path}`, import.meta.url), 'utf8'));

test('private helpers cannot leak durable object capabilities over Worker RPC', async () => {
  const integrityImport = "import { signSecret, verifySecret } from '../../shared/integrity';";
  const migrationImport = "import { SchedulerHistoryMigration } from '../../shared/scheduler-history-migration';";
  let kv = await read('services/kv/src/index.ts');
  let operations = await read('services/operations/src/index.ts');
  let migration = await read('services/scheduler-migration/src/index.ts');
  assert.ok(kv.includes(integrityImport)); assert.ok(migration.includes(migrationImport));
  kv = kv.replace("import { observeSourceManifest } from '../../shared/v2-source-manifest';", 'async function observeSourceManifest(){throw Error(\"unused\");}');
  kv = kv.replace(integrityImport, 'async function signSecret(){throw new Error("unused");} async function verifySecret(){throw new Error("unused");}');
  kv = kv.replace("import { captureMigrationRows, vaultMigrationSchema } from '../../shared/migration-inventory-schema';", 'function captureMigrationRows(){throw Error("unused");} const vaultMigrationSchema=[];');
  operations = operations.replace("import { captureMigrationRows, operationsMigrationSchema } from '../../shared/migration-inventory-schema';", 'function captureMigrationRows(){throw Error("unused");} const operationsMigrationSchema=[];');
  migration = migration.replace(migrationImport, 'class SchedulerHistoryMigration {}');
  const fake = `import { DurableObject } from 'cloudflare:workers';
    export class FakeVault extends DurableObject { rotationReceipt(){return 'receipt';} auditEvents(){return [];} pending(){return null;} currentBookmark(){return 'bookmark';} list(){return [];} }
    export class FakeOperations extends DurableObject { status(){return 'status';} authorizeBootstrap(){return 'authorized';} }
    export class FakeMigration extends DurableObject { status(){return 'migration';} }
    export default { fetch(){return new Response('fixture');} };`;
  const client = `export default { async fetch(request,env){const a=await request.json();try{const value=await env[a.target][a.method]({});return Response.json({ok:true,value:value??null});}catch(error){return Response.json({ok:false,error:String(error)});}} };`;
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    { name: 'fake', modules: true, script: fake, compatibilityDate: '2026-11-30', durableObjects: {
      VAULT: { className: 'FakeVault', useSQLite: true }, OPERATIONS: { className: 'FakeOperations', useSQLite: true }, MIGRATION: { className: 'FakeMigration', useSQLite: true } } },
    { name: 'kv', modules: true, script: kv, compatibilityDate: '2026-11-30', durableObjects: { VAULT: { className: 'FakeVault', scriptName: 'fake' } } },
    { name: 'operations', modules: true, script: operations, compatibilityDate: '2026-11-30', durableObjects: { OPERATIONS: { className: 'FakeOperations', scriptName: 'fake' } } },
    { name: 'migration', modules: true, script: migration, compatibilityDate: '2026-11-30', durableObjects: { MIGRATION: { className: 'FakeMigration', scriptName: 'fake' } } },
    { name: 'client', modules: true, script: client, compatibilityDate: '2026-11-30', serviceBindings: {
      KV: 'kv', ROTATION: { name: 'kv', entrypoint: 'RotationKV' }, ISSUER: { name: 'kv', entrypoint: 'IssuerKV' },
      AUDIT: { name: 'kv', entrypoint: 'AuditKV' }, VAULT_RECOVERY: { name: 'kv', entrypoint: 'VaultRecovery' },
      OPERATIONS: 'operations', OPS_RECOVERY: { name: 'operations', entrypoint: 'OperationsRecovery' },
      OPS_ADMIN: { name: 'operations', entrypoint: 'OperationsAdmin' }, MIGRATION: { name: 'migration', entrypoint: 'MigrationAdmin' } } },
  ] }));
  try {
    const worker = await mf.getWorker('client');
    const call = async (target, method) => (await worker.fetch('http://local/', { method: 'POST', body: JSON.stringify({ target, method }) })).json();
    for (const [target, method] of [['KV', 'vault'], ['ROTATION', 'vault'], ['ISSUER', 'vault'], ['AUDIT', 'vault'], ['VAULT_RECOVERY', 'vault'],
      ['OPERATIONS', 'state'], ['OPS_RECOVERY', 'state'], ['OPS_ADMIN', 'state'], ['MIGRATION', 'state']]) {
      const result = await call(target, method);
      assert.equal(result.ok, false, `${target}.${method} must not be callable`);
      assert.match(result.error, /not implemented|does not implement/i);
    }
    for (const [target, method, value] of [['ISSUER', 'getReceipt', 'receipt'], ['OPS_RECOVERY', 'authorizeBootstrap', 'authorized'], ['MIGRATION', 'status', 'migration']]) {
      assert.deepEqual(await call(target, method), { ok: true, value });
    }
  } finally { await mf.dispose(); }
});
