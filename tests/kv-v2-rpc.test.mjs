import {stubMigrationImports} from './migration-test-imports.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
const transpile = source => ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;

test('real workerd RPC cannot call the v2 Vault mutation guard or private methods', async () => {
  const base = transpile(await readFile(new URL('../services/kv/src/index.ts', import.meta.url), 'utf8'))
    .replace("import { observeSourceManifest } from '../../shared/v2-source-manifest';",'async function observeSourceManifest(){throw Error(\"unused\");}')
    .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", '')
    .replace("import { signSecret, verifySecret } from '../../shared/integrity';", 'async function signSecret(){throw Error("unused");} async function verifySecret(){throw Error("unused");}')
    .replace("import { captureMigrationRows, vaultMigrationSchema } from '../../shared/migration-inventory-schema';", 'function captureMigrationRows(){throw Error("unused");} const vaultMigrationSchema=[];')
    .replace('export default class KvWorker', 'class KvWorker')
    .replaceAll('export class ', 'class ').replace('export const VAULT_SCHEMA', 'const VAULT_SCHEMA');
  const v2 = transpile(stubMigrationImports(await readFile(new URL('../services/kv-v2/src/index.ts', import.meta.url), 'utf8')))
    .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", '')
    .replace("import { Vault, VAULT_SCHEMA } from '../../kv/src/index';", '').replace("import { signSecret, verifySecret } from '../../shared/integrity';", '').replace('export default class KVWorkerV2', 'class KVWorkerV2').replaceAll('fail(', 'failV2(');
  const script = `import {DurableObject, WorkerEntrypoint} from 'cloudflare:workers';\n${base}\n${v2}\nexport default { fetch(){return new Response('ok')} };`;
  const client = `export default {async fetch(req,env){const {method}=await req.json();try{const value=await env.VAULT.getByName('default')[method]({});return Response.json({ok:true,value:value??null});}catch(error){return Response.json({ok:false,error:String(error)});}}}`;
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    { name:'vault', modules:true, script, compatibilityDate:'2026-11-30', bindings:{V2_VAULT_NAMESPACE:'sha256:'+'1'.repeat(64),V2_VAULT_STATE_KEY:btoa('x'.repeat(32))}, durableObjects:{VAULT:{className:'VaultV2',useSQLite:true}} },
    { name:'client', modules:true, script:client, compatibilityDate:'2026-11-30', durableObjects:{VAULT:{className:'VaultV2',scriptName:'vault'}} },
  ] }));
  try {
    const worker = await mf.getWorker('client');
    for (const method of ['guardMutation', 'scheduleRecovery', 'operationLedger', 'reserveAdmitted', 'commitAdmitted', 'cancelUnstartedAdmitted', 'beginStageAdmitted', '#processDeletionAdmitted', '#ackPublicationAdmitted', '#finish']) {
      const result = await (await worker.fetch('http://local/', { method:'POST', body:JSON.stringify({method}) })).json();
      assert.equal(result.ok, false, method);
      assert.match(result.error, /not implemented|does not implement|not a function/i);
    }
    const allowed = await (await worker.fetch('http://local/', { method:'POST', body:JSON.stringify({method:'currentBookmark'}) })).json();
    assert.equal(allowed.ok, true);
  } finally { await mf.dispose(); }
});
