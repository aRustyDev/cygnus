import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('generation consumers bind the entrypoints exported by the configured authority', async () => {
  const read = (path) => readFile(new URL(`../services/${path}`, import.meta.url), 'utf8');
  const [authority, bridge, control] = await Promise.all([
    read('v2-generation-authority/cloudflare.config.ts'),
    read('adapter-generation/cloudflare.config.ts'),
    read('v2-control/cloudflare.config.ts'),
  ]);
  const name = authority.match(/name:'([^']+)'/)?.[1];
  assert.ok(name);
  for (const [config, binding, entrypoint] of [[bridge, 'GENERATION_AUTHORITY', 'GenerationClaim'], [control, 'GENERATION_SEAL', 'GenerationSeal']]) {
    assert.match(authority, new RegExp(`${entrypoint}:exports\\.worker\\(\\)`));
    assert.ok(config.includes(`${binding}:bindings.worker({worker:'${name}',exportName:'${entrypoint}'})`));
  }
});

test('stage client and authority target their configured private exports', async () => {
  const read = (path) => readFile(new URL(`../services/${path}`, import.meta.url), 'utf8');
  const [vault, bridge, client, authority, verifier] = await Promise.all([
    read('kv-v2/cloudflare.config.ts'), read('adapter-generation/cloudflare.config.ts'),
    read('adapter-generation-client/cloudflare.config.ts'), read('v2-generation-authority/cloudflare.config.ts'),
    read('v2-generation-verified-target/cloudflare.config.ts'),
  ]);
  for (const [producer, consumer, binding, entrypoint, bindingType, exportType] of [
    [vault, client, 'SIGNER', 'OrdinaryStageProof', 'worker', 'worker'],
    [bridge, client, 'BRIDGE', 'GenerationPasswordBridge', 'durableObject', 'durableObject'],
    [verifier, authority, 'GENERATION_VERIFIER', 'VerifiedTarget', 'worker', 'worker'],
  ]) {
    const name = producer.match(/worker:\s*\{\s*name:\s*'([^']+)'/)?.[1];
    assert.ok(name);
    assert.match(producer, new RegExp(`${entrypoint}:\\s*exports\\.${exportType}\\(`));
    assert.ok(consumer.includes(`${binding}:bindings.${bindingType}({worker:'${name}',exportName:'${entrypoint}'})`));
  }
});

test('the example Vault uses the v13 running-only admission capability', async () => {
  const read = (path) => readFile(new URL(`../services/${path}`, import.meta.url), 'utf8');
  const [vault, control] = await Promise.all([read('kv-v2/cloudflare.config.ts'), read('v2-control/cloudflare.config.ts')]);
  assert.match(vault, /V2_VAULT_ADMISSIONS:\s*bindings\.worker\(\{\s*worker:\s*'cygnus-v2-control-unconfigured',\s*exportName:\s*'V2VaultRunningAdmissions'\s*\}\)/);
  assert.match(control, /V2VaultRunningAdmissions:\s*exports\.worker\(\)/);
  assert.match(control, /VAULT_RUNNING_FINISH_UPGRADE_ENABLED:\s*bindings\.text\('false'\)/);
});

test('retired Vault startup uses the narrow generation retirement observer', async () => {
  const read = (path) => readFile(new URL(`../services/${path}`, import.meta.url), 'utf8');
  const [vault, authority] = await Promise.all([read('kv-v2/cloudflare.config.ts'), read('v2-generation-authority/cloudflare.config.ts')]);
  const name = authority.match(/name:'([^']+)'/)?.[1];
  assert.ok(name);assert.match(authority,/GenerationVaultRetirement:exports\.worker\(\)/);
  assert.ok(vault.includes(`V2_VAULT_RETIREMENT_OBSERVER:bindings.worker({worker:'${name}',exportName:'GenerationVaultRetirement'})`));
  assert.ok(vault.includes("V2_VAULT_RETIREMENT_REPAIR_ENABLED:bindings.text('')"));
});

test('generation drain is exported privately, disabled, and has no configured callers',async()=>{
  const authority=await readFile(new URL('../services/v2-generation-authority/cloudflare.config.ts',import.meta.url),'utf8');
  assert.match(authority,/GenerationDrain:exports\.worker\(\)/);
  assert.match(authority,/GENERATION_DRAIN_ENABLED:bindings\.text\('false'\)/);
  assert.match(authority,/workersDev:false/);assert.match(authority,/previewUrls:false/);
  const {readdir}=await import('node:fs/promises'),services=new URL('../services/',import.meta.url);
  for(const entry of await readdir(services,{withFileTypes:true})){
    if(!entry.isDirectory())continue;
    let config;try{config=await readFile(new URL(`${entry.name}/cloudflare.config.ts`,services),'utf8');}catch(e){if(e.code==='ENOENT')continue;throw e;}
    assert.doesNotMatch(config,/exportName:\s*['"]GenerationDrain['"]/);
  }
});
