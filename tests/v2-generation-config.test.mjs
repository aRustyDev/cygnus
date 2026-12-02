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
