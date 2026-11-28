import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.IssuerTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = await readFile(new URL('../services/issuer/src/index.ts', import.meta.url), 'utf8');
const integrity = new URL('../services/shared/integrity.ts', import.meta.url).href;
const javascript = ts.transpileModule(source
  .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.IssuerTestBase;')
  .replace("'../../shared/integrity'", JSON.stringify(integrity)),
  { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { default: Issuer } = await import(`data:text/javascript;base64,${Buffer.from(javascript).toString('base64')}`);

test('issuer prevents redirected API requests from forwarding authorization', async () => {
  const originalFetch = globalThis.fetch;
  let calls = 0;
  let staged = false;
  globalThis.fetch = async (_url, options) => {
    calls++;
    assert.equal(options.redirect, 'manual');
    return new Response(null, { status: 302, headers: { location: 'https://other.invalid/' } });
  };
  try {
    const issuer = new Issuer({}, {
      CLOUDFLARE_API_TOKEN: 'test-token', INTEGRITY_KEY: Buffer.alloc(32, 3).toString('base64'),
      ALLOWED_PROBE_HOSTS: 'probe.example.com',
      ADAPTER: { async stageVersion() { staged = true; } },
    });
    await assert.rejects(issuer.issue({ accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36),
      probeUrl: 'https://probe.example.com/', previousExpiresAt: Date.now() + 3600_000,
      path: 'staging/test', jobId: 'job', version: 1 }), /issuer call failed/);
    assert.equal(calls, 1);
    assert.equal(staged, false);
  } finally { globalThis.fetch = originalFetch; }
});
