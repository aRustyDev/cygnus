import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import { signSecret } from '../services/shared/integrity.ts';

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
      path: 'staging/test', jobId: 'job', version: 1, refreshSeconds: 300 }), /issuer call failed/);
    assert.equal(calls, 1);
    assert.equal(staged, false);
  } finally { globalThis.fetch = originalFetch; }
});

test('issuer rejects a public probe and accepts only a protected successful probe', async () => {
  const originalFetch = globalThis.fetch;
  const issuer = new Issuer({}, {
    INTEGRITY_KEY: Buffer.alloc(32, 3).toString('base64'), ALLOWED_PROBE_HOSTS: 'probe.example.com',
    ADAPTER: { async readVersion() { return {data: {client_id: 'id', client_secret: 'secret'}}; } },
    RECEIPTS: { async getReceipt() { return signSecret(Buffer.alloc(32, 3).toString('base64'), 'staging/test', {client_id:'id',client_secret:'secret'}, 1, 'rotation-receipt:job'); } },
  });
  const input = { accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example.com/',
    previousExpiresAt: Date.now() + 3600_000, path: 'staging/test', jobId: 'job', version: 1 };
  try {
    let count = 0;
    globalThis.fetch = async () => { count++; return new Response('public'); };
    await assert.rejects(issuer.verify(input, 'item'), /does not enforce authentication/);
    assert.equal(count, 1);
    globalThis.fetch = async (_url, options) => {
      count++;
      return options.headers?.['CF-Access-Client-Secret'] === 'secret' ? new Response('ok') : new Response(null, {status: 403});
    };
    const result = await issuer.verify(input, 'item');
    assert.match(result.digest, /^hmac-sha256:/);
    assert.equal(count, 4);
    globalThis.fetch = async (_url, options) => options.headers ? new Response('ok') : new Response(null, {status: 403});
    await assert.rejects(issuer.verify(input, 'item'), /accepts invalid credentials/);
    globalThis.fetch = async () => new Response(null, {status: 503});
    await assert.rejects(issuer.verify(input, 'item'), /does not enforce authentication/);
  } finally { globalThis.fetch = originalFetch; }
});

test('issuer persists the original credential receipt before staging and rejects substitution', async () => {
  const originalFetch = globalThis.fetch;
  const stored = new Map();
  let data;
  let stages = 0;
  const key = Buffer.alloc(32, 5).toString('base64');
  const issuer = new Issuer({}, { INTEGRITY_KEY: key, CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    RECEIPTS: { async recordReceipt(input) { stored.set(input.jobId, input.digest); }, async getReceipt(input) { return stored.get(input.jobId) ?? null; } },
    ADAPTER: { async stageVersion(input) { assert.ok(stored.has(input.operationId)); stages++; data = input.data; return {itemId:'item'}; }, async readVersion() { return {data}; } },
  });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    globalThis.fetch = async (url, options) => String(url).startsWith('https://api.cloudflare.com/')
      ? Response.json({success:true,result:{client_id:'original',client_secret:'original-secret'}})
      : options.headers?.['CF-Access-Client-Secret'] === data.client_secret ? new Response('ok') : new Response(null,{status:403});
    const issued = await issuer.issue(input);
    assert.equal(stages,1);
    assert.equal((await issuer.verify(input,issued.itemId)).digest,issued.digest);
    data = {client_id:'replacement',client_secret:'replacement-secret'};
    await assert.rejects(issuer.verify(input,issued.itemId), /staged credential differs/);
    stored.clear();
    await assert.rejects(issuer.verify(input,issued.itemId), /receipt missing/);
    issuer.env.RECEIPTS.recordReceipt = async () => { throw Error('storage unavailable'); };
    await assert.rejects(issuer.issue(input), /storage unavailable/);
    assert.equal(stages,1);
  } finally { globalThis.fetch = originalFetch; }
});
