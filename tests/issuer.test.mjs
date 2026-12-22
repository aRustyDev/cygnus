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

test('recovery token inspection requires matching live provider creation metadata', async () => {
  const originalFetch = globalThis.fetch;
  const id = 'b'.repeat(36);
  const issuer = new Issuer({}, { CLOUDFLARE_API_TOKEN:'test' });
  const input = { accountId:'a'.repeat(32), serviceTokenId:id };
  try {
    const expiresAt = new Date(Date.now()+3600000).toISOString();
    globalThis.fetch = async (_url, options) => {
      assert.equal(options.method,'GET'); assert.equal(options.redirect,'manual');
      return Response.json({success:true,result:{id,created_at:'2026-01-01T00:00:00Z',enabled:true,expires_at:expiresAt}});
    };
    assert.deepEqual(await issuer.inspectToken(input), {createdAt:'2026-01-01T00:00:00Z',expiresAt});
    globalThis.fetch = async () => Response.json({success:true,result:{id,created_at:'2026-01-01T00:00:00Z',enabled:true,duration:'forever'}});
    assert.deepEqual(await issuer.inspectToken(input), {createdAt:'2026-01-01T00:00:00Z',expiresAt:null});
    for (const metadata of [
      {id:'c'.repeat(36),created_at:'2026-01-01T00:00:00Z',duration:'forever'},
      {id,created_at:'',duration:'forever'},
      {id,created_at:'2026-01-01T00:00:00Z',duration:'forever'},
      {id,created_at:'2026-01-01T00:00:00Z',enabled:false,duration:'forever'},
      {id,created_at:'2026-01-01T00:00:00Z',expires_at:new Date(Date.now()-1000).toISOString()},
    ]) {
      globalThis.fetch = async () => Response.json({success:true,result:metadata});
      await assert.rejects(issuer.inspectToken(input), /invalid service token metadata/);
    }
    globalThis.fetch = async () => new Response(null,{status:302});
    await assert.rejects(issuer.inspectToken(input), /cannot inspect/);
  } finally { globalThis.fetch = originalFetch; }
});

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
      ADAPTER: { async ensureReady() {}, async stageVersion() { staged = true; } },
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
  const stored = new Map(), archive = new Map();
  const trace = crypto.randomUUID();
  const observed = [];
  async function measure(step, run) {
    const start = performance.now();
    let outcome = 'error';
    try {
      const result = await run();
      outcome = 'ok';
      return result;
    } finally {
      observed.push({ event: 'cygnus.local.issuer', trace, sequence: observed.length + 1,
        step, outcome, elapsedMs: performance.now() - start });
    }
  }
  let data;
  let stages = 0;
  const key = Buffer.alloc(32, 5).toString('base64');
  const issuer = new Issuer({}, { INTEGRITY_KEY: key, CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    OPERATIONS: { async publicationHighWater() { return 0; }, async begin({ id }) { return { id, epoch:1 }; }, async claimIssue() { return true; }, async assertEpoch() {}, async recordReceipt(input) { await measure('archive', () => archive.set(input.jobId, input.digest)); }, async completeIssue() {} },
    RECEIPTS: { async recordReceipt(input) { await measure('receipt', () => stored.set(input.jobId, input.digest)); }, async getReceipt(input) { return stored.get(input.jobId) ?? null; } },
    ADAPTER: { async ensureReady() {}, async stageVersion(input) { assert.ok(stored.has(input.operationId)); stages++; data = input.data; return {itemId:'item'}; }, async readVersion() { return {data}; } },
  });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    globalThis.fetch = async (url, options) => String(url).startsWith('https://api.cloudflare.com/')
      ? Response.json({success:true,result:options.method === 'GET' ? {enabled:true,expires_at:new Date(Date.now()+7200000).toISOString()} : {client_id:'original',client_secret:'original-secret'}})
      : options.headers?.['CF-Access-Client-Secret'] === data.client_secret ? new Response('ok') : new Response(null,{status:403});
    const issued = await measure('issue', () => issuer.issue(input));
    // The two pre-staging receipts bind the reservation. The returned
    // verification digest is independently scoped to the staged item.
    assert.ok(stored.has(input.jobId) && archive.get(input.jobId) === stored.get(input.jobId),
      'both reservation receipts must match');
    assert.equal(stages,1);
    assert.equal((await issuer.verify(input,issued.itemId)).digest,issued.digest);
    const originalData = data;
    data = {client_id:'replacement',client_secret:'replacement-secret'};
    await assert.rejects(measure('verify', () => issuer.verify(input, issued.itemId)), /staged credential differs/);
    data = originalData;
    assert.equal((await measure('verify', () => issuer.verify(input, issued.itemId))).digest, issued.digest);
    assert.deepEqual(observed.map(row => [row.step, row.outcome]), [
      ['receipt', 'ok'], ['archive', 'ok'], ['issue', 'ok'], ['verify', 'error'], ['verify', 'ok'],
    ]);
    assert.doesNotMatch(JSON.stringify(observed), /original|replacement|secret|digest|staged|https?:|jobId/i);
    for (const row of observed) console.log(JSON.stringify(row));
    stored.clear();
    await assert.rejects(issuer.verify(input,issued.itemId), /receipt missing/);
    issuer.env.RECEIPTS.recordReceipt = async () => { throw Error('storage unavailable'); };
    await assert.rejects(issuer.issue(input), /storage unavailable/);
    assert.equal(stages,1);
  } finally { globalThis.fetch = originalFetch; }
});

test('issuer checks token status and grace before making a rotation request', async () => {
  const originalFetch = globalThis.fetch;
  const issuer = new Issuer({}, { INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com', ADAPTER: { async ensureReady() {} } });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    for (const result of [
      { enabled: false, expires_at: new Date(Date.now()+7200000).toISOString() },
      { enabled: true, expires_at: new Date(Date.now()+1800000).toISOString() },
      { enabled: true, leak_reported_at: new Date().toISOString(), expires_at: new Date(Date.now()+7200000).toISOString() },
      { enabled: true },
    ]) {
      let posts = 0;
      globalThis.fetch = async (_url, options) => { if (options.method === 'POST') posts++; return Response.json({success:true,result}); };
      await assert.rejects(issuer.issue(input), /service token unavailable/);
      assert.equal(posts, 0);
    }
  } finally { globalThis.fetch = originalFetch; }
});

test('issuer rejects a replayed reservation at the publication high-water mark', async () => {
  const originalFetch = globalThis.fetch;
  let posts = 0;
  const issuer = new Issuer({}, { INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    OPERATIONS: { async publicationHighWater() { return 3; } }, ADAPTER: { async ensureReady() {} } });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:3 };
  try {
    globalThis.fetch = async (_url, options) => {
      if (options.method === 'POST') posts++;
      return Response.json({success:true,result:{enabled:true,expires_at:new Date(Date.now()+7200000).toISOString()}});
    };
    await assert.rejects(issuer.issue(input), /high-water/);
    assert.equal(posts, 0);
  } finally { globalThis.fetch = originalFetch; }
});

test('unavailable bridge prevents all provider calls and issuer claims', async () => {
  const originalFetch = globalThis.fetch;
  let providerCalls = 0, begins = 0, claims = 0;
  const issuer = new Issuer({}, { INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    ADAPTER: { async ensureReady() { throw Error('sensitive upstream detail'); } },
    OPERATIONS: { async begin() { begins++; }, async claimIssue() { claims++; } } });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    globalThis.fetch = async () => { providerCalls++; throw Error('unexpected provider call'); };
    await assert.rejects(issuer.issue(input), error => error.message === 'issuer bridge unavailable before rotation');
    assert.equal(providerCalls, 0);
    assert.equal(begins, 0);
    assert.equal(claims, 0);
  } finally { globalThis.fetch = originalFetch; }
});

test('issuer rechecks remaining grace after bridge startup', async () => {
  const originalFetch = globalThis.fetch, originalNow = Date.now;
  const initialNow = originalNow();
  let now = initialNow, providerCalls = 0;
  const issuer = new Issuer({}, { INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    ADAPTER: { async ensureReady() { now += 2000; } } });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:initialNow+331000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    Date.now = () => now;
    globalThis.fetch = async () => { providerCalls++; throw Error('unexpected provider call'); };
    await assert.rejects(issuer.issue(input), /grace period does not cover consumer refresh interval/);
    assert.equal(providerCalls, 0);
  } finally { Date.now = originalNow; globalThis.fetch = originalFetch; }
});

test('ambiguous rotation leaves its independent issuer claim outstanding', async () => {
  const originalFetch = globalThis.fetch;
  let claims = 0, completed = 0, finished = 0, posts = 0;
  const issuer = new Issuer({}, { INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    OPERATIONS: { async publicationHighWater() { return 0; }, async begin({id}) { return {id,epoch:1}; }, async claimIssue() { claims++; return true; }, async assertEpoch() {}, async completeIssue() { completed++; }, async finish() { finished++; } }, ADAPTER: { async ensureReady() {} } });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    globalThis.fetch = async (_url, options) => {
      if (options.method === 'GET') return Response.json({success:true,result:{enabled:true,expires_at:new Date(Date.now()+7200000).toISOString()}});
      posts++;
      throw Error('response lost');
    };
    const start = performance.now();
    await assert.rejects(issuer.issue(input), /response lost/);
    console.log(JSON.stringify({ event: 'cygnus.local.issuer', trace: crypto.randomUUID(), sequence: 1,
      step: 'issue', outcome: 'uncertain', elapsedMs: performance.now() - start }));
    assert.equal(posts, 1);
    assert.equal(claims, 1);
    assert.equal(completed, 0);
    assert.equal(finished, 0);
  } finally { globalThis.fetch = originalFetch; }
});

test('a pause during attempt archival prevents the issuer POST and retains the claim', async () => {
  const originalFetch = globalThis.fetch;
  let releaseArchive, archiveStarted;
  const blocked = new Promise(resolve => { releaseArchive = resolve; });
  const started = new Promise(resolve => { archiveStarted = resolve; });
  let paused = false, posts = 0, finished = 0, completed = 0;
  const issuer = new Issuer({}, { INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    OPERATIONS: { async publicationHighWater() { return 0; }, async begin({id}) { return {id,epoch:1}; },
      async claimIssue() { archiveStarted(); await blocked; return true; },
      async assertEpoch(input) { assert.deepEqual(input, {id:'issuer:job',epoch:1}); if (paused) throw Error('maintenance: admission no longer valid'); },
      async finish() { finished++; }, async completeIssue() { completed++; } }, ADAPTER: { async ensureReady() {} } });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    globalThis.fetch = async (_url, options) => {
      if (options.method === 'POST') posts++;
      return Response.json({success:true,result:{enabled:true,expires_at:new Date(Date.now()+7200000).toISOString()}});
    };
    const issuance = issuer.issue(input);
    await started;
    paused = true;
    releaseArchive();
    await assert.rejects(issuance, /maintenance: admission no longer valid/);
    assert.equal(posts, 0);
    assert.equal(finished, 0);
    assert.equal(completed, 0);
  } finally { globalThis.fetch = originalFetch; }
});

test('a receipt archive failure prevents staging and keeps the issuer claim', async () => {
  const originalFetch = globalThis.fetch;
  let staged = 0, completed = 0, finished = 0, receipt = null;
  const issuer = new Issuer({}, { INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN:'test', ALLOWED_PROBE_HOSTS:'probe.example.com',
    RECEIPTS: { async recordReceipt(input) { receipt = input.digest; } }, ADAPTER: { async ensureReady() {}, async stageVersion() { staged++; } },
    OPERATIONS: { async publicationHighWater() { return 0; }, async begin({id}) { return {id,epoch:1}; }, async claimIssue() { return true; }, async assertEpoch() {},
      async recordReceipt() { throw Error('archive unavailable'); }, async completeIssue() { completed++; }, async finish() { finished++; } } });
  const input = { accountId:'a'.repeat(32), serviceTokenId:'b'.repeat(36), probeUrl:'https://probe.example.com/', previousExpiresAt:Date.now()+3600000, refreshSeconds:300, path:'staging/test', jobId:'job', version:1 };
  try {
    globalThis.fetch = async (_url, options) => options.method === 'GET'
      ? Response.json({success:true,result:{enabled:true,expires_at:new Date(Date.now()+7200000).toISOString()}})
      : Response.json({success:true,result:{client_id:'client',client_secret:'secret'}});
    await assert.rejects(issuer.issue(input), /archive unavailable/);
    assert.match(receipt, /^hmac-sha256:/);
    assert.equal(staged, 0);
    assert.equal(completed, 0);
    assert.equal(finished, 0);
  } finally { globalThis.fetch = originalFetch; }
});

test('issuer exposes no provider deletion operation', () => {
  assert.equal(new Issuer({}, {}).retire, undefined);
});
