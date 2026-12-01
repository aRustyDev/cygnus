import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
globalThis.V2IssuerTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/v2-issuer/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.V2IssuerTestBase;')
  .replace("'../../shared/integrity'", JSON.stringify(new URL('../services/shared/integrity.ts', import.meta.url).href));
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { V2Issuer } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const jobId = '11111111-1111-4111-8111-111111111111';
const held = { id: `issuer:${jobId}`, kind: 'issuer-v2-dispatch', epoch: 3, capability: 'cap:v1:' + 'a'.repeat(64) };
const input = { jobId, path: 'stage/test', version: 1, accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example/', previousExpiresAt: Date.now() + 3_600_000, refreshSeconds: 300 };
function fixture() {
  const events = []; let failReceipt = false, rejectProof = false, failArchive = false, failClaim = false;
  const env = { ISSUER_ENABLED: 'true', INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN: 'unused', ALLOWED_PROBE_HOSTS: 'probe.example',
    V2_ISSUER_PROOF: { async assertEpoch(a) { events.push('assert'); assert.deepEqual(a, held); if (rejectProof) throw Error('admission fenced'); } },
    V2_LEDGER: { async publicationHighWater({ admission }) { assert.deepEqual(admission, held); return 0; }, async claimIssue({ admission }) { assert.deepEqual(admission, held); events.push('claim'); if (failClaim) throw Error('claim outcome unknown'); return true; }, async recordReceipt({ admission }) { assert.deepEqual(admission, held); events.push('archive'); if (failArchive) throw Error('archive outcome unknown'); }, async completeIssue({ admission }) { assert.deepEqual(admission, held); events.push('settled'); } },
    RECEIPTS: { async recordIssuerReceipt(r) { events.push('receipt'); assert.deepEqual(r.admission, held); assert.equal(r.jobId, jobId); assert.equal(r.path, input.path); assert.equal(r.version, input.version); assert.match(r.digest, /^hmac-sha256:v2:/); if (failReceipt) throw Error('receipt unknown'); } },
    ADAPTER: { async ensureReady() {}, async stageVersion() { events.push('stage'); return { itemId: 'item' }; } },
  };
  return { issuer: new V2Issuer({}, env), events, failReceipt: () => { failReceipt = true; }, rejectProof: () => { rejectProof = true; }, failArchive: () => { failArchive = true; }, failClaim: () => { failClaim = true; }, env };
}
function providerFetch(events) { return async (_url, options) => { if (options.method === 'GET') return Response.json({ success: true, result: { id: input.serviceTokenId, enabled: true, duration: 'forever' } }); events.push('provider'); return Response.json({ success: true, result: { client_id: 'id', client_secret: 'secret' } }); }; }
test('issuer passes held capability into journalled receipt before staging provider response', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events);
  try {
    const result = await f.issuer.issue({ issuance: input, admission: held });
    assert.equal(result.itemId, 'item'); assert.match(result.digest, /^hmac-sha256:v2:/);
    assert.ok(f.events.indexOf('provider') < f.events.indexOf('receipt'));
    assert.ok(f.events.indexOf('receipt') < f.events.indexOf('archive'));
    assert.ok(f.events.indexOf('archive') < f.events.indexOf('stage'));
    assert.equal(f.events.at(-1), 'settled');
  } finally { globalThis.fetch = original; }
});
test('uncertain receipt acknowledgement never stages the provider response', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events); f.failReceipt();
  try { await assert.rejects(f.issuer.issue({ issuance: input, admission: held }), /receipt unknown/); assert.ok(f.events.includes('provider')); assert.ok(!f.events.includes('stage')); assert.ok(!f.events.includes('settled')); }
  finally { globalThis.fetch = original; }
});
test('wrong or fenced capability prevents the provider call', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events);
  try {
    await assert.rejects(f.issuer.issue({ issuance: input, admission: { ...held, id: 'issuer:other' } }), /invalid issuer admission/);
    f.rejectProof(); await assert.rejects(f.issuer.issue({ issuance: input, admission: held }), /admission fenced/);
    assert.ok(!f.events.includes('provider'));
  } finally { globalThis.fetch = original; }
});

test('ambiguous independent issuer claim prevents any provider call', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events); f.failClaim();
  try { await assert.rejects(f.issuer.issue({ issuance: input, admission: held }), /claim outcome unknown/); assert.ok(!f.events.includes('provider')); assert.ok(!f.events.includes('stage')); }
  finally { globalThis.fetch = original; }
});
test('ambiguous independent receipt archive prevents staging', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events); f.failArchive();
  try { await assert.rejects(f.issuer.issue({ issuance: input, admission: held }), /archive outcome unknown/); assert.ok(f.events.includes('receipt')); assert.ok(!f.events.includes('stage')); assert.ok(!f.events.includes('settled')); }
  finally { globalThis.fetch = original; }
});
test('isolated issuer defaults closed', async () => {
  const f = fixture(); f.env.ISSUER_ENABLED = 'false';
  await assert.rejects(f.issuer.issue({ issuance: input, admission: held }), /issuer disabled/);
  assert.equal(f.events.length, 0);
});
