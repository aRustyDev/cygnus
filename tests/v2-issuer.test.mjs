import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
globalThis.V2IssuerTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/v2-issuer/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.V2IssuerTestBase;')
  .replace("'../../shared/integrity'", JSON.stringify(new URL('../services/shared/integrity.ts', import.meta.url).href))
  .replace("'../../shared/v2-issuer-ledger-intent'", JSON.stringify(new URL('../services/shared/v2-issuer-ledger-intent.ts', import.meta.url).href));
const closedJs = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { V2Issuer: ClosedV2Issuer } = await import(`data:text/javascript;base64,${Buffer.from(closedJs).toString('base64')}`);
// Synthetic tests deliberately replace the production hard gate.
const js = ts.transpileModule(source.replace('#dispatchGraphVerified():boolean{return false;}','#dispatchGraphVerified():boolean{return true;}'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { V2Issuer } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const jobId = '11111111-1111-4111-8111-111111111111';
const held = { id: `issuer:${jobId}`, kind: 'issuer-v2-dispatch', epoch: 3, capability: 'cap:v1:' + 'a'.repeat(64) };
const gateProof={gate:{jobId,generation:1,epoch:1},signature:'hmac-sha256:v2:'+'f'.repeat(64)};
const input = { jobId, path: 'stage/test', version: 1, accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example/', previousExpiresAt: Date.now() + 3_600_000, refreshSeconds: 300 };
function fixture() {
  const events = []; let revision = 0, failReceipt = false, rejectProof = false, failArchive = false, failClaim = false, failAck = null;
  const env = { ISSUER_ENABLED: 'true', INTEGRITY_KEY: Buffer.alloc(32, 5).toString('base64'), CLOUDFLARE_API_TOKEN: 'unused', ALLOWED_PROBE_HOSTS: 'probe.example',
    ISSUER_GATE_PROOF:{async assert(){},async consume(){}},
    V2_ISSUER_PROOF: { async assertEpoch(a) { events.push('assert'); assert.deepEqual(a, held); if (rejectProof) throw Error('admission fenced'); } },
    SCHEDULER_PROOF: { async assertIssuance(value) {assert.deepEqual(value.admission,held);assert.equal(value.issuance.jobId,jobId);} },
    RECEIPT_INTENTS: { async prepare(i) { assert.deepEqual(i.admission,held); events.push('prepare:vault-receipt'); }, async acknowledge(i) { assert.deepEqual(i.admission,held); events.push('ack:vault-receipt'); } },
    LEDGER_INTENTS: { async prepare(i) { assert.deepEqual(i.admission, held); events.push('prepare:'+i.step); }, async acknowledge(i) { assert.deepEqual(i.admission, held); events.push('ack:'+i.step); if (i.step === failAck) throw Error('intent ack unknown'); } },
    V2_LEDGER: { async nextRevision() { return ++revision; }, async reserveIssuerCapacity({ admission, expectedRevision }) { assert.equal(expectedRevision,revision); assert.deepEqual(admission, held); events.push('capacity'); }, async publicationHighWater({ admission }) { assert.deepEqual(admission, held); return 0; }, async claimIssue({ admission, expectedRevision }) { assert.equal(expectedRevision,revision); assert.deepEqual(admission, held); events.push('claim'); if (failClaim) throw Error('claim outcome unknown'); return true; }, async recordReceipt({ admission, expectedRevision }) { assert.equal(expectedRevision,revision); assert.deepEqual(admission, held); events.push('archive'); if (failArchive) throw Error('archive outcome unknown'); }, async completeIssue({ admission, expectedRevision }) { assert.equal(expectedRevision,revision); assert.deepEqual(admission, held); events.push('settled'); } },
    RECEIPTS: { async recordIssuerReceipt(r) { events.push('receipt'); assert.deepEqual(r.admission, held); assert.equal(r.jobId, jobId); assert.equal(r.path, input.path); assert.equal(r.version, input.version); assert.match(r.digest, /^hmac-sha256:v2:/); if (failReceipt) throw Error('receipt unknown'); } },
    ADAPTER: { async ensureReady() {} },
    V2_STAGE: { async stage(value) { assert.deepEqual(value,{admission:held,operationId:jobId,path:input.path,version:input.version,data:{client_id:'id',client_secret:'secret'}}); events.push('stage'); return { itemId: 'item' }; } },
  };
  return { issuer: new V2Issuer({}, env), events, failReceipt: () => { failReceipt = true; }, rejectProof: () => { rejectProof = true; }, failArchive: () => { failArchive = true; }, failClaim: () => { failClaim = true; }, failAck: step => { failAck = step; }, env };
}
function providerFetch(events) { return async (_url, options) => { if (options.method === 'GET') return Response.json({ success: true, result: { id: input.serviceTokenId, enabled: true, duration: 'forever' } }); events.push('provider'); return Response.json({ success: true, result: { client_id: 'id', client_secret: 'secret' } }); }; }
test('direct issuer calls require the Scheduler epoch proof before any provider rotation', async () => {
  const original=globalThis.fetch;
  for(const rejectAt of [1,2]) {
    const f=fixture();let checks=0,posts=0;
    f.env.SCHEDULER_PROOF={async assertIssuance(){if(++checks===rejectAt)throw Error('stale scheduler claim');}};
    globalThis.fetch=async (url,options)=>{if(options.method==='POST')posts++;return providerFetch(f.events)(url,options);};
    try {await assert.rejects(f.issuer.issue({issuance:input,admission:held,gateProof}),/stale scheduler claim/);assert.equal(posts,0);}
    finally {globalThis.fetch=original;}
  }
});
test('issuer passes held capability into journalled receipt before staging provider response', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events);
  try {
    const result = await f.issuer.issue({ issuance: input, admission: held, gateProof });
    assert.equal(result.itemId, 'item'); assert.match(result.digest, /^hmac-sha256:v2:/);
    assert.ok(f.events.indexOf('provider') < f.events.indexOf('receipt'));
    assert.ok(f.events.indexOf('receipt') < f.events.indexOf('archive'));
    assert.ok(f.events.indexOf('archive') < f.events.indexOf('stage'));
    assert.equal(f.events.at(-1), 'ack:complete');
  } finally { globalThis.fetch = original; }
});
test('uncertain receipt acknowledgement never stages the provider response', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events); f.failReceipt();
  try { await assert.rejects(f.issuer.issue({ issuance: input, admission: held, gateProof }), /receipt unknown/); assert.ok(f.events.includes('provider')); assert.ok(!f.events.includes('stage')); assert.ok(!f.events.includes('settled')); }
  finally { globalThis.fetch = original; }
});
test('wrong or fenced capability prevents the provider call', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events);
  try {
    await assert.rejects(f.issuer.issue({ issuance: input, admission: { ...held, id: 'issuer:other' } }), /invalid issuer admission/);
    f.rejectProof(); await assert.rejects(f.issuer.issue({ issuance: input, admission: held, gateProof }), /admission fenced/);
    assert.ok(!f.events.includes('provider'));
  } finally { globalThis.fetch = original; }
});

test('unsupported issuer job IDs are rejected before the provider is contacted', async () => {
  const f=fixture(),original=globalThis.fetch; let contacted=false;globalThis.fetch=async()=>{contacted=true;throw Error('unexpected provider call');};
  try { for(const invalid of ['a'.repeat(122),'bad_id','',undefined,null,{toString(){return 'valid';}}]) await assert.rejects(f.issuer.issue({issuance:{...input,jobId:invalid},admission:{...held,id:`issuer:${invalid}`}}),/invalid issuer admission/); assert.equal(contacted,false);assert.deepEqual(f.events,[]); }
  finally {globalThis.fetch=original;}
});

test('ambiguous independent issuer claim prevents any provider call', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events); f.failClaim();
  try { await assert.rejects(f.issuer.issue({ issuance: input, admission: held, gateProof }), /claim outcome unknown/); assert.ok(!f.events.includes('provider')); assert.ok(!f.events.includes('stage')); }
  finally { globalThis.fetch = original; }
});
test('ambiguous independent receipt archive prevents staging', async () => {
  const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events); f.failArchive();
  try { await assert.rejects(f.issuer.issue({ issuance: input, admission: held, gateProof }), /archive outcome unknown/); assert.ok(f.events.includes('receipt')); assert.ok(!f.events.includes('stage')); assert.ok(!f.events.includes('settled')); }
  finally { globalThis.fetch = original; }
});
test('isolated issuer defaults closed', async () => {
  const f = fixture(); f.env.ISSUER_ENABLED = 'false';
  await assert.rejects(f.issuer.issue({ issuance: input, admission: held, gateProof }), /issuer disabled/);
  assert.equal(f.events.length, 0);
});

test('a lost ledger intent acknowledgement never repeats provider or staging steps', async () => {
  for (const step of ['capacity','claim','receipt','complete']) {
    const f = fixture(), original = globalThis.fetch; globalThis.fetch = providerFetch(f.events); f.failAck(step);
    try {
      await assert.rejects(f.issuer.issue({ issuance:input, admission:held, gateProof }), /intent ack unknown/);
      assert.equal(f.events.filter(x=>x==='provider').length, ['capacity','claim'].includes(step)?0:1, step);
      assert.equal(f.events.filter(x=>x==='stage').length, step==='complete'?1:0, step);
    } finally { globalThis.fetch = original; }
  }
});

test('grace is rechecked after a slow ledger claim and before provider rotation', async () => {
  const f=fixture(), originalFetch=globalThis.fetch, originalNow=Date.now; let now=originalNow(), posts=0;
  const issuance={...input,previousExpiresAt:now+600_000,refreshSeconds:300};
  Date.now=()=>now;
  globalThis.fetch=async(_url,options)=>{ if(options.method==='POST') {posts++;return Response.json({success:true,result:{client_id:'id',client_secret:'secret'}}); } return Response.json({success:true,result:{id:issuance.serviceTokenId,enabled:true,duration:'forever'}}); };
  const claim=f.env.V2_LEDGER.claimIssue;
  f.env.V2_LEDGER.claimIssue=async value=>{const result=await claim(value);now+=300_000;return result;};
  try {
    await assert.rejects(f.issuer.issue({issuance,admission:held,gateProof}), /grace period/);
    assert.equal(posts,0);assert.ok(f.events.includes('claim'));assert.ok(f.events.includes('ack:claim'));
    assert.ok(!f.events.includes('stage'));assert.ok(!f.events.includes('settled'));
  } finally {Date.now=originalNow;globalThis.fetch=originalFetch;}
});

test('a slow final Scheduler proof cannot consume the consumer grace window', async () => {
  const f=fixture(),originalFetch=globalThis.fetch,originalNow=Date.now;let now=originalNow(),posts=0,checks=0;
  const issuance={...input,previousExpiresAt:now+600_000,refreshSeconds:300};Date.now=()=>now;
  f.env.SCHEDULER_PROOF={async assertIssuance(){if(++checks===2)now+=300_000;}};
  globalThis.fetch=async(_url,options)=>{if(options.method==='POST')posts++;return Response.json({success:true,result:{id:issuance.serviceTokenId,enabled:true,duration:'forever'}});};
  try {await assert.rejects(f.issuer.issue({issuance,admission:held,gateProof}),/grace period/);assert.equal(posts,0);assert.equal(checks,2);}
  finally {Date.now=originalNow;globalThis.fetch=originalFetch;}
});

test('issuer persists the exact receipt commitment before Vault and stops on uncertain intent acknowledgements', async () => {
  for (const failing of ['prepare','acknowledge']) {
    const f=fixture(), original=globalThis.fetch;globalThis.fetch=providerFetch(f.events);
    let prepared=false;
    f.env.RECEIPT_INTENTS={async prepare(input){f.events.push('prepare:vault-receipt');assert.equal(input.jobId,jobId);assert.equal(input.path,inputPath());assert.match(input.digest,/^hmac-sha256:v2:/);prepared=true;if(failing==='prepare')throw Error('receipt intent unavailable');},async acknowledge(input){assert.equal(prepared,true);f.events.push('ack:vault-receipt');if(failing==='acknowledge')throw Error('receipt intent unavailable');}};
    try {
      await assert.rejects(f.issuer.issue({issuance:input,admission:held,gateProof}),/receipt intent unavailable/);
      assert.equal(f.events.filter(x=>x==='provider').length,1);
      assert.equal(f.events.includes('stage'),false);
      assert.equal(f.events.includes('archive'),false);
      assert.equal(f.events.includes('receipt'),failing==='acknowledge');
    } finally {globalThis.fetch=original;}
  }
  function inputPath(){return input.path;}
});

test('direct issuer requires gate proof before provider and refuses failed consume',async()=>{
 const f=fixture(),original=globalThis.fetch;let posts=0;globalThis.fetch=async (url,options)=>{if(options.method==='POST')posts++;return providerFetch(f.events)(url,options);};
 try{await assert.rejects(f.issuer.issue({issuance:input,admission:held}),/gate proof/);assert.equal(posts,0);f.env.ISSUER_GATE_PROOF.consume=async()=>{throw Error('gate fenced')};await assert.rejects(f.issuer.issue({issuance:input,admission:held,gateProof}),/gate fenced/);assert.equal(posts,0);}finally{globalThis.fetch=original;}
});

test('gate consumption that outlasts the refresh grace never posts',async()=>{
 const f=fixture(),original=globalThis.fetch,now=Date.now;let elapsed=0,posts=0;Date.now=()=>now()+elapsed;globalThis.fetch=async(url,options)=>{if(options.method==='POST')posts++;return providerFetch(f.events)(url,options);};
 f.env.ISSUER_GATE_PROOF.consume=async()=>{elapsed=3600000;};
 try{await assert.rejects(f.issuer.issue({issuance:input,admission:held,gateProof}),/grace period/);assert.equal(posts,0);}finally{Date.now=now;globalThis.fetch=original;}
});

test('Operations pause during gate consumption prevents provider POST',async()=>{
 const f=fixture(),original=globalThis.fetch;let posts=0;globalThis.fetch=async(url,options)=>{if(options.method==='POST')posts++;return providerFetch(f.events)(url,options);};
 f.env.ISSUER_GATE_PROOF.consume=async()=>{f.rejectProof();};
 try{await assert.rejects(f.issuer.issue({issuance:input,admission:held,gateProof}),/admission fenced/);assert.equal(posts,0);}finally{globalThis.fetch=original;}
});

test('enabled issuer still refuses all provider calls until the graph is verified',async()=>{const f=fixture(),before=globalThis.fetch;let calls=0;globalThis.fetch=async()=>{calls++;throw Error('unexpected provider call');};try{await assert.rejects(new ClosedV2Issuer({},f.env).issue({issuance:input,admission:held,gateProof}),/graph not verified/);assert.equal(calls,0);assert.deepEqual(f.events,[]);}finally{globalThis.fetch=before;}});
