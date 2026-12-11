import { test } from 'node:test';
import assert from 'node:assert/strict';
import gateway from '../services/gateway/src/index.ts';

const calls = [];
const env = {
  IDENTITY: { login: async () => ({client_token:'token'}), lookup: async token => token === 'good' ? {role:'test',subject:'workload',expiresAt:Date.now()+1000} : null, revoke: async () => true },
  POLICY: { authorize: async (_role, path, operation) => { calls.push([path,operation]); return path === 'secret/data/app' && ['read','write'].includes(operation); } },
  KV: { read: async () => ({data:{password:'value'},metadata:{version:1}}), write: async input => ({version:input.cas+1}), list: async () => ({keys:[]}), delete: async () => {} },
  OPERATIONS: { begin: async ({id}) => ({ id, epoch: 1 }), assertEpoch: async () => {}, finish: async () => {} },
  ROTATION: {}, AUDIT: { record: async () => {} }
};
function req(path, options={}) { return new Request(`https://example.test/v1/${path}`, { ...options, headers:{'x-vault-token':'good', ...options.headers} }); }

function cutoverFixture() {
  const id = '11111111-1111-4111-8111-111111111111';
  const path = {path:'migrate/key',currentVersion:1,managed:false,versions:[{operationId:'op',version:1,itemId:'item',digest:'hmac',createdAt:'2026-01-01T00:00:00Z',deletedAt:null}]};
  let session = null, maintenance = true, bookmark = 'vault', ledgerMismatch = false, pendingAudit = 0, pendingToken = 0;
  const admin = {
    async status() { return {epoch:2,maintenance,outstanding:session && session.state !== 'completed' ? 1 : 0}; },
    async currentBookmark() { return 'operations'; },
    async beginBridgeCutover(input) { session ??= {id:input.id,epoch:2,state:'verifying',evidence:input.evidence,proof:null}; },
    async bridgeCutoverStatus() { return session; },
    async prepareBridgeCutover({proof}) { session.proof = proof; session.state = 'prepared'; },
    async commitBridgeCutover({proof}) { if (proof !== session.proof) throw Error('proof changed'); session.state='completed'; maintenance=false; },
    async cancelBridgeCutover() { session.state='cancelled'; },
    async recoveryPaths() { return ['migrate/key']; },
    async recoveryPathState() { return {unresolvedIssuance:0,quarantined:false,pendingBootstraps:0}; },
    async recoveryVersions({afterVersion}) { return afterVersion ? [] : [{version:1,publication:{operation_id:'op',item_id:'item',digest:ledgerMismatch?'different':'hmac',completed:1},deletion:null,publicationArchiveVerified:true}]; },
    async schedulerHistoryStatus() { return {revision:0,snapshot:null,complete:false}; },
    async bridgeCutoverTokens() { return [{id:'token',generation:1}]; },
  };
  const tested = {...env, IDENTITY:{...env.IDENTITY,verifyOperator:async () => ({role:'admin',subject:'operator'}),async bridgeCutoverState(tokens){return tokens.map(token=>({...token,pending:pendingToken,bookmark:'token-bookmark'}));}},
    AUDIT_OPERATOR:{async record(){},async bridgeCutoverState(){return {pending:pendingAudit,bookmark:'audit-bookmark'};}}, OPERATIONS_ADMIN:admin,
    VAULT_RECOVERY:{async currentBookmark(){return bookmark;},async captureBridgeCutover(){return structuredClone([path]);}},
    SCHEDULER_RECOVERY:{async currentBookmark(){return 'scheduler';},async bridgeCutoverState(){return {revision:0,pending:0,auditPending:0,rebased:false,snapshot:JSON.stringify({schedules:[],pendingSchedules:[],jobs:[],adoption:[]})};}} };
  const headers = {authorization:'Bearer jwt','x-cygnus-operator-role':'admin'};
  const call = (action, body) => gateway.fetch(req(`operations/bridge-cutover-${action}`,{method:'POST',headers,body:JSON.stringify({id,registryComplete:true,noOutOfBandRestore:true,...body})}),tested);
  return {id,call,path,admin,get session(){return session;},setBookmark(value){bookmark=value;},setLedgerMismatch(){ledgerMismatch=true;},setPendingAudit(){pendingAudit=1;},setPendingToken(){pendingToken=1;}};
}

test('operator bridge cutover verifies complete metadata before its single-use release', async () => {
  const f = cutoverFixture();
  assert.equal((await f.call('prepare',{evidence:'bindings'})).status,400);
  assert.equal((await f.call('prepare',{evidence:'bindings',attested:true,registryComplete:false})).status,400);
  assert.equal((await f.call('prepare',{evidence:'bindings',attested:true,noOutOfBandRestore:false})).status,400);
  assert.equal((await f.call('prepare',{evidence:'bindings',attested:true})).status,200);
  assert.equal(f.session.state,'prepared');
  assert.equal((await f.call('commit',{attested:true,registryComplete:false})).status,400);
  assert.equal((await f.call('commit',{attested:true})).status,200);
  assert.equal(f.session.state,'completed');
});

test('bridge cutover refuses a ninth ledger version when the local inventory has eight', async () => {
  for (const count of [8,9]) {
    const f = cutoverFixture();
    f.path.currentVersion = 8;
    f.path.versions = Array.from({length:8},(_,index) => ({operationId:`op-${index+1}`,version:index+1,itemId:`item-${index+1}`,digest:`digest-${index+1}`,createdAt:'2026-01-01T00:00:00Z',deletedAt:null}));
    f.admin.recoveryVersions = async ({afterVersion,limit}) => Array.from({length:count},(_,index) => ({version:index+1,publication:{operation_id:`op-${index+1}`,item_id:`item-${index+1}`,digest:`digest-${index+1}`,completed:1},deletion:null,publicationArchiveVerified:true})).filter(row=>row.version>(afterVersion??0)).slice(0,limit);
    assert.equal((await f.call('prepare',{evidence:'bindings',attested:true})).status,count === 8 ? 200 : 503);
    assert.equal(f.session.state,count === 8 ? 'prepared' : 'verifying');
  }
});

test('bridge cutover rejects changed or independently inconsistent metadata', async () => {
  const f = cutoverFixture();
  f.setLedgerMismatch();
  assert.equal((await f.call('prepare',{evidence:'bindings',attested:true})).status,503);
  assert.equal(f.session.state,'verifying');
  const g = cutoverFixture();
  assert.equal((await g.call('prepare',{evidence:'bindings',attested:true})).status,200);
  g.setBookmark('changed');
  assert.equal((await g.call('commit',{attested:true})).status,503);
  assert.equal(g.session.state,'prepared');
});

test('bridge cutover refuses undrained journal and token outboxes', async () => {
  for (const setter of ['setPendingAudit', 'setPendingToken']) {
    const f = cutoverFixture(); f[setter]();
    assert.equal((await f.call('prepare',{evidence:'bindings',attested:true})).status,503);
    assert.equal(f.session.state,'verifying');
  }
});

test('retirement requires operator authentication and exact explicit confirmation', async () => {
  let retired = 0, captured;
  const tested = { ...env, IDENTITY:{...env.IDENTITY, verifyOperator:async () => ({role:'admin',subject:'operator'})},
    AUDIT_OPERATOR:{async record(){}}, OPERATIONS_ADMIN:{async retire(input) { retired++; captured=input; return {state:'archived',outstanding:13}; }} };
  const headers = {authorization:'Bearer jwt','x-cygnus-operator-role':'admin'};
  const body = {id:'11111111-1111-4111-8111-111111111111',expectedAdmissionIds:['one'],reason:'staging retirement',confirm:true};
  assert.equal((await gateway.fetch(req('operations/retire',{method:'POST',body:JSON.stringify(body)}),tested)).status,403);
  assert.equal((await gateway.fetch(req('operations/retire',{method:'POST',headers,body:JSON.stringify({...body,confirm:false})}),tested)).status,400);
  assert.equal((await gateway.fetch(req('operations/retire',{method:'POST',headers,body:JSON.stringify({...body,expectedAdmissionIds:['one','one']})}),tested)).status,400);
  const response = await gateway.fetch(req('operations/retire',{method:'POST',headers,body:JSON.stringify(body)}),tested);
  assert.equal(response.status,200); assert.equal(retired,1);
  assert.equal(captured.operator,'admin:operator'); assert.equal(captured.confirm,true);
});

test('operator sees explicit incomplete adoption while verifier failures remain masked', async () => {
  const tested = { ...env, IDENTITY:{...env.IDENTITY, verifyOperator:async () => ({role:'admin',subject:'operator'})},
    AUDIT_OPERATOR:{async record(){}}, RECOVERY_TARGET:{ async verifyReplacement() { return {ready:false,reason:'consumer_adoption_incomplete',sourceResumeAuthorized:false}; } } };
  const request = () => req('operations/verify-replacement', {method:'POST', headers:{authorization:'Bearer jwt','x-cygnus-operator-role':'admin'},
    body:JSON.stringify({manifestId:'11111111-1111-4111-8111-111111111111',replacementJobId:'22222222-2222-4222-8222-222222222222'})});
  const blocked = await gateway.fetch(request(),tested);
  assert.equal(blocked.status,200);
  assert.deepEqual((await blocked.json()).data,{ready:false,reason:'consumer_adoption_incomplete',sourceResumeAuthorized:false});
  tested.RECOVERY_TARGET.verifyReplacement = async () => { throw Error('private upstream failure'); };
  const failed = await gateway.fetch(request(),tested);
  assert.equal(failed.status,503);
  assert.doesNotMatch(JSON.stringify(await failed.json()),/private upstream failure/);
});

test('mount discovery checks actual secret policy and reports KV v2', async () => {
  const result = await gateway.fetch(req('sys/internal/ui/mounts/secret/app'),env);
  assert.equal(result.status,200);
  assert.equal((await result.json()).data.options.version,'2');
  assert.deepEqual(calls.at(-1),['secret/data/app','read']);
});
test('reads preserve KV envelope and disable caching', async () => {
  const result = await gateway.fetch(req('secret/data/app'),env);
  assert.equal(result.status,200);
  assert.equal(result.headers.get('cache-control'),'no-store');
  assert.equal((await result.json()).data.data.password,'value');
});

test('failed KV reads release only the read admission and correlate audit IDs', async () => {
  const active = new Map(), events = []; let admission;
  const operations = {
    async begin(input) { admission = input; active.set(input.id, input.kind); return {id:input.id,epoch:1}; },
    async assertEpoch() {},
    async finish({id}) { assert.ok(active.delete(id)); },
  };
  const tested = { ...env, OPERATIONS:operations,
    AUDIT:{async record(event) { events.push(event); }},
    KV:{...env.KV, async read() { throw Error('private capacity error'); }} };
  const result = await gateway.fetch(req('secret/data/app'), tested);
  assert.equal(result.status,503);
  assert.doesNotMatch(JSON.stringify(await result.json()), /private capacity error/);
  assert.equal(active.size,0);
  assert.equal(admission.kind,'gateway-read');
  assert.ok(events.length);
  assert.ok(events.every(event => event.requestId === admission.id));
});

test('a read audit failure drains only the outer admission while a late audit remains fenced', async () => {
  const active = new Map(); let paused = false, release;
  const blocked = new Promise(resolve => { release = resolve; });
  const operations = {
    async begin(input) { if (paused) throw Error('maintenance'); active.set(input.id,input.kind); return {id:input.id,epoch:1}; },
    async assertEpoch() {}, async finish({id}) { assert.ok(active.delete(id)); },
  };
  let late;
  const tested = { ...env, OPERATIONS:operations, AUDIT:{async record() {
    late ??= blocked.then(() => operations.begin({id:'late-audit',kind:'audit-append'}));
    throw Error('audit delivery uncertain');
  }} };
  const result = await gateway.fetch(req('secret/data/app'), tested);
  assert.equal(result.status,503);
  assert.equal(active.size,0);
  paused = true;
  release();
  await assert.rejects(late, /maintenance/);
  assert.equal(active.size,0);
});

test('a read does not clear an already admitted uncertain audit write', async () => {
  const active = new Map(); let started = false;
  const operations = {
    async begin(input) { active.set(input.id,input.kind); return {id:input.id,epoch:1}; },
    async assertEpoch() {}, async finish({id}) { assert.ok(active.delete(id)); },
  };
  const tested = { ...env, OPERATIONS:operations, AUDIT:{async record() {
    if (!started) { started = true; await operations.begin({id:'audit-inflight',kind:'audit-append'}); }
    throw Error('audit acknowledgement unknown');
  }} };
  assert.equal((await gateway.fetch(req('secret/data/app'),tested)).status,503);
  assert.deepEqual([...active.entries()],[['audit-inflight','audit-append']]);
});

test('only canonical KV reads and metadata lists receive a read admission', async () => {
  let admission;
  const tested = { ...env, OPERATIONS:{
    async begin(input) { admission = input; return {id:input.id,epoch:1}; },
    async assertEpoch() {}, async finish() {},
  }};
  for (const [request, kind] of [
    [req('secret/data/app'), 'gateway-read'],
    [req('secret/metadata?list=true'), 'gateway-read'],
    [req('secret/metadata/sub',{method:'LIST'}), 'gateway-read'],
    [req('secret/data/app',{method:'POST',body:JSON.stringify({data:{x:1}})}), 'gateway'],
    [req('secret/data/app%2Fother'), 'gateway'],
    [req('rotation/jobs/job'), 'gateway'],
  ]) {
    await gateway.fetch(request, tested);
    assert.equal(admission.kind,kind);
  }
});

test('failed writes keep generic admissions and failed read completion stays fenced', async () => {
  const active = new Map(); let failFinish = false;
  const operations = {
    async begin(input) { active.set(input.id,input.kind); return {id:input.id,epoch:1}; },
    async assertEpoch() {}, async finish({id}) { if (failFinish) throw Error('finish outcome unknown'); active.delete(id); },
  };
  const tested = { ...env, OPERATIONS:operations,
    KV:{...env.KV, async write() { throw Error('write outcome unknown'); }, async read() { throw Error('read unavailable'); }} };
  const write = await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{x:1}})}),tested);
  assert.equal(write.status,503);
  assert.deepEqual([...active.values()],['gateway']);
  failFinish = true;
  const read = await gateway.fetch(req('secret/data/app'),tested);
  assert.equal(read.status,503);
  assert.deepEqual([...active.values()],['gateway','gateway-read']);
});
test('write passes CAS and rejects bad requests and paths', async () => {
  const result = await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{password:'x'},options:{cas:1}})}),env);
  assert.equal((await result.json()).data.version,2);
  assert.equal((await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{},options:{cas:-1}})}),env)).status,400);
  assert.equal((await gateway.fetch(req('secret/data/app%2Fother'),env)).status,400);
  assert.equal((await gateway.fetch(req('secret/data/private'),env)).status,403);
});

const target = { path: 'staging/token', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36) };
const rotatePolicy = { authorize: async (_role, path, capability) => (capability === 'delete' && path === 'rotation/quarantine') || (capability === 'rotate' && (
  path.startsWith('rotation/') || path === `secret/data/${target.path}` || path === `providers/access/${target.accountId}/${target.serviceTokenId}`)) };

test('rotation checks secret path and provider before accessing schedules and jobs', async () => {
  let calls = 0;
  const rotation = { async getSchedule() { return { config: target, nextDue: 123 }; },
    async status() { return { ...target, state: 'needs_recovery' }; },
    async disable(input) { calls++; assert.deepEqual({...input, requestId: undefined}, {...target, requestId: undefined}); assert.ok(input.requestId); },
    async start(input) { calls++; assert.deepEqual({...input, requestId: undefined}, {...target, requestId: undefined}); assert.ok(input.requestId); },
    async recover() { calls++; }, async quarantine() { calls++; }, async enrollLegacy() { calls++; }, async configure() { calls++; } };
  const allowed = { ...env, ROTATION: rotation, POLICY: rotatePolicy };
  const blocked = { ...allowed, POLICY: { authorize: async (_role, path) => path.startsWith('rotation/') } };
  const requests = [
    () => req('rotation/disable', { method: 'POST', body: JSON.stringify({ path: target.path }) }),
    () => req('rotation/start', { method: 'POST', body: JSON.stringify({ path: target.path }) }),
    () => req('rotation/configure', { method: 'POST', body: JSON.stringify(target) }),
    () => req('rotation/schedule?path=staging%2Ftoken'),
    () => req('rotation/jobs/job'),
    () => req('rotation/recover', { method: 'POST', body: JSON.stringify({ jobId: 'job' }) }),
    () => req('rotation/quarantine', { method: 'POST', body: JSON.stringify({ jobId: 'job' }) }),
    () => req('rotation/enroll', { method: 'POST', body: JSON.stringify({ jobId: 'job', consumers: [{role: 'test', subject: 'workload'}] }) }),
  ];
  for (const request of requests) assert.equal((await gateway.fetch(request(), blocked)).status, 403);
  assert.equal(calls, 0);
  for (const request of requests) assert.equal((await gateway.fetch(request(), allowed)).status, 200);
  assert.equal(calls, 6);
  const rotateOnly = { ...allowed, POLICY: { authorize: async (role, path, capability) => capability !== 'delete' && rotatePolicy.authorize(role, path, capability) } };
  assert.equal((await gateway.fetch(requests[6](), rotateOnly)).status, 403);
  assert.equal(calls, 6);
  const providerDenied = { ...allowed, POLICY: { authorize: async (_role, path) => !path.startsWith('providers/access/') } };
  assert.equal((await gateway.fetch(requests[2](), providerDenied)).status, 403);
  assert.equal(calls, 6);
});

test('consumer acknowledgement uses authenticated identity and requires secret read access', async () => {
  let input;
  const tested = { ...env, ROTATION: { acknowledge: async value => { input = value; } } };
  const request = body => req('rotation/ack', { method: 'POST', body: JSON.stringify(body) });
  assert.equal((await gateway.fetch(request({ path: 'app', version: 3, subject: 'impersonated' }), tested)).status, 200);
  assert.equal(input.subject, 'workload');
  assert.equal(input.role, 'test');
  assert.equal(input.version, 3);
  assert.equal((await gateway.fetch(request({ path: 'private', version: 3 }), tested)).status, 403);
  assert.equal((await gateway.fetch(request({ path: 'app', version: 0 }), tested)).status, 400);
});

test('retirement readiness requires rotate authorization on both old and replacement targets', async () => {
  const replacement = { path: 'replacement', accountId: target.accountId, serviceTokenId: 'c'.repeat(36) };
  let calls = 0;
  const tested = { ...env, ROTATION: { status: async ({jobId}) => jobId === 'old' ? target : replacement, retirementReadiness: async () => { calls++; return { providerRevocationRequired: true }; } },
    POLICY: { authorize: async (_role, path) => path.startsWith('rotation/') || path === `secret/data/${target.path}` || path === `providers/access/${target.accountId}/${target.serviceTokenId}` } };
  const request = () => req('rotation/retirement-readiness', { method: 'POST', body: JSON.stringify({ jobId: 'old', replacementJobId: 'new' }) });
  assert.equal((await gateway.fetch(request(), tested)).status, 403);
  assert.equal(calls, 0);
  tested.POLICY.authorize = async () => true;
  assert.equal((await gateway.fetch(request(), tested)).status, 200);
  assert.equal(calls, 1);
});

test('success audit outage does not turn a committed write into an error', async () => {
  let commits = 0;
  const tested = { ...env, KV: { ...env.KV, write: async () => { commits++; return {version: commits}; } },
    AUDIT: { record: async ({phase}) => { if (phase === 'success') throw Error('audit unavailable'); } } };
  const result = await gateway.fetch(req('secret/data/app', { method: 'POST', body: JSON.stringify({data: {password:'value'}}) }), tested);
  assert.equal(result.status, 200);
  assert.equal((await result.json()).data.version, 1);
  assert.equal(commits, 1);
});

test('audits successful login, denied requests, and self revocation without credentials', async () => {
  const events = [];
  const tested = { ...env, AUDIT: { record: async event => events.push(event) } };
  await gateway.fetch(req('auth/jwt/login', {method:'POST', body:JSON.stringify({role:'test',jwt:'private-jwt'})}), tested);
  await gateway.fetch(req('secret/data/private'), tested);
  await gateway.fetch(req('secret/data/app', {headers:{'x-vault-token':'bad-token'}}), tested);
  await gateway.fetch(req('auth/token/revoke-self', {method:'POST'}), tested);
  assert.equal(events.filter(e => e.path === 'auth/jwt/login' && e.phase === 'success').length, 1);
  assert.equal(events.filter(e => e.phase === 'denied').length, 2);
  assert.equal(events.filter(e => e.path === 'auth/token/revoke-self' && e.phase === 'success').length, 1);
  assert.doesNotMatch(JSON.stringify(events), /private-jwt|bad-token|good/);
});

test('malformed JSON is a client error', async () => {
  assert.equal((await gateway.fetch(req('secret/data/app', {method:'POST',body:'{'}), env)).status, 400);
});

test('read values and denied decisions fail closed when their audit outcome is unavailable', async () => {
  const tested = { ...env, AUDIT: { record: async ({phase}) => {
    if (phase === 'success' || phase === 'denied') throw Error('audit unavailable');
  } } };
  const read = await gateway.fetch(req('secret/data/app'), tested);
  assert.equal(read.status, 503);
  assert.doesNotMatch(await read.text(), /value/);
  const denied = await gateway.fetch(req('secret/data/private'), tested);
  assert.equal(denied.status, 503);
});

test('login distinguishes token-store outages from invalid credentials', async () => {
  const request = () => req('auth/jwt/login', {method:'POST',body:JSON.stringify({role:'test',jwt:'jwt'})});
  const unavailable = { ...env, IDENTITY: { ...env.IDENTITY, login: async () => { throw Error('token storage unavailable'); } } };
  const invalid = { ...env, IDENTITY: { ...env.IDENTITY, login: async () => { throw Error('invalid credentials'); } } };
  assert.equal((await gateway.fetch(request(), unavailable)).status, 503);
  assert.equal((await gateway.fetch(request(), invalid)).status, 403);
});

test('mount discovery requires durable audit of intent and outcome', async () => {
  const events = [];
  const tested = { ...env, AUDIT: { record: async event => { events.push(event); } } };
  assert.equal((await gateway.fetch(req('sys/internal/ui/mounts/secret/app'), tested)).status, 200);
  assert.deepEqual(events.map(event => event.phase), ['request', 'success']);
  assert.ok(events.every(event => event.capability === 'discover' && event.role === 'test'));
  const unavailable = { ...env, AUDIT: { record: async ({phase}) => { if (phase === 'success') throw Error('journal down'); } } };
  assert.equal((await gateway.fetch(req('sys/internal/ui/mounts/secret/app'), unavailable)).status, 503);
});

test('validation errors are recorded without request payloads', async () => {
  const events = [];
  const tested = { ...env, AUDIT: { record: async event => { events.push(event); } } };
  const invalidLogin = await gateway.fetch(req('auth/jwt/login', { method: 'POST', body: JSON.stringify({role: 'test', jwt: 4, data: 'private-value'}) }), tested);
  assert.equal(invalidLogin.status, 400);
  const invalidWrite = await gateway.fetch(req('secret/data/app', {method: 'POST', body: JSON.stringify({data: [], secret: 'private-value'})}), tested);
  assert.equal(invalidWrite.status, 400);
  assert.equal(events.filter(event => event.phase === 'failure' && event.status === 400).length, 2);
  assert.doesNotMatch(JSON.stringify(events), /private-value/);
});

test('malformed requests and rejected logins fail closed when failure audit is unavailable', async () => {
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, login: async () => { throw Error('invalid credentials'); } },
    AUDIT: { record: async ({ phase }) => { if (phase === 'failure') throw Error('audit unavailable'); } } };
  const malformed = await gateway.fetch(req('secret/data/app', { method:'POST', body:'{' }), tested);
  const invalidLogin = await gateway.fetch(req('auth/jwt/login', { method:'POST', body: JSON.stringify({ role:'test', jwt:'invalid' }) }), tested);
  assert.equal(malformed.status, 503);
  assert.equal(invalidLogin.status, 503);
});

test('maintenance fencing drains successful requests and retains uncertain operations', async () => {
  const active = new Map();
  let paused = false;
  const operations = {
    begin: async ({ id }) => { if (paused) throw Error('maintenance'); active.set(id, true); return { id, epoch: 1 }; },
    assertEpoch: async () => { if (paused) throw Error('maintenance'); },
    finish: async ({ id }) => { active.delete(id); },
  };
  const tested = { ...env, OPERATIONS: operations };
  assert.equal((await gateway.fetch(req('secret/data/app'), tested)).status, 200);
  assert.equal(active.size, 0);
  const unavailable = { ...tested, KV: { ...env.KV, read: async () => { throw Error('RPC lost'); }, write: async () => { throw Error('RPC lost'); } } };
  assert.equal((await gateway.fetch(req('secret/data/app'), unavailable)).status, 503);
  assert.equal(active.size, 0);
  assert.equal((await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{x:1}})}), unavailable)).status, 503);
  assert.equal(active.size, 1);
  paused = true;
  assert.equal((await gateway.fetch(req('secret/data/app'), tested)).status, 503);
  assert.equal(active.size, 1);
});

test('operator endpoint uses separate JWT identity and audits maintenance actions', async () => {
  const events = [];
  let pauses = 0;
  const tested = { ...env,
    IDENTITY: { ...env.IDENTITY, verifyOperator: async (role, jwt) => {
      if (role !== 'admin' || jwt !== 'workload-jwt') throw Error('invalid credentials');
      return { role, subject: 'operator' };
    } },
    OPERATIONS_ADMIN: { status: async () => ({ maintenance: false }), pause: async () => { pauses++; return { maintenance: true }; } },
    AUDIT_OPERATOR: { record: async event => events.push(event) },
  };
  const request = (jwt) => req('operations/pause', { method: 'POST', headers: { authorization: `Bearer ${jwt}`, 'x-cygnus-operator-role': 'admin' } });
  assert.equal((await gateway.fetch(request('wrong'), tested)).status, 403);
  assert.equal(pauses, 0);
  assert.equal((await gateway.fetch(request('workload-jwt'), tested)).status, 200);
  assert.equal(pauses, 1);
  assert.deepEqual(events.map(event => event.phase), ['request', 'success']);
  assert.doesNotMatch(JSON.stringify(events), /workload-jwt/);
});

test('operator reconciliation is read-only, audited, and requires stable drained maintenance', async () => {
  const events = [];
  let status = { maintenance: true, outstanding: 0, epoch: 4 };
  let inspectionCalls = 0;
  const tested = { ...env,
    IDENTITY: { ...env.IDENTITY, verifyOperator: async (_role, jwt) => {
      if (jwt !== 'valid-jwt') throw Error('invalid credentials');
      return { role: 'admin', subject: 'operator' };
    } },
    OPERATIONS_ADMIN: { status: async () => ({ ...status }), publicationPath: async () => ({
      latest: { operation_id: 'job', version: 2, item_id: 'item', completed: 1 }, unresolvedIssuance: 0,
    }) },
    VAULT_RECOVERY: { inspect: async () => { inspectionCalls++; return { currentVersion: 2, managed: true, pending: null }; },
      verifyActive: async () => ({ version: 2, itemId: 'item' }),
      versions: async () => [{ version: 1, tombstone: { operationId: 'delete-1', completed: true } }] },
    AUDIT_OPERATOR: { record: async event => events.push(event) },
  };
  const request = jwt => req('operations/reconcile?path=app', { headers: { authorization: `Bearer ${jwt}`, 'x-cygnus-operator-role': 'admin' } });
  assert.equal((await gateway.fetch(request('wrong'), tested)).status, 403);
  status.maintenance = false;
  assert.equal((await gateway.fetch(request('valid-jwt'), tested)).status, 409);
  assert.equal(inspectionCalls, 0);
  status = { maintenance: true, outstanding: 0, epoch: 4 };
  const response = await gateway.fetch(request('valid-jwt'), tested);
  assert.equal(response.status, 200);
  const report = (await response.json()).data;
  assert.equal(report.matchesLedger, true);
  assert.equal(report.integrity, 'verified');
  assert.equal(report.restoreAuthorized, false);
  assert.ok(report.limitations.includes('issuer_generation_unverified'));
  const versionsResponse = await gateway.fetch(req('operations/reconcile-versions?path=app&afterVersion=0&limit=1', { headers: { authorization: 'Bearer valid-jwt', 'x-cygnus-operator-role': 'admin' } }), tested);
  assert.equal(versionsResponse.status, 200);
  const versions = (await versionsResponse.json()).data;
  assert.equal(versions.versions[0].tombstone.operationId, 'delete-1');
  assert.equal(versions.restoreAuthorized, false);
  assert.doesNotMatch(JSON.stringify(events), /valid-jwt/);
  tested.VAULT_RECOVERY.verifyActive = async () => { throw Error('integrity or provider unavailable'); };
  const unavailable = (await (await gateway.fetch(request('valid-jwt'), tested)).json()).data;
  assert.equal(unavailable.integrity, 'unavailable');
  assert.equal(unavailable.matchesLedger, false);
  tested.VAULT_RECOVERY.inspect = async () => ({ currentVersion: 2, managed: false, pending: null, tombstone: { operationId: 'delete', version: 2, deletedAt: '2026-01-01T00:00:00.000Z', completed: true } });
  tested.VAULT_RECOVERY.verifyActive = async () => { throw Error('must not probe a tombstoned version'); };
  const deleted = (await (await gateway.fetch(request('valid-jwt'), tested)).json()).data;
  assert.equal(deleted.integrity, 'deleted');
  assert.equal(deleted.vault.tombstone.completed, true);
  assert.equal(deleted.matchesLedger, false);
  tested.VAULT_RECOVERY.inspect = async () => { status.epoch++; return { currentVersion: 2, managed: true, pending: null }; };
  assert.equal((await gateway.fetch(request('valid-jwt'), tested)).status, 409);
});

test('bootstrap needs an authenticated preview and explicit attestation before commit', async () => {
  let session;
  let commits = 0;
  const snapshot = { path: 'app', currentVersion: 1, managed: false, versions: [{ operationId: 'write', version: 1,
    itemId: 'item', digest: `hmac-sha256:v2:${'a'.repeat(64)}`, createdAt: '2026-01-01T00:00:00.000Z', deletedAt: null }] };
  const tested = { ...env,
    IDENTITY: { ...env.IDENTITY, verifyOperator: async (_role, jwt) => {
      if (jwt !== 'valid') throw Error('invalid credentials');
      return { role: 'admin', subject: 'operator' };
    } },
    OPERATIONS_ADMIN: { beginBootstrap: async input => { session = { ...input, state: 'preparing' }; },
      bootstrapStatus: async () => session, saveBootstrapPreview: async () => { session.state = 'preview'; },
      commitBootstrap: async input => { assert.equal(input.attested, true); assert.equal(input.operator, 'admin:operator'); commits++; session.state = 'committed'; } },
    VAULT_RECOVERY: { captureBootstrap: async ({ path }) => { assert.equal(path, 'app'); return snapshot; } },
    AUDIT_OPERATOR: { record: async () => {} },
  };
  const headers = { authorization: 'Bearer valid', 'x-cygnus-operator-role': 'admin' };
  const preview = await gateway.fetch(req('operations/bootstrap-preview', { method: 'POST', headers,
    body: JSON.stringify({ path: 'app', evidence: 'incident/123', reason: 'pre-restore baseline' }) }), tested);
  assert.equal(preview.status, 200);
  const result = (await preview.json()).data;
  assert.equal(result.restoreAuthorized, false);
  assert.equal(result.state, 'preview');
  assert.equal((await gateway.fetch(req('operations/bootstrap-commit', { method: 'POST', headers, body: JSON.stringify({ id: result.id }) }), tested)).status, 400);
  assert.equal(commits, 0);
  const committed = await gateway.fetch(req('operations/bootstrap-commit', { method: 'POST', headers, body: JSON.stringify({ id: result.id, attested: true }) }), tested);
  assert.equal(committed.status, 200);
  assert.equal((await committed.json()).data.restoreAuthorized, false);
  assert.equal(commits, 1);
});

test('scheduler reconciliation rejects archive gaps, pending history and rolled back state', async () => {
  let pending = 0, revision = 2, snapshot = 'current', rebased = false;
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    OPERATIONS_ADMIN: { status: async () => ({ maintenance: true, outstanding: 0, epoch: 1 }),
      schedulerHistoryStatus: async () => ({ revision: 2, snapshot: 'current', complete: true }) },
    SCHEDULER_RECOVERY: { historyState: async () => ({ revision, snapshot, pending, rebased }) }, AUDIT_OPERATOR: { record: async () => {} } };
  const request = () => req('operations/reconcile-scheduler', { headers: { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' } });
  const report = async () => (await (await gateway.fetch(request(), tested)).json()).data;
  assert.equal((await report()).matches, true);
  pending = 1; assert.equal((await report()).matches, false);
  pending = 0; revision = 1; assert.equal((await report()).matches, false);
  revision = 2; snapshot = 'different'; assert.equal((await report()).matches, false);
  snapshot = 'current'; rebased = true;
  const rebasedReport = await report();
  assert.equal(rebasedReport.matches, false);
  assert.equal(rebasedReport.restoreAuthorized, false);
  rebased = false;
  snapshot = 'current'; tested.OPERATIONS_ADMIN.schedulerHistoryStatus = async () => ({ revision: 2, snapshot: 'current', complete: false });
  assert.equal((await report()).matches, false);
});

test('scheduler archive inspection is authenticated, bounded and fails when maintenance changes', async () => {
  let maintenance = true, bookmark = 'one', calls = 0, change = false;
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    OPERATIONS_ADMIN: { status: async () => ({ maintenance, outstanding: 0, epoch: 1 }), currentBookmark: async () => bookmark,
      inspectSchedulerHistoryArchive: async ({ revision }) => { calls++; if (change) bookmark = 'two'; return { revision, match: true }; } },
    AUDIT_OPERATOR: { record: async () => {} } };
  const headers = { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' };
  const request = query => gateway.fetch(req(`operations/inspect-scheduler-archive${query}`, { headers }), tested);
  assert.equal((await gateway.fetch(req('operations/inspect-scheduler-archive?revision=1'), tested)).status, 403);
  for (const query of ['', '?revision=0', '?revision=-1', '?revision=1.5', '?revision=01', '?revision=9007199254740992']) assert.equal((await request(query)).status, 400);
  maintenance = false; assert.equal((await request('?revision=1')).status, 409);
  maintenance = true;
  const response = await request('?revision=1');
  assert.deepEqual((await response.json()).data, { revision: 1, match: true, epoch: 1, operationsBookmark: 'one', coverage: 'single_revision', restoreAuthorized: false });
  assert.equal(calls, 1);
  change = true; assert.equal((await request('?revision=1')).status, 409);
});

test('scheduler archive inventory pages pin the maintenance state and stop at mismatches', async () => {
  let maintenance = true, bookmark = 'bookmark-one', epoch = 3, end = 5, mismatch = 0, calls = [];
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    OPERATIONS_ADMIN: { status: async () => ({ maintenance, outstanding: 0, epoch }), currentBookmark: async () => bookmark,
      schedulerHistoryHighWater: async () => end,
      inspectSchedulerHistoryArchive: async ({ revision }) => { calls.push(revision); return { revision, match: revision !== mismatch }; } },
    AUDIT_OPERATOR: { record: async () => {} } };
  const headers = { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' };
  const request = query => gateway.fetch(req(`operations/inventory-scheduler-archives${query}`, { headers }), tested);
  assert.equal((await gateway.fetch(req('operations/inventory-scheduler-archives'), tested)).status, 403);
  for (const query of ['?limit=0', '?limit=11', '?after=1', '?after=0&end=5', '?after=-1', '?after=9007199254740992']) assert.equal((await request(query)).status, 400);
  maintenance = false; assert.equal((await request('')).status, 409); maintenance = true;
  const first = (await (await request('?limit=2')).json()).data;
  assert.deepEqual(first, { after: 0, checkedThrough: 2, end: 5, firstMismatch: null, nextAfter: 2, epoch: 3, operationsBookmark: 'bookmark-one', coverage: 'page_only', restoreAuthorized: false });
  assert.deepEqual(calls, [1, 2]);
  const next = '?after=2&limit=2&end=5&epoch=3&bookmark=bookmark-one';
  mismatch = 4; const bad = (await (await request(next)).json()).data;
  assert.equal(bad.checkedThrough, 3); assert.equal(bad.firstMismatch, 4); assert.equal(bad.nextAfter, null);
  mismatch = 0; bookmark = 'changed'; assert.equal((await request(next)).status, 409);
  bookmark = 'bookmark-one'; epoch = 4; assert.equal((await request(next)).status, 409);
  epoch = 3; end = 6; assert.equal((await request(next)).status, 409);
  end = 5; const second = (await (await request(next)).json()).data;
  assert.equal(second.checkedThrough, 4); assert.equal(second.nextAfter, 4);
  const last = (await (await request('?after=4&end=5&epoch=3&bookmark=bookmark-one')).json()).data;
  assert.equal(last.checkedThrough, 5); assert.equal(last.nextAfter, null); assert.equal(last.restoreAuthorized, false);
  end = 0; const empty = (await (await request('')).json()).data;
  assert.equal(empty.checkedThrough, 0); assert.equal(empty.end, 0); assert.equal(empty.coverage, 'page_only');
  end = 5; tested.OPERATIONS_ADMIN.inspectSchedulerHistoryArchive = async ({ revision }) => { bookmark = 'changed'; return { revision, match: true }; };
  assert.equal((await request('?limit=1')).status, 409);
});

test('quarantine inventory and reapplication require authenticated operator access', async () => {
  let applied = 0;
  const jobId = 'a'.repeat(36);
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async (_role, jwt) => {
    if (jwt !== 'valid') throw Error('invalid credentials'); return { role: 'admin', subject: 'operator' };
  } }, OPERATIONS_ADMIN: { status: async () => ({ maintenance: true, outstanding: 0, epoch: 1 }),
    quarantinePage: async () => [{ path: 'old', jobId, accountId: 'b'.repeat(32), serviceTokenId: 'c'.repeat(36) }] },
    VAULT_RECOVERY: { reapplyQuarantine: async input => { assert.equal(input.path, 'old'); applied++; } },
    AUDIT_OPERATOR: { record: async () => {} } };
  const headers = { authorization: 'Bearer valid', 'x-cygnus-operator-role': 'admin' };
  assert.equal((await gateway.fetch(req('operations/quarantines', { headers: { ...headers, authorization: 'Bearer invalid' } }), tested)).status, 403);
  const list = await gateway.fetch(req('operations/quarantines?limit=1', { headers }), tested);
  assert.equal((await list.json()).data.next, 'old');
  const response = await gateway.fetch(req('operations/quarantine-reapply', { method: 'POST', headers, body: JSON.stringify({ target: 'vault', path: 'old', jobId }) }), tested);
  assert.equal(response.status, 200);
  assert.equal(applied, 1);
});

test('restore preview and apply require operator authentication and remain in maintenance', async () => {
  let preview;
  let applied = 0;
  const status = { maintenance: true, outstanding: 0, epoch: 3 };
  const tested = { ...env,
    IDENTITY: { ...env.IDENTITY, verifyOperator: async (_role, jwt) => {
      if (jwt !== 'valid') throw Error('invalid credentials');
      return { role: 'admin', subject: 'operator' };
    } },
    OPERATIONS_ADMIN: { status: async () => status, createRestorePreview: async input => { preview = input; },
      claimRestore: async ({ id, operator, requestId }) => { assert.equal(id, preview.id); assert.equal(operator, 'admin:operator'); assert.ok(requestId); return { target: preview.target }; },
      restoreStatus: async () => ({ state: 'undo_recorded' }) },
    VAULT_RECOVERY: { currentBookmark: async () => 'undo', bookmarkForTime: async () => 'target',
      applyRestore: async () => { applied++; throw Error('restart'); } },
    AUDIT_OPERATOR: { record: async () => {} },
  };
  const headers = { authorization: 'Bearer valid', 'x-cygnus-operator-role': 'admin' };
  const body = { target: 'vault', timestamp: Date.now() - 60_000, reason: 'drill' };
  assert.equal((await gateway.fetch(req('operations/restore-preview', { method: 'POST', headers: { ...headers, authorization: 'Bearer invalid' }, body: JSON.stringify(body) }), tested)).status, 403);
  const response = await gateway.fetch(req('operations/restore-preview', { method: 'POST', headers, body: JSON.stringify(body) }), tested);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).data.coordinated, false);
  assert.equal(preview.undoBookmark, 'undo');
  assert.equal(preview.operator, 'admin:operator');
  assert.ok(preview.requestId);
  const result = await gateway.fetch(req('operations/restore-apply', { method: 'POST', headers, body: JSON.stringify({ id: preview.id }) }), tested);
  assert.equal(result.status, 202);
  const accepted = (await result.json()).data;
  assert.equal(accepted.maintenanceRequired, true);
  assert.equal(accepted.phase, 'scheduled');
  assert.equal(accepted.outcome, 'unknown');
  assert.equal(accepted.recordState, 'undo_recorded');
  const report = (await (await gateway.fetch(req(`operations/restore-status?id=${preview.id}`, { headers }), tested)).json()).data;
  assert.equal(report.phase, 'scheduled');
  assert.equal(report.outcome, 'unknown');
  assert.equal(applied, 1);
  assert.equal(status.maintenance, true);
  tested.OPERATIONS_ADMIN.restoreStatus = async () => ({ state: 'consumed' });
  const unknown = await gateway.fetch(req('operations/restore-apply', { method: 'POST', headers, body: JSON.stringify({ id: preview.id }) }), tested);
  assert.equal(unknown.status, 503);
});

test('operator authentication failures log fixed fields without credentials or request input', async () => {
  const lines = [];
  const original = console.error;
  console.error = (...parts) => lines.push(parts.map(String).join(' '));
  try {
    const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async (_role, jwt) => {
      if (jwt === 'provider-outage') throw Error('identity provider unavailable');
      throw Error('invalid credentials');
    } } };
    const url = 'operations/status?path=secret-query-value';
    assert.equal((await gateway.fetch(req(url), tested)).status, 403);
    assert.equal((await gateway.fetch(req(url, { headers: {
      authorization: 'Bearer secret-token-value', 'x-cygnus-operator-role': 'secret-role-value',
    } }), tested)).status, 403);
    assert.equal((await gateway.fetch(req(url, { headers: {
      authorization: 'Bearer provider-outage', 'x-cygnus-operator-role': 'admin',
    } }), tested)).status, 503);
    assert.deepEqual(lines.map(JSON.parse), [
      { event: 'operator_authentication_failed', reason: 'missing_credentials' },
      { event: 'operator_authentication_failed', reason: 'invalid_credentials' },
    ]);
    assert.doesNotMatch(lines.join('\n'), /secret-token-value|secret-role-value|secret-query-value|provider-outage/);
  } finally { console.error = original; }
});

test('authenticated restore verification reports marker crossing but keeps maintenance active', async () => {
  let state = 'claimed';
  const id = '11111111-1111-4111-8111-111111111111';
  let actor;
  let evidenceAvailable = true;
  let sourceCalls = 0;
  const events = [];
  const tested = { ...env,
    IDENTITY: { ...env.IDENTITY, verifyOperator: async (_role, jwt) => {
      if (jwt !== 'valid') throw Error('invalid credentials');
      return { role: 'admin', subject: 'operator' };
    } },
    OPERATIONS_ADMIN: { restoreStatus: async () => ({ id, state, target: 'vault' }), verifiedRestoreEvidence: async input => {
      assert.equal(input.id, id); if (!evidenceAvailable) throw Error('archive unavailable');
    } },
    VAULT_RECOVERY: { verifyRestore: async input => { sourceCalls++; actor = input; state = 'verified'; } },
    AUDIT_OPERATOR: { record: async event => events.push(event) },
  };
  const request = token => req('operations/restore-verify', { method: 'POST', headers: {
    authorization: `Bearer ${token}`, 'x-cygnus-operator-role': 'admin',
  }, body: JSON.stringify({ id }) });
  assert.equal((await gateway.fetch(request('invalid'), tested)).status, 403);
  assert.equal((await gateway.fetch(request('valid'), tested)).status, 409);
  state = 'undo_recorded';
  const response = await gateway.fetch(request('valid'), tested);
  assert.equal(response.status, 200);
  const result = (await response.json()).data;
  assert.equal(result.outcome, 'rollback_verified');
  assert.equal(result.maintenanceRequired, true);
  assert.equal(result.evidenceScope, 'historical');
  assert.equal(result.currentStateVerified, false);
  assert.equal(sourceCalls, 1);
  // A later undo may bring the old marker back; the prior evidence remains historical.
  tested.VAULT_RECOVERY.verifyRestore = async () => { throw Error('old marker is present again'); };
  assert.equal((await gateway.fetch(request('valid'), tested)).status, 200);
  evidenceAvailable = false;
  assert.equal((await gateway.fetch(request('valid'), tested)).status, 503);
  evidenceAvailable = true;
  assert.equal(actor.operator, 'admin:operator');
  assert.equal(actor.id, id);
  assert.ok(actor.requestId);
  const status = await gateway.fetch(req(`operations/restore-status?id=${id}`, { headers: {
    authorization: 'Bearer valid', 'x-cygnus-operator-role': 'admin',
  } }), tested);
  assert.equal((await status.json()).data.outcome, 'rollback_verified');
  assert.doesNotMatch(JSON.stringify(events), /Bearer valid/);
});

test('undo preview uses the exact bookmark of the latest verified restore', async () => {
  const originalId = '11111111-1111-4111-8111-111111111111';
  let state = 'undo_recorded';
  let latest = false;
  let preview;
  const tested = { ...env,
    IDENTITY: { ...env.IDENTITY, verifyOperator: async (_role, jwt) => {
      if (jwt !== 'valid') throw Error('invalid credentials');
      return { role: 'admin', subject: 'operator' };
    } },
    OPERATIONS_ADMIN: {
      restoreStatus: async () => ({ state, target: 'vault', actual_undo_bookmark: 'exact-undo' }),
      isLatestVerifiedRestore: async () => latest,
      verifiedRestoreEvidence: async () => {},
      status: async () => ({ maintenance: true, outstanding: 0, epoch: 7 }),
      createRestorePreview: async input => { preview = input; },
    },
    VAULT_RECOVERY: { currentBookmark: async () => 'current' },
    AUDIT_OPERATOR: { record: async () => {} },
  };
  const request = jwt => req('operations/restore-undo-preview', { method: 'POST', headers: {
    authorization: `Bearer ${jwt}`, 'x-cygnus-operator-role': 'admin',
  }, body: JSON.stringify({ id: originalId, reason: 'undo drill' }) });
  assert.equal((await gateway.fetch(request('bad'), tested)).status, 403);
  assert.equal((await gateway.fetch(request('valid'), tested)).status, 409);
  state = 'verified';
  assert.equal((await gateway.fetch(request('valid'), tested)).status, 409);
  latest = true;
  const response = await gateway.fetch(request('valid'), tested);
  assert.equal(response.status, 200);
  assert.equal(preview.bookmark, 'exact-undo');
  assert.equal(preview.undoOf, originalId);
  assert.equal(preview.operator, 'admin:operator');
  assert.equal((await response.json()).data.maintenanceRequired, true);
});

test('readiness report remains partial and detects recovery discrepancies without exposing secrets', async () => {
  let maintenance = true, opsBookmark = 'o1', pending = 0, rebased = false;
  let deletedAt = null, tombstone = null, latestVersion = 2;
  const tested = { ...env,
    IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    OPERATIONS_ADMIN: { status: async () => ({ maintenance, outstanding: 0, epoch: 1 }),
      currentBookmark: async () => opsBookmark,
      publicationPath: async () => ({ latest: { operation_id: 'job', version: latestVersion, item_id: 'item', completed: 1 }, unresolvedIssuance: 0 }),
      schedulerHistoryStatus: async () => ({ revision: 2, snapshot: 'current', complete: true }),
      restoreStatus: async () => null, bootstrapStatus: async () => null, quarantinePage: async () => [] },
    VAULT_RECOVERY: { currentBookmark: async () => 'v1', inspect: async () => ({ currentVersion: 2, managed: true, pending: null, tombstone: null }),
      versions: async () => [{ version: 2, deleted_at: deletedAt, tombstone, digest: 'private-hmac' }],
      verifyActive: async () => ({ version: 2, itemId: 'item' }) },
    SCHEDULER_RECOVERY: { currentBookmark: async () => 's1', historyState: async () => ({ revision: 2, snapshot: 'current', pending, rebased }) },
    AUDIT_OPERATOR: { record: async () => {} },
  };
  const request = () => req('operations/readiness?path=app', { headers: { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' } });
  maintenance = false; assert.equal((await gateway.fetch(request(), tested)).status, 409); maintenance = true;
  let response = await gateway.fetch(request(), tested);
  assert.equal(response.status, 200);
  let report = (await response.json()).data;
  assert.equal(report.resumeAuthorized, false); assert.equal(report.coverage, 'partial'); assert.equal(report.schedulerMatches, true);
  assert.ok(report.findings.includes('access_provider_generation_and_consumers_not_verified'));
  assert.doesNotMatch(JSON.stringify(report), /private-hmac|item/);
  rebased = true; pending = 1; deletedAt = '2026-01-01'; latestVersion = 3;
  report = (await (await gateway.fetch(request(), tested)).json()).data;
  assert.ok(report.findings.includes('scheduler_history_requires_reconciliation'));
  assert.ok(report.findings.includes('deletion_ledger_disagrees_with_vault'));
  assert.ok(report.findings.includes('publication_high_water_disagrees_with_vault'));
  tested.OPERATIONS_ADMIN.bootstrapStatus = async () => { opsBookmark = 'o2'; return null; };
  assert.equal((await gateway.fetch(request(), tested)).status, 409);
});

test('scheduler rebase operator route remains maintenance-only and cannot authorize resume', async () => {
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    SCHEDULER_RECOVERY: { resolveRebase: async ({ requestId }) => ({ resolved: Boolean(requestId) }) },
    AUDIT_OPERATOR: { record: async () => {} } };
  const response = await gateway.fetch(req('operations/reconcile-scheduler-rebase', { method: 'POST', headers: { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' } }), tested);
  assert.equal(response.status, 200);
  assert.deepEqual((await response.json()).data, { resolved: true, restoreAuthorized: false, maintenanceRequired: true });
});

test('bootstrap validation and missing sessions durably record failure outcomes', async () => {
  const events = [];
  let missing = false, failAudit = false;
  const id = '10000000-0000-4000-8000-000000000001';
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    OPERATIONS_ADMIN: { bootstrapStatus: async () => missing ? null : { id, state: 'preview', path: 'app' } },
    AUDIT_OPERATOR: { record: async event => { events.push(event); if (failAudit && event.phase === 'failure') throw Error('audit down'); } },
  };
  const headers = { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' };
  const cases = [
    ['operations/bootstrap-status?id=bad', undefined, 400],
    ['operations/bootstrap-preview', {}, 400],
    ['operations/bootstrap-commit', { id: 'bad' }, 400],
    ['operations/bootstrap-commit', { id }, 400],
  ];
  for (const [path, body, expected] of cases) {
    events.length = 0;
    const response = await gateway.fetch(req(path, { headers, ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}) }), tested);
    assert.equal(response.status, expected);
    assert.deepEqual(events.map(event => [event.phase, event.status]), [['request', undefined], ['failure', expected]]);
  }
  missing = true; events.length = 0;
  assert.equal((await gateway.fetch(req('operations/bootstrap-cancel', { headers, method: 'POST', body: JSON.stringify({ id }) }), tested)).status, 404);
  assert.equal(events.at(-1).phase, 'failure'); assert.equal(events.at(-1).status, 404); assert.equal(events.at(-1).jobId, id);
  failAudit = true;
  assert.equal((await gateway.fetch(req('operations/bootstrap-cancel', { headers, method: 'POST', body: JSON.stringify({ id }) }), tested)).status, 503);
});

test('manifest capture requires operator identity and attestation and fences scheduler bookmarks', async () => {
  const events = [];
  let begins = 0, completes = 0, bookmark = 'stable';
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    AUDIT_OPERATOR: { record: async event => events.push(event) },
    OPERATIONS_ADMIN: { beginRecoveryManifest: async input => { begins++; assert.equal(input.operator, 'admin:operator'); }, completeRecoveryManifest: async input => { completes++; return { id: input.id }; } },
    SCHEDULER_RECOVERY: { currentBookmark: async () => bookmark, historyState: async () => ({ revision: 1, snapshot: '{}', pending: 0, rebased: false }) } };
  const headers = { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' };
  const post = (body, hdrs = headers) => gateway.fetch(req('operations/recovery-manifest', { method: 'POST', headers: hdrs, body: JSON.stringify(body) }), tested);
  assert.equal((await post({ path: 'app', evidence: 'reviewed', attested: true }, {})).status, 403);
  assert.equal((await post({ path: 'app', evidence: 'reviewed' })).status, 400);
  assert.ok(events.some(event => event.phase === 'failure' && event.status === 400));
  assert.equal((await post({ path: 'app', evidence: 'reviewed', attested: true })).status, 200);
  assert.equal(begins, 1); assert.equal(completes, 1);
  tested.SCHEDULER_RECOVERY.historyState = async () => { bookmark = 'changed'; return { revision: 1, snapshot: '{}', pending: 0, rebased: false }; };
  bookmark = 'stable';
  assert.equal((await post({ path: 'app', evidence: 'reviewed', attested: true })).status, 503);
  assert.equal(begins, 2); assert.equal(completes, 1);
});

test('inventory pages include ledger-only paths and versions and reject changed snapshots', async () => {
  let bookmark = 'ops1';
  const tested = { ...env, IDENTITY: { ...env.IDENTITY, verifyOperator: async () => ({ role: 'admin', subject: 'operator' }) },
    OPERATIONS_ADMIN: { status: async () => ({ maintenance: true, outstanding: 0, epoch: 7 }), currentBookmark: async () => bookmark,
      recoveryPaths: async ({ after }) => ['a', 'c'].filter(path => path > after),
      recoveryPathState: async ({ path }) => ({ unresolvedIssuance: path === 'a' ? 1 : 0, quarantined: path === 'a', quarantineJobId: path === 'a' ? 'job' : null, pendingBootstraps: 0 }),
      publicationPath: async ({ path }) => ({ latest: path === 'c' ? { operation_id: 'write', version: 2, item_id: 'item', completed: 1 } : null, unresolvedIssuance: 0 }),
      recoveryVersions: async () => [{ version: 1, publication: { item_id: 'item', digest: 'digest', completed: 1 }, deletion: null, publicationArchiveVerified: true, deletionArchiveVerified: false },
        { version: 3, publication: { item_id: 'other', digest: 'digest', completed: 1 }, deletion: null, publicationArchiveVerified: true, deletionArchiveVerified: false }] },
    VAULT_RECOVERY: { currentBookmark: async () => 'vault1', quarantineStatus: async () => null, inspect: async ({ path }) => path === 'a' ? null : ({ currentVersion: 1, managed: false, pending: path === 'c' ? {} : null, tombstone: null }), paths: async ({ after }) => ['b', 'c'].filter(path => path > after).map(path => ({ path, current_version: 1, managed: 0 })),
      versions: async () => [{ version: 1, item_id: 'item', digest: 'digest', deleted_at: null }, { version: 2, item_id: 'missing', digest: 'digest', deleted_at: null }] },
    AUDIT_OPERATOR: { record: async () => {} } };
  const request = path => req(path, { headers: { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' } });
  let response = await gateway.fetch(request('operations/inventory-paths?limit=2'), tested);
  const first = (await response.json()).data;
  assert.equal(first.page[0].path, 'a'); assert.equal(first.page[0].inVault, false);
  assert.ok(first.page[0].findings.includes('quarantine_state_disagrees'));
  assert.equal(first.page[1].path, 'b'); assert.equal(first.page[1].inIndependentLedger, false);
  assert.ok(first.page[1].findings.includes('publication_high_water_disagrees'));
  assert.equal(first.next, 'b'); assert.equal(first.resumeAuthorized, false);
  assert.equal((await gateway.fetch(request('operations/inventory-paths?after=b'), tested)).status, 400);
  assert.equal((await gateway.fetch(request('operations/inventory-versions?path=app&limit=9'), tested)).status, 400);
  const base = '&vaultBookmark=vault1&operationsBookmark=ops1&epoch=7';
  const second = (await (await gateway.fetch(request(`operations/inventory-paths?limit=2&after=b${base}`), tested)).json()).data;
  assert.equal(second.page[0].path, 'c'); assert.equal(second.page[0].currentVersion, 1); assert.equal(second.page[0].ledgerVersion, 2);
  assert.equal(second.page[0].pending, true); assert.ok(second.page[0].findings.includes('publication_high_water_disagrees'));
  assert.ok(second.page[0].findings.includes('vault_write_pending')); assert.equal(second.next, null);
  response = await gateway.fetch(request(`operations/inventory-versions?path=app&limit=3${base}`), tested);
  const versions = (await response.json()).data;
  assert.deepEqual(versions.page[0], { version: 1, findings: [] });
  assert.ok(versions.page[1].findings.includes('publication_missing_from_ledger'));
  assert.ok(versions.page[2].findings.includes('version_missing_from_vault'));
  assert.doesNotMatch(JSON.stringify(versions), /digest|item/);
  const percentResponse = await gateway.fetch(req('operations/inventory-versions', { method: 'POST', headers: { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' }, body: JSON.stringify({ path: 'a%b' }) }), tested);
  assert.equal(percentResponse.status, 200);
  const traversalResponse = await gateway.fetch(req('operations/inventory-versions', { method: 'POST', headers: { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' }, body: JSON.stringify({ path: 'a/../b' }) }), tested);
  assert.equal(traversalResponse.status, 400);
  const longPath = 'x'.repeat(2500);
  tested.OPERATIONS_ADMIN.recoveryPaths = async ({ after }) => after === longPath ? ['z'] : [];
  tested.VAULT_RECOVERY.paths = async () => [];
  const longResponse = await gateway.fetch(req('operations/inventory-paths', { method: 'POST', headers: { authorization: 'Bearer jwt', 'x-cygnus-operator-role': 'admin' },
    body: JSON.stringify({ after: longPath, vaultBookmark: 'vault1', operationsBookmark: 'ops1', epoch: 7 }) }), tested);
  assert.equal(longResponse.status, 200); assert.equal((await longResponse.json()).data.page[0].path, 'z');
  bookmark = 'ops2';
  assert.equal((await gateway.fetch(request(`operations/inventory-paths?limit=2&after=b${base}`), tested)).status, 409);
});
