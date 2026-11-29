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
test('write passes CAS and rejects bad requests and paths', async () => {
  const result = await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{password:'x'},options:{cas:1}})}),env);
  assert.equal((await result.json()).data.version,2);
  assert.equal((await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{},options:{cas:-1}})}),env)).status,400);
  assert.equal((await gateway.fetch(req('secret/data/app%2Fother'),env)).status,400);
  assert.equal((await gateway.fetch(req('secret/data/private'),env)).status,403);
});

const target = { path: 'staging/token', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36) };
const rotatePolicy = { authorize: async (_role, path, capability) => capability === 'rotate' && (
  path.startsWith('rotation/') || path === `secret/data/${target.path}` || path === `providers/access/${target.accountId}/${target.serviceTokenId}`) };

test('rotation checks secret path and provider before accessing schedules and jobs', async () => {
  let calls = 0;
  const rotation = { async getSchedule() { return { config: target, nextDue: 123 }; },
    async status() { return { ...target, state: 'needs_recovery' }; },
    async disable(input) { calls++; assert.deepEqual({...input, requestId: undefined}, {...target, requestId: undefined}); assert.ok(input.requestId); },
    async start(input) { calls++; assert.deepEqual({...input, requestId: undefined}, {...target, requestId: undefined}); assert.ok(input.requestId); },
    async recover() { calls++; }, async enrollLegacy() { calls++; }, async configure() { calls++; } };
  const allowed = { ...env, ROTATION: rotation, POLICY: rotatePolicy };
  const blocked = { ...allowed, POLICY: { authorize: async (_role, path) => path.startsWith('rotation/') } };
  const requests = [
    () => req('rotation/disable', { method: 'POST', body: JSON.stringify({ path: target.path }) }),
    () => req('rotation/start', { method: 'POST', body: JSON.stringify({ path: target.path }) }),
    () => req('rotation/configure', { method: 'POST', body: JSON.stringify(target) }),
    () => req('rotation/schedule?path=staging%2Ftoken'),
    () => req('rotation/jobs/job'),
    () => req('rotation/recover', { method: 'POST', body: JSON.stringify({ jobId: 'job' }) }),
    () => req('rotation/enroll', { method: 'POST', body: JSON.stringify({ jobId: 'job', consumers: [{role: 'test', subject: 'workload'}] }) }),
  ];
  for (const request of requests) assert.equal((await gateway.fetch(request(), blocked)).status, 403);
  assert.equal(calls, 0);
  for (const request of requests) assert.equal((await gateway.fetch(request(), allowed)).status, 200);
  assert.equal(calls, 5);
  const providerDenied = { ...allowed, POLICY: { authorize: async (_role, path) => !path.startsWith('providers/access/') } };
  assert.equal((await gateway.fetch(requests[2](), providerDenied)).status, 403);
  assert.equal(calls, 5);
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
  const unavailable = { ...tested, KV: { ...env.KV, read: async () => { throw Error('RPC lost'); } } };
  assert.equal((await gateway.fetch(req('secret/data/app'), unavailable)).status, 503);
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
