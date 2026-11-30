import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair, exportPKCS8, exportJWK, jwtVerify } from 'jose';
import worker, { consume } from '../services/staging-consumer/src/index.ts';
import config from '../services/staging-consumer/cloudflare.config.ts';

async function fixture(options = {}) {
  const keys = await generateKeyPair('ES256', { extractable: true });
  const jwk = await exportJWK(keys.publicKey);
  const calls = [], probes = [], heartbeats = []; let ackAttempts = 0;
  const env = {
    JWT_ISSUER: 'https://consumer.example', JWT_AUDIENCE: 'bao', JWT_SUBJECT: 'consumer', JWT_ROLE: 'consumer-role',
    JWT_KEY_ID: 'consumer-key', JWT_PRIVATE_KEY: await exportPKCS8(keys.privateKey), PUBLIC_JWK: JSON.stringify(jwk),
    SECRET_PATH: 'staging/access', KV_MOUNT: 'secret', PROBE_URL: 'https://protected.example/probe',
    CONSUMER_RELEASE_ID: 'release-1', HEARTBEAT: { async record(input) { heartbeats.push(input); } },
    GATEWAY: { async fetch(request) {
      const url = new URL(request.url), path = url.pathname; calls.push({ path, method: request.method });
      if (path.endsWith('/auth/jwt/login')) {
        const body = await request.json();
        assert.equal(body.role, 'consumer-role');
        const verified = await jwtVerify(body.jwt, keys.publicKey, { issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });
        assert.equal(verified.payload.sub, env.JWT_SUBJECT);
        return Response.json({ auth: { client_token: 'test-bao-token' } });
      }
      assert.equal(request.headers.get('x-vault-token'), 'test-bao-token');
      if (path.endsWith('/secret/data/staging/access')) {
        if (options.notPublished) return new Response('', { status: 404 });
        return Response.json({ data: { data: { client_id: 'test-id', client_secret: 'test-secret' },
          metadata: { version: options.invalidVersion ? 0 : 3 } } });
      }
      if (path.endsWith('/secret/data/staging/candidate')) {
        return Response.json({ data: { data: { client_id: 'candidate-id', client_secret: 'candidate-secret' }, metadata: { version: 3 } } });
      }
      if (path.endsWith('/rotation/ack')) {
        calls.at(-1).body = await request.json(); ackAttempts++;
        if (options.staleAck || (options.failFirstAck && ackAttempts === 1)) return new Response(null, { status: options.staleAck ? 409 : 503 });
        return Response.json({ data: { acknowledged: true, version: options.badAck ? 2 : 3 } });
      }
      if (path.endsWith('/auth/token/revoke-self')) {
        if (options.revokeFailure === 'throw') throw new Error('test-secret must not be logged');
        return new Response(null, { status: options.revokeFailure === 'status' ? 503 : 204 });
      }
      throw new Error('unexpected route');
    } },
  };
  const probe = async (_url, init) => {
    probes.push(init); const n = probes.length;
    if (n === 1) return new Response(null, { status: options.openProbe ? 200 : 403 });
    if (n === 2) return new Response(null, { status: options.invalidAccepted ? 200 : 403 });
    return new Response(null, { status: options.badProbe ? 403 : 200 });
  };
  return { env, calls, probes, probe, heartbeats };
}

test('consumer signs a workload login, uses the retrieved credential, acknowledges that exact version, and revokes its token', async () => {
  const f = await fixture();
  assert.equal(await consume(f.env, f.probe), 3);
  assert.deepEqual(f.calls.map(c => c.path), ['/v1/auth/jwt/login', '/v1/secret/data/staging/access', '/v1/rotation/ack', '/v1/auth/token/revoke-self']);
  assert.deepEqual(f.calls[2].body, { path: 'staging/access', version: 3 });
  assert.equal(f.probes[2].headers['CF-Access-Client-Secret'], 'test-secret');
  assert.notEqual(f.probes[1].headers['CF-Access-Client-Secret'], 'test-secret');
  assert.ok(f.probes.every(p => p.redirect === 'manual'));
});

test('consumer never acknowledges invalid, open, or failed probes, and revokes its token', async () => {
  for (const option of ['invalidVersion', 'openProbe', 'invalidAccepted', 'badProbe']) {
    const f = await fixture({ [option]: true });
    await assert.rejects(consume(f.env, f.probe));
    assert.equal(f.calls.some(c => c.path.endsWith('/rotation/ack')), false, option);
    assert.equal(f.calls.at(-1).path, '/v1/auth/token/revoke-self');
  }
});

test('consumer reports a missing path as failure and never acknowledges', async () => {
  const f = await fixture({ notPublished: true });
  await assert.rejects(consume(f.env, f.probe));
  assert.equal(f.probes.length, 0);
  assert.equal(f.calls.some(c => c.path.endsWith('/rotation/ack')), false);
  assert.equal(f.calls.at(-1).path, '/v1/auth/token/revoke-self');
});

test('consumer does not report success if acknowledgement returned another version', async () => {
  const f = await fixture({ badAck: true });
  await assert.rejects(consume(f.env, f.probe));
  assert.equal(f.calls.at(-1).path, '/v1/auth/token/revoke-self');
});

test('an unsuccessful acknowledgement is retried on the next refresh after using the credential again', async () => {
  const f = await fixture({ failFirstAck: true });
  await assert.rejects(consume(f.env, f.probe));
  f.probes.length = 0;
  assert.equal(await consume(f.env, f.probe), 3);
  const attempts = f.calls.filter(c => c.path.endsWith('/rotation/ack'));
  assert.equal(attempts.length, 2);
  assert.deepEqual(attempts.map(c => c.body), [{path:'staging/access',version:3}, {path:'staging/access',version:3}]);
  assert.equal(f.probes.length, 3);
  assert.equal(f.calls.filter(c => c.path.endsWith('/auth/token/revoke-self')).length, 2);
});

test('stale acknowledgement conflicts do not report success', async () => {
  const f = await fixture({ staleAck: true });
  await assert.rejects(consume(f.env, f.probe));
  assert.equal(f.calls.filter(c => c.path.endsWith('/rotation/ack')).length, 1);
  assert.equal(f.calls.at(-1).path, '/v1/auth/token/revoke-self');
});

test('revocation failures are logged without secrets and do not hide refresh outcomes', async t => {
  const errors = [];
  t.mock.method(console, 'error', message => errors.push(message));
  for (const revokeFailure of ['status', 'throw']) {
    const success = await fixture({ revokeFailure });
    assert.equal(await consume(success.env, success.probe), 3);
    const failure = await fixture({ revokeFailure, staleAck: true });
    await assert.rejects(consume(failure.env, failure.probe), /gateway request failed/);
  }
  assert.equal(errors.length, 4);
  assert.ok(errors.every(message => message === '{"event":"consumer_revoke_failed"}'));
});

test('public endpoint reveals only public key and exposes no execution endpoint', async () => {
  const f = await fixture();
  const response = await worker.fetch(new Request('https://consumer.example/jwks.json'), f.env);
  const result = await response.json();
  assert.equal(result.keys[0].kid, 'consumer-key');
  assert.equal(result.keys[0].d, undefined);
  assert.equal((await worker.fetch(new Request('https://consumer.example/run', { method: 'POST' }), f.env)).status, 404);
  f.env.PUBLIC_JWK = JSON.stringify({ ...JSON.parse(f.env.PUBLIC_JWK), d: 'private' });
  assert.equal((await worker.fetch(new Request('https://consumer.example/jwks.json'), f.env)).status, 503);
});

test('staging consumer uses a 15-minute cadence', () => {
  assert.ok(config.worker.triggers.some(trigger => trigger.type === 'scheduled' && trigger.schedule === '*/15 * * * *'));
});

test('only successful primary adoption produces a release-bound heartbeat; candidate failure is independent', async () => {
  const f = await fixture(); f.env.CANDIDATE_PATH = 'staging/candidate';
  const originalFetch = globalThis.fetch, originalLog = console.log, originalError = console.error, events = [];
  globalThis.fetch = async (_url, init) => new Response(null, { status: init.headers?.['CF-Access-Client-Secret'] === 'test-secret' ? 200 : 403 });
  console.log = console.error = value => events.push(JSON.parse(value));
  try {
    await worker.scheduled({}, f.env);
    assert.deepEqual(f.heartbeats, [{ releaseId: 'release-1', path: 'staging/access', version: 3 }]);
    assert.ok(events.some(e => e.event === 'consumer_candidate_failed'));
  } finally { globalThis.fetch = originalFetch; console.log = originalLog; console.error = originalError; }
});

test('candidate success does not forge a primary heartbeat when primary use fails', async () => {
  const f = await fixture(); f.env.CANDIDATE_PATH = 'staging/candidate';
  const originalFetch = globalThis.fetch, originalLog = console.log, originalError = console.error, events = [];
  globalThis.fetch = async (_url, init) => new Response(null, { status: init.headers?.['CF-Access-Client-Secret'] === 'candidate-secret' ? 200 : 403 });
  console.log = console.error = value => events.push(JSON.parse(value));
  try {
    await worker.scheduled({}, f.env);
    assert.deepEqual(f.heartbeats, []);
    assert.ok(events.some(e => e.event === 'consumer_refresh_failed'));
    assert.ok(events.some(e => e.event === 'consumer_candidate_acknowledged'));
  } finally { globalThis.fetch = originalFetch; console.log = originalLog; console.error = originalError; }
});
