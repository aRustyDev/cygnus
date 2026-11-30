import { test } from 'node:test';
import assert from 'node:assert/strict';
import { consumeCandidate } from '../services/staging-consumer/src/replacement.ts';

test('replacement uses the same consumer with the explicitly configured candidate path', async () => {
  const env = { SECRET_PATH: 'staging/current', CANDIDATE_PATH: 'staging/new', JWT_ROLE: 'consumer' };
  let seen;
  assert.equal(await consumeCandidate(env, async input => { seen = input; return 4; }), 4);
  assert.equal(seen.SECRET_PATH, 'staging/new');
  assert.equal(seen.JWT_ROLE, 'consumer');
  assert.equal(env.SECRET_PATH, 'staging/current');
});

test('replacement does not call the consumer without a separate canonical candidate path', async () => {
  for (const candidate of ['staging/current', '../other', '/absolute', 'staging/%2fother']) {
    let calls = 0;
    await assert.rejects(consumeCandidate({ SECRET_PATH: 'staging/current', CANDIDATE_PATH: candidate }, async () => { calls++; return 1; }));
    assert.equal(calls, 0);
  }
  let calls = 0;
  assert.equal(await consumeCandidate({ SECRET_PATH: 'staging/current' }, async () => { calls++; return 1; }), null);
  assert.equal(calls, 0);
});

test('replacement failure is not converted to an acknowledgement', async () => {
  await assert.rejects(consumeCandidate({ SECRET_PATH: 'staging/current', CANDIDATE_PATH: 'staging/new' }, async () => { throw new Error('probe failed'); }));
});

test('candidate uses its own path and acknowledges only after its probe succeeds', async () => {
  const { generateKeyPair, exportPKCS8, exportJWK } = await import('jose');
  const { consume } = await import('../services/staging-consumer/src/index.ts');
  const keys = await generateKeyPair('ES256', { extractable: true });
  const calls = [];
  const env = {
    JWT_ISSUER: 'https://consumer.example', JWT_AUDIENCE: 'bao', JWT_SUBJECT: 'consumer', JWT_ROLE: 'consumer-role',
    JWT_KEY_ID: 'consumer-key', JWT_PRIVATE_KEY: await exportPKCS8(keys.privateKey), PUBLIC_JWK: JSON.stringify(await exportJWK(keys.publicKey)),
    SECRET_PATH: 'staging/old', CANDIDATE_PATH: 'staging/new', KV_MOUNT: 'secret', PROBE_URL: 'https://protected.example/probe',
    GATEWAY: { async fetch(request) {
      const path = new URL(request.url).pathname; calls.push(path);
      if (path === '/v1/auth/jwt/login') return Response.json({ auth: { client_token: 'token' } });
      if (path === '/v1/secret/data/staging/new') return Response.json({ data: { data: { client_id: 'id', client_secret: 'secret' }, metadata: { version: 7 } } });
      if (path === '/v1/rotation/ack') {
        assert.deepEqual(await request.json(), { path: 'staging/new', version: 7 });
        return Response.json({ data: { acknowledged: true, version: 7 } });
      }
      if (path === '/v1/auth/token/revoke-self') return new Response(null, { status: 204 });
      throw new Error('unexpected route');
    } },
  };
  let probes = 0;
  const probe = async () => new Response(null, { status: ++probes <= 2 ? 403 : 200 });
  assert.equal(await consumeCandidate(env, input => consume(input, probe)), 7);
  assert.equal(calls.includes('/v1/secret/data/staging/old'), false);
  assert.equal(calls.at(-1), '/v1/auth/token/revoke-self');
  calls.length = 0;
  const failedProbe = async () => new Response(null, { status: 403 });
  await assert.rejects(consumeCandidate(env, input => consume(input, failedProbe)));
  assert.equal(calls.includes('/v1/rotation/ack'), false);
});
