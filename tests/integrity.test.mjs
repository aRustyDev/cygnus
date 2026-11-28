import { test } from 'node:test';
import assert from 'node:assert/strict';
import { signSecret, verifySecret } from '../services/shared/integrity.ts';

const key = Buffer.alloc(32, 11).toString('base64');

test('HMAC authenticates data, path, version, and immutable item identity', async () => {
  const value = {client_id:'client', client_secret:'secret'};
  const tag = await signSecret(key, 'app/token', value, 2, 'item');
  assert.equal(await verifySecret(key, 'app/token', value, tag, 2, 'item'), true);
  assert.equal(await verifySecret(key, 'app/other', value, tag, 2, 'item'), false);
  assert.equal(await verifySecret(key, 'app/token', {...value, client_secret:'changed'}, tag, 2, 'item'), false);
  assert.equal(await verifySecret(key, 'app/token', value, tag, 1, 'item'), false);
  assert.equal(await verifySecret(key, 'app/token', value, tag, 2, 'other-item'), false);
  assert.equal(await verifySecret(Buffer.alloc(32, 12).toString('base64'), 'app/token', value, tag, 2, 'item'), false);
  assert.equal(await verifySecret(key, 'app/token', value, 'hmac-sha256:v1:' + '0'.repeat(64), 2, 'item'), false);
  await assert.rejects(signSecret('bad-key', 'app/token', value, 2, 'item'), /integrity/);
});
