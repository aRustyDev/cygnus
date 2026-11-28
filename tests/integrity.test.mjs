import { test } from 'node:test';
import assert from 'node:assert/strict';
import { signSecret, verifySecret } from '../services/shared/integrity.ts';

const key = Buffer.alloc(32, 11).toString('base64');

test('HMAC authenticates data and its path using the configured key', async () => {
  const value = {client_id:'client', client_secret:'secret'};
  const tag = await signSecret(key, 'app/token', value);
  assert.equal(await verifySecret(key, 'app/token', value, tag), true);
  assert.equal(await verifySecret(key, 'app/other', value, tag), false);
  assert.equal(await verifySecret(key, 'app/token', {...value, client_secret:'changed'}, tag), false);
  assert.equal(await verifySecret(Buffer.alloc(32, 12).toString('base64'), 'app/token', value, tag), false);
  assert.equal(await verifySecret(key, 'app/token', value, 'hmac-sha256:v2:' + '0'.repeat(64)), false);
  await assert.rejects(signSecret('bad-key', 'app/token', value), /integrity/);
});
