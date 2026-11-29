import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readJsonBody } from '../services/adapter/container/body.mjs';

test('adapter decodes split UTF-8 without corrupting secret values and enforces byte limit', async () => {
  const bytes = Buffer.from(JSON.stringify({ data: { key: '🔑' } }));
  const offset = bytes.indexOf(Buffer.from('🔑'));
  assert.deepEqual(await readJsonBody([bytes.subarray(0, offset + 2), bytes.subarray(offset + 2)]), { data: { key: '🔑' } });
  await assert.rejects(readJsonBody([Buffer.alloc(1024 * 1024 + 1)]), /too large/);
  await assert.rejects(readJsonBody([Buffer.from([0x7b, 0xff, 0x7d])]), /encoded data/);
});
