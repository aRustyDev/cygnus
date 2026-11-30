import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSchedulerHistorySegment, verifySchedulerHistorySegment } from '../services/shared/scheduler-history-v2.ts';

const key = Buffer.alloc(32, 23).toString('base64');
const identity = { sourceNamespace: 'source-do', targetNamespace: 'target-do', migrationId: 'migration-1',
  epoch: 4, keyId: 'history-key-1', firstRevision: 1, previousCommitment: null };
const records = [{ revision: 1, snapshot: '{"jobs":[]}' }, { revision: 2, snapshot: '{"jobs":["🗝"]}' }];

test('authenticated scheduler migration segments preserve exact snapshot bytes and chain position', async () => {
  const serialized = await createSchedulerHistorySegment(identity, records, key);
  assert.equal(serialized, await createSchedulerHistorySegment(identity, records, key));
  const first = await verifySchedulerHistorySegment(serialized, identity, key);
  assert.deepEqual(first.records, records);
  assert.match(first.commitment, /^hmac-sha256:v2:[0-9a-f]{64}$/);
  const next = { ...identity, firstRevision: 3, previousCommitment: first.commitment };
  const second = await createSchedulerHistorySegment(next, [{ revision: 3, snapshot: '{"jobs":[1]}' }], key);
  assert.deepEqual((await verifySchedulerHistorySegment(second, next, key)).records, [{ revision: 3, snapshot: '{"jobs":[1]}' }]);
  await assert.rejects(verifySchedulerHistorySegment(second, { ...next, previousCommitment: 'hmac-sha256:v2:' + '0'.repeat(64) }, key), /invalid/);
  await assert.rejects(verifySchedulerHistorySegment(second, { ...next, firstRevision: 4 }, key), /invalid/);
});

test('verification binds trusted migration identity, key and exact segment contents', async () => {
  const serialized = await createSchedulerHistorySegment(identity, records, key);
  for (const altered of [
    { sourceNamespace: 'other' }, { targetNamespace: 'other' }, { migrationId: 'other' },
    { epoch: 5 }, { keyId: 'other' }, { firstRevision: 2, previousCommitment: 'hmac-sha256:v2:' + '0'.repeat(64) },
    { untrustedExtra: 'not authenticated' },
  ]) await assert.rejects(verifySchedulerHistorySegment(serialized, { ...identity, ...altered }, key), /invalid/);
  await assert.rejects(verifySchedulerHistorySegment(serialized, identity, Buffer.alloc(32, 24).toString('base64')), /invalid/);
  const parsed = JSON.parse(serialized);
  parsed[9][0][1] = '{"jobs":["altered"]}';
  await assert.rejects(verifySchedulerHistorySegment(JSON.stringify(parsed), identity, key), /invalid/);
  parsed[9][0][1] = records[0].snapshot;
  parsed[7] += 1;
  await assert.rejects(verifySchedulerHistorySegment(JSON.stringify(parsed), identity, key), /invalid/);
  parsed[7] -= 1;
  parsed[9].reverse();
  await assert.rejects(verifySchedulerHistorySegment(JSON.stringify(parsed), identity, key), /invalid/);
  parsed[9].reverse();
  parsed[9].pop();
  await assert.rejects(verifySchedulerHistorySegment(JSON.stringify(parsed), identity, key), /invalid/);
  await assert.rejects(verifySchedulerHistorySegment(` ${serialized}`, identity, key), /invalid/);
  await assert.rejects(verifySchedulerHistorySegment(serialized.slice(0, -1) + ',0]', identity, key), /invalid/);
  const excessive = JSON.parse(serialized);
  excessive[9] = Array.from({ length: 33 }, () => [1, '{}']);
  await assert.rejects(verifySchedulerHistorySegment(JSON.stringify(excessive), identity, key), /invalid/);
  const bomb = serialized.replace('[[1,"{\\"jobs\\":[]}"]', '[' + '[0],'.repeat(10000) + '[0]');
  await assert.rejects(verifySchedulerHistorySegment(bomb, identity, key), /invalid/);
  await assert.rejects(verifySchedulerHistorySegment('[' + '{"x":'.repeat(10000) + '0' + '}'.repeat(10000) + ']', identity, key), /invalid/);
  await assert.rejects(verifySchedulerHistorySegment('[' + '0,'.repeat(10000) + '0]', identity, key), /invalid/);
});

test('segment writer rejects ambiguous identities, gaps, bad keys and oversized input', async () => {
  for (const altered of [
    { targetNamespace: identity.sourceNamespace }, { migrationId: '' }, { epoch: 0 }, { firstRevision: 2 },
    { firstRevision: 1, previousCommitment: 'hmac-sha256:v2:' + '0'.repeat(64) },
  ]) await assert.rejects(createSchedulerHistorySegment({ ...identity, ...altered }, records, key), /invalid/);
  await assert.rejects(createSchedulerHistorySegment(identity, [], key), /invalid/);
  await assert.rejects(createSchedulerHistorySegment(identity, [{ revision: 1, snapshot: '{}' }, { revision: 3, snapshot: '{}' }], key), /invalid/);
  await assert.rejects(createSchedulerHistorySegment(identity, Array.from({ length: 33 }, (_, i) => ({ revision: i + 1, snapshot: '{}' })), key), /invalid/);
  await assert.rejects(createSchedulerHistorySegment(identity, [{ revision: 1, snapshot: 'x'.repeat(4 * 1024 * 1024 + 1) }], key), /invalid/);
  await assert.rejects(createSchedulerHistorySegment(identity, records, 'not-a-key'), /invalid/);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const last = alphabet.indexOf(key[42]);
  const noncanonicalKey = key.slice(0, 42) + alphabet[last + 1] + '=';
  assert.deepEqual(Buffer.from(noncanonicalKey, 'base64'), Buffer.from(key, 'base64'));
  await assert.rejects(createSchedulerHistorySegment(identity, records, noncanonicalKey), /invalid/);
  await assert.rejects(verifySchedulerHistorySegment('x'.repeat(16 * 1024 * 1024 + 1), identity, key), /invalid/);
});
