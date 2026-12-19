import { test } from 'node:test';
import assert from 'node:assert/strict';
import gateway from '../services/gateway/src/index.ts';

test('read fence emits bounded release, denial and recovery observations', async () => {
  const events = [], original = console.log;
  let decision = true;
  const env = {
    IDENTITY: { lookup: async () => ({ role: 'role-sentinel', subject: 'subject-sentinel', expiresAt: Date.now() + 1000 }) },
    POLICY: { authorize: async () => true },
    KV: { read: async () => ({ data: { secret: 'value-sentinel' }, metadata: { version: 1 } }) },
    AUDIT: { record: async () => {} },
    OPERATIONS: { begin: async ({ id }) => ({ id, epoch: 1 }), finish: async () => {}, finishVaultRead: async () => decision },
  };
  const read = () => gateway.fetch(new Request('https://example.test/v1/secret/data/path-sentinel?query=query-sentinel', { headers: { 'x-vault-token': 'token-sentinel' } }), env);
  try {
    console.log = line => events.push(JSON.parse(line));
    assert.equal((await read()).status, 200);
    decision = false;
    const denied = await read();
    assert.equal(denied.status, 404);
    assert.doesNotMatch(await denied.text(), /value-sentinel/);
    decision = true;
    assert.equal((await read()).status, 200);
    assert.deepEqual(events.map(event => event.outcome), ['released', 'denied', 'released']);
    for (const event of events) {
      assert.deepEqual(Object.keys(event).sort(), ['duration_ms', 'event', 'operation', 'outcome', 'role']);
      assert.equal(event.event, 'gateway_read_fence');
      assert.equal(event.operation, 'read_fence');
      assert.equal(event.role, 'gateway');
      assert.ok(Number.isFinite(event.duration_ms) && event.duration_ms >= 0);
    }
    assert.doesNotMatch(JSON.stringify(events), /sentinel|secret/);
    env.OPERATIONS.finishVaultRead = async () => { throw new Error('error-sentinel'); };
    assert.equal((await read()).status, 503);
    assert.equal(events.at(-1).outcome, 'error');
    assert.doesNotMatch(JSON.stringify(events), /sentinel/);
    console.log = () => { throw new Error('sink failure'); };
    env.OPERATIONS.finishVaultRead = async () => true;
    assert.equal((await read()).status, 200);
    env.OPERATIONS.finishVaultRead = async () => false;
    assert.equal((await read()).status, 404);
  } finally { console.log = original; }
});
