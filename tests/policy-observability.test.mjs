import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.PolicyTestBase = class { constructor(ctx, env) { this.env = env; } };
const source = (await readFile(new URL('../services/policy/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.PolicyTestBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { default: Policy } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

test('policy emits bounded verdicts through success, sibling denial and recovery', async () => {
  const events = [], original = console.log;
  console.log = line => events.push(JSON.parse(line));
  try {
    const policy = new Policy({}, { POLICIES: JSON.stringify({ 'role-sentinel': [{ path: 'private-sentinel/data/leaf', capabilities: ['read'] }] }) });
    assert.equal(await policy.authorize('role-sentinel', 'private-sentinel/data/leaf', 'read'), true);
    assert.equal(await policy.authorize('role-sentinel', 'private-sentinel/data/sibling', 'read'), false);
    assert.equal(await policy.authorize('role-sentinel', 'private-sentinel/data/leaf', 'read'), true);
    assert.deepEqual(events.map(e => e.outcome), ['allow', 'deny', 'allow']);
    for (const event of events) {
      assert.deepEqual(Object.keys(event).sort(), ['duration_ms', 'event', 'operation', 'outcome', 'role']);
      assert.equal(event.event, 'policy_authorization');
      assert.equal(event.operation, 'authorize');
      assert.equal(event.role, 'policy');
      assert.ok(Number.isFinite(event.duration_ms) && event.duration_ms >= 0);
    }
    assert.doesNotMatch(JSON.stringify(events), /sentinel|sibling|leaf/);
    console.log = () => { throw new Error('sink failure'); };
    assert.equal(await policy.authorize('role-sentinel', 'private-sentinel/data/leaf', 'read'), true);
    assert.equal(await policy.authorize('role-sentinel', 'private-sentinel/data/sibling', 'read'), false);
  } finally { console.log = original; }
});


test('mount authorization emits bounded decisions and tolerates telemetry failure', async () => {
  const events = [], original = console.log;
  console.log = line => events.push(JSON.parse(line));
  try {
    const policy = new Policy({}, { POLICIES: JSON.stringify({ 'role-sentinel': [{ path: 'mount-sentinel/data/leaf', capabilities: ['read'] }] }) });
    assert.equal(await policy.authorizeMount('role-sentinel', 'mount-sentinel'), true);
    assert.equal(await policy.authorizeMount('role-sentinel', 'other-sentinel'), false);
    assert.equal(await policy.authorizeMount('role-sentinel', 'mount-sentinel'), true);
    assert.deepEqual(events.map(e => [e.operation, e.outcome]), [['authorize_mount', 'allow'], ['authorize_mount', 'deny'], ['authorize_mount', 'allow']]);
    assert.ok(events.every(e => Number.isFinite(e.duration_ms) && e.duration_ms >= 0));
    assert.doesNotMatch(JSON.stringify(events), /sentinel|leaf/);
    console.log = () => { throw new Error('sink failure'); };
    assert.equal(await policy.authorizeMount('role-sentinel', 'mount-sentinel'), true);
    assert.equal(await policy.authorizeMount('role-sentinel', 'other-sentinel'), false);
  } finally { console.log = original; }
});

test('policy evaluation helpers are not exposed as entrypoint methods', () => {
  const policy = new Policy({}, { POLICIES: '{}' });
  for (const name of ['observeDecision', 'evaluateMount', 'evaluate']) {
    assert.equal(policy[name], undefined);
  }
});
