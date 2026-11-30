import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.BridgeTestBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = await readFile(new URL('../services/adapter/src/index.ts', import.meta.url), 'utf8');
const javascript = ts.transpileModule(source.replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";',
  'const DurableObject = globalThis.BridgeTestBase, WorkerEntrypoint = globalThis.BridgeTestBase;'),
{ compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { default: Adapter, PasswordBridge, DurablePasswordBridge } = await import(`data:text/javascript;base64,${Buffer.from(javascript).toString('base64')}`);
const capacityError = 'There is no container instance that can be provided to this Durable Object, try again later';

test('bridge uses default-policy startup options and supplies its runtime secrets', async () => {
  let started;
  let probes = 0;
  const container = { running: false, start(options) { started = options; }, async setInactivityTimeout() {}, getTcpPort() {
    return { async fetch() { probes++; return new Response(null, {status:200}); } };
  } };
  const bridge = new PasswordBridge({ container }, { OP_SERVICE_ACCOUNT_TOKEN:'test-token', OP_VAULT_ID:'test-vault' });
  const response = await bridge.fetch(new Request('http://container/health'));
  assert.equal(response.status, 200);
  assert.deepEqual(started, { enableInternet:true, env:{ OP_SERVICE_ACCOUNT_TOKEN:'test-token', OP_VAULT_ID:'test-vault' } });
  assert.equal(probes, 2);
});

test('durable-policy bridge starts the named image with its runtime secrets', async () => {
  let started;
  const container = { running: false, images:{base:'immutable-image'}, start(options) { started = options; }, async setInactivityTimeout() {}, getTcpPort() {
    return { async fetch() { return new Response(null, {status:200}); } };
  } };
  const bridge = new DurablePasswordBridge({ container }, { OP_SERVICE_ACCOUNT_TOKEN:'test-token', OP_VAULT_ID:'test-vault' });
  // Startup options contain the service-account secret. They must not exist
  // as an RPC-callable method on the Durable Object.
  assert.equal(bridge.containerOptions, undefined);
  const response = await bridge.fetch(new Request('http://container/health'));
  assert.equal(response.status, 200);
  assert.deepEqual(started, { enableInternet:true, env:{ OP_SERVICE_ACCOUNT_TOKEN:'test-token', OP_VAULT_ID:'test-vault' }, image:'immutable-image', instance:'lite' });
});

test('durable-policy bridge fails closed if its named image is missing', async () => {
  let started = false;
  const container = { running:false, images:{}, start() { started = true; } };
  const bridge = new DurablePasswordBridge({ container }, { OP_SERVICE_ACCOUNT_TOKEN:'test-token', OP_VAULT_ID:'test-vault' });
  await assert.rejects(bridge.fetch(new Request('http://container/health')), /image is unavailable/);
  assert.equal(started, false);
});

test('bridge propagates explicit capacity errors from its internal readiness probe', async () => {
  let health = 0;
  const container = { running: true, async setInactivityTimeout() {}, getTcpPort() {
    return { async fetch() { health++; throw Error(capacityError); } };
  } };
  const bridge = new PasswordBridge({ container }, {});
  await assert.rejects(bridge.fetch(new Request('http://container/health')), /There is no container instance/);
  assert.equal(health, 1);
});

test('readiness retries only bounded, explicitly unavailable capacity using fresh stubs', async () => {
  const previous = globalThis.scheduler;
  const delays = [];
  globalThis.scheduler = { async wait(ms) { delays.push(ms); } };
  let calls = 0, stubs = 0;
  const adapter = new Adapter({}, { BRIDGE: { getByName(name) {
    assert.equal(name, 'vault'); stubs++;
    return { async fetch(url) { assert.equal(url, 'http://container/health'); calls++; if (calls <= 2) throw Error(capacityError); return new Response(null, {status: 200}); } };
  } } });
  try {
    await adapter.ensureReady();
    assert.equal(calls, 3); assert.equal(stubs, 3); assert.deepEqual(delays, [250, 500]);
  } finally { globalThis.scheduler = previous; }
});

test('readiness fails closed on other errors and caps capacity retries', async () => {
  const previous = globalThis.scheduler;
  globalThis.scheduler = { async wait() {} };
  let calls = 0, message = 'ambiguous transport failure';
  const adapter = new Adapter({}, { BRIDGE: { getByName() { return { async fetch() { calls++; throw Error(message); } }; } } });
  try {
    await assert.rejects(adapter.ensureReady(), /readiness unavailable/);
    assert.equal(calls, 1);
    message = capacityError; calls = 0;
    await assert.rejects(adapter.ensureReady(), /readiness unavailable/);
    assert.equal(calls, 7);
  } finally { globalThis.scheduler = previous; }
});

test('an uncertain stage POST is never retried after a successful readiness check', async () => {
  let health = 0, stages = 0;
  const adapter = new Adapter({}, { BRIDGE: { getByName() { return { async fetch(url, init) {
    if (url.endsWith('/health')) { health++; return new Response(null, {status:200}); }
    assert.equal(url, 'http://container/stage'); assert.equal(init.method, 'POST'); stages++;
    throw Error('stage acknowledgement lost');
  } }; } } });
  await assert.rejects(adapter.stageVersion({operationId:'one',path:'test',version:1,data:{value:'test'}}), /stage acknowledgement lost/);
  assert.equal(health, 1); assert.equal(stages, 1);
});

test('unavailable capacity never dispatches a secret-bearing stage request', async () => {
  const previous = globalThis.scheduler;
  globalThis.scheduler = { async wait() {} };
  let health = 0, stages = 0;
  const adapter = new Adapter({}, { BRIDGE: { getByName() { return { async fetch(url) {
    if (url.endsWith('/health')) { health++; throw Error(capacityError); }
    stages++; throw Error('unexpected stage');
  } }; } } });
  try {
    await assert.rejects(adapter.stageVersion({operationId:'one',path:'test',version:1,data:{value:'test'}}), /readiness unavailable/);
    assert.equal(health, 7); assert.equal(stages, 0);
  } finally { globalThis.scheduler = previous; }
});
