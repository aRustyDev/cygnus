import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const source = await readFile(new URL('../services/v2-generation-authority/src/checkpoint.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { RetainedCheckpoint } = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'));
const root = 'sha256:' + 'a'.repeat(64);
const journal = n => 'sha256:' + String(n).repeat(64);

async function fixture() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const store = {
    value: null,
    read() { return this.value; },
    compareAndSet(previous, next) {
      if (this.value !== previous) return false;
      this.value = next;
      return true;
    },
  };
  const archive = {
    objects: new Map(),
    async get(key) {
      const value = this.objects.get(key);
      return value === undefined ? null : { async text() { return value; } };
    },
    async put(key, value, options) {
      assert.equal(options.onlyIf.get('if-none-match'), '*');
      if (!this.objects.has(key)) this.objects.set(key, value);
    },
  };
  const make = () => new RetainedCheckpoint(store, archive, 'authority', root, keys.privateKey, keys.publicKey);
  return { store, archive, make };
}

test('reconstruction retains the committed head and detects removal or modification', async () => {
  const f = await fixture();
  const first = await f.make().commit(null, journal(1));
  const second = await f.make().commit(first.head, journal(2));
  assert.deepEqual((await f.make().observe()).head, second.head);
  const key = [...f.archive.objects.keys()][1];
  const value = f.archive.objects.get(key);
  f.archive.objects.delete(key);
  await assert.rejects(f.make().observe(), /unavailable/);
  await assert.rejects(f.make().commit(second.head, journal(3)), /unavailable/);
  f.archive.objects.set(key, value.replace('authority', 'attacker'));
  await assert.rejects(f.make().observe(), /unavailable/);
});

test('a lost archive response can only reconcile the identical pending record', async () => {
  const f = await fixture();
  const put = f.archive.put.bind(f.archive);
  f.archive.put = async (...args) => { await put(...args); throw new Error('lost response'); };
  const first = await f.make().commit(null, journal(1));
  assert.equal(first.activationAuthorized, false);
  assert.deepEqual((await f.make().observe()).head, first.head);
});

test('a failed write holds the pending transition across reconstruction', async () => {
  const f = await fixture();
  const put = f.archive.put.bind(f.archive);
  f.archive.put = async () => { throw new Error('unavailable'); };
  await assert.rejects(f.make().commit(null, journal(1)), /unavailable/);
  assert.equal((await f.make().observe()).pending, true);
  await assert.rejects(f.make().commit(null, journal(2)), /unavailable/);
  f.archive.put = put;
  const result = await f.make().commit(null, journal(1));
  assert.equal(result.head.sequence, 1);
});

test('different concurrent transitions cannot both commit', async () => {
  const f = await fixture();
  const results = await Promise.allSettled([f.make().commit(null, journal(1)), f.make().commit(null, journal(2))]);
  assert.deepEqual(results.map(result => result.status).sort(), ['fulfilled', 'rejected']);
  assert.equal((await f.make().observe()).head.sequence, 1);
});

test('current observation binds the checkpoint and journal heads', async () => {
  const f = await fixture();
  const first = await f.make().commit(null, journal(1));
  assert.equal((await f.make().observe()).journalHead, journal(1));
  assert.deepEqual(await f.make().assertCurrent({ digest: first.head.digest, sequence: first.head.sequence }, journal(1)), { current: true, activationAuthorized: false });
  await assert.rejects(f.make().assertCurrent(first.head, journal(2)), /unavailable/);
  const second = await f.make().commit(first.head, journal(2));
  await assert.rejects(f.make().assertCurrent(first.head, journal(1)), /unavailable/);
  assert.deepEqual(await f.make().assertCurrent(second.head, journal(2)), { current: true, activationAuthorized: false });
});

test('a pending write prevents asserting the previous head', async () => {
  const f = await fixture();
  const first = await f.make().commit(null, journal(1));
  const put = f.archive.put.bind(f.archive);
  f.archive.put = async () => { throw new Error('unavailable'); };
  await assert.rejects(f.make().commit(first.head, journal(2)), /unavailable/);
  await assert.rejects(f.make().assertCurrent(first.head, journal(1)), /unavailable/);
  f.archive.put = put;
  const second = await f.make().commit(first.head, journal(2));
  assert.deepEqual(await f.make().assertCurrent(second.head, journal(2)), { current: true, activationAuthorized: false });
});

test('replay rejects a removed or changed intermediate checkpoint', async () => {
  const f = await fixture();
  const first = await f.make().commit(null, journal(1));
  const second = await f.make().commit(first.head, journal(2));
  const third = await f.make().commit(second.head, journal(3));
  const key = [...f.archive.objects.keys()][1];
  const original = f.archive.objects.get(key);
  f.archive.objects.delete(key);
  await assert.rejects(f.make().assertCurrent(third.head, journal(3)), /unavailable/);
  await assert.rejects(f.make().commit(third.head, journal(4)), /unavailable/);
  f.archive.objects.set(key, original.replace('"sequence":2', '"sequence":1'));
  await assert.rejects(f.make().observe(), /unavailable/);
  f.archive.objects.set(key, original);
  assert.equal((await f.make().observe()).journalHead, journal(3));
});

test('head comparison is independent of input property order', async () => {
  const f = await fixture();
  const first = await f.make().commit(null, journal(1));
  const second = await f.make().commit({ digest: first.head.digest, sequence: first.head.sequence }, journal(2));
  assert.equal((await f.make().observe()).head.digest, second.head.digest);
});

test('invalid retained state cannot be interpreted as an empty authority', async () => {
  const f = await fixture();
  for (const state of [{ committed: false, pending: null }, { committed: null, pending: false }, { committed: { sequence: 1, digest: root, extra: true }, pending: null }]) {
    f.store.value = JSON.stringify(state);
    await assert.rejects(f.make().observe(), /unavailable/);
    await assert.rejects(f.make().commit(null, journal(1)), /unavailable/);
  }
});

test('lost commit acknowledgement reconciles only the exact retained transition', async () => {
  const f = await fixture();
  const first = await f.make().commit(null, journal(1));
  assert.deepEqual(await f.make().commit(null, journal(1)), first);
  await assert.rejects(f.make().commit(null, journal(2)), /unavailable/);
  const second = await f.make().commit(first.head, journal(2));
  assert.deepEqual(await f.make().commit({ digest: first.head.digest, sequence: first.head.sequence }, journal(2)), second);
  await assert.rejects(f.make().commit(null, journal(1)), /unavailable/);
  await assert.rejects(f.make().commit({ sequence: first.head.sequence, digest: journal(9) }, journal(2)), /unavailable/);
});

test('checkpoint accepts the generation journal keyed head and binds its type', async () => {
  const f = await fixture();
  const keyed = 'hmac-sha256:v2:' + 'b'.repeat(64);
  const first = await f.make().commit(null, keyed);
  assert.equal((await f.make().observe()).journalHead, keyed);
  assert.deepEqual(await f.make().assertCurrent(first.head, keyed), { current: true, activationAuthorized: false });
  await assert.rejects(f.make().assertCurrent(first.head, 'sha256:' + 'b'.repeat(64)), /unavailable/);
  await assert.rejects(f.make().commit(first.head, 'hmac-sha256:v1:' + 'b'.repeat(64)), /unavailable/);
});
