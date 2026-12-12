import assert from 'node:assert/strict';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { registerHooks } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

// Exercise the service code directly. Only platform base classes and local
// storage/bindings are substituted, and every network fetch is intercepted.
const cloudflare = 'data:text/javascript,' + encodeURIComponent(
  'class LocalBinding { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }' +
  'export { LocalBinding as DurableObject, LocalBinding as WorkerEntrypoint };',
);
const loader = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'cloudflare:workers') return { url: cloudflare, shortCircuit: true };
    if (specifier === '../../shared/integrity') return nextResolve(specifier + '.ts', context);
    return nextResolve(specifier, context);
  },
});
const [
  { default: gateway },
  { default: Identity, TokenRecord },
  { default: Policy },
  { default: KV, AuditKV, Vault },
  { default: Operations, OperationsState },
  { default: Audit, AuditJournal },
] = await Promise.all([
  import('../services/gateway/src/index.ts'),
  import('../services/identity/src/index.ts'),
  import('../services/policy/src/index.ts'),
  import('../services/kv/src/index.ts'),
  import('../services/operations/src/index.ts'),
  import('../services/audit/src/index.ts'),
]).finally(() => loader.deregister());

const leaf = 'secret/data/deja/first-webhook';
const sibling = 'secret/data/deja/second-webhook';
const foreign = 'secret/data/foreign/webhook';
const retirement = 'secret/retire/deja/first-webhook';
const keyIssuer = 'https://signing-fixture.example';

function sqliteContext(databases, id) {
  const db = new DatabaseSync(':memory:');
  databases.push(db);
  let alarm = null;
  return {
    id: { toString: () => id },
    blockConcurrencyWhile: (fn) => fn(),
    storage: {
      sql: {
        exec(query, ...params) {
          const statement = db.prepare(query);
          const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []);
          return { toArray: () => rows, one: () => {
            assert.equal(rows.length, 1);
            return rows[0];
          } };
        },
      },
      transactionSync(fn) {
        db.exec('BEGIN');
        try {
          const result = fn();
          db.exec('COMMIT');
          return result;
        } catch (error) {
          db.exec('ROLLBACK');
          throw error;
        }
      },
      async getAlarm() { return alarm; },
      async setAlarm(value) { alarm = value; },
    },
  };
}

function archiveFixture() {
  const values = new Map();
  return {
    values,
    async put(key, value, options) {
      assert.equal(new Headers(options.onlyIf).get('if-none-match'), '*');
      if (values.has(key)) return null;
      values.set(key, value);
      return {};
    },
    async head(key) { return values.has(key) ? {} : null; },
    async get(key) {
      if (!values.has(key)) return null;
      return { text: async () => values.get(key), json: async () => JSON.parse(values.get(key)) };
    },
  };
}

async function fixture(t, { beforeProviderRead, afterGatewayAudit } = {}) {
  const databases = [];
  const archive = archiveFixture();
  const auditArchive = archiveFixture();
  const items = new Map();
  const tokenRecords = new Map();
  const readItems = [];
  t.after(() => {
    for (const db of databases) db.close();
    for (const state of [archive.values, auditArchive.values, items, tokenRecords]) state.clear();
    readItems.length = 0;
  });
  const start = Date.now();
  let now = start;
  t.mock.method(Date, 'now', () => now);
  const { publicKey, privateKey } = await generateKeyPair('ES256');
  const jwk = { ...await exportJWK(publicKey), kid: 'workload-fixture' };
  t.mock.method(globalThis, 'fetch', async (input) => {
    assert.equal(String(input), keyIssuer + '/keys', 'fixture must never call an external endpoint');
    return Response.json({ keys: [jwk] });
  });

  const operationState = new OperationsState(sqliteContext(databases, 'operations'), { OPERATIONS_ARCHIVE: archive });
  const operations = new Operations({}, { OPERATIONS: { getByName: () => operationState } });
  let unavailableItem = null;
  const adapter = {
    async stageVersion({ operationId, data }) {
      assert.ok(!items.has(operationId), 'stage must create a new item');
      items.set(operationId, structuredClone(data));
      return { itemId: operationId };
    },
    async findStagedVersion({ operationId }) {
      return items.has(operationId) ? { itemId: operationId } : null;
    },
    async readVersion({ itemId }) {
      readItems.push(itemId);
      await beforeProviderRead?.(itemId);
      if (itemId === unavailableItem) throw Error('private fixture provider outage');
      if (!items.has(itemId)) throw Error('provider item unavailable');
      return { data: structuredClone(items.get(itemId)) };
    },
  };
  const vaultContext = sqliteContext(databases, 'vault');
  const vaultEnv = {
    ADAPTER: adapter, OPERATIONS: operations, INTEGRITY_KEY: randomBytes(32).toString('base64'),
  };
  const vault = new Vault(vaultContext, vaultEnv);
  vaultEnv.VAULT = { getByName: () => vault };
  const auditJournal = new AuditJournal(sqliteContext(databases, 'audit'), {
    OPERATIONS: operations, AUDIT_BUCKET: auditArchive, KV: new AuditKV({}, vaultEnv),
  });
  const audit = new Audit({}, { JOURNAL: { getByName: () => auditJournal } });
  const role = (subject, ttlSeconds) => ({
    issuer: keyIssuer, audience: 'cygnus-signing-fixture', jwksUri: keyIssuer + '/keys',
    boundClaims: { sub: subject }, ttlSeconds,
  });
  const roles = {
    provisioner: role('provisioner', 600),
    custodian: role('custodian', 120),
    dispatcher: role('deja-dispatcher', 120),
    verifier: role('independent-verifier', 120),
    foreign: role('foreign-dispatcher', 120),
  };
  const identityEnv = {
    OPERATIONS: operations, AUDIT: audit, JWT_ROLES: JSON.stringify(roles),
    TOKENS: { getByName(id) {
      if (!tokenRecords.has(id)) {
        tokenRecords.set(id, new TokenRecord(sqliteContext(databases, id), identityEnv));
      }
      return tokenRecords.get(id);
    } },
  };
  const rule = (path, capabilities) => ({ path, capabilities });
  const policy = new Policy({}, { POLICIES: JSON.stringify({
    provisioner: [rule(leaf, ['write', 'delete']), rule(sibling, ['write']), rule(foreign, ['write'])],
    custodian: [rule(retirement, ['retire'])],
    dispatcher: [rule(leaf, ['read'])],
    verifier: [rule(leaf, ['read'])],
    foreign: [rule(foreign, ['read'])],
  }) });
  const gatewayEnv = {
    IDENTITY: new Identity({}, identityEnv), POLICY: policy, KV: new KV({}, vaultEnv),
    AUDIT: { async record(event) { await audit.record(event); await afterGatewayAudit?.(event); } },
    OPERATIONS: operations,
  };
  const request = (route, token, method = 'GET', body) => gateway.fetch(new Request(
    'https://cygnus-fixture.example/v1/' + route, {
      method,
      headers: { ...(token ? { 'x-vault-token': token } : {}), 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    },
  ), gatewayEnv);
  return {
    request, readItems,
    now: () => now,
    advance(ms) { now += ms; },
    async login(roleName, subject) {
      const jwt = await new SignJWT({})
        .setProtectedHeader({ alg: 'ES256', kid: jwk.kid }).setIssuer(keyIssuer)
        .setSubject(subject).setAudience(roles[roleName].audience)
        .setExpirationTime(Math.floor(start / 1000) + 900).sign(privateKey);
      return request('auth/jwt/login', null, 'POST', { role: roleName, jwt });
    },
    itemId(path, version) {
      return vaultContext.storage.sql.exec(
        'SELECT item_id FROM versions WHERE path = ? AND version = ?', path.slice('secret/data/'.length), version,
      ).one().item_id;
    },
    setUnavailable(itemId) { unavailableItem = itemId; },
    hasItem(itemId) { return items.has(itemId); },
    eraseItem(itemId) { return items.delete(itemId); },
    deletionReceipts() {
      return [...archive.values].filter(([key]) => key.startsWith('deletions/')).map(([, value]) => JSON.parse(value));
    },
    verifyProviderEmpty() { assert.equal(items.size, 0); },
    async drain() {
      for (const token of tokenRecords.values()) await token.alarm();
      await audit.drain();
      assert.equal(operationState.status().outstanding, 0);
      assert.equal(auditJournal.retentionMetrics().pendingCountLowerBound, 0);
      assert.equal((await vault.auditEvents()).length, 0);
      for (const table of ['pending', 'publication_outbox', 'deletion_outbox']) {
        assert.equal(vaultContext.storage.sql.exec(`SELECT COUNT(*) AS count FROM ${table}`).one().count, 0);
      }
    },
    auditText() { return [...auditArchive.values.values()].join('\n'); },
  };
}

async function tokenFor(f, role, subject, ttl) {
  const response = await f.login(role, subject);
  assert.equal(response.status, 200);
  const { auth } = await response.json();
  assert.equal(auth.lease_duration, ttl);
  return auth.client_token;
}

async function provision(f, token, path, priorVersion, key) {
  const response = await f.request(path, token, 'POST', {
    options: { cas: priorVersion }, data: { key: key.toString('base64') },
  });
  assert.equal(response.status, 200, 'fixture key CAS should commit');
  assert.equal((await response.json()).data.version, priorVersion + 1);
}

// Local consumer fixture. Cygnus owns versioned data and authorizes reads.
// The caller chooses the version and owns the hold and overlap policy.
async function sign(f, token, version, bytes) {
  if (!Number.isSafeInteger(version) || version < 1) return { state: 'held', reason: 'version-required' };
  const response = await f.request(`${leaf}?version=${version}`, token);
  if (!response.ok) return { state: 'held', status: response.status };
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const { data } = await response.json();
  if (data?.metadata?.version !== version) return { state: 'held', reason: 'version-mismatch' };
  if (typeof data?.data?.key !== 'string') return { state: 'held', reason: 'key-invalid' };
  const key = Buffer.from(data.data.key, 'base64');
  try {
    if (key.length !== 32 || key.toString('base64') !== data.data.key) return { state: 'held', reason: 'key-invalid' };
    const signingKey = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = await crypto.subtle.sign('HMAC', signingKey, bytes);
    return { state: 'signed', version, mac: Buffer.from(mac) };
  } finally {
    key.fill(0);
  }
}

function verify(signed, bytes, keys, now) {
  if (signed.state !== 'signed') return false;
  const record = keys.get(signed.version);
  if (!record || now < record.acceptFrom || now >= record.acceptBefore) return false;
  return timingSafeEqual(createHmac('sha256', record.key).update(bytes).digest(), signed.mac);
}

test('a scoped workload signs exact bytes using two explicitly selected KV versions', async (t) => {
  const f = await fixture(t);
  const v1 = randomBytes(32);
  const v2 = randomBytes(32);
  const unrelated = randomBytes(32);
  t.after(() => { for (const key of [v1, v2, unrelated]) key.fill(0); });
  const provisioner = await tokenFor(f, 'provisioner', 'provisioner', 600);
  const worker = await tokenFor(f, 'dispatcher', 'deja-dispatcher', 120);
  const other = await tokenFor(f, 'foreign', 'foreign-dispatcher', 120);
  const keys = new Map([[1, { key: v1, acceptFrom: f.now(), acceptBefore: Infinity }]]);
  const raw = Buffer.from('{ "state":"resolved", "note":"caf\u00e9" }\n');
  const binary = Buffer.from([0x00, 0xff, 0x0a, 0x80, 0x7f]);
  let v1Item, v2Item, siblingItem, foreignItem, oldSignature;

  await t.test('exact leaf policy denies foreign, sibling, list and mutation before key lookup', async () => {
    await provision(f, provisioner, leaf, 0, v1);
    await provision(f, provisioner, sibling, 0, unrelated);
    await provision(f, provisioner, foreign, 0, unrelated);
    v1Item = f.itemId(leaf, 1);
    siblingItem = f.itemId(sibling, 1);
    foreignItem = f.itemId(foreign, 1);
    const providerReads = f.readItems.length;
    assert.equal((await f.login('dispatcher', 'foreign-dispatcher')).status, 403);
    assert.deepEqual(await sign(f, other, 1, raw), { state: 'held', status: 403 });
    assert.deepEqual(await sign(f, null, 1, raw), { state: 'held', status: 403 });
    for (const [path, method, body] of [
      [sibling + '?version=1', 'GET'],
      [foreign + '?version=1', 'GET'],
      ['secret/metadata/deja?list=true', 'GET'],
      [leaf, 'POST', { data: {} }],
      [leaf, 'DELETE'],
    ]) {
      const denied = await f.request(path, worker, method, body);
      assert.equal(denied.status, 403);
      assert.deepEqual(await denied.json(), { errors: ['permission denied'] });
    }
    assert.deepEqual(await sign(f, worker, undefined, raw), { state: 'held', reason: 'version-required' });
    assert.equal(f.readItems.length, providerReads);
    assert.equal((await f.request(foreign + '?version=1', other)).status, 200, 'foreign token is valid for its own leaf');
  });

  await t.test('read pinned v1 and sign unmodified JSON and binary', async () => {
    oldSignature = await sign(f, worker, 1, raw);
    assert.equal(oldSignature.version, 1);
    assert.ok(verify(oldSignature, raw, keys, f.now()));
    assert.ok(!verify(oldSignature, Buffer.from(JSON.stringify(JSON.parse(raw))), keys, f.now()));
    const binarySignature = await sign(f, worker, 1, binary);
    assert.ok(verify(binarySignature, binary, keys, f.now()));
    assert.ok(!verify(binarySignature, binary.subarray(0, binary.length - 1), keys, f.now()));
    assert.equal(f.readItems.at(-1), v1Item);
  });

  await t.test('rotate with CAS and accept old and new signatures only within the fixture overlap', async () => {
    f.advance(1_000);
    const overlapEnd = f.now() + 30_000;
    await provision(f, provisioner, leaf, 1, v2);
    v2Item = f.itemId(leaf, 2);
    assert.notEqual(v1Item, v2Item);
    keys.get(1).acceptBefore = overlapEnd;
    keys.set(2, { key: v2, acceptFrom: f.now(), acceptBefore: Infinity });
    const staleWrite = await f.request(leaf, provisioner, 'POST', {
      options: { cas: 1 }, data: { key: unrelated.toString('base64') },
    });
    assert.equal(staleWrite.status, 400);
    const updated = await sign(f, worker, 2, raw);
    assert.equal(updated.version, 2);
    assert.equal(f.readItems.at(-1), v2Item);
    assert.ok(verify(updated, raw, keys, f.now()));
    assert.ok(!verify({ ...updated, version: 1 }, raw, keys, f.now()));
    assert.ok(verify(await sign(f, worker, 1, raw), raw, keys, f.now()));
    assert.equal(f.readItems.at(-1), v1Item);
    f.advance(29_999);
    assert.ok(verify(oldSignature, raw, keys, f.now()));
    f.advance(1);
    assert.ok(!verify(oldSignature, raw, keys, f.now()));
    assert.ok(verify(updated, raw, keys, f.now()));
  });

  await t.test('missing or unavailable version holds that attempt with no latest-key substitution', async () => {
    const before = f.readItems.length;
    assert.deepEqual(await sign(f, worker, 3, raw), { state: 'held', status: 404 });
    assert.equal(f.readItems.length, before);
    f.setUnavailable(v1Item);
    try {
      assert.deepEqual(await sign(f, worker, 1, raw), { state: 'held', status: 503 });
      assert.deepEqual(f.readItems.slice(before), [v1Item]);
      assert.ok(verify(await sign(f, worker, 2, raw), raw, keys, f.now()));
      assert.equal(f.readItems.at(-1), v2Item);
    } finally {
      f.setUnavailable(null);
    }
    assert.equal((await f.request(leaf + '?version=1', worker)).status, 200,
      'retained v1 remains readable under the valid leaf-scoped token after receiver overlap ends');
  });

  await t.test('expiry, revocation and teardown readback leave no fixture key or unsettled work', async () => {
    const before = f.readItems.length;
    f.advance(89_000);
    assert.deepEqual(await sign(f, worker, 2, raw), { state: 'held', status: 403 });
    assert.equal(f.readItems.length, before);
    const fresh = await tokenFor(f, 'dispatcher', 'deja-dispatcher', 120);
    assert.ok(verify(await sign(f, fresh, 2, raw), raw, keys, f.now()));

    // Retire the old version in the local provider fixture. The public Cygnus
    // DELETE route tombstones only the current version, so test it separately.
    assert.ok(f.eraseItem(v1Item));
    assert.deepEqual(await sign(f, fresh, 1, raw), { state: 'held', status: 503 });
    assert.equal((await f.request(leaf, provisioner, 'DELETE')).status, 204);
    assert.deepEqual(await sign(f, fresh, 2, raw), { state: 'held', status: 404 });
    assert.ok(f.eraseItem(v2Item));
    assert.ok(f.eraseItem(siblingItem));
    assert.ok(f.eraseItem(foreignItem));
    f.verifyProviderEmpty();
    for (const token of [fresh, provisioner]) {
      assert.equal((await f.request('auth/token/revoke-self', token, 'POST')).status, 204);
      assert.equal((await f.request('auth/token/lookup-self', token)).status, 403);
    }
    keys.clear();
    await f.drain();
    const records = f.auditText().split('\n').map(JSON.parse);
    const writes = records.filter((row) => row.type === 'mutation' && row.action === 'write' && row.path === 'deja/first-webhook');
    assert.deepEqual(writes.map((row) => row.version).sort(), [1, 2]);
    assert.ok(records.some((row) => row.path === leaf && row.phase === 'denied'));
    assert.ok(records.some((row) => row.path === leaf && row.phase === 'failure' && row.status === 503));
    assert.ok(records.some((row) => row.path === 'auth/token/revoke-self' && row.phase === 'token-revoked'));
    for (const secret of [v1.toString('base64'), v2.toString('base64'), unrelated.toString('base64'), worker, provisioner, fresh, other]) {
      assert.ok(!f.auditText().includes(secret), 'audit must exclude key and token material');
    }
  });
});

test('retire exactly one superseded webhook key at the Cygnus boundary', async (t) => {
  const f = await fixture(t);
  const v1 = randomBytes(32), v2 = randomBytes(32);
  t.after(() => { v1.fill(0); v2.fill(0); });
  const provisioner = await tokenFor(f, 'provisioner', 'provisioner', 600);
  const worker = await tokenFor(f, 'dispatcher', 'deja-dispatcher', 120);
  const custodian = await tokenFor(f, 'custodian', 'custodian', 120);
  const verifier = await tokenFor(f, 'verifier', 'independent-verifier', 120);
  const payload = Buffer.from('{ "status": "resolved" }');
  const overlapEnd = f.now() + 30_000;
  const keys = new Map([
    [1, { key: v1, acceptFrom: f.now(), acceptBefore: overlapEnd }],
    [2, { key: v2, acceptFrom: f.now(), acceptBefore: Infinity }],
  ]);
  const retire = (token, version, route = retirement) => f.request(route, token, 'POST', { version });
  await provision(f, provisioner, leaf, 0, v1);
  await provision(f, provisioner, leaf, 1, v2);
  const v1Item = f.itemId(leaf, 1);
  const v2Item = f.itemId(leaf, 2);

  await t.test('separate custody and receiver overlap precede retirement', async () => {
    f.advance(29_999);
    const old = await sign(f, worker, 1, payload);
    assert.ok(verify(old, payload, keys, f.now()));
    assert.ok(verify(await sign(f, worker, 2, payload), payload, keys, f.now()));
    for (const token of [worker, verifier, provisioner, null]) assert.equal((await retire(token, 1)).status, 403);
    assert.equal((await retire(custodian, 1, 'secret/retire/deja/second-webhook')).status, 403);
    assert.equal((await f.request(`${leaf}?version=1`, custodian)).status, 403);
    assert.equal((await f.request(leaf, custodian, 'DELETE')).status, 403);
    for (const version of [undefined, '1', 0, 1.5, Number.MAX_SAFE_INTEGER + 1, 2]) {
      assert.equal((await retire(custodian, version)).status, 400);
    }
    assert.equal((await retire(custodian, 3)).status, 404);
    assert.deepEqual(f.deletionReceipts(), []);
    f.advance(1);
    assert.ok(!verify(old, payload, keys, f.now()));
  });

  await t.test('custodian retires v1 and a second principal verifies denial with v2 still usable', async () => {
    assert.equal((await retire(custodian, 1)).status, 204);
    assert.ok(f.hasItem(v1Item), 'keep provider bytes present for independent readback');
    const beforeReads = f.readItems.length;
    assert.deepEqual(await sign(f, worker, 1, payload), { state: 'held', status: 404 });
    const readback = await f.request(`${leaf}?version=1`, verifier);
    assert.equal(readback.status, 404);
    assert.equal(readback.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await readback.json(), { errors: ['not_found: secret version'] });
    assert.equal(f.readItems.length, beforeReads, 'no provider read for v1 and no fallback to v2');
    for (const token of [worker, verifier]) {
      assert.ok(verify(await sign(f, token, 2, payload), payload, keys, f.now()));
    }
    assert.deepEqual(f.readItems.slice(beforeReads), [v2Item, v2Item]);
    const latest = await f.request(leaf, verifier);
    assert.equal(latest.status, 200);
    assert.equal((await latest.json()).data.metadata.version, 2);
    await f.drain();
    assert.equal((await retire(custodian, 1)).status, 204, 'retry after drain must be a no-op');
    await f.drain();
    const receipts = f.deletionReceipts();
    assert.deepEqual(receipts.map(({ path, version, phase }) => [path, version, phase]), [
      ['deja/first-webhook', 1, 'prepared'], ['deja/first-webhook', 1, 'completed'],
    ]);
    assert.equal(receipts[0].operationId, receipts[1].operationId);
    const mutations = f.auditText().split('\n').map(JSON.parse).filter(row => row.type === 'mutation' && row.action === 'delete');
    assert.deepEqual(mutations.map(({ path, version }) => [path, version]), [['deja/first-webhook', 1]]);
  });

  await t.test('fixture cleanup follows denial readback and drains all admissions and audit work', async () => {
    assert.equal((await f.request(leaf, provisioner, 'DELETE')).status, 204);
    assert.deepEqual(await sign(f, verifier, 2, payload), { state: 'held', status: 404 });
    for (const token of [worker, custodian, verifier, provisioner]) {
      assert.equal((await f.request('auth/token/revoke-self', token, 'POST')).status, 204);
      assert.equal((await f.request('auth/token/lookup-self', token)).status, 403);
    }
    await f.drain();
    assert.ok(f.eraseItem(v1Item));
    assert.ok(f.eraseItem(v2Item));
    f.verifyProviderEmpty();
    const audit = f.auditText();
    for (const secret of [v1.toString('base64'), v2.toString('base64'), worker, custodian, verifier, provisioner]) {
      assert.ok(!audit.includes(secret), 'audit must exclude key and token material');
    }
  });
});

test('retirement wins against admitted reads paused before the final release decision', { timeout: 5_000 }, async (t) => {
  for (const stage of ['provider read', 'outcome audit']) {
    await t.test(`hold v1 at ${stage} while v2 remains available`, async (t) => {
      const entered = Promise.withResolvers(), resume = Promise.withResolvers();
      let oldItem;
      let pauseAudit = false;
      const f = await fixture(t, {
        async beforeProviderRead(itemId) {
          if (stage === 'provider read' && itemId === oldItem) {
            entered.resolve();
            await resume.promise;
          }
        },
        async afterGatewayAudit(event) {
          if (pauseAudit && event.phase === 'success' && event.capability === 'read' &&
              event.subject === 'deja-dispatcher' && event.path === leaf) {
            pauseAudit = false;
            entered.resolve();
            await resume.promise;
          }
        },
      });
      const v1 = randomBytes(32), v2 = randomBytes(32);
      t.after(() => { v1.fill(0); v2.fill(0); });
      const provisioner = await tokenFor(f, 'provisioner', 'provisioner', 600);
      const dispatcher = await tokenFor(f, 'dispatcher', 'deja-dispatcher', 120);
      const custodian = await tokenFor(f, 'custodian', 'custodian', 120);
      const verifier = await tokenFor(f, 'verifier', 'independent-verifier', 120);
      await provision(f, provisioner, leaf, 0, v1);
      oldItem = f.itemId(leaf, 1);
      if (stage === 'provider read') await provision(f, provisioner, leaf, 1, v2);
      pauseAudit = stage === 'outcome audit';
      const delayed = f.request(stage === 'provider read' ? `${leaf}?version=1` : leaf, dispatcher);
      try {
        await Promise.race([entered.promise, delayed.then(() => { throw Error('read unexpectedly completed before retirement'); })]);
        if (stage === 'outcome audit') await provision(f, provisioner, leaf, 1, v2);
        assert.equal((await f.request(retirement, custodian, 'POST', { version: 1 })).status, 204);
        assert.ok(f.hasItem(oldItem), 'the provider still holds v1 at retirement');
        const body = Buffer.from('{"fixture":"held-read"}');
        const signature = await sign(f, verifier, 2, body);
        assert.ok(verify(signature, body, new Map([[2, { key: v2, acceptFrom: f.now(), acceptBefore: Infinity }]]), f.now()));
      } finally {
        resume.resolve();
      }
      const denied = await delayed;
      assert.equal(denied.status, 404);
      assert.equal(denied.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await denied.json(), { errors: ['not_found: secret version'] });
      assert.equal(f.readItems.filter(item => item === oldItem).length, 2, 'only v1 staging and the already-admitted read fetched the item');
      assert.equal((await f.request(`${leaf}?version=1`, verifier)).status, 404);
      await f.drain();
      const events = f.auditText().split('\n').map(JSON.parse);
      const request = events.find(event => event.type === 'request' && event.subject === 'deja-dispatcher' && event.capability === 'read' && event.phase === 'request');
      assert.ok(events.some(event => event.requestId === request.requestId && event.status === 404 && event.phase === 'failure'));
      for (const token of [verifier, custodian, dispatcher, provisioner]) {
        assert.equal((await f.request('auth/token/revoke-self', token, 'POST')).status, 204);
        assert.equal((await f.request('auth/token/lookup-self', token)).status, 403);
      }
      await f.drain();
      assert.ok(f.eraseItem(oldItem));
      assert.ok(f.eraseItem(f.itemId(leaf, 2)));
      f.verifyProviderEmpty();
      for (const privateValue of [v1.toString('base64'), v2.toString('base64'), dispatcher]) {
        assert.ok(!f.auditText().includes(privateValue), 'audit must exclude key and token material');
      }
    });
  }
});
