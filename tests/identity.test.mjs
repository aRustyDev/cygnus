import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import * as jose from 'jose';

globalThis.IdentityBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const { publicKey, privateKey } = await jose.generateKeyPair('ES256', { extractable: true });
const publicJwk = await jose.exportJWK(publicKey);
publicJwk.kid = 'test-key';
globalThis.identityJose = { ...jose, createRemoteJWKSet: () => jose.createLocalJWKSet({ keys: [publicJwk] }) };
async function load(path, replacement) {
  const source = await readFile(new URL(path, import.meta.url), 'utf8');
  const js = ts.transpileModule(replacement(source).replace("'../../shared/migration-inventory-schema'", JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts', import.meta.url).href)), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
  return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
}
const { TokenRecord, default: Identity } = await load('../services/identity/src/index.ts', (source) => source
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.IdentityBase, WorkerEntrypoint = globalThis.IdentityBase;')
  .replace("import { createRemoteJWKSet, jwtVerify } from 'jose';", 'const { createRemoteJWKSet, jwtVerify } = globalThis.identityJose;'));
const { default: Policy } = await load('../services/policy/src/index.ts', (source) => source
  .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.IdentityBase;'));

test('bridge cutover detects each registered token outbox', async () => {
  const db = new DatabaseSync(':memory:');
  const storage = { async getCurrentBookmark(){return 'token-bookmark';}, sql:{exec(query,...args){
    const stmt=db.prepare(query); if(stmt.columns().length) return {toArray:()=>stmt.all(...args)};
    stmt.run(...args); return {toArray:()=>[]};
  }}};
  const record = new TokenRecord({storage}, {});
  const worker = new Identity({}, {TOKENS:{idFromString:id=>id,get:()=>record}});
  const tokens=[{id:'token',generation:1}];
  assert.deepEqual(await worker.bridgeCutoverState(tokens),[{...tokens[0],pending:0,bookmark:'token-bookmark'}]);
  db.exec('CREATE TABLE token (id INTEGER PRIMARY KEY, role TEXT NOT NULL, subject TEXT NOT NULL, expires_at INTEGER NOT NULL, epoch INTEGER NOT NULL); CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)');
  db.prepare('INSERT INTO audit_outbox VALUES (?, ?)').run('event','{}');
  assert.equal((await worker.bridgeCutoverState(tokens))[0].pending,1);
  await assert.rejects(worker.bridgeCutoverState(Array(9).fill(tokens[0])),/invalid token inventory/);
});

test('JWT claims, expiry and token revocation control access', async () => {
  let epoch = 1;
  const registered = new Set();
  const OPERATIONS = { status: async () => ({ epoch, maintenance:false }), begin: async () => {}, finish: async () => {}, registerToken: async ({id}) => { registered.add(id); }, registerExistingToken: async ({id}) => registered.has(id), hasRegisteredToken: async ({id}) => registered.has(id), endTokenWrite: async () => {}, removeTokenIfIdle: async () => true };
  const records = new Map();
  const events = new Map();
  let failAfterRecord = false;
  const audit = { async record(event) {
    const key = `${event.requestId}:${event.phase}`;
    if (events.has(key)) assert.deepEqual(events.get(key), event);
    events.set(key, event);
    if (failAfterRecord) { failAfterRecord = false; throw Error('ack lost'); }
  } };
  const namespace = { idFromName: name => ({ toString: () => name, name }), get(id) { return this.getByName(id.name); }, getByName(name) {
    if (!records.has(name)) {
      const db = new DatabaseSync(':memory:');
      const storage = { transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } }, async setAlarm(value) { this.alarmTime = value; }, sql: { exec(sql, ...args) {
        const stmt = db.prepare(sql);
        if (stmt.columns().length) return { toArray: () => stmt.all(...args) };
        stmt.run(...args);
        return { toArray: () => [] };
      } } };
      records.set(name, new TokenRecord({ storage, id: { toString: () => name } }, { AUDIT: audit, OPERATIONS }));
    }
    return records.get(name);
  } };
  const role = { issuer: 'https://issuer.example', audience: 'cygnus', jwksUri: 'https://issuer.example/keys', boundClaims: { team: 'ops' }, ttlSeconds: 300 };
  const identity = new Identity({}, { TOKENS: namespace, OPERATIONS, JWT_ROLES: JSON.stringify({ ops: role }), OPERATOR_ROLES: JSON.stringify({ admin: role }) });
  const makeJwt = (team) => new jose.SignJWT({ team }).setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
    .setIssuer(role.issuer).setAudience(role.audience).setSubject('workload').setExpirationTime('5m').sign(privateKey);
  await assert.rejects(identity.login('ops', await makeJwt('other')), /invalid credentials/);
  const unavailable = new Identity({}, { OPERATIONS, TOKENS: {getByName: () => ({issue: async () => { throw Error('token storage unavailable'); }})}, JWT_ROLES: JSON.stringify({ ops: role }) });
  await assert.rejects(unavailable.login('ops', await makeJwt('ops')), /token storage unavailable/);
  const validJwt = await makeJwt('ops');
  const localJwks = globalThis.identityJose.createRemoteJWKSet;
  try {
    for (const failure of [new TypeError('network down'), new jose.errors.JWKSTimeout(), new jose.errors.JOSEError('JWKS HTTP 503'), new jose.errors.JWKSInvalid('bad JWKS')]) {
      globalThis.identityJose.createRemoteJWKSet = () => async () => { throw failure; };
      // The module's import replacement captures createRemoteJWKSet at load time;
      // use a fresh module to exercise the provider failures.
      const { default: UnavailableIdentity } = await load('../services/identity/src/index.ts', (source) => source
        .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.IdentityBase, WorkerEntrypoint = globalThis.IdentityBase;')
        .replace("import { createRemoteJWKSet, jwtVerify } from 'jose';", 'const { createRemoteJWKSet, jwtVerify } = globalThis.identityJose;') + `\n// ${failure.constructor.name}`);
      await assert.rejects(new UnavailableIdentity({}, { TOKENS: namespace, OPERATIONS, JWT_ROLES: JSON.stringify({ ops: role }) }).login('ops', validJwt), /identity provider unavailable/);
    }
  } finally { globalThis.identityJose.createRemoteJWKSet = localJwks; }
  const login = await identity.login('ops', validJwt);
  assert.equal((await identity.lookup(login.client_token)).subject, 'workload');
  assert.deepEqual(await identity.verifyOperator('admin', validJwt), { role: 'admin', subject: 'workload' });
  await assert.rejects(identity.verifyOperator('ops', validJwt), /invalid credentials/);
  epoch = 2;
  assert.equal(await identity.lookup(login.client_token), null);
  epoch = 1;
  assert.equal(await identity.revoke(login.client_token), true);
  assert.equal(await identity.lookup(login.client_token), null);
  const record = [...records.values()][0];
  assert.ok(record.ctx.storage.alarmTime);
  failAfterRecord = true;
  await record.alarm();
  assert.ok(record.ctx.storage.alarmTime > Date.now());
  await record.alarm();
  assert.deepEqual([...events.values()].map(e => e.phase).sort(), ['token-issued', 'token-revoked']);
  assert.doesNotMatch(JSON.stringify([...events.values()]), /hvs\.|private-key/);
  const expired = await new jose.SignJWT({ team: 'ops' }).setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
    .setIssuer(role.issuer).setAudience(role.audience).setSubject('workload').setExpirationTime('1s ago').sign(privateKey);
  await assert.rejects(identity.login('ops', expired), /invalid credentials/);
});

test('unknown bearer lookups and revocations do not instantiate token objects', async () => {
  let instantiated = 0;
  let unavailable = false;
  const TOKENS = {
    idFromName: name => ({ toString: () => name }),
    get: () => { instantiated++; throw Error('unexpected token object'); },
  };
  const OPERATIONS = { status:async()=>({epoch:1,maintenance:false}),hasRegisteredToken: async () => { if (unavailable) throw Error('registry unavailable'); return false; } };
  const identity = new Identity({}, { TOKENS, OPERATIONS });
  for (let i = 0; i < 50; i++) {
    const token = `hvs.${i.toString(16).padStart(64, '0')}`;
    assert.equal(await identity.lookup(token), null);
    assert.equal(await identity.revoke(token), false);
  }
  assert.equal(instantiated, 0);
  unavailable = true;
  await assert.rejects(identity.lookup(`hvs.${'a'.repeat(64)}`), /registry unavailable/);
  await assert.rejects(identity.revoke(`hvs.${'a'.repeat(64)}`), /registry unavailable/);
  assert.equal(instantiated, 0);
  const oldOperations = new Identity({}, { TOKENS, OPERATIONS: {status:async()=>({epoch:1,maintenance:false})} });
  await assert.rejects(oldOperations.lookup(`hvs.${'b'.repeat(64)}`), /hasRegisteredToken/);
  await assert.rejects(oldOperations.revoke(`hvs.${'b'.repeat(64)}`), /hasRegisteredToken/);
  assert.equal(instantiated, 0, 'an older Operations version must fail closed');
});

test('bearer lookup fails closed on maintenance and on a pause during object lookup',async()=>{
 globalThis.IndexOperationsBase=class{constructor(ctx,env){this.ctx=ctx;this.env=env;}};
 const {OperationsState}=await load('../services/operations/src/index.ts',source=>source.replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.IndexOperationsBase, WorkerEntrypoint=globalThis.IndexOperationsBase;'));
 const db=new DatabaseSync(':memory:'),storage={transactionSync(fn){db.exec('BEGIN');try{const x=fn();db.exec('COMMIT');return x;}catch(e){db.exec('ROLLBACK');throw e;}},sql:{exec(query,...args){const stmt=db.prepare(query),rows=stmt.columns().length?stmt.all(...args):(stmt.run(...args),[]);return {toArray:()=>rows,one:()=>rows[0]};}}};
 const control=new OperationsState({storage,blockConcurrencyWhile:fn=>fn()},{}),tokenId='a'.repeat(64);
 control.begin({id:'registry-writer',kind:'identity-issue'});control.registerToken({id:tokenId,admissionId:'registry-writer'});control.endTokenWrite({id:tokenId,admissionId:'registry-writer'});control.finish({id:'registry-writer'});
 let gets=0,release,started;
 const entered=new Promise(resolve=>started=resolve),blocked=new Promise(resolve=>release=resolve);
 const OPERATIONS={async status(){return control.status();},async hasRegisteredToken(input){return control.hasRegisteredToken(input);}};
 const TOKENS={idFromName:()=>({toString:()=>tokenId}),get(){gets++;return {async lookup(){started();await blocked;return {role:'ops',subject:'worker',expiresAt:Date.now()+60000,epoch:1};}};}};
 const identity=new Identity({}, {OPERATIONS,TOKENS}),token=`hvs.${'a'.repeat(64)}`;
 const pending=identity.lookup(token);await entered;control.pause();release();assert.equal(await pending,null);
 assert.equal(await identity.lookup(token),null);assert.equal(gets,1);
 const invalid=new Identity({}, {OPERATIONS:{async status(){return {epoch:NaN,maintenance:false};}},TOKENS});assert.equal(await invalid.lookup(token),null);assert.equal(gets,1);
});

test('late reads and rejected revocations leave an empty token object empty', async () => {
  const db = new DatabaseSync(':memory:');
  let alarms = 0;
  const storage = { async setAlarm() { alarms++; }, sql: { exec(query, ...args) {
    const stmt = db.prepare(query);
    const rows = stmt.columns().length ? stmt.all(...args) : (stmt.run(...args), []);
    return { toArray: () => rows };
  } } };
  const operations = { begin: async () => {}, finish: async () => {}, registerExistingToken: async () => false, endTokenWrite: async () => {} };
  for (let i = 0; i < 2; i++) {
    const record = new TokenRecord({ storage, id: { toString: () => 'a'.repeat(64) } }, { OPERATIONS: operations });
    assert.equal(await record.lookup(), null);
    assert.equal(await record.revoke('late'), false);
    assert.equal(await record.alarm(), undefined);
  }
  assert.deepEqual(db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all(), []);
  assert.equal(alarms, 0);
  db.exec('CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)');
  assert.throws(() => new TokenRecord({ storage }, {}), /inconsistent/);
  db.exec('DROP TABLE audit_outbox; CREATE TABLE token (id INTEGER PRIMARY KEY, role TEXT, subject TEXT, expires_at INTEGER)');
  assert.throws(() => new TokenRecord({ storage }, {}), /inconsistent/, 'an empty token-only database may have lost audit history');
  db.prepare('INSERT INTO token VALUES (1, ?, ?, ?)').run('role', 'subject', Date.now() + 60000);
  assert.throws(() => new TokenRecord({ storage }, {}), /inconsistent/, 'a populated token without its outbox must fail closed');
});

test('existing legacy token schema is migrated when the record is reopened', async () => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE token (id INTEGER PRIMARY KEY, role TEXT NOT NULL, subject TEXT NOT NULL, expires_at INTEGER NOT NULL)');
  db.exec('CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)');
  db.prepare('INSERT INTO token VALUES (1, ?, ?, ?)').run('role', 'subject', Date.now() + 60000);
  const storage = { sql: { exec(query, ...args) {
    const stmt = db.prepare(query);
    const rows = stmt.columns().length ? stmt.all(...args) : (stmt.run(...args), []);
    return { toArray: () => rows };
  } } };
  const record = new TokenRecord({ storage }, {});
  assert.equal((await record.lookup()).epoch, 1);
  assert.equal(db.prepare("SELECT count(*) AS count FROM sqlite_schema WHERE name = 'audit_outbox'").get().count, 1);
});

test('an interrupted new schema creation rolls back both tables', async () => {
  const db = new DatabaseSync(':memory:');
  let fail = true;
  const storage = {
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
    async setAlarm() {},
    sql: { exec(query, ...args) {
      if (fail && query.startsWith('CREATE TABLE audit_outbox')) throw Error('injected schema interruption');
      const stmt = db.prepare(query);
      const rows = stmt.columns().length ? stmt.all(...args) : (stmt.run(...args), []);
      return { toArray: () => rows };
    } },
  };
  const operations = { begin: async () => {}, finish: async () => {}, registerToken: async () => {}, endTokenWrite: async () => {} };
  const ctx = { storage, id: { toString: () => 'a'.repeat(64) } };
  const record = new TokenRecord(ctx, { OPERATIONS: operations });
  const identity = { role: 'role', subject: 'subject', expiresAt: Date.now() + 60000 };
  await assert.rejects(record.issue(identity, 'first'), /schema interruption/);
  assert.deepEqual(db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all(), []);
  fail = false;
  const restarted = new TokenRecord(ctx, { OPERATIONS: operations });
  await restarted.issue(identity, 'second');
  assert.equal((await restarted.lookup()).subject, 'subject');
});

test('policy denies unmatched capabilities and traversal paths', async () => {
  const policy = new Policy({}, { POLICIES: JSON.stringify({ ops: [{ path: 'secret/data/team/*', capabilities: ['read'] }] }) });
  assert.equal(await policy.authorize('ops', 'secret/data/team/key', 'read'), true);
  assert.equal(await policy.authorize('ops', 'secret/data/team/key', 'write'), false);
  assert.equal(await policy.authorize('ops', 'secret/data/team/../key', 'read'), false);
  assert.equal(await policy.authorize('unknown', 'secret/data/team/key', 'read'), false);
});

test('mount discovery permits only mounts granted to a role', async () => {
  const policy = new Policy({}, { POLICIES: JSON.stringify({ ops: [
    { path: 'secret/data/team/*', capabilities: ['write'] },
    { path: 'other/metadata', capabilities: ['list'] },
  ] }) });
  assert.equal(await policy.authorizeMount('ops', 'secret'), true);
  assert.equal(await policy.authorizeMount('ops', 'other'), true);
  assert.equal(await policy.authorizeMount('ops', 'unknown'), false);
  assert.equal(await policy.authorizeMount('missing', 'secret'), false);
});

test('token issue, revoke, and alarms do not mutate when maintenance refuses admission', async () => {
  const db = new DatabaseSync(':memory:');
  let paused = false;
  let alarmChanges = 0;
  const admissions = new Set();
  const OPERATIONS = {
    async begin({ id }) { if (paused) throw Error('maintenance'); admissions.add(id); },
    async finish({ id }) { admissions.delete(id); },
    async registerToken() {},
    async registerExistingToken() { return true; },
    async endTokenWrite() {},
  };
  const storage = {
    async setAlarm() { alarmChanges++; },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
    sql: { exec(query, ...params) { const statement = db.prepare(query); const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []); return { toArray: () => rows }; } },
  };
  const record = new TokenRecord({ storage, id: { toString: () => 'a'.repeat(64) } }, { OPERATIONS, AUDIT: { record: async () => {} } });
  const identity = { role: 'ops', subject: 'workload', expiresAt: Date.now() + 60000, epoch: 1 };
  paused = true;
  await assert.rejects(record.issue(identity, 'request-1'), /maintenance/);
  assert.equal(await record.lookup(), null);
  assert.equal(alarmChanges, 0);
  paused = false;
  await record.issue(identity, 'request-1');
  assert.equal(admissions.size, 0);
  const alarmsBeforePause = alarmChanges;
  paused = true;
  await assert.rejects(record.revoke('request-2'), /maintenance/);
  await assert.rejects(record.alarm(), /maintenance/);
  assert.equal(alarmChanges, alarmsBeforePause);
  assert.equal((await record.lookup()).subject, 'workload');
  paused = false;
  assert.equal(await record.revoke('request-2'), true);
  assert.equal(admissions.size, 0);
});

test('token outbox is indexed before mutation and can be rearmed after alarm exhaustion', async () => {
  const db = new DatabaseSync(':memory:');
  let indexAvailable = false;
  let alarm = null;
  let paused = false;
  let removed = 0;
  const OPERATIONS = {
    begin: async () => { if (paused) throw Error('maintenance'); },
    finish: async () => {},
    registerToken: async () => { if (!indexAvailable) throw Error('index unavailable'); },
    endTokenWrite: async () => {}, removeTokenIfIdle: async () => { removed++; return true; },
  };
  const storage = {
    getAlarm: async () => alarm,
    setAlarm: async value => { alarm = value; },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
    sql: { exec(query, ...params) { const statement = db.prepare(query); const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []); return { toArray: () => rows }; } },
  };
  const record = new TokenRecord({ storage, id: { toString: () => 'a'.repeat(64) } }, { OPERATIONS, AUDIT: { record: async () => {} } });
  const identity = { role: 'ops', subject: 'workload', expiresAt: Date.now() + 60000, epoch: 1 };
  await assert.rejects(record.issue(identity, 'index-test'), /index unavailable/);
  assert.equal(await record.lookup(), null);
  assert.equal(alarm, null);
  indexAvailable = true;
  await record.issue(identity, 'index-test');
  alarm = null;
  paused = true;
  await assert.rejects(record.rearmOutbox(1), /maintenance/);
  assert.equal(alarm, null);
  paused = false;
  await record.rearmOutbox(1);
  assert.ok(alarm > Date.now());
  assert.equal(removed, 0);
  db.exec('DELETE FROM audit_outbox');
  await record.rearmOutbox(1);
  assert.equal(removed, 0, 'an active token stays indexed after audit drains');
  db.prepare('INSERT INTO audit_outbox VALUES (?, ?)').run('late', '{}');
  db.exec('UPDATE token SET expires_at = 0');
  await record.rearmOutbox(1);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM token').get().count, 1, 'pending audit prevents cleanup');
  assert.equal(removed, 0);
  db.exec('DELETE FROM audit_outbox');
  await record.rearmOutbox(1);
  assert.equal(removed, 1);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM token').get().count, 0, 'drained expired identity is removed');
});

test('delayed token index writes prevent cleanup while a token mutation is in flight', async () => {
  globalThis.IndexOperationsBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
  const { OperationsState } = await load('../services/operations/src/index.ts', source => source.replace(
    "import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",
    'const DurableObject = globalThis.IndexOperationsBase, WorkerEntrypoint = globalThis.IndexOperationsBase;',
  ));
  function sqliteStorage() {
    const db = new DatabaseSync(':memory:');
    let alarm = null;
    return {
      db,
      async getAlarm() { return alarm; },
      async setAlarm(value) { alarm = value; },
      transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
      sql: { exec(query, ...params) { const stmt = db.prepare(query); const rows = stmt.columns().length ? stmt.all(...params) : (stmt.run(...params), []); return { toArray: () => rows, one: () => { assert.equal(rows.length, 1); return rows[0]; } }; } },
    };
  }
  const control = new OperationsState({ storage: sqliteStorage(), blockConcurrencyWhile: fn => fn() }, {});
  let releaseRegister, releaseEnd, registerEntered, endEntered;
  const registerReady = new Promise(resolve => { registerEntered = resolve; });
  const registerReleased = new Promise(resolve => { releaseRegister = resolve; });
  const endReady = new Promise(resolve => { endEntered = resolve; });
  const endReleased = new Promise(resolve => { releaseEnd = resolve; });
  const operations = {
    begin: async value => control.begin(value),
    finish: async value => control.finish(value),
    registerToken: async value => { control.registerToken(value); registerEntered(); await registerReleased; },
    endTokenWrite: async value => { endEntered(); await endReleased; control.endTokenWrite(value); },
    removeTokenIfIdle: async value => control.removeTokenIfIdle(value),
  };
  const storage = sqliteStorage();
  const objectId = 'a'.repeat(64);
  const record = new TokenRecord({ storage, id: { toString: () => objectId } }, { OPERATIONS: operations });
  const write = record.issue({ role: 'ops', subject: 'worker', expiresAt: Date.now() + 60000, epoch: 1 }, 'delayed');
  await registerReady;
  const generation = control.nextTokenBatch()[0].generation;
  assert.equal(control.hasRegisteredToken({ id: objectId }), true, 'registration is visible before local issue completes');
  await record.rearmOutbox(generation);
  assert.equal(control.nextTokenBatch().length, 1, 'registered writer prevents removal before outbox commit');
  releaseRegister();
  await endReady;
  await record.rearmOutbox(generation);
  assert.equal(control.nextTokenBatch().length, 1, 'index persists while writer acknowledgement is delayed');
  releaseEnd();
  await write;
  storage.db.exec('DELETE FROM audit_outbox');
  storage.db.exec('DELETE FROM token');
  await record.rearmOutbox(generation);
  assert.equal(control.nextTokenBatch().length, 0);
  assert.equal(control.hasRegisteredToken({ id: objectId }), false, 'only drained, inactive token is removed');
});

test('expired payload cleanup can safely retry after an uncertain registry removal', async () => {
  for (const removedBeforeFailure of [false, true]) {
    const db = new DatabaseSync(':memory:');
    let calls = 0;
    let indexed = true;
    const OPERATIONS = {
      begin: async () => {}, finish: async () => {},
      removeTokenIfIdle: async () => {
        calls++;
        if (calls === 1) {
          if (removedBeforeFailure) indexed = false;
          throw new Error('registry unavailable');
        }
        const existed = indexed;
        indexed = false;
        return existed;
      },
    };
    const storage = {
      getAlarm: async () => null, setAlarm: async () => {},
      transactionSync(fn) { db.exec('BEGIN'); try { const value = fn(); db.exec('COMMIT'); return value; } catch (error) { db.exec('ROLLBACK'); throw error; } },
      sql: { exec(query, ...params) { const stmt = db.prepare(query); const rows = stmt.columns().length ? stmt.all(...params) : (stmt.run(...params), []); return { toArray: () => rows }; } },
    };
    db.exec('CREATE TABLE token (id INTEGER PRIMARY KEY, role TEXT NOT NULL, subject TEXT NOT NULL, expires_at INTEGER NOT NULL, epoch INTEGER NOT NULL); CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)');
    const record = new TokenRecord({ storage, id: { toString: () => 'a'.repeat(64) } }, { OPERATIONS });
    db.prepare('INSERT INTO token (id, role, subject, expires_at, epoch) VALUES (1, ?, ?, ?, 1)').run('ops', 'expired-workload', 0);
    await assert.rejects(record.rearmOutbox(1), /registry unavailable/);
    assert.equal(indexed, !removedBeforeFailure, 'a lost acknowledgement may follow either registry outcome');
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM token').get().count, 0);
    await record.rearmOutbox(1);
    assert.equal(indexed, false);
    assert.equal(calls, 2);
  }
});

test('identity alarm finishes local admission on audit timeout while the fenced journal remains outstanding', async () => {
  const db = new DatabaseSync(':memory:');
  const active = new Set();
  let alarm = null;
  const OPERATIONS = {
    begin: async ({ id }) => { active.add(id); }, finish: async ({ id }) => { active.delete(id); },
    registerToken: async () => {}, endTokenWrite: async () => {},
  };
  const storage = {
    setAlarm: async value => { alarm = value; },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
    sql: { exec(query, ...params) { const statement = db.prepare(query); const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []); return { toArray: () => rows }; } },
  };
  const AUDIT = { async record() { await OPERATIONS.begin({ id: 'journal-append' }); throw Error('RPC timeout'); } };
  const record = new TokenRecord({ storage, id: { toString: () => 'a'.repeat(64) } }, { OPERATIONS, AUDIT });
  await record.issue({ role: 'ops', subject: 'worker', expiresAt: Date.now() + 60000, epoch: 1 }, 'audit-test');
  await record.alarm();
  assert.deepEqual([...active], ['journal-append']);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM audit_outbox').get().count, 1);
  assert.ok(alarm > Date.now());
  await OPERATIONS.finish({ id: 'journal-append' });
});

test('identity replay preserves its cursor during maintenance and rearms registered objects afterward', async () => {
  let maintenance = true;
  let pages = 0;
  const rearmed = [];
  const identity = new Identity({}, {
    OPERATIONS: {
      async status() { return { epoch: 1, maintenance }; },
      async nextTokenBatch() { pages++; return [{ id: 'a'.repeat(64), generation: 7 }, { id: 'b'.repeat(64), generation: 8 }]; },
    },
    TOKENS: {
      idFromString: id => id,
      get: id => ({ rearmOutbox: async generation => { rearmed.push({ id, generation }); } }),
    },
  });
  await identity.scheduled();
  assert.equal(pages, 0);
  assert.deepEqual(rearmed, []);
  maintenance = false;
  await identity.scheduled();
  assert.equal(pages, 1);
  assert.deepEqual(rearmed, [{ id: 'a'.repeat(64), generation: 7 }, { id: 'b'.repeat(64), generation: 8 }]);
});

test('pause after identity status prevents cursor advancement and rearming', async () => {
  globalThis.IndexOperationsBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
  const { OperationsState } = await load('../services/operations/src/index.ts', source => source.replace(
    "import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",
    'const DurableObject = globalThis.IndexOperationsBase, WorkerEntrypoint = globalThis.IndexOperationsBase;',
  ));
  const db = new DatabaseSync(':memory:');
  const storage = {
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
    sql: { exec(query, ...params) { const statement = db.prepare(query); const rows = statement.columns().length ? statement.all(...params) : (statement.run(...params), []); return { toArray: () => rows, one: () => { assert.equal(rows.length, 1); return rows[0]; } }; } },
  };
  const control = new OperationsState({ storage, blockConcurrencyWhile: fn => fn() }, {});
  const ids = Array.from({ length: 101 }, (_, n) => n.toString(16).padStart(64, '0'));
  control.begin({ id: 'registry-writer', kind: 'identity-issue' });
  for (const id of ids) {
    control.registerToken({ id, admissionId: 'registry-writer' });
    control.endTokenWrite({ id, admissionId: 'registry-writer' });
  }
  control.finish({ id: 'registry-writer' });
  let releaseStatus, statusRead;
  const statusBlocked = new Promise(resolve => { releaseStatus = resolve; });
  const statusCaptured = new Promise(resolve => { statusRead = resolve; });
  const rearmed = [];
  const identity = new Identity({}, {
    OPERATIONS: {
      async status() { const snapshot = control.status(); statusRead(); await statusBlocked; return snapshot; },
      async nextTokenBatch() { return control.nextTokenBatch(); },
    },
    TOKENS: { idFromString: id => id, get: id => ({ rearmOutbox: async () => { rearmed.push(id); } }) },
  });
  const replay = identity.scheduled();
  await statusCaptured;
  control.pause();
  releaseStatus();
  await replay;
  assert.deepEqual(rearmed, []);
  assert.equal(db.prepare('SELECT cursor FROM token_replay WHERE id = 1').get().cursor, '');
  control.resume();
  assert.deepEqual(control.nextTokenBatch().map(row => row.id), ids.slice(0, 100));
});
