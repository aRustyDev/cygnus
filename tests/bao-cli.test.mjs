import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import gateway from '../services/gateway/src/index.ts';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import * as jose from 'jose';

globalThis.TestDurableObject = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
globalThis.TestWorkerEntrypoint = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const integrity = ts.transpileModule(await readFile(new URL('../services/shared/integrity.ts', import.meta.url), 'utf8'), options).outputText;
const integrityUrl = `data:text/javascript;base64,${Buffer.from(integrity).toString('base64')}`;
const source = (await readFile(new URL('../services/kv/src/index.ts', import.meta.url), 'utf8'))
  .replace("'../../shared/integrity'", JSON.stringify(integrityUrl))
  .replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href))
  .replace("'../../shared/migration-inventory-schema'", JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts', import.meta.url).href))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.TestDurableObject; const WorkerEntrypoint = globalThis.TestWorkerEntrypoint;');
const js = ts.transpileModule(source, options).outputText;
const { Vault, default: KV } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const { publicKey, privateKey } = await jose.generateKeyPair('ES256', {extractable:true});
const publicJwk = await jose.exportJWK(publicKey);
publicJwk.kid = 'test-key';
globalThis.identityJose = {...jose,createRemoteJWKSet:()=>jose.createLocalJWKSet({keys:[publicJwk]})};
async function loadWorker(file, sourceTransform) {
  const source = await readFile(new URL(file, import.meta.url), 'utf8');
  const js = ts.transpileModule(sourceTransform(source).replace("'../../shared/migration-inventory-schema'", JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts', import.meta.url).href)), options).outputText;
  return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
}
const {TokenRecord, default: Identity} = await loadWorker('../services/identity/src/index.ts', source => source
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.TestDurableObject, WorkerEntrypoint = globalThis.TestWorkerEntrypoint;')
  .replace("import { createRemoteJWKSet, jwtVerify } from 'jose';", 'const { createRemoteJWKSet, jwtVerify } = globalThis.identityJose;'));
const {default: Policy} = await loadWorker('../services/policy/src/index.ts', source => source
  .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.TestWorkerEntrypoint;'));
const {OperationsState} = await loadWorker('../services/operations/src/index.ts', source => source
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.TestDurableObject, WorkerEntrypoint = globalThis.TestWorkerEntrypoint;'));
function makeIdentity() {
  const role = {issuer:'https://issuer.example',audience:'cygnus',jwksUri:'https://issuer.example/keys',boundClaims:{team:'ops'},ttlSeconds:300};
  const records = new Map();
  const controlDb = new DatabaseSync(':memory:');
  const controlStorage = {
    transactionSync(callback) { controlDb.exec('BEGIN'); try { const result = callback(); controlDb.exec('COMMIT'); return result; } catch(error) { controlDb.exec('ROLLBACK'); throw error; } },
    sql: {exec(query,...params) { const stmt=controlDb.prepare(query); const rows=stmt.columns().length ? stmt.all(...params) : (stmt.run(...params), []); return {toArray:()=>rows,one:()=>{assert.equal(rows.length,1);return rows[0];}}; }},
  };
  const operations = new OperationsState({storage:controlStorage,blockConcurrencyWhile:callback=>callback()}, {});
  const TOKENS = {idFromName: name => ({name,toString:()=>name}),get(id){return this.getByName(id.name);},getByName(name) {
    if (!records.has(name)) {
      const db = new DatabaseSync(':memory:');
      const sql = {exec(query,...params) {const stmt=db.prepare(query); if(stmt.columns().length) return {toArray:()=>stmt.all(...params)}; stmt.run(...params); return {toArray:()=>[]};}};
      const storage = {sql, async setAlarm() {}, transactionSync(callback) { db.exec('BEGIN'); try { const result = callback(); db.exec('COMMIT'); return result; } catch(error) { db.exec('ROLLBACK'); throw error; } }};
      records.set(name,new TokenRecord({storage,id:{toString:()=>name}},{ OPERATIONS: operations }));
    }
    return records.get(name);
  }};
  return {role,operations,controlDb,worker:new Identity({}, {TOKENS,OPERATIONS: operations,JWT_ROLES:JSON.stringify({test:role})})};
}


function makeKv() {
  const db = new DatabaseSync(':memory:');
  let alarm = null;
  const storage = {
    sql: { exec(query, ...params) { const stmt = db.prepare(query); if (stmt.columns().length) return {toArray:()=>stmt.all(...params)}; stmt.run(...params); return {toArray:()=>[]}; } },
    transactionSync(callback) { db.exec('BEGIN'); try { const result=callback(); db.exec('COMMIT'); return result; } catch(error) { db.exec('ROLLBACK'); throw error; } },
    async getAlarm() { return alarm; },
    async setAlarm(value) { alarm=value; },
  };
  const context = {storage, blockConcurrencyWhile(callback) { return callback(); }};
  const items = new Map();
  const adapter = {
    async stageVersion({operationId,data}) { items.set(operationId,structuredClone(data)); return {itemId:operationId}; },
    async findStagedVersion({operationId}) { return items.has(operationId) ? {itemId:operationId} : null; },
    async readVersion({itemId}) { if (!items.has(itemId)) throw new Error('not found'); return {data:structuredClone(items.get(itemId))}; },
  };
  const INTEGRITY_KEY = Buffer.alloc(32, 7).toString('base64');
  const OPERATIONS = {begin: async ({id}) => ({id,epoch:1}), finish: async () => {}, preparePublication: async () => {}, completePublication: async () => {}, publicationRecord: async () => ({}), publicationHighWater: async () => 0, deletionStatus: async () => null, prepareDeletion: async () => {}, completeDeletion: async () => {}};
  const vault = new Vault(context, {ADAPTER:adapter, INTEGRITY_KEY, OPERATIONS});
  return new KV({}, {VAULT:{getByName:()=>vault},ADAPTER:adapter, INTEGRITY_KEY, OPERATIONS});
}

const executable = process.env.BAO_CLI;
const runFile = promisify(execFile);

test('upstream Bao CLI operates against gateway, identity, policy, and KV Durable Object', { skip: !executable }, async (t) => {
  const kv = makeKv();
  const identity = makeIdentity();
  const jwt = await new jose.SignJWT({team:'ops'}).setProtectedHeader({alg:'ES256',kid:'test-key'})
    .setIssuer(identity.role.issuer).setAudience(identity.role.audience).setSubject('test').setExpirationTime('5m').sign(privateKey);
  const policy = new Policy({}, {POLICIES:JSON.stringify({test:[
    {path:'secret/data/*',capabilities:['read','write','delete']},
    {path:'secret/metadata',capabilities:['list']},
    {path:'secret/metadata/*',capabilities:['list']},
  ]})});
  const env = {
    IDENTITY: identity.worker,
    POLICY: policy,
    OPERATIONS: { begin: async ({id}) => ({id,epoch:1}), assertEpoch: async () => {}, finish: async () => {} },
    AUDIT: { async record() {} },
    KV: kv,
  };
  const server = createServer(async (incoming, outgoing) => {
    try {
      const chunks=[];
      for await (const chunk of incoming) chunks.push(chunk);
      const body=Buffer.concat(chunks);
      const url=`http://127.0.0.1:${server.address().port}${incoming.url}`;
      const method=incoming.method;
      const req=new Request(url, {method, headers:incoming.headers, ...(['GET','HEAD'].includes(method) || body.length === 0 ? {} : {body})});
      const res=await gateway.fetch(req,env);
      outgoing.writeHead(res.status,Object.fromEntries(res.headers));
      outgoing.end(Buffer.from(await res.arrayBuffer()));
    } catch (error) { outgoing.writeHead(500); outgoing.end(String(error)); }
  });
  await new Promise((resolve,reject) => { server.once('error',reject); server.listen(0,'127.0.0.1',resolve); });
  t.after(() => new Promise(resolve=>server.close(resolve)));
  const cliEnv={...process.env, BAO_ADDR:`http://127.0.0.1:${server.address().port}`, BAO_TOKEN:'', VAULT_TOKEN:''};
  const bao=async (...args) => (await runFile(executable,args,{env:cliEnv})).stdout;

  const login=JSON.parse(await bao('write','-format=json','auth/jwt/login','role=test',`jwt=${jwt}`));
  assert.match(login.auth.client_token, /^hvs\./);
  assert.equal(identity.controlDb.prepare('SELECT COUNT(*) AS n FROM token_registry').get().n,1);
  assert.equal(identity.controlDb.prepare('SELECT COUNT(*) AS n FROM token_writers').get().n,0);
  assert.equal(identity.operations.status().outstanding,0);
  cliEnv.BAO_TOKEN=login.auth.client_token;
  cliEnv.VAULT_TOKEN=login.auth.client_token;
  const first=JSON.parse(await bao('kv','put','-format=json','-mount=secret','app','value=one'));
  assert.equal(first.data.version,1);
  const second=JSON.parse(await bao('kv','put','-format=json','-mount=secret','-cas=1','app','value=two'));
  assert.equal(second.data.version,2);
  await assert.rejects(bao('kv','put','-mount=secret','-cas=0','app','value=wrong'));
  const current=JSON.parse(await bao('kv','get','-format=json','-mount=secret','app'));
  assert.equal(current.data.data.value,'two');
  const previous=JSON.parse(await bao('kv','get','-format=json','-mount=secret','-version=1','app'));
  assert.equal(previous.data.data.value,'one');
  const list=JSON.parse(await bao('kv','list','-format=json','-mount=secret','/'));
  assert.deepEqual(list,['app']);
  await bao('kv','delete','-mount=secret','app');
  await assert.rejects(bao('kv','get','-mount=secret','app'));
  const lookup=JSON.parse(await bao('token','lookup','-format=json'));
  assert.deepEqual(lookup.data.policies,['test']);
  await bao('token','revoke','-self');
  assert.equal(identity.controlDb.prepare('SELECT COUNT(*) AS n FROM token_writers').get().n,0);
  assert.equal(identity.operations.status().outstanding,0);
  await assert.rejects(bao('kv','get','-mount=secret','app'));
});
