import { test } from 'node:test';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { readFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomUUID } from 'node:crypto';
import ts from 'typescript';

// Opt in only with an explicitly designated staging service token and vault.
const accessEnabled = process.env.CYGNUS_LIVE_STAGING === '1';
const enabled = accessEnabled || process.env.CYGNUS_LIVE_1PASSWORD === '1';
const required = ['OP_SERVICE_ACCOUNT_TOKEN', 'OP_VAULT_ID'];
const accessRequired = ['CLOUDFLARE_API_TOKEN', 'CYGNUS_ACCESS_ACCOUNT_ID',
  'CYGNUS_ACCESS_SERVICE_TOKEN_ID', 'CYGNUS_ACCESS_PROBE_URL'];
const exec = promisify(execFile);

function fail(message) { throw new Error(message); }
function requireValue(value, message) { if (!value) fail(message); }

function sqliteContext() {
  const db = new DatabaseSync(':memory:');
  let alarm = null;
  const storage = {
    sql: { exec(query, ...params) {
      const statement = db.prepare(query);
      if (statement.columns().length) return { toArray: () => statement.all(...params) };
      statement.run(...params);
      return { toArray: () => [] };
    } },
    transactionSync(callback) {
      db.exec('BEGIN');
      try { const value = callback(); db.exec('COMMIT'); return value; }
      catch (error) { db.exec('ROLLBACK'); throw error; }
    },
    async getAlarm() { return alarm; },
    async setAlarm(value) { alarm = value; },
  };
  return { storage, blockConcurrencyWhile(callback) { return callback(); } };
}

async function load(file, transform) {
  const source = await readFile(new URL(file, import.meta.url), 'utf8');
  const js = ts.transpileModule(transform(source), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
}

test('live staging validates 1Password-backed KV and optionally Access rotation', { skip: !enabled, timeout: 180_000 }, async (t) => {
  for (const name of [...required, ...(accessEnabled ? accessRequired : [])]) {
    requireValue(process.env[name], `Missing staging configuration ${name}`);
  }
  let probe;
  if (accessEnabled) {
    probe = new URL(process.env.CYGNUS_ACCESS_PROBE_URL);
    requireValue(probe.protocol === 'https:' && !probe.username && !probe.password && !probe.port,
      'Staging probe URL must be an HTTPS URL on the protected Access application');
  }

  // The SDK container binds only to loopback. Docker receives variable names, not values, in argv.
  const image = process.env.CYGNUS_ADAPTER_IMAGE || `cygnus-staging-adapter:${randomUUID()}`;
  const containerName = `cygnus-staging-${randomUUID()}`;
  const dockerEnv = { ...process.env };
  if (!process.env.CYGNUS_ADAPTER_IMAGE) {
    try { await exec('docker', ['build', '--quiet', '-t', image, 'services/adapter/container'], { env: dockerEnv }); }
    catch { fail('Unable to build the 1Password SDK bridge container'); }
  }
  const container = spawn('docker', ['run', '--rm', '--name', containerName, '-p', '127.0.0.1::8080',
    '-e', 'OP_SERVICE_ACCOUNT_TOKEN', '-e', 'OP_VAULT_ID', image], { env: dockerEnv, stdio: 'ignore' });
  let stopped = false;
  container.once('exit', () => { stopped = true; });
  t.after(async () => {
    await exec('docker', ['stop', containerName]).catch(() => {});
    container.kill();
  });
  let base;
  let ready = false;
  for (let attempt = 0; attempt < 120; attempt++) {
    if (stopped) fail('1Password SDK bridge exited before becoming ready');
    try {
      const { stdout } = await exec('docker', ['port', containerName, '8080/tcp']);
      const port = stdout.trim().match(/:(\d+)$/)?.[1];
      if (port) {
        base = `http://127.0.0.1:${port}`;
        if ((await fetch(`${base}/health`, { signal: AbortSignal.timeout(1000) })).ok) { ready = true; break; }
      }
    } catch { /* Container startup and SDK authentication may still be in progress. */ }
    await new Promise(resolve => setTimeout(resolve, 500));
  }
  requireValue(ready, '1Password SDK bridge failed to become ready');
  const request = async (operation, input) => {
    const response = await fetch(`${base}/${operation}`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify(input), signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) fail(`1Password bridge ${operation} failed`);
    return response.json();
  };
  const adapter = {
    stageVersion: input => request('stage', input),
    findStagedVersion: input => request('find', input),
    readVersion: input => request('read', input),
  };

  // These classes execute unchanged with local SQLite and RPC adapters; the providers are live.
  globalThis.LiveTestEntrypoint = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
  const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
  const integritySource = await readFile(new URL('../services/shared/integrity.ts', import.meta.url), 'utf8');
  const integrity = ts.transpileModule(integritySource, options).outputText;
  const integrityUrl = `data:text/javascript;base64,${Buffer.from(integrity).toString('base64')}`;
  const baseImport = "import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';";
  const { Vault, default: KV, RotationKV } = await load('../services/kv/src/index.ts', source => source
    .replace(baseImport, 'const DurableObject = globalThis.LiveTestEntrypoint, WorkerEntrypoint = globalThis.LiveTestEntrypoint;')
    .replace("'../../shared/integrity'", JSON.stringify(integrityUrl)));
  const { default: Issuer } = await load('../services/issuer/src/index.ts', source => source
    .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint = globalThis.LiveTestEntrypoint;')
    .replace("'../../shared/integrity'", JSON.stringify(integrityUrl)));
  const { RotationScheduler, RotationWorkflow, default: Rotation } = await load('../services/rotation/src/index.ts', source => source
    .replace("import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from 'cloudflare:workers';",
      'const DurableObject = globalThis.LiveTestEntrypoint, WorkerEntrypoint = globalThis.LiveTestEntrypoint, WorkflowEntrypoint = globalThis.LiveTestEntrypoint;'));
  const integrityKey = randomBytes(32).toString('base64');
  const vaultEnv = { ADAPTER: adapter, INTEGRITY_KEY: integrityKey };
  const vault = new Vault(sqliteContext(), vaultEnv);
  const kvEnv = { ...vaultEnv, VAULT: { getByName: () => vault } };
  const kv = new KV({}, kvEnv);
  const rotationKV = new RotationKV({}, kvEnv);
  if (process.env.CYGNUS_RECONCILE_OPERATION_ID) {
    requireValue(accessEnabled, 'Reconciliation requires Access staging configuration');
    const operationId = process.env.CYGNUS_RECONCILE_OPERATION_ID;
    const path = process.env.CYGNUS_RECONCILE_PATH;
    requireValue(path && path.startsWith('staging/rotation/'), 'Reconciliation requires the staging rotation path');
    const staged = await adapter.findStagedVersion({ operationId });
    requireValue(staged?.itemId, 'Staged replacement could not be found');
    await rotationKV.markManaged({ path });
    const reservation = await rotationKV.reserveRotation({ path, jobId: operationId });
    requireValue(reservation.version === 1, 'Unexpected reconstruction version');
    const issuer = new Issuer({}, { ADAPTER: adapter, INTEGRITY_KEY: integrityKey,
      CLOUDFLARE_API_TOKEN: process.env.CLOUDFLARE_API_TOKEN, ALLOWED_PROBE_HOSTS: probe.hostname });
    const verified = await issuer.verify({ jobId: operationId, path, version: 1,
      accountId: process.env.CYGNUS_ACCESS_ACCOUNT_ID,
      serviceTokenId: process.env.CYGNUS_ACCESS_SERVICE_TOKEN_ID, probeUrl: probe.href,
      previousExpiresAt: 0 }, staged.itemId);
    await rotationKV.promoteRotation({ path, jobId: operationId, itemId: staged.itemId, digest: verified.digest });
    const credential = (await kv.read({ path })).data;
    requireValue(typeof credential.client_id === 'string' && typeof credential.client_secret === 'string',
      'Reconciled credential is incomplete');
    return;
  }
  const testPath = `staging/${randomUUID()}`;
  const value = randomBytes(32).toString('base64');
  const stored = await kv.write({ path: testPath, data: { value } });
  requireValue(stored.version === 1, 'Live KV write did not create version 1');
  requireValue((await kv.read({ path: testPath })).data.value === value, 'Live KV read did not match the staged value');
  const second = await kv.write({ path: testPath, data: { value: 'second' }, cas: 1 });
  requireValue(second.version === 2, 'Live KV CAS update failed');
  requireValue((await kv.read({ path: testPath, version: 1 })).data.value === value, 'Live KV versioned read failed');
  await kv.delete({ path: testPath });
  try { await kv.read({ path: testPath }); fail('Live KV delete did not remove current version'); }
  catch (error) { if (!String(error?.message).includes('not_found')) throw error; }

  if (!accessEnabled) return;
  const unauthenticated = await fetch(probe.href, { redirect: 'manual', signal: AbortSignal.timeout(15_000) });
  requireValue(!unauthenticated.ok, 'Staging probe accepted an unauthenticated request');
  await unauthenticated.body?.cancel();
  const issuer = new Issuer({}, { ADAPTER: adapter, INTEGRITY_KEY: integrityKey,
    CLOUDFLARE_API_TOKEN: process.env.CLOUDFLARE_API_TOKEN, ALLOWED_PROBE_HOSTS: probe.hostname });
  const scheduler = new RotationScheduler(sqliteContext(), {});
  const state = new Map();
  const workflowEnv = { SCHEDULER: { getByName: () => scheduler }, KV: rotationKV, ADAPTER: adapter,
    ISSUER: issuer, ALLOWED_PROBE_HOSTS: probe.hostname,
    ROTATION_WORKFLOW: {
      async create({ id }) { state.set(id, 'running'); },
      async get(id) { return { async status() { return { status: state.get(id) }; } }; },
    } };
  const rotation = new Rotation({}, workflowEnv);
  const rotationPath = `staging/rotation/${randomUUID()}`;
  await rotation.configure({ path: rotationPath, accountId: process.env.CYGNUS_ACCESS_ACCOUNT_ID,
    serviceTokenId: process.env.CYGNUS_ACCESS_SERVICE_TOKEN_ID, probeUrl: probe.href,
    intervalSeconds: 7200, graceSeconds: 3600, refreshSeconds: 300 });
  const job = await rotation.start({ path: rotationPath });
  const workflow = new RotationWorkflow({}, workflowEnv);
  const steps = { async do(name, options, callback) {
    const action = callback ?? options;
    if (name !== 'verify replacement') return action();
    for (let attempt = 0; attempt < 10; attempt++) {
      try { return await action(); }
      catch (error) {
        if (attempt === 9) throw error;
        await new Promise(resolve => setTimeout(resolve, 2000));
      }
    }
  } };
  const result = await workflow.run({ payload: { jobId: job.jobId } }, steps);
  requireValue(result.state === 'complete', `Access rotation did not complete: ${result.state}`);
  requireValue((await rotation.status({ jobId: job.jobId }))?.state === 'complete', 'Rotation status did not commit');
  const credential = (await kv.read({ path: rotationPath })).data;
  requireValue(typeof credential.client_id === 'string' && typeof credential.client_secret === 'string',
    'Published credential is incomplete');
});
