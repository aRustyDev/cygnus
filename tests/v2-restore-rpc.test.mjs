import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

const compile = async path => ts.transpileModule(await readFile(new URL(path, import.meta.url), 'utf8'),
  { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;

test('workerd RPC does not expose private gate and restore implementation helpers', async () => {
  const [gate, restoreRaw, evidence] = await Promise.all([compile('../services/issuer-gate/src/index.ts'), compile('../services/v2-restore/src/index.ts'), compile('../services/shared/v2-pitr-evidence.ts')]);
  const restore=restoreRaw.replace("'../../shared/v2-pitr-evidence'","'./journal.js'");
  const caller = `export default { async fetch(request, env) {
    const { target, method } = await request.json();
    const endpoints = { gateAdmin: env.GATE_ADMIN, gateRestore: env.GATE_RESTORE, restoreAdmin: env.RESTORE_ADMIN,
      restoreControl: env.RESTORE_CONTROL, restoreEvidence: env.RESTORE_EVIDENCE, gateDo: env.GATE_DO.getByName('test'), restoreDo: env.RESTORE_DO.getByName('test') };
    try { await endpoints[target][method](); return Response.json({ exposed: true }); }
    catch (error) { return Response.json({ exposed: false, error: String(error) }); }
  } };`;
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    { name: 'caller', modules: true, script: caller, compatibilityDate: '2026-11-30',
      serviceBindings: { GATE_ADMIN: { name: 'gate', entrypoint: 'IssuanceGateAdmin' }, GATE_RESTORE: { name: 'gate', entrypoint: 'IssuanceGateRestore' },
        RESTORE_ADMIN: { name: 'restore', entrypoint: 'RestoreAdmin' }, RESTORE_CONTROL: { name: 'restore', entrypoint: 'SchedulerRestoreControl' }, RESTORE_EVIDENCE: { name:'restore', entrypoint:'RestoreEvidence' } },
      durableObjects: { GATE_DO: { className: 'IssuanceGate', scriptName: 'gate', useSQLite: true }, RESTORE_DO: { className: 'RestoreCoordinator', scriptName: 'restore', useSQLite: true } } },
    { name: 'gate', modules: true, script: gate, compatibilityDate: '2026-11-30', durableObjects: { GATE: { className: 'IssuanceGate', useSQLite: true } } },
    { name: 'restore', modules: [{type:'ESModule',path:'index.js',contents:restore},{type:'ESModule',path:'journal.js',contents:evidence}], compatibilityDate: '2026-11-30', durableObjects: { RESTORE: { className: 'RestoreCoordinator', useSQLite: true } }, bindings: { TARGET_NAMESPACE: 'a'.repeat(32) } },
  ] }));
  try {
    const call = async (target, method) => await (await mf.dispatchFetch('http://localhost/', { method: 'POST', body: JSON.stringify({ target, method }) })).json();
    assert.equal((await call('gateAdmin', 'status')).exposed, true);
    assert.equal((await call('gateDo', 'status')).exposed, true);
    assert.match((await call('gateDo', 'begin')).error, /invalid issuer gate admission/);
    for (const [target, method] of [['gateAdmin', 'gate'], ['gateAdmin', 'activate'], ['gateRestore', 'gate'], ['gateRestore', 'complete'],
      ['gateDo', 'activate'], ['gateDo', 'completeRestore'], ['gateDo', 'reconcileRestoreCompletion'],
      ['restoreAdmin', 'state'], ['restoreAdmin', 'freezeRelease'], ['restoreControl', 'state'], ['restoreEvidence', 'state'], ['restoreEvidence', 'freezeRelease'], ['restoreEvidence', 'dispatch'],
      ['restoreDo', 'read'], ['restoreDo', 'active'], ['restoreDo', 'cas'], ['restoreDo', 'held'], ['restoreDo', 'freezeRelease']]) {
      const result = await call(target, method);
      assert.equal(result.exposed, false, `${target}.${method} must not be RPC-visible`);
      assert.match(result.error, /does not implement|not a function|not exist|no such|not found/i, `${target}.${method}: ${result.error}`);
    }
  } finally { await mf.dispose(); }
});

test('issuer Workflow and restore recovery expose separate RPC surfaces and default closed', async () => {
  const dispatch = await compile('../services/v2-issuer-dispatch/src/index.ts');
  const caller = `export default { async fetch(request, env) {
    const { target, method, input } = await request.json();
    try { await env[target][method](input); return Response.json({ exposed: true }); }
    catch (error) { return Response.json({ exposed: false, error: String(error) }); }
  } };`;
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    { name: 'caller', modules: true, script: caller, compatibilityDate: '2026-11-30',
      serviceBindings: { ISSUER: { name: 'dispatch', entrypoint: 'V2IssuerDispatch' }, RECOVERY: { name: 'dispatch', entrypoint: 'V2IssuerDispatchRecovery' } } },
    { name: 'dispatch', modules: true, script: dispatch, compatibilityDate: '2026-11-30',
      durableObjects: { DISPATCH: { className: 'Dispatch', useSQLite: true } }, bindings: { DISPATCH_ENABLED: 'false' } },
  ] }));
  try {
    const call = async (target, method) => await (await mf.dispatchFetch('http://localhost/', { method: 'POST', body: JSON.stringify({ target, method, input: { jobId: '11111111-1111-4111-8111-111111111111' } }) })).json();
    assert.match((await call('ISSUER', 'issue')).error, /dispatch disabled/);
    for (const [target, method] of [['ISSUER', 'cancelUndispatched'], ['RECOVERY', 'issue'], ['RECOVERY', 'reconcile']]) {
      const actual = await call(target, method);
      assert.equal(actual.exposed, false);
      assert.match(actual.error, /does not implement|not a function|not exist|no such|not found/i);
    }
  } finally { await mf.dispose(); }
});
