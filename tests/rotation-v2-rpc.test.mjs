import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const load = async file => ts.transpileModule(await readFile(new URL(file, import.meta.url), 'utf8'), options).outputText;

test('workerd exposes neither v1 internals nor v2 hooks through direct DO RPC', async () => {
  let main = await load('../services/rotation-v2/src/index.ts');
  main = main.replace("'../../rotation/src/index'", "'../../rotation/src/index.js'")
    .replace("'../../shared/scheduler-history-receipt'", "'../../shared/scheduler-history-receipt.js'")
    .replace("'../../shared/scheduler-history-v2'", "'../../shared/scheduler-history-v2.js'").replace("\'../../shared/v2-replay-receipt\'","\'../../shared/v2-replay-receipt.js\'")
    .replace("'../../shared/scheduler-history-target'", "'../../shared/scheduler-history-target.js'")
    .replace("'../../shared/scheduler-index-proof'", "'../../shared/scheduler-index-proof.js'");
  main = main.replace('export class RotationSchedulerV2 extends RotationScheduler {', `export class RotationSchedulerV2 extends RotationScheduler {
    async testSeed(kind) { if (kind === 'kv-only') await this.ctx.storage.put('existing', 'unchanged'); else await this.ctx.storage.setAlarm(Date.now() + 86400000); }
  `);
  const original = "export default { fetch() { return new Response('Not Found', { status: 404 }); } };";
  assert.ok(main.includes(original));
  main = main.replace(original, `export default { async fetch(request, env) {
    const input = await request.json(); const stub = env.SCHEDULER_V2.getByName(input.object || 'scheduler');
    try { const result = await stub[input.name](...(input.args || [])); return Response.json({result: result ?? null}); }
    catch (e) { return Response.json({error: String(e)}, {status: 409}); }
  } };`);
  const target = (await load('../services/shared/scheduler-history-target.ts')).replace("'./scheduler-history-v2'", "'./scheduler-history-v2.js'").replace("'./scheduler-history-receipt'", "'./scheduler-history-receipt.js'");
  const modules = [
    { type:'ESModule', path:'services/rotation-v2/src/index.js', contents:main },
    { type:'ESModule', path:'services/shared/scheduler-index-proof.js', contents:await load('../services/shared/scheduler-index-proof.ts') },
    { type:'ESModule', path:'services/rotation/src/index.js', contents:await load('../services/rotation/src/index.ts') },
    {type:'ESModule',path:'services/shared/v2-replay-receipt.js',contents:(await load('../services/shared/v2-replay-receipt.ts')).replace("'./scheduler-history-v2'","'./scheduler-history-v2.js'")},{ type:'ESModule', path:'services/shared/scheduler-history-v2.js', contents:await load('../services/shared/scheduler-history-v2.ts') },
    { type:'ESModule', path:'services/shared/scheduler-history-receipt.js', contents:await load('../services/shared/scheduler-history-receipt.ts') },
    { type:'ESModule', path:'services/shared/scheduler-history-target.js', contents:target },
  ];
  const mf = new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true, workers:[{ name:'v2-rpc-test', modules, compatibilityDate:'2026-11-30', durableObjects:{ SCHEDULER_V2:{className:'RotationSchedulerV2',useSQLite:true} } }]}));
  const call = async (name, args = [], object = 'scheduler') => { const response = await mf.dispatchFetch('http://localhost/', { method:'POST', body:JSON.stringify({name,args,object}) }); return { status: response.status, body: await response.json() }; };
  try {
    for (const name of ['kv-only', 'alarm-only']) {
      assert.equal((await call('testSeed', [name], name)).status, 200);
      const storage = await mf.unsafeGetDurableObjectStorage('v2-rpc-test', 'RotationSchedulerV2', { name });
      const tables = await storage.exec("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != '__cf_kv'");
      for (const { name: table } of tables.filter(row => !row.name.startsWith('_'))) await storage.exec(`DROP TABLE ${table}`);
      await mf.unsafeEvictDurableObject('v2-rpc-test', 'RotationSchedulerV2', { name });
      const rejected = await call('historyState', [], name);
      assert.equal(rejected.status, 409, name); assert.match(rejected.body.error, /new empty namespace/);
    }
    const closed = await call('historyState');
    assert.equal(closed.status, 409); assert.match(closed.body.error, /not bootstrapped/);
    const storage = await mf.unsafeGetDurableObjectStorage('v2-rpc-test','RotationSchedulerV2',{name:'scheduler'});
    await storage.exec("INSERT INTO audit_outbox(id,event) VALUES ('protected','{}')");
    for (const name of ['configureAdmitted','activateAdmitted','ackAuditAdmitted','audit','admitMutation','issuerClaimEpoch','scheduleAudit','drainAlarm','snapshot','historySizeEstimate','requireReady','bootstrapState','evidenceConfig','checkBootstrap','historicalTarget']) {
      const attempt = await call(name, name === 'ackAuditAdmitted' ? [['protected']] : []);
      assert.equal(attempt.status, 409, name);
      assert.match(attempt.body.error, /does not implement|not a function|not found|not implemented|not exist/i, name);
    }
    assert.equal([...(await storage.exec('SELECT COUNT(*) AS n FROM audit_outbox'))][0].n, 1);
    await storage.exec('DROP TRIGGER v2_jobs_update');
    await mf.unsafeEvictDurableObject('v2-rpc-test','RotationSchedulerV2',{name:'scheduler'});
    const corrupted = await call('historyState');
    assert.equal(corrupted.status, 409); assert.match(corrupted.body.error, /schema incomplete/);
  } finally { await mf.dispose(); }
});
