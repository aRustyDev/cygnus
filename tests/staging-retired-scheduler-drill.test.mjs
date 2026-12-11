import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('synthetic Scheduler drill keeps a lost journal acknowledgement pending until exact retry',async()=>{
 const files=[
  'tests/fixtures/staging-retired-scheduler-drill.ts',
  'services/rotation-v2/src/index.ts','services/rotation/src/index.ts',
  'services/shared/scheduler-history-receipt.ts','services/shared/scheduler-history-v2.ts',
  'services/shared/scheduler-history-target.ts','services/shared/scheduler-index-proof.ts',
  'services/shared/v2-replay-receipt.ts',
 ];
 const modules=await Promise.all(files.map(async path=>{
  let source=await readFile(new URL('../'+path,import.meta.url),'utf8');
  source=source.replace(/(from\s+['"])(\.{1,2}\/[^'"]+)(['"])/g,(_,a,b,c)=>a+b+'.js'+c);
  return {type:'ESModule',path:path.replace(/\.ts$/,'.js'),contents:ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText};
 }));
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'drill',compatibilityDate:'2026-11-30',modules,durableObjects:{FIXTURE:{className:'SyntheticScheduler',useSQLite:true}},r2Buckets:{JOURNAL:'synthetic'}}]}));
 try{
  const state=(await mf.getDurableObjectNamespace('FIXTURE','drill')).getByName('synthetic');
  assert.equal((await state.run('begin')).result.phase,'importing');
  assert.equal((await state.run('lost')).ok,false);
  const pending=await state.run('inspect');assert.equal(pending.result.phase,'pending_retained');assert.equal(pending.result.safeToRetry,false);
  assert.equal(JSON.stringify(await state.raw()),JSON.stringify({revision:0,pending:true,snapshotPresent:false,retainedNext:true,activationAuthorized:false}));
  assert.equal(JSON.stringify(await state.probeLock()),JSON.stringify({threw:false,accepted:false,unchanged:true}));
  assert.equal((await state.run('retry')).result.phase,'prepared');
  assert.equal((await state.run('commit')).result.phase,'complete');
  const complete=await state.run('inspect');assert.equal(complete.result.phase,'complete');assert.equal(complete.result.activationAuthorized,false);assert.equal(complete.result.restoreAuthorized,false);
 }finally{await mf.dispose();}
});
