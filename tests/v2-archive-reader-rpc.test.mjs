import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('Scheduler archive bindings expose bounded scoped read-only RPCs in workerd',async()=>{
 const source=ts.transpileModule(await readFile(new URL('../services/v2-archive-reader/src/index.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const client=`export default {async fetch(req,env){const {binding,method,input}=await req.json();try{return Response.json({value:(await env[binding][method](input))??null});}catch{return Response.json({error:'denied'},{status:409});}}}`;
 const target='sha256:'+'b'.repeat(64),migration='migration-one',root=`scheduler-history-v2/${target}/${migration}/`,history=`v2-history-authority/${target}/${migration}/`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[
  {name:'reader',compatibilityDate:'2026-11-30',modules:true,script:source,bindings:{TARGET_NAMESPACE:target,MIGRATION_ID:migration},r2Buckets:{MIGRATION_ARCHIVE:'migration',HISTORY_ARCHIVE:'history'}},
  {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{M:{name:'reader',entrypoint:'MigrationArchiveReader'},H:{name:'reader',entrypoint:'AuthorityArchiveReader'}}}
 ]}));
 const call=async(binding,method,input)=>{const res=await(await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:res.status,body:await res.json()};};
 try {
  await(await mf.getR2Bucket('MIGRATION_ARCHIVE','reader')).put(root+'1.json','segment');
  await(await mf.getR2Bucket('HISTORY_ARCHIVE','reader')).put(history+'0000000000000000.json','genesis');
  assert.deepEqual(await call('M','get',root+'1.json'),{status:200,body:{value:{size:7,body:'segment'}}});
  assert.deepEqual(await call('H','get',history+'0000000000000000.json'),{status:200,body:{value:{size:7,body:'genesis'}}});
  assert.equal((await call('M','get',root+'2.json')).body.value,null);
  await(await mf.getR2Bucket('HISTORY_ARCHIVE','reader')).put(history+'0000000000000001.json','x'.repeat(512*1024+4097));
  assert.equal((await call('H','get',history+'0000000000000001.json')).status,409);
  assert.deepEqual((await call('M','list',{prefix:root,limit:2})).body.value,{objects:[{key:root+'1.json'}],truncated:false});
  assert.deepEqual((await call('M','batch',{keys:[root+'1.json']})).body.value,{objects:[{key:root+'1.json',size:7,body:'segment'}],inventory:{objects:[{key:root+'1.json'}],truncated:false}});
  for(const keys of [[],[root+'1.json',root+'1.json'],[history+'0000000000000000.json'],[root+'9.json']])assert.equal((await call('M','batch',{keys})).status,409);
  const payload='x'.repeat(8*1024*1024);
  await(await mf.getR2Bucket('MIGRATION_ARCHIVE','reader')).put(root+'2.json',payload);
  const large=await call('M','get',root+'2.json');assert.equal(large.status,200);assert.equal(large.body.value.size,payload.length);assert.equal(large.body.value.body,payload);
  assert.equal((await call('M','batch',{keys:[root+'2.json']})).status,409);
  await(await mf.getR2Bucket('MIGRATION_ARCHIVE','reader')).put(root+'3.json',payload+'x');
  assert.equal((await call('M','get',root+'3.json')).status,409);
  for(const [binding,method,input] of [['M','put',root+'1.json'],['H','delete',history+'0000000000000000.json'],['M','get',history+'0000000000000000.json'],['H','get',history+'../1.json'],['M','list',{prefix:'scheduler-history-v2/',limit:2}],['H','list',{prefix:history,limit:42}]]) assert.equal((await call(binding,method,input)).status,409);
 } finally {await mf.dispose();}
});
