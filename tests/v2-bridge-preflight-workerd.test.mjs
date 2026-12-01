import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const compile=source=>ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const fence=compile(await readFile(new URL('../services/adapter/src/stage-fence.ts',import.meta.url),'utf8'));
const stageWorker=compile(await readFile(new URL('../services/adapter/src/stage-fence-worker.ts',import.meta.url),'utf8')).replace("'./stage-fence'","'./stage-fence.js'").replace("'../../shared/integrity'","'./integrity.js'");
const integrity=compile(await readFile(new URL('../services/shared/integrity.ts',import.meta.url),'utf8'));
const worker=`import {StageFenceState} from './stage-fence-worker.js';
export class Fixture extends StageFenceState {
 ping(){return true;}
 seedForeign(){this.ctx.storage.sql.exec('CREATE TABLE sqliteXforeign (value TEXT)');}
 async seedKV(){await this.ctx.storage.put('foreign','placeholder');}
 async seedClearedKV(){await this.ctx.storage.put('foreign','placeholder');await this.ctx.storage.delete('foreign');return this.ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name").toArray().map(x=>x.name);}
 async seedAlarm(){await this.ctx.storage.setAlarm(Date.now()+3600000);}
 async alarm(){}
}
export default {async fetch(req,env){const {method}=await req.json();try{if(method==='id')return Response.json({ok:true,value:env.FIXTURE.idFromName('vault').toString()});return Response.json({ok:true,value:(await env.FIXTURE.getByName('vault')[method]())??null});}catch(e){return Response.json({ok:false,error:String(e)});}}};`;
const options=(directory,namespace)=>convertV4MiniflareOptions({durableObjectsPersist:directory,workers:[{name:'fixture',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'worker.js',contents:worker},{type:'ESModule',path:'stage-fence-worker.js',contents:stageWorker},{type:'ESModule',path:'stage-fence.js',contents:fence},{type:'ESModule',path:'integrity.js',contents:integrity}],durableObjects:{FIXTURE:{className:'Fixture',useSQLite:true}},r2Buckets:{ARCHIVE:'preflight'},bindings:{BRIDGE_NAMESPACE:namespace,BRIDGE_STATE_KEY:Buffer.alloc(32,5).toString('base64')}}]});
for(const [seed,expected] of [['none',true],['seedClearedKV',true],['seedForeign',false],['seedKV',false],['seedAlarm',false]]) test(`real workerd bridge restart preflight ${seed}`,async()=>{
 const directory=await mkdtemp(join(tmpdir(),'cygnus-bridge-preflight-')),mf=new Miniflare(options(directory,'sha256:'+'0'.repeat(64)));
 try{
   let w=await mf.getWorker('fixture');const call=async method=>(await w.fetch('http://local/',{method:'POST',body:JSON.stringify({method})})).json();
   const id=(await call('id')).value,namespace='sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-bridge-target.v1',id])).digest('hex');
   await mf.setOptions(options(directory,namespace));w=await mf.getWorker('fixture');
   assert.deepEqual(await call('ping'),{ok:true,value:true});if(seed!=='none'){const seeded=await call(seed);assert.equal(seeded.ok,true);if(seed==='seedClearedKV')assert.ok(seeded.value.includes('_cf_KV'),JSON.stringify(seeded));}
   await mf.setOptions(options(directory,namespace));w=await mf.getWorker('fixture');
   const result=await call('ping');assert.equal(result.ok,expected,JSON.stringify(result));
   if(!expected)assert.match(result.error,/bridge namespace/);
 }finally{await mf.dispose();await rm(directory,{recursive:true,force:true});}
});
