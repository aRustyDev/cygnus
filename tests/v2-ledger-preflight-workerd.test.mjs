import {stubMigrationImports} from './migration-test-imports.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const source=await readFile(new URL('../services/ledger-v2/src/ledger.ts',import.meta.url),'utf8');
const ledgerJs=ts.transpileModule(stubMigrationImports(source),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64');
const worker=`import {DurableObject} from 'cloudflare:workers';import {V2Ledger} from './ledger.js';
const cap={id:'vault',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},tag='hmac-sha256:v2:'+'a'.repeat(64);
export class Fixture extends DurableObject {
 constructor(ctx,env){super(ctx,env);this.current=null;const gate={async assertEpoch(){},async assertReconcile(){}};const history={assertBootstrapReady:async()=>{},bootstrap:async({stateDigest})=>this.current={revision:0,digest:tag,stateDigest},bootstrapReconcile:async()=>{throw Error('unused')},current:async()=>this.current,record:async()=>{throw Error('unused')},recordReconcile:async()=>{throw Error('unused')}};this.ledger=new V2Ledger(ctx.storage,gate,history,env.ARCHIVE,'sha256:'+ctx.id.toString(),env.STATE_KEY,env.PRIVATE_KEY);}
 async bootstrap(){await this.ledger.bootstrapEmpty(cap);return true;}
 async alarm(){}
 async seedKV(){await this.ctx.storage.put('foreign','sensitive-placeholder');}
 async seedAndClearKV(){await this.ctx.storage.put('foreign','sensitive-placeholder');await this.ctx.storage.delete('foreign');}
 async seedAlarm(){await this.ctx.storage.setAlarm(Date.now()+3600000);}
 seedSQL(){this.ctx.storage.sql.exec('CREATE TABLE foreign_table (value TEXT)');}
 seedReserved(){this.ctx.storage.sql.exec('CREATE TABLE _cf_KV (value TEXT)');}
 seedReserved2(){this.ctx.storage.sql.exec('CREATE TABLE __cf_kv (value TEXT)');}
 async inventory(){return {tables:this.ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name").toArray().map(x=>x.name),kv:(await this.ctx.storage.list({limit:2})).size,alarm:(await this.ctx.storage.getAlarm())!==null};}
}
export default {async fetch(req,env){const {id,method}=await req.json();try{return Response.json({ok:true,value:(await env.FIXTURE.getByName(id)[method]())??null});}catch(e){return Response.json({ok:false,error:String(e)});}}};`;
test('real workerd ledger preflight preserves empty, KV, alarm and foreign SQL namespace state',async()=>{
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'fixture',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'worker.js',contents:worker},{type:'ESModule',path:'ledger.js',contents:ledgerJs}],durableObjects:{FIXTURE:{className:'Fixture',useSQLite:true}},r2Buckets:{ARCHIVE:'preflight'},bindings:{STATE_KEY:Buffer.alloc(32,1).toString('base64'),PRIVATE_KEY:privateKey}}]}));
 try{const w=await mf.getWorker('fixture');const call=async(id,method)=>(await w.fetch('http://local/',{method:'POST',body:JSON.stringify({id,method})})).json();
  const fresh=await call('fresh','bootstrap');assert.deepEqual(fresh,{ok:true,value:true});
  assert.equal((await call('cleared','seedAndClearKV')).ok,true);const clearedBefore=await call('cleared','inventory');assert.deepEqual(await call('cleared','bootstrap'),{ok:true,value:true},JSON.stringify(clearedBefore));
  const forged=await call('reserved','seedReserved');assert.equal(forged.ok,false);
  const forged2=await call('reserved2','seedReserved2');assert.equal(forged2.ok,true);
  const reserved2Before=await call('reserved2','inventory'),reserved2Result=await call('reserved2','bootstrap');
  assert.equal(reserved2Result.ok,false);assert.match(reserved2Result.error,/namespace/);assert.deepEqual(await call('reserved2','inventory'),reserved2Before);
  for(const [id,seed] of [['kv','seedKV'],['alarm','seedAlarm'],['sql','seedSQL']]){
   const seeded=await call(id,seed);assert.equal(seeded.ok,true,`${id}: ${seeded.error ?? ''}`);const before=await call(id,'inventory');const result=await call(id,'bootstrap');const after=await call(id,'inventory');
   assert.equal(result.ok,false);assert.match(result.error,/namespace/);assert.deepEqual(after,before);
  }
 }finally{await mf.dispose();}
});
