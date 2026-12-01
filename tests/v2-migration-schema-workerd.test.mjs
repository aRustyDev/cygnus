import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const source=await readFile(new URL('../services/shared/migration-inventory-schema.ts',import.meta.url),'utf8');
const schema=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const worker=`import {DurableObject} from 'cloudflare:workers';
import {captureMigrationRows,vaultMigrationSchema} from './schema.js';
export class Fixture extends DurableObject {
 constructor(ctx,env){super(ctx,env);ctx.blockConcurrencyWhile(async()=>{ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS paths (path TEXT PRIMARY KEY, current_version INTEGER NOT NULL DEFAULT 0, managed INTEGER NOT NULL DEFAULT 0)');ctx.storage.sql.exec("INSERT OR IGNORE INTO paths VALUES ('path',0,0)");});}
 inspect(){return captureMigrationRows(this.ctx.storage.sql,[vaultMigrationSchema[0]]);}
 addColumn(){this.ctx.storage.sql.exec('ALTER TABLE paths ADD COLUMN exposed_secret TEXT');this.ctx.storage.sql.exec("UPDATE paths SET exposed_secret='private-should-not-escape'");}
 addGenerated(){this.ctx.storage.sql.exec("ALTER TABLE paths ADD COLUMN exposed_secret TEXT GENERATED ALWAYS AS ('private-should-not-escape') VIRTUAL");}
}
export default {async fetch(req,env){const {id,method}=await req.json();try{return Response.json({ok:true,value:(await env.FIXTURE.getByName(id)[method]())??null});}catch(e){return Response.json({ok:false,error:String(e)});}}};`;
test('workerd accepts strict projected migration schema and rejects extra secret fields',async()=>{
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'fixture',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'worker.js',contents:worker},{type:'ESModule',path:'schema.js',contents:schema}],durableObjects:{FIXTURE:{className:'Fixture',useSQLite:true}}}]}));
 try{const w=await mf.getWorker('fixture');const call=async(method,id='one')=>(await w.fetch('http://local/',{method:'POST',body:JSON.stringify({id,method})})).json();
  const clean=await call('inspect');assert.equal(clean.ok,true);assert.equal(clean.value[0][1][0].path,'path');
  assert.equal((await call('addColumn')).ok,true);const rejected=await call('inspect');
  assert.equal(rejected.ok,false);assert.match(rejected.error,/schema differs/);assert.equal(JSON.stringify(rejected).includes('private-should-not-escape'),false);
  assert.equal((await call('inspect','generated')).ok,true);assert.equal((await call('addGenerated','generated')).ok,true);
  const generated=await call('inspect','generated');assert.equal(generated.ok,false);assert.match(generated.error,/schema differs/);assert.equal(JSON.stringify(generated).includes('private-should-not-escape'),false);
 }finally{await mf.dispose();}
});
