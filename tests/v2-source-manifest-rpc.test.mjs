import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
const source=await readFile(new URL('../services/shared/v2-source-manifest.ts',import.meta.url),'utf8');
const module=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
test('real workerd SQL, KV, alarm and schema observations remain fail closed',async()=>{
 const main=`import {DurableObject} from 'cloudflare:workers';import {observeSourceManifest} from './manifest.js';
 export class Source extends DurableObject {
  async run(input) {
   const sql=this.ctx.storage.sql;
   sql.exec('CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, payload)');
   if(input.action==='integer')sql.exec('INSERT INTO entries VALUES (1,1)');
   if(input.action==='negativezero')sql.exec("INSERT INTO entries VALUES (1,CAST('-0.0' AS REAL))");
   if(input.action==='positivezero')sql.exec("INSERT INTO entries VALUES (1,CAST('0.0' AS REAL))");
   if(input.action==='real')sql.exec('INSERT INTO entries VALUES (1,1.0)');
   if(input.action==='blob')sql.exec("INSERT INTO entries VALUES (1,x'0001ff')");
   if(input.action==='blob2')sql.exec("INSERT INTO entries VALUES (1,x'0001fe')");
   if(input.action==='invalidtext')sql.exec("INSERT INTO entries VALUES (1,CAST(x'80' AS TEXT))");
   if(input.action==='kv')await this.ctx.storage.put('unexpected','value');
   if(input.action==='alarm')await this.ctx.storage.setAlarm(Date.now()+60000);
   const objects=sql.exec(\"SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_autoindex_*' ORDER BY name\").toArray();
   if(objects.length!==1 || objects[0].name!=='entries')throw Error('unexpected platform schema');
   return observeSourceManifest(this.ctx.storage,{contract:'test.v1',objects,tables:[{name:'entries',columns:['id','payload'],validateRow:r=>typeof r.id==='number'}]},'${Buffer.alloc(32,23).toString('base64')}');
  }
 }
 export default {async fetch(req,env){try{return Response.json(await env.S.getByName(new URL(req.url).pathname).run(await req.json()))}catch(e){return new Response(String(e),{status:409})}}}`;
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'test',modules:[{type:'ESModule',path:'index.js',contents:main},{type:'ESModule',path:'manifest.js',contents:module}],compatibilityDate:'2026-11-30',durableObjects:{S:{className:'Source',useSQLite:true}}}]}));
 try{const observations={};for(const action of ['normal','kv','alarm','integer','real','blob','blob2','negativezero','positivezero','invalidtext']){const response=await (await mf.getWorker('test')).fetch('http://localhost/'+action,{method:'POST',body:JSON.stringify({action})});const body=await response.text();assert.equal(response.status,['kv','alarm','invalidtext'].includes(action)?409:200,body);if(response.status===200)observations[action]=JSON.parse(body).tag;}assert.notEqual(observations.integer,observations.real);assert.notEqual(observations.blob,observations.blob2);assert.notEqual(observations.negativezero,observations.positivezero);}finally{await mf.dispose();}
});
