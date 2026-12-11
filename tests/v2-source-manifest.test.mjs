import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const source=await readFile(new URL('../services/shared/v2-source-manifest.ts',import.meta.url),'utf8');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {observeSourceManifest}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const key=Buffer.alloc(32,23).toString('base64');
function fixture(){
 const db=new DatabaseSync(':memory:');db.exec('CREATE TABLE entries (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)');
 const ddl=db.prepare("SELECT sql FROM sqlite_schema WHERE name='entries'").get().sql;
 const spec={contract:'test.schema.v1',objects:[{type:'table',name:'entries',tbl_name:'entries',sql:ddl}],tables:[{name:'entries',columns:['id','payload'],validateRow:row=>Number.isSafeInteger(row.id)&&typeof row.payload==='string'}]};
 let kv=new Map(),alarm=null,hook=()=>{};
 const storage={sql:{exec(q,...p){const stmt=db.prepare(q);return {toArray:()=>stmt.all(...p)}}},async list(){hook();return kv;},async getAlarm(){return alarm;}};
 return {db,spec,storage,observe:()=>observeSourceManifest(storage,spec,key),setKV(v){kv=v;},setAlarm(v){alarm=v;},setHook(v){hook=v;}};
}
test('canonical state ignores row insertion order, returns only keyed commitment, and binds contract',async()=>{
 const a=fixture(),b=fixture();a.db.exec("INSERT INTO entries VALUES (2,'value-two'),(1,'sensitive-value')");b.db.exec("INSERT INTO entries VALUES (1,'sensitive-value'),(2,'value-two')");
 const first=await a.observe(),second=await b.observe();assert.deepEqual(first,second);assert.equal(first.rows,2);assert.match(first.tag,/^hmac-sha256:v1:[0-9a-f]{64}$/);assert.equal(JSON.stringify(first).includes('sensitive-value'),false);
 b.spec.contract='test.schema.v2';assert.notEqual((await b.observe()).tag,first.tag);
 assert.notEqual((await observeSourceManifest(a.storage,a.spec,Buffer.alloc(32,24).toString('base64'))).tag,first.tag);
});
test('changed content and control row fail closed or change the commitment',async()=>{
 const f=fixture();f.db.exec("INSERT INTO entries VALUES (1,'a')");const a=await f.observe();f.db.exec("UPDATE entries SET payload='b' WHERE id=1");assert.notEqual((await f.observe()).tag,a.tag);
 f.spec.tables[0].validateRow=row=>row.id===1&&row.payload==='a';await assert.rejects(f.observe(),/manifest unavailable/);
});
test('unknown tables, indexes, triggers, schema and omitted columns are rejected',async()=>{
 for(const mutation of ["CREATE TABLE unknown (x INTEGER)","CREATE INDEX extra ON entries(payload)","CREATE TRIGGER extra AFTER INSERT ON entries BEGIN SELECT 1; END",'ALTER TABLE entries ADD COLUMN added TEXT']){const f=fixture();f.db.exec(mutation);await assert.rejects(f.observe(),/manifest unavailable/);}
 const f=fixture();f.spec.tables[0].columns=['id'];await assert.rejects(f.observe(),/manifest unavailable/);
 const sequence=fixture();sequence.db.exec('CREATE TABLE auto_increment (id INTEGER PRIMARY KEY AUTOINCREMENT)');sequence.db.exec('DROP TABLE auto_increment');await assert.rejects(sequence.observe(),/manifest unavailable/);
 const runtime=fixture();runtime.db.exec('CREATE TABLE _cf_METADATA (value TEXT)');await assert.rejects(runtime.observe(),/manifest unavailable/);
});
test('unknown KV and alarm state reject the observation',async()=>{
 const f=fixture();f.setKV(new Map([['hidden',true]]));await assert.rejects(f.observe(),/manifest unavailable/);f.setKV(new Map());f.setAlarm(123);await assert.rejects(f.observe(),/manifest unavailable/);
});
test('mutation across an await is detected while state remains changed',async()=>{
 const f=fixture();f.db.exec("INSERT INTO entries VALUES (1,'a')");let n=0;f.setHook(()=>{if(++n===2)f.db.exec("UPDATE entries SET payload='b' WHERE id=1")});await assert.rejects(f.observe(),/manifest unavailable/);
});
test('bounded data, contract and key validation reject overflows and malformed inputs',async()=>{
 const f=fixture();f.db.prepare('INSERT INTO entries VALUES (?,?)').run(1,'x'.repeat(262145));await assert.rejects(f.observe(),/manifest unavailable/);
 const many=fixture();const insert=many.db.prepare('INSERT INTO entries VALUES (?,?)');for(let i=1;i<=4097;i++)insert.run(i,'x');await assert.rejects(many.observe(),/manifest unavailable/);
 const bad=fixture();bad.spec.contract='not a contract';await assert.rejects(bad.observe(),/manifest unavailable/);bad.spec.contract='ok';await assert.rejects(observeSourceManifest(bad.storage,bad.spec,'bad'),/manifest unavailable/);
});
test('SQLite numeric storage class and binary contents are part of the commitment',async()=>{
 const f=fixture();f.db.exec('CREATE TABLE valueset (value)');const ddl=f.db.prepare("SELECT sql FROM sqlite_schema WHERE name='valueset'").get().sql;f.spec.objects.push({type:'table',name:'valueset',tbl_name:'valueset',sql:ddl});f.spec.tables.push({name:'valueset',columns:['value'],validateRow:()=>true});
 f.db.exec('INSERT INTO valueset VALUES (1)');const integer=await f.observe();f.db.exec('UPDATE valueset SET value=1.0');const real=await f.observe();assert.notEqual(integer.tag,real.tag);
 f.db.exec("UPDATE valueset SET value=CAST('-0.0' AS REAL)");const negativeZero=await f.observe();f.db.exec("UPDATE valueset SET value=CAST('0.0' AS REAL)");assert.notEqual((await f.observe()).tag,negativeZero.tag);
 f.db.exec("UPDATE valueset SET value=x'0001ff'");const blob=await f.observe();assert.notEqual(real.tag,blob.tag);f.db.exec("UPDATE valueset SET value=x'0001fe'");assert.notEqual((await f.observe()).tag,blob.tag);
});
test('oversized unexpected SQLite DDL is rejected during schema preflight',async()=>{
 const f=fixture();f.db.exec(`CREATE TABLE oversized (payload TEXT CHECK (length('${'x'.repeat(262145)}') > 0))`);await assert.rejects(f.observe(),/manifest unavailable/);
});
test('invalid UTF-8 SQLite TEXT fails closed instead of collapsing distinct bytes',async()=>{
 const f=fixture();f.db.exec("INSERT INTO entries VALUES (1,CAST(x'80' AS TEXT))");await assert.rejects(f.observe(),/manifest unavailable/);
 f.db.exec("UPDATE entries SET payload=CAST(x'81' AS TEXT)");await assert.rejects(f.observe(),/manifest unavailable/);
});
