import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import {lease,retirementId,observation} from './fixtures/retired-ledger-stage-data.mjs';

const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
const load=async path=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),opts).outputText;
const ledger=(await load('../services/ledger-v2/src/ledger.ts')).replace("'./reconcile-source'","'./reconcile.js'").replace("'../../shared/v2-migration-target'","'./target.js'");
const reconcile=(await load('../services/ledger-v2/src/reconcile-source.ts')).replace("'../../shared/migration-inventory-schema'","'./schema.js'");
const target=await load('../services/shared/v2-migration-target.ts'),schema=await load('../services/shared/migration-inventory-schema.ts');
const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64');
const script=`import {DurableObject} from 'cloudflare:workers';import {V2Ledger} from './ledger.js';
const expected=JSON.parse(${JSON.stringify(JSON.stringify(lease))});
const admission={id:'vault',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'e'.repeat(64)};
export class Fixture extends DurableObject{
 constructor(ctx,env){super(ctx,env);this.inject=false;const ns='sha256:'+ctx.id.toString();this.ns=ns;
  const archive={get:k=>env.ARCHIVE.get(k),head:k=>env.ARCHIVE.head(k),list:x=>env.ARCHIVE.list(x),put:async(k,v,o)=>{const r=await env.ARCHIVE.put(k,v,o);if(this.inject){this.inject=false;throw Error('lost acknowledgement')}return r}};
  const gate={async assertEpoch(){},async assertReconcile(){}},history={async assertBootstrapReady(){},async current(){throw Error('unused')},async bootstrap(){throw Error('unused')},async bootstrapReconcile(){throw Error('unused')},async record(){throw Error('unused')},async recordReconcile(){throw Error('unused')}};
  const source=JSON.parse(env.OBSERVATION),retired={sourceNamespace:source.sourceNamespace,controlNamespace:source.controlNamespace,async actualTargetIdentity(){return ns},async read(input,target){if(target!==ns||JSON.stringify(input.lease)!==JSON.stringify(expected))throw Error('lease');return JSON.parse(env.OBSERVATION)},async assertBound(input,observation,target){if(target!==ns||JSON.stringify(input.lease)!==JSON.stringify(expected)||JSON.stringify(observation)!==env.OBSERVATION)throw Error('binding');return {matched:true,targetNamespace:target,sourceNamespace:source.sourceNamespace,controlNamespace:source.controlNamespace,retirementId:source.retirementId,captureCommitment:source.captureCommitment,currentSourceVerified:false,quiescenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false}}};
  this.ledger=new V2Ledger(ctx.storage,gate,history,archive,ns,env.STATE_KEY,env.PRIVATE_KEY,undefined,retired);
 }
 async run(action,input){if(action==='inject'){this.inject=true;return this.ledger.commitRetired(input)}if(action==='prepare')return this.ledger.prepareRetired(input);if(action==='stage')return this.ledger.commitRetired(input);if(action==='verify')return this.ledger.verifyRetiredStage(input);if(action==='recoverInspect')return this.ledger.inspectRetiredStage(input);if(action==='bootstrap')return this.ledger.bootstrapEmpty(admission);if(action==='rollback'){this.ctx.storage.sql.exec('DELETE FROM ledger_publications;DELETE FROM ledger_attempts;DELETE FROM ledger_migration_intent');return true}if(action==='inspect'){const sql=this.ctx.storage.sql;return {marker:sql.exec('SELECT phase FROM ledger_migration_intent').toArray()[0]?.phase??null,head:sql.exec('SELECT COUNT(*) n FROM ledger_head').one().n,pubs:sql.exec('SELECT COUNT(*) n FROM ledger_publications').one().n,attempts:sql.exec('SELECT COUNT(*) n FROM ledger_attempts').one().n,retained:!!await this.env.ARCHIVE.head('v2-ledger-retired-staging/'+this.ns+'/stage.json')}}throw Error('unknown')}
}
export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,result:(await env.FIXTURE.getByName('test').run(x.action,x.input))??null})}catch(e){return Response.json({ok:false,error:String(e)})}}};`;

test('Workerd preserves retired native Ledger rows across lost acknowledgements and stops after rollback',async()=>{
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'fixture',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'worker.js',contents:script},{type:'ESModule',path:'ledger.js',contents:ledger},{type:'ESModule',path:'reconcile.js',contents:reconcile},{type:'ESModule',path:'target.js',contents:target},{type:'ESModule',path:'schema.js',contents:schema}],durableObjects:{FIXTURE:{className:'Fixture',useSQLite:true}},r2Buckets:{ARCHIVE:'retired-ledger'},bindings:{STATE_KEY:Buffer.alloc(32,9).toString('base64'),PRIVATE_KEY:privateKey,OBSERVATION:JSON.stringify(observation())}}]}));
 try{
  const w=await mf.getWorker('fixture'),input={lease,retirementId};
  const call=async(action,value=input)=>(await w.fetch('http://local/',{method:'POST',body:JSON.stringify({action,input:value})})).json();
  assert.equal((await call('prepare',{...input,lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)}})).ok,false);
  assert.equal((await call('recoverInspect')).result.phase,'empty');
  assert.equal((await call('prepare')).result.prepared,true);assert.equal((await call('recoverInspect')).result.phase,'pending');
  const lost=await call('inject');assert.equal(lost.ok,false);assert.match(lost.error,/outcome unknown/);
  assert.deepEqual((await call('inspect')).result,{marker:'retired_pending',head:0,pubs:1,attempts:1,retained:true});assert.equal((await call('verify')).ok,false);assert.equal((await call('recoverInspect')).result.phase,'pending_with_stage');
  await mf.unsafeEvictDurableObject('fixture','Fixture',{name:'test'});
  const resumed=await call('stage');assert.equal(resumed.ok,true);assert.equal(resumed.result.staged,true);assert.equal(resumed.result.activationAuthorized,false);
  assert.deepEqual((await call('inspect')).result,{marker:'retired_staged',head:0,pubs:1,attempts:1,retained:true});assert.equal((await call('verify')).result.matched,true);assert.equal((await call('recoverInspect')).result.phase,'staged');
  assert.equal((await call('bootstrap')).ok,false);
  assert.equal((await call('rollback')).ok,true);
  assert.equal((await call('prepare')).ok,false);assert.equal((await call('bootstrap')).ok,false);assert.equal((await call('recoverInspect')).result.phase,'local_missing');
  assert.deepEqual((await call('inspect')).result,{marker:null,head:0,pubs:0,attempts:0,retained:true});
 }finally{await mf.dispose()}
});
