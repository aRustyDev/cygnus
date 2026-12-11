import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createHmac} from 'node:crypto';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';
import {migrationCopyId} from '../services/adapter/container/migration-copy.mjs';

const ns=n=>'sha256:'+n.repeat(64),tag=n=>'hmac-sha256:v2:'+n.repeat(64),key=n=>Buffer.alloc(32,n).toString('base64');
const journalKey=key(1),witnessKey=key(2),copyKey=key(3);

test('coordinator and signed witness deny dispatch and recovery after ordinary and lost anchor acknowledgements',async()=>{
 const compile=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const [authority,witness,journal,adapter]=await Promise.all([compile('../services/v2-copy-journal/src/authority.ts'),compile('../services/v2-copy-witness/src/witness.ts'),compile('../services/v2-copy-journal/src/journal.ts'),compile('../services/v2-copy-journal/src/retained-adapter.ts')]);
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
 const worker=`import {DurableObject} from 'cloudflare:workers';
import {RetainedCopyAuthority} from './authority.js';import {RetainedCopyWitness} from './witness.js';import {CopyJournal} from './journal.js';import {RetainedCopyAdapter} from './adapter.js';
export class Authority extends DurableObject {constructor(ctx,env){super(ctx,env);this.lost=false;this.scope={authorityId:'authority',authorityObjectId:ctx.id.toString(),generation:1,sealHead:'${tag('8')}',sealSequence:1,sourceObjectId:'${'9'.repeat(64)}',sourceRoot:'${ns('a')}',sourceNamespace:'${ns('b')}',targetNamespace:'${ns('c')}',targetObjectId:'${'d'.repeat(64)}'};const anchors={get:k=>env.ANCHORS.get(k),list:x=>env.ANCHORS.list(x),put:async(...x)=>{const result=await env.ANCHORS.put(...x);if(this.lost&&x[0].endsWith('0000000000000001.json'))throw Error('lost anchor acknowledgement');return result;}};this.witness=new RetainedCopyWitness(env.JOURNAL,anchors,{scope:this.scope,witnessId:'witness',journalKey:'${journalKey}',witnessKey:'${witnessKey}',operatorPublicKey:'${publicKey}'});this.authority=new RetainedCopyAuthority(ctx.storage,env.JOURNAL,this.scope,'${journalKey}',this.witness,{assertEligible:async x=>({...x,closureCommitment:'${tag('7')}',sourceEligible:true})},()=>ctx.id.toString());}initialize(x){return this.witness.initialize(x.signature)}arm(){this.lost=true}record(kind,identity,mapping){return this.authority.record(kind,identity,mapping)}current(){return this.witness.current(this.scope)}recover(x){return this.witness.assertRecovery({scope:this.scope,...x})}}
export class Coordinator extends DurableObject {constructor(ctx,env){super(ctx,env);this.creates=0;this.reads=0;const remote=env.AUTH.getByName('default'),authority=new RetainedCopyAdapter(remote,'${copyKey}','${ns('b')}','${ns('c')}');this.journal=new CopyJournal(ctx.storage,{capture:{read:async()=>({captureCommitment:'${tag('e')}',provisional:true,sourceCurrentVerified:false,ledgerVerified:false,importAuthorized:false,activationAuthorized:false,inventory:{}})},source:{assertMember:async({identity})=>({member:true,captureCommitment:identity.captureCommitment,identity})},authority,provider:{copy:async()=>{this.creates++;throw Error('provider unexpectedly called')},verify:async()=>{this.reads++;throw Error('provider unexpectedly read')}},mapping:{verify:async()=>{throw Error('mapping unexpectedly checked')}}});}copy(i){return this.journal.copy(i)}recover(x){return this.journal.recoverKnown(x.identity,x.itemId)}status(id){return this.journal.status(id)}counts(){return {creates:this.creates,reads:this.reads}}}
export default {async fetch(req,env){const x=await req.json();try{const target=x.target==='authority'?env.AUTH.getByName('default'):env.COORD.getByName('default');return Response.json({value:await target[x.method](x.input)})}catch(e){return Response.json({error:String(e)},{status:409})}}};`;
 for(const lost of [false,true]){
  const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'composed',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:worker},{type:'ESModule',path:'authority.js',contents:authority},{type:'ESModule',path:'witness.js',contents:witness},{type:'ESModule',path:'journal.js',contents:journal},{type:'ESModule',path:'adapter.js',contents:adapter}],durableObjects:{AUTH:{className:'Authority',useSQLite:true},COORD:{className:'Coordinator',useSQLite:true}},r2Buckets:{JOURNAL:'journal',ANCHORS:'anchors'}}]}));
  try{
   const namespace=await mf.getDurableObjectNamespace('AUTH','composed'),id=namespace.idFromName('default').toString();
   const scope={authorityId:'authority',authorityObjectId:id,generation:1,sealHead:tag('8'),sealSequence:1,sourceObjectId:'9'.repeat(64),sourceRoot:ns('a'),sourceNamespace:ns('b'),targetNamespace:ns('c'),targetObjectId:'d'.repeat(64)};
   const sign=x=>'hmac-sha256:v2:'+createHmac('sha256',Buffer.from(journalKey,'base64')).update(JSON.stringify(x)).digest('hex');
   const head=sign(['cygnus.copy-authority.genesis.v1',scope]),projection=sign(['cygnus.copy-authority.projection.v1',scope,[]]);
   const signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(['cygnus.copy-witness.genesis.v1','witness',scope,64,head,projection])))).toString('hex');
   const client=await mf.getWorker('composed'),call=async(target,method,input)=>{const r=await client.fetch('http://localhost/',{method:'POST',body:JSON.stringify({target,method,input})});return{status:r.status,body:await r.json()};};
   assert.equal((await call('authority','initialize',{signature})).status,200);if(lost)assert.equal((await call('authority','arm')).status,200);
   const identity={captureCommitment:tag('e'),sourceNamespace:scope.sourceNamespace,sourceVaultId:'a'.repeat(26),operationId:'source-op',path:'literal/%雪',version:1,sourceItemId:'source-item',sourceDigest:tag('d'),receiptOperationId:null,receiptDigest:null,copyOperationId:'',targetNamespace:scope.targetNamespace,targetVaultId:'b'.repeat(26)};identity.copyOperationId=migrationCopyId(identity,copyKey);
   assert.equal((await call('coordinator','copy',identity)).status,409);const status=await call('coordinator','status',identity.copyOperationId);assert.equal(status.body.value.state,lost?'claiming':'dispatching');
   assert.equal((await call('coordinator','copy',identity)).status,409);assert.equal((await call('coordinator','recover',{identity,itemId:'target-item'})).status,409);
   assert.deepEqual((await call('coordinator','counts')).body.value,{creates:0,reads:0});const current=await call('authority','current');assert.equal(current.status,200);assert.equal(current.body.value.seq,lost?1:2);assert.equal((await call('authority','recover',current.body.value)).status,409);
  }finally{await mf.dispose();}
 }
});
