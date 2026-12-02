import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {readStagedMetadata} from '../services/adapter/container/item-metadata.mjs';
const source=await readFile(new URL('../services/adapter/src/stage-fence.ts',import.meta.url),'utf8');
const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {StageFence}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const admission={id:'vault-1',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)};
const input={admission,operationId:'job-1',path:'example/path',version:1,data:{password:'never-log-this-secret'}};
function fixture(){
 const db=new DatabaseSync(':memory:'),objects=new Map();let allowed=true,scopeAllowed=true,calls=0,item;
 const storage={sql:{exec(q,...p){const s=db.prepare(q),rows=s.columns().length?s.all(...p):(s.run(...p),[]);return {toArray:()=>rows,one:()=>{if(rows.length!==1)throw Error("not one");return rows[0];}};}},transactionSync(fn){db.exec('BEGIN');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}}};
 const archive={async get(key){const body=objects.get(key);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body};},async put(key,body){if(objects.has(key))return null;objects.set(key,body);return {};}};
 const gate={async assertEpoch(a){if(!allowed || JSON.stringify(a)!==JSON.stringify(admission))throw Error('fenced');},async assertStage(scope){if(!allowed || !scopeAllowed || scope.path!==input.path || scope.operationId!==input.operationId || scope.version!==input.version)throw Error('reservation fenced');}};
 const provider={async stage(value){calls++;item=structuredClone(value);return {itemId:'immutable-item-id'};},async readStaged(){return structuredClone(item);}};
 const make=()=>new StageFence(storage,archive,gate,provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 return {db,storage,archive,objects,provider,make,gate,invalidateScope(){scopeAllowed=false;},pause(){allowed=false;},resume(){allowed=true;},get calls(){return calls;},setItem(value){item=value;}};
}
test('one-use stage verifies item metadata and acknowledges exactly without persisting plaintext',async()=>{
 const f=fixture();let bridge=f.make();assert.deepEqual(await bridge.stage(input),{itemId:'immutable-item-id'});
 bridge=f.make();assert.deepEqual(await bridge.stage(input),{itemId:'immutable-item-id'});assert.equal(f.calls,1);
 const serialized=JSON.stringify([...f.objects.values()])+JSON.stringify(f.storage.sql.exec('SELECT * FROM v2_bridge_stage_intents').toArray());
 for(const value of ['never-log-this-secret','example/path',admission.capability])assert.equal(serialized.includes(value),false);
 f.setItem({...input,data:{password:'changed'}});await assert.rejects(bridge.stage(input),/reconciliation/);assert.equal(f.calls,1);
});
test('uncertain create is never repeated, even after rollback, pause or restart',async()=>{
 const f=fixture(),stage=f.provider.stage;let bridge=f.make();
 f.provider.stage=async value=>{await stage(value);throw Error('sensitive provider response');};
 await assert.rejects(bridge.stage(input),/reconciliation/);assert.equal(f.calls,1);
 bridge=f.make();await assert.rejects(bridge.stage(input),/reconciliation/);assert.equal(f.calls,1);
 f.db.exec('DELETE FROM v2_bridge_stage_intents');bridge=f.make();await assert.rejects(bridge.stage(input),/reconciliation/);assert.equal(f.calls,1);
 f.pause();await assert.rejects(bridge.stage(input),/reconciliation/);assert.equal(f.calls,1);
});
test('lost independent intent acknowledgement never dispatches create',async()=>{
 const f=fixture(),put=f.archive.put;f.archive.put=async(...args)=>{await put(...args);throw Error('lost ack');};
 await assert.rejects(f.make().stage(input),/reconciliation/);assert.equal(f.calls,0);
 await assert.rejects(f.make().stage(input),/reconciliation/);assert.equal(f.calls,0);
});
test('metadata mismatch and lost receipt acknowledgement cannot authorize retry',async()=>{
 for(const mode of ['metadata','receipt']){
  const f=fixture();if(mode==='metadata'){const read=f.provider.readStaged;f.provider.readStaged=async x=>({...await read(x),path:'other'});}else{const put=f.archive.put;f.archive.put=async(key,...args)=>{const result=await put(key,...args);if(key.endsWith('receipt.json'))throw Error('lost');return result;};}
  await assert.rejects(f.make().stage(input),/reconciliation/);await assert.rejects(f.make().stage(input),/reconciliation/);assert.equal(f.calls,1);
 }
});
test('delayed create remains uncertain after gate pause and blocks concurrent calls',async()=>{
 const f=fixture(),stage=f.provider.stage;let entered,release;const started=new Promise(r=>entered=r),waiting=new Promise(r=>release=r);
 f.provider.stage=async value=>{entered();await waiting;return stage(value);};const bridge=f.make(),running=bridge.stage(input);await started;
 await assert.rejects(f.make().stage(input),/reconciliation/);
 f.pause();await assert.rejects(bridge.stage(input),/reconciliation/);release();await assert.rejects(running,/reconciliation/);assert.equal(f.calls,1);
 f.resume();await assert.rejects(f.make().stage(input),/reconciliation/);assert.equal(f.calls,1);
});
test('staged metadata requires matching title, unique typed fields and concealed payload',()=>{
 const types={Text:'text',Concealed:'concealed'},good={id:'immutable-id',title:'cygnus:job-1',tags:['cygnus-managed'],fields:[{id:'operationId',fieldType:'text',value:'job-1'},{id:'path',fieldType:'text',value:'example/path'},{id:'version',fieldType:'text',value:'1'},{id:'data',fieldType:'concealed',value:'{"password":"example"}'}]};
 assert.deepEqual(readStagedMetadata(good,types,'immutable-id'),{operationId:'job-1',path:'example/path',version:1,data:{password:'example'}});
 for(const bad of [{...good,id:'wrong-id'},{...good,title:'cygnus:other'},{...good,tags:[]},{...good,fields:[...good.fields,good.fields[0]]},{...good,fields:good.fields.map(x=>x.id==='data'?{...x,fieldType:'text'}:x)},{...good,fields:good.fields.map(x=>x.id==='version'?{...x,value:'01'}:x)}])assert.throws(()=>readStagedMetadata(bad,types,'immutable-id'));
});

test('real Operations pause preserves the held admission across a delayed bridge request',async()=>{
 const controlSource=await readFile(new URL('../services/shared/v2-operations-control.ts',import.meta.url),'utf8');
 const controlJs=ts.transpileModule(controlSource,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const {V2OperationsControl: NativeControl}=await import(`data:text/javascript;base64,${Buffer.from(controlJs).toString('base64')}`);
// Synthetic fixture defaults; production requires an explicit persisted epoch.
class V2OperationsControl extends NativeControl { beginScheduler(x){return super.beginScheduler({...x,expectedEpoch:x.expectedEpoch??2});} beginVault(x){return super.beginVault({...x,expectedEpoch:x.expectedEpoch??2});} beginIssuer(x){return super.beginIssuer({...x,expectedEpoch:x.expectedEpoch??2});} }
 const c=fixture(),namespace='sha256:'+'1'.repeat(64),historyKey=Buffer.alloc(32,31).toString('base64'),admissionKey=Buffer.alloc(32,32).toString('base64');
 c.archive.head=async key=>c.objects.has(key)?{}:null;
 c.archive.list=async({prefix,limit})=>{const keys=[...c.objects.keys()].filter(key=>key.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};};
 const control=new V2OperationsControl(c.storage,c.archive,{async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}},{controlId:'bridge-control',targetNamespace:namespace,historyKey,admissionKey});
 await control.bootstrap();const before=JSON.parse(c.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
 const fields=['cygnus.v2-operations.control-event.v2','bridge-control',namespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
 const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
 const body=JSON.stringify([...fields,digest]);c.objects.set('v2-control/bridge-control/0000000000000001.json',body);
 c.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
 const active=await control.beginVault({id:'stage-1',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)});
 const f=fixture(),stage=f.provider.stage;let entered,release;const started=new Promise(r=>entered=r),waiting=new Promise(r=>release=r);
 f.provider.stage=async value=>{entered();await waiting;return stage(value);};
 const gate={assertEpoch:a=>control.assertVault(a),async assertStage(x){await control.assertVault(x.admission);if(x.operationId!=='job-1'||x.path!=='example/path'||x.version!==1)throw Error('scope');}};
 const make=()=>new StageFence(f.storage,f.archive,gate,f.provider,namespace,Buffer.alloc(32,21).toString('base64'));
 const request={...input,admission:active},bridge=make(),running=bridge.stage(request);await started;await control.pause();
 await assert.rejects(bridge.stage(request),/reconciliation/);release();await assert.rejects(running,/reconciliation/);
 assert.equal((await control.status()).outstanding,1);assert.equal(f.calls,1);
 await assert.rejects(make().stage(request),/reconciliation/);assert.equal(f.calls,1);
});

test('reservation lost during receipt write cannot acknowledge even while admission stays valid',async()=>{
 const f=fixture(),put=f.archive.put;f.archive.put=async(key,...args)=>{const result=await put(key,...args);if(key.endsWith('receipt.json'))f.invalidateScope();return result;};
 await assert.rejects(f.make().stage(input),/reconciliation/);
 assert.equal(f.calls,1);assert.equal(f.storage.sql.exec('SELECT phase FROM v2_bridge_stage_intents').toArray()[0].phase,'uncertain');
 await assert.rejects(f.make().stage(input),/reconciliation/);assert.equal(f.calls,1);
});

test('completed retry rechecks reservation after item read and never returns stale receipt',async()=>{
 const f=fixture(),bridge=f.make();await bridge.stage(input);
 const read=f.provider.readStaged;f.provider.readStaged=async(...args)=>{const item=await read(...args);f.invalidateScope();return item;};
 await assert.rejects(bridge.stage(input),/reconciliation/);assert.equal(f.calls,1);
});

test('promotion proof requires the exact acknowledged issuer item and authenticated archive',async()=>{
 const f=fixture(),issuer={id:'issuer:job-1',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)};
 const gate={async assertEpoch(a){if(JSON.stringify(a)!==JSON.stringify(issuer)&&JSON.stringify(a)!==JSON.stringify(admission))throw Error('fenced');},async assertStage(scope){if((JSON.stringify(scope.admission)!==JSON.stringify(issuer)&&JSON.stringify(scope.admission)!==JSON.stringify(admission))||scope.path!==input.path||scope.operationId!==input.operationId||scope.version!==input.version||JSON.stringify(scope.data)!==JSON.stringify(input.data))throw Error('invalid stage');}};
 const bridge=new StageFence(f.storage,f.archive,gate,f.provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 await bridge.stage({...input,admission:issuer});
 await assert.rejects(bridge.stage({...input,admission}),/reconciliation/);assert.equal(f.calls,1);
 const proof={admission,operationId:input.operationId,path:input.path,version:input.version,itemId:'immutable-item-id',data:input.data};
 await bridge.assertIssuerReceipt(proof);
 for(const bad of [{...proof,itemId:'other'},{...proof,path:'other'},{...proof,version:2},{...proof,operationId:'other'},{...proof,data:{password:'changed'}},{...proof,admission:issuer}]) await assert.rejects(bridge.assertIssuerReceipt(bad),/reconciliation/);
 const read=f.provider.readStaged;f.provider.readStaged=async item=>({...await read(item),version:2});
 await assert.rejects(bridge.assertIssuerReceipt(proof),/reconciliation/);f.provider.readStaged=read;
 const receiptKey=[...f.objects.keys()].find(key=>key.endsWith('/receipt.json'));assert.ok(receiptKey);f.objects.delete(receiptKey);
 await assert.rejects(bridge.assertIssuerReceipt(proof),/reconciliation/);assert.equal(f.calls,1);
});

test('issuer stage rejects unsupported IDs before provider dispatch',async()=>{
 const f=fixture(),bridge=f.make();
 for(const operationId of ['a'.repeat(122),undefined,null,{toString(){return 'valid';}}]) {
  const issuer={id:`issuer:${operationId}`,kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)};
  await assert.rejects(bridge.stage({...input,operationId,admission:issuer}),/reconciliation/);
 }
 assert.equal(f.calls,0);assert.equal(f.objects.size,0);
});
test('prepared stage checks exact permit immediately before bridge call and never replays',async()=>{
 const f=fixture(),issuer={id:'issuer:job-1',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)},req={...input,admission:issuer};let proofs=0,epochs=0;
 const gate={async assertEpoch(a){assert.deepEqual(a,issuer);epochs++;},async assertStage(scope){proofs++;assert.deepEqual(scope,req);},async assertFinal(){}};
 const bridge=new StageFence(f.storage,f.archive,gate,f.provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 assert.deepEqual(await bridge.stagePrepared(req),{itemId:'immutable-item-id'});assert.equal(proofs,1);assert.equal(epochs,6);assert.equal(f.calls,1);
 await assert.rejects(bridge.stagePrepared(req),/reconciliation/);assert.equal(f.calls,1);
});
test('prepared stage fences a changed permit immediately before external write',async()=>{
 const f=fixture(),issuer={id:'issuer:job-1',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)},req={...input,admission:issuer};let proofs=0;
 const gate={async assertEpoch(){},async assertStage(){proofs++;},async assertFinal(){throw Error('fenced');}};
 const bridge=new StageFence(f.storage,f.archive,gate,f.provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 await assert.rejects(bridge.stagePrepared(req),/reconciliation/);assert.equal(f.calls,0);assert.equal(f.storage.sql.exec('SELECT phase FROM v2_bridge_stage_intents').one().phase,'uncertain');
 await assert.rejects(bridge.stagePrepared(req),/reconciliation/);assert.equal(f.calls,0);
});

test('prepared stage cannot acknowledge when the gate pauses during bridge readback',async()=>{
 const f=fixture(),issuer={id:'issuer:job-1',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)},req={...input,admission:issuer};let gateOpen=true;
 const read=f.provider.readStaged;f.provider.readStaged=async(...x)=>{const value=await read(...x);gateOpen=false;return value;};
 const gate={async assertEpoch(){},async assertStage(){if(!gateOpen)throw Error('gate paused');},async assertFinal(){if(!gateOpen)throw Error('gate paused');}};
 const bridge=new StageFence(f.storage,f.archive,gate,f.provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 await assert.rejects(bridge.stagePrepared(req),/reconciliation/);assert.equal(f.calls,1);assert.equal(f.storage.sql.exec('SELECT phase FROM v2_bridge_stage_intents').one().phase,'uncertain');
 gateOpen=true;await assert.rejects(bridge.stagePrepared(req),/reconciliation/);assert.equal(f.calls,1);
});

test('Operations pause during final gate proof prevents prepared stage acknowledgement',async()=>{
 const f=fixture(),issuer={id:'issuer:job-1',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)},req={...input,admission:issuer};let active=true,entered,release;const inFinal=new Promise(r=>entered=r),waiting=new Promise(r=>release=r);
 const gate={async assertEpoch(){if(!active)throw Error('paused');},async assertStage(){},async assertFinal(){entered();await waiting;}};
 const bridge=new StageFence(f.storage,f.archive,gate,f.provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 const running=bridge.stagePrepared(req);await inFinal;active=false;release();await assert.rejects(running,/reconciliation/);assert.equal(f.calls,1);assert.equal(f.storage.sql.exec('SELECT phase FROM v2_bridge_stage_intents').one().phase,'uncertain');
});
test('paused recovery positively verifies staged bytes against immutable intent without authorizing promotion',async()=>{
 const f=fixture(),issuer={id:'issuer:job-1',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)},req={...input,admission:issuer};let reconcile=true;
 const create=f.provider.stage;f.provider.stage=async x=>{await create(x);throw Error('lost acknowledgement');};f.provider.find=async()=>({itemId:'immutable-item-id'});
 const gate={async assertEpoch(){},async assertStage(){},async assertFinal(){},async assertReconcile(a){assert.deepEqual(a,issuer);if(!reconcile)throw Error('not in maintenance');}};
 const bridge=new StageFence(f.storage,f.archive,gate,f.provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 await assert.rejects(bridge.stagePrepared(req),/reconciliation/);assert.equal(f.calls,1);
 const observation={admission:issuer,operationId:'job-1',path:'example/path',version:1},sign=async()=>({receiptDigest:'hmac-sha256:v2:'+'c'.repeat(64),itemDigest:'hmac-sha256:v2:'+'d'.repeat(64)});const result=await bridge.observeIssuerStage(observation,sign);
 assert.equal(result.itemId,'immutable-item-id');assert.match(result.commitment,/^hmac-sha256:v2:/);assert.equal(result.quiescenceProven,false);assert.equal(result.promotionAuthorized,false);assert.ok(!JSON.stringify(result).includes('never-log-this-secret'));
 f.setItem({...input,data:{password:'tampered'}});await assert.rejects(bridge.observeIssuerStage(observation,sign),/reconciliation/);
 f.setItem(input);const intent=[...f.objects.keys()].find(k=>k.endsWith('intent.json'));f.objects.delete(intent);await assert.rejects(bridge.observeIssuerStage(observation,sign),/reconciliation/);
 f.provider.find=async()=>null;await assert.rejects(bridge.observeIssuerStage(observation,sign),/reconciliation/);reconcile=false;await assert.rejects(bridge.observeIssuerStage(observation,sign),/reconciliation/);assert.equal(f.calls,1);
});
test('prepared stage evidence cannot satisfy legacy Vault promotion proof',async()=>{
 const f=fixture(),issuer={id:'issuer:job-1',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)},req={...input,admission:issuer};
 const gate={async assertEpoch(){},async assertStage(){},async assertFinal(){}};const bridge=new StageFence(f.storage,f.archive,gate,f.provider,'sha256:'+'1'.repeat(64),Buffer.alloc(32,21).toString('base64'));
 await bridge.stagePrepared(req);assert.equal(f.storage.sql.exec('SELECT phase FROM v2_bridge_stage_intents').one().phase,'observed');
 await assert.rejects(bridge.assertIssuerReceipt({admission,operationId:req.operationId,path:req.path,version:req.version,itemId:'immutable-item-id',data:req.data}),/reconciliation/);
});

test('fresh Operations and bridge namespaces can re-admit a stale Vault capability unless the provider target is isolated',async()=>{
 const source=await readFile(new URL('../services/shared/v2-operations-control.ts',import.meta.url),'utf8');
 const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
 const {V2OperationsControl}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
 const ops1=fixture(),ops2=fixture(),stage1=fixture(),stage2=fixture(),historyKey=Buffer.alloc(32,31).toString('base64');
 async function activeControl(f,controlId,namespace,admissionKey){
  f.archive.head=async key=>f.objects.has(key)?{}:null;
  f.archive.list=async({prefix,limit})=>{const keys=[...f.objects.keys()].filter(key=>key.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};};
  const c=new V2OperationsControl(f.storage,f.archive,{async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}},{controlId,targetNamespace:namespace,historyKey,admissionKey});
  await c.bootstrap();const before=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),fields=['cygnus.v2-operations.control-event.v2',controlId,namespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  f.objects.set(`v2-control/${controlId}/0000000000000001.json`,JSON.stringify([...fields,digest]));f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:JSON.stringify([...fields,digest])}));return c;
 }
 try{
  const old=await activeControl(ops1,'old-control','sha256:'+'1'.repeat(64),Buffer.alloc(32,32).toString('base64')),fresh=await activeControl(ops2,'new-control','sha256:'+'2'.repeat(64),Buffer.alloc(32,33).toString('base64')),request={id:'stale-vault',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64),expectedEpoch:2},oldAdmission=await old.beginVault(request),oldInput={...input,admission:oldAdmission};
  const gate=c=>({assertEpoch:a=>c.assertVault(a),async assertStage(scope){await c.assertVault(scope.admission);if(scope.operationId!==input.operationId||scope.path!==input.path||scope.version!==input.version)throw Error('reservation differs');}});
  const first=new StageFence(stage1.storage,stage1.archive,gate(old),stage1.provider,'sha256:'+'3'.repeat(64),Buffer.alloc(32,21).toString('base64'));
  await first.stage(oldInput);await old.pause();await assert.rejects(old.assertVault(oldAdmission));
  const freshAdmission=await fresh.beginVault(request);assert.deepEqual(freshAdmission,oldAdmission);
  // Two isolated journals and Operations identities are not enough if both
  // bridge deployments can still write to the same external provider target.
  const second=new StageFence(stage2.storage,stage2.archive,gate(fresh),stage1.provider,'sha256:'+'4'.repeat(64),Buffer.alloc(32,22).toString('base64'));
  assert.deepEqual(await second.stage(oldInput),{itemId:'immutable-item-id'});assert.equal(stage1.calls,2);
 }finally{for(const f of [ops1,ops2,stage1,stage2])f.db.close();}
});
