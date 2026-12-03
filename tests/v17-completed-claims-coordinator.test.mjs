import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

// This composes the actual control and generation authority Workers. The
// activation verifier, stop services and running transition are synthetic.
for(const mode of ['strict','legacy-wins']) test(`v17 coordinator refuses unresolved claims and v3 downgrade: ${mode}`,async()=>{
 const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),opts).outputText;
 const control=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'"),core=await load('../services/shared/v2-operations-control.ts');
 const auth=(await load('../services/v2-generation-authority/src/index.ts')).replace("'./journal'","'./journal.js'"),journal=await load('../services/v2-generation-authority/src/journal.ts');
 const pair=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),[scheduler,trigger,vault,stage,bridge,seal,nextStage,nextBridge,nextVault]=await Promise.all(Array.from({length:9},pair));
 const b64=async(k,format)=>Buffer.from(await crypto.subtle.exportKey(format,format==='spki'?k.publicKey:k.privateKey)).toString('base64'),publicKey=async k=>b64(k,'spki'),privateKey=async k=>b64(k,'pkcs8'),sign=async(k,fields)=>'ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
 const ns='sha256:'+'b'.repeat(64),root='sha256:'+'c'.repeat(64),vaultId='1'.repeat(64),schedulerId='2'.repeat(64),historyKey=Buffer.alloc(32,11).toString('base64'),admissionKey=Buffer.alloc(32,12).toString('base64');
 const history=`import {WorkerEntrypoint} from 'cloudflare:workers';export class History extends WorkerEntrypoint{current(){return {revision:1,digest:'hmac-sha256:v2:${'e'.repeat(64)}',anchorId:'anchor',restoreAuthorized:false}}}export default {fetch(){return new Response(null,{status:404})}}`;
 const stops=`import {WorkerEntrypoint} from 'cloudflare:workers';async function sign(env,fields){const key=await crypto.subtle.importKey('pkcs8',Uint8Array.from(atob(env.KEY),x=>x.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);return 'ecdsa-p256-sha256:'+Array.from(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,new TextEncoder().encode(JSON.stringify(fields)))),v=>v.toString(16).padStart(2,'0')).join('')}export class Trigger extends WorkerEntrypoint{async stop({epoch}){const fields=['cygnus.v2-scheduler.local-stop.v2-triggers','control','${ns}','${schedulerId}',epoch];return {controlId:'control',targetNamespace:'${ns}',schedulerObjectId:'${schedulerId}',epoch,signature:await sign(this.env,fields)}}}export class Vault extends WorkerEntrypoint{async stop({epoch}){const fields=['cygnus.v2-vault.local-stop.v1','control','${ns}','${vaultId}',epoch];return {controlId:'control',targetNamespace:'${ns}',vaultObjectId:'${vaultId}',epoch,signature:await sign(this.env,fields)}}}export default {fetch(){return new Response(null,{status:404})}}`;
 const verifier=`import {WorkerEntrypoint} from 'cloudflare:workers';export class V extends WorkerEntrypoint{assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}}export default {fetch(){return new Response(null,{status:404})}}`;
 const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({value:(await env[x.binding][x.method](x.input))??null})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
 const spec={unsafeInspectDurableObjects:true,workers:[
  {name:'history',modules:true,script:history,compatibilityDate:'2026-11-30'},
  {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:core}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{CONTROL_ID:'control',TARGET_NAMESPACE:ns,HISTORY_KEY:historyKey,ADMISSION_KEY:admissionKey,SOURCE_ADMISSION_INVENTORY_ENABLED:'true',RUNNING_FINISH_UPGRADE_ENABLED:'true',SCHEDULER_STOP_UPGRADE_ENABLED:'true',SCHEDULER_STOP_PUBLIC_KEY:await publicKey(scheduler),SCHEDULER_STOP_OBJECT_ID:schedulerId,GENERATION_SEAL_UPGRADE_ENABLED:'true',GENERATION_SEAL_PUBLIC_KEY:await publicKey(seal),GENERATION_AUTHORITY_ID:'authority',GENERATION_SOURCE_ROOT:root,GENERATION:'1',VAULT_STOP_UPGRADE_ENABLED:'true',VAULT_STOP_PUBLIC_KEY:await publicKey(vault),VAULT_STOP_OBJECT_ID:vaultId,VAULT_RUNNING_FINISH_UPGRADE_ENABLED:'true',GUARDED_SEAL_UPGRADE_ENABLED:'true',SCHEDULER_TRIGGER_STOP_UPGRADE_ENABLED:'true',SCHEDULER_TRIGGER_STOP_PUBLIC_KEY:await publicKey(trigger),COMPLETED_CLAIMS_SEAL_UPGRADE_ENABLED:'true'},serviceBindings:{HISTORY:{name:'history',entrypoint:'History'},SCHEDULER_TRIGGER_FENCE:{name:'trigger',entrypoint:'Trigger'},VAULT_LOCAL_FENCE:{name:'vault',entrypoint:'Vault'},GENERATION_SEAL:{name:'authority',entrypoint:'GenerationSeal'}}},
  {name:'trigger',modules:true,script:stops,compatibilityDate:'2026-11-30',bindings:{KEY:await privateKey(trigger)}},
  {name:'vault',modules:true,script:stops,compatibilityDate:'2026-11-30',bindings:{KEY:await privateKey(vault)}},
  {name:'verifier',modules:true,script:verifier,compatibilityDate:'2026-11-30'},
  {name:'authority',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:auth},{type:'ESModule',path:'journal.js',contents:journal}],r2Buckets:{GENERATION_ARCHIVE:'generation-archive'},bindings:{GENERATION_ADMIN_ENABLED:'true',GENERATION_CLAIM_ENABLED:'true',GENERATION_COMPLETION_ENABLED:'true',GENERATION_SEAL_ENABLED:'true',GENERATION_ID:'authority',GENERATION_SOURCE_ROOT:root,GENERATION_JOURNAL_KEY:Buffer.alloc(32,19).toString('base64'),GENERATION_SEAL_PRIVATE_KEY:await privateKey(seal)},serviceBindings:{GENERATION_VERIFIER:{name:'verifier',entrypoint:'V'}}},
  {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{BOOT:{name:'control',entrypoint:'V2OperationsBootstrap'},RUN:{name:'control',entrypoint:'V2SchedulerFinishUpgrade'},STOP:{name:'control',entrypoint:'V2SchedulerStopUpgrade'},GEN:{name:'control',entrypoint:'V2GenerationSealUpgrade'},VAULT:{name:'control',entrypoint:'V2VaultStopUpgrade'},VRUN:{name:'control',entrypoint:'V2VaultRunningFinishUpgrade'},GUARD:{name:'control',entrypoint:'V2GuardedSealUpgrade'},TRIGGER:{name:'control',entrypoint:'V2SchedulerTriggerStopUpgrade'},STRICT:{name:'control',entrypoint:'V2CompletedClaimsSealUpgrade'},RESTORE:{name:'control',entrypoint:'V2OperationsRestore'},ADMIN:{name:'authority',entrypoint:'GenerationAdmin'},CLAIM:{name:'authority',entrypoint:'GenerationClaim'},COMPLETE:{name:'authority',entrypoint:'GenerationCompletion'},SEAL:{name:'authority',entrypoint:'GenerationSeal'}}}
 ]};
 const mf=new Miniflare(convertV4MiniflareOptions(spec)),call=async(binding,method,input={})=>{const r=await(await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})});return {status:r.status,body:await r.json()};};
 try{
  for(const [binding,method] of [['BOOT','bootstrap'],['RUN','enable'],['STOP','enable'],['GEN','enable'],['VAULT','enable'],['VRUN','enable'],['GUARD','enable'],['TRIGGER','enable'],['STRICT','enable']]){const r=await call(binding,method);assert.equal(r.status,200,`${binding}: ${JSON.stringify(r.body)}`);}
  const cs=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'}),before=JSON.parse((await cs.exec('SELECT state FROM v2_control WHERE id=1'))[0].state),fields=['cygnus.v2-operations.control-event.v17-completed-claims-seal','control',ns,before.seq+1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet,1,before.schedulerStopProtocol,before.generationSealProtocol,before.vaultStopProtocol,1,1,before.schedulerTriggerStopKey,1]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  await(await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put(`v2-control/control/${String(before.seq+1).padStart(16,'0')}.json`,JSON.stringify([...fields,head]));await cs.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:before.seq+1,epoch:2,maintenance:false,head,lastBody:JSON.stringify([...fields,head])}));await mf.unsafeEvictDurableObject('control','ControlState',{name:'control'});
  // The raw current control must reject a correctly signed legacy v3 proof.
  const vaultProof={controlId:'control',targetNamespace:ns,vaultObjectId:vaultId,epoch:2};vaultProof.signature=await sign(vault,['cygnus.v2-vault.local-stop.v1',vaultProof.controlId,vaultProof.targetNamespace,vaultProof.vaultObjectId,vaultProof.epoch]);
  const schedulerProof={controlId:'control',targetNamespace:ns,schedulerObjectId:schedulerId,epoch:2};schedulerProof.signature=await sign(trigger,['cygnus.v2-scheduler.local-stop.v2-triggers',schedulerProof.controlId,schedulerProof.targetNamespace,schedulerProof.schedulerObjectId,schedulerProof.epoch]);
  const vaultStopKeyId='sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',vault.publicKey))).toString('hex'),legacySeal={authorityId:'authority',sourceRoot:root,controlId:'control',targetNamespace:ns,controlEpoch:2,generation:1,sealSequence:1,sealHead:'hmac-sha256:v2:'+'f'.repeat(64),vaultObjectId:vaultId,vaultStopKeyId};legacySeal.signature=await sign(seal,['cygnus.generation.seal-proof.v3-vault-stop',legacySeal.authorityId,legacySeal.sourceRoot,legacySeal.controlId,legacySeal.targetNamespace,legacySeal.controlEpoch,legacySeal.generation,legacySeal.sealSequence,legacySeal.sealHead,legacySeal.vaultObjectId,legacySeal.vaultStopKeyId]);
  const controlStub=(await mf.getDurableObjectNamespace('CONTROL','control')).getByName('control');await assert.rejects(controlStub.pauseAfterVaultAndGuardedGeneration(vaultProof,schedulerProof,legacySeal),/unavailable/);
  const target={generation:1,bridgeObjectId:'3'.repeat(64),vaultObjectId:vaultId,vaultId:'a'.repeat(26),stagePublicKey:await publicKey(stage),bridgeReceiptPublicKey:await publicKey(bridge),vaultStopPublicKey:await publicKey(vault),controlId:'control',targetNamespace:ns,controlEpoch:2};assert.equal((await call('ADMIN','activate',{target,evidence:'hmac-sha256:v2:'+'f'.repeat(64),pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]})).status,200);
  const p={authorityId:'authority',generation:1,bridgeObjectId:target.bridgeObjectId,vaultObjectId:vaultId,vaultId:target.vaultId,operationId:'operation',path:'synthetic/path',version:1,commitment:'hmac-sha256:v2:'+'d'.repeat(64),admission:{id:'admission',kind:'vault-v2-mutation',epoch:2}},stageFields=['cygnus.generation.stage-proof.v1',p.authorityId,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.operationId,p.path,p.version,p.commitment,p.admission.id,p.admission.kind,p.admission.epoch];p.signature=await sign(stage,stageFields);assert.equal((await call('CLAIM','claim',p)).status,200);
  assert.equal((await call('RESTORE','pause')).status,409);assert.equal((await call('ADMIN','status')).body.value.sealed,false);
  if(mode==='legacy-wins'){
   const legacy=await call('SEAL','sealGuarded',{controlId:'control',targetNamespace:ns,controlEpoch:2,vaultStop:vaultProof});assert.equal(legacy.status,200);assert.equal((await call('RESTORE','pause')).status,409);assert.equal((await call('ADMIN','status')).body.value.sealed,true);
   // Manufacture a v17 pause signed over the actual permissive v3 seal. Even a
   // valid v4-domain signature must not turn that retained event strict.
   const running=JSON.parse((await cs.exec('SELECT state FROM v2_control WHERE id=1'))[0].state),v4={...legacy.body.value},summary=JSON.parse(running.lastBody)[7];summary[0]++;summary[1]=true;
   v4.signature=await sign(seal,['cygnus.generation.seal-proof.v4-completed-claims',v4.authorityId,v4.sourceRoot,v4.controlId,v4.targetNamespace,v4.controlEpoch,v4.generation,v4.sealSequence,v4.sealHead,v4.vaultObjectId,v4.vaultStopKeyId]);
   const action={kind:'pause',running:true,admissionEpoch:2,sealSequence:v4.sealSequence,sealHead:v4.sealHead,vaultStopProof:vaultProof,guardedSealProof:v4,schedulerStopProof:schedulerProof},event=['cygnus.v2-operations.control-event.v17-completed-claims-seal','control',ns,running.seq+1,running.head,'pause',action,summary];
   event.push('hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(event)))).toString('hex'));await(await mf.getR2Bucket('CONTROL_ARCHIVE','control')).put(`v2-control/control/${String(running.seq+1).padStart(16,'0')}.json`,JSON.stringify(event));
   await checkClosure({mf,load,target,event,root,ns,historyKey,schedulerId,trigger,nextStage,nextBridge,nextVault,expectStrict:false});return;
  }
  const itemId='synthetic-item',signature=await sign(bridge,['cygnus.generation.stage-observation.v1',...stageFields.slice(1),p.signature,itemId]);assert.equal((await call('COMPLETE','complete',{proof:p,itemId,signature})).status,200);
  const result=await call('RESTORE','pause');assert.equal(result.status,200,JSON.stringify(result.body));assert.equal(result.body.value.maintenance,true);assert.equal((await call('ADMIN','status')).body.value.sealed,true);
  const after=JSON.parse((await cs.exec('SELECT state FROM v2_control WHERE id=1'))[0].state);assert.equal(after.completedClaimsSealProtocol,1);assert.equal(JSON.parse(after.lastBody)[0],'cygnus.v2-operations.control-event.v17-completed-claims-seal');
  await checkClosure({mf,load,target,event:JSON.parse(after.lastBody),root,ns,historyKey,schedulerId,trigger,nextStage,nextBridge,nextVault,expectStrict:true});
  // Exercise the real private source inventory against the v17 pause. The
  // running transition and stop services above are synthetic, not a PITR drill.
  const inventory=await controlStub.historicalAdmissionInventory({pauseSequence:after.seq,pauseHead:after.head});
  assert.equal(inventory.historical,true);assert.equal(inventory.currentSourceVerified,false);assert.equal(inventory.quiescenceVerified,false);assert.equal(inventory.activationAuthorized,false);
  const archive=await mf.getR2Bucket('CONTROL_ARCHIVE','control'),slot=`v2-control/control/${String(after.seq).padStart(16,'0')}.json`,original=after.lastBody;
  const actualSeal=JSON.parse(original)[6].guardedSealProof,oldDomainSignature=await sign(seal,['cygnus.generation.seal-proof.v3-vault-stop',actualSeal.authorityId,actualSeal.sourceRoot,actualSeal.controlId,actualSeal.targetNamespace,actualSeal.controlEpoch,actualSeal.generation,actualSeal.sealSequence,actualSeal.sealHead,actualSeal.vaultObjectId,actualSeal.vaultStopKeyId]);
  for(const change of [
   a=>{a.schedulerStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);},
   a=>{a.vaultStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);},
   a=>{a.guardedSealProof.signature=oldDomainSignature;},
   a=>{a.guardedSealProof.sealSequence++;},
   a=>{a.guardedSealProof.vaultObjectId='0'.repeat(64);},
   a=>{a.guardedSealProof.extra='unexpected';}
  ]){
   const event=JSON.parse(original);change(event[6]);event[8]='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(event.slice(0,8))))).toString('hex');
   const mutated=JSON.stringify(event);await archive.put(slot,mutated);await cs.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...after,head:event[8],lastBody:mutated}));
   await assert.rejects(controlStub.historicalAdmissionInventory({pauseSequence:after.seq,pauseHead:event[8]}),/historical/);
  }
  await archive.put(slot,original);await cs.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(after));
  const restoredInventory=await controlStub.historicalAdmissionInventory({pauseSequence:after.seq,pauseHead:after.head});assert.equal(restoredInventory.pauseHead,inventory.pauseHead);assert.equal(restoredInventory.admissionSet,inventory.admissionSet);assert.equal(restoredInventory.activationAuthorized,false);
  assert.equal((await call('CLAIM','claim',p)).status,409);assert.equal((await call('RESTORE','acquireRestore',{id:'restore',expectedRevision:1,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).status,409);
 }finally{await mf.dispose();}
});

// Uses real retained control and generation R2 journals from the Worker graph;
// the prior running state, stop services and activation verifier are synthetic.
async function checkClosure({mf,load,target,event,root,ns,historyKey,schedulerId,trigger,nextStage,nextBridge,nextVault,expectStrict}){
 const generation=await load('../services/v2-generation-authority/src/journal.ts'),url='data:text/javascript;base64,'+Buffer.from(generation).toString('base64');
 const source=(await load('../services/v2-generation-verified-target/src/closure.ts')).replace("'../../v2-generation-authority/src/journal'",JSON.stringify(url));
 const {RetainedPauseClosure}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
 const pub=async k=>Buffer.from(await crypto.subtle.exportKey('spki',k.publicKey)).toString('base64'),ctrl=await mf.getR2Bucket('CONTROL_ARCHIVE','control'),ga=await mf.getR2Bucket('GENERATION_ARCHIVE','authority'),seq=event[3],slot=`v2-control/control/${String(seq).padStart(16,'0')}.json`;
 const config={controlId:'control',targetNamespace:ns,pauseSequence:seq,pauseHead:event[8],controlKey:historyKey,fenceKey:Buffer.alloc(32,82).toString('base64'),generationKey:Buffer.alloc(32,19).toString('base64'),authorityId:'authority',sourceRoot:root,schedulerTriggerPublicKey:await pub(trigger),schedulerObjectId:schedulerId,requireCompletedClaimsSeal:true};
 const next={generation:2,bridgeObjectId:'4'.repeat(64),vaultObjectId:'5'.repeat(64),vaultId:'b'.repeat(26),stagePublicKey:await pub(nextStage),bridgeReceiptPublicKey:await pub(nextBridge),vaultStopPublicKey:await pub(nextVault),controlId:'successor',targetNamespace:'sha256:'+'d'.repeat(64),controlEpoch:1};
 const candidate={authorityId:'authority',sourceRoot:root,priorHead:event[6].sealHead,priorSequence:event[6].sealSequence,priorTarget:target,target:next,evidence:'hmac-sha256:v2:'+'a'.repeat(64),pauseEvidence:event[8],quarantinedOperationIds:[],quarantinedPaths:[]},closure=()=>new RetainedPauseClosure(ctrl,ga,config);
 if(!expectStrict){await assert.rejects(closure().close(candidate),/unavailable/);assert.equal(await ctrl.get(`v2-control/control/${String(seq+1).padStart(16,'0')}.json`),null);return;}
 // Both v4 proof signature and trigger proof remain independently mandatory,
 // even if the pause event is reauthenticated by its history-key holder.
 const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 for(const edit of [x=>x[6].guardedSealProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128),x=>x[6].schedulerStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128),x=>x[7][x[7].length-1]=0]){
  const changed=structuredClone(event);edit(changed);changed[8]='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(changed.slice(0,8))))).toString('hex');await ctrl.put(slot,JSON.stringify(changed));
  await assert.rejects(new RetainedPauseClosure(ctrl,ga,{...config,pauseHead:changed[8]}).close({...candidate,pauseEvidence:changed[8]}),/unavailable/);
 }
 await ctrl.put(slot,JSON.stringify(event));
 await assert.rejects(new RetainedPauseClosure(ctrl,ga,{...config,requireCompletedClaimsSeal:false}).close(candidate),/unavailable/);
 await assert.rejects(new RetainedPauseClosure(ctrl,ga,{...config,schedulerObjectId:'0'.repeat(64)}).close(candidate),/unavailable/);
 assert.deepEqual(await closure().close(candidate),{closed:true,sourceCurrentVerified:false,quiescenceVerified:false,activationAuthorized:false});
 assert.deepEqual(await closure().observe(candidate),{retained:true,sourceCurrentVerified:false,quiescenceVerified:false,activationAuthorized:false});
 await assert.rejects(closure().assertTarget(candidate),/unavailable/);
}
