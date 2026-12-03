import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';

// Test-only stubs let us mutate a single invocation's env across an await.
// The real Workers composition separately verifies actual RPC bindings.
test('v19 inventory rejects a feature, identity or closure binding change during observation',async()=>{
 const data=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
 const runtime=data('export class WorkerEntrypoint {constructor(ctx,env){this.ctx=ctx;this.env=env}} export class DurableObject {constructor(ctx,env){this.ctx=ctx;this.env=env}}');
 const core=data("export class LegacyOperationsInventory {} export class V2OperationsControl {async historicalDrainedAdmissionInventory(){return {controlId:'control',targetNamespace:'sha256:'+'b'.repeat(64),epoch:3}}}");
 const original=await readFile(new URL('../services/v2-control/src/index.ts',import.meta.url),'utf8');
 const js=ts.transpileModule(original,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText.replace("'cloudflare:workers'",JSON.stringify(runtime)).replace("'../../shared/v2-operations-control'",JSON.stringify(core));
 const {ControlState,V2DrainedSourceAdmissionInventory}=await import(data(js));
 const objectId='1'.repeat(64),namespace='sha256:'+'b'.repeat(64),root='sha256:'+'c'.repeat(64),request={pauseSequence:3,pauseHead:'hmac-sha256:v2:'+'d'.repeat(64),objectId,candidate:{authorityId:'authority',sourceRoot:root,pauseEvidence:'hmac-sha256:v2:'+'d'.repeat(64),priorTarget:{controlId:'control',targetNamespace:namespace,vaultObjectId:'2'.repeat(64),generation:2,controlEpoch:2}}};
 const ok={format:'cygnus.generation-source.drained-pause-closure.v1',retained:true,sourceCurrentVerified:false,quiescenceVerified:false,activationAuthorized:false};
 for(const mutate of ['flag','identity','key','closure','control']){
  const env={DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED:'true',DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED:'true',CONTROL_ID:'control',TARGET_NAMESPACE:namespace,GENERATION_AUTHORITY_ID:'authority',GENERATION_SOURCE_ROOT:root,GENERATION:'2',VAULT_STOP_OBJECT_ID:'2'.repeat(64),DRAINED_STAGE_KEY_ID:'key',CONTROL_ARCHIVE:{}};
  env.DRAINED_SOURCE_ADMISSION_CLOSURE={async observe(){if(mutate==='flag')env.DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED='false';if(mutate==='identity')env.GENERATION='3';if(mutate==='key')env.DRAINED_STAGE_KEY_ID='other';if(mutate==='closure')env.DRAINED_SOURCE_ADMISSION_CLOSURE={observe:async()=>ok};if(mutate==='control')env.CONTROL={};return ok;}};
  const raw=new ControlState({storage:{},id:{toString:()=>objectId}},env);
  await assert.rejects(raw.historicalDrainedAdmissionInventory(request),/configuration changed/);
 }
 for(const mutate of ['flag','identity','key','closure','control']){
  const env={DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED:'true',CONTROL_ID:'control',TARGET_NAMESPACE:namespace,GENERATION_AUTHORITY_ID:'authority',GENERATION_SOURCE_ROOT:root,GENERATION:'2',VAULT_STOP_OBJECT_ID:'2'.repeat(64),DRAINED_STAGE_KEY_ID:'key',CONTROL_ARCHIVE:{},DRAINED_SOURCE_ADMISSION_CLOSURE:{observe:async()=>ok}};
  env.CONTROL={getByName(){return {id:{toString:()=>objectId},async historicalDrainedAdmissionInventory(){if(mutate==='flag')env.DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED='false';if(mutate==='identity')env.GENERATION='3';if(mutate==='key')env.DRAINED_STAGE_KEY_ID='other';if(mutate==='closure')env.DRAINED_SOURCE_ADMISSION_CLOSURE={observe:async()=>ok};if(mutate==='control')env.CONTROL={};return {objectId,controlId:'control',targetNamespace:namespace,epoch:3};}}}};
  const facade=new V2DrainedSourceAdmissionInventory({},env);
  await assert.rejects(facade.observe(request),/configuration changed/);
 }
});
