// Synthetic PITR drill only. Never bind this Worker to real credentials or namespaces.
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {V2Ledger} from '../../services/ledger-v2/src/ledger';
import {observation,lease,retirementId,sourceNamespace,controlNamespace} from './retired-ledger-stage-data.mjs';
interface Env { TEST:DurableObjectNamespace<Fixture>; JOURNAL:R2Bucket; SYNTHETIC_PROOF_KEY:string }
type FixtureName='lost'|'pitr';
function validName(name:string):asserts name is FixtureName {if(!['lost','pitr'].includes(name))throw Error('synthetic fixture unavailable');}
export class Fixture extends DurableObject<Env>{
 private readonly ledger:V2Ledger;private failStage=false;
 constructor(ctx:DurableObjectState,env:Env){
  super(ctx,env);const ns='sha256:'+ctx.id.toString(),source=observation();
  const archive={get:(key:string)=>env.JOURNAL.get(key),head:(key:string)=>env.JOURNAL.head(key),list:(x:{prefix:string;limit:number})=>env.JOURNAL.list(x),put:async(key:string,value:string,options:R2PutOptions)=>{const result=await env.JOURNAL.put(key,value,options);if(this.failStage&&key.endsWith('/stage.json')){this.failStage=false;throw Error('synthetic lost acknowledgement');}return result;}};
  const gate={assertEpoch:async()=>{},assertReconcile:async()=>{}},history={assertBootstrapReady:async()=>{},current:async()=>{throw Error('unused')},bootstrap:async()=>{throw Error('unused')},bootstrapReconcile:async()=>{throw Error('unused')},record:async()=>{throw Error('unused')},recordReconcile:async()=>{throw Error('unused')}};
  const retired={sourceNamespace,controlNamespace,actualTargetIdentity:async()=>ns,read:async(input:{lease:typeof lease},target:string)=>{if(target!==ns||JSON.stringify(input.lease)!==JSON.stringify(lease))throw Error('synthetic lease differs');return structuredClone(source);},assertBound:async(input:{lease:typeof lease},value:unknown,target:string)=>{if(target!==ns||JSON.stringify(input.lease)!==JSON.stringify(lease)||JSON.stringify(value)!==JSON.stringify(source))throw Error('synthetic evidence differs');return {matched:true as const,targetNamespace:target,sourceNamespace,controlNamespace,retirementId,captureCommitment:source.captureCommitment,currentSourceVerified:false as const,quiescenceVerified:false as const,importAuthorized:false as const,restoreAuthorized:false as const,activationAuthorized:false as const};}};
  this.ledger=new V2Ledger(ctx.storage,gate,history,archive,ns,btoa('s'.repeat(32)),env.SYNTHETIC_PROOF_KEY,undefined,retired);
 }
 async bookmark(){await this.ctx.storage.put('synthetic-seed','temporary');await this.ctx.storage.delete('synthetic-seed');return this.ctx.storage.getCurrentBookmark();}
 arm(bookmark:string){return this.ctx.storage.onNextSessionRestoreBookmark(bookmark);}
 abort(){this.ctx.abort();}
 async run(mode:string){const input={lease,retirementId};try{
  if(mode==='prepare')return {ok:true,result:await this.ledger.prepareRetired(input)};
  if(mode==='commit')return {ok:true,result:await this.ledger.commitRetired(input)};
  if(mode==='lost'){this.failStage=true;return {ok:true,result:await this.ledger.commitRetired(input)};}
  if(mode==='inspect')return {ok:true,result:await this.ledger.inspectRetiredStage(input)};
  if(mode==='verify')return {ok:true,result:await this.ledger.verifyRetiredStage(input)};
  if(mode==='bootstrap')return {ok:true,result:await this.ledger.bootstrapEmpty({id:'fixture',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'e'.repeat(64)})};
  throw Error('synthetic mode unavailable');
 }catch{return {ok:false,activationAuthorized:false};}}
}
export class Drill extends WorkerEntrypoint<Env>{
 run(name:string,mode:string){validName(name);return this.env.TEST.getByName(name).run(mode);}
 bookmark(name:string){validName(name);return this.env.TEST.getByName(name).bookmark();}
 arm(name:string,bookmark:string){validName(name);return this.env.TEST.getByName(name).arm(bookmark);}
 abort(name:string){validName(name);return this.env.TEST.getByName(name).abort();}
}
export default {fetch(){return new Response(null,{status:404})}};
