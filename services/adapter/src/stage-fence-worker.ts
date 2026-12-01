import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { StageFence, type BridgeAdmission, type StageInput } from './stage-fence';
import type { PasswordBridge } from './index';

type Scope=StageInput;
type Env={
  STAGE_FENCE:DurableObjectNamespace<StageFenceState>; BRIDGE:DurableObjectNamespace<PasswordBridge>; ARCHIVE:R2Bucket;
  BRIDGE_NAMESPACE:string; BRIDGE_STATE_KEY:string; STAGE_ENABLED:string; VAULT_INTEGRITY_KEY_FINGERPRINT:string; ISSUER_INTEGRITY_KEY_FINGERPRINT:string; VAULT_STATE_KEY_FINGERPRINT:string;
  VAULT_CONTROL:{assertEpoch(input:BridgeAdmission):Promise<void>}; ISSUER_CONTROL:{assertEpoch(input:BridgeAdmission):Promise<void>};
  VAULT_STAGE_PROOF:{assertStage(input:Scope):Promise<void>}; ISSUER_STAGE_PROOF:{assertStage(input:Scope):Promise<void>};
};
const identitySchema='CREATE TABLE v2_bridge_identity (id INTEGER PRIMARY KEY CHECK(id=1), namespace TEXT NOT NULL)';
const intentSchema='CREATE TABLE v2_bridge_stage_intents (operation_key TEXT PRIMARY KEY, commitment TEXT NOT NULL, admission_verifier TEXT NOT NULL, phase TEXT NOT NULL, item_id TEXT, receipt TEXT)';
async function identity(id:string):Promise<string>{
  if(!/^[0-9a-f]{64}$/.test(id))throw Error('bridge identity unavailable');
  const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v2-bridge-target.v1',id])));
  return 'sha256:'+Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
/** Private isolated namespace only. No config binds this prototype. */
export class StageFenceState extends DurableObject<Env> {
  #fence!:StageFence;
  constructor(ctx:DurableObjectState,env:Env){
    super(ctx,env);
    ctx.blockConcurrencyWhile(async()=>{
      if(typeof env.BRIDGE_STATE_KEY!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(env.BRIDGE_STATE_KEY) || atob(env.BRIDGE_STATE_KEY).length!==32 || btoa(atob(env.BRIDGE_STATE_KEY))!==env.BRIDGE_STATE_KEY || await identity(ctx.id.toString())!==env.BRIDGE_NAMESPACE || (await ctx.storage.list({limit:1})).size || await ctx.storage.getAlarm()!==null) throw Error('bridge namespace unavailable');
      if(env.STAGE_ENABLED==='true') {
        const fingerprints=[env.VAULT_INTEGRITY_KEY_FINGERPRINT,env.ISSUER_INTEGRITY_KEY_FINGERPRINT,env.VAULT_STATE_KEY_FINGERPRINT];
        const hash=await crypto.subtle.digest('SHA-256',Uint8Array.from(atob(env.BRIDGE_STATE_KEY),x=>x.charCodeAt(0)));
        const own='sha256:'+Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('');
        if(fingerprints.some(value=>typeof value!=='string'||!/^sha256:[0-9a-f]{64}$/.test(value)||value===own))throw Error('bridge HMAC key separation unavailable');
      }
      const sql=ctx.storage.sql,objects=()=>sql.exec<{name:string;type:string;sql:string}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND name NOT IN ('_cf_METADATA','_cf_KV') ORDER BY name").toArray();
      const before=objects();
      if(!before.length) ctx.storage.transactionSync(()=>{if(objects().length)throw Error('bridge namespace changed');sql.exec(identitySchema);sql.exec(intentSchema);sql.exec('INSERT INTO v2_bridge_identity VALUES(1,?)',env.BRIDGE_NAMESPACE);});
      else if(before.length!==2 || before[0].name!=='v2_bridge_identity' || before[0].type!=='table' || before[0].sql!==identitySchema || before[1].name!=='v2_bridge_stage_intents' || before[1].type!=='table' || before[1].sql!==intentSchema || sql.exec<{namespace:string}>('SELECT namespace FROM v2_bridge_identity WHERE id=1').toArray()[0]?.namespace!==env.BRIDGE_NAMESPACE) throw Error('bridge namespace differs');
      const call=async<T>(method:string,data:unknown):Promise<T>=>{
        const response=await env.BRIDGE.getByName('vault').fetch('http://container/'+method,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(data)});
        if(!response.ok)throw Error('bridge provider unavailable');return response.json<T>();
      };
      const gate={assertEpoch:(a:BridgeAdmission)=>a.kind==='vault-v2-mutation'?env.VAULT_CONTROL.assertEpoch(a):a.kind==='issuer-v2-dispatch'?env.ISSUER_CONTROL.assertEpoch(a):Promise.reject(Error('invalid admission')),assertStage:(scope:Scope)=>scope.admission.kind==='vault-v2-mutation'?env.VAULT_STAGE_PROOF.assertStage(scope):scope.admission.kind==='issuer-v2-dispatch'?env.ISSUER_STAGE_PROOF.assertStage(scope):Promise.reject(Error('invalid stage owner'))};
      this.#fence=new StageFence(ctx.storage,env.ARCHIVE,gate,{stage:input=>call('stage',input),readStaged:input=>call('read-staged',input)},env.BRIDGE_NAMESPACE,env.BRIDGE_STATE_KEY);
    });
  }
  stage(input:StageInput){if(this.env.STAGE_ENABLED!=='true')throw Error('stage fence disabled');return this.#fence.stage(input);}
  assertIssuerReceipt(input:Parameters<StageFence['assertIssuerReceipt']>[0]){if(this.env.STAGE_ENABLED!=='true')throw Error('stage fence disabled');return this.#fence.assertIssuerReceipt(input);}
}
/** Bind only to the trusted Vault and issuer; never expose as a public Worker. */
export class VaultStageWriter extends WorkerEntrypoint<Env>{
  stage(input:StageInput){if(this.env.STAGE_ENABLED!=='true'||input?.admission?.kind!=='vault-v2-mutation')throw Error('stage fence disabled or wrong owner');return this.env.STAGE_FENCE.getByName('vault').stage(input);}
}
export class IssuerStageWriter extends WorkerEntrypoint<Env>{
  stage(input:StageInput){if(this.env.STAGE_ENABLED!=='true'||input?.admission?.kind!=='issuer-v2-dispatch'||input.admission.id!==`issuer:${input.operationId}`)throw Error('stage fence disabled or wrong owner');return this.env.STAGE_FENCE.getByName('vault').stage(input);}
}
export class IssuerStageReceipt extends WorkerEntrypoint<Env>{
  assertIssuerReceipt(input:Parameters<StageFence['assertIssuerReceipt']>[0]){if(this.env.STAGE_ENABLED!=='true'||input?.admission?.kind!=='vault-v2-mutation')throw Error('stage fence disabled or wrong owner');return this.env.STAGE_FENCE.getByName('vault').assertIssuerReceipt(input);}
}
/** Private bootstrap helper; does not authorize staging or activation. */
export class StageFenceIdentity extends WorkerEntrypoint<Env>{
  targetIdentity(){return identity(this.env.STAGE_FENCE.idFromName('vault').toString());}
}
export default {fetch():Response{return new Response('Not Found',{status:404});}};
