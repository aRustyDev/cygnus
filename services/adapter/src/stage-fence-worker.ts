import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { StageFence, type BridgeAdmission, type StageInput } from './stage-fence';
import type { PasswordBridge } from './index';
import type { Issuance } from '../../v2-issuer/src/index';
import { signSecret } from '../../shared/integrity';

type Scope=StageInput;
type IssuerAdmission=BridgeAdmission & {kind:'issuer-v2-dispatch'};
type GateProof={gate:{jobId:string;generation:number;epoch:number};signature:string};
type PreparedRequest={issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof};
type Env={
  STAGE_FENCE:DurableObjectNamespace<StageFenceState>; BRIDGE:DurableObjectNamespace<PasswordBridge>; ARCHIVE:R2Bucket;
  BRIDGE_NAMESPACE:string; BRIDGE_STATE_KEY:string; STAGE_ENABLED:string; VAULT_INTEGRITY_KEY_FINGERPRINT:string; ISSUER_INTEGRITY_KEY_FINGERPRINT:string; VAULT_STATE_KEY_FINGERPRINT:string;
  VAULT_CONTROL:{assertEpoch(input:BridgeAdmission):Promise<void>}; ISSUER_CONTROL:{assertEpoch(input:BridgeAdmission):Promise<void>;assertReconcile(input:BridgeAdmission):Promise<void>};
  ISSUER_WRITER_FENCE:{begin(input:{admission:BridgeAdmission;writerId:string;writerCapability:string;method:'stageIssuer'}):Promise<void>;complete(input:{admission:BridgeAdmission;writerId:string;writerCapability:string;method:'stageIssuer'}):Promise<void>};
  VAULT_STAGE_PROOF:{assertStage(input:Scope):Promise<void>}; ISSUER_STAGE_PROOF:{assertStage(input:Scope):Promise<void>};
  PREPARED_STAGE_ENABLED:string;
  RECOVERY_INTEGRITY_ENABLED:string; RECOVERY_INTEGRITY_KEY:string;
  PREPARED_PERMIT:{assertPrepared(input:PreparedRequest):Promise<void>};
  ISSUER_GATE_PROOF:{assertConsumed(input:PreparedRequest):Promise<void>};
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
  #provider!:{stage(input:Omit<StageInput,'admission'>):Promise<{itemId:string}>;readStaged(input:{itemId:string}):Promise<{operationId:string;path:string;version:number;data:Record<string,unknown>}>;find(input:{operationId:string}):Promise<{itemId:string}|null>};
  #busy=false;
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
      const gate={assertEpoch:(a:BridgeAdmission)=>a.kind==='vault-v2-mutation'?env.VAULT_CONTROL.assertEpoch(a):a.kind==='issuer-v2-dispatch'?env.ISSUER_CONTROL.assertEpoch(a):Promise.reject(Error('invalid admission')),assertReconcile:(a:BridgeAdmission)=>a.kind==='issuer-v2-dispatch'?env.ISSUER_CONTROL.assertReconcile(a):Promise.reject(Error('invalid admission')),assertStage:(scope:Scope)=>scope.admission.kind==='vault-v2-mutation'?env.VAULT_STAGE_PROOF.assertStage(scope):scope.admission.kind==='issuer-v2-dispatch'?env.ISSUER_STAGE_PROOF.assertStage(scope):Promise.reject(Error('invalid stage owner'))};
      this.#provider={stage:input=>call('stage',input),readStaged:input=>call('read-staged',input),find:input=>call('find',input)};
      this.#fence=new StageFence(ctx.storage,env.ARCHIVE,gate,this.#provider,env.BRIDGE_NAMESPACE,env.BRIDGE_STATE_KEY);
    });
  }
  async #run<T>(fn:()=>Promise<T>):Promise<T>{if(this.#busy)throw Error('stage fence busy');this.#busy=true;try{return await fn();}finally{this.#busy=false;}}
  /** Registration encloses the entire bridge call, including the retained
   * intent and receipt writes. An uncertain return never completes it. */
  async #issuerStage<T>(admission:BridgeAdmission,fn:()=>Promise<T>):Promise<T>{
    const bytes=crypto.getRandomValues(new Uint8Array(32));
    const writer={admission,writerId:crypto.randomUUID(),writerCapability:'cap:v1:'+Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join(''),method:'stageIssuer' as const};
    await this.env.ISSUER_WRITER_FENCE.begin(writer);
    const result=await fn();
    await this.env.ISSUER_WRITER_FENCE.complete(writer);
    return result;
  }
  stage(input:StageInput){
    if(this.env.STAGE_ENABLED!=='true')throw Error('stage fence disabled');
    const captured=structuredClone(input);
    return this.#run(()=>captured?.admission?.kind==='issuer-v2-dispatch'
      ?this.#issuerStage(captured.admission,()=>this.#fence.stage(captured))
      :this.#fence.stage(captured));
  }
  assertIssuerReceipt(input:Parameters<StageFence['assertIssuerReceipt']>[0]){if(this.env.STAGE_ENABLED!=='true')throw Error('stage fence disabled');return this.#run(()=>this.#fence.assertIssuerReceipt(input));}
  observeIssuerStage(input:Parameters<StageFence['observeIssuerStage']>[0]){
    if(this.env.STAGE_ENABLED!=='true'||this.env.RECOVERY_INTEGRITY_ENABLED!=='true')throw Error('stage recovery disabled');
    return this.#run(async()=>{
      const captured=structuredClone(input),key=this.env.RECOVERY_INTEGRITY_KEY;
      if(typeof key!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(key))throw Error('recovery integrity unavailable');
      let bytes:Uint8Array<ArrayBuffer>;try{bytes=Uint8Array.from(atob(key),x=>x.charCodeAt(0));}catch{throw Error('recovery integrity unavailable');}
      if(bytes.length!==32 || btoa(String.fromCharCode(...bytes))!==key)throw Error('recovery integrity unavailable');
      const raw=await crypto.subtle.digest('SHA-256',bytes),fingerprint='sha256:'+Array.from(new Uint8Array(raw),x=>x.toString(16).padStart(2,'0')).join('');
      if(fingerprint!==this.env.VAULT_INTEGRITY_KEY_FINGERPRINT || fingerprint!==this.env.ISSUER_INTEGRITY_KEY_FINGERPRINT || key===this.env.BRIDGE_STATE_KEY)throw Error('recovery integrity unavailable');
      return this.#fence.observeIssuerStage(captured,async(itemId,data)=>({receiptDigest:await signSecret(key,captured.path,data,captured.version,`rotation-receipt:${captured.operationId}`),itemDigest:await signSecret(key,captured.path,data,captured.version,itemId)}));
    });
  }
  /** Only a trusted issuer may pass the provider response over this private RPC. */
  stagePrepared(input:{request:PreparedRequest;data:{client_id:string;client_secret:string}}):Promise<{itemId:string}>{
    if(this.env.STAGE_ENABLED!=='true' || this.env.PREPARED_STAGE_ENABLED!=='true')throw Error('prepared stage disabled');
    return this.#run(async()=>{
      const captured=structuredClone(input),request=captured?.request,i=request?.issuance,a=request?.admission,data=captured?.data;
      if(!i || !a || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${i.jobId}` || !data || Object.keys(data).sort().join(',')!=='client_id,client_secret' || typeof data.client_id!=='string' || !data.client_id || typeof data.client_secret!=='string' || !data.client_secret || new TextEncoder().encode(JSON.stringify(data)).length>65536)throw Error('invalid prepared stage');
      const gate={assertEpoch:(admission:BridgeAdmission)=>this.env.ISSUER_CONTROL.assertEpoch(admission),assertStage:async(scope:Scope)=>{
        if(JSON.stringify(scope.admission)!==JSON.stringify(a) || scope.operationId!==i.jobId || scope.path!==i.path || scope.version!==i.version || JSON.stringify(scope.data)!==JSON.stringify(data))throw Error('prepared stage differs');
        await this.env.PREPARED_PERMIT.assertPrepared(request);
        await this.env.ISSUER_GATE_PROOF.assertConsumed(request);
      },assertFinal:async()=>this.env.ISSUER_GATE_PROOF.assertConsumed(request)};
      const fence=new StageFence(this.ctx.storage,this.env.ARCHIVE,gate,this.#provider,this.env.BRIDGE_NAMESPACE,this.env.BRIDGE_STATE_KEY);
      return this.#issuerStage(a,()=>fence.stagePrepared({admission:a,operationId:i.jobId,path:i.path,version:i.version,data}));
    });
  }
}
/** Bind only to the trusted Vault and issuer; never expose as a public Worker. */
export class VaultStageWriter extends WorkerEntrypoint<Env>{
  stage(input:StageInput){if(this.env.STAGE_ENABLED!=='true'||input?.admission?.kind!=='vault-v2-mutation')throw Error('stage fence disabled or wrong owner');return this.env.STAGE_FENCE.getByName('vault').stage(input);}
}
export class IssuerStageWriter extends WorkerEntrypoint<Env>{
  stage(input:StageInput){if(this.env.STAGE_ENABLED!=='true'||input?.admission?.kind!=='issuer-v2-dispatch'||input.admission.id!==`issuer:${input.operationId}`)throw Error('stage fence disabled or wrong owner');return this.env.STAGE_FENCE.getByName('vault').stage(input);}
}
/** Bound only to the provider response Worker. It cannot issue or promote. */
export class PreparedIssuerStage extends WorkerEntrypoint<Env>{
  stage(input:{request:PreparedRequest;data:{client_id:string;client_secret:string}}){if(this.env.PREPARED_STAGE_ENABLED!=='true')throw Error('prepared stage disabled');return this.env.STAGE_FENCE.getByName('vault').stagePrepared(input);}
}
export class IssuerStageReceipt extends WorkerEntrypoint<Env>{
  assertIssuerReceipt(input:Parameters<StageFence['assertIssuerReceipt']>[0]){if(this.env.STAGE_ENABLED!=='true'||input?.admission?.kind!=='vault-v2-mutation')throw Error('stage fence disabled or wrong owner');return this.env.STAGE_FENCE.getByName('vault').assertIssuerReceipt(input);}
}
/** Private recovery observation; it never authorizes promotion or release. */
export class IssuerStageRecovery extends WorkerEntrypoint<Env>{
  observe(input:Parameters<StageFence['observeIssuerStage']>[0]){if(this.env.STAGE_ENABLED!=='true')throw Error('stage fence disabled');return this.env.STAGE_FENCE.getByName('vault').observeIssuerStage(input);}
}
/** Private bootstrap helper; does not authorize staging or activation. */
export class StageFenceIdentity extends WorkerEntrypoint<Env>{
  targetIdentity(){return identity(this.env.STAGE_FENCE.idFromName('vault').toString());}
}
export default {fetch():Response{return new Response('Not Found',{status:404});}};
