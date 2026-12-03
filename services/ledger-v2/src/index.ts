import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2Ledger, type Admission, type RetiredLedgerInput, type RetiredLedgerObservation } from './ledger';
import { V2LedgerAuthority } from './history-authority';
import { targetIdentity, type BoundMigrationProof, type MigrationInput } from '../../shared/v2-migration-target';
import { ledgerRpcPayload, LEDGER_RPC_MAX_BYTES } from '../../shared/v2-migration-rpc';

type Gate = {assertEpoch(input:Admission):Promise<void>;assertReconcile(input:Admission):Promise<void>};
type Proof = {assertEpoch(input:Admission):Promise<void>;assertReconcile(input:Admission):Promise<void>};
type Role = 'vault'|'issuer'|'vaultRecovery'|'issuerRecovery'|'migration'|'retired'|'retiredInspect'|'history';
type Rpc = {role:Role;method:string;input:unknown;mac:string};
type Keys = {VAULT_RPC_KEY:string;ISSUER_RPC_KEY:string;VAULT_RECOVERY_RPC_KEY:string;ISSUER_RECOVERY_RPC_KEY:string;MIGRATION_RPC_KEY:string;HISTORY_RPC_KEY:string;RETIRED_RPC_KEY?:string;RETIRED_INSPECT_RPC_KEY?:string};
const roleKeys:Record<Role,keyof Keys>={vault:'VAULT_RPC_KEY',issuer:'ISSUER_RPC_KEY',vaultRecovery:'VAULT_RECOVERY_RPC_KEY',issuerRecovery:'ISSUER_RECOVERY_RPC_KEY',migration:'MIGRATION_RPC_KEY',retired:'RETIRED_RPC_KEY',retiredInspect:'RETIRED_INSPECT_RPC_KEY',history:'HISTORY_RPC_KEY'};
const roles:Record<Role,readonly string[]>={vault:['bootstrapEmpty','nextRevision','publicationHighWater','publicationRecord','preparePublication','completePublication','deletionStatus','deletionStatuses','prepareDeletion','completeDeletion','assertNeverIssued','fenceNeverIssued'],issuer:['nextRevision','publicationHighWater','reserveIssuerCapacity','claimIssue','assertIssuerClaim','assertSuccessorPublication','recordReceipt','completeIssue'],vaultRecovery:['reconcileGenesis','reconcile','fenceAbsent','verifyCommittedBatch'],issuerRecovery:['reconcile','fenceAbsent','assertIssuerClaimReconcile'],migration:['bootstrapMigration','observeMigrationGenesis'],retired:['prepareRetired','commitRetired','verifyRetiredStage'],retiredInspect:['inspectRetiredStage'],history:['current','assertBootstrapReady','assertMigrationReady','bootstrapMigration','bootstrap','bootstrapReconcile','record','recordReconcile']};
function validKey(key:unknown):key is string {try{return typeof key==='string' && /^[A-Za-z0-9+/]{43}=$/.test(key) && atob(key).length===32 && btoa(atob(key))===key;}catch{return false;}}
function gate(vault:Proof,issuer:Proof):Gate {
  const select=(a:Admission)=>a?.kind==='vault-v2-mutation'?vault:a?.kind==='issuer-v2-dispatch'?issuer:null;
  return {assertEpoch(a){const p=select(a);return p?p.assertEpoch(a):Promise.reject(new Error('invalid ledger admission'));},assertReconcile(a){const p=select(a);return p?p.assertReconcile(a):Promise.reject(new Error('invalid ledger admission'));}};
}
async function mac(key:unknown,role:Role,method:string,input:unknown):Promise<string>{
  if(!validKey(key))throw Error('ledger RPC key unavailable');
  const data=ledgerRpcPayload(role,method,input);if(data.byteLength>LEDGER_RPC_MAX_BYTES)throw Error('ledger RPC input too large');
  const k=await crypto.subtle.importKey('raw',Uint8Array.from(atob(key),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',k,data)),x=>x.toString(16).padStart(2,'0')).join('');
}
async function verifyMac(key:unknown,rpc:Rpc):Promise<boolean>{
  if(!validKey(key)||typeof rpc.mac!=='string'|| !/^[0-9a-f]{64}$/.test(rpc.mac))return false;
  let data:Uint8Array<ArrayBuffer>;try{data=ledgerRpcPayload(rpc.role,rpc.method,rpc.input);}catch{return false;}if(data.byteLength>LEDGER_RPC_MAX_BYTES)return false;
  const k=await crypto.subtle.importKey('raw',Uint8Array.from(atob(key),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  return crypto.subtle.verify('HMAC',k,Uint8Array.from(rpc.mac.match(/../g)!,x=>parseInt(x,16)),data);
}
type HistoryEnv = {HISTORY_RPC_KEY:string;
  LEDGER_HISTORY:DurableObjectNamespace<LedgerHistoryV2>; NAMESPACE:string; PROOF_PUBLIC_KEY:string;
  HISTORY_KEY:string; HISTORY_ARCHIVE:R2Bucket; VAULT_PROOF:Proof; ISSUER_PROOF:Proof; MIGRATION_PROOF:BoundMigrationProof;
};
type LedgerEnv = Keys & {
  LEDGER:DurableObjectNamespace<LedgerStateV2>; LEDGER_HISTORY:{invoke(input:Rpc):Promise<unknown>};
  NAMESPACE:string; STATE_KEY:string; PROOF_PRIVATE_KEY:string; ARCHIVE:R2Bucket; VAULT_PROOF:Proof; ISSUER_PROOF:Proof; MIGRATION_PROOF:BoundMigrationProof;
  ISSUER_WRITER_FENCE:{begin(input:{admission:Admission;writerId:string;writerCapability:string;method:string}):Promise<void>;complete(input:{admission:Admission;writerId:string;writerCapability:string;method:string}):Promise<void>};
  RETIRED_STAGE_ENABLED?:string; RETIRED_INSPECTION_ENABLED?:string; RETIRED_SOURCE_NAMESPACE?:string; RETIRED_CONTROL_NAMESPACE?:string;
  RETIRED_EVIDENCE?:{read(input:RetiredLedgerInput,targetNamespace:string):Promise<RetiredLedgerObservation>;assertBound(input:RetiredLedgerInput,observation:RetiredLedgerObservation,targetNamespace:string):Promise<{matched:true;targetNamespace:string;sourceNamespace:string;controlNamespace:string;retirementId:string;captureCommitment:string;currentSourceVerified:false;quiescenceVerified:false;importAuthorized:false;restoreAuthorized:false;activationAuthorized:false}>};
};

/** Independently deployed, separately administered history and archive. */
export class LedgerHistoryV2 extends DurableObject<HistoryEnv> {
  #authority:V2LedgerAuthority;
  constructor(ctx:DurableObjectState,env:HistoryEnv) {
    super(ctx,env);
    this.#authority=new V2LedgerAuthority(ctx.storage,env.HISTORY_ARCHIVE,gate(env.VAULT_PROOF,env.ISSUER_PROOF),env.NAMESPACE,env.HISTORY_KEY,env.PROOF_PUBLIC_KEY,env.MIGRATION_PROOF);
  }
  async invoke(rpc:Rpc):Promise<unknown>{
    rpc=structuredClone(rpc);
    if (!rpc || rpc.role!=='history' || this.env.HISTORY_RPC_KEY===this.env.HISTORY_KEY || !roles.history.includes(rpc.method) || !await verifyMac(this.env.HISTORY_RPC_KEY,rpc)) throw Error('history RPC authentication failed');
    const method=this.#authority[rpc.method as keyof V2LedgerAuthority] as (input:unknown)=>Promise<unknown>;
    return method.call(this.#authority,rpc.input);
  }
}
/** Expose only to the isolated target ledger binding. */
export class LedgerHistoryWriterV2 extends WorkerEntrypoint<HistoryEnv> {
  async invoke(rpc:Rpc){
    if (!rpc || rpc.role!=='history' || this.env.HISTORY_RPC_KEY===this.env.HISTORY_KEY || !roles.history.includes(rpc.method) || !await verifyMac(this.env.HISTORY_RPC_KEY,rpc)) throw Error('history RPC authentication failed');
    return this.env.LEDGER_HISTORY.getByName('default').invoke(rpc);
  }
}
function historyClient(env:LedgerEnv):ConstructorParameters<typeof V2Ledger>[2] {
  const call=async <T>(method:string,input:unknown):Promise<T>=>env.LEDGER_HISTORY.invoke({role:'history',method,input,mac:await mac(env.HISTORY_RPC_KEY,'history',method,input)}) as Promise<T>;
  return {
    current:()=>call('current',null),assertBootstrapReady:input=>call('assertBootstrapReady',input),
    assertMigrationReady:input=>call('assertMigrationReady',input),bootstrapMigration:input=>call('bootstrapMigration',input),
    bootstrap:input=>call('bootstrap',input),bootstrapReconcile:input=>call('bootstrapReconcile',input),
    record:input=>call('record',input),recordReconcile:input=>call('recordReconcile',input),
  };
}
/** Only migration is exposed here; this prototype does not enable live ledger operations. */
export class LedgerStateV2 extends DurableObject<LedgerEnv> {
  #ledger:V2Ledger;
  constructor(ctx:DurableObjectState,env:LedgerEnv){
    super(ctx,env);
    const retired=(env.RETIRED_STAGE_ENABLED==='true' || env.RETIRED_INSPECTION_ENABLED==='true') && env.RETIRED_EVIDENCE && env.RETIRED_SOURCE_NAMESPACE && env.RETIRED_CONTROL_NAMESPACE ? {sourceNamespace:env.RETIRED_SOURCE_NAMESPACE,controlNamespace:env.RETIRED_CONTROL_NAMESPACE,actualTargetIdentity:()=>targetIdentity('ledger',ctx.id.toString()),read:(input:RetiredLedgerInput,target:string)=>env.RETIRED_EVIDENCE!.read(input,target),assertBound:(input:RetiredLedgerInput,observation:RetiredLedgerObservation,target:string)=>env.RETIRED_EVIDENCE!.assertBound(input,observation,target)} : undefined;
    this.#ledger=new V2Ledger(ctx.storage,gate(env.VAULT_PROOF,env.ISSUER_PROOF),historyClient(env),env.ARCHIVE,env.NAMESPACE,env.STATE_KEY,env.PROOF_PRIVATE_KEY,{proof:env.MIGRATION_PROOF,actualTargetIdentity:()=>targetIdentity('ledger',ctx.id.toString())},retired);
  }
  async invoke(rpc:Rpc):Promise<unknown>{
    rpc=structuredClone(rpc);
    if (!rpc || rpc.role==='history' || !(rpc.role in roles) || !roles[rpc.role].includes(rpc.method)) throw Error('ledger RPC unavailable');
    if(rpc.role==='retired' && this.env.RETIRED_STAGE_ENABLED!=='true')throw Error('retired staging disabled');
    if(rpc.role==='retiredInspect' && this.env.RETIRED_INSPECTION_ENABLED!=='true')throw Error('retired inspection disabled');
    const keys=Object.entries(roleKeys).filter(([role,name])=>role==='retired'?(this.env.RETIRED_STAGE_ENABLED==='true'||this.env[name]!==undefined):role==='retiredInspect'?(this.env.RETIRED_INSPECTION_ENABLED==='true'||this.env[name]!==undefined):true).map(([,name])=>this.env[name]);
    if (keys.some(key=>!validKey(key) || key===this.env.STATE_KEY) || new Set(keys).size!==keys.length || !await verifyMac(this.env[roleKeys[rpc.role]],rpc)) throw Error('ledger RPC authentication failed');
    if (rpc.role!=='migration' && rpc.role!=='retired' && rpc.role!=='retiredInspect') {
      const value=rpc.input as {admission?:Admission;jobId?:string}, admission=(rpc.method==='bootstrapEmpty' || rpc.method==='reconcileGenesis') ? rpc.input as Admission : value?.admission;
      const issuer=rpc.role==='issuer'||rpc.role==='issuerRecovery';
      if (!admission || admission.kind!==(issuer?'issuer-v2-dispatch':'vault-v2-mutation') || (issuer && (!admission.id.startsWith('issuer:') || (value?.jobId!==undefined && admission.id!==`issuer:${value.jobId}`)))) throw Error('ledger RPC admission differs');
    }
    const method=this.#ledger[rpc.method as keyof V2Ledger] as (input:unknown)=>Promise<unknown>;
    const issuerMutation=rpc.role==='issuer' && ['reserveIssuerCapacity','claimIssue','recordReceipt','completeIssue'].includes(rpc.method);
    if(!issuerMutation)return method.call(this.#ledger,rpc.input);
    const a=(rpc.input as {admission:Admission}).admission,writerId=crypto.randomUUID(),random=crypto.getRandomValues(new Uint8Array(32));
    const writerCapability='cap:v1:'+Array.from(random,v=>v.toString(16).padStart(2,'0')).join('');
    const request={admission:a,writerId,writerCapability,method:rpc.method};
    // A lost registration or mutation result stays outstanding. Only a fully
    // returned ledger mutation may close its registered writer.
    await this.env.ISSUER_WRITER_FENCE.begin(request);
    const result=await method.call(this.#ledger,rpc.input);
    await this.env.ISSUER_WRITER_FENCE.complete(request);
    return result;
  }
}
export class LedgerIdentityV2 extends WorkerEntrypoint<LedgerEnv> {
  targetIdentity(){return targetIdentity('ledger',this.env.LEDGER.idFromName('default').toString());}
}
async function invoke(env:LedgerEnv,role:Role,method:string,input:unknown):Promise<unknown>{
  if (!roles[role].includes(method)) throw Error('ledger RPC unavailable');
  return env.LEDGER.getByName('default').invoke({role,method,input,mac:await mac(env[roleKeys[role]],role,method,input)});
}
export class LedgerMigrationTargetV2 extends WorkerEntrypoint<LedgerEnv> {
  bootstrapMigration(input:MigrationInput){return invoke(this.env,'migration','bootstrapMigration',input);}
  observeMigrationGenesis(input:MigrationInput & {nonce:string}) {return invoke(this.env,'migration','observeMigrationGenesis',input);}
}
/** Private and default-disabled; it cannot create an authority head or release. */
export class LedgerRetiredStageV2 extends WorkerEntrypoint<LedgerEnv> {
  prepare(input:RetiredLedgerInput){if(this.env.RETIRED_STAGE_ENABLED!=='true')throw Error('retired staging disabled');return invoke(this.env,'retired','prepareRetired',input);}
  commit(input:RetiredLedgerInput){if(this.env.RETIRED_STAGE_ENABLED!=='true')throw Error('retired staging disabled');return invoke(this.env,'retired','commitRetired',input);}
  verify(input:RetiredLedgerInput){if(this.env.RETIRED_STAGE_ENABLED!=='true')throw Error('retired staging disabled');return invoke(this.env,'retired','verifyRetiredStage',input);}
}
/** Separately bound, read-only recovery inspection. */
export class LedgerRetiredInspectionV2 extends WorkerEntrypoint<LedgerEnv> {
  inspect(input:RetiredLedgerInput){if(this.env.RETIRED_INSPECTION_ENABLED!=='true')throw Error('retired inspection disabled');return invoke(this.env,'retiredInspect','inspectRetiredStage',input);}
}

/** Private read-only authority cursor for migration observation. */
export class LedgerHistoryReaderV2 extends WorkerEntrypoint<LedgerEnv> {
  current() { return historyClient(this.env).current(); }
}

/** Private, capability-checked vault ledger surface. */
export class LedgerVaultV2 extends WorkerEntrypoint<LedgerEnv> {
  bootstrapEmpty(input:Parameters<V2Ledger['bootstrapEmpty']>[0]) { return invoke(this.env,'vault','bootstrapEmpty',input); }
  nextRevision(input:Parameters<V2Ledger['nextRevision']>[0]) { return invoke(this.env,'vault','nextRevision',input); }
  publicationHighWater(input:Parameters<V2Ledger['publicationHighWater']>[0]) { return invoke(this.env,'vault','publicationHighWater',input); }
  publicationRecord(input:Parameters<V2Ledger['publicationRecord']>[0]) { return invoke(this.env,'vault','publicationRecord',input); }
  preparePublication(input:Parameters<V2Ledger['preparePublication']>[0]) { return invoke(this.env,'vault','preparePublication',input); }
  completePublication(input:Parameters<V2Ledger['completePublication']>[0]) { return invoke(this.env,'vault','completePublication',input); }
  deletionStatus(input:Parameters<V2Ledger['deletionStatus']>[0]) { return invoke(this.env,'vault','deletionStatus',input); }
  deletionStatuses(input:Parameters<V2Ledger['deletionStatuses']>[0]) { return invoke(this.env,'vault','deletionStatuses',input); }
  prepareDeletion(input:Parameters<V2Ledger['prepareDeletion']>[0]) { return invoke(this.env,'vault','prepareDeletion',input); }
  completeDeletion(input:Parameters<V2Ledger['completeDeletion']>[0]) { return invoke(this.env,'vault','completeDeletion',input); }
  assertNeverIssued(input:Parameters<V2Ledger['assertNeverIssued']>[0]) { return invoke(this.env,'vault','assertNeverIssued',input); }
  fenceNeverIssued(input:Parameters<V2Ledger['fenceNeverIssued']>[0]) { return invoke(this.env,'vault','fenceNeverIssued',input); }
}
/** Private, capability-checked issuer ledger surface. */
export class LedgerIssuerV2 extends WorkerEntrypoint<LedgerEnv> {
  nextRevision(input:Parameters<V2Ledger['nextRevision']>[0]) { return invoke(this.env,'issuer','nextRevision',input); }
  publicationHighWater(input:Parameters<V2Ledger['publicationHighWater']>[0]) { return invoke(this.env,'issuer','publicationHighWater',input); }
  reserveIssuerCapacity(input:Parameters<V2Ledger['reserveIssuerCapacity']>[0]) { return invoke(this.env,'issuer','reserveIssuerCapacity',input); }
  claimIssue(input:Parameters<V2Ledger['claimIssue']>[0]) { return invoke(this.env,'issuer','claimIssue',input); }
  assertIssuerClaim(input:Parameters<V2Ledger['assertIssuerClaim']>[0]) { return invoke(this.env,'issuer','assertIssuerClaim',input); }
  recordReceipt(input:Parameters<V2Ledger['recordReceipt']>[0]) { return invoke(this.env,'issuer','recordReceipt',input); }
  completeIssue(input:Parameters<V2Ledger['completeIssue']>[0]) { return invoke(this.env,'issuer','completeIssue',input); }
}
/** Read-only claim proof surface for the private issuer permit service. */
export class LedgerIssuerClaimV2 extends WorkerEntrypoint<LedgerEnv> {
  assertIssuerClaim(input:Parameters<V2Ledger['assertIssuerClaim']>[0]) { return invoke(this.env,'issuer','assertIssuerClaim',input); }
}
/** Narrow read-only successor publication proof. */
export class LedgerSuccessorPublicationV2 extends WorkerEntrypoint<LedgerEnv> {
  assertSuccessorPublication(input:Parameters<V2Ledger['assertSuccessorPublication']>[0]) {return invoke(this.env,'issuer','assertSuccessorPublication',input);}
}
/** Paused-mode claim observation; never exposes Ledger mutation methods. */
export class LedgerIssuerClaimRecoveryV2 extends WorkerEntrypoint<LedgerEnv> {
  assertIssuerClaimReconcile(input:Parameters<V2Ledger['assertIssuerClaimReconcile']>[0]) { return invoke(this.env,'issuerRecovery','assertIssuerClaimReconcile',input); }
}
/** Private, capability-checked vaultRecovery ledger surface. */
export class LedgerVaultRecoveryV2 extends WorkerEntrypoint<LedgerEnv> {
  reconcileGenesis(input:Parameters<V2Ledger['reconcileGenesis']>[0]) { return invoke(this.env,'vaultRecovery','reconcileGenesis',input); }
  reconcile(input:{admission:Admission;expectedRevision:number;step:string;intentDigest:string}) { return invoke(this.env,'vaultRecovery','reconcile',input); }
  fenceAbsent(input:Parameters<V2Ledger['fenceAbsent']>[0]) { return invoke(this.env,'vaultRecovery','fenceAbsent',input); }
  verifyCommittedBatch(input:Parameters<V2Ledger['verifyCommittedBatch']>[0]) { return invoke(this.env,'vaultRecovery','verifyCommittedBatch',input); }
}
/** Private, capability-checked issuerRecovery ledger surface. */
export class LedgerIssuerRecoveryV2 extends WorkerEntrypoint<LedgerEnv> {
  reconcile(input:{admission:Admission;expectedRevision:number;step:string;intentDigest:string}) { return invoke(this.env,'issuerRecovery','reconcile',input); }
  fenceAbsent(input:Parameters<V2Ledger['fenceAbsent']>[0]) { return invoke(this.env,'issuerRecovery','fenceAbsent',input); }
}
