import { WorkerEntrypoint } from 'cloudflare:workers';
import { verifyMigrationBundle, type SignedMigrationBundle } from '../../ledger-v2/src/migration-signer';
import { assertMigrationRpcFits } from '../../shared/v2-migration-rpc';
import { authorityConfig, type AuthorityEnvironment } from '../../shared/v2-authority-config';
import { verifyMigrationEvidence } from '../../shared/scheduler-history-receipt';
import { verifyIndexPostProof } from '../../shared/scheduler-index-proof';

type Names = {migrationId:string;sourceOpsNamespace:string;sourceVaultNamespace:string;targetLedgerNamespace:string;targetVaultNamespace:string};
type Lease = {id:string;epoch:number;capability:string};
type SourceLease = {id:string;epoch:number};
type SourceState = {epoch:number;bookmark:string;end:number;maintenance:true;outstanding:1};
type GateInput = Lease & {contextDigest:string};
interface Env extends AuthorityEnvironment {
  SCHEDULER_OBJECT_ID:string; INDEX_POST_PUBLIC_KEY:string; MIGRATION_NAMES:string; SOURCE_LEASE_ID:string; SOURCE_LEASE_EPOCH:string; CONTEXT_KEY:string; SIGNER_KEY_ID:string; SIGNER_PUBLIC_KEY:string; TARGET_LEDGER_PUBLIC_KEY:string; TARGET_VAULT_PUBLIC_KEY:string;
  GATE: {acquire(input:{id:string;capability:string;contextDigest:string}):Promise<{id:string;epoch:number}>; assert(input:GateInput):Promise<{id:string;epoch:number}>; bindEvidence(input:GateInput & {evidenceDigest:string}):Promise<void>; reconcileEvidence(input:GateInput & {evidenceDigest:string}):Promise<void>; assertEvidence(input:GateInput & {evidenceDigest:string}):Promise<void>; assertRetirementEvidence(input:GateInput & {evidenceDigest:string}):Promise<void>};
  INDEX_GATE:{claimSchedulerIndex(input:GateInput & {evidenceDigest:string;indexClaimId:string;indexGuardTag:string;priorIndexClaimId?:string;priorIndexPostDigest?:string}):Promise<{claimed:true;activationAuthorized:false}>;completeSchedulerIndex(input:GateInput & {evidenceDigest:string;indexClaimId:string;indexGuardTag:string;indexPostDigest:string}):Promise<{completed:true;activationAuthorized:false}>};
  SOURCE_OPS: {sourceIdentity():Promise<string>;sourceState(input:SourceLease):Promise<SourceState>;vaultLedgerSnapshot(input:SourceLease & {bookmark:string}):Promise<string>;vaultLedgerArchive(input:SourceLease & {bookmark:string}):Promise<string>};
  SOURCE_VAULT: {sourceIdentity():Promise<string>;capture(input:SourceLease & {operationsBookmark:string}):Promise<{bookmark:string;snapshot:string}>};
  TARGET_LEDGER_IDENTITY: {targetIdentity():Promise<string>}; TARGET_VAULT_IDENTITY:{targetIdentity():Promise<string>};
}
const namespacePattern=/^sha256:[0-9a-f]{64}$/, identPattern=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, capabilityPattern=/^cap:v1:[0-9a-f]{64}$/;
const ident=(value:unknown):value is string=>typeof value==='string' && identPattern.test(value);
const namespace=(value:unknown):value is string=>typeof value==='string' && namespacePattern.test(value);
const capability=(value:unknown):value is string=>typeof value==='string' && capabilityPattern.test(value);
function fail():never { throw new Error('v2 target migration lease unavailable'); }
function config(env:Env):{names:Names;sourceLease:SourceLease} {
  if(typeof env.MIGRATION_NAMES!=='string') fail();
  let names:Names; try { names=JSON.parse(env.MIGRATION_NAMES) as Names; } catch { return fail(); }
  if(!names || Object.keys(names).sort().join(',')!=='migrationId,sourceOpsNamespace,sourceVaultNamespace,targetLedgerNamespace,targetVaultNamespace' || !ident(names.migrationId) || !namespace(names.sourceOpsNamespace) || !namespace(names.sourceVaultNamespace) || !namespace(names.targetLedgerNamespace) || !namespace(names.targetVaultNamespace) || new Set([names.sourceOpsNamespace,names.sourceVaultNamespace,names.targetLedgerNamespace,names.targetVaultNamespace]).size!==4 || !ident(env.SOURCE_LEASE_ID) || typeof env.SOURCE_LEASE_EPOCH!=='string' || !/^[1-9][0-9]{0,15}$/.test(env.SOURCE_LEASE_EPOCH) || !Number.isSafeInteger(Number(env.SOURCE_LEASE_EPOCH))) fail();
  return {names:{migrationId:names.migrationId,sourceOpsNamespace:names.sourceOpsNamespace,sourceVaultNamespace:names.sourceVaultNamespace,targetLedgerNamespace:names.targetLedgerNamespace,targetVaultNamespace:names.targetVaultNamespace},sourceLease:{id:env.SOURCE_LEASE_ID,epoch:Number(env.SOURCE_LEASE_EPOCH)}};
}
async function commit(secret:string,fields:unknown[]):Promise<string> {
  if(typeof secret!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) fail();
  const raw=atob(secret); if(raw.length!==32 || btoa(raw)!==secret) fail();
  const key=await crypto.subtle.importKey('raw',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const bytes=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)));
  return 'hmac-sha256:v2:'+Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
// Canonical named-curve DER prevents alternate encodings of the same key from
// becoming distinct lease identities. The public fingerprint is pinned into
// the independently journaled migration context before evidence is signed.
async function signerFingerprint(value:string):Promise<string> {
  const prefix=Uint8Array.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004'.match(/../g)!,part=>parseInt(part,16));
  if(typeof value!=='string' || value.length>512 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) fail();
  let binary:string; try {binary=atob(value);} catch {return fail();}
  if(binary.length!==91 || btoa(binary)!==value) fail();
  const bytes=Uint8Array.from(binary,part=>part.charCodeAt(0)); if(!prefix.every((part,index)=>bytes[index]===part)) fail();
  let key:CryptoKey;
  try {key=await crypto.subtle.importKey('spki',bytes,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);} catch {return fail();}
  const canonical=new Uint8Array(await crypto.subtle.exportKey('spki',key)), jwk=await crypto.subtle.exportKey('jwk',key);
  if(canonical.length!==bytes.length || !canonical.every((part,index)=>part===bytes[index]) || jwk.kty!=='EC' || jwk.crv!=='P-256' || typeof jwk.x!=='string' || typeof jwk.y!=='string' || !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) || !/^[A-Za-z0-9_-]{43}$/.test(jwk.y)) fail();
  const digest=await crypto.subtle.digest('SHA-256',canonical);
  return 'sha256:'+Array.from(new Uint8Array(digest),part=>part.toString(16).padStart(2,'0')).join('');
}

function validLease(lease:Lease):void {if(!lease || !ident(lease.id) || !Number.isSafeInteger(lease.epoch) || lease.epoch<1 || !capability(lease.capability)) fail();}

// All entrypoints are private service bindings. No operation can release the
// target fence, activate a namespace, import data, or authorize provider calls.
class MigrationLeaseService {
  constructor(private env:Env) {}
  async #context() { const value=config(this.env); if(!ident(this.env.SIGNER_KEY_ID)) fail(); const fingerprints=await Promise.all([this.env.SIGNER_PUBLIC_KEY,this.env.TARGET_LEDGER_PUBLIC_KEY,this.env.TARGET_VAULT_PUBLIC_KEY].map(signerFingerprint)); if(new Set(fingerprints).size!==3) fail(); return {...value,fingerprints,digest:await commit(this.env.CONTEXT_KEY,['cygnus.v2-migration.target-context.v2',value.names,value.sourceLease,this.env.SIGNER_KEY_ID,fingerprints])}; }
  async #identities(names:Names):Promise<void> {
    const values=await Promise.all([this.env.SOURCE_OPS.sourceIdentity(),this.env.SOURCE_VAULT.sourceIdentity(),this.env.TARGET_LEDGER_IDENTITY.targetIdentity(),this.env.TARGET_VAULT_IDENTITY.targetIdentity()]);
    if(JSON.stringify(values)!==JSON.stringify([names.sourceOpsNamespace,names.sourceVaultNamespace,names.targetLedgerNamespace,names.targetVaultNamespace])) fail();
  }
  async #source(sourceLease:SourceLease):Promise<SourceState> {
    const state=await this.env.SOURCE_OPS.sourceState(sourceLease);
    if(!state || state.epoch!==sourceLease.epoch || state.maintenance!==true || state.outstanding!==1 || !Number.isSafeInteger(state.end) || state.end<0 || typeof state.bookmark!=='string' || !state.bookmark || state.bookmark.length>1024) fail();
    return state;
  }
  async acquire(input:{id:string;capability:string}):Promise<{id:string;epoch:number;activationAuthorized:false}> {
    if(!input || !ident(input.id) || !capability(input.capability)) fail();
    const ctx=await this.#context(); await this.#identities(ctx.names); const before=await this.#source(ctx.sourceLease);
    const lease=await this.env.GATE.acquire({id:input.id,capability:input.capability,contextDigest:ctx.digest});
    if(!lease || lease.id!==input.id || !Number.isSafeInteger(lease.epoch) || lease.epoch<1) fail();
    await this.#identities(ctx.names); const after=await this.#source(ctx.sourceLease);
    if(JSON.stringify(before)!==JSON.stringify(after)) fail();
    await this.env.GATE.assert({...input,epoch:lease.epoch,contextDigest:ctx.digest});
    return {...lease,activationAuthorized:false};
  }
  async assertMigration(input:Lease & {names:Names}):Promise<void> {
    validLease(input); const ctx=await this.#context();
    if(!input.names || JSON.stringify(input.names)!==JSON.stringify(ctx.names)) fail();
    await this.env.GATE.assert({id:input.id,epoch:input.epoch,capability:input.capability,contextDigest:ctx.digest});
    await this.#identities(ctx.names); const first=await this.#source(ctx.sourceLease); const second=await this.#source(ctx.sourceLease);
    if(JSON.stringify(first)!==JSON.stringify(second)) fail();
    await this.env.GATE.assert({id:input.id,epoch:input.epoch,capability:input.capability,contextDigest:ctx.digest});
  }
  /** Check the signer's actual public key against the independently pinned lease context. */
  async assertSignerKey(input:{lease:Lease;names:Names;publicKey:string}):Promise<void> {
    if(!input || !input.lease) fail();
    const ctx=await this.#context();
    if(await signerFingerprint(input.publicKey)!==ctx.fingerprints[0]) fail();
    await this.assertMigration({...input.lease,names:input.names});
  }
  async #validate(input:{lease:Lease;bundle:SignedMigrationBundle}):Promise<{gate:GateInput;evidenceDigest:string}> {
    if(!input || !input.bundle) fail(); validLease(input.lease);
    assertMigrationRpcFits(input);
    const ctx=await this.#context(), proof={...input.lease,names:ctx.names};
    await this.assertMigration(proof);
    if(!await verifyMigrationBundle(this.env.SIGNER_PUBLIC_KEY,{names:ctx.names,sourceLease:ctx.sourceLease,targetLeaseId:input.lease.id,targetLeaseEpoch:input.lease.epoch},input.bundle)) fail();
    const before=await this.#source(ctx.sourceLease);
    if(before.bookmark!==input.bundle.fields.operationsBookmark) fail();
    const args={...ctx.sourceLease,bookmark:before.bookmark}, vaultArgs={...ctx.sourceLease,operationsBookmark:before.bookmark};
    const [snapshot,archive,vault]=await Promise.all([this.env.SOURCE_OPS.vaultLedgerSnapshot(args),this.env.SOURCE_OPS.vaultLedgerArchive(args),this.env.SOURCE_VAULT.capture(vaultArgs)]);
    if(snapshot!==input.bundle.operationsSnapshot || archive!==input.bundle.operationsArchive || !vault || vault.bookmark!==input.bundle.fields.vaultBookmark || vault.snapshot!==input.bundle.vaultSnapshot) fail();
    const after=await this.#source(ctx.sourceLease); if(JSON.stringify(before)!==JSON.stringify(after)) fail();
    await this.assertMigration(proof);
    return {gate:{...input.lease,contextDigest:ctx.digest},evidenceDigest:await commit(this.env.CONTEXT_KEY,['cygnus.v2-migration.bound-bundle.v1',input.bundle])};
  }
  async bindEvidence(input:{lease:Lease;bundle:SignedMigrationBundle}):Promise<{bound:true;activationAuthorized:false}> {
    if(!input || !input.bundle) fail(); validLease(input.lease);
    assertMigrationRpcFits(input);
    const ctx=await this.#context();
    if(!await verifyMigrationBundle(this.env.SIGNER_PUBLIC_KEY,{names:ctx.names,sourceLease:ctx.sourceLease,targetLeaseId:input.lease.id,targetLeaseEpoch:input.lease.epoch},input.bundle)) fail();
    await this.#identities(ctx.names); const source=await this.#source(ctx.sourceLease);
    if(source.bookmark!==input.bundle.fields.operationsBookmark) fail();
    const gate={...input.lease,contextDigest:ctx.digest}, evidenceDigest=await commit(this.env.CONTEXT_KEY,['cygnus.v2-migration.bound-bundle.v1',input.bundle]);
    await this.env.GATE.reconcileEvidence({...gate,evidenceDigest});
    const result=await this.#validate(input); await this.env.GATE.bindEvidence({...result.gate,evidenceDigest:result.evidenceDigest});
    await this.assertMigration({...input.lease,names:ctx.names});
    return {bound:true,activationAuthorized:false};
  }
  async assertBound(input:{lease:Lease;bundle:SignedMigrationBundle}):Promise<void> {
    const result=await this.#validate(input); await this.env.GATE.assertEvidence({...result.gate,evidenceDigest:result.evidenceDigest});
    await this.assertMigration({...input.lease,names:config(this.env).names});
  }
  /** Historical post-retirement proof; does not prove current source or authorize release. */
  async assertRetiredBound(input:{lease:Lease;bundle:SignedMigrationBundle}):Promise<void> {
    if(!input || !input.bundle) fail();validLease(input.lease);assertMigrationRpcFits(input);
    const ctx=await this.#context();
    if(!await verifyMigrationBundle(this.env.SIGNER_PUBLIC_KEY,{names:ctx.names,sourceLease:ctx.sourceLease,targetLeaseId:input.lease.id,targetLeaseEpoch:input.lease.epoch},input.bundle)) fail();
    const evidenceDigest=await commit(this.env.CONTEXT_KEY,['cygnus.v2-migration.bound-bundle.v1',input.bundle]);
    await this.env.GATE.assertRetirementEvidence({...input.lease,contextDigest:ctx.digest,evidenceDigest});
  }
  /** Exact bound-bundle link and one-shot dispatch claim. Does not authorize activation. */
  async claimSchedulerIndex(source:{lease:Lease;bundle:SignedMigrationBundle;anchor:string;receipt:string;indexClaimId:string;indexGuardTag:string;priorIndexClaimId?:string;priorIndexPostDigest?:string}):Promise<{claimed:true;activationAuthorized:false}> {
    let input:typeof source;try{input=structuredClone(source);}catch{return fail();}
    if(!input||!input.bundle||!ident(input.indexClaimId)||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.indexGuardTag))fail();validLease(input.lease);assertMigrationRpcFits(input);
    const ctx=await this.#context(),expected=authorityConfig(this.env),scheduler=await verifyMigrationEvidence(input.anchor,input.receipt,expected);
    if(scheduler.sourceOperationsIdentity!==ctx.names.sourceOpsNamespace||scheduler.migrationId!==ctx.names.migrationId||scheduler.epoch!==ctx.sourceLease.epoch||scheduler.admissionId!==ctx.sourceLease.id||scheduler.operationsBookmark!==input.bundle.fields?.operationsBookmark)fail();
    const signerKeys=await Promise.all([this.env.ANCHOR_PUBLIC_KEY,this.env.RECEIPT_PUBLIC_KEY].map(signerFingerprint));
    if(new Set([...ctx.fingerprints,...signerKeys]).size!==5)fail();
    if(!await verifyMigrationBundle(this.env.SIGNER_PUBLIC_KEY,{names:ctx.names,sourceLease:ctx.sourceLease,targetLeaseId:input.lease.id,targetLeaseEpoch:input.lease.epoch},input.bundle))fail();
    const gate={...input.lease,contextDigest:ctx.digest},evidenceDigest=await commit(this.env.CONTEXT_KEY,['cygnus.v2-migration.bound-bundle.v1',input.bundle]);
    const result=await this.env.INDEX_GATE.claimSchedulerIndex({...gate,evidenceDigest,indexClaimId:input.indexClaimId,indexGuardTag:input.indexGuardTag,...(input.priorIndexClaimId===undefined?{}:{priorIndexClaimId:input.priorIndexClaimId,priorIndexPostDigest:input.priorIndexPostDigest})});
    if(!result||result.claimed!==true||result.activationAuthorized!==false)fail();return result;
  }
  /** Verifies the signed captured poststate and records its exact digest under the held lease. */
  async completeSchedulerIndex(source:{lease:Lease;bundle:SignedMigrationBundle;anchor:string;receipt:string;indexClaimId:string;indexGuardTag:string;postProof:string}):Promise<{completed:true;postDigest:string;activationAuthorized:false}> {
    let input:typeof source;try{input=structuredClone(source);}catch{return fail();}
    if(!input||!input.bundle||!ident(input.indexClaimId)||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.indexGuardTag)||typeof input.postProof!=='string'||new TextEncoder().encode(input.postProof).length>16384||!/^[0-9a-f]{64}$/.test(this.env.SCHEDULER_OBJECT_ID))fail();validLease(input.lease);assertMigrationRpcFits(input);
    const ctx=await this.#context(),scheduler=await verifyMigrationEvidence(input.anchor,input.receipt,authorityConfig(this.env));
    if(scheduler.sourceOperationsIdentity!==ctx.names.sourceOpsNamespace||scheduler.migrationId!==ctx.names.migrationId||scheduler.epoch!==ctx.sourceLease.epoch||scheduler.admissionId!==ctx.sourceLease.id||scheduler.operationsBookmark!==input.bundle.fields?.operationsBookmark)fail();
    const fingerprints=await Promise.all([this.env.ANCHOR_PUBLIC_KEY,this.env.RECEIPT_PUBLIC_KEY,this.env.INDEX_POST_PUBLIC_KEY].map(signerFingerprint));if(new Set([...ctx.fingerprints,...fingerprints]).size!==6)fail();
    if(!await verifyMigrationBundle(this.env.SIGNER_PUBLIC_KEY,{names:ctx.names,sourceLease:ctx.sourceLease,targetLeaseId:input.lease.id,targetLeaseEpoch:input.lease.epoch},input.bundle))fail();
    if(!await verifyIndexPostProof(input.postProof,this.env.INDEX_POST_PUBLIC_KEY,this.env.SCHEDULER_OBJECT_ID,input.indexClaimId))fail();
    const evidenceDigest=await commit(this.env.CONTEXT_KEY,['cygnus.v2-migration.bound-bundle.v1',input.bundle]),postDigest=await commit(this.env.CONTEXT_KEY,['cygnus.v2-migration.index-poststate.v1',input.postProof]);
    const result=await this.env.INDEX_GATE.completeSchedulerIndex({...input.lease,contextDigest:ctx.digest,evidenceDigest,indexClaimId:input.indexClaimId,indexGuardTag:input.indexGuardTag,indexPostDigest:postDigest});
    if(!result||result.completed!==true||result.activationAuthorized!==false)fail();return {completed:true,postDigest,activationAuthorized:false};
  }
  async assertTargetKey(input:{lease:Lease;bundle:SignedMigrationBundle;kind:'ledger'|'vault';publicKey:string}):Promise<void> {
    if(input?.kind!=='ledger' && input?.kind!=='vault') fail();
    const ctx=await this.#context();
    if(await signerFingerprint(input.publicKey)!==ctx.fingerprints[input.kind==='ledger'?1:2]) fail();
    await this.assertBound({lease:input.lease,bundle:input.bundle});
  }
}
/** Private signer proof: cannot acquire, bind evidence, import, or release. */
export class V2MigrationProof extends WorkerEntrypoint<Env> {
  assertMigration(input:Lease & {names:Names}) { return new MigrationLeaseService(this.env).assertMigration(input); }
  assertSignerKey(input:{lease:Lease;names:Names;publicKey:string}) { return new MigrationLeaseService(this.env).assertSignerKey(input); }
}
/** Private import proof: only checks the already bound exact signed bundle. */
export class V2MigrationImportProof extends WorkerEntrypoint<Env> {
  assertBound(input:{lease:Lease;bundle:SignedMigrationBundle}) { return new MigrationLeaseService(this.env).assertBound(input); }
  assertTargetKey(input:{lease:Lease;bundle:SignedMigrationBundle;kind:'ledger'|'vault';publicKey:string}) { return new MigrationLeaseService(this.env).assertTargetKey(input); }
}
/** Proves only the previously bound signed bundle and still-held target gate. */
export class V2RetiredMigrationProof extends WorkerEntrypoint<Env> {
  assertRetiredBound(input:{lease:Lease;bundle:SignedMigrationBundle}) { return new MigrationLeaseService(this.env).assertRetiredBound(input); }
}
/** Private one-shot claim binding only; no release or activation capability. */
export class V2SchedulerIndexClaim extends WorkerEntrypoint<Env> {
  claim(input:{lease:Lease;bundle:SignedMigrationBundle;anchor:string;receipt:string;indexClaimId:string;indexGuardTag:string;priorIndexClaimId?:string;priorIndexPostDigest?:string}) {return new MigrationLeaseService(this.env).claimSchedulerIndex(input);}
  complete(input:{lease:Lease;bundle:SignedMigrationBundle;anchor:string;receipt:string;indexClaimId:string;indexGuardTag:string;postProof:string}) {return new MigrationLeaseService(this.env).completeSchedulerIndex(input);}
}
/** Private operator service. It cannot release a lease or activate a target. */
export class V2MigrationAdmin extends WorkerEntrypoint<Env> {
  acquire(input:{id:string;capability:string}) { return new MigrationLeaseService(this.env).acquire(input); }
  bindEvidence(input:{lease:Lease;bundle:SignedMigrationBundle}) { return new MigrationLeaseService(this.env).bindEvidence(input); }
}
export default {fetch():Response{return new Response('Not Found',{status:404});}};
