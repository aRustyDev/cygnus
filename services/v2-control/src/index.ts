import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2OperationsControl, LegacyOperationsInventory, type LocalStopProof, type VaultStopProof, type GenerationSealProof, type GuardedGenerationSealProof, type DrainedGenerationSealProof, type SchedulerAdmission, type QuarantineInput, type RetiredExportStart, type SeedIdentity, type MultiQuarantineObservation } from '../../shared/v2-operations-control';
import type { SignedMigrationBundle } from '../../ledger-v2/src/migration-signer';
import type { Candidate } from '../../v2-generation-verified-target/src/closure';
type LegacyInput={lease:{id:string;epoch:number;capability:string};bundle:SignedMigrationBundle;retirementId:string;offset:number};

interface Env {
  LEGACY_INVENTORY_ENABLED:string; LEGACY_INVENTORY_KEY:string; LEGACY_INVENTORY_JOURNAL:R2Bucket;
  LEGACY_INVENTORY_CAPTURE:ConstructorParameters<typeof LegacyOperationsInventory>[2];
  LEGACY_INVENTORY_SOURCE:ConstructorParameters<typeof LegacyOperationsInventory>[3];
  DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED:string; DRAINED_BRIDGE_OBJECT_ID:string; DRAINED_VAULT_ID:string; DRAINED_STAGE_KEY_ID:string; DRAINED_BRIDGE_RECEIPT_KEY_ID:string;
  SOURCE_ADMISSION_INVENTORY_ENABLED:string; DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED:string;
  SOURCE_ADMISSION_CLOSURE:{observe(input:Candidate):Promise<{retained:true;sourceCurrentVerified:false;quiescenceVerified:false;activationAuthorized:false}>};
  DRAINED_SOURCE_ADMISSION_CLOSURE:{observe(input:Candidate):Promise<{format:'cygnus.generation-source.drained-pause-closure.v1';retained:true;sourceCurrentVerified:false;quiescenceVerified:false;activationAuthorized:false}>};
  VAULT_LOCAL_FENCE:{stop(input:{epoch:number}):Promise<VaultStopProof>};
  COMPLETED_CLAIMS_SEAL_UPGRADE_ENABLED:string; GUARDED_SEAL_UPGRADE_ENABLED:string; VAULT_RUNNING_FINISH_UPGRADE_ENABLED:string; VAULT_STOP_UPGRADE_ENABLED:string; VAULT_STOP_PUBLIC_KEY:string; VAULT_STOP_OBJECT_ID:string;
  GENERATION_SEAL:{seal(input:{controlId:string;targetNamespace:string;controlEpoch:number}):Promise<GenerationSealProof>;sealGuarded(input:{controlId:string;targetNamespace:string;controlEpoch:number;vaultStop:VaultStopProof}):Promise<GuardedGenerationSealProof>;sealGuardedCompletedClaims(input:{controlId:string;targetNamespace:string;controlEpoch:number;vaultStop:VaultStopProof}):Promise<GuardedGenerationSealProof>};
  GENERATION_SEAL_UPGRADE_ENABLED:string; GENERATION_SEAL_PUBLIC_KEY:string; GENERATION_AUTHORITY_ID:string; GENERATION_SOURCE_ROOT:string; GENERATION:string;
  SCHEDULER_LOCAL_FENCE:{stop(input:{epoch:number}):Promise<LocalStopProof>};
  SCHEDULER_TRIGGER_FENCE:{stop(input:{epoch:number}):Promise<LocalStopProof>};
  SCHEDULER_TRIGGER_STOP_PUBLIC_KEY:string; SCHEDULER_TRIGGER_STOP_UPGRADE_ENABLED:string;
  SCHEDULER_STOP_PUBLIC_KEY:string; SCHEDULER_STOP_OBJECT_ID:string; SCHEDULER_STOP_UPGRADE_ENABLED:string;
  RUNNING_FINISH_UPGRADE_ENABLED:string;
  CONTROL: DurableObjectNamespace<ControlState>; CONTROL_ARCHIVE: R2Bucket; CONTROL_ID: string; TARGET_NAMESPACE: string; HISTORY_KEY: string; ADMISSION_KEY: string; ADMISSION_INDEX_KEY:string; ADMISSION_COMPACTION_ENABLED:string;
  QUARANTINE_IMPORT_ENABLED:string; QUARANTINE_SOURCE_NAMESPACE:string; QUARANTINE_SEED_ENABLED:string; QUARANTINE_SEED_RETIREMENT_ID:string; QUARANTINE_WITNESS:{read(input:{retirementId:string}):Promise<{retained:true;provisional:true;sourceNamespace:string;retirementId:string;commitment:string;unresolvedAdmissions:Array<{id:string;epoch:number;kind:string}>;quiescenceVerified:false;externalWriterFenceVerified:false;credentialFenceVerified:false;currentSourceVerified:false;restoreAuthorized:false;importAuthorized:false;activationAuthorized:false}>};
  MULTI_SEED_ENABLED:string;MULTI_IMPORT_ENABLED:string;MULTI_ROWS_KEY:string;MULTI_SOURCE_CONTROL_ID:string;MULTI_SOURCE_NAMESPACE:string;MULTI_SOURCE_OBJECT_ID:string;MULTI_PAUSE_SEQUENCE:string;MULTI_PAUSE_HEAD:string;MULTI_INVENTORY:{readV2():Promise<MultiQuarantineObservation>};
  HISTORY: { current(): Promise<{ revision:number;digest:string;anchorId:string;restoreAuthorized:false } | {format:'cygnus.v2-control.quarantine-seed.v1'|'cygnus.v2-control.multi-quarantine-seed.v1';digest:string;anchorId:string;identity:SeedIdentity;activationAuthorized:false}> };
  RETIRED_CHECKPOINT_ENABLED:string; RETIRED_CHECKPOINT_SCHEDULER_ID:string; RETIRED_CHECKPOINT_PUBLIC_KEY:string; RETIRED_CHECKPOINT_EXPORT:{readStart(input:{exportId:string}):Promise<RetiredExportStart>}; RETIRED_CHECKPOINT_SEAL:{observe(input:{exportId:string}):Promise<{proof:string;objectId:string;exportId:string;projection:string;importHead:string;preparedSeq:number;preparedHead:string;activationAuthorized:false;restoreAuthorized:false}>}; RETIRED_MULTI_CHECKPOINT_SEAL?:{observe(input:{exportId:string}):Promise<{proof:string;objectId:string;exportId:string;projection:string;importHead:string;preparedSeq:number;preparedHead:string;activationAuthorized:false;restoreAuthorized:false}>};
  RETIRED_PROOF:{assertRetiredBound(input:{lease:LegacyInput['lease'];bundle:SignedMigrationBundle}):Promise<void>};
  RETIREMENT_WITNESS:{observe(input:{retirementId:string;bundle:SignedMigrationBundle}):Promise<{observed:true;unresolvedAdmissions:number;topologyVerified:false;quiescenceVerified:false;externalWriterFenceVerified:false;credentialFenceVerified:false;currentSourceVerified:false;restoreAuthorized:false;importAuthorized:false;activationAuthorized:false}>};
}
export class ControlState extends DurableObject<Env> {
  #control: V2OperationsControl;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#control = new V2OperationsControl(ctx.storage, env.CONTROL_ARCHIVE, env.HISTORY,
      { drainedClaimsEnabled:env.DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED==='true',drainedBridgeObjectId:env.DRAINED_BRIDGE_OBJECT_ID,drainedVaultId:env.DRAINED_VAULT_ID,drainedStageKeyId:env.DRAINED_STAGE_KEY_ID,drainedBridgeReceiptKeyId:env.DRAINED_BRIDGE_RECEIPT_KEY_ID,vaultStopPublicKey:env.VAULT_STOP_PUBLIC_KEY,vaultStopObjectId:env.VAULT_STOP_OBJECT_ID,generationSealPublicKey:env.GENERATION_SEAL_PUBLIC_KEY,generationAuthorityId:env.GENERATION_AUTHORITY_ID,generationSourceRoot:env.GENERATION_SOURCE_ROOT,generation:Number(env.GENERATION),schedulerStopPublicKey:env.SCHEDULER_STOP_PUBLIC_KEY,schedulerStopTriggerPublicKey:env.SCHEDULER_TRIGGER_STOP_PUBLIC_KEY,schedulerStopObjectId:env.SCHEDULER_STOP_OBJECT_ID,controlId: env.CONTROL_ID, targetNamespace: env.TARGET_NAMESPACE, historyKey: env.HISTORY_KEY, admissionKey: env.ADMISSION_KEY, indexKey: env.ADMISSION_INDEX_KEY,...(env.QUARANTINE_SEED_ENABLED==='true'?{quarantineSeed:{sourceNamespace:env.QUARANTINE_SOURCE_NAMESPACE,retirementId:env.QUARANTINE_SEED_RETIREMENT_ID,...(env.MULTI_SEED_ENABLED==='true'?{v2:{controlId:env.MULTI_SOURCE_CONTROL_ID,targetNamespace:env.MULTI_SOURCE_NAMESPACE,objectId:env.MULTI_SOURCE_OBJECT_ID,pauseSequence:Number(env.MULTI_PAUSE_SEQUENCE),pauseHead:env.MULTI_PAUSE_HEAD}}:{})},...(env.MULTI_SEED_ENABLED==='true'?{multiRowsKey:env.MULTI_ROWS_KEY}:{})}:{}) },
      {assertRetiredBound:input=>env.RETIRED_PROOF.assertRetiredBound(input),observe:input=>env.RETIREMENT_WITNESS.observe(input)},
      {sourceNamespace:env.QUARANTINE_SOURCE_NAMESPACE,read:input=>env.QUARANTINE_WITNESS.read(input)},
      {schedulerObjectId:()=>env.RETIRED_CHECKPOINT_SCHEDULER_ID,readStart:input=>env.RETIRED_CHECKPOINT_EXPORT.readStart(input),publicKey:()=>env.RETIRED_CHECKPOINT_PUBLIC_KEY,observe:input=>env.RETIRED_CHECKPOINT_SEAL.observe(input),...(env.RETIRED_MULTI_CHECKPOINT_SEAL?{observeMulti:(input:{exportId:string})=>env.RETIRED_MULTI_CHECKPOINT_SEAL!.observe(input)}:{})},
      {readV2:()=>env.MULTI_INVENTORY.readV2()});
  }
  bootstrap() { return this.#control.bootstrap(); }
  private legacyInventory() {
    if (this.env.LEGACY_INVENTORY_ENABLED !== 'true' || [this.env.HISTORY_KEY,this.env.ADMISSION_KEY,this.env.ADMISSION_INDEX_KEY].includes(this.env.LEGACY_INVENTORY_KEY)) throw Error('retired Operations inventory disabled');
    return new LegacyOperationsInventory(this.ctx.storage,this.env.LEGACY_INVENTORY_JOURNAL,this.env.LEGACY_INVENTORY_CAPTURE,this.env.LEGACY_INVENTORY_SOURCE,this.#control,{controlId:this.env.CONTROL_ID,sourceNamespace:this.env.QUARANTINE_SOURCE_NAMESPACE,targetNamespace:this.env.TARGET_NAMESPACE,key:this.env.LEGACY_INVENTORY_KEY});
  }
  async importLegacyInventory(input:Parameters<LegacyOperationsInventory['import']>[0]) {
    try { return await this.legacyInventory().import(input); }
    catch (error) {
      const message = error instanceof Error ? error.message : '';
      const reason = /^conflict: retired Operations inventory (capture differs|quarantine proof differs|source differs|local state missing|local state differs|journal or source differs|unavailable)$/.test(message) ? message : 'operation failed';
      console.error(JSON.stringify({ event: 'legacy_operations_inventory_import_failed', reason }));
      throw error;
    }
  }
  async importLegacyInventoryWithStatus(input:Parameters<LegacyOperationsInventory['import']>[0]) {
    try { return await this.importLegacyInventory(input); }
    catch (error) {
      const message = error instanceof Error ? error.message : '';
      const known = /^conflict: retired Operations inventory (capture differs|quarantine proof differs|source differs|local state missing|local state differs|journal or source differs|unavailable)$/.test(message);
      return { imported: false as const, reason: known ? message : 'operation failed', activationAuthorized: false as const, restoreAuthorized: false as const };
    }
  }
  verifyLegacyInventory(input:Parameters<LegacyOperationsInventory['verify']>[0]) { return this.legacyInventory().verify(input); }
  legacyInventoryContext(input:Parameters<LegacyOperationsInventory['context']>[0]) { return this.legacyInventory().context(input); }
  legacyIdentityRegistry(input:Parameters<LegacyOperationsInventory['identityRegistry']>[0]) { return this.legacyInventory().identityRegistry(input); }
  enableAdmissionIndex(){if(this.env.ADMISSION_COMPACTION_ENABLED!=='true')throw Error('admission compaction disabled');return this.#control.enableAdmissionIndex();}
  compactAdmission(input:{id:string}){if(this.env.ADMISSION_COMPACTION_ENABLED!=='true')throw Error('admission compaction disabled');return this.#control.compactAdmission(input);}
  runningEpoch() { return this.#control.runningEpoch(); }
  fencedAbsentScheduler(input:{id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#control.fencedAbsentScheduler(input); }
  fencedAbsentVault(input:{id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#control.fencedAbsentVault(input); }
  fencedAbsentIssuer(input:{id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#control.fencedAbsentIssuer(input); }
  beginScheduler(input: { id: string; kind: string; capability: string; expectedEpoch:number }) { return this.#control.beginScheduler(input); }
  runningSchedulerEpoch() { return this.#control.runningSchedulerEpoch(); }
  beginSchedulerRunning(input: {id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#control.beginSchedulerRunning(input); }
  assertSchedulerRunning(input: SchedulerAdmission) { return this.#control.assertSchedulerRunning(input); }
  finishScheduler(input: SchedulerAdmission) { return this.#control.finishScheduler(input); }
  finishSchedulerRunning(input: SchedulerAdmission) { return this.#control.finishSchedulerRunning(input); }
  enableSchedulerRunningFinish() { return this.#control.enableSchedulerRunningFinish(); }
  assertScheduler(input: SchedulerAdmission) { return this.#control.assertScheduler(input); }
  assertHistory(input: SchedulerAdmission) { return this.#control.assertHistory(input); }
  assertAuditRead(input: SchedulerAdmission) { return this.#control.assertAuditRead(input); }
  assertAuditDelivery(input: SchedulerAdmission) { return this.#control.assertAuditDelivery(input); }
  assertHistoryReconcile(input: SchedulerAdmission) { return this.#control.assertSchedulerReconcile(input); }
  beginIssuer(input: { id: string; kind: string; capability: string; expectedEpoch:number }) { return this.#control.beginIssuer(input); }
  assertIssuer(input: SchedulerAdmission) { return this.#control.assertIssuer(input); }
  assertIssuerReconcile(input: SchedulerAdmission) { return this.#control.assertIssuerReconcile(input); }
  finishIssuer(input: SchedulerAdmission) { return this.#control.finishIssuer(input); }
  lookupScheduler(input: {id:string;kind:string;capability:string}) { return this.#control.lookupScheduler(input); }
  cancelScheduler(input: {id:string;kind:string;capability:string}) { return this.#control.cancelScheduler(input); }
  lookupIssuer(input: {id:string;kind:string;capability:string}) { return this.#control.lookupIssuer(input); }
  cancelIssuer(input: {id:string;kind:string;capability:string}) { return this.#control.cancelIssuer(input); }
  cancelSchedulerUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { return this.#control.cancelSchedulerUnderRestore(input); }
  cancelIssuerUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { return this.#control.cancelIssuerUnderRestore(input); }
  beginVault(input: { id: string; kind: string; capability: string; expectedEpoch:number }) { return this.#control.beginVault(input); }
  runningVaultEpoch() { return this.#control.runningVaultEpoch(); }
  beginVaultRunning(input:{id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#control.beginVaultRunning(input); }
  assertVaultRunning(input:SchedulerAdmission) { return this.#control.assertVaultRunning(input); }
  finishVaultRunning(input:SchedulerAdmission) { return this.#control.finishVaultRunning(input); }
  enableGuardedGenerationSeal() { if(this.env.GUARDED_SEAL_UPGRADE_ENABLED!=='true')throw Error('guarded seal upgrade disabled');return this.#control.enableGuardedGenerationSeal(); }
  enableVaultRunningFinish() { if(this.env.VAULT_RUNNING_FINISH_UPGRADE_ENABLED!=='true')throw Error('vault running finish upgrade disabled');return this.#control.enableVaultRunningFinish(); }

  beginIdentity(input: {id:string;kind:string;capability:string;expectedEpoch:number}) {return this.#control.beginIdentity(input);}
  assertIdentity(input:SchedulerAdmission) {return this.#control.assertIdentity(input);}
  finishIdentity(input:SchedulerAdmission) {return this.#control.finishIdentity(input);}
  lookupIdentity(input:{id:string;kind:string;capability:string}) {return this.#control.lookupIdentity(input);}
  reconcileIdentity(input:{id:string;kind:string;capability:string}) {return this.#control.reconcileIdentity(input);}
  assertVault(input: SchedulerAdmission) { return this.#control.assertVault(input); }
  assertVaultReconcile(input: SchedulerAdmission) { return this.#control.assertVaultReconcile(input); }
  finishVault(input: SchedulerAdmission) { return this.#control.finishVault(input); }
  lookupVault(input: {id:string;kind:string;capability:string}) { return this.#control.lookupVault(input); }
  cancelVault(input: {id:string;kind:string;capability:string}) { return this.#control.cancelVault(input); }
  cancelVaultUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { return this.#control.cancelVaultUnderRestore(input); }
  reconcileScheduler(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.#control.reconcileScheduler(input); }
  reconcileIssuer(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.#control.reconcileIssuer(input); }
  reconcileVault(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.#control.reconcileVault(input); }
  status() { return this.#control.status(); }
  async historicalAdmissionInventory(input:{pauseSequence:number;pauseHead:string}) {
    if(this.env.SOURCE_ADMISSION_INVENTORY_ENABLED!=='true')throw Error('historical admission inventory disabled');
    return {...await this.#control.historicalAdmissionInventory(input),objectId:this.ctx.id.toString()};
  }
  async historicalDrainedAdmissionInventory(source:{pauseSequence:number;pauseHead:string;objectId:string;candidate:Candidate}) {
    const pinned=drainedSourceConfig(this.env);if(pinned.values[0]!=='true')throw Error('drained historical admission inventory disabled');
    const input=structuredClone(source),c=input?.candidate,p=c?.priorTarget,objectId=this.ctx.id.toString();
    if(!input||Object.keys(input).sort().join(',')!=='candidate,objectId,pauseHead,pauseSequence'||input.objectId!==objectId||!c||c.pauseEvidence!==input.pauseHead||c.authorityId!==this.env.GENERATION_AUTHORITY_ID||c.sourceRoot!==this.env.GENERATION_SOURCE_ROOT||!p||p.controlId!==this.env.CONTROL_ID||p.targetNamespace!==this.env.TARGET_NAMESPACE||p.vaultObjectId!==this.env.VAULT_STOP_OBJECT_ID||p.generation!==Number(this.env.GENERATION))throw Error('historical admission inventory unavailable');
    await verifyDrainedSourceClosure(pinned.closure,c);assertDrainedSourceConfig(this.env,pinned);
    const request={pauseSequence:input.pauseSequence,pauseHead:input.pauseHead},value=await this.#control.historicalDrainedAdmissionInventory(request);
    assertDrainedSourceConfig(this.env,pinned);
    if(value.epoch!==p.controlEpoch+1)throw Error('historical admission inventory differs');
    await verifyDrainedSourceClosure(pinned.closure,c);assertDrainedSourceConfig(this.env,pinned);
    const after=await this.#control.historicalDrainedAdmissionInventory(request);
    assertDrainedSourceConfig(this.env,pinned);if(JSON.stringify(after)!==JSON.stringify(value))throw Error('historical admission inventory changed');
    return {...after,objectId};
  }
  schedulerStopStatus() { return this.#control.schedulerStopStatus(); }
  enableVaultStop() { if(this.env.VAULT_STOP_UPGRADE_ENABLED!=='true')throw new Error('vault stop upgrade disabled');return this.#control.enableVaultStop(); }
  pauseAfterVaultAndGuardedGeneration(vault:VaultStopProof,stop:LocalStopProof,seal:GuardedGenerationSealProof) { return this.#control.pauseAfterVaultAndGuardedGeneration(vault,stop,seal); }
  pauseAfterVaultAndGeneration(vault:VaultStopProof,stop:LocalStopProof,seal:GenerationSealProof) { return this.#control.pauseAfterVaultAndGeneration(vault,stop,seal); }
  enableDrainedClaimsSeal() { if(this.env.DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED!=='true')throw new Error('drained claims seal upgrade disabled');return this.#control.enableDrainedClaimsSeal(); }
  pauseAfterDrainedGeneration(vault:VaultStopProof,stop:LocalStopProof,seal:DrainedGenerationSealProof) { if(this.env.DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED!=='true')throw new Error('drained claims seal upgrade disabled');return this.#control.pauseAfterDrainedGeneration(vault,stop,seal); }
  enableCompletedClaimsSeal() { if(this.env.COMPLETED_CLAIMS_SEAL_UPGRADE_ENABLED!=='true')throw new Error('completed claims seal upgrade disabled');return this.#control.enableCompletedClaimsSeal(); }
  enableGenerationSeal() { if(this.env.GENERATION_SEAL_UPGRADE_ENABLED!=='true')throw new Error('generation seal upgrade disabled');if(!/^[1-9][0-9]*$/.test(this.env.GENERATION)||!Number.isSafeInteger(Number(this.env.GENERATION)))throw new Error('generation unavailable');return this.#control.enableGenerationSeal(); }
  pauseAfterGenerationSeal(stop:LocalStopProof,seal:GenerationSealProof) { return this.#control.pauseAfterGenerationSeal(stop,seal); }
  enableSchedulerStop() { if(this.env.SCHEDULER_STOP_UPGRADE_ENABLED!=='true')throw new Error('Scheduler stop upgrade disabled');return this.#control.enableSchedulerStop(); }
  enableSchedulerTriggerStop() { if(this.env.SCHEDULER_TRIGGER_STOP_UPGRADE_ENABLED!=='true')throw new Error('Scheduler trigger-stop upgrade disabled');return this.#control.enableSchedulerTriggerStop(); }
  pauseAfterSchedulerStop(input:LocalStopProof) { return this.#control.pauseAfterSchedulerStop(input); }
  pause() { return this.#control.pause(); }
  acquireMigration(input: {id:string;capability:string;contextDigest:string}) { return this.#control.acquireMigration(input); }
  assertMigration(input: {id:string;capability:string;contextDigest:string;epoch?:number}) { return this.#control.assertMigration(input); }
  bindMigrationEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#control.bindMigrationEvidence(input); }
  assertMigrationEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#control.assertMigrationEvidence(input); }
  assertRetirementEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#control.assertRetirementEvidence(input); }
  claimSchedulerIndex(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string;indexClaimId:string;indexGuardTag:string;priorIndexClaimId?:string;priorIndexPostDigest?:string}) {return this.#control.claimSchedulerIndex(input);}
  completeSchedulerIndex(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string;indexClaimId:string;indexGuardTag:string;indexPostDigest:string}) {return this.#control.completeSchedulerIndex(input);}
  importLegacyAdmissions(input:LegacyInput) { return this.#control.importLegacyAdmissions(input); }
  importQuarantinedAdmissions(input:QuarantineInput){if(this.env.QUARANTINE_IMPORT_ENABLED!=='true')throw Error('quarantine import disabled');return this.#control.importQuarantinedAdmissions(input);}
  assertQuarantineImported(input:Parameters<V2OperationsControl['assertQuarantineImported']>[0]){if(this.env.QUARANTINE_IMPORT_ENABLED!=='true')throw Error('quarantine import disabled');return this.#control.assertQuarantineImported(input);}
  importMultiSourceAdmissions(input:Parameters<V2OperationsControl['importMultiSourceAdmissions']>[0]){if(this.env.MULTI_IMPORT_ENABLED!=='true')throw Error('multi-source import disabled');return this.#control.importMultiSourceAdmissions(input);}
  assertSourceV2Imported(input:Parameters<V2OperationsControl['assertSourceV2Imported']>[0]){if(this.env.MULTI_IMPORT_ENABLED!=='true')throw Error('multi-source import disabled');return this.#control.assertSourceV2Imported(input);}
  assertMultiQuarantineImported(input:Parameters<V2OperationsControl['assertMultiQuarantineImported']>[0]){if(this.env.MULTI_IMPORT_ENABLED!=='true'||this.env.QUARANTINE_IMPORT_ENABLED!=='true')throw Error('multi-source import disabled');return this.#control.assertMultiQuarantineImported(input);}
  captureRetiredCheckpointContext(input:Parameters<V2OperationsControl['captureRetiredCheckpointContext']>[0]){if(this.env.RETIRED_CHECKPOINT_ENABLED!=='true')throw Error('retired checkpoint disabled');return this.#control.captureRetiredCheckpointContext(input);}
  captureRetiredMultiCheckpointContext(input:Parameters<V2OperationsControl['captureRetiredMultiCheckpointContext']>[0]){if(this.env.RETIRED_CHECKPOINT_ENABLED!=='true'||this.env.MULTI_IMPORT_ENABLED!=='true'||this.env.QUARANTINE_IMPORT_ENABLED!=='true')throw Error('multi-source checkpoint disabled');return this.#control.captureRetiredMultiCheckpointContext(input);}
  prepareRetiredCheckpoint(input:Parameters<V2OperationsControl['prepareRetiredCheckpoint']>[0]){if(this.env.RETIRED_CHECKPOINT_ENABLED!=='true')throw Error('retired checkpoint disabled');return this.#control.prepareRetiredCheckpoint(input);}
  assertRetiredPrepared(input:Parameters<V2OperationsControl['assertRetiredPrepared']>[0]){if(this.env.RETIRED_CHECKPOINT_ENABLED!=='true')throw Error('retired checkpoint disabled');return this.#control.assertRetiredPrepared(input);}
  completeRetiredCheckpoint(input:Parameters<V2OperationsControl['completeRetiredCheckpoint']>[0]){if(this.env.RETIRED_CHECKPOINT_ENABLED!=='true')throw Error('retired checkpoint disabled');return this.#control.completeRetiredCheckpoint(input);}
  observeRetiredCheckpointFinal(input:Parameters<V2OperationsControl['observeRetiredCheckpointFinal']>[0]){if(this.env.RETIRED_CHECKPOINT_ENABLED!=='true')throw Error('retired checkpoint disabled');return this.#control.observeRetiredCheckpointFinal(input);}
  reconcileMigrationEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#control.reconcileMigrationEvidence(input); }
  acquireRestore(input: { id: string; expectedRevision: number; expectedDigest: string }) { return this.#control.acquireRestore(input); }
  assertRestore(input: { id: string; epoch: number }) { return this.#control.assertRestore(input); }
}
/** Historical, bounded evidence only; it cannot admit or resolve work. */
const drainedSourceKeys=['DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED','DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED','CONTROL_ID','TARGET_NAMESPACE','GENERATION_AUTHORITY_ID','GENERATION_SOURCE_ROOT','GENERATION','GENERATION_SEAL_PUBLIC_KEY','VAULT_STOP_OBJECT_ID','VAULT_STOP_PUBLIC_KEY','SCHEDULER_STOP_OBJECT_ID','SCHEDULER_STOP_PUBLIC_KEY','SCHEDULER_TRIGGER_STOP_PUBLIC_KEY','DRAINED_BRIDGE_OBJECT_ID','DRAINED_VAULT_ID','DRAINED_STAGE_KEY_ID','DRAINED_BRIDGE_RECEIPT_KEY_ID','HISTORY_KEY','ADMISSION_KEY','ADMISSION_INDEX_KEY'] as const;
function drainedSourceConfig(env:Env){return {values:drainedSourceKeys.map(key=>env[key]),closure:env.DRAINED_SOURCE_ADMISSION_CLOSURE,archive:env.CONTROL_ARCHIVE,control:env.CONTROL};}
function assertDrainedSourceConfig(env:Env,pinned:ReturnType<typeof drainedSourceConfig>){if(env.DRAINED_SOURCE_ADMISSION_CLOSURE!==pinned.closure||env.CONTROL_ARCHIVE!==pinned.archive||env.CONTROL!==pinned.control||drainedSourceKeys.some((key,i)=>env[key]!==pinned.values[i]))throw Error('historical admission configuration changed');}
async function verifyDrainedSourceClosure(binding:Env['DRAINED_SOURCE_ADMISSION_CLOSURE'],c:Candidate):Promise<void>{let r:Awaited<ReturnType<Env['DRAINED_SOURCE_ADMISSION_CLOSURE']['observe']>>;try{r=await binding.observe(structuredClone(c));}catch{throw Error('historical admission closure unavailable');}if(!r||Object.keys(r).sort().join(',')!=='activationAuthorized,format,quiescenceVerified,retained,sourceCurrentVerified'||r.format!=='cygnus.generation-source.drained-pause-closure.v1'||r.retained!==true||r.sourceCurrentVerified!==false||r.quiescenceVerified!==false||r.activationAuthorized!==false)throw Error('historical admission closure unavailable');}
async function observeSourceInventory(env:Env,source:{pauseSequence:number;pauseHead:string;objectId:string;candidate:Candidate},drained:boolean) {
    if((drained?env.DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED:env.SOURCE_ADMISSION_INVENTORY_ENABLED)!=='true')throw Error('historical admission inventory disabled');
    const input=structuredClone(source),c=input?.candidate,p=c?.priorTarget;
    if(!input || Object.keys(input).sort().join(',')!=='candidate,objectId,pauseHead,pauseSequence' || !Number.isSafeInteger(input.pauseSequence) || input.pauseSequence<1 || typeof input.pauseHead!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.pauseHead) || typeof input.objectId!=='string' || !/^[0-9a-f]{64}$/.test(input.objectId) || !c || c.pauseEvidence!==input.pauseHead || c.authorityId!==env.GENERATION_AUTHORITY_ID || c.sourceRoot!==env.GENERATION_SOURCE_ROOT || !p || p.controlId!==env.CONTROL_ID || p.targetNamespace!==env.TARGET_NAMESPACE || p.vaultObjectId!==env.VAULT_STOP_OBJECT_ID || p.generation!==Number(env.GENERATION))throw Error('historical admission inventory unavailable');
    const closure=async()=>{let r:Awaited<ReturnType<Env['SOURCE_ADMISSION_CLOSURE']['observe']>>;try{r=await env.SOURCE_ADMISSION_CLOSURE.observe(structuredClone(c));}catch{throw Error('historical admission closure unavailable');}if(!r||Object.keys(r).sort().join(',')!=='activationAuthorized,quiescenceVerified,retained,sourceCurrentVerified'||r.retained!==true||r.sourceCurrentVerified!==false||r.quiescenceVerified!==false||r.activationAuthorized!==false)throw Error('historical admission closure unavailable');};
    const stub=env.CONTROL.getByName('control');if(stub.id.toString()!==input.objectId)throw Error('historical admission identity differs');
    // The v19 DO performs both closure observations and both state snapshots
    // internally, so a direct binding cannot bypass the closure. Avoid a
    // second full replay here; it adds no cross-request atomicity.
    if(drained){const pinned=drainedSourceConfig(env),value=await stub.historicalDrainedAdmissionInventory(input);assertDrainedSourceConfig(env,pinned);if(stub.id.toString()!==input.objectId||value.objectId!==input.objectId||value.controlId!==env.CONTROL_ID||value.targetNamespace!==env.TARGET_NAMESPACE||value.epoch!==p.controlEpoch+1)throw Error('historical admission inventory differs');return value;}
    const read=()=>stub.historicalAdmissionInventory({pauseSequence:input.pauseSequence,pauseHead:input.pauseHead});
    await closure();const first=await read();
    if(first.objectId!==input.objectId || first.controlId!==env.CONTROL_ID || first.targetNamespace!==env.TARGET_NAMESPACE || first.epoch!==p.controlEpoch+1)throw Error('historical admission inventory differs');
    await closure();const second=await read();
    if(stub.id.toString()!==input.objectId || JSON.stringify(first)!==JSON.stringify(second))throw Error('historical admission inventory changed');
    return first;
}
export class V2SourceAdmissionInventory extends WorkerEntrypoint<Env> {
  async observe(source:{pauseSequence:number;pauseHead:string;objectId:string;candidate:Candidate}){return observeSourceInventory(this.env,source,false);}
}
/** v19 inventory requires the separate, explicitly pinned v19 closure reader. */
export class V2DrainedSourceAdmissionInventory extends WorkerEntrypoint<Env> {
  observe(source:{pauseSequence:number;pauseHead:string;objectId:string;candidate:Candidate}){return observeSourceInventory(this.env,source,true);}
}

/** Quarantine-only maintenance capability; it cannot release or resume. */
export class V2QuarantineImport extends WorkerEntrypoint<Env>{
  import(input:QuarantineInput){return this.env.CONTROL.getByName('control').importQuarantinedAdmissions(input);}
  assertImported(input:Parameters<V2OperationsControl['assertQuarantineImported']>[0]){return this.env.CONTROL.getByName('control').assertQuarantineImported(input);}
}
/** Private historical inventory import; it grants no release or restore. */
export class V2LegacyOperationsInventory extends WorkerEntrypoint<Env>{
  import(input:Parameters<LegacyOperationsInventory['import']>[0]){return this.env.CONTROL.getByName('control').importLegacyInventory(input);}
  importWithStatus(input:Parameters<LegacyOperationsInventory['import']>[0]){return this.env.CONTROL.getByName('control').importLegacyInventoryWithStatus(input);}
  verify(input:Parameters<LegacyOperationsInventory['verify']>[0]){return this.env.CONTROL.getByName('control').verifyLegacyInventory(input);}
  context(input:Parameters<LegacyOperationsInventory['context']>[0]){return this.env.CONTROL.getByName('control').legacyInventoryContext(input);}
  identityRegistry(input:Parameters<LegacyOperationsInventory['identityRegistry']>[0]){return this.env.CONTROL.getByName('control').legacyIdentityRegistry(input);}
}
/** Private maintenance-only v2 source import; no admission or activation. */
export class V2MultiQuarantineImport extends WorkerEntrypoint<Env>{
 import(input:Parameters<V2OperationsControl['importMultiSourceAdmissions']>[0]){return this.env.CONTROL.getByName('control').importMultiSourceAdmissions(input);}
 assertV2Imported(input:Parameters<V2OperationsControl['assertSourceV2Imported']>[0]){return this.env.CONTROL.getByName('control').assertSourceV2Imported(input);}
 assertCombinedImported(input:Parameters<V2OperationsControl['assertMultiQuarantineImported']>[0]){return this.env.CONTROL.getByName('control').assertMultiQuarantineImported(input);}
}
/** Private verifier-only context; it never releases the migration lease. */
export class V2RetiredCheckpointContext extends WorkerEntrypoint<Env>{
  context(input:Parameters<V2OperationsControl['captureRetiredCheckpointContext']>[0]){return this.env.CONTROL.getByName('control').captureRetiredCheckpointContext(input);}
}
export class V2RetiredMultiCheckpointContext extends WorkerEntrypoint<Env>{
  context(input:Parameters<V2OperationsControl['captureRetiredMultiCheckpointContext']>[0]){return this.env.CONTROL.getByName('control').captureRetiredMultiCheckpointContext(input);}
}
export class V2RetiredCheckpointPrepared extends WorkerEntrypoint<Env>{
  assert(input:Parameters<V2OperationsControl['assertRetiredPrepared']>[0]){return this.env.CONTROL.getByName('control').assertRetiredPrepared(input);}
}
export class V2RetiredCheckpointFinal extends WorkerEntrypoint<Env>{
  observe(input:Parameters<V2OperationsControl['observeRetiredCheckpointFinal']>[0]){return this.env.CONTROL.getByName('control').observeRetiredCheckpointFinal(input);}
}
export class V2RetiredCheckpointAdmin extends WorkerEntrypoint<Env>{
  prepare(input:Parameters<V2OperationsControl['prepareRetiredCheckpoint']>[0]){return this.env.CONTROL.getByName('control').prepareRetiredCheckpoint(input);}
  complete(input:Parameters<V2OperationsControl['completeRetiredCheckpoint']>[0]){return this.env.CONTROL.getByName('control').completeRetiredCheckpoint(input);}
}
/** Restricted maintenance capability. It never activates or releases a lease. */
export class V2AdmissionCompactor extends WorkerEntrypoint<Env>{
  enable(){return this.env.CONTROL.getByName('control').enableAdmissionIndex();}
  compact(input:{id:string}){return this.env.CONTROL.getByName('control').compactAdmission(input);}
}
/** Private admission capability; no restore lease access. */
export class V2SchedulerAdmissions extends WorkerEntrypoint<Env> {
  #state() { return this.env.CONTROL.getByName('control'); }
  runningEpoch() { return this.#state().runningEpoch(); }
  fencedAbsent(input: {id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#state().fencedAbsentScheduler(input); }
  begin(input: { id: string; kind: string; capability: string; expectedEpoch:number }) { return this.#state().beginScheduler(input); }
  lookup(input: {id:string;kind:string;capability:string}) { return this.#state().lookupScheduler(input); }
  reconcile(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.#state().reconcileScheduler(input); }
  cancel(input: {id:string;kind:string;capability:string}) { return this.#state().cancelScheduler(input); }
  cancelUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { return this.#state().cancelSchedulerUnderRestore(input); }
  finish(input: SchedulerAdmission) { return this.#state().finishScheduler(input); }
  assertEpoch(input: SchedulerAdmission) { return this.#state().assertScheduler(input); }
}
/** Versioned Scheduler capability; no paused or legacy completion method. */
export class V2SchedulerRunningAdmissions extends WorkerEntrypoint<Env> {
  #state() { return this.env.CONTROL.getByName('control'); }
  runningEpoch() { return this.#state().runningSchedulerEpoch(); }
  begin(input:{id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#state().beginSchedulerRunning(input); }
  finish(input:SchedulerAdmission) { return this.#state().finishSchedulerRunning(input); }
  assertEpoch(input:SchedulerAdmission) { return this.#state().assertSchedulerRunning(input); }
  // No legacy recovery or cancellation shortcut is exposed here.
}
/** Private setup only. Its result does not authorize activation or prove drain. */
export class V2SchedulerFinishUpgrade extends WorkerEntrypoint<Env> {
  enable() { if(this.env.RUNNING_FINISH_UPGRADE_ENABLED!=='true') throw new Error('running finish upgrade disabled');return this.env.CONTROL.getByName('control').enableSchedulerRunningFinish(); }
}
/** Narrow Scheduler admission checks for history and audit observations. */
export class V2SchedulerProof extends WorkerEntrypoint<Env> {
  assertHistory(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertHistory(input); }
  assertAuditRead(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertAuditRead(input); }
  assertAuditDelivery(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertAuditDelivery(input); }
  assertHistoryReconcile(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertHistoryReconcile(input); }
}
/** Private issuer-owned admission; globally exclusive with Scheduler operations. */
export class V2IssuerAdmissions extends WorkerEntrypoint<Env> {
  #state() { return this.env.CONTROL.getByName('control'); }
  runningEpoch() { return this.#state().runningEpoch(); }
  fencedAbsent(input: {id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#state().fencedAbsentIssuer(input); }
  begin(input: { id: string; kind: string; capability: string; expectedEpoch:number }) { return this.#state().beginIssuer(input); }
  lookup(input: {id:string;kind:string;capability:string}) { return this.#state().lookupIssuer(input); }
  reconcile(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.#state().reconcileIssuer(input); }
  cancel(input: {id:string;kind:string;capability:string}) { return this.#state().cancelIssuer(input); }
  cancelUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { return this.#state().cancelIssuerUnderRestore(input); }
  assertEpoch(input: SchedulerAdmission) { return this.#state().assertIssuer(input); }
  finish(input: SchedulerAdmission) { return this.#state().finishIssuer(input); }
}
/** Scheduler receives proof-only access to an issuer admission. */
export class V2IssuerProof extends WorkerEntrypoint<Env> {
  assertEpoch(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertIssuer(input); }
  assertReconcile(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertIssuerReconcile(input); }
}
/** Vault mutations own their own globally exclusive Operations admission. */
export class V2VaultAdmissions extends WorkerEntrypoint<Env> {
  #state() { return this.env.CONTROL.getByName('control'); }
  runningEpoch() { return this.#state().runningEpoch(); }
  fencedAbsent(input: {id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#state().fencedAbsentVault(input); }
  begin(input: { id: string; kind: string; capability: string; expectedEpoch:number }) { return this.#state().beginVault(input); }
  assertEpoch(input: SchedulerAdmission) { return this.#state().assertVault(input); }
  finish(input: SchedulerAdmission) { return this.#state().finishVault(input); }
  lookup(input: {id:string;kind:string;capability:string}) { return this.#state().lookupVault(input); }
  reconcile(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.#state().reconcileVault(input); }
  cancel(input: {id:string;kind:string;capability:string}) { return this.#state().cancelVault(input); }
  cancelUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { return this.#state().cancelVaultUnderRestore(input); }
}
/** Narrow v13 Vault capability: no legacy finish, cancel or reconciliation. */
export class V2VaultRunningAdmissions extends WorkerEntrypoint<Env> {
  #state() { return this.env.CONTROL.getByName('control'); }
  runningEpoch() { return this.#state().runningVaultEpoch(); }
  begin(input:{id:string;kind:string;capability:string;expectedEpoch:number}) { return this.#state().beginVaultRunning(input); }
  assertEpoch(input:SchedulerAdmission) { return this.#state().assertVaultRunning(input); }
  finish(input:SchedulerAdmission) { return this.#state().finishVaultRunning(input); }
  // Uncertain admissions remain fenced until an independently proven recovery
  // protocol exists. Expose explicit denial, not missing RPC methods.
  fencedAbsent(_input:{id:string;kind:string;capability:string;expectedEpoch:number}):never { throw Error('vault running admission recovery unavailable'); }
  reconcile(_input:{id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}):never { throw Error('vault running admission recovery unavailable'); }
  cancel(_input:{id:string;kind:string;capability:string}):never { throw Error('vault running admission recovery unavailable'); }
  cancelUnderRestore(_input:{id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}):never { throw Error('vault running admission recovery unavailable'); }
}
/** A separately authorized upgrade does not establish quiescence. */
export class V2VaultRunningFinishUpgrade extends WorkerEntrypoint<Env> {
  enable() { if(this.env.VAULT_RUNNING_FINISH_UPGRADE_ENABLED!=='true') throw Error('vault running finish upgrade disabled');return this.env.CONTROL.getByName('control').enableVaultRunningFinish(); }
}
/** Vault collaborators can check an admission without authority to finish it. */
export class V2VaultProof extends WorkerEntrypoint<Env> {
  assertEpoch(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertVault(input); }
  assertReconcile(input: SchedulerAdmission) { return this.env.CONTROL.getByName('control').assertVaultReconcile(input); }
}
/** Dedicated identity admission; it cannot mutate or release a restore lease. */
export class V2IdentityAdmissions extends WorkerEntrypoint<Env> {
  #state(){return this.env.CONTROL.getByName('control');}
  runningEpoch(){return this.#state().runningEpoch();}
  begin(input:{id:string;kind:string;capability:string;expectedEpoch:number}){return this.#state().beginIdentity(input);}
  assertEpoch(input:SchedulerAdmission){return this.#state().assertIdentity(input);}
  finish(input:SchedulerAdmission){return this.#state().finishIdentity(input);}
  lookup(input:{id:string;kind:string;capability:string}){return this.#state().lookupIdentity(input);}
  reconcile(input:{id:string;kind:string;capability:string}){return this.#state().reconcileIdentity(input);}
}
/** Proof-only check for the private identity backend and token objects. */
export class V2IdentityProof extends WorkerEntrypoint<Env> {
 assertEpoch(input:SchedulerAdmission){return this.env.CONTROL.getByName('control').assertIdentity(input);}
}
/** Private, separately scoped migration gate. No restore or release methods. */
export class V2MigrationGate extends WorkerEntrypoint<Env> {
  #state() { return this.env.CONTROL.getByName('control'); }
  acquire(input: {id:string;capability:string;contextDigest:string}) { return this.#state().acquireMigration(input); }
  assert(input: {id:string;capability:string;contextDigest:string;epoch?:number}) { return this.#state().assertMigration(input); }
  bindEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#state().bindMigrationEvidence(input); }
  assertEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#state().assertMigrationEvidence(input); }
  assertRetirementEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#state().assertRetirementEvidence(input); }
  reconcileEvidence(input: {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}) { return this.#state().reconcileMigrationEvidence(input); }
}
/** Proof-only migration lease capability; it cannot acquire or modify a lease. */
export class V2MigrationLeaseProof extends WorkerEntrypoint<Env> {
 assert(input:{id:string;epoch:number;capability:string;contextDigest:string}) {return this.env.CONTROL.getByName('control').assertMigration(input);}
}
/** Private claim-only capability; bind solely to the migration link. */
export class V2SchedulerIndexGate extends WorkerEntrypoint<Env>{claimSchedulerIndex(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string;indexClaimId:string;indexGuardTag:string;priorIndexClaimId?:string;priorIndexPostDigest?:string}){return this.env.CONTROL.getByName('control').claimSchedulerIndex(input);}completeSchedulerIndex(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string;indexClaimId:string;indexGuardTag:string;indexPostDigest:string}){return this.env.CONTROL.getByName('control').completeSchedulerIndex(input);}}
/** Bounded metadata staging only. No activation, release, or resolution. */
export class V2LegacyAdmissionImport extends WorkerEntrypoint<Env> {
  stage(input:LegacyInput) { return this.env.CONTROL.getByName('control').importLegacyAdmissions(input); }
}
/** Disabled upgrade only; does not authorize activation or establish drain. */
export class V2SchedulerStopUpgrade extends WorkerEntrypoint<Env> {
  enable(){if(this.env.SCHEDULER_STOP_UPGRADE_ENABLED!=='true')throw new Error('Scheduler stop upgrade disabled');return this.env.CONTROL.getByName('control').enableSchedulerStop();}
}
export class V2SchedulerTriggerStopUpgrade extends WorkerEntrypoint<Env> {
  enable(){if(this.env.SCHEDULER_TRIGGER_STOP_UPGRADE_ENABLED!=='true')throw new Error('Scheduler trigger-stop upgrade disabled');return this.env.CONTROL.getByName('control').enableSchedulerTriggerStop();}
}
export class V2GenerationSealUpgrade extends WorkerEntrypoint<Env> {
  enable(){if(this.env.GENERATION_SEAL_UPGRADE_ENABLED!=='true')throw new Error('generation seal upgrade disabled');return this.env.CONTROL.getByName('control').enableGenerationSeal();}
}
export class V2CompletedClaimsSealUpgrade extends WorkerEntrypoint<Env> {
  enable(){if(this.env.COMPLETED_CLAIMS_SEAL_UPGRADE_ENABLED!=='true')throw new Error('completed claims seal upgrade disabled');return this.env.CONTROL.getByName('control').enableCompletedClaimsSeal();}
}
/** No configured caller; evidence is historical and grants no activation. */
export class V2DrainedClaimsSeal extends WorkerEntrypoint<Env> {
  enable(){if(this.env.DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED!=='true')throw Error('drained claims seal upgrade disabled');return this.env.CONTROL.getByName('control').enableDrainedClaimsSeal();}
  pause(input:{vault:VaultStopProof;stop:LocalStopProof;seal:DrainedGenerationSealProof}){if(this.env.DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED!=='true')throw Error('drained claims seal upgrade disabled');if(!input||Object.keys(input).sort().join(',')!=='seal,stop,vault')throw Error('drained claims input unavailable');return this.env.CONTROL.getByName('control').pauseAfterDrainedGeneration(input.vault,input.stop,input.seal);}
}
/** Disabled v14 upgrade; grants neither activation nor quiescence. */
export class V2GuardedSealUpgrade extends WorkerEntrypoint<Env> {
  enable(){if(this.env.GUARDED_SEAL_UPGRADE_ENABLED!=='true')throw new Error('guarded seal upgrade disabled');return this.env.CONTROL.getByName('control').enableGuardedGenerationSeal();}
}
/** Disabled v12 upgrade; grants neither release nor quiescence. */
export class V2VaultStopUpgrade extends WorkerEntrypoint<Env> {
  enable(){if(this.env.VAULT_STOP_UPGRADE_ENABLED!=='true')throw new Error('vault stop upgrade disabled');return this.env.CONTROL.getByName('control').enableVaultStop();}
}
/** Isolated restore fence; no method can activate or release the lease. */
export class V2OperationsRestore extends WorkerEntrypoint<Env> {
  #state() { return this.env.CONTROL.getByName('control'); }
  status() { return this.#state().status(); }
  async pause() {
    const state=this.#state(),status=await state.schedulerStopStatus();
    if(status.drainedClaimsSealEnabled===true)throw Error('drained claims pause requires dedicated coordinator');
    if(status.enabled && !status.maintenance){const vault=status.vaultStopEnabled?await this.env.VAULT_LOCAL_FENCE.stop({epoch:status.epoch}):null;const stop=await (status.triggerEnabled?this.env.SCHEDULER_TRIGGER_FENCE:this.env.SCHEDULER_LOCAL_FENCE).stop({epoch:status.epoch});if(status.generationEnabled){if(status.guardedSealEnabled){if(!vault)throw Error('Vault stop required');const sealInput={controlId:this.env.CONTROL_ID,targetNamespace:this.env.TARGET_NAMESPACE,controlEpoch:status.epoch,vaultStop:vault};const seal=await (status.completedClaimsSealEnabled?this.env.GENERATION_SEAL.sealGuardedCompletedClaims(sealInput):this.env.GENERATION_SEAL.sealGuarded(sealInput));return state.pauseAfterVaultAndGuardedGeneration(vault,stop,seal);}const seal=await this.env.GENERATION_SEAL.seal({controlId:this.env.CONTROL_ID,targetNamespace:this.env.TARGET_NAMESPACE,controlEpoch:status.epoch});return vault?state.pauseAfterVaultAndGeneration(vault,stop,seal):state.pauseAfterGenerationSeal(stop,seal);}return state.pauseAfterSchedulerStop(stop);}
    return state.pause();
  }
  acquireRestore(input: { id: string; expectedRevision: number; expectedDigest: string }) { return this.#state().acquireRestore(input); }
  assertRestore(input: { id: string; epoch: number }) { return this.#state().assertRestore(input); }
}
export class V2OperationsBootstrap extends WorkerEntrypoint<Env> {
  bootstrap() { return this.env.CONTROL.getByName('control').bootstrap(); }
}
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };

/** Private read-only restore-fence verification. */
export class V2RestoreObservation extends WorkerEntrypoint<Env> {
  assertRestore(input: {id:string;epoch:number}) { return this.env.CONTROL.getByName('control').assertRestore(input); }
}
