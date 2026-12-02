import { bindings, defineConfig, exports } from 'cf/config';
export default defineConfig({ worker: {
  name: 'cygnus-v2-control', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: {
    ControlState: exports.durableObject({ storage: 'sqlite' }),
    V2VaultStopUpgrade: exports.worker(), V2VaultRunningFinishUpgrade: exports.worker(), V2VaultRunningAdmissions: exports.worker(), V2GuardedSealUpgrade: exports.worker(), V2GenerationSealUpgrade: exports.worker(), V2SchedulerAdmissions: exports.worker(), V2SchedulerRunningAdmissions: exports.worker(), V2SchedulerFinishUpgrade: exports.worker(), V2SchedulerStopUpgrade: exports.worker(), V2SchedulerProof: exports.worker(),
    V2IssuerAdmissions: exports.worker(), V2IssuerProof: exports.worker(),
    V2VaultAdmissions: exports.worker(), V2VaultProof: exports.worker(), V2IdentityAdmissions: exports.worker(), V2IdentityProof: exports.worker(),
    V2OperationsRestore: exports.worker(), V2RestoreObservation: exports.worker(),
    V2OperationsBootstrap: exports.worker(), V2MigrationGate: exports.worker(), V2MigrationLeaseProof: exports.worker(), V2SchedulerIndexGate: exports.worker(), V2LegacyAdmissionImport: exports.worker(), V2QuarantineImport: exports.worker(), V2AdmissionCompactor: exports.worker(), V2RetiredCheckpointContext: exports.worker(), V2RetiredCheckpointPrepared: exports.worker(), V2RetiredCheckpointFinal: exports.worker(), V2RetiredCheckpointAdmin: exports.worker(),
  },
  env: {
    RUNNING_FINISH_UPGRADE_ENABLED:bindings.text('false'),
    GUARDED_SEAL_UPGRADE_ENABLED:bindings.text('false'),VAULT_RUNNING_FINISH_UPGRADE_ENABLED:bindings.text('false'),VAULT_STOP_UPGRADE_ENABLED:bindings.text('false'),VAULT_STOP_PUBLIC_KEY:bindings.text(''),VAULT_STOP_OBJECT_ID:bindings.text(''),VAULT_LOCAL_FENCE:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'VaultV2LocalFence'}),
    GENERATION_SEAL_UPGRADE_ENABLED:bindings.text('false'),GENERATION_SEAL_PUBLIC_KEY:bindings.text(''),GENERATION_AUTHORITY_ID:bindings.text(''),GENERATION_SOURCE_ROOT:bindings.text(''),GENERATION:bindings.text(''),GENERATION_SEAL:bindings.worker({worker:'cygnus-v2-generation-unconfigured',exportName:'GenerationSeal'}),
    SCHEDULER_STOP_UPGRADE_ENABLED:bindings.text('false'),SCHEDULER_STOP_PUBLIC_KEY:bindings.text(''),SCHEDULER_STOP_OBJECT_ID:bindings.text(''),
    SCHEDULER_LOCAL_FENCE:bindings.worker({worker:'cygnus-rotation-v2',exportName:'SchedulerV2LocalFence'}),
    CONTROL: bindings.durableObject({ worker: 'cygnus-v2-control', exportName: 'ControlState' }), CONTROL_ARCHIVE: bindings.r2({ name: 'cygnus-v2-control-journal-placeholder' }),
    HISTORY: bindings.worker({ worker: 'cygnus-v2-history-authority', exportName: 'V2HistoryRecorder' }),
    RETIRED_PROOF: bindings.worker({worker:'cygnus-v2-migration-lease-unconfigured',exportName:'V2RetiredMigrationProof'}),
    RETIREMENT_WITNESS: bindings.worker({worker:'cygnus-v2-retirement-witness-unconfigured',exportName:'RetirementWitness'}),
    QUARANTINE_WITNESS: bindings.worker({worker:'cygnus-v2-retirement-witness-unconfigured',exportName:'QuarantineReader'}),
    RETIRED_CHECKPOINT_ENABLED:bindings.text('false'), RETIRED_CHECKPOINT_SCHEDULER_ID:bindings.text(''), RETIRED_CHECKPOINT_PUBLIC_KEY:bindings.text(''), RETIRED_CHECKPOINT_EXPORT:bindings.worker({worker:'cygnus-retired-history-export-unconfigured',exportName:'RetiredHistoryExport'}), RETIRED_CHECKPOINT_SEAL:bindings.worker({worker:'cygnus-scheduler-v2-unconfigured',exportName:'SchedulerV2RetiredSealObservation'}),
    QUARANTINE_SEED_ENABLED:bindings.text('false'), QUARANTINE_SEED_RETIREMENT_ID:bindings.text(''),
    QUARANTINE_IMPORT_ENABLED:bindings.text('false'), QUARANTINE_SOURCE_NAMESPACE:bindings.text(''),
    CONTROL_ID: bindings.text(''), TARGET_NAMESPACE: bindings.text(''), HISTORY_KEY: bindings.secret(), ADMISSION_KEY: bindings.secret(), ADMISSION_INDEX_KEY: bindings.secret(), ADMISSION_COMPACTION_ENABLED: bindings.text('false'),
  },
} });
