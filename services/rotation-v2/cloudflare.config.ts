import { bindings, defineConfig, exports } from 'cf/config';

// This isolated example has no public route, Cron, issuer, Workflow, or
// activation entrypoint. Replace and independently verify every binding before
// using it in an isolated test. Do not point at a v1 Scheduler namespace.
export default defineConfig({ worker: {
  name: 'cygnus-rotation-v2', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { RotationSchedulerV2: exports.durableObject({ storage: 'sqlite' }), SchedulerV2Recovery: exports.worker(), SchedulerV2RestorePreparation: exports.worker(), SchedulerV2RestoreScheduling: exports.worker(), SchedulerV2RestoreSource: exports.worker(), SchedulerV2RestoreReplay: exports.worker(), SchedulerV2ReplaySource: exports.worker(), SchedulerV2IssuerProof: exports.worker(), SchedulerV2SuccessorObservation: exports.worker(), SchedulerV2IssuerClaim: exports.worker(), SchedulerV2Issue: exports.worker(), SchedulerV2Bootstrap: exports.worker(), SchedulerV2IndexObservation: exports.worker(), SchedulerV2IndexGuardPrepare: exports.worker(), SchedulerV2IndexApply: exports.worker(), SchedulerV2IndexClosure: exports.worker(), SchedulerV2ReplacementEvidence: exports.worker(), SchedulerV2Bookmark: exports.worker() },
  env: {
    REPLACEMENT_EVIDENCE_JOB_ID: bindings.text(''),
    INDEX_APPLY_ENABLED:bindings.text('false'),INDEX_COMPLETION_ENABLED:bindings.text('false'),INDEX_CLOSURE_ENABLED:bindings.text('false'),INDEX_POST_PUBLIC_KEY:bindings.text(''),
    INDEX_SUCCESSOR_CLAIM:bindings.worker({worker:'cygnus-v2-index-successor-unconfigured',exportName:'IndexSuccessorClaim'}),
    V2_CLAIM_ENABLED: bindings.text('false'),
    V2_ISSUE_ENABLED: bindings.text('false'),
    V2_SUCCESSOR_OBSERVATION_ENABLED:bindings.text('false'),
    V2_RESTORE_REPLAY_ENABLED:bindings.text('false'),REPLAY_PUBLIC_KEY:bindings.text(''),
    RESTORE_REPLAY_CONTROL:bindings.worker({worker:'cygnus-v2-restore-placeholder',exportName:'SchedulerReplayControl'}),
    REPLAY_GUARD:bindings.worker({worker:'cygnus-v2-replay-guard-placeholder',exportName:'ReplayGuardConsumer'}),
    V2_ISSUER_DISPATCH: bindings.worker({worker:'cygnus-v2-issuer-dispatch-unconfigured',exportName:'V2IssuerDispatch'}),
    SCHEDULER: bindings.durableObject({ worker: 'cygnus-rotation-v2', exportName: 'RotationSchedulerV2' }),
    SCHEDULER_V2: bindings.durableObject({ worker: 'cygnus-rotation-v2', exportName: 'RotationSchedulerV2' }),
    ISSUER_RESERVATION_PROOF: bindings.worker({ worker: 'cygnus-v2-vault-fence-unconfigured', exportName: 'IssuerReservationProof' }),
    V2_ISSUER_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }),
    SUCCESSOR_HISTORY: bindings.worker({worker:'cygnus-v2-successor-history-unconfigured',exportName:'SuccessorHistoryProof'}),
    V2_OPERATIONS: bindings.worker({ worker: 'cygnus-v2-control', exportName: 'V2SchedulerAdmissions' }),
    OPERATIONS: bindings.worker({ worker: 'cygnus-v2-operations-unconfigured' }),
    RECOVERY_OPERATIONS: bindings.worker({ worker: 'cygnus-v2-operations-unconfigured', exportName: 'OperationsRecovery' }),
    RESTORE_CONTROL: bindings.worker({ worker: 'cygnus-v2-restore-unconfigured', exportName: 'SchedulerRestoreControl' }),
    DELTA_AUTHORITY: bindings.worker({ worker: 'cygnus-v2-history-authority', exportName: 'V2HistoryRecorder' }),
    AUDIT: bindings.worker({ worker: 'cygnus-v2-audit-unconfigured' }),
    MIGRATION_ARCHIVE: bindings.worker({ worker: 'cygnus-v2-archive-reader', exportName: 'MigrationArchiveReader' }),
    RESTORE_HISTORY_ARCHIVE: bindings.worker({ worker: 'cygnus-v2-archive-reader', exportName: 'AuthorityArchiveReader' }),
    MIGRATION_SOURCE_EVIDENCE: bindings.worker({ worker: 'cygnus-migration-source-unconfigured', exportName: 'MigrationSourceEvidence' }),
    MIGRATION_SOURCE: bindings.text(''), MIGRATION_TARGET: bindings.text(''), MIGRATION_ID: bindings.text(''), MIGRATION_EPOCH: bindings.text(''),
    MIGRATION_KEY_ID: bindings.text(''), MIGRATION_ANCHOR_ID: bindings.text(''), MIGRATION_ANCHOR_KEY_ID: bindings.text(''),
    MIGRATION_ANCHOR_PUBLIC_KEY: bindings.text(''), MIGRATION_RECEIPT_KEY_ID: bindings.text(''), MIGRATION_RECEIPT_PUBLIC_KEY: bindings.text(''),
    MIGRATION_HISTORY_KEY: bindings.secret(), RESTORE_OBSERVATION_KEY: bindings.secret(), INDEX_OBSERVATION_KEY: bindings.secret(),
  },
} });
