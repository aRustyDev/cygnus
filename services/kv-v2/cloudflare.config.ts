import { bindings, defineConfig, exports } from 'cf/config';
// Prototype only: all cross-service resources are deliberately unresolved.
export default defineConfig({ worker: {
  name: 'cygnus-v2-vault-unconfigured', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30', workersDev: false, previewUrls: false,
  exports: {
    VaultV2: exports.durableObject({ storage: 'sqlite' }), VaultIdentityV2: exports.worker(), VaultMigrationTargetV2: exports.worker(),
    VaultV2LocalFence: exports.worker(), IssuerReservationProof: exports.worker(), OrdinaryStageProof: exports.worker(), IssuerStageProof: exports.worker(), KVReadV2: exports.worker(), RotationKVV2: exports.worker(), IssuerKVV2: exports.worker(),
    AuditKVV2: exports.worker(), VaultLedgerRecovery: exports.worker(), VaultIssuerReceiptRepair: exports.worker(), VaultSuccessorObservation: exports.worker(), ReplacementVaultReader: exports.worker(),
  },
  env: {
    VAULT: bindings.durableObject({ worker: 'cygnus-v2-vault-unconfigured', exportName: 'VaultV2' }),
    ADAPTER: bindings.worker({ worker: 'cygnus-v2-read-adapter-unconfigured', exportName: 'PasswordReadAdapter' }),
    ISSUER_WRITER_FENCE: bindings.worker({ worker: 'cygnus-v2-ledger-writer-fence-unconfigured', exportName: 'LedgerWriterFenceMutation' }),
    V2_STAGE: bindings.worker({ worker: 'cygnus-v2-stage-unconfigured', exportName: 'VaultStageWriter' }),
    V2_STAGE_RECEIPT: bindings.worker({ worker: 'cygnus-v2-stage-unconfigured', exportName: 'IssuerStageReceipt' }),
    V2_STAGE_RECOVERY: bindings.worker({worker:'cygnus-v2-stage-unconfigured',exportName:'IssuerStageRecovery'}),
    V2_GATE_RECOVERY: bindings.worker({worker:'cygnus-v2-issuer-gate-unconfigured',exportName:'IssuerGateProof'}),
    V2_CLAIM_RECOVERY: bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerIssuerClaimRecoveryV2'}),
    V2_SUCCESSOR_LEDGER:bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerSuccessorPublicationV2'}),
    V2_SUCCESSOR_OBSERVATION_ENABLED:bindings.text(''),
    V2_VAULT_STOP_ENABLED:bindings.text(''), V2_VAULT_STOP_CONTROL_ID:bindings.text(''), V2_VAULT_STOP_TARGET_NAMESPACE:bindings.text(''), V2_VAULT_STOP_PRIVATE_KEY:bindings.secret(), V2_STAGE_PROOF_SIGNING_ENABLED:bindings.text(''), V2_GENERATION_AUTHORITY_ID:bindings.text(''), V2_GENERATION:bindings.text(''), V2_BRIDGE_OBJECT_ID:bindings.text(''), V2_PROVIDER_VAULT_ID:bindings.text(''), V2_STAGE_COMMIT_KEY:bindings.secret(), V2_STAGE_SIGNING_PRIVATE_KEY:bindings.secret(),
    V2_RECEIPT_REPAIR_ENABLED: bindings.text(''),
    OPERATIONS: bindings.worker({ worker: 'cygnus-v2-legacy-operations-unconfigured' }),
    RECOVERY_OPERATIONS: bindings.worker({ worker: 'cygnus-v2-recovery-operations-unconfigured' }),
    // Placeholder binding; v2 remains disabled pending end-to-end proof.
    V2_LEDGER: bindings.worker({ worker: 'cygnus-v2-ledger-unconfigured', exportName: 'LedgerVaultV2' }),
    V2_ISSUER_LEDGER: bindings.worker({ worker: 'cygnus-v2-ledger-unconfigured', exportName: 'LedgerIssuerV2' }),
    V2_LEDGER_RECOVERY: bindings.worker({ worker: 'cygnus-v2-ledger-unconfigured', exportName: 'LedgerVaultRecoveryV2' }),
    V2_VAULT_HISTORY: bindings.worker({ worker: 'cygnus-v2-vault-history-unconfigured', exportName: 'VaultHistoryWriter' }),
    V2_VAULT_ADMISSIONS: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2VaultRunningAdmissions' }),
    V2_VAULT_RECONCILE_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2VaultProof' }),
    V2_ISSUER_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }),
    V2_ISSUER_RECONCILE_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }),
    V2_MIGRATION_PROOF: bindings.worker({ worker: 'cygnus-v2-migration-lease-unconfigured', exportName: 'V2MigrationImportProof' }),
    V2_VAULT_MIGRATION_ARCHIVE: bindings.r2({ name: 'cygnus-v2-vault-migration-unconfigured' }),
    INTEGRITY_KEY: bindings.secret(), V2_VAULT_STATE_KEY: bindings.secret(), V2_VAULT_RECEIPT_SIGNING_KEY: bindings.secret(),
    V2_VAULT_NAMESPACE: bindings.text(''), REPLACEMENT_PATH: bindings.text(''), REPLACEMENT_JOB_ID: bindings.text(''),
  },
} });
