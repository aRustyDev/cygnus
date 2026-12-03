import { bindings, defineConfig, exports } from 'cf/config';
// All resource names are placeholders; live bindings and activation remain disabled.
export default defineConfig({ worker: {
  name: 'cygnus-v2-ledger-unconfigured', entrypoint: './src/worker.ts', compatibilityDate: '2026-11-30', workersDev: false, previewUrls: false,
  exports: { LedgerStateV2: exports.durableObject({ storage: 'sqlite' }), LedgerIdentityV2: exports.worker(), LedgerMigrationTargetV2: exports.worker(), LedgerRetiredStageV2: exports.worker(), LedgerRetiredInspectionV2: exports.worker(), LedgerHistoryReaderV2: exports.worker(), LedgerVaultV2: exports.worker(), LedgerIssuerV2: exports.worker(), LedgerIssuerClaimV2: exports.worker(), LedgerSuccessorPublicationV2: exports.worker(), LedgerIssuerClaimRecoveryV2: exports.worker(), LedgerVaultRecoveryV2: exports.worker(), LedgerIssuerRecoveryV2: exports.worker() },
  env: {
    LEDGER: bindings.durableObject({ worker: 'cygnus-v2-ledger-unconfigured', exportName: 'LedgerStateV2' }),
    LEDGER_HISTORY: bindings.worker({ worker: 'cygnus-v2-ledger-history-unconfigured', exportName: 'LedgerHistoryWriterV2' }),
    VAULT_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2VaultProof' }),
    ISSUER_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }),
    ISSUER_WRITER_FENCE:bindings.worker({worker:'cygnus-ledger-writer-fence-unconfigured',exportName:'LedgerWriterFenceMutation'}),
    MIGRATION_PROOF: bindings.worker({ worker: 'cygnus-v2-migration-lease-unconfigured', exportName: 'V2MigrationImportProof' }),
    RETIRED_STAGE_ENABLED: bindings.text('false'), RETIRED_INSPECTION_ENABLED: bindings.text('false'), RETIRED_SOURCE_NAMESPACE: bindings.text(''), RETIRED_CONTROL_NAMESPACE: bindings.text(''),
    RETIRED_EVIDENCE: bindings.worker({worker:'cygnus-retired-ledger-evidence-unconfigured',exportName:'RetiredLedgerEvidenceReader'}),
    ARCHIVE: bindings.r2({ name: 'cygnus-v2-ledger-migration-unconfigured' }),
    NAMESPACE: bindings.text(''), STATE_KEY: bindings.secret(), PROOF_PRIVATE_KEY: bindings.secret(),
    VAULT_RPC_KEY: bindings.secret(), ISSUER_RPC_KEY: bindings.secret(), VAULT_RECOVERY_RPC_KEY: bindings.secret(), ISSUER_RECOVERY_RPC_KEY: bindings.secret(), MIGRATION_RPC_KEY: bindings.secret(), HISTORY_RPC_KEY: bindings.secret(), RETIRED_RPC_KEY: bindings.secret(), RETIRED_INSPECT_RPC_KEY: bindings.secret(),
  },
} });
