import { bindings, defineConfig, exports } from 'cf/config';
// Independent Worker, DO and R2 namespace; all names and keys are placeholders.
export default defineConfig({ worker: {
  name: 'cygnus-v2-ledger-history-unconfigured', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30', workersDev: false, previewUrls: false,
  exports: { LedgerHistoryV2: exports.durableObject({ storage: 'sqlite' }), LedgerHistoryWriterV2: exports.worker() },
  env: {
    LEDGER_HISTORY: bindings.durableObject({ worker: 'cygnus-v2-ledger-history-unconfigured', exportName: 'LedgerHistoryV2' }),
    VAULT_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2VaultProof' }),
    ISSUER_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }),
    MIGRATION_PROOF: bindings.worker({ worker: 'cygnus-v2-migration-lease-unconfigured', exportName: 'V2MigrationImportProof' }),
    HISTORY_ARCHIVE: bindings.r2({ name: 'cygnus-v2-ledger-history-unconfigured' }),
    NAMESPACE: bindings.text(''), PROOF_PUBLIC_KEY: bindings.text(''), HISTORY_KEY: bindings.secret(), HISTORY_RPC_KEY: bindings.secret(),
  },
} });
