import { bindings, defineConfig, exports } from 'cf/config';
// Independent Worker, DO and R2 namespace; all names and keys are placeholders.
export default defineConfig({ worker: {
  name: 'cygnus-v2-vault-history-unconfigured', entrypoint: './src/worker.ts', compatibilityDate: '2026-11-30', workersDev: false, previewUrls: false,
  exports: { VaultHistory: exports.durableObject({ storage: 'sqlite' }), VaultHistoryWriter: exports.worker(), VaultHistoryReader: exports.worker() },
  env: {
    VAULT_HISTORY: bindings.durableObject({ worker: 'cygnus-v2-vault-history-unconfigured', exportName: 'VaultHistory' }),
    ARCHIVE: bindings.r2({ name: 'cygnus-v2-vault-history-unconfigured' }),
    VAULT_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2VaultProof' }),
    ISSUER_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }),
    MIGRATION_PROOF: bindings.worker({ worker: 'cygnus-v2-migration-lease-unconfigured', exportName: 'V2MigrationImportProof' }),
    NAMESPACE: bindings.text(''), RECEIPT_PROOF_PUBLIC_KEY: bindings.text(''), HISTORY_KEY: bindings.secret(),
  },
} });
