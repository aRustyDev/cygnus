import { bindings, defineConfig, exports } from 'cf/config';
// Placeholder-only. Independently administer this Worker and its anchor bucket.
export default defineConfig({ worker: {
  name: 'cygnus-v2-migration-signer-unconfigured', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30', workersDev: false, previewUrls: false,
  exports: { SignerState: exports.durableObject({ storage: 'sqlite' }), V2SignerCapture: exports.worker(), V2SignerAnchorRead: exports.worker() },
  env: {
    SIGNER: bindings.durableObject({ worker: 'cygnus-v2-migration-signer-unconfigured', exportName: 'SignerState' }),
    SOURCE_OPS: bindings.worker({ worker: 'cygnus-v1-source-ops-unconfigured', exportName: 'OperationsMigration' }),
    SOURCE_VAULT: bindings.worker({ worker: 'cygnus-v1-source-vault-unconfigured', exportName: 'VaultMigrationSource' }),
    TARGET_PROOF: bindings.worker({ worker: 'cygnus-v2-migration-lease-unconfigured', exportName: 'V2MigrationProof' }),
    SIGNER_ARCHIVE: bindings.r2({ name: 'cygnus-v2-migration-signer-anchors-unconfigured' }),
    MIGRATION_NAMES: bindings.text(''), SOURCE_LEASE_ID: bindings.text(''), SOURCE_LEASE_EPOCH: bindings.text(''), SIGNER_PUBLIC_KEY: bindings.text(''),
    SIGNER_PRIVATE_KEY: bindings.secret(), SIGNER_STATE_KEY: bindings.secret(),
  },
} });
