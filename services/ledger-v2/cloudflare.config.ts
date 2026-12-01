import { bindings, defineConfig, exports } from 'cf/config';
// Migration-only prototype: LedgerStateV2 has no live ledger RPC yet.
export default defineConfig({ worker: {
  name: 'cygnus-v2-ledger-unconfigured', entrypoint: './src/worker.ts', compatibilityDate: '2026-11-30', workersDev: false, previewUrls: false,
  exports: { LedgerStateV2: exports.durableObject({ storage: 'sqlite' }), LedgerIdentityV2: exports.worker(), LedgerMigrationTargetV2: exports.worker() },
  env: {
    LEDGER: bindings.durableObject({ worker: 'cygnus-v2-ledger-unconfigured', exportName: 'LedgerStateV2' }),
    LEDGER_HISTORY: bindings.worker({ worker: 'cygnus-v2-ledger-history-unconfigured', exportName: 'LedgerHistoryWriterV2' }),
    // A dispatcher for both issuer and vault admissions is still required.
    GATE: bindings.worker({ worker: 'cygnus-v2-ledger-gate-unconfigured' }),
    MIGRATION_PROOF: bindings.worker({ worker: 'cygnus-v2-migration-lease-unconfigured', exportName: 'V2MigrationImportProof' }),
    ARCHIVE: bindings.r2({ name: 'cygnus-v2-ledger-migration-unconfigured' }),
    NAMESPACE: bindings.text(''), STATE_KEY: bindings.secret(), PROOF_PRIVATE_KEY: bindings.secret(),
  },
} });
