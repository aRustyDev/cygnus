import { bindings, defineConfig, exports } from 'cf/config';

// Placeholder resource names and blank identities cannot target live staging.
// Protect SOURCE_ARCHIVE and WITNESS_ARCHIVE independently from source PITR.
export default defineConfig({ worker: {
  name: 'cygnus-scheduler-witness', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { WitnessState: exports.durableObject({ storage: 'sqlite' }), HighWaterWitnessAdmin: exports.worker(), HighWaterWitnessAnchor: exports.worker() },
  env: {
    WITNESS: bindings.durableObject({ worker: 'cygnus-scheduler-witness', exportName: 'WitnessState' }),
    SOURCE: bindings.worker({ worker: 'cygnus-migration-source', exportName: 'MigrationSourceEvidence' }),
    SOURCE_ARCHIVE: bindings.r2({ name: 'cygnus-witness-source-placeholder' }), WITNESS_ARCHIVE: bindings.r2({ name: 'cygnus-witness-journal-placeholder' }),
    SOURCE_NAMESPACE: bindings.text(''), TARGET_NAMESPACE: bindings.text(''), MIGRATION_ID: bindings.text(''), SOURCE_EPOCH: bindings.text(''),
    HISTORY_KEY_ID: bindings.text(''), HISTORY_KEY: bindings.secret(), ANCHOR_ID: bindings.text(''), ANCHOR_KEY_ID: bindings.text(''), ANCHOR_PUBLIC_KEY: bindings.text(''),
    ANCHOR_PRIVATE_KEY: bindings.secret(), RECEIPT_KEY_ID: bindings.text(''), RECEIPT_PUBLIC_KEY: bindings.text(''),
  },
} });
