import { bindings, defineConfig, exports } from 'cf/config';
// Receipt authority is separately deployed and cannot read the anchor key.
export default defineConfig({ worker: {
  name: 'cygnus-scheduler-receipt', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { ReceiptState: exports.durableObject({ storage: 'sqlite' }), CompletionSignerAdmin: exports.worker() },
  env: {
    SIGNER: bindings.durableObject({ worker: 'cygnus-scheduler-receipt', exportName: 'ReceiptState' }),
    SOURCE: bindings.worker({ worker: 'cygnus-migration-source', exportName: 'MigrationSourceEvidence' }),
    WITNESS: bindings.worker({ worker: 'cygnus-scheduler-witness', exportName: 'HighWaterWitnessAnchor' }),
    DESTINATION: bindings.r2({ name: 'cygnus-receipt-destination-placeholder' }), RECEIPT_ARCHIVE: bindings.r2({ name: 'cygnus-receipt-journal-placeholder' }),
    SOURCE_NAMESPACE: bindings.text(''), TARGET_NAMESPACE: bindings.text(''), MIGRATION_ID: bindings.text(''), SOURCE_EPOCH: bindings.text(''),
    HISTORY_KEY_ID: bindings.text(''), HISTORY_KEY: bindings.secret(), ANCHOR_ID: bindings.text(''), ANCHOR_KEY_ID: bindings.text(''), ANCHOR_PUBLIC_KEY: bindings.text(''),
    RECEIPT_PRIVATE_KEY: bindings.secret(), RECEIPT_KEY_ID: bindings.text(''), RECEIPT_PUBLIC_KEY: bindings.text(''),
  },
} });
