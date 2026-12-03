import { bindings, defineConfig, exports } from 'cf/config';
export default defineConfig({ worker: {
  name: 'cygnus-v2-history-authority', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { AuthorityState: exports.durableObject({ storage: 'sqlite' }), V2HistoryRecorder: exports.worker(), V2HistoryAuthorityAdmin: exports.worker(), V2HistoryReader: exports.worker(), V2AuditPendingProof: exports.worker(), V2HistoryRetirement: exports.worker() },
  env: {
    AUTHORITY: bindings.durableObject({ worker: 'cygnus-v2-history-authority', exportName: 'AuthorityState' }),
    CONTROL: bindings.worker({ worker: 'cygnus-v2-control-placeholder', exportName: 'V2SchedulerProof' }),
    RETIREMENT_ENABLED: bindings.text('false'), RETIREMENT_GATE: bindings.worker({ worker: 'cygnus-v2-control-placeholder', exportName: 'V2MigrationGate' }), HISTORY_ARCHIVE: bindings.r2({ name: 'cygnus-v2-authority-journal-placeholder' }),
    SOURCE_NAMESPACE: bindings.text(''), TARGET_NAMESPACE: bindings.text(''), MIGRATION_ID: bindings.text(''), SOURCE_EPOCH: bindings.text(''),
    HISTORY_KEY_ID: bindings.text(''), HISTORY_KEY: bindings.secret(), ANCHOR_ID: bindings.text(''), ANCHOR_KEY_ID: bindings.text(''), ANCHOR_PUBLIC_KEY: bindings.text(''),
    RECEIPT_KEY_ID: bindings.text(''), RECEIPT_PUBLIC_KEY: bindings.text(''),
  },
} });
