import { bindings, defineConfig, exports } from 'cf/config';
export default defineConfig({ worker: {
  name: 'cygnus-v2-control', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: {
    ControlState: exports.durableObject({ storage: 'sqlite' }),
    V2SchedulerAdmissions: exports.worker(), V2SchedulerProof: exports.worker(),
    V2IssuerAdmissions: exports.worker(), V2IssuerProof: exports.worker(),
    V2VaultAdmissions: exports.worker(), V2VaultProof: exports.worker(),
    V2OperationsRestore: exports.worker(), V2RestoreObservation: exports.worker(),
    V2OperationsBootstrap: exports.worker(), V2MigrationGate: exports.worker(),
  },
  env: {
    CONTROL: bindings.durableObject({ worker: 'cygnus-v2-control', exportName: 'ControlState' }), CONTROL_ARCHIVE: bindings.r2({ name: 'cygnus-v2-control-journal-placeholder' }),
    HISTORY: bindings.worker({ worker: 'cygnus-v2-history-authority', exportName: 'V2HistoryRecorder' }),
    CONTROL_ID: bindings.text(''), TARGET_NAMESPACE: bindings.text(''), HISTORY_KEY: bindings.secret(), ADMISSION_KEY: bindings.secret(),
  },
} });
