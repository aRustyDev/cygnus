import { bindings, defineConfig, exports } from 'cf/config';

export default defineConfig({ worker: {
  name: 'cygnus-operations', entrypoint: './src/index.ts', compatibilityDate: '2026-11-28',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true },
  exports: { OperationsState: exports.durableObject({ storage: 'sqlite' }), OperationsAdmin: exports.worker(), OperationsRecovery: exports.worker(), OperationsManifest: exports.worker(), OperationsEvidence: exports.worker(), OperationsMetrics: exports.worker(), OperationsMigration: exports.worker(), OperationsMigrationFence: exports.worker(), OperationsRetiredMigration: exports.worker() },
  env: { OPERATIONS_ARCHIVE: bindings.r2({ name: "cygnus-recovery" }), OPERATIONS: bindings.durableObject({ worker: 'cygnus-operations', exportName: 'OperationsState' }) },
} });
