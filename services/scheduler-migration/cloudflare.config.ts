import { bindings, defineConfig, exports } from 'cf/config';

// Dedicated example names intentionally do not target the existing staging or
// production namespace. Bind verified, isolated resources before any use.
// The HMAC key is configured as the Worker secret MIGRATION_KEY at runtime.
export default defineConfig({ worker: {
  name: 'cygnus-scheduler-migration', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { MigrationState: exports.durableObject({ storage: 'sqlite' }), MigrationAdmin: exports.worker(), MigrationSourceEvidence: exports.worker() },
  env: {
    MIGRATION: bindings.durableObject({ worker: 'cygnus-scheduler-migration', exportName: 'MigrationState' }),
    SOURCE_OPERATIONS: bindings.worker({ worker: 'cygnus-migration-source-operations', exportName: 'OperationsMigration' }),
    SOURCE_SCHEDULER: bindings.worker({ worker: 'cygnus-migration-source-rotation', exportName: 'SchedulerRecovery' }),
    DESTINATION: bindings.r2({ name: 'cygnus-migration-isolated' }),
    SOURCE_OPERATIONS_NAMESPACE_ID: bindings.text(''), SOURCE_SCHEDULER_NAMESPACE_ID: bindings.text(''), SOURCE_ARCHIVE_BUCKET: bindings.text(''),
    TARGET_OPERATIONS_NAMESPACE_ID: bindings.text(''), TARGET_SCHEDULER_NAMESPACE_ID: bindings.text(''), TARGET_COORDINATOR_NAMESPACE_ID: bindings.text(''), DESTINATION_BUCKET: bindings.text(''),
    MIGRATION_ID: bindings.text(''), MIGRATION_KEY_ID: bindings.text(''), MIGRATION_KEY: bindings.secret(), SOURCE_ADMISSION_ID: bindings.text(''), SOURCE_EPOCH: bindings.text(''),
  },
} });
