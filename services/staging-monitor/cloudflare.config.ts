import { bindings, defineConfig, exports, triggers } from 'cf/config';

// This Worker is private; configure the expiry and metric thresholds for the staging environment.
export default defineConfig({ worker: {
  name: 'cygnus-staging-monitor', entrypoint: './src/index.ts', compatibilityDate: '2026-11-29',
  workersDev: false, previewUrls: false,
  observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  triggers: [triggers.scheduled({ schedule: '*/5 * * * *' })],
  exports: { Watchdog: exports.durableObject({ storage: 'sqlite' }), ConsumerHeartbeat: exports.worker(), MonitorOperator: exports.worker() },
  env: {
    WATCHDOG: bindings.durableObject({ worker: 'cygnus-staging-monitor', exportName: 'Watchdog' }),
    OPERATIONS_METRICS: bindings.worker({ worker: 'cygnus-operations', exportName: 'OperationsMetrics' }),
    AUDIT_METRICS: bindings.worker({ worker: 'cygnus-audit', exportName: 'AuditMetrics' }),
    SCHEDULER_METRICS: bindings.worker({ worker: 'cygnus-rotation', exportName: 'SchedulerMetrics' }),
    HEARTBEAT_MAX_AGE_SECONDS: bindings.text('3600'), BOOTSTRAP_GRACE_SECONDS: bindings.text('7200'),
    EXPECTED_RELEASE_ID: bindings.text(''), EXPECTED_SECRET_PATH: bindings.text(''),
    ACCESS_TOKEN_EXPIRES_AT: bindings.text(''), ACCESS_TOKEN_WARN_SECONDS: bindings.text('2592000'),
    REGISTRY_WARN_COUNT: bindings.text('100'),
    UNSETTLED_WARN_SECONDS: bindings.text('900'), UNSETTLED_MAX_GAP_SECONDS: bindings.text('600'),
    OPERATIONS_WARN_BYTES: bindings.text('536870912'), AUDIT_WARN_BYTES: bindings.text('536870912'),
    AUDIT_PENDING_WARN_SECONDS: bindings.text('1800'),
  },
} });
