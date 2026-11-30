import { bindings, defineConfig, triggers } from 'cf/config';

export default defineConfig({ worker: {
  name: 'cygnus-checkpoint', entrypoint: './src/index.ts', compatibilityDate: '2026-11-28',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true },
  triggers: [triggers.scheduled({ schedule: '*/5 * * * *' })],
  env: {
    VAULT: bindings.worker({ worker: 'cygnus-kv', exportName: 'VaultRecovery' }),
    SCHEDULER: bindings.worker({ worker: 'cygnus-rotation', exportName: 'SchedulerRecovery' }),
    CHECKPOINT_BUCKET: bindings.r2({ name: 'cygnus-checkpoints' }),
  },
} });
