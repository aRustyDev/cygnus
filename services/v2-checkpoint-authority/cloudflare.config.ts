import { bindings, defineConfig, exports } from 'cf/config';

// Private and disabled until a separately administered namespace and locked archive are provisioned.
export default defineConfig({
  worker: {
    name: 'cygnus-v2-checkpoint-unconfigured',
    entrypoint: './src/index.ts',
    compatibilityDate: '2026-11-30',
    workersDev: false,
    previewUrls: false,
    exports: { CheckpointAuthority: exports.durableObject({ storage: 'sqlite' }) },
    env: {
      ENABLED: bindings.text('false'),
      AUTHORITY_ID: bindings.text(''),
      SOURCE_ROOT: bindings.text(''),
      OBJECT_ID: bindings.text(''),
      SIGNING_KEY: bindings.secret(),
      VERIFY_KEY: bindings.text(''),
      ARCHIVE: bindings.r2({ name: 'cygnus-checkpoint-unconfigured' }),
    },
  },
});
