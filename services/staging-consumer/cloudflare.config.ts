import { bindings, defineConfig, triggers } from 'cf/config';

// The operator supplies a dedicated JWKS, issuer and exact-path role before deployment.
export default defineConfig({ worker: {
  name: 'cygnus-staging-consumer', entrypoint: './src/index.ts', compatibilityDate: '2026-11-29',
  workersDev: true, previewUrls: false, compatibilityFlags: ['global_fetch_strictly_public'],
  observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  triggers: [triggers.scheduled({ schedule: '*/15 * * * *' })],
  env: { GATEWAY: bindings.worker({ worker: 'cygnus-gateway' }),
    HEARTBEAT: bindings.worker({ worker: 'cygnus-staging-monitor', exportName: 'ConsumerHeartbeat' }),
    CONSUMER_RELEASE_ID: bindings.text(''), CANDIDATE_PATH: bindings.text(''),
    JWT_ISSUER: bindings.text(''), JWT_AUDIENCE: bindings.text(''), JWT_SUBJECT: bindings.text(''),
    JWT_ROLE: bindings.text(''), JWT_KEY_ID: bindings.text(''), PUBLIC_JWK: bindings.text(''),
    SECRET_PATH: bindings.text(''), KV_MOUNT: bindings.text('secret'), PROBE_URL: bindings.text('') }
} });
