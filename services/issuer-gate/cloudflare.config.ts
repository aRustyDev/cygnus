import { bindings, defineConfig, exports } from 'cf/config';

// Placeholder provider, generation zero and no public route are intentional.
// Deployment and credential isolation require an independently verified rollout.
export default defineConfig({ worker: {
  name: 'cygnus-issuer-gate', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { IssuanceGate: exports.durableObject({ storage: 'sqlite' }), IssuanceGateAdmin: exports.worker(), GuardedIssuer: exports.worker() },
  env: { GATE: bindings.durableObject({ worker: 'cygnus-issuer-gate', exportName: 'IssuanceGate' }),
    PROVIDER: bindings.worker({ worker: 'cygnus-v2-issuer-placeholder' }), ISSUER_GENERATION: bindings.text('0') },
} });
