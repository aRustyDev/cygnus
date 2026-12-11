import { bindings, defineConfig, exports } from 'cf/config';

// Placeholder provider, generation zero and no public route are intentional.
// Deployment and credential isolation require an independently verified rollout.
export default defineConfig({ worker: {
  name: 'cygnus-issuer-gate', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { IssuanceGate: exports.durableObject({ storage: 'sqlite' }), IssuanceGateAdmin: exports.worker(), IssuanceGateRestore: exports.worker(), IssuanceGateObservation: exports.worker(), IssuerGateProof: exports.worker(), IssuerTargetSuccessorObservation: exports.worker(), IssuerCompletionRecovery: exports.worker(), GuardedIssuer: exports.worker(), GuardedIssuerV2: exports.worker() },
  env: { GATE: bindings.durableObject({ worker: 'cygnus-issuer-gate', exportName: 'IssuanceGate' }),
    PROVIDER: bindings.worker({ worker: 'cygnus-v2-issuer-placeholder' }),
    PROVIDER_V2: bindings.worker({ worker: 'cygnus-v2-issuer-unconfigured', exportName: 'V2Issuer' }),
    V2_ISSUER_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }), V2_ISSUER_RECONCILE_PROOF:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'}), V2_STAGE_RECOVERY:bindings.worker({worker:'cygnus-v2-stage-unconfigured',exportName:'IssuerStageRecovery'}), ISSUER_COMPLETION_RECOVERY_ENABLED:bindings.text('false'), ISSUER_GENERATION: bindings.text('0'), ISSUER_GATE_PROOF_KEY: bindings.secret(), ISSUER_DISPATCH_JOURNAL: bindings.r2({name:'cygnus-v2-issuer-dispatch-unconfigured'}), ISSUER_TARGET_FENCE_KEY:bindings.secret(), ISSUER_TARGET_JOURNAL:bindings.r2({name:'cygnus-v2-issuer-target-unconfigured'}),
    RESTORE_TARGET_NAMESPACE: bindings.text(''), RESTORE_HISTORY_KEY_ID: bindings.text(''), RESTORE_HISTORY_PUBLIC_KEY: bindings.text(''),
    RESTORE_CONSUMER_KEY_ID: bindings.text(''), RESTORE_CONSUMER_PUBLIC_KEY: bindings.text('') },
} });
