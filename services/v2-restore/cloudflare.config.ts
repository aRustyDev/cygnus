import { bindings, defineConfig, exports } from 'cf/config';

// Intentionally isolated placeholders. A real deployment needs independently
// verified namespace/credential routing and a v2 Operations restore fence.
export default defineConfig({ worker: {
  name: 'cygnus-v2-restore', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false, observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
  exports: { RestoreCoordinator: exports.durableObject({ storage: 'sqlite' }), RestoreAdmin: exports.worker(), SchedulerRestoreControl: exports.worker(), RestoreEvidence: exports.worker(), RestoreVerifierCapture: exports.worker(), SchedulerReplayControl: exports.worker() },
  env: { RESTORE: bindings.durableObject({ worker: 'cygnus-v2-restore', exportName: 'RestoreCoordinator' }),
    GATE_ADMIN: bindings.worker({ worker: 'cygnus-v2-gate-placeholder', exportName: 'IssuanceGateAdmin' }),
    GATE_RESTORE: bindings.worker({ worker: 'cygnus-v2-gate-placeholder', exportName: 'IssuanceGateRestore' }),
    OPERATIONS_CONTROL: bindings.worker({ worker: 'cygnus-v2-control-placeholder', exportName: 'V2OperationsRestore' }),
    OPERATIONS_AUTHORITY: bindings.worker({ worker: 'cygnus-v2-history-placeholder', exportName: 'V2HistoryReader' }),
    SCHEDULER: bindings.worker({ worker: 'cygnus-v2-scheduler-placeholder', exportName: 'SchedulerV2Recovery' }),
    EXPECTED_SCHEDULER_OBJECT_ID: bindings.text(''), TARGET_NAMESPACE: bindings.text(''),
    VERIFIER_DIAGNOSTIC: bindings.worker({worker:'cygnus-v2-verifier-placeholder',exportName:'RestoreVerifierEvidence'}), VERIFIER_PUBLIC_KEY:bindings.text(''),
    SCHEDULER_HISTORY:bindings.worker({worker:'cygnus-v2-history-placeholder',exportName:'V2HistoryReader'}),
    REPLAY_SESSION: bindings.worker({worker:'cygnus-v2-replay-guard-placeholder',exportName:'ReplaySessionControl'}),
    PITR_EVIDENCE: bindings.r2({name:'cygnus-v2-pitr-evidence-unconfigured'}), PITR_EVIDENCE_KEY: bindings.secret() },
} });
