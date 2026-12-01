import { bindings, defineConfig, exports } from 'cf/config';
// Private, initially non-routable scaffold. Real bindings require independent
// credential, namespace, control-plane PITR and routing separation first.
export default defineConfig({ worker: {
  name: 'cygnus-v2-issuer-dispatch', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  workersDev: false, previewUrls: false,
  exports: { Dispatch: exports.durableObject({ storage: 'sqlite' }), V2IssuerDispatch: exports.worker(), V2IssuerDispatchRecovery: exports.worker(), V2IssuerLedgerIntents: exports.worker(), V2IssuerReceiptIntents: exports.worker() },
  env: {
    DISPATCH_ENABLED: bindings.text('false'),
    DISPATCH_COMPLETION_RECOVERY_ENABLED:bindings.text('false'),
    DISPATCH: bindings.durableObject({ worker: 'cygnus-v2-issuer-dispatch', exportName: 'Dispatch' }),
    OPERATIONS_RESTORE: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2OperationsRestore' }),
    ADMISSIONS: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerAdmissions' }),
    ISSUER_RECONCILE_PROOF:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'}),
    GATE_COMPLETION_RECOVERY:bindings.worker({worker:'cygnus-issuer-gate-unconfigured',exportName:'IssuerCompletionRecovery'}),
    VAULT_RECEIPT_RECOVERY: bindings.worker({ worker: 'cygnus-v2-kv-unconfigured', exportName: 'VaultLedgerRecovery' }),
    ISSUER_LEDGER: bindings.worker({ worker: 'cygnus-v2-ledger-unconfigured', exportName: 'LedgerIssuerRecoveryV2' }),
    SCHEDULER_PROOF: bindings.worker({ worker: 'cygnus-v2-scheduler-unconfigured', exportName: 'SchedulerV2IssuerProof' }),
    GUARDED_ISSUER: bindings.worker({ worker: 'cygnus-issuer-gate-unconfigured', exportName: 'GuardedIssuerV2' }),
  },
} });
