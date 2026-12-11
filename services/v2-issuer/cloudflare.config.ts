import { bindings, defineConfig, exports } from 'cf/config';
// An isolated issuer and scoped management credential are required. These
// placeholder bindings intentionally prevent deploying a live v2 issuer.
export default defineConfig({ worker: {
  name: 'cygnus-v2-issuer', entrypoint: './src/index.ts', compatibilityDate: '2026-11-30',
  compatibilityFlags: ['global_fetch_strictly_public'], workersDev: false, previewUrls: false,
  exports: { V2Issuer: exports.worker() },
  env: {
    ISSUER_GATE_PROOF: bindings.worker({ worker: 'cygnus-v2-issuer-gate-unconfigured', exportName: 'IssuerGateProof' }),
    V2_ISSUER_PROOF: bindings.worker({ worker: 'cygnus-v2-control-unconfigured', exportName: 'V2IssuerProof' }),
    SCHEDULER_PROOF: bindings.worker({ worker: 'cygnus-v2-scheduler-unconfigured', exportName: 'SchedulerV2IssuerProof' }),
    ISSUER_ENABLED: bindings.text('false'),
    RECEIPT_INTENTS: bindings.worker({ worker: 'cygnus-v2-issuer-dispatch-unconfigured', exportName: 'V2IssuerReceiptIntents' }),
    LEDGER_INTENTS: bindings.worker({ worker: 'cygnus-v2-issuer-dispatch-unconfigured', exportName: 'V2IssuerLedgerIntents' }),
    V2_LEDGER: bindings.worker({ worker: 'cygnus-v2-ledger-unconfigured', exportName: 'LedgerIssuerV2' }),
    ADAPTER: bindings.worker({ worker: 'cygnus-v2-read-adapter-unconfigured', exportName: 'PasswordReadAdapter' }),
    V2_STAGE: bindings.worker({ worker: 'cygnus-v2-stage-unconfigured', exportName: 'IssuerStageWriter' }),
    RECEIPTS: bindings.worker({ worker: 'cygnus-v2-kv-unconfigured', exportName: 'IssuerKVV2' }),
    INTEGRITY_KEY: bindings.secret(), CLOUDFLARE_API_TOKEN: bindings.secret(), ALLOWED_PROBE_HOSTS: bindings.text(''),
  },
} });
