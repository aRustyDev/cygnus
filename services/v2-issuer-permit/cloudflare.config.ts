import { bindings, defineConfig, exports } from 'cf/config';
// Deliberately private and disabled. Journal, key and namespace must be independently provisioned and pinned.
export default defineConfig({worker:{name:'cygnus-v2-issuer-permit-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
  exports:{IssuerPrePostPermit:exports.worker(),IssuerPreparationV2:exports.worker(),IssuerPreparation:exports.durableObject({storage:'sqlite'})},env:{
    PERMIT_ENABLED:bindings.text('false'),PERMIT_KEY:bindings.secret(),PERMIT_NAMESPACE:bindings.text(''),PERMIT_JOURNAL:bindings.r2({name:'cygnus-v2-issuer-permit-unconfigured'}),
    ISSUER_PROOF:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'}),
    GATE_PROOF:bindings.worker({worker:'cygnus-v2-issuer-gate-unconfigured',exportName:'IssuerGateProof'}),
    CLAIM_PROOF:bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerIssuerClaimV2'}),
    SCHEDULER_PROOF:bindings.worker({worker:'cygnus-v2-scheduler-unconfigured',exportName:'SchedulerV2IssuerProof'}),
    PREPARATIONS:bindings.durableObject({worker:'cygnus-v2-issuer-permit-unconfigured',exportName:'IssuerPreparation'}),
    PERMIT:bindings.worker({worker:'cygnus-v2-issuer-permit-unconfigured',exportName:'IssuerPrePostPermit'}),
  }}});
