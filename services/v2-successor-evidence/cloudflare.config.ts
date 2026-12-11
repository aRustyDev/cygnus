import {bindings,defineConfig,exports} from 'cf/config';
// A private evidence slot only; no binding can issue or release credentials.
export default defineConfig({worker:{name:'cygnus-v2-successor-evidence-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,exports:{SuccessorEvidence:exports.durableObject({storage:'sqlite'}),SuccessorEvidenceV2:exports.worker()},env:{
 ENABLED:bindings.text('false'),KEY:bindings.secret(),NAMESPACE:bindings.text(''),STATE:bindings.durableObject({worker:'cygnus-v2-successor-evidence-unconfigured',exportName:'SuccessorEvidence'}),JOURNAL:bindings.r2({name:'cygnus-v2-successor-evidence-unconfigured'}),
 CONTROL:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'}),SCHEDULER:bindings.worker({worker:'cygnus-v2-scheduler-unconfigured',exportName:'SchedulerV2SuccessorObservation'}),VAULT:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'VaultSuccessorObservation'}),TARGET:bindings.worker({worker:'cygnus-v2-issuer-gate-unconfigured',exportName:'IssuerTargetSuccessorObservation'}),
}}});
