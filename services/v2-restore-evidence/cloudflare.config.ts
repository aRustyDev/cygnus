import { bindings, defineConfig, exports } from 'cf/config';
// This verifier cannot release a restore. Separate, independently protected
// signers and actual provider/consumer proof are deployment prerequisites.
export default defineConfig({worker:{name:'cygnus-v2-evidence-verifier',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
  exports:{ObservationVerifier:exports.durableObject({storage:'sqlite'}),EvidenceVerification:exports.worker()},
  env:{OBSERVATION_ARCHIVE:bindings.r2({name:'cygnus-v2-observation-unconfigured'}),OBSERVATION_NAMESPACE:bindings.text(''),VERIFIER:bindings.durableObject({worker:'cygnus-v2-evidence-verifier',exportName:'ObservationVerifier'}),TARGET_NAMESPACE:bindings.text(''),HISTORY_KEY_ID:bindings.text(''),HISTORY_PUBLIC_KEY:bindings.text(''),CONSUMER_PUBLIC_KEY:bindings.text('')}}});
