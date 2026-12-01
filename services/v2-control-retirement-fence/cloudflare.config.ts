import {bindings,defineConfig,exports} from 'cf/config';
// Placeholder only: shares the exact Operations event bucket but has no route.
export default defineConfig({worker:{name:'cygnus-v2-control-retirement-fence',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
  exports:{OperationsRetirementFence:exports.worker(),OperationsRetirementProof:exports.worker()},env:{ENABLED:bindings.text('false'),CONTROL_JOURNAL:bindings.r2({name:'cygnus-v2-control-unconfigured'}),CONTROL_ID:bindings.text(''),TARGET_NAMESPACE:bindings.text(''),PREDECESSOR_SEQ:bindings.text(''),PREDECESSOR_HEAD:bindings.text(''),FENCE_ID:bindings.text(''),CONTROL_KEY:bindings.secret(),FENCE_KEY:bindings.secret(),ADMISSION_KEY:bindings.secret()}}});
