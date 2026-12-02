import {bindings,defineConfig,exports} from 'cf/config';
// Historical evidence only. Configure a fresh namespace, journal and keys.
export default defineConfig({worker:{name:'cygnus-retired-multi-checkpoint-verifier-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{MultiVerifier:exports.durableObject({storage:'sqlite'}),RetiredMultiCheckpointVerifier:exports.worker()},env:{
 MULTI_VERIFIER:bindings.durableObject({worker:'cygnus-retired-multi-checkpoint-verifier-unconfigured',exportName:'MultiVerifier'}),MULTI_ENABLED:bindings.text('false'),MULTI_TARGET_OBJECT_ID:bindings.text(''),MULTI_SOURCE_NAMESPACE:bindings.text(''),MULTI_CONTROL_TARGET:bindings.text(''),
 MULTI_SOURCE:bindings.worker({worker:'cygnus-retired-export-unconfigured',exportName:'RetiredHistoryExport'}),MULTI_TARGET:bindings.worker({worker:'cygnus-rotation-v2-unconfigured',exportName:'SchedulerV2RetiredMultiProjection'}),MULTI_GATE:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2RetiredMultiCheckpointContext'}),
 MULTI_JOURNAL_KEY:bindings.secret(),MULTI_PRIVATE_KEY:bindings.secret(),MULTI_PUBLIC_KEY:bindings.text(''),MULTI_JOURNAL:bindings.r2({name:'cygnus-retired-multi-checkpoint-verifier-unconfigured'}),
}}});
