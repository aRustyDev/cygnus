import {bindings,defineConfig,exports} from 'cf/config';
// Placeholder topology: no route, restore, lease release or activation authority.
export default defineConfig({worker:{name:'cygnus-retired-checkpoint-verifier',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{Verifier:exports.durableObject({storage:'sqlite'}),RetiredCheckpointVerifier:exports.worker()},env:{
 VERIFIER:bindings.durableObject({worker:'cygnus-retired-checkpoint-verifier',exportName:'Verifier'}),ENABLED:bindings.text('false'),TARGET_OBJECT_ID:bindings.text(''),SOURCE_NAMESPACE:bindings.text(''),CONTROL_TARGET:bindings.text(''),
 SOURCE:bindings.worker({worker:'cygnus-retired-export-unconfigured',exportName:'RetiredHistoryExport'}),TARGET:bindings.worker({worker:'cygnus-rotation-v2-unconfigured',exportName:'SchedulerV2RetiredProjection'}),GATE:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2RetiredCheckpointContext'}),
 JOURNAL_KEY:bindings.secret(),PRIVATE_KEY:bindings.secret(),PUBLIC_KEY:bindings.text(''),JOURNAL:bindings.r2({name:'cygnus-retired-checkpoint-verifier-unconfigured'}),
}}});
