import {bindings,defineConfig,exports} from 'cf/config';
// A distinct, protected namespace; it does not release the old Operations lease.
export default defineConfig({worker:{name:'cygnus-retired-history-genesis',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{RetiredHistoryGenesis:exports.durableObject({storage:'sqlite'}),RetiredHistoryGenesisAdmin:exports.worker()},env:{
 GENESIS:bindings.durableObject({worker:'cygnus-retired-history-genesis',exportName:'RetiredHistoryGenesis'}),ENABLED:bindings.text('false'),TARGET_OBJECT_ID:bindings.text(''),TARGET_NAMESPACE:bindings.text(''),GENESIS_KEY:bindings.secret(),CHECKPOINT_PUBLIC_KEY:bindings.text(''),JOURNAL:bindings.r2({name:'cygnus-retired-history-genesis-unconfigured'}),
 CONTROL:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2RetiredCheckpointFinal'}),TARGET:bindings.worker({worker:'cygnus-rotation-v2-unconfigured',exportName:'SchedulerV2RetiredSealObservation'}),SOURCE:bindings.worker({worker:'cygnus-retired-history-export-unconfigured',exportName:'RetiredHistoryExport'}),
}}});
