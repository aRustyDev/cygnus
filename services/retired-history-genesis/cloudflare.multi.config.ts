import {bindings,defineConfig,exports} from 'cf/config';
// Separate, default-disabled namespace and evidence journal. No activation grant.
export default defineConfig({worker:{name:'cygnus-retired-multi-history-genesis',entrypoint:'./src/multi.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{RetiredMultiHistoryGenesis:exports.durableObject({storage:'sqlite'}),RetiredMultiHistoryGenesisAdmin:exports.worker()},env:{
 MULTI_GENESIS:bindings.durableObject({worker:'cygnus-retired-multi-history-genesis',exportName:'RetiredMultiHistoryGenesis'}),MULTI_ENABLED:bindings.text('false'),MULTI_TARGET_OBJECT_ID:bindings.text(''),MULTI_TARGET_NAMESPACE:bindings.text(''),MULTI_GENESIS_KEY:bindings.secret(),MULTI_CHECKPOINT_PUBLIC_KEY:bindings.text(''),MULTI_JOURNAL:bindings.r2({name:'cygnus-retired-multi-history-genesis-unconfigured'}),
 MULTI_CONTROL:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2RetiredCheckpointFinal'}),MULTI_TARGET:bindings.worker({worker:'cygnus-rotation-v2-unconfigured',exportName:'SchedulerV2RetiredMultiSealObservation'}),MULTI_SOURCE:bindings.worker({worker:'cygnus-retired-history-export-unconfigured',exportName:'RetiredHistoryExport'}),MULTI_SEED:bindings.worker({worker:'cygnus-v2-quarantine-seed-unconfigured',exportName:'MultiQuarantineSeedReader'}),
}}});
