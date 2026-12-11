import {bindings,defineConfig,exports} from 'cf/config';
// Placeholders only. The target lock is permanent and never permits mutation.
export default defineConfig({worker:{name:'cygnus-v2-index-witness',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{IndexWitness:exports.durableObject({storage:'sqlite'}),IndexWitnessAdmin:exports.worker(),IndexWitnessEvidence:exports.worker()},env:{
 INDEX_MULTI_STEP_ENABLED:bindings.text('false'),WITNESS:bindings.durableObject({worker:'cygnus-v2-index-witness',exportName:'IndexWitness'}),SOURCE:bindings.worker({worker:'cygnus-v2-scheduler-placeholder',exportName:'SchedulerV2IndexObservation'}),HISTORY:bindings.worker({worker:'cygnus-v2-history-placeholder',exportName:'V2HistoryReader'}),JOURNAL:bindings.r2({name:'cygnus-v2-index-witness-unconfigured'}),EXPECTED_SCHEDULER_OBJECT_ID:bindings.text(''),WITNESS_KEY:bindings.secret(),INDEX_OBSERVATION_KEY:bindings.secret(),
}}});
