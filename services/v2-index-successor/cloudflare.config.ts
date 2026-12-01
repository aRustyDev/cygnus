import {bindings,defineConfig,exports} from 'cf/config';
// Private evidence journal. No apply or release API exists.
export default defineConfig({worker:{name:'cygnus-v2-index-successor',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{IndexSuccessor:exports.durableObject({storage:'sqlite'}),IndexSuccessorAdmin:exports.worker(),IndexSuccessorClaim:exports.worker()},env:{
 INDEX_APPLY_ENABLED:bindings.text('false'),INDEX_OBSERVATION_KEY:bindings.secret(),LINK:bindings.worker({worker:'cygnus-v2-migration-lease-unconfigured',exportName:'V2SchedulerIndexClaim'}),SUCCESSOR:bindings.durableObject({worker:'cygnus-v2-index-successor',exportName:'IndexSuccessor'}),ARCHIVE_EVIDENCE:bindings.worker({worker:'cygnus-v2-index-archive-placeholder',exportName:'IndexArchiveEvidence'}),POST_EVIDENCE:bindings.worker({worker:'cygnus-v2-index-poststate-placeholder',exportName:'IndexPoststateEvidence'}),POST_PUBLIC_KEY:bindings.text(''),JOURNAL:bindings.r2({name:'cygnus-v2-index-successor-unconfigured'}),EXPECTED_SCHEDULER_OBJECT_ID:bindings.text(''),ARCHIVE_EVIDENCE_PUBLIC_KEY:bindings.text(''),SUCCESSOR_KEY:bindings.secret(),
}}});
