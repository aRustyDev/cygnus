import {bindings,defineConfig,exports} from 'cf/config';
// Placeholders: independent routing, archive immutability and key provisioning
// are deployment prerequisites. This Worker never authorizes restoration.
export default defineConfig({worker:{name:'cygnus-v2-replay-verifier',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{ReplayVerifier:exports.durableObject({storage:'sqlite'}),ReplayVerifierAdmin:exports.worker()},env:{
 REPLAY_ENABLED:bindings.text('false'),VERIFIER:bindings.durableObject({worker:'cygnus-v2-replay-verifier',exportName:'ReplayVerifier'}),
 CAPTURE:bindings.worker({worker:'cygnus-v2-restore-placeholder',exportName:'SchedulerReplayControl'}),SOURCE:bindings.worker({worker:'cygnus-v2-scheduler-placeholder',exportName:'SchedulerV2ReplaySource'}),
 DELTA_AUTHORITY:bindings.worker({worker:'cygnus-v2-history-placeholder',exportName:'V2HistoryReader'}),
 MIGRATION_ARCHIVE:bindings.worker({worker:'cygnus-v2-archive-reader-placeholder',exportName:'MigrationArchiveReader'}),RESTORE_HISTORY_ARCHIVE:bindings.worker({worker:'cygnus-v2-archive-reader-placeholder',exportName:'AuthorityArchiveReader'}),VERIFIER_JOURNAL:bindings.r2({name:'cygnus-v2-replay-verifier-unconfigured'}),
 RESTORE_OBSERVATION_KEY:bindings.secret(),VERIFIER_JOURNAL_KEY:bindings.secret(),VERIFIER_SIGNING_KEY:bindings.secret(),VERIFIER_PUBLIC_KEY:bindings.text(''),MIGRATION_HISTORY_KEY:bindings.secret(),
 MIGRATION_SOURCE:bindings.text(''),MIGRATION_TARGET:bindings.text(''),MIGRATION_ID:bindings.text(''),MIGRATION_EPOCH:bindings.text(''),MIGRATION_KEY_ID:bindings.text(''),MIGRATION_ANCHOR_ID:bindings.text(''),MIGRATION_ANCHOR_KEY_ID:bindings.text(''),MIGRATION_ANCHOR_PUBLIC_KEY:bindings.text(''),MIGRATION_RECEIPT_KEY_ID:bindings.text(''),MIGRATION_RECEIPT_PUBLIC_KEY:bindings.text(''),
}}});
