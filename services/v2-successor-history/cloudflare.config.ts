import {bindings,defineConfig,exports} from 'cf/config';
// Private, disabled candidate proof; no mutation or activation route.
export default defineConfig({worker:{name:'cygnus-v2-successor-history-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,exports:{SuccessorHistoryProof:exports.worker()},env:{
 SUCCESSOR_HISTORY_ENABLED:bindings.text('false'),ISSUER_PROOF:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'}),
 MIGRATION_ARCHIVE:bindings.worker({worker:'cygnus-v2-archive-reader-unconfigured',exportName:'MigrationArchiveReader'}),HISTORY_ARCHIVE:bindings.worker({worker:'cygnus-v2-archive-reader-unconfigured',exportName:'AuthorityArchiveReader'}),DELTA_AUTHORITY:bindings.worker({worker:'cygnus-v2-scheduler-history-unconfigured',exportName:'V2HistoryReader'}),
 MIGRATION_SOURCE:bindings.text(''),MIGRATION_TARGET:bindings.text(''),MIGRATION_ID:bindings.text(''),MIGRATION_EPOCH:bindings.text(''),MIGRATION_KEY_ID:bindings.text(''),MIGRATION_ANCHOR_ID:bindings.text(''),MIGRATION_ANCHOR_KEY_ID:bindings.text(''),MIGRATION_ANCHOR_PUBLIC_KEY:bindings.text(''),MIGRATION_RECEIPT_KEY_ID:bindings.text(''),MIGRATION_RECEIPT_PUBLIC_KEY:bindings.text(''),MIGRATION_HISTORY_KEY:bindings.secret(),
}}});
