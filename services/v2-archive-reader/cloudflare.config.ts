import { bindings, defineConfig, exports } from 'cf/config';
// Deploy privately, pin the Worker version and bind each bucket under separately managed access controls.
export default defineConfig({worker:{name:'cygnus-v2-archive-reader',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
  exports:{MigrationArchiveReader:exports.worker(),AuthorityArchiveReader:exports.worker()},
  env:{MIGRATION_ARCHIVE:bindings.r2({name:'cygnus-v2-bootstrap-unconfigured'}),HISTORY_ARCHIVE:bindings.r2({name:'cygnus-v2-history-unconfigured'}),TARGET_NAMESPACE:bindings.text(''),MIGRATION_ID:bindings.text('')}
}});
