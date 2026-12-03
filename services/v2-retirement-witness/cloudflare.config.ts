import { bindings, defineConfig, exports } from 'cf/config';
// Provision the witness journal and keys independently of the source and pre-signer.
export default defineConfig({worker:{name:'cygnus-v2-retirement-witness-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{RetirementWitness:exports.worker(),QuarantineWitness:exports.worker(),QuarantineReader:exports.worker(),QuarantineInventory:exports.worker(),QuarantineExportProof:exports.worker()},env:{
 SOURCE:bindings.worker({worker:'cygnus-v1-source-ops-unconfigured',exportName:'OperationsRetiredMigration'}),
 PRE_ANCHORS:bindings.worker({worker:'cygnus-v2-migration-signer-unconfigured',exportName:'V2SignerAnchorRead'}),WITNESS_JOURNAL:bindings.r2({name:'cygnus-v2-retirement-witness-journal-unconfigured'}),
 MIGRATION_NAMES:bindings.text(''),SOURCE_LEASE_ID:bindings.text(''),SOURCE_LEASE_EPOCH:bindings.text(''),TARGET_LEASE_ID:bindings.text(''),TARGET_LEASE_EPOCH:bindings.text(''),PRE_PUBLIC_KEY:bindings.text(''),WITNESS_PUBLIC_KEY:bindings.text(''),WITNESS_PRIVATE_KEY:bindings.secret(),WITNESS_COMMIT_KEY:bindings.secret(),QUARANTINE_CAPTURE_ENABLED:bindings.text('false'),QUARANTINE_READ_ENABLED:bindings.text('false'),QUARANTINE_SOURCE_NAMESPACE:bindings.text(''),QUARANTINE_PUBLIC_KEY:bindings.text(''),QUARANTINE_PRIVATE_KEY:bindings.secret(),QUARANTINE_COMMIT_KEY:bindings.secret(),QUARANTINE_ENCRYPTION_KEY:bindings.secret(),
 }}});
