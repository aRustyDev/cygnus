import { bindings, defineConfig, exports } from 'cf/config';
// Intentionally unconfigured, private, and non-activating. The source and
// target identity adapters must independently prove the actual bound objects.
export default defineConfig({ worker: {
  name:'cygnus-v2-migration-lease-unconfigured', entrypoint:'./src/index.ts', compatibilityDate:'2026-11-30', workersDev:false, previewUrls:false,
  exports:{V2MigrationProof:exports.worker(), V2MigrationImportProof:exports.worker(), V2RetiredMigrationProof:exports.worker(), V2MigrationAdmin:exports.worker(), V2SchedulerIndexClaim:exports.worker()},
  env:{
    GATE:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2MigrationGate'}),
    INDEX_GATE:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2SchedulerIndexGate'}),
    SOURCE_OPS:bindings.worker({worker:'cygnus-v1-source-ops-unconfigured',exportName:'OperationsMigration'}),
    SOURCE_VAULT:bindings.worker({worker:'cygnus-v1-source-vault-unconfigured',exportName:'VaultMigrationSource'}),
    TARGET_LEDGER_IDENTITY:bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerIdentityV2'}),
    TARGET_VAULT_IDENTITY:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'VaultIdentityV2'}),
    MIGRATION_NAMES:bindings.text(''),SOURCE_LEASE_ID:bindings.text(''),SOURCE_LEASE_EPOCH:bindings.text(''),
    CONTEXT_KEY:bindings.secret(),SIGNER_KEY_ID:bindings.text(''),SIGNER_PUBLIC_KEY:bindings.text(''),
    TARGET_LEDGER_PUBLIC_KEY:bindings.text(''),TARGET_VAULT_PUBLIC_KEY:bindings.text(''),
    SCHEDULER_OBJECT_ID:bindings.text(''),INDEX_POST_PUBLIC_KEY:bindings.text(''),
    SOURCE_NAMESPACE:bindings.text(''),TARGET_NAMESPACE:bindings.text(''),MIGRATION_ID:bindings.text(''),SOURCE_EPOCH:bindings.text(''),HISTORY_KEY_ID:bindings.text(''),HISTORY_KEY:bindings.secret(),ANCHOR_ID:bindings.text(''),ANCHOR_KEY_ID:bindings.text(''),ANCHOR_PUBLIC_KEY:bindings.text(''),RECEIPT_KEY_ID:bindings.text(''),RECEIPT_PUBLIC_KEY:bindings.text(''),
  },
} });
