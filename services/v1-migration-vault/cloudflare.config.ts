import { bindings, defineConfig, exports } from 'cf/config';
// Isolated template, not the live Vault. Deployment against a legacy source
// requires applying this wiring to the Worker which owns the actual Vault DO.
export default defineConfig({ worker: {
  name:'cygnus-v1-source-vault-unconfigured', entrypoint:'../kv/src/index.ts', compatibilityDate:'2026-11-28', workersDev:false, previewUrls:false,
  exports:{ Vault:exports.durableObject({storage:'sqlite'}), VaultMigrationSource:exports.worker(), VaultMigrationObservation:exports.worker(), RotationKV:exports.worker(), IssuerKV:exports.worker(), AuditKV:exports.worker(), VaultRecovery:exports.worker() },
  env:{
    INTEGRITY_KEY:bindings.secret(),
    V2_SOURCE_MANIFEST_KEY:bindings.secret(),
    VAULT:bindings.durableObject({worker:'cygnus-v1-source-vault-unconfigured',exportName:'Vault'}),
    ADAPTER:bindings.worker({worker:'cygnus-v1-source-adapter-unconfigured'}),
    OPERATIONS:bindings.worker({worker:'cygnus-v1-source-ops-unconfigured'}),
    RECOVERY_OPERATIONS:bindings.worker({worker:'cygnus-v1-source-ops-unconfigured',exportName:'OperationsRecovery'}),
    MIGRATION_OPERATIONS:bindings.worker({worker:'cygnus-v1-source-ops-unconfigured',exportName:'OperationsMigrationFence'}),
  },
} });
