import {bindings,defineConfig,exports} from 'cf/config';
// Placeholder, private and non-activating. Independent topology/revocation
// signers and protected production routing do not yet exist.
export default defineConfig({worker:{name:'cygnus-v2-cross-target-observation-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
  exports:{V2CrossTargetObservation:exports.worker()},env:{
    MIGRATION_PROOF:bindings.worker({worker:'cygnus-v2-migration-lease-unconfigured',exportName:'V2MigrationImportProof'}),
    LEDGER_IDENTITY:bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerIdentityV2'}),
    VAULT_IDENTITY:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'VaultIdentityV2'}),
    LEDGER_TARGET:bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerMigrationTargetV2'}),
    VAULT_TARGET:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'VaultMigrationTargetV2'}),
    LEDGER_HISTORY:bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerHistoryReaderV2'}),
    VAULT_HISTORY:bindings.worker({worker:'cygnus-v2-vault-history-unconfigured',exportName:'VaultHistoryReader'}),
    LEDGER_PUBLIC_KEY:bindings.text(''),VAULT_PUBLIC_KEY:bindings.text(''),
  }
}});
