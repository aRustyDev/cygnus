import { bindings, defineConfig, exports } from 'cf/config';
// Isolated prototype. All names are placeholders and staging is disabled.
export default defineConfig({worker:{
  name:'cygnus-v2-stage-unconfigured',entrypoint:'../adapter/src/stage-fence-worker.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
  exports:{StageFenceState:exports.durableObject({storage:'sqlite'}),StageFenceIdentity:exports.worker(),VaultStageWriter:exports.worker(),IssuerStageWriter:exports.worker(),IssuerStageReceipt:exports.worker(),PreparedIssuerStage:exports.worker(),IssuerStageRecovery:exports.worker()},
  env:{
    STAGE_FENCE:bindings.durableObject({worker:'cygnus-v2-stage-unconfigured',exportName:'StageFenceState'}),
    BRIDGE:bindings.durableObject({worker:'cygnus-v2-onepassword-bridge-unconfigured',exportName:'DurablePasswordBridge'}),
    ARCHIVE:bindings.r2({name:'cygnus-v2-stage-history-unconfigured'}),
    VAULT_CONTROL:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2VaultProof'}),
    ISSUER_CONTROL:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'}),
    ISSUER_WRITER_FENCE:bindings.worker({worker:'cygnus-ledger-writer-fence-unconfigured',exportName:'LedgerWriterFenceMutation'}),
    VAULT_STAGE_PROOF:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'OrdinaryStageProof'}),
    ISSUER_STAGE_PROOF:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'IssuerStageProof'}),
    PREPARED_PERMIT:bindings.worker({worker:'cygnus-v2-issuer-permit-unconfigured',exportName:'IssuerPrePostPermit'}),
    ISSUER_GATE_PROOF:bindings.worker({worker:'cygnus-v2-issuer-gate-unconfigured',exportName:'IssuerGateProof'}),PREPARED_STAGE_ENABLED:bindings.text('false'),
    RECOVERY_INTEGRITY_ENABLED:bindings.text('false'),RECOVERY_INTEGRITY_KEY:bindings.secret(),
    BRIDGE_NAMESPACE:bindings.text(''),BRIDGE_STATE_KEY:bindings.secret(),STAGE_ENABLED:bindings.text('false'),
    VAULT_INTEGRITY_KEY_FINGERPRINT:bindings.text(''),ISSUER_INTEGRITY_KEY_FINGERPRINT:bindings.text(''),VAULT_STATE_KEY_FINGERPRINT:bindings.text(''),
  },
}});
