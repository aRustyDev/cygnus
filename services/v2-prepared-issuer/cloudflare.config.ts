import {bindings,defineConfig,exports} from 'cf/config';
// Private prototype, disabled and bound only to placeholder resources.
export default defineConfig({worker:{name:'cygnus-v2-prepared-issuer-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
  exports:{PreparedIssuerDispatch:exports.worker()},env:{
    PREPARED_ISSUER_ENABLED:bindings.text('false'),CLOUDFLARE_API_TOKEN:bindings.secret(),INTEGRITY_KEY:bindings.secret(),ALLOWED_PROBE_HOSTS:bindings.text(''),
    PERMIT:bindings.worker({worker:'cygnus-v2-issuer-permit-unconfigured',exportName:'IssuerPrePostPermit'}),
    CLAIM:bindings.worker({worker:'cygnus-v2-ledger-unconfigured',exportName:'LedgerIssuerClaimV2'}),
    GATE:bindings.worker({worker:'cygnus-v2-issuer-gate-unconfigured',exportName:'IssuerGateProof'}),
    CONTROL:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'}),
    ADAPTER:bindings.worker({worker:'cygnus-v2-read-adapter-unconfigured',exportName:'PasswordReadAdapter'}),
    STAGE:bindings.worker({worker:'cygnus-v2-stage-unconfigured',exportName:'PreparedIssuerStage'}),
  }}});
