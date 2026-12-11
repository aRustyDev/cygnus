import {bindings,defineConfig,exports} from 'cf/config';
// Separate immutable journal and private routing are deployment prerequisites.
export default defineConfig({worker:{name:'cygnus-identity-reset-lifecycle-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{IdentityLifecycle:exports.worker()},env:{LIFECYCLE_ENABLED:bindings.text('false'),LIFECYCLE_JOURNAL:bindings.r2({name:'cygnus-identity-lifecycle-unconfigured'}),LIFECYCLE_KEY:bindings.secret(),RESET_ISSUE_KEY:bindings.secret(),RESET_ACCESS_KEY:bindings.secret(),IDENTITY_PROOF:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IdentityProof'})}}});
