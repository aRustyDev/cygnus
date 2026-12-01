import {bindings,defineConfig,exports} from 'cf/config';
// Isolated placeholder: all journal and authority bindings must be pinned and
// independently protected before any caller enables this experimental fence.
export default defineConfig({worker:{name:'cygnus-ledger-writer-fence-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{LedgerWriterFence:exports.durableObject({storage:'sqlite'}),LedgerWriterFenceMutation:exports.worker(),LedgerWriterFenceSeal:exports.worker()},
 env:{FENCE_ENABLED:bindings.text('false'),FENCE_NAMESPACE:bindings.text(''),FENCE_KEY:bindings.secret(),FENCE_ARCHIVE:bindings.r2({name:'cygnus-ledger-writer-fence-unconfigured'}),FENCE:bindings.durableObject({worker:'cygnus-ledger-writer-fence-unconfigured',exportName:'LedgerWriterFence'}),ISSUER_PROOF:bindings.worker({worker:'cygnus-v2-control-unconfigured',exportName:'V2IssuerProof'})}}});
