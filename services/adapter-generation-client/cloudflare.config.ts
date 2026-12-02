import {bindings,defineConfig,exports} from 'cf/config';
// Private example only. Vault, authority and bridge remain disabled pending
// a bounded write/read flow, independent activation proof and topology audit.
export default defineConfig({worker:{name:'cygnus-generation-stage-client-unconfigured',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,observability:{enabled:true,redactQueryString:true,traces:{enabled:true}},exports:{GenerationStageClient:exports.worker()},env:{GENERATION_CLIENT_ENABLED:bindings.text('false'),SIGNER:bindings.worker({worker:'cygnus-v2-vault-unconfigured',exportName:'OrdinaryStageProof'}),BRIDGE:bindings.durableObject({worker:'cygnus-adapter-generation-unconfigured',exportName:'GenerationPasswordBridge'})}}});
