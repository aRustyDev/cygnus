import {bindings,defineConfig,exports} from 'cf/config';
// Private and disabled; independent archive, bindings and isolation are prerequisites.
export default defineConfig({worker:{name:'cygnus-v2-admission-fence',entrypoint:'./src/index.ts',compatibilityDate:'2026-11-30',workersDev:false,previewUrls:false,
 exports:{AdmissionIngress:exports.worker(),AdmissionSink:exports.worker(),AdmissionAdmin:exports.worker()},env:{ENABLED:bindings.text('false'),JOURNAL:bindings.r2({name:'cygnus-v2-admission-fence-unconfigured'}),NAMESPACE:bindings.text(''),KEY:bindings.secret(),MAX_EVENTS:bindings.text('32')}}});
