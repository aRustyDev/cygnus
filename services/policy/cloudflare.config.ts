import { bindings, defineConfig, exports, triggers, defineContainer } from "cf/config";
export default defineConfig({worker: {name: "cygnus-policy", entrypoint: "./src/index.ts", compatibilityDate: "2026-11-28", workersDev: false, previewUrls: false, observability: {enabled:true, redactQueryString:true, traces:{enabled:true}},  exports: {}, env: {POLICIES: bindings.text("{}")} } });
