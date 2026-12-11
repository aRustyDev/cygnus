import { bindings, defineConfig, exports, defineContainer } from "cf/config";

// A separate application and class are required: scheduling policy is
// immutable for an existing Container application.
const bridge = defineContainer({
  name: "cygnus-1password-bridge-durable",
  schedulingPolicy: "durable-object",
  images: { base: { dockerfile: "../adapter/container/Dockerfile" } },
});

export default defineConfig({
  containers: [bridge],
  worker: {
    name: "cygnus-adapter-durable",
    entrypoint: "../adapter/src/index.ts",
    compatibilityDate: "2026-11-28",
    workersDev: false,
    previewUrls: false,
    observability: { enabled: true, redactQueryString: true, traces: { enabled: true } },
    exports: { DurablePasswordBridge: exports.durableObject({ storage: "sqlite", container: bridge }), PasswordReadAdapter: exports.worker() },
    env: {
      BRIDGE: bindings.durableObject({ worker: "cygnus-adapter-durable", exportName: "DurablePasswordBridge" }),
      OP_SERVICE_ACCOUNT_TOKEN: bindings.secret(),
      OP_VAULT_ID: bindings.text(""),
    },
  },
});
