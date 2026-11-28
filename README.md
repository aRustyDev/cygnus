# Cygnus

Cygnus is a Workers-native KV v2-compatible secret service. An isolated 1Password vault stores versioned secret values. Cloudflare Durable Objects store version pointers, token state, rotation schedules, and audit journals.

This is an experimental implementation. Real 1Password, Cloudflare Access, recovery, and upstream CLI integration must be verified in staging before production use. The initial contract covers JWT login, token self-lookup and revocation, KV v2 put/get/list/delete, version reads and CAS. It does not implement OpenBao storage compatibility, seal/unseal, other auth methods, Transit, or dynamic leases.

## Development

Use Node 26.12 or later, Docker, and `npm install`. Run `npm run check` and `npm test`. Set `BAO_CLI` to an OpenBao v2.7.3 binary to include the CLI compatibility test, which uses a local server and mocked external services. Each service has a `cloudflare.config.ts` and can be built from its directory with `npx cf build`. The adapter build also builds its container image. Generated `.cloudflare` output is ignored.

The deployment configuration defaults to empty policy and JWT role maps, no 1Password vault, and no permitted probe hosts. It requires environment-specific settings and Cloudflare resources before deployment. Internal Workers disable workers.dev and preview URLs. The gateway is the only Worker with a workers.dev endpoint enabled.

Provision a separate 1Password vault and a service account with read/write access to that vault. Set `OP_VAULT_ID` in the adapter configuration and supply `OP_SERVICE_ACCOUNT_TOKEN` as an adapter Worker secret. Supply `CLOUDFLARE_API_TOKEN` only to the issuer Worker. Set `ALLOWED_PROBE_HOSTS` on both issuer and rotation Workers to the comma-separated allowed hostnames. Create the `cygnus-audit` R2 bucket. Bind a non-production Access application as the probe target. Configure a Cloudflare alert for the structured `rotation_needs_recovery` and `rotation_grace_deadline` log events.

Set `JWT_ROLES` to a JSON string mapping role names to `issuer`, `audience`, `jwksUri`, `boundClaims`, and `ttlSeconds` values. JWT expiry and the configured TTL bound the issued token lifetime. Set `POLICIES` to a JSON string mapping each role to an array of rules, each with `path` and `capabilities`. Paths refer to API routes such as `secret/data/app` and `secret/metadata/app`; suffix `/*` matches descendants. Capabilities are `read`, `list`, `write`, `delete`, and `rotate`. Policy defaults to deny.

Deploy private services before the gateway, and set the same environment-specific Worker names in all service bindings. No deployment has been performed by this repository setup. The rotation endpoints accept `POST /v1/rotation/configure` with `path`, `accountId`, `serviceTokenId`, `probeUrl`, `intervalSeconds`, `graceSeconds`, and `refreshSeconds`, `POST /v1/rotation/start` with `path`, `POST /v1/rotation/disable` with `path`, `GET /v1/rotation/schedule?path=<path>`, `GET /v1/rotation/jobs/{jobId}`, and `POST /v1/rotation/recover` with `jobId`. Disabling removes the schedule when no rotation job is active and preserves the managed credential and its versions. Recovery starts a new issuer operation and is reserved for a deliberate operator action after inspecting the original outcome.

1Password create outcomes that cannot be confirmed leave the affected KV path reserved. The DO periodically reconciles confirmed staged items. Operators must investigate unresolved reservations. Rotation logs identify jobs that need recovery and the previous secret's expiry. After restoring DO state, disable rotation and reconcile every active version with 1Password and Cloudflare Access before resuming.

The identity and issuer Workers enable Cloudflare’s `global_fetch_strictly_public` compatibility flag so a JWKS endpoint or Access probe on the same zone is fetched through public routing. Configure JWT issuer URLs and the probe-host allowlist deliberately because these requests pass through the public security and routing path.

Secret values are integrity-checked with HMAC-SHA-256. Generate one random 32-byte key, encode it as base64, and set the same `INTEGRITY_KEY` secret on the KV and issuer Workers. Store a recovery copy securely and retain it across deployments, rollback, and Durable Object restores. Key rotation is not implemented. Existing SHA-256 records are verified and migrated on access and when the vault Durable Object wakes and runs its alarm. Unavailable or tampered items remain eligible for retry and require operator investigation. Until every legacy record has been migrated, its unkeyed digest remains vulnerable to offline guessing.

## Live staging validation

`tests/live-staging.test.mjs` uses a disposable service token attached to an Access-protected staging application and an isolated 1Password vault. The test creates versioned items in the vault and rotates the designated Access service token. Its local Docker bridge uses the real 1Password SDK, and the KV, rotation, and issuer classes run against local SQLite. This checks the live 1Password and Access APIs; deployed Workers, Durable Objects, and Workflows require separate end-to-end validation.

Provide `OP_SERVICE_ACCOUNT_TOKEN`, `OP_VAULT_ID`, `CLOUDFLARE_API_TOKEN`, `CYGNUS_ACCESS_ACCOUNT_ID`, `CYGNUS_ACCESS_SERVICE_TOKEN_ID`, and `CYGNUS_ACCESS_PROBE_URL` in the test process environment, then run `CYGNUS_LIVE_STAGING=1 node --test tests/live-staging.test.mjs`. To validate 1Password alone, supply the two `OP_` variables and run `CYGNUS_LIVE_1PASSWORD=1 node --test tests/live-staging.test.mjs`. The probe must reject unauthenticated requests and allow the designated service token. The bridge image is built locally unless `CYGNUS_ADAPTER_IMAGE` names an existing image. The test simulates Workflow retry behavior by retrying only the credential verification step, allowing for Access propagation without repeating issuance. It leaves its generated items in the staging vault for inspection and stops its local container. It never prints secret values. If a run ends after staging a replacement, `CYGNUS_RECONCILE_OPERATION_ID` and `CYGNUS_RECONCILE_PATH` can identify that operation for local verification and promotion without issuing another credential. Local SQLite is ephemeral, so this reconstruction does not restore an earlier Workflow or Durable Object instance.

### Preparing an isolated staging deployment

`scripts/prepare-staging.mjs` creates a fresh temporary workspace containing only the project files needed to build the services. It uses `cygnus-staging-*` Worker, Workflow, Container, and R2 names and leaves the original configurations unchanged. Install dependencies first, then set the non-secret staging configuration before running it:

```sh
export STAGING_OP_VAULT_ID='<staging-vault-id>'
export STAGING_PROBE_HOST='<access-protected-staging-hostname>'
export STAGING_JWT_ROLES='<JSON role configuration>'
export STAGING_POLICIES='<JSON policy configuration>'
node scripts/prepare-staging.mjs
```

The command prints the temporary workspace path. Build and deploy its services using `cf` and a Cloudflare account scoped for staging. Provide secrets through protected files or the Cloudflare secret manager, with the same `INTEGRITY_KEY` for KV and issuer. Keep the signing key for a temporary test JWT issuer private and restrict its policy to test paths. A policy granting `rotation/*` permits rotation administration for all configured paths, so use a dedicated staging instance and remove that role after testing. Replace the test issuer with the intended workload identity provider for continued use.
