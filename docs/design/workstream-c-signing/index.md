# Cygnus local webhook signing proof

<a id="app-cygnus"></a>

The Workstream C credential packet passed five local checks against Cygnus base `18813405822a054bfaae1b9d3c5ed8adb18bf19b`. A separately issued dispatcher token read one scoped KV v2 leaf at an explicit version. A local consumer used the returned key to sign unchanged JSON and binary bytes. A separately implemented verifier accepted old and new signatures during a fixture overlap and rejected the old signature at its deadline.

The fixture used the repository's Gateway, Identity and TokenRecord, Policy, KV and Vault, Operations, and Audit and AuditJournal code. Node SQLite supplied disposable storage. In-process doubles supplied service-binding infrastructure, 1Password items and create-only archives. Requests to the synthetic JWKS endpoint were intercepted locally, with real JOSE signature and claim checks. The signing fixture used Web Crypto HMAC-SHA256 and the receiver used Node's independent HMAC implementation. A CAS write published the second unmanaged KV version. The Access service-token Rotation Worker and its managed credential contract are outside this packet.

[Cygnus PoC and Prototype roadmap](../roadmap.md) · [Implemented Worker contracts](../worker-specifications.md) · [Bootstrap, integrated tests and retirement](../implementation-tasks.md)

## Setup and run

Run from the Cygnus repository root with Node.js 26.14.0. The lockfile resolved JOSE 6.2.18. The recorded test had SHA-256 `9dd83ec2e268cbc9385fe59a58384e17b65bc9f53de22c9a775cde3dfb8aeaeb`. [Test source at the merged proof revision](https://github.com/aRustyDev/cygnus/blob/8f06a09726117095bf7f46fe78fdd3f2a93c02aa/tests/webhook-signing.test.mjs)

```sh
npm ci --ignore-scripts --no-audit --no-fund
node --test --test-reporter=tap tests/webhook-signing.test.mjs
npm run check
env -u BAO_CLI -u CYGNUS_LIVE_STAGING -u CYGNUS_LIVE_1PASSWORD npm test
```

All commands exited 0. The [targeted TAP evidence](result.tap) contains five checks and their enclosing test. TypeScript checking passed. The broader suite returned 274 passes and two voluntary skips, the upstream Bao binary integration and live provider staging.

The fixture starts with empty memory-only bindings, random throwaway keys and a workload credential separate from the provisioner. The provisioner receives only the seed and teardown grants for named paths. A test clock bounds the receiver overlap to 30 seconds and the dispatcher session to 120 seconds. The test intercepts every fetch. It drains pending admission and audit state before clearing the provider and archive fixture stores and closing SQLite handles. No account, managed provider, listening socket, scheduler or persistent test datastore is needed.

The follow-up evaluation exercises retired-version denial through the Gateway and the independent tombstone ledger. [Local retirement proof](../workstream-c-key-retirement/index.md)

## Executed gates

<a id="gate-exact-leaf"></a>
### Exact leaf and authenticated workload

**Passed, TAP check 1.** The actual JWT role claim, token record and exact-path Policy denied foreign role assumption and unauthorized resolution. The foreign workload could read its own preseeded leaf. The dispatcher could neither read its sibling nor list, write or delete. Unauthenticated and disallowed operations produced no provider read. The fixture rejects missing version before asking Gateway, whose general KV API also supports an implicit latest read. [Identity and Policy contracts](../worker-specifications.md#3-identity)

<a id="gate-pinned-signing"></a>
### Version-pinned read and byte-exact signing

**Passed, TAP check 2.** A successful explicit GET returned `Cache-Control: no-store` and the requested version in the KV envelope. The independent verifier accepted the original whitespace-preserving UTF-8 JSON and binary arrays. Reserialized JSON and truncated binary failed verification. Only the selected provider item was read. [KV contract](../worker-specifications.md#5-kv)

<a id="gate-rotation-overlap"></a>
### CAS rotation, key selection and overlap

**Passed, TAP check 3.** A second version committed under CAS and a stale update was refused. Explicit v1 and v2 reads selected distinct provider items. Both signatures verified during overlap, a version relabel failed, and the verifier rejected a previously signed v1 message exactly at expiry while continuing to accept v2. The reference remained the same leaf. [Cygnus Prototype contract](../roadmap.md#prototype-milestone--wire-identity-cas-and-fences)

<a id="gate-key-hold"></a>
### Fail-closed resolution

**Passed, TAP check 4.** An unknown version returned 404 without a provider read. The v1-only outage triggered a sanitized 503 and exactly one provider read for v1. The fixture returned a held outcome before any signature and v2 still worked for a separate request. This exercises the credential failure contract. Aethersprite owns durable delivery obligations and settlement. [Gateway contract](../worker-specifications.md#1-gateway)

<a id="gate-credential-teardown"></a>
### Expiry, revocation and cleanup

**Passed, TAP check 5.** The expired token was denied without a provider read. An independently issued active token still worked, then token readback returned 403 after revocation. The fixture erased the older provider item and verified a failed exact read. Cygnus tombstoned the current version and readback returned 404. The synthetic provider became empty. Startup and teardown were local and disposable. Operations reported zero outstanding admissions and the audit outboxes were drained. Archived mutation records contained versions 1 and 2, and redacted request events included denial, provider failure and revocation without the fixture keys or tokens. [Operations and Audit contracts](../worker-specifications.md#6-operations)

## Remaining gates

<a id="finding-retained-version"></a>
**Old-version custody remains open.** The receiver's overlap deadline is a fixture policy. After that deadline the same live dispatcher token could still read retained v1. The tested Gateway DELETE targets the current version only. The fixture erases the older item in the in-memory provider. For a hosted join, name who fences signing and retires each old version, then verify revocation and independent readback at the actual trust boundary. Late in-flight KV response behavior remains a separate Cygnus gate. [Cygnus Prototype milestone](../roadmap.md#prototype-milestone--wire-identity-cas-and-fences)

<a id="gate-hosted-custody"></a>
**Hosted custody and transport join are blocked.** This packet does not qualify deployed workload identity, real 1Password privileges, provider item destruction, Workflows, exact Hook0 signature framing, or the selected Aethersprite sender. The original Cygnus W-002 restore gate still requires a compatible proof or approved amendment. Qualify the exact hosted Cygnus candidate or an approved compatible signer before joining, with a named custodian and independent verifier and a documented self-service teardown. [Cygnus W-002](https://github.com/aRustyDev/cygnus/issues/14) · [Aethersprite signed transport qualification](https://github.com/aRustyDev/cHook0f/issues/3)
