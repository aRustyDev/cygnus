# Cygnus exact-version webhook key retirement

<a id="app-cygnus"></a>

The local candidate prevents a still-authenticated dispatcher from reading a superseded signing key after retirement. The same dispatcher can still sign with the current version. The proof uses the repository's Gateway, Identity, Policy, KV, Vault, Operations and Audit code, with Node SQLite, disposable provider and archive doubles, synthetic key material and intercepted JWKS. The base is Cygnus main at `8f06a09726117095bf7f46fe78fdd3f2a93c02aa`.

[Workstream C local signing baseline](../workstream-c-signing/index.md#finding-retained-version) · [CY-I03 retirement and cleanup](../implementation-tasks.md#shared-prerequisites-and-integrated-tests) · [Cygnus roadmap](../roadmap.md#prototype-milestone--wire-identity-cas-and-fences)

The follow-up proof exercises reads that were already admitted when a superseded version was retired. [Exact-version release evidence](../workstream-c-retirement-fence/index.md)

## Custody contract

The Cygnus Gateway extension `POST /v1/<mount>/retire/<path>` accepts one positive safe integer `version`. An exact-route `retire` grant allows a custodian to tombstone a superseded unmanaged version. A dispatcher, verifier or principal with the existing data-route `delete` grant receives 403. New calls get 400 for a missing, malformed or current version, 404 for a missing version, and 403 for a managed path. Current-version DELETE retains its existing route and semantics.

The existing Vault deletion outbox serializes state changes on the leaf. A concurrent deletion of another version receives a conflict. Operations records a version-specific prepared and completed tombstone in its independent archive. Vault commits the corresponding deletion and audit outbox without changing the active pointer. A repeated retirement can recover its own pending deletion and a completed same-version retry creates no additional mutation. Dedicated retirement RPC methods fail closed when an older binding only exposes current-version deletion. This extension implements application-level retirement with a retained provider item.

[Gateway](../../../services/gateway/src/index.ts) · [Policy](../../../services/policy/src/index.ts) · [KV and Vault](../../../services/kv/src/index.ts)

## Run evidence

Run these commands from the Cygnus worktree. The recorded run used Node 26.14.0, npm 11.21.3 and lockfile-pinned JOSE 6.2.18.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node --test --test-reporter=tap tests/webhook-signing.test.mjs
node --test --test-reporter=tap --test-name-pattern='superseded retirement' tests/kv.test.mjs tests/gateway.test.mjs
npm run check
env -u BAO_CLI -u CYGNUS_LIVE_STAGING -u CYGNUS_LIVE_1PASSWORD npm test
```

Each command exited 0. The signing run passed 10 tests including two enclosing tests. The selected KV and Gateway run passed three tests. The full suite passed 281 tests and skipped the optional pinned Bao CLI and live provider integrations. TypeScript passed.

| Test source | SHA-256 |
| --- | --- |
| [Gateway signing and retirement fixture at #34](https://github.com/aRustyDev/cygnus/blob/68e54f24cf41d071d00f53454100c18679ab012b/tests/webhook-signing.test.mjs) | `c0211ac60f4ad5b1a9eb584e9835fddf2d7bfb4b4b9e78fb4a7faa9dd798baba` |
| [KV state and fence tests](../../../tests/kv.test.mjs) | `1361760e415e50ecce602bebc5a948106fbce7b30a582d078cbb0537097865c3` |
| [Gateway binding compatibility test at #34](https://github.com/aRustyDev/cygnus/blob/68e54f24cf41d071d00f53454100c18679ab012b/tests/gateway.test.mjs) | `1e437b8aa1716728d701979abf0adbbc2e9c78e1f62c7bb663035e5df601d70d` |

<a id="gate-overlap-and-scope"></a>
### Receiver overlap and independent custody

**Passed.** The separate receiver verifier accepted both versions immediately before the 30-second overlap deadline and rejected an old signature at the deadline. No unauthorized, sibling, malformed, current or unknown retirement wrote a deletion receipt. The custodian had permission to retire that one leaf and could neither read its value nor perform a current-version DELETE. [Signing TAP, test 2.1](signing.tap)

<a id="gate-retired-version"></a>
### Exact-version denial and uninterrupted current signing

**Passed.** The custodian got 204 after retiring v1. Both the original live dispatcher and an independent read-only principal got a fresh v1 denial while the v1 provider item was still present. The denied attempt returned a held outcome with zero provider lookups and zero key substitutions. Explicit v2 continued to produce a valid signature, and general latest read resolved v2. A repeated retirement after draining yielded one prepared/completed receipt pair and one archived mutation. [Signing TAP, test 2.2](signing.tap)

<a id="gate-serialized-deletion"></a>
### Pending deletion and independent readback

**Passed.** A held completion on v1 rejected a concurrent current-version DELETE and managed-path adoption. Version 2 remained readable. After the test simulated stale Vault metadata, the independent deletion ledger still denied v1 with its provider item present. A separate test held a stale ledger lookup until retirement had completed. The late operation left the original receipt and an empty outbox. The Gateway also returned a sanitized 503 with an older KV binding and made zero calls to current-version DELETE. [KV and Gateway TAP](retirement-kv.tap)

<a id="gate-retirement-cleanup"></a>
### Fixture cleanup

**Passed.** After independent v1 readback, the provisioner tombstoned the fixture's remaining v2, revoked all four scoped tokens, checked token denial and drained the Operations admissions, local KV outboxes and audit backlog. The fixture then confirmed both in-memory provider items were gone. Audit records excluded keys and tokens. SQLite and intercepted network services were disposed by the harness. [Signing TAP, test 2.3](signing.tap)

<a id="gate-hosted-retirement"></a>
### Hosted retirement remains blocked

1. Before execution, assign a Cygnus custodian, Aethersprite dispatcher owner and independent verifier. Pin the deployment versions, exact leaf and immutable key versions, receiver overlap clock, version-to-wire encoding, and scoped identity configuration. Confirm the isolated target can be recreated and retired through the normal self-service path.
2. During rotation, confirm successful use of v2 at the independent receiver. At cutoff, stop new v1 work, drain previously admitted v1 reads and sign operations, keep affected obligations visible, and have the custodian retire v1. If drain or retirement is uncertain, keep v1 work held until independent exact-version readback and receipt reconciliation succeed. The fixture orders the retirement at the cutoff. A hosted cutoff and the separate late in-flight KV response fence require their own acceptance.
3. Afterward, obtain readback from the dispatcher and independent verifier for v1 denial and valid v2 signatures. Join the receipts to the controlled Aethersprite attempts before accepting a signer. At teardown stop test ingress, drain and reconcile, revoke fixture identities and route grants, then verify the isolated resources and scoped provider items. Physical provider disposal requires separately authorized custody and provider-side readback. Keep independent evidence under the configured retention policy.

The local signing test uses decoded key bytes. The hosted join must also verify the chosen Hook0 framing and key representation end to end. Hosted signer qualification still requires the assigned target and identities, deployed application and provider readback, and the applicable Aethersprite delivery evidence. Cygnus W-002 hosted restore retains its original acceptance gate. [Cygnus W-002](https://github.com/aRustyDev/cygnus/issues/14) · [Aethersprite hosted signed transport](https://github.com/aRustyDev/cHook0f/issues/3)
