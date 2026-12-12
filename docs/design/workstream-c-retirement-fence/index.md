# Cygnus retirement fence for already-admitted reads

<a id="app-cygnus"></a>

Cygnus now orders each successful Gateway KV response against retirement of the exact version in its payload. This local evaluation starts from Cygnus main at `68e54f24cf41d071d00f53454100c18679ab012b`, which contains the scoped retirement operation from #34. [Earlier retirement proof](../workstream-c-key-retirement/index.md) · [Gateway and Operations specifications](../worker-specifications.md#1-gateway)

Gateway validates the resolved version and completes its required outcome audit before calling `finishVaultRead`. Operations checks the live read admission, epoch and exact tombstone and completes the admission in one synchronous SQLite transaction on the same Durable Object that persists the tombstone. A prepared or completed tombstone denies release. Gateway discards the held response and records a redacted failure under the same request ID. An unavailable or invalid release decision produces a sanitized 503. Versions that were never retired remain eligible. [Gateway source](../../../services/gateway/src/index.ts) · [Operations source](../../../services/operations/src/index.ts) · [SQLite transaction contract](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#transactionsync)

## Reproduce the proof

Run from the worktree root. The recorded runs used Node 26.14.0, Miniflare 5.20261123.1-beta and workerd 1.20261123.1 from the lockfile.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node --test --test-reporter=tap --test-name-pattern='retirement wins|exact-version release RPC' tests/webhook-signing.test.mjs tests/gateway.test.mjs
node scripts/prove-retirement-fence.mjs
npm run check
env -u BAO_CLI -u CYGNUS_LIVE_STAGING -u CYGNUS_LIVE_1PASSWORD npm test
```

The targeted Node run passed four reported tests including an enclosing test. The full suite had 285 passes and two optional integration skips for Bao CLI and live provider services. TypeScript passed. The loopback-only workerd run used the real Gateway Worker, Operations service binding, SQLite Durable Object and local R2. Its Identity, Policy, KV return values and audit acknowledgment barrier are synthetic. The separate Node test uses the original full application fixture with real service logic and a disposable provider double. [Targeted TAP](retirement-fence.tap) · [Workerd result](workerd.txt)

Both production Worker configurations built locally with `../../node_modules/.bin/cf build` from their respective service directories. The output module SHA-256 digests were `c3eeb368ced93efbbf772762d6af278e2305b98d6e07d39a372212e940f983e8` for Gateway and `e301851957d5704959f3c198a9cd9a174b4ca547c5800585cce43fb6dae499fd` for Operations.

<a id="finding-baseline-delayed-release"></a>
### Merged baseline allowed the delayed response

The deliberately failing control ran the updated signing fixture against the merged #34 application code. A pinned read held during provider access and an implicit-latest read held at outcome audit each returned 200 after v1 retirement. The fixture asserted 404, so the control exited 1 with two expected failures. The evidence omits key material. [Baseline TAP](baseline.tap)

<a id="gate-exact-version-release"></a>
### Delayed pinned and latest reads

**Passed.** The dispatcher starts a v1 read, the separate custodian retires v1, and the provider still holds the v1 item. Both delayed responses return a no-store 404. The latest read uses the version resolved before the hold. The verifier continues signing with v2, observes v1 denial and sees no replacement-key substitution. Both trials verify the correlated release-failure record, revoke fixture tokens and drain admissions and outboxes before dropping their in-memory provider stores. [Node test and fixture](../../../tests/webhook-signing.test.mjs) · [Targeted TAP](retirement-fence.tap)

<a id="gate-prepared-tombstone"></a>
### Prepared tombstone across Workers RPC

**Passed.** Hold the dispatcher after the simulated successful audit acknowledgment. Prepare a v1 tombstone through the real Operations service and hold completion. The delayed response returns 404 during that window, while a v2 read succeeds. After completion, a fresh v1 read also returns 404. The test reads back both local archive receipts and zero outstanding admissions, then disposes the loopback runtime and its storage. [Runtime runner](../../../scripts/prove-retirement-fence.mjs) · [Worker fixture](../../../tests/fixtures/retirement-fence.worker.mjs) · [Workerd result](workerd.txt)

<a id="gate-mixed-version-release"></a>
### Mixed-version fail-closed behavior

**Passed locally.** A Gateway with an older Operations binding that lacks `finishVaultRead` returns a sanitized 503 and drains its outer read admission. A hosted update needs the new Operations RPC available before routing to the new Gateway and needs earlier Gateway versions drained before activating retirement. [Gateway regression test](../../../tests/gateway.test.mjs) · [Targeted TAP](retirement-fence.tap)

<a id="gate-hosted-retirement"></a>
### Hosted acceptance remains open

1. Before deployment, name the isolated target, custodian, dispatcher owner and independent verifier. Pin the paired Gateway and Operations artifacts, exact signing leaf and immutable versions, approved Hook0 key representation and overlap clock. Inventory the provider and teardown authorities.
2. During rotation, prove v2 at the controlled receiver. At cutoff, block new v1 starts and drain or hold earlier approved responses and sign operations. The application fence orders retirement against a release decision. A response already approved before the tombstone can still be in transit. The receiver deadline prevents acceptance of old signatures after its cutoff. Verify the composed fence and the exact receiver receipt in the selected deployment.
3. Afterward, reconcile admissions, preserve redacted receipts, revoke synthetic scopes and verify their denial, then obtain independent provider and resource readback. If cleanup or outcome remains uncertain, retain the isolated evidence and keep the affected work held.

Hosted signer acceptance still needs the actual provider, cutoff/drain witness and operational readback. Same-epoch token revocation and Cygnus W-002 remain separate acceptance gates. [Original hosted custody gate](../workstream-c-key-retirement/index.md#gate-hosted-retirement) · [Cygnus W-002 restore issue](https://github.com/aRustyDev/cygnus/issues/14)
