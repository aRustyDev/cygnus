# Cygnus revised decomposition — production target

Status: **proposed and not implemented; phase 3 independently accepted at `9bb86ea2058c735addb86767862b6a1523109811`**. Candidate revision `25ede01cdb8463f544911118bd65ee97615423a2`; implementation baseline `5b3e0bd26ce87ae44c37039166dcdd3a9da23ba6`; OpenBao v2.7.3 remains the scoped compatibility oracle. The [seam inventory](initial-seams.md) preserves the operations, evidence and stable draft IDs. Phase-two analysis (local run record `runs/20261209-deja-design/wave1/cygnus/phase-02-analysis.md`), plan (local run record `runs/20261209-deja-design/wave1/cygnus/phase-02-plan.md`), and draft plan (local run record `runs/20261209-deja-design/wave1/cygnus/draft-plan/PLAN.md`) are uncommitted run inputs, not accepted deployment evidence. All production behavior and qualification below are design requirements unless explicitly identified as current source.

The [phase 4 Worker specifications](worker-specifications.md) are a separate draft pending independent review.

The [reconciled stage plan](stage-plan.md) governs the proposed sequence and gates; this document retains its domain-specific detail.

## Configured Worker-binding DAG

Arrows mean a configured cross-Worker service binding from caller to callee; named exports are shown where consequential. Self-bindings to a Worker's own DO or Workflow, R2, provider calls, and public HTTP are omitted. This is a configuration graph, not a statement that each call runs on every request. See the individual [Gateway](../../services/gateway/cloudflare.config.ts), [KV](../../services/kv/cloudflare.config.ts), [Rotation](../../services/rotation/cloudflare.config.ts), [Audit](../../services/audit/cloudflare.config.ts), [Identity](../../services/identity/cloudflare.config.ts), [Issuer](../../services/issuer/cloudflare.config.ts), [Checkpoint](../../services/checkpoint/cloudflare.config.ts), [Consumer](../../services/staging-consumer/cloudflare.config.ts) and [Monitor](../../services/staging-monitor/cloudflare.config.ts) configurations.

```mermaid
flowchart LR
 SC[Staging Consumer] --> G[Gateway]
 SC --> M[Staging Monitor]
 CP[Checkpoint] -->|VaultRecovery| K[KV]
 CP -->|SchedulerRecovery| R[Rotation]
 G --> I[Identity]
 G --> P[Policy]
 G --> K
 G --> R
 G --> A[Audit]
 G --> O[Operations]
 M --> A
 M --> O
 I --> A
 I --> O
 R --> K
 R --> E[Issuer]
 R --> A
 R --> O
 R --> D[Adapter]
 E --> K
 E --> D
 E --> O
 A -->|AuditKV| K
 A --> O
 K --> D
 K --> O
```

Adapter-durable is an alternative deployment configuration, not an additional edge in this configured graph. Audit → KV is a binding; it does not imply KV → Audit. The DAG permits dependency-first deployment, subject to actual provisioning and mixed-version verification.

The staging application has a **different** possible readiness loop: Consumer → Gateway → Identity, while Identity fetches the Consumer's public JWKS URL when that role is configured. The public JWKS fetch is not a service binding. Deploy Gateway and Monitor before Consumer because Consumer binds both. Deploy Consumer with Cron disabled using an explicitly modified fixture configuration (the checked-in configuration enables Cron), configure its JWKS and role, verify the public HTTPS JWKS, issuer, signer key and role claims, and only then enable the schedule. An independently hosted JWKS is an alternative. Verify the real deployment ordering rather than infer that a binding cycle exists. [Consumer source](../../services/staging-consumer/src/index.ts) · [Identity source](../../services/identity/src/index.ts).

## Proposed boundaries and cutover

```mermaid
flowchart LR
 U[API client] --> G[Public Gateway]
 OP[Authenticated operator] --> OG[Private Operator Gateway]
 G --> I[Identity]
 G --> P[Policy]
 G --> K[Vault authority]
 OG --> I
 OG --> OA[Operations admin and recovery]
 OG --> AO[Operator audit]
 OG --> VR[Vault and Scheduler recovery]
 CP[Checkpoint cron] --> VB[Vault bookmark-only export]
 CP --> SB[Scheduler bookmark-only export]
 VB --> K
 SB --> S[Scheduler authority]
 CP --> B[(Checkpoint R2)]
```

Current public Gateway routes `/v1/operations/*` and holds `OperationsAdmin`, `AuditOperator`, `VaultRecovery`, `RecoveryTarget` and `SchedulerRecovery` bindings; it authenticates operator role and subject and performs per-action audit. Current Checkpoint uses only bookmarks but holds full `VaultRecovery` and `SchedulerRecovery` exports. See [Gateway source](../../services/gateway/src/index.ts) and [Checkpoint source](../../services/checkpoint/src/index.ts).

Propose a separately deployed private Operator Gateway with authenticated operator role and subject, per-action authorization, admission and audit, explicit request identity and least-privilege named downstream exports. Its ingress mechanism, caller authentication, network exposure and break-glass identity are open decisions; a private binding alone is not operator authentication. Keep ordinary client ingress and its wire contract on Gateway. Introduce bookmark-only named exports exposing only current bookmark retrieval, grant them to Checkpoint, and retain restore actions only on operator recovery interfaces. These changes isolate privileged capability and release scope without splitting state owners. Added deployment, policy and version coordination are the cost.

Cut over incrementally: inventory existing operations and exact route, auth, response and audit behavior; implement and test the new paths against pinned CLI/operator clients; deploy backwards-compatible named exports; provision and verify the new operator caller; move each route with a rollback and single authority; observe admission and audit under both versions; remove old privileged bindings only after no caller depends on them. Checkpoint cutover separately verifies bookmark shape and loss behavior. Mixed-version compatibility, caller authorization and rollback are gates; no new interface or cutover is asserted to exist.

## Atomic ownership and recovery

| Authority | Atomic local state that stays together | Cross-boundary obligation |
| --- | --- | --- |
| Vault SQLite DO | CAS, reservations, version and active pointer, tombstones, publication/deletion and audit outboxes | Provider writes and Operations evidence are outside the local transaction. Unknown responses remain reserved; reconcile identity and result before retry or acknowledgement. |
| Operations SQLite DO | epoch, admission and registry, recovery permits and issuer evidence | Independent R2 archive and provider state are separate failure domains; a local commit or archive presence alone does not prove completeness or freshness. |
| Identity TokenRecord DO | token TTL and revocation per digest | Registry/epoch and final response fence need separate proof; W-005/W-007 cover delayed egress and same-epoch revoke. |
| Scheduler SQLite DO | jobs, schedule, claims, roster/adoption and outboxes | Workflow, issuer, Vault and consumers are separate. Never repeat an ambiguous external issuance; require exact roster and version acknowledgements. |
| Audit SQLite DO | journal and producer outbox handling | Synchronous export acknowledgement and independently recoverable R2 evidence remain required at the existing promised boundary. Queue delivery cannot substitute for it. |

Drained, sealed PITR requires marker and bookmark verification, independent evidence reconciliation, old-token fencing and an explicit reopening decision; independently sampled bookmarks do not form a coordinated snapshot. R2 and DO PITR have distinct retention, permissions and account-loss boundaries; neither establishes protection from coordinated account/key/provider loss. The proposed zero acknowledged mutation RPO and ≤60-minute RTO in the draft recovery (local run record `runs/20261209-deja-design/wave1/cygnus/draft-plan/docs/recovery.md`) are scoped goals, not measured guarantees.

**W-002 / #14 remains blocked at its original combined acceptance**: C-007 (local run record `runs/20261209-deja-design/wave1/cygnus/draft-plan/phase/00-poc/c-007-sealed-recovery.md`) asks for a hosted restored bookmark/marker result while an uncertain issuer admission is retained, whereas the [current runbook](../recovery.md) requires zero outstanding admissions before hosted PITR. A drained sealed restore drill and a separate retained-admission rejection/non-repeat drill produce useful but narrower evidence and do not close W-002. An owner must review a compatible mechanism or amend the original acceptance. Preserve affected dependency IDs rather than silently waiving the blocker. The independent synthetic slice remains available; it does not claim W-002 completion.

## Conditional platform choices

Provider references below were checked in phase two on 2026-12-09; account-specific limits, pricing and current availability still need qualification. None of these alternatives authorizes weakening an existing acknowledgement or state invariant.

| Choice | Decision and trigger | Qualification and failure boundary |
| --- | --- | --- |
| Workers and service bindings | Keep existing private services; split operator ingress for privilege isolation. | Authenticate callers and authorize each action; verify exports, deployment ordering and mixed-version rollback. [Bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/). |
| SQLite DO | Retain current single-writer authorities. Shard only after measured contention and a cross-shard ownership, fence and recovery design. | Measure hot keys and storage limits; prove migration, ordered CAS, no dual writers, restore and rollback. [SQLite storage](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/) · [migrations](https://developers.cloudflare.com/durable-objects/reference/durable-objects-migrations/). |
| Workflows | Keep Rotation Workflow colocated initially. Extract only if measurable privilege or independent-release benefits exceed extra coordination. | Preserve Scheduler claims and provider non-repeat across crash, retry and old/new versions. [Workflows API](https://developers.cloudflare.com/workflows/build/workers-api/). |
| Queues | Optional redacted wake-ups for backlog/fan-out, not authoritative writes or audit success. | Handle duplicate delivery, retry and dead letters; retain transactional outbox and periodic reconciliation when delivery fails. [Delivery guarantees](https://developers.cloudflare.com/queues/reference/delivery-guarantees/). |
| K2 | Evaluate only for an actual replayable ordered fan-out requirement and sized retention. | Establish ordering scope, retention, access, duplicate/replay and recovery under account limits; authoritative DO outboxes and scans remain. [K2](https://developers.cloudflare.com/k2/). |
| R2 | Retain audit, recovery and checkpoint evidence subject to separate authorization and retention controls. | Verify integrity, conditional-write protocol, completeness, key recovery and account-loss fault model; object existence alone is not a sealed history or provider deletion proof. [Consistency](https://developers.cloudflare.com/r2/reference/consistency/). |
| D1 / KV | D1 may hold a rebuildable read projection if measured queries warrant it; Workers KV may hold non-authoritative configuration/cache. | Neither replaces Vault pointer/CAS, admissions or token revocation authority; define lag, rebuild and stale-read handling. |

## Support independence and fresh fixture

No new Support request, provider-only restoration or quota exception is part of this design. The operator must check account/tier, quotas, permissions, public JWKS, available self-service resource creation, DO PITR, R2 and Container capacity before selecting a fixture. Phase-two documentation review is not proof that these work in the target account. If a capability is unavailable without provider intervention, narrow or defer that capability and retain the independently usable synthetic slice; do not claim Support independence for an unverified path.

Provision an isolated state backend, operator identity, provider double and independent audit/recovery stores. Provide an independently reachable HTTPS JWKS whose public key and key ID match the synthetic JWT signer; configure its issuer, audience, subject and narrow role and validate fetch and signature verification. For the checked-in binding topology, provision Operations and Adapter first, then KV, Audit, Identity, Policy, Issuer, Rotation, and Gateway; Checkpoint follows KV and Rotation. This ordering includes Issuer because Rotation binds it. Configure required secrets and bindings, validate readiness, and exercise one synthetic operation. Staging Consumer is optional for that slice: provision Monitor after Operations and Audit, then Consumer after Gateway and Monitor; deploy with Cron disabled, configure and verify the public JWKS and role, and only then enable Cron as described above. Stop ingress and schedules, fence and reconcile pending work, revoke scoped credentials, and remove only identified fixture resources in reverse order; read back resources and provider-side state. Local object absence does not establish physical deletion at 1Password or other providers. Record self-service gaps, remaining evidence and ownership; no hosted execution is claimed.

## Cross-project boundary

[CY-DEJA-01](initial-seams.md#provisional-cygnus--deja-contract) remains bilateral and provisional: owners, identity and path scope, token expiry, cache duration, outage behavior, version and exact adoption roster require agreement. Deja bootstraps with an independently provisioned initial credential. Cygnus owns version publication and authorization; Deja owns safe consumption, refresh and disposal. One acknowledgement proves only the identified consumer's reported adoption. No live integration or universal revoke guarantee follows from this design.
