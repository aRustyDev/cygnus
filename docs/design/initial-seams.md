# Cygnus seam inventory — revised phase 3

Status: **revised, provisional design**, 2026-12-09. See the [decomposition decision and diagrams](decomposition.md); the phase 3 decomposition was independently accepted at `9bb86ea2058c735addb86767862b6a1523109811`. This is a source inventory and proposed slice, not a release approval, hosted test report, or decision to split deployments. Source: Cygnus `5b3e0bd26ce87ae44c37039166dcdd3a9da23ba6`; OpenBao v2.7.3 `0439ef5812538733afb277b4445a54706edc1db7` is the compatibility oracle, not an assertion of full OpenBao parity. The supplied uncommitted draft snapshot at `runs/20261209-deja-design/wave1/cygnus/draft-plan` and its `draft-digests.json` retain their own scope; the phase plan reports all 59 hashes matched. Draft feature/capability/work IDs below identify existing plans, not completed work. Experimental retention-readiness `c9eea95ae43485696c33226e01109534566342f4` is a separate candidate, not part of the pinned main implementation. See [README](../../README.md), [recovery](../recovery.md), and the [pinned draft assessment](https://github.com/aRustyDev/cygnus/blob/5b3e0bd26ce87ae44c37039166dcdd3a9da23ba6/README.md).

## Current topology and authority

The following operation-oriented diagram combines configured bindings with a public network fetch and provider calls. It is not a Worker-binding graph; the exact configured DAG and the separate staging readiness dependency are shown in [decomposition](decomposition.md#configured-worker-binding-dag).

The configuration describes Worker deployments and bindings, not proof of their current hosted state. Gateway has `workersDev: true`; its Worker service bindings cross into private services. Staging Consumer separately exposes `workersDev: true` for its public JWKS endpoint, and calls Gateway and private Monitor bindings. The other listed Workers have `workersDev: false` and previews disabled. See the [Gateway configuration](../../services/gateway/cloudflare.config.ts), [Consumer configuration](../../services/staging-consumer/cloudflare.config.ts), and [Monitor configuration](../../services/staging-monitor/cloudflare.config.ts).

```mermaid
flowchart LR
 C[Client / operator] --> G[Gateway: public API]
 SC[Staging consumer: public JWKS] -->|private binding| G
 I[Identity: token DO per digest] -->|public JWKS fetch| SC
 G --> I
 G --> P[Policy]
 G --> K[KV: singleton Vault DO]
 G --> O[Operations: singleton DO]
 G --> R[Rotation: singleton Scheduler DO + Workflow]
 G --> A[Audit: singleton Journal DO]
 K --> AD[Adapter + bridge DO / Container]
 AD --> OP[1Password vault]
 K --> O
 R --> IS[Issuer]
 IS --> AD
 IS --> CF[Cloudflare Access API]
 R --> K
 R --> A
 A --> AR[(Audit R2)]
 O --> OR[(Recovery R2)]
 CP[Checkpoint cron] --> K
 CP --> R
 CP --> CR[(Checkpoint R2)]
 SC --> M[Monitor + Watchdog DO]
 M --> O
 M --> A
```

| Boundary / owner | Observed responsibility and evidence | Initial unresolved question |
| --- | --- | --- |
| Gateway | Public HTTP routing, authentication, authorization, operation admission and audit coordination; private recovery/admin bindings. [Source](../../services/gateway/src/index.ts) | Define exact client/error compatibility and egress fence under concurrent revoke. |
| Identity | Role-configured remote JWKS verification, token TTL/revoke and SQLite TokenRecord per token digest; registry/epoch coordination with Operations and audit outbox. [Source](../../services/identity/src/index.ts) | JWKS availability, role claims, registry completeness and final response fencing. |
| Policy | Scoped path/capability decision from configured policy; not token storage. [Source](../../services/policy/src/index.ts) | Canonicalization and disclosure of discovery/list names. |
| KV/Vault | One named SQLite Vault per deployment owns path versions, active pointer, CAS, tombstones, reservations and publication/deletion/audit outboxes; provider owns value items. [Source](../../services/kv/src/index.ts) | Atomicity across SQLite, independent ledger and provider; ambiguous writes and compatibility. |
| Operations | One named SQLite OperationsState per deployment owns maintenance epoch, admissions, registry, issuer/recovery evidence and independent archives in R2. [Source](../../services/operations/src/index.ts) | Independent history completeness, late admissions and recovery authorization. |
| Audit | One named SQLite AuditJournal per deployment receives events, synchronously exports to R2 and drains producer outboxes; operator audit has its own path. [Source](../../services/audit/src/index.ts) | Availability/retention and whether each acknowledgement has the intended durable evidence. |
| Rotation | One named Scheduler DO per deployment owns schedules, jobs, roster/adoption and outboxes; Workflow drives issuer and publication. [Source](../../services/rotation/src/index.ts) | Provider uncertainty, schedule and roster fencing, rollout and bounded history. |
| Issuer | Calls Access provider and adapter under Operations admission, records receipt via KV. [Source](../../services/issuer/src/index.ts) | Reconcile uncertain external issuance without duplicate calls. |
| Adapter / Adapter-Durable | 1Password bridge Worker, DO and Container mediate immutable item access; durable scheduling alternative is a separate application/class using the same entrypoint. [Standard](../../services/adapter/cloudflare.config.ts), [durable](../../services/adapter-durable/cloudflare.config.ts), [migration scope](../bridge-migration.md) | Bridge migration is experimental and narrowly gated; provider disposal and Container availability/capacity need separate qualification. |
| Checkpoint | Scheduled Worker samples Vault and Scheduler recovery bindings and writes a manifest to R2. [Source](../../services/checkpoint/src/index.ts) | Independent bookmarks are not an atomic distributed backup or proof of safe resume. |
| Staging Consumer / Monitor | Scheduled consumer uses dedicated JWT identity to read, probe and acknowledge; Monitor consumes heartbeat and operations/audit metrics in a Watchdog DO. [Consumer](../staging-consumer.md), [Monitor](../../services/staging-monitor/src/index.ts) | Heartbeat is a self-report and staging observations cannot establish production adoption. |

## Principal operations and failure boundaries

These describe existing mechanisms at the source revision; expected future compatibility and proof obligations are separately marked.

| Operation and initiating actor | Entry → authority → outcome | Failure, trust boundary and open decision |
| --- | --- | --- |
| JWT login, token lookup/revoke | Client → Gateway → Identity verifies role-bound JWT through remote JWKS; TokenRecord owns token TTL/revocation, Operations records epoch/registry; audit records outcomes. | JWKS/network failure is distinct from invalid claims. A new request needs current authority; same-epoch revoke can race final value egress. Define and prove the final fence before claiming all delayed responses are denied. Draft F-001/C-002/W-005/W-007. |
| Discovery and reads | Client token → Gateway Identity/Policy → scoped mount discovery or Vault metadata → Adapter provider item → audit outcome → response. Latest and explicitly requested versions are distinct; a deleted latest must not fall back to an older value. | Policy covers paths and metadata names; provider or audit failure must not release an unaudited value. Verify actual HTTP shapes and version errors against the pinned CLI (F-002/C-001/W-001/W-004). |
| CAS write | Client → Gateway admission and Policy → Vault reserves path/version under CAS → adapter stages provider item → independent Operations publication prepare → Vault commits pointer, receipt and transactional outboxes → independent completion/audit export → response/reconciliation. | Provider call and SQLite are not one transaction. An uncertain provider result or pending predecessor is retained and reconciled, not blindly reissued. Production independent durability acknowledgement is a proposed requirement requiring proof (C-003/C-004/C-005, W-006/W-008/W-014). |
| Soft delete | Authorized client → Vault/Operations independent version tombstone and local deletion, with outbox for reconciliation → audited result. | Preserve metadata/history; pending tombstone blocks unsafe read. Pre-ledger history requires separately attested baseline; explicit version delete/undelete is a future compatibility obligation (F-003/W-009). |
| Audit and operations | Gateway and producers → Audit journal or producer transactional outbox → R2; Operations admissions fence external and state-changing work. | Failed or uncertain export retains outbox/admission; a successful local commit does not prove an independently archived receipt. Read outcome and mutation acknowledgement boundaries need separate tests (C-006/W-011). |
| Rotation and adoption | Operator or cron → Scheduler/Workflow → readiness check → admitted Issuer → Access API and bridge → Vault publication → exact enrolled consumer reads, probes and acknowledges version. | Never repeat ambiguous issuance; old and new credentials can overlap. A consumer acknowledgement is an identity-scoped assertion, not proof of every instance. Disable rejects unsafe active/adoption state. See [replacement procedure](../staging-access-replacement.md); F-004/W-010. |
| Checkpoint, restore, replacement | Checkpoint periodically samples state; operator enters maintenance, drains and reviews independent publication, issuer and tombstone evidence before guarded restore or separately provisioned replacement. | Restore request, observed PITR and safe reopening are different claims. Bookmarks, manifests and local timeout do not establish cross-system atomicity; retain quarantine and uncertain issuer admissions. Clean replacement isolates one credential and does not authorize old namespace resume. [Recovery](../recovery.md), C-007/W-002/W-014. |

## Independent synthetic first slice

Proposed PoC: one isolated synthetic mount and value, dedicated JWT role/subject and narrow policy, a deterministic provider double, independent audit sink, and the pinned Bao CLI/API oracle. No Deja service, live provider rotation, or hosted restore is prerequisite. Configure the deployment and provider double so authoritative Vault and audit behavior are exercised; capture only redacted event IDs and expected version numbers.

1. Login with a valid short-lived JWT and reject an invalid or wrong-scope identity. Discover only the authorized mount.
2. CAS create at zero, update at the current version, reject stale CAS without a new version, and verify latest and exact prior-version reads. Exercise the real CLI wire calls and record status/body differences as unresolved compatibility findings.
3. Verify matching audit outcomes and no secret/token in logs or evidence. Revoke the token and deny new work; independently test a held read at the final egress boundary. An already-passed fence and the same-epoch race must be documented, not treated as a universal revocation guarantee.
4. Inject an uncertain provider response and export outage; preserve and reconcile the reservation/outbox without duplicate publication. Record what the double proves and what a real provider would still need to qualify.

Draft IDs: F-001, F-002, C-001 through C-005, W-001, W-004 through W-008 and W-011. They are planned acceptance, not evidence of execution. This slice does not prove hosted PITR, real 1Password behavior, Access token generation, production durability or Deja integration.

## Recovery conflict and gates

- **W-002 scope conflict:** the snapshot's C-002/C-005/C-007/F-005 acceptance asks for one hosted observed restore with a retained uncertain issuer admission. The pinned [recovery runbook](../recovery.md) requires zero outstanding admissions for hosted PITR. Do not claim that combined case is executable or passed. Separately qualify a drained, sealed hosted PITR with marker/bookmark evidence, and test retained uncertain issuer work plus restore rejection/duplicate-dispatch fencing without forcing admissions clear. The original combined acceptance remains blocked; separate drills do not satisfy it. An owner must approve a compatible mechanism or amend W-002 before its combined proof can be promised. This does not block the independently scoped synthetic first slice.
- Same-epoch revoke versus response egress needs an explicit ordering guarantee and adversarial test; W-005/W-007 remain open.
- Bridge cutover is restricted by its specific attested preconditions and limits; it is not general restored-state or managed-credential migration. [Bridge procedure](../bridge-migration.md).
- The independent ledger starts at deployment and does not prove complete prior history or current external issuer generation. Reopen only under a separately specified, verified authority; an archive or ready observation alone is not permission.

## Provisional Cygnus → Deja contract

Bilateral contract **CY-DEJA-01**, both owners and exact API/schema/SLAs open. Deja can bootstrap and operate independently of Cygnus via an independently provisioned initial credential; no circular dependency on the secret service it is trying to start. A future integration identifies the consumer workload identity and exact authorized mount/path, obtains a bounded token, and retrieves a versioned credential. Cygnus owns publication/version history and access decisions; Deja owns safe use, refresh, bounded cache and disposal of its copies. Rotation carries an immutable version and explicitly agreed consumer roster; Deja acknowledges only after successful use by the identified consumer. Revocation blocks new authorized access subject to the egress gate above. Cache TTL, stale-on-outage policy, fail-closed behavior, maximum exposure, replay, alerting, failure recovery and provider-specific lease semantics require agreement and tests. Neither service may infer full fleet adoption from one acknowledgement. Avoid a live integration until both projects accept this contract.

## Security, bootstrap and cleanup envelope

Raw secret values, JWTs, service tokens, signing keys and provider credentials must never appear in documentation, logs, traces or test evidence. Paths, mount names, roles, subjects, provider IDs, HMACs, bookmarks and event correlations are sensitive metadata: minimize, scope access, redact where possible, and set retention deliberately. A keyed integrity tag authenticates its bound content, not freshness or provenance. Separate runtime service bindings, application authorization and operator control-plane permissions; exact role scopes and ownership remain qualification tasks.

Proposed fresh isolated fixture, not an executed deployment: operator verifies account/tier, quotas, identity, state backend, resource naming and ownership; provisions scoped independent audit/recovery/checkpoint stores and provider double; provides a reachable HTTPS JWKS matching the synthetic test signer and configures its issuer and narrow role; provisions Operations and Adapter, then KV, Audit, Identity, Policy, Issuer, Rotation and Gateway in dependency order, with Checkpoint after KV and Rotation; then runs the slice and verifies denial and audit. For the distinct staging flow, provision Monitor after Operations and Audit, then Consumer after Gateway and Monitor with Cron disabled in the fixture configuration. Verify its public JWKS and role before enabling Cron; the checked-in Consumer config enables Cron by default. See the [bootstrap details](decomposition.md#support-independence-and-fresh-fixture). IaC provider coverage, secret injection, quota and manual self-service steps are unverified and require a dated, documented provider check. Do not assume Support intervention, private preview or quota exception. If necessary narrow the fixture or block that capability; Container capacity and provider-side disposal are distinct gates.

Before cleanup record exact fixture resource identities and baseline; stop public ingress and schedules, fence new work, drain or reconcile admissions/outboxes and uncertain provider calls, revoke temporary identities and credentials, and confirm no shared consumers or retained evidence are affected. Remove only fixture bindings/resources in reverse dependency order under the authorized retention policy; independently read back resource, schedule, credential and provider state. Preserve unresolved evidence and report inability to establish provider-side disposal rather than treating local deletion as proof. No live resource mutation is part of this document.
