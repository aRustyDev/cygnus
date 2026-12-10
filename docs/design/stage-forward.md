# Cygnus forward stage analysis

Status: independent Phase 8 draft for review, 2026-12-09. This is a proposed delivery sequence, not evidence of implementation, hosted qualification or release approval. It uses common pre-stage baseline `05d4b3d98d0069b90396c714ba28e88f289ed374`, implementation `5b3e0bd26ce87ae44c37039166dcdd3a9da23ba6`, and the original draft snapshot whose 59 digests the forward plan reports verified. Read with the [seams](initial-seams.md), [decomposition](decomposition.md), [Worker specifications](worker-specifications.md), [flows](data-flows.md), [permissions](permissions.md), [runtime analysis](runtime-analysis.md), and [recovery runbook](../recovery.md). These documents distinguish current behavior from proposed contracts; acceptance below is future work.

## Starting point and direct dependencies

The first useful operation is a synthetic client login and scoped KV create/read through Gateway → Identity and Policy → KV/Vault → deterministic Adapter double, with Operations admission and Audit. Vault owns version/CAS state; Adapter owns the staged provider representation; Identity owns token records; Operations owns admission and epoch. OpenBao 2.7.3 CLI, Go and API fixtures are the pinned compatibility oracle, not a claim of full parity. Current configured bindings also require deterministic Issuer and Rotation unless an independently qualified lean configuration removes them. The independent fixture has no Deja or live provider dependency.

The following are direct blockers from the original issue graph, not an implied linear sequence. Optional studies do not gate the provider-backed path.

| Work / existing issue | Direct predecessors | Role |
| --- | --- | --- |
| W-001 [#13](https://github.com/aRustyDev/cygnus/issues/13) | none | Oracle |
| W-002 [#14](https://github.com/aRustyDev/cygnus/issues/14) | W-001 | Hosted recovery |
| W-003 [#15](https://github.com/aRustyDev/cygnus/issues/15) | W-001 | Optional storage study |
| W-004 [#16](https://github.com/aRustyDev/cygnus/issues/16) | W-001 | Wire parity |
| W-005 [#17](https://github.com/aRustyDev/cygnus/issues/17) | W-001 | Identity |
| W-007 [#19](https://github.com/aRustyDev/cygnus/issues/19) | W-002, W-005 | Fences |
| W-008 [#18](https://github.com/aRustyDev/cygnus/issues/18) | W-002 | Bridge |
| W-006 [#20](https://github.com/aRustyDev/cygnus/issues/20) | W-004, W-008 | CAS receipts |
| W-009 [#22](https://github.com/aRustyDev/cygnus/issues/22) | W-004, W-006 | KV lifecycle |
| W-010 [#21](https://github.com/aRustyDev/cygnus/issues/21) | W-005, W-007, W-008 | Rotation adoption |
| W-011 [#23](https://github.com/aRustyDev/cygnus/issues/23) | W-006, W-007 | Audit and alerts |
| W-012 [#24](https://github.com/aRustyDev/cygnus/issues/24) | W-009, W-010, W-011 | Bounded pilot |
| W-013 [#25](https://github.com/aRustyDev/cygnus/issues/25) | W-009, W-011 | Import rehearsal |
| W-014 [#27](https://github.com/aRustyDev/cygnus/issues/27) | W-012, W-013 | Independent recovery |
| W-015 [#28](https://github.com/aRustyDev/cygnus/issues/28) | W-007, W-014 | Existing-namespace activation only |
| W-016 [#29](https://github.com/aRustyDev/cygnus/issues/29) | W-011, W-014 | Retention and keys |
| W-017 [#30](https://github.com/aRustyDev/cygnus/issues/30) | W-014, W-016 | Production cohort |
| W-018 [#26](https://github.com/aRustyDev/cygnus/issues/26) | W-012 | Optional parity assessment |

**W-002 remains held at its combined hosted acceptance.** The original asks for an observed hosted restore while uncertain issuer admission remains retained; the current runbook requires zero outstanding admissions for restore. A drained, sealed PITR marker/bookmark drill and a separate retained-uncertainty rejection and no-duplicate-dispatch drill are partial evidence only. Do not force-clear admissions or resume. An owner-approved amendment or compatible reviewed mechanism is required; formal dependent Prototype, MVP and Production gates inherit the blocker. Independent synthetic work can proceed without closing it.

## PoC → Prototype

W-001 produces reproducible redacted CLI/Go/API fixtures for the synthetic client and Gateway. The fixture proves scoped JWT/JWKS claims, discovery, CAS create/update/conflict, exact version reads, denial, revoke and held-read behavior, provider uncertainty and audit outage behavior. Operations and Audit consume correlated, redacted outcomes; secret values, tokens and keys are excluded. The exit evidence is the pinned corpus and recorded differences plus the original W-002 combined hosted proof, which remains held. Neither a local fixture nor a double proves hosted restore or live provider behavior.

W-003 is an optional three-working-day comparison of the provider path with encrypted R2/SQLite and a separately governed wrapping key. Record key loss, rotation, read-after-write, cost and a decision or blocker; it does not migrate data or gate the baseline.

Prototype extends the fixture with W-004–W-008: Gateway/Identity consume discovery and identity parity fixtures; Vault and Adapter exercise concurrent CAS, lost replies and cross-principal replay; Operations fences queued, in-flight and retry work under pause, revoke, disable and quarantine, including same-epoch held egress. An isolated real bridge must demonstrate ambiguous create without reissue, outage without placeholder, scoped health retries and stale callbacks. Scheduler and Operations claims are distinct, as are Vault and Operations receipts; exercise each and reconcile uncertain effects. Exit requires the pinned CLI/API corpus with documented differences and observed failure behavior, plus the inherited W-002 gate. Retain the deterministic double for repeatable fault and load testing; retire fixture data and credentials after reconciliation, and do not treat its results as real bridge qualification.

## Prototype → MVP

W-009–W-013 add bounded staging: Vault produces exact metadata, list, version delete/undelete and lineage consumed through Gateway; Scheduler and Issuer drive a scheduled rotation through the real isolated provider. The named Consumer must report successful use of the exact subject and version; verify old-secret denial after grace and that a missing consumer blocks the next rotation. Monitor must deliver both failure and missing-heartbeat alerts. Audit consumes durable mutation outboxes into the archive and demonstrates crash/replay continuity. The staging Consumer/Monitor fixture proves only its enrolled identities, not a fleet.

Measure 200 paths with at most 10 versions each and 10 mixed requests/s for 30 minutes using the double, recording p95/p99 and backlog catch-up. Exercise quota and overload behavior, demonstrating bounded backlog, eventual catch-up and no false-success responses. Measure real-provider latency and verify the applicable quota, then use both to size and document a capped real-provider cohort; identify and separately cap real bridge tests. Double throughput is not a real-provider capacity claim. In an isolated OpenBao import rehearsal, compare versions, deletions and digests, including interruption, replay and late writes. OpenBao remains source authority until an approved activation; rehearsal does not activate a namespace. MVP exit requires the scheduled rotation and adoption, old-credential expiry, audit and delivered alerts, bounded workload, quota and overload evidence, a measured and quota-verified real-provider cohort limit, and matching import evidence, as well as inherited blockers. Retire test triggers, credentials and imported fixture data only after effects and retention obligations are reconciled.

## MVP → Production

W-014 requires acknowledgement only after independent seal verification and local publication. Under an explicitly stated fault model in which the independent ledger, provider and keys survive primary SQLite loss, demonstrate a post-backup acknowledged write **and** delete survive with exact receipts, history and deletion, zero scoped acknowledged loss, and at most 60 minutes from detection to verified reopen. These are acceptance targets, not measured guarantees. Restore and reopen require the compatible authority and W-002 resolution.

W-015 separately gates activation of an existing namespace: settle source admissions, document external credential topology, compare two target heads, and prove one-use release rejects stale, duplicate and ambiguous activation. W-016 proves old/current key restore, antirollback and retention through rollback. W-017 requires reviewed bounded cohort readiness within the W-012 measured-latency and verified-quota limit, SLO observation and fenced rollback. W-018 is optional broader Bao capability assessment and cannot authorize release. The proposed Operator Gateway, narrower Checkpoint exports and Adapter split need compatible mixed-version cutover, verified callers and rollback with one authority; remove old bindings only after their consumers migrate. A staging result does not establish production or account-loss recovery.

## Fresh-environment bootstrap and lifecycle

Each stage uses a separately scoped environment and named operator. Before work inventory owners, resources, credentials, dependencies, retention and rollback; confirm qualified account/tier, self-service capacity and required DO, Workflow and storage features. Establish an independent operator identity and secure infrastructure state backend; prefer OpenTofu/Terraform where coverage is adequate, otherwise identify the operator and documented self-service API or dashboard action and record the coverage gap. Account permissions, quotas, provider behavior and recovery are awaiting environment-specific qualification; existing documentation is not a successful hosted drill. No Support ticket, quota exception, private preview or vendor-only recovery is assumed. If unavailable, narrow or block the affected capability and keep independent work available.

Separate control-plane grants, runtime bindings and application authorization; use default-deny policies, scoped credentials with owner, issuance, expiry, rotation and revocation, and bounded token TTL. Provision Operations and Adapter/double → KV → Audit → Identity → Policy → Issuer → Rotation → Gateway; Checkpoint follows KV and Rotation. Bind isolated audit/recovery stores and appropriate secrets. Supply an independently reachable HTTPS JWKS and matching synthetic signer, issuer, audience, subject and narrow role. Verify bindings, signer, positive access and sibling denial, and smoke the minimum operation before triggers. For staging, Monitor follows Operations/Audit and Consumer follows Gateway/Monitor; deploy Consumer with Cron disabled, validate JWKS and claims, then enable Cron. Production needs independently qualified provider, key custody, recovery and release controls before cohort activation.

During each task bound the scope, record claims, effects and outboxes, and fence failures without clearing uncertain work. Afterward disable fixture ingress and triggers, reconcile admissions, provider effects and outboxes, revoke fixture identities and credentials, verify readback, and remove only owned fixture resources in reverse dependency order. Preserve unresolved dispatches, required archives and retention evidence. Live operating resources are excluded from fixture cleanup. Local absence does not prove physical provider disposal; report any unverified provider-side state. Apply the same pre/during/post controls to each task and retain evidence needed for rollback.

## Conditional extensions

[CY-DEJA-01](initial-seams.md#provisional-cygnus--deja-contract) requires bilateral agreement on identity, scope, expiry, cache, outage, version and roster. Deja needs independently provisioned bootstrap and recovery; a single consumer receipt is not fleet adoption. TypeScript remains the baseline. A Rust/Wasm Policy kernel is optional only after parity, isolation and paired whole-path measurements justify it; no performance improvement is assumed.
