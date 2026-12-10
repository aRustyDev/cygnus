# Cygnus reconciled stage plan — phase 9

Status: **canonical planning draft; independent whole-set review pending**, not execution, production approval or hosted evidence. Reconciled at `1d690dc7b9ac224776f1f95e592475958f641d21` from independently reviewed [backward](stage-backward.md) and [forward](stage-forward.md) drafts, which remain unchanged. The Phase 9 analysis (local run record `runs/20261209-deja-design/wave1/cygnus/phase-09-analysis.md`) records comparison; exact review provenance is in the run journal. Implementation baseline `5b3e0bd26ce87ae44c37039166dcdd3a9da23ba6`. Issue index (local run record `runs/20261209-deja-design/wave1/cygnus/draft-plan/docs/github-issues.md`) and original acceptances remain authoritative; owners, target account and hosted results remain open. Related [Worker contracts](worker-specifications.md), [flows](data-flows.md), [permissions](permissions.md), [runtime](runtime-analysis.md) and [recovery](../recovery.md) distinguish current behavior from proposed targets.

The [implementation task register](implementation-tasks.md) converts this plan into Worker-stage records and shared gates; the [phased roadmap](roadmap.md) sequences the reviewed task set.

The [architecture decision register](architecture-decisions.md) records the proposed choices and unresolved approval/evidence.

## Reconciliation decisions

| Topic and source | Disposition and affected gate |
| --- | --- |
| Direct issue dependencies: both reviewed drafts and original index agree. | Preserve the exact graph below; an evidence handoff does not add an issue edge. In particular W-012's measured/quota-verified cohort limit informs W-017; W-015 gates existing-namespace activation separately and is **not** a W-017 direct prerequisite. |
| W-002 combined hosted acceptance vs [current runbook](../recovery.md). | Hold the original acceptance and downstream blockers. Drained sealed PITR and separate retained-uncertainty/non-repeat drills are partial evidence only. Owner-approved amendment or reviewed compatible mechanism required; `resumeAuthorized:false` remains current. |
| W-001 oracle vs independent synthetic slice. | W-001 is the actual pinned OpenBao v2.7.3 CLI/Go wire oracle; synthetic Cygnus identity, Vault and provider-double work is a separate broader slice. Neither proves hosted or live provider behavior. |
| Optional staging Consumer/Monitor vs W-010/W-011 outcomes. | Fixture topology is optional; exact post-use adoption and delivered failure/missing-heartbeat notifications are mandatory exits for those work items, using a qualified arrangement. A single heartbeat is not fleet proof. |
| W-009, W-011 and W-012 detail in issue acceptance. | Preserve delete/undelete no-ops and list/metadata/data distinction, read audit before bytes and mutation durable outbox, and pilot overload/quota, no false success, bounded backlog, catch-up and capped real provider with resource metrics. |
| Existing operator/Checkpoint capabilities vs proposed split. | Operator Gateway, bookmark-only Checkpoint exports and Adapter-Durable remain conditional cutovers. Require compatible mixed versions, verified callers, one authority and tested rollback; retain old bindings until migration is verified. |
| Fixture cleanup vs operational retention. | Remove only inventoried disposable fixtures after fencing, reconciliation, revocation and independent readback. Preserve operational stores/identities, unresolved admissions, archives, pinned Bao for unsupported workloads and encrypted export until separately authorized disposal. |

## Original direct issue graph

Each row lists **direct prerequisites**, not stage sequencing or evidence-consumption edges. See the source index (local run record `runs/20261209-deja-design/wave1/cygnus/draft-plan/docs/github-issues.md`) for issue numbers and acceptance details.

| Work | Direct prerequisites | Work | Direct prerequisites |
| --- | --- | --- | --- |
| W-001 | — | W-010 | W-005, W-007, W-008 |
| W-002 | W-001 | W-011 | W-006, W-007 |
| W-003 | W-001 | W-012 | W-009, W-010, W-011 |
| W-004 | W-001 | W-013 | W-009, W-011 |
| W-005 | W-001 | W-014 | W-012, W-013 |
| W-006 | W-004, W-008 | W-015 | W-007, W-014 |
| W-007 | W-002, W-005 | W-016 | W-011, W-014 |
| W-008 | W-002 | W-017 | W-014, W-016 |
| W-009 | W-004, W-006 | W-018 | W-012 |

W-002 conflicts with the zero-admission precondition for hosted PITR: its original acceptance requires a retained uncertain issuer admission and an observed hosted restore together. No drill or timeout clears that admission. W-007 and W-008 formally depend on W-002 and their downstream milestone exits remain blocked; independent W-001, W-003, W-004, W-005 and partial proofs may proceed without claiming completion of blocked work.

## PoC

W-001 produces reproducible synthetic wire fixtures from pinned OpenBao v2.7.3 server, actual Bao CLI and Go clients: compare status, headers, redirects, exit code, JSON/empty-body framing and version/list observations, documenting differences. Independently exercise a synthetic Cygnus fixture with scoped JWT/JWKS, Policy, Vault and deterministic provider double: login, discovery, CAS, exact/latest read, revoke, audit outage and uncertain provider reconciliation. The double proves neither real bridge nor production durability. W-003 is an optional three-working-day comparison of provider-backed values with ciphertext in R2 or DO SQLite plus separately governed wrapping-key service, recording key-loss, rotation, read-after-write or documented blocker; it does not migrate production values.

The planned W-002 combined acceptance is held as above. A drained restore drill verifies marker/bookmark/permit and unknown scheduling under the current sealed runbook; a distinct uncertainty drill verifies rejection and non-repeat. Each report identifies producer, scope and limitations for future reviewers. No resumed namespace or hosted proof is asserted.

## Prototype

W-004 tests mount/path/get/put/list against W-001's oracle. W-005 tests issuer/audience/subject, TTL, revoke and held read including same-epoch egress. W-006 proves competing CAS and owner-scoped replay after lost reply; the Gateway's generated UUID alone is not a public idempotency contract. W-007 tests pause, revoke, disable and quarantine with queued/delayed work. W-008 separately qualifies a real scoped bridge, exact receipt/item reconciliation after ambiguous create without reissue, stale callbacks unable to change active version, outage without placeholder disclosure, capacity, timeout and quota/429. The W-002 hold applies to W-007/W-008 and their dependent exits; synthetic or partial evidence cannot waive it.

## MVP

W-009 adds the supported metadata and version soft lifecycle: repeated delete/undelete are no-ops, restored original content retains its version, and a deleted key remains listed with metadata while data reports deleted. Destruction and metadata deletion stay out of scope. W-010 requires a scheduled single promotion, exact enrolled identity/version acknowledgement after successful use, old-secret denial after grace, and under-adoption blocking the next rotation with an alert. W-011 requires read outcome audit before bytes, committed mutation outbox survival/reconciliation during export outage, and delivery of synthetic failure and missing-heartbeat notifications. Exact outcomes remain mandatory even if the checked-in staging auxiliaries are not selected.

W-012 runs 200 paths × up to 10 versions, 10 mixed public calls/s for 30 minutes using a double. Record p95/p99, CPU, storage, per-DO skew, R2 operations, provider amplification, quota/overload, bounded backlog, catch-up and no false success. Independently cap real-bridge testing and determine real provider cohort from measured latency and verified quota. W-013 rehearses isolated import, checking scoped paths/versions, deleted states, mapping/lineage and digests, interrupted and idempotent replay, and late-source-write detection. Preserve OpenBao as authority until separately authorized activation.

## Production target

W-014 requires successful mutation acknowledgement only after local publication and independently sealed completeness/head evidence. Test a backup, later acknowledged write and soft delete, primary SQLite loss and fenced replacement recovery, including exact values, versions, tombstones, owners, receipts, audit, replay and old-token denial. Zero scoped acknowledged loss and ≤60 minutes from detection/fence to verified reopening are **targets conditional on survival of independent ledger, provider items and keys**, not measured guarantees; current resume is unimplemented.

W-016 requires protected retention floors and old/current key recovery, independent generation fencing, anti-rollback and archive retention through the rollback window; keep compaction off until proof. W-015 separately requires real RPC/R2 evidence of settled source admissions, external credential/topology, distinct target attestations and both heads, plus one-use release that rejects stale callers, duplicate permits and ambiguous response. Any unknown stays sealed. W-017 requires owner-reviewed cohort within W-012's measured/verified bound, supported client profile, SLO and demonstrated fenced rollback; failure of durability, key, audit or authority gates prevents release. W-018 assesses broader Transit, leases, AppRole, namespaces, HCL and seal/unseal needs; preserve pinned Bao for unsupported workloads until an owner decides.

## Deployment and evidence handoffs

Each stage identifies operator, account/tier, resource scope, region/state backend, quotas, key and credential custodians, positive/negative smoke, rollback and retention. Prefer qualified IaC; document self-service API/dashboard fallback and any coverage gap. Missing entitlement, quota exception or vendor-only action blocks or narrows that capability, without assuming Support. Provision independent state and reachable HTTPS JWKS matching the synthetic signer, then **Operations and Adapter → KV → Audit → Identity → Policy → Issuer → Rotation → Gateway**. Checkpoint follows KV and Rotation. Hold provider egress and schedules until bindings, roles, positive access and sibling denial pass. An alternative lean fixture needs its own binding qualification.

Optional staging deploys Monitor after Operations/Audit and Consumer after Gateway/Monitor, with Cron disabled in the fixture; verify public JWKS, signer/key ID, issuer, subject, role and exact policy before enabling it. Producer hands reviewers redacted versioned evidence with scope, assumptions, dependencies and limits. Synthetic or staging observations do not prove production capacity, disposal, account-loss recovery or universal adoption. Owners remain to be assigned before execution.

Operator ingress, Checkpoint narrowing and bridge alternatives require inventoried callers, backwards-compatible deployment, one active authority, per-action authorization/audit, mixed-version testing and fenced rollback. Retain existing privileged bindings until the new path and caller migration are verified. Deja bootstraps independently; [CY-DEJA-01](initial-seams.md#provisional-cygnus--deja-contract) stays disabled until both owners agree identity/path, version, roster, TTL/cache, rotation, revocation and outage behavior and accept evidence. TypeScript and the Node bridge remain baseline; optional Rust/Wasm needs parity and paired whole-path benefit, not a stage dependency.

## Temporary work and retirement

Before a task, inventory disposable resources, owner, baseline and retention; during it, fence anomalies, retain unresolved admissions and reconcile claims, effects and outboxes. Afterwards stop fixture ingress and schedules, revoke scoped credentials and independently read back provider and resource state, then remove only owned disposable resources in reverse dependency order. Preserve unresolved work, operational identities and stores, recovery/audit archives, required PITR evidence, Bao for unsupported workloads and controlled encrypted imports until an authorized retention/disposal decision. Logical deletion and local absence do not establish provider-side physical disposal. Assign each temporary fixture an owner, replacement trigger, retirement task and receipt in the subsequent task conversion; an unknown owner or unverified cleanup remains open.
