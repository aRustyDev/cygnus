# Cygnus Worker specifications — phase 4

Status: **phase 4 design review accepted at `8b260e4855934021c6f05c48f8c75eb216a9cec7`; subsequent changes require review**. Source behavior is scoped to implementation `5b3e0bd26ce87ae44c37039166dcdd3a9da23ba6`; the phase 3 decomposition was independently accepted at `9bb86ea2058c735addb86767862b6a1523109811`. Configurations describe intended deployments, not observed hosted state. Proposed interfaces, gates and outcomes are not implemented or verified by this document. Read with the [accepted seam inventory](initial-seams.md), [decomposition](decomposition.md), [recovery runbook](../recovery.md), and the phase 4 plan (local run record `runs/20261209-deja-design/wave1/cygnus/phase-04-plan.md`). The source links below are the authoritative detail for full method signatures and wire shapes; named contracts below are representative operation contracts, not a claim of full Bao parity.

See the draft [data-flow and custody inventory](data-flows.md), [permissions matrix](permissions.md), [runtime assessment](runtime-analysis.md), and [backward stage draft](stage-backward.md), [forward stage draft](stage-forward.md), and [reconciled stage plan](stage-plan.md).

## Index

1. [Gateway](#1-gateway) · 2. [Operator Gateway](#2-operator-gateway-proposed) · 3. [Identity](#3-identity) · 4. [Policy](#4-policy) · 5. [KV](#5-kv) · 6. [Operations](#6-operations) · 7. [Audit](#7-audit) · 8. [Rotation](#8-rotation) · 9. [Issuer](#9-issuer) · 10. [Adapter](#10-adapter) · 11. [Checkpoint](#11-checkpoint) · 12. [Consumer](#12-staging-consumer) · 13. [Monitor](#13-staging-monitor) · 14. [Adapter-Durable](#14-adapter-durable-alternative).

## Shared contract and operations

Unless stated otherwise, bindings are private service RPC, not independently authenticated public HTTP. Gateway applies caller identity and policy; internal binding possession is a deployment trust boundary and does not replace application authorization. Request IDs and operation IDs correlate retries; they are sensitive metadata, not credentials. Unknown external outcomes remain pending until reconciled; retries may not repeat an ambiguous secret-bearing mutation. Fail closed on authorization and required admission; read/list outcomes require successful audit export. A successful mutation can return when outcome-audit export fails, with transactional producer outbox evidence retained for reconciliation. Recovery evidence failures keep the system sealed. Record redacted outcome, latency, dependency failure and backlog/age; never log secret values, JWTs, client tokens, signing keys or provider credentials. Paths, subject, IDs, digests, bookmarks and correlations also require restricted access and retention. No exact SLA, retention period or alert threshold is approved here. Provision scoped secrets through the deployment secret mechanism; verify principals and rotation separately. Stage gates and cleanup apply to every spec below.

```mermaid
flowchart LR
 C[Client] --> G[Public Gateway]
 OP[Operator] -. proposed .-> OG[Private Operator Gateway]
 G --> I[Identity] --> O[Operations]
 G --> P[Policy]
 G --> K[KV / Vault DO] --> AD[Adapter / bridge / 1Password]
 K --> O
 G --> R[Rotation / Scheduler DO + Workflow] --> IS[Issuer] --> AD
 R --> AD
 IS --> CF[Access API]
 R --> K
 G --> A[Audit / Journal DO] --> AR[(Audit R2)]
 O --> OR[(Recovery R2)]
 CP[Checkpoint] --> K
 CP --> R
 CP --> CR[(Checkpoint R2)]
 SC[Staging Consumer / JWKS] --> G
 SC --> M[Monitor / Watchdog DO] --> O
 M --> A
 OG -. proposed .-> O
```

Arrows mix bindings and external calls; the exact configured DAG is in [decomposition](decomposition.md#configured-worker-binding-dag). Proposed Operator Gateway and bookmark-only interfaces do not exist in this baseline.

## 1. Gateway

[Source](../../services/gateway/src/index.ts) · [configuration](../../services/gateway/cloudflare.config.ts). Public `fetch(Request) → Response`, `workersDev: true`, routes Bao-style `/v1/` login, token self lookup/revoke, mount discovery, KV reads/writes/deletes/list and rotation; current `/v1/operations/*` is operator-authenticated public ingress. Request/response compatibility must be tested against the pinned Bao CLI, including errors and version behavior. It binds Identity, Policy, KV, Rotation, Audit, Operations and privileged `OperationsAdmin`, `AuditOperator`, `VaultRecovery`, `RecoveryTarget`, `SchedulerRecovery`. No authoritative data store or provider secret is owned here; it temporarily handles tokens and returned values.

For ordinary client routes, Gateway obtains an outer Operations admission before invoking the handler that authenticates and evaluates path/capability policy. A successful KV value read sends its resolved path and version to `finishVaultRead` after the outcome audit. Operations atomically validates the epoch, checks the exact version's tombstone and completes the read admission. Other successful handlers use the epoch assertion and ordinary admission finish. The `/v1/operations/*` handler uses separate operator JWT authorization. A failed downstream mutation may leave its admission outstanding for reconciliation. Read-only failures attempt to release their own admission. Unavailable dependencies or outcome audit fail closed. Same-epoch token revocation and the network delivery of an already-authorized response remain separate gates. Test token revoke and maintenance transitions before claiming W-005/W-007. Log redacted route class, decision, status and duration. Preserve route semantics and verify rollback during operator cutover. [Exact-version release evidence](workstream-c-retirement-fence/index.md)

## 2. Operator Gateway (proposed)

No implementation or binding currently exists. Proposed separately deployed private ingress accepts authenticated operator identity, action and request ID; authorizes each action, obtains admission, invokes least-privilege OperationsAdmin, AuditOperator and recovery exports, then returns the action result or explicit denial/uncertain outcome. Operator authentication, ingress network mechanism, break-glass identity, exact schemas, expiry and error mapping require owner decisions. A private binding alone is not authentication. No independent authority or secret-value store; operator identity and audit metadata are sensitive. Retain per-action audit, quarantine and uncertain work on failure; no automatic replay of restore/issuer calls. Measure denied actions, admission and audit failures. Inventory routes, deploy backwards-compatible exports, verify clients and mixed-version rollback, move routes one at a time and remove old privileged Gateway bindings only after verified no callers remain.

## 3. Identity

[Source](../../services/identity/src/index.ts) · [config](../../services/identity/cloudflare.config.ts). Private `login(role, jwt, requestId) → {client_token, lease_duration, renewable:false, policies, metadata}`, `lookup(token) → identity|null`, `revoke(token, requestId) → boolean`, `verifyOperator(role,jwt) → {role,subject}`. Gateway calls these; `bridgeCutoverState` is bounded inventory support. Role configuration specifies issuer, audience, JWKS and bound claims; permitted JWT algorithms are RS256, ES256, EdDSA. Token TTL is the lesser of role TTL and JWT remaining life; role TTL is 1–3600 seconds. TokenRecord SQLite DO per token digest stores role, subject, expiry, epoch and audit outbox; Operations tracks token registry and epoch. Raw token is returned once, not stored as the DO name.

Invalid credentials and unavailable JWKS differ: only the latter is a retryable service failure. Lookup rejects expiry and epoch mismatch; revoke removes the active record, but does not establish final response fencing. Scheduled registry rearm and alarms reconcile outboxes; do not discard pending audit when storage or export fails. Observe verification failures by class, JWKS availability and pending outbox age without token/JWT. Readiness requires reachable verified JWKS, signer and matching role claims; recovery fences old epochs and reconciles registry, not merely restoring token DOs.

## 4. Policy

[Source](../../services/policy/src/index.ts) · [config](../../services/policy/cloudflare.config.ts). Private `authorizeMount(role,mount) → boolean` and `authorize(role,path,capability) → boolean`; Gateway supplies identity and canonical path, configured `POLICIES` supplies scoped path/capability rules. No DO, secret values or token custody. Default deny invalid or unmatched rules; mount discovery and list names are sensitive, and canonicalization/metadata disclosure need compatibility tests. Configuration availability and malformed policy are deployment gates; log decision category without full path. Revert a bad policy only with a reviewed version and test denied as well as allowed paths.

## 5. KV

[Source](../../services/kv/src/index.ts) · [config](../../services/kv/cloudflare.config.ts). Private default RPC `write({path,data,cas?,requestId?}) → version result`, `read({path,version?}) → versioned value`, `list({path}) → {keys}`, `delete({path,requestId?})`, `recover({path})`. Gateway supplies authorization. Named `RotationKV`, `IssuerKV`, `AuditKV`, `VaultRecovery` restrict respective callers; recovery export currently also provides `currentBookmark() → string`, restore and inspection. One named Vault SQLite DO owns version rows, active pointer, CAS reservations, tombstones and publication/deletion/audit outboxes. Adapter holds provider items; `INTEGRITY_KEY` is a secret binding, not a freshness proof.

Gateway calls the KV Worker, which reserves through Vault, finds or stages an immutable provider item through Adapter, verifies it, and commits through Vault. Vault prepares independent Operations publication before its local pointer and outbox commit, then completes publication evidence. Gateway can return mutation success even if its outcome-audit export fails; the Vault transactional audit outbox retains evidence for later drain. Reads and lists require successful outcome-audit export before release. CAS conflict creates no version; ambiguous stage remains reserved for reconciliation, never blind reissue. For deletion Vault records its deletion outbox, prepares independent Operations deletion evidence, then commits the local tombstone and audit outbox before completing independent deletion evidence. Latest tombstone does not fall back; deletion retains history and pending independent tombstone blocks unsafe reads. The draft's production durability acknowledgement remains a qualification requirement, not established hosted evidence. Track conflicts, pending reservation/outbox age and audit/export failures without values. On recovery reconcile provider, tombstone and independent ledger while sealed; a bookmark alone cannot prove completeness. Test crash and lost reply at every boundary.

## 6. Operations

[Source](../../services/operations/src/index.ts) · [config](../../services/operations/cloudflare.config.ts). Private default `begin({id,kind})`, `assertEpoch({id,epoch})`, `finish({id})`, `finishVaultRead({id,epoch,path,version})`, publication/deletion prepare and complete, token registry and issuer claim/receipt APIs serve callers. `OperationsAdmin` supplies pause, admission inspection, restore preview/claim/status and bootstrap/cutover; `OperationsRecovery` supplies target-scoped restore permits; `OperationsManifest`, `OperationsEvidence`, `OperationsMetrics` are narrower exports. One `control` SQLite DO owns maintenance, epoch, admissions, registry and evidence; independent recovery R2 archives are a separate failure domain. It holds no provider value, but identifiers, manifests and integrity evidence are sensitive.

Admission refuses unsafe maintenance/epoch transitions; retained uncertain issuer work must not be cleared by timeout. Archive errors leave evidence unresolved. Report admissions by kind/age, epoch and archive failures; avoid raw records in logs. Recovery requires drained, sealed state and independent evidence reconciliation. Current readiness reports `resumeAuthorized: false`; reopening is unimplemented and would require a separately reviewed authority and mechanism. A local state record or archive object alone proves neither complete history nor provider state; pre-ledger history needs an attested baseline.

## 7. Audit

[Source](../../services/audit/src/index.ts) · [config](../../services/audit/cloudflare.config.ts). Private `record(RequestAudit) → void`, `drain() → void`; `AuditOperator.record({requestId,role,subject,path,phase,...})` and aggregate `AuditMetrics` are named exports. Singleton AuditJournal SQLite DO appends events and synchronously exports to audit R2; it drains KV producer outbox through `AuditKV`, with other producers' outboxes reconciled through their own paths. Audit data must omit values and credentials; metadata access and retention are restricted.

An export failure is not successful audit acknowledgement: retain journal/outbox and retry by alarm/schedule without silently dropping evidence. Gateway may nevertheless return mutation success after outcome-audit export failure, backed by transactional producer outbox evidence; read/list outcome audit must succeed before response. Monitor export error, backlog and oldest pending age. Restoration requires independent R2 and journal reconciliation, scoped access and completeness checks; R2 existence alone is not a sealed audit history. Queue wake-ups cannot replace this acknowledgement boundary.

## 8. Rotation

[Source](../../services/rotation/src/index.ts) · [config](../../services/rotation/cloudflare.config.ts). Private default `configure`, `getSchedule({path})`, `start({path,...}) → Job`, `status({jobId}) → Job|null`, `acknowledge({path,version,role,subject,requestId}) → Adoption`, `disable`, `recover`, `quarantine`, and retirement readiness; scheduled entry and `RotationWorkflow.run({jobId})` drive work. `SchedulerRecovery` and `RecoveryTarget` expose privileged recovery. The singleton Scheduler SQLite DO owns schedules, job/issuer claims, roster, adoption and outboxes; Workflow is colocated. Bindings include Issuer, KV, Adapter, Audit and Operations; no provider API secret is owned by Scheduler.

Workflow reserves a version, checks Adapter readiness and obtains a Scheduler `claimIssuer` before calling Issuer; Issuer separately obtains an Operations admission and `claimIssue` before dispatch. These are distinct fences. Rotation directly invokes Adapter readiness and staged-item lookup for reconciliation. Unknown issuer result enters recovery/quarantine, never repeat issuance blindly. Publication is a version, and only exact enrolled role/subject/version acknowledgements count; one acknowledgement does not prove fleet adoption. Disable rejects unsafe active/adoption states. Record job state, backlog, adoption deadline and reconciliation age without credentials. Restore requires independent scheduler history and quarantine reapplication; old/new Workflow versions must preserve claim fencing. Provider revocation is a separate authorized action and readiness does not itself authorize it.

## 9. Issuer

[Source](../../services/issuer/src/index.ts) · [config](../../services/issuer/cloudflare.config.ts). Private `inspectToken({accountId,serviceTokenId}) → {createdAt,expiresAt}`, `issue(Issuance) → {itemId,digest}`, `verify(Issuance,itemId) → {digest}`; Rotation calls it and it uses Operations admission, Access API, Adapter and `IssuerKV` receipt. `CLOUDFLARE_API_TOKEN` and `INTEGRITY_KEY` are secret bindings; issued credentials transiently cross issuer and bridge and are stored in provider item, never telemetry.

After successful provider rotation, Issuer computes a keyed receipt bound to path, version and job, writes it to Vault via `IssuerKV.recordReceipt` and to Operations via `recordReceipt`, then stages the credential through Adapter and completes the issue admission. These receipt writes fence reconciliation before staging; the separate item-bound digest returned after staging is not the receipt. Provider timeout after dispatch is uncertain, not permission to call again. Preserve claim/admission and reconcile receipt/provider state; unavailable verification or incomplete receipt blocks promotion. Track redacted issue/verify outcome and uncertainty age, not token or item body. Readiness requires scoped Access permission, adapter readiness and explicit provider qualification; fixture issuer is a double unless real provider gates are separately met.

## 10. Adapter

[Source](../../services/adapter/src/index.ts) · [config](../../services/adapter/cloudflare.config.ts). Private `ensureReady() → void`, `stageVersion(StagedVersion) → {itemId}`, `findStagedVersion({operationId}) → {itemId}|null`, `readVersion({itemId}) → {data}`. KV, Issuer and Rotation call the Worker; Rotation calls `ensureReady` and `findStagedVersion` directly for readiness and reconciliation; named `vault` PasswordBridge DO fronts a Container and 1Password vault. `OP_SERVICE_ACCOUNT_TOKEN` is a secret binding; vault ID and item IDs are sensitive metadata. Items are immutable versions; authoritative active pointer remains Vault.

Readiness retries only explicit pre-dispatch capacity errors with bounded delays (250, 500, 1000, 2000, 4000, 4000 ms). Secret-bearing POST failure is uncertain and is not automatically repeated. Find/reconcile by operation ID before further mutation. Monitor readiness, provider errors and unknown-result age without data. Recovery needs provider readback and credential validity; local deletion cannot establish provider-side physical disposal. Qualify Container capacity and scoped provider permissions independently.

## 11. Checkpoint

[Source](../../services/checkpoint/src/index.ts) · [config](../../services/checkpoint/cloudflare.config.ts). Private scheduled handler calls `currentBookmark() → string` on Vault and Scheduler recovery bindings, then conditionally writes schema-1 manifest `{id,startedAt,completedAt,coordinated:false,bookmarks}` to checkpoint R2. Its current bindings confer full recovery capabilities even though it only invokes bookmark retrieval. Proposed named bookmark-only exports would expose only `currentBookmark() → string`; no restore or inspection. Their implementation, authorization and migration are pending.

No secret values should enter manifest; bookmarks are sensitive recovery metadata. Missing bookmark or failed conditional R2 write fails the capture; next schedule is a new independent sample, not a coordinated backup. Monitor heartbeat/failure and age of last usable manifest. Restores require separately verified marker, ledger and operator permit; samples do not authorize reopening. Current readiness is sealed with `resumeAuthorized: false`. Verify bookmark shape and mixed-version bindings before removing broad exports.

## 12. Staging Consumer

[Source](../../services/staging-consumer/src/index.ts) · [config](../../services/staging-consumer/cloudflare.config.ts) · [procedure](../staging-consumer.md). Public `fetch` serves JWKS; scheduled execution signs dedicated JWT, calls Gateway to read/probe/acknowledge and sends a heartbeat to Monitor. Its signer private key and consumed credential are sensitive runtime material; the public JWKS contains only public keys. `workersDev: true`, Cron is enabled in checked-in config. The scheduled result is a self-report of the identified consumer and version, not production fleet adoption.

Deploy fixture with Cron explicitly disabled; after Gateway and Monitor exist, verify public HTTPS JWKS, issuer, key ID, role and claims, then enable Cron. On failure retain previous safe state subject to separately defined cache policy; no unconditional stale use is specified. Track probe failures and heartbeat freshness without credential or JWT. Disable Cron and revoke fixture signer/identity during teardown.

## 13. Staging Monitor

[Source](../../services/staging-monitor/src/index.ts) · [config](../../services/staging-monitor/cloudflare.config.ts). `ConsumerHeartbeat.record(Heartbeat) → void`, `MonitorOperator.latest({releaseId,path}) → {observedAt,version}|null`; scheduled checker consults Operations/Audit aggregate metrics and Watchdog SQLite DO heartbeat state. Private Worker, no provider secret; release/path and heartbeat are sensitive metadata. Stale/missing heartbeat and unsettled backlog are alerts, not evidence of all-consumer success. If metrics are unavailable, signal unknown rather than healthy. Recovery reestablishes observations and thresholds; a fresh heartbeat does not reconstruct prior adoption. Verify scheduled alerts and access scope before enabling Consumer.

## 14. Adapter-Durable (alternative)

[Configuration](../../services/adapter-durable/cloudflare.config.ts) uses the [same adapter entrypoint](../../services/adapter/src/index.ts) and `DurablePasswordBridge` alternative DO/container scheduling. It is an alternative deployment, not a second active authority or an additional service in the configured DAG. Same method contracts, secrets, immutable item semantics, readiness retries and ambiguous mutation handling as Adapter apply. [Bridge migration](../bridge-migration.md) requires its own attested conditions and rollback; no general restored-state or managed-credential migration follows. Verify one active bridge target, provider identity and no pending work before cutover; compare readiness and reconcile before retiring the old deployment.

## Flow and state contracts

The request overview covers login and path-scoped operations only; token self-lookup and self-revoke follow separate handlers before ordinary path policy.

```mermaid
flowchart TD
 A[Ordinary client request] --> O[Operations outer admission]
 O --> L{Login route?}
 L -- yes --> J[Audit login intent then Identity JWT verification]
 L -- no --> B{Token valid?}
 B -- no --> D[Deny and audit]
 B -- yes --> C{Policy permits operation?}
 C -- no --> D
 C -- yes --> E[Audit intent then read or mutate]
 J --> G[Handler returns]
 E --> F{Required read outcome audit succeeds?}
 F -- no --> H[Fail closed]
 F -- yes or mutation --> G
 D --> G
 G --> X{Final Operations gate permits response?}
 X -- yes --> Y[Respond]
 X -- no --> H
```

For KV values the final gate checks the resolved version against the deletion ledger in the same transaction that validates the epoch and completes the read admission. Same-epoch token revoke ordering remains unproven.

```mermaid
sequenceDiagram
 participant C as Client
 participant G as Gateway
 participant I as Identity
 participant J as HTTPS JWKS
 participant O as Operations
 participant P as Policy
 participant A as Audit
 C->>G: role + JWT login
 G->>O: begin outer admission
 G->>A: record login request intent
 G->>I: login(role, JWT, requestId)
 I->>J: fetch public keys and verify claims
 I->>O: status / token registry admission
 I-->>G: bounded token and TTL
 G->>A: record login outcome (failure may be caught)
 G->>O: assert epoch and finish login admission
 G-->>C: login response
 C->>G: token + scoped operation
 G->>O: begin new request admission
 G->>I: lookup(token)
 G->>P: authorize(role, path, capability)
 G->>O: finalize admission after handler
 Note over G,O: KV values also require exact-version tombstone clearance.
 Note over G,I: Same-epoch revoke versus final egress remains unproven.
```

```mermaid
sequenceDiagram
 participant C as Client
 participant G as Gateway
 participant K as KV Worker
 participant V as Vault DO
 participant D as Adapter / provider
 participant O as Operations / archive
 participant A as Audit / R2
 C->>G: CAS write
 G->>O: outer admission
 G->>G: authenticate and authorize
 G->>A: record request intent and await success
 G->>K: write(path, data, CAS, requestId)
 K->>V: reserve(path, CAS, operationId)
 K->>D: find or stage immutable version
 D-->>K: item ID or uncertain result
 K->>D: read and verify staged item
 K->>V: commit(item ID, digest)
 V->>O: prepare publication
 V->>V: commit pointer + outboxes
 V->>O: complete publication
 V-->>K: version
 K-->>G: version result
 G->>A: outcome audit export
 Note over G,A: Mutation success can follow outcome export failure. Vault outbox remains for drain. Read and list require outcome export.
 G->>O: assert epoch and finish
 G-->>C: result
 Note over K,D: Unknown dispatch is reconciled, not repeated.
 C->>G: delete request
 G->>O: begin new outer admission
 G->>G: authenticate and authorize
 G->>A: record delete request intent and await success
 G->>K: delete(path, requestId)
 K->>V: delete(path, requestId)
 V->>V: create deletion outbox
 V->>O: prepare deletion
 V->>V: commit tombstone + audit outbox
 V->>O: complete deletion
 G->>A: outcome audit
 G->>O: assert epoch and finish delete admission
 G-->>C: delete response
```

```mermaid
stateDiagram-v2
 [*] --> Reserved: CAS accepted
 Reserved --> Staged: provider item found
 Reserved --> Uncertain: lost provider response
 Uncertain --> Staged: reconcile same operation
 Staged --> Committed: publication prepared + local commit
 Committed --> Published: independent publication completed
 Published --> AuditSettled: transactional audit outbox drained
 Published --> TombstonePending: delete
 TombstonePending --> Deleted: independent evidence settled
```

```mermaid
sequenceDiagram
 participant S as Scheduler / Workflow
 participant O as Operations
 participant I as Issuer
 participant P as Access provider
 participant D as Adapter
 participant V as Vault
 participant C as Enrolled consumer
 S->>V: reserve version through RotationKV
 S->>D: ensureReady()
 S->>S: Scheduler claimIssuer(jobId)
 S->>I: issue(job, version)
 I->>O: begin issuer admission and claimIssue
 I->>O: assert epoch
 I->>P: rotate credential
 P-->>I: provider response or uncertain outcome
 alt Valid response contains client ID and client secret
 I->>V: record keyed receipt through IssuerKV
 I->>O: record same keyed receipt
 I->>D: stage credential as immutable item
 I->>O: complete issue admission
 I-->>S: item ID + item-bound digest
 else Provider error, lost response or missing credential field
 Note over I,O: Retain claim and admission. Reconcile without repeating issuance.
 I-->>S: uncertain outcome
 end
 S->>D: findStagedVersion if reconciliation needed
 S->>V: get receipt for reserved version
 alt Staged item and trusted receipt are available
 S->>I: verify(input, staged item ID)
 I->>D: read staged credential
 I->>V: retrieve and verify keyed receipt
 I->>P: probe credential
 I-->>S: verified item-bound digest
 S->>V: RotationKV.promoteRotation with verified digest
 S->>S: complete job and register version-specific adoption roster
 C->>V: read via Gateway
 C->>S: acknowledge exact role, subject, version via Gateway
 else Item or receipt unconfirmed
 S->>S: needs_recovery and return without promotion or acknowledgement
 end
 Note over S,P: Scheduler and Operations claims are distinct. Ambiguous issuance is not repeated.
```

```mermaid
sequenceDiagram
 participant CP as Checkpoint
 participant V as Vault
 participant S as Scheduler
 participant R as Checkpoint R2
 CP->>V: currentBookmark()
 CP->>S: currentBookmark()
 CP->>R: conditional manifest write (coordinated=false)
 Note over V,S: Independently sampled. No distributed atomic snapshot.
```

```mermaid
stateDiagram-v2
 [*] --> Running
 Running --> Maintenance: operator pause and epoch fence
 Maintenance --> Drained: operator observes zero admissions
 Drained --> Previewed: operator reviews target and bookmark
 Previewed --> Claimed: scoped restore permit
 Claimed --> StatusPending: 503 with scheduling unconfirmed
 Claimed --> ScheduledUnknown: 202 with confirmed scheduling record
 StatusPending --> ScheduledUnknown: later status confirms scheduling
 ScheduledUnknown --> HistoricalVerification: restart and marker absent with independent evidence
 StatusPending --> StatusPending: remain sealed and inspect status
 HistoricalVerification --> Sealed: current state and completeness unverified
 HistoricalVerification --> UndoPreview: optional exact archived undo bookmark
 UndoPreview --> Claimed: separate reviewed undo restore
 Sealed --> Running: proposed future reviewed mechanism only
 Maintenance --> Quarantined: uncertain issuer or incomplete evidence
 Quarantined --> Maintenance: reconcile without duplicate dispatch
```

```mermaid
sequenceDiagram
 participant OP as Operator
 participant G as Current Gateway operator handler
 participant I as Identity
 participant A as Operator Audit
 participant O as Operations
 participant T as Vault or Scheduler
 OP->>G: operator JWT and pause request
 G->>I: verifyOperator role and JWT
 I-->>G: authenticated role and subject
 G->>A: record action intent
 G->>O: pause and inspect outstanding admissions
 O-->>G: maintenance state and admission inventory
 G-->>OP: status for operator review
 Note over OP,O: Operator observes zero outstanding admissions and reviews evidence. Gateway does not drain automatically.
 OP->>G: request and review restore preview
 G->>I: authenticate operator for request
 G->>A: record preview intent
 G->>O: create preview with target bookmark and undo bookmark
 G-->>OP: preview for review
 OP->>G: apply reviewed restore ID
 G->>I: authenticate operator for request
 G->>A: record apply intent
 G->>O: claim scoped restore permit
 G->>T: applyRestore(id)
 T->>O: record actual undo bookmark and scheduling evidence
 alt Scheduling record not confirmed
 G->>A: record failure
 G-->>OP: 503 outcome unknown and inspect status
 else Scheduling record confirmed
 G->>A: record accepted
 G-->>OP: 202 scheduled with outcome unknown
 end
 Note over T,O: After restart, scheduling evidence alone does not prove restored contents or cross-system completeness.
 OP->>G: request restore verification after restart
 G->>I: authenticate operator for request
 G->>A: record verification intent
 G->>O: inspect restore status
 alt Scheduling not confirmed
 G-->>OP: 409 scheduling not confirmed and remain sealed
 else Confirmed scheduling record
 G->>T: verify marker absence after restart under scoped authorization
 T->>O: record historical verification evidence
 G->>O: confirm independent archived verification evidence
 G-->>OP: rollback_verified with currentStateVerified false
 opt Optional undo of latest verified restore
 OP->>G: request undo preview
 G->>O: verify latest restore and exact archived undo bookmark
 G-->>OP: separate reviewed preview requiring another apply
 end
 end
 Note over O,T: Maintenance remains sealed. Reopening requires a future reviewed mechanism.
```

## Recovery evidence and cutover distinctions

`restoreAuthorized:false` on reconciliation is not `resumeAuthorized:false` on readiness, `sourceResumeAuthorized:false` on replacement verification, `revocationAuthorized:false` on retirement readiness, or `currentStateVerified:false` on historical verification. Scheduling, marker verification, replacement readiness, provider revocation and reopening have separate evidence and authority; see [ADR-09–11](architecture-decisions.md#adr-09--w-002-sealed-restore-conflict). Before W-014/CY-I06, recovery/storage owners must define a coherent backup baseline and independently sealed head with coverage, gap and rollback detection; independent Checkpoint samples do not prove completeness.

CY-I08 may use the approved current embedded authenticated operator ingress if per-action authorization/audit, least-privilege bindings and single authority are verified; a private split is a separate conditional decision. CY-I09 records separate operator, Checkpoint and Adapter-Durable cutover decisions, inventories and receipts; proof of one does not qualify the others. See the [ADR register](architecture-decisions.md).

## Stages, dependencies and cleanup

1. **Design and local gate:** independent Astra review must compare all 14 specs, interfaces, flows, source and seams; fix findings and re-review the candidate. Test Bao wire behavior, denied paths, CAS/tombstone ordering, same-epoch revoke, outbox crash/replay and uncertain issuer non-repeat. These are proposed tests, not execution evidence.
2. **Independent synthetic fixture:** verify account/tier, quotas, permissions, storage and Container capacity; provision isolated state, provider double, audit/recovery/checkpoint stores, and independent reachable HTTPS JWKS matching synthetic signer. Configure issuer, audience, subject and narrow role. Provision Operations and Adapter, then KV, Audit, Identity, Policy, **Issuer**, Rotation and Gateway; Checkpoint follows KV and Rotation. Exercise authorized login, CAS create/update/conflict, explicit versions, denial, revoke, audit and outage reconciliation. No Deja or live provider dependency is required. Record dated account-specific self-service gaps; do not claim hosted or provider qualification from local tests.
3. **Optional staging gate:** Monitor follows Operations and Audit; Consumer follows Gateway and Monitor with Cron disabled in fixture configuration. Verify public JWKS, signer, role and claims before enabling Cron. Verify adoption and alerting using synthetic credentials; checked-in Cron defaults on. Live Access and 1Password, real disposal, restore and account loss each need separate qualification and authorization.
4. **Operator and bookmark cutover gate:** agree ingress and authentication; test per-action authorization, audit, old/new versions, rollback and single authority; switch each route and Checkpoint binding incrementally. Remove broad bindings only after observed caller migration. Production authorization requires owner-approved evidence and operational readiness, not this draft.
5. **Recovery gate:** W-002/#14 remains **held at its original combined hosted acceptance**: the draft requires a hosted observed restore with retained uncertain issuer admission, while the current runbook requires zero outstanding admissions. A drained sealed PITR drill and separate retained-admission rejection/non-repeat drill do not satisfy that combined acceptance. A reviewed compatible mechanism or owner amendment is required. No hosted execution is claimed.
6. **Cleanup gate:** identify fixture resources and owners, stop ingress and schedules, fence work, drain or reconcile admissions/outboxes and uncertain calls, revoke fixture identities and credentials, then remove only scoped resources in reverse dependency order under retention policy. Independently read back schedules, resources and provider credential/item state; preserve unresolved evidence and report when provider-side disposal cannot be verified. Do not erase shared state or treat local absence as provider disposal.

[CY-DEJA-01](initial-seams.md#provisional-cygnus--deja-contract) remains provisional. Deja bootstraps with an independently provisioned initial credential. Owners must agree identity, path scope, token expiry, bounded cache and outage behavior, immutable version and exact consumer roster. An acknowledgement after successful use applies only to the identified consumer. Universal adoption and immediate token revocation require separate evidence.

<!-- OBS-v1 -->
## Worker observability acceptance

Each active role inherits the stage-specific signal contract and operation proof. Embedded work uses the serving host. Preserve explicitly disabled roles and document their activation gate. See [Cygnus OBS-v1](observability.md#task-observe).
