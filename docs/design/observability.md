# Cygnus · Worker observability

[Roadmap](roadmap.md) · [Work and dependencies](implementation-tasks.md) · [Signals and flows](data-flows.md) · [Operating boundaries](permissions.md) · [Decisions](architecture-decisions.md) · [Worker scope](worker-specifications.md)

<a id="dec-obs-v1"></a>
## Decision and scope

CY-I01 and CY-I03 must distinguish journal and outbox facts from sampled observations. Exercise a synthetic login, exact-leaf denial, signer rotation and retirement without recording values, tokens, mount paths or key identifiers. Preserve separate staging watchdog, audit and recovery authority. No trial grants provider access.

OBS-v1 governs development acceptance. Existing authorization, audit, telemetry custody, rollback and release decisions still apply. Each matrix cell is a task for the owner of the linked work. Assign any open owner before dispatch. It inherits the operation test below, its source task dependencies, the stage checks and the cleanup rules. No cell records a completed test.

<a id="task-observe"></a>
## Worker and stage tasks

Read across a row for the dependent work. After the named operation works, run its check before refinement and attach the result to the stage exit. The linked work identifies the scope to exercise, including when the source task also owns the exit. The observation precedes sign-off and never waits on that sign-off.

**L** local Worker eligible for a local proof. **H** hosted Worker proof required. **E** embedded in the serving host, with a distinct operation and host evidence. **F** synthetic or oracle fixture only. **X** external companion with boundary evidence. **D** deferred, verify absence of the capability and grants. **C** conditional, verify disabled state or apply the full active checks. Use the source task to decide activation. Earlier hosted use always requires hosted proof, including fixtures deployed as Workers. An external or fixture designation never excuses an active serving Worker.

| Role | PoC | Prototype | MVP | Production |
| --- | --- | --- | --- | --- |
| [Gateway](observability.md#sig-gateway) | <a id="obs-gateway-poc"></a>L · [CY-GW-P](implementation-tasks.md) | <a id="obs-gateway-prototype"></a>H · [CY-GW-T](implementation-tasks.md) | <a id="obs-gateway-mvp"></a>H · [CY-GW-M](implementation-tasks.md) | <a id="obs-gateway-production"></a>H · [CY-GW-D](implementation-tasks.md) |
| [Operator Gateway in Gateway until split](observability.md#sig-operator) | <a id="obs-operator-poc"></a>E · [CY-OG-P](implementation-tasks.md) | <a id="obs-operator-prototype"></a>E · [CY-OG-T](implementation-tasks.md) | <a id="obs-operator-mvp"></a>E · [CY-OG-M](implementation-tasks.md) | <a id="obs-operator-production"></a>E · [CY-OG-D](implementation-tasks.md) |
| [Identity](observability.md#sig-identity) | <a id="obs-identity-poc"></a>L · [CY-ID-P](implementation-tasks.md) | <a id="obs-identity-prototype"></a>H · [CY-ID-T](implementation-tasks.md) | <a id="obs-identity-mvp"></a>H · [CY-ID-M](implementation-tasks.md) | <a id="obs-identity-production"></a>H · [CY-ID-D](implementation-tasks.md) |
| [Policy](observability.md#sig-policy) | <a id="obs-policy-poc"></a>L · [CY-PL-P](implementation-tasks.md) | <a id="obs-policy-prototype"></a>H · [CY-PL-T](implementation-tasks.md) | <a id="obs-policy-mvp"></a>H · [CY-PL-M](implementation-tasks.md) | <a id="obs-policy-production"></a>H · [CY-PL-D](implementation-tasks.md) |
| [KV and Vault](observability.md#sig-kv) | <a id="obs-kv-poc"></a>L · [CY-KV-P](implementation-tasks.md) | <a id="obs-kv-prototype"></a>H · [CY-KV-T](implementation-tasks.md) | <a id="obs-kv-mvp"></a>H · [CY-KV-M](implementation-tasks.md) | <a id="obs-kv-production"></a>H · [CY-KV-D](implementation-tasks.md) |
| [Operations](observability.md#sig-operations) | <a id="obs-operations-poc"></a>L · [CY-OP-P](implementation-tasks.md) | <a id="obs-operations-prototype"></a>H · [CY-OP-T](implementation-tasks.md) | <a id="obs-operations-mvp"></a>H · [CY-OP-M](implementation-tasks.md) | <a id="obs-operations-production"></a>H · [CY-OP-D](implementation-tasks.md) |
| [Audit](observability.md#sig-audit) | <a id="obs-audit-poc"></a>L · [CY-AU-P](implementation-tasks.md) | <a id="obs-audit-prototype"></a>H · [CY-AU-T](implementation-tasks.md) | <a id="obs-audit-mvp"></a>H · [CY-AU-M](implementation-tasks.md) | <a id="obs-audit-production"></a>H · [CY-AU-D](implementation-tasks.md) |
| [Rotation, Scheduler and Workflow](observability.md#sig-rotation) | <a id="obs-rotation-poc"></a>F · [CY-RO-P](implementation-tasks.md) | <a id="obs-rotation-prototype"></a>H · [CY-RO-T](implementation-tasks.md) | <a id="obs-rotation-mvp"></a>H · [CY-RO-M](implementation-tasks.md) | <a id="obs-rotation-production"></a>H · [CY-RO-D](implementation-tasks.md) |
| [Issuer](observability.md#sig-issuer) | <a id="obs-issuer-poc"></a>F · [CY-IS-P](implementation-tasks.md) | <a id="obs-issuer-prototype"></a>H · [CY-IS-T](implementation-tasks.md) | <a id="obs-issuer-mvp"></a>H · [CY-IS-M](implementation-tasks.md) | <a id="obs-issuer-production"></a>H · [CY-IS-D](implementation-tasks.md) |
| [Adapter and container bridge](observability.md#sig-adapter) | <a id="obs-adapter-poc"></a>F · [CY-AD-P](implementation-tasks.md) | <a id="obs-adapter-prototype"></a>H · [CY-AD-T](implementation-tasks.md) | <a id="obs-adapter-mvp"></a>H · [CY-AD-M](implementation-tasks.md) | <a id="obs-adapter-production"></a>H · [CY-AD-D](implementation-tasks.md) |
| [Checkpoint](observability.md#sig-checkpoint) | <a id="obs-checkpoint-poc"></a>D · [CY-CP-P](implementation-tasks.md) | <a id="obs-checkpoint-prototype"></a>F · [CY-CP-T](implementation-tasks.md) | <a id="obs-checkpoint-mvp"></a>C · [CY-CP-M](implementation-tasks.md) | <a id="obs-checkpoint-production"></a>H · [CY-CP-D](implementation-tasks.md) |
| [Staging Consumer](observability.md#sig-consumer) | <a id="obs-consumer-poc"></a>D · [CY-CO-P](implementation-tasks.md) | <a id="obs-consumer-prototype"></a>C · [CY-CO-T](implementation-tasks.md) | <a id="obs-consumer-mvp"></a>C · [CY-CO-M](implementation-tasks.md) | <a id="obs-consumer-production"></a>C · [CY-CO-D](implementation-tasks.md) |
| [Staging Monitor](observability.md#sig-monitor) | <a id="obs-monitor-poc"></a>D · [CY-MO-P](implementation-tasks.md) | <a id="obs-monitor-prototype"></a>C · [CY-MO-T](implementation-tasks.md) | <a id="obs-monitor-mvp"></a>H · [CY-MO-M](implementation-tasks.md) | <a id="obs-monitor-production"></a>C · [CY-MO-D](implementation-tasks.md) |
| [Alternative durable adapter](observability.md#sig-durable) | <a id="obs-durable-poc"></a>D · [CY-ADU-P](implementation-tasks.md) | <a id="obs-durable-prototype"></a>C · [CY-ADU-T](implementation-tasks.md) | <a id="obs-durable-mvp"></a>C · [CY-ADU-M](implementation-tasks.md) | <a id="obs-durable-production"></a>C · [CY-ADU-D](implementation-tasks.md) |

## Operation checks

For each active role, trace the normal path below to its owner-confirmed outcome. Inject the listed fault, remove it and repeat. Compare counters and timings for all three runs and explain every missing hop. For a disabled capability, use its source task to verify the activation prerequisite remains unmet, the route or trigger is closed and an attempted operation has no effect. For a fixture, record only the simulated scope.

| Role | Trace boundary | Fault and recovery check | Additional measurements |
| --- | --- | --- | --- |
| <a id="sig-gateway"></a>Gateway | login → scoped read → response fence | Revoke between lookup and egress and confirm no secret leaves | denials, fence duration |
| <a id="sig-operator"></a>Operator Gateway in Gateway until split | operator action → sealed status | Attempt restore without the required hold and verify the denial | invalid actions, hold age |
| <a id="sig-identity"></a>Identity | token verification → revocation state | Expire a synthetic token and retry with fresh scope | expired grants, lookup latency |
| <a id="sig-policy"></a>Policy | canonical capability → policy verdict | Vary the sibling path and verify exact-leaf denial | denial class, policy time |
| <a id="sig-kv"></a>KV and Vault | compare-and-set → version publication | Race revisions, reconcile a lost reply and read one authorized version | conflicts, unresolved writes |
| <a id="sig-operations"></a>Operations | epoch → intent → settlement | Pause during a claim, then deny the delayed holder | held claims, pending age |
| <a id="sig-audit"></a>Audit | journal → export → independent archive | Stop the sink and restore one archive record per committed action | oldest undrained, heartbeat lag |
| <a id="sig-rotation"></a>Rotation, Scheduler and Workflow | claim → adoption → retirement | Delay an old-key read until retirement and verify rejection on resume | overdue rotations, stale reads |
| <a id="sig-issuer"></a>Issuer | grant → issue → dual receipts | Lose the provider reply and quarantine until independent readback | uncertain issues, settlement age |
| <a id="sig-adapter"></a>Adapter and container bridge | private call → provider bridge | Inject 429 and a stale callback, then verify a bounded retry | rate limits, bridge time |
| <a id="sig-checkpoint"></a>Checkpoint | seal → independent bookmark | Interrupt export and prove no stale resume authority | marker age, rejected resumes |
| <a id="sig-consumer"></a>Staging Consumer | synthetic signed call → acknowledgment | Deny a retired signer and verify the replacement against the approved fixture | failed probes, acknowledgment age |
| <a id="sig-monitor"></a>Staging Monitor | heartbeat → independent alert | Suppress the consumer heartbeat then restore it and verify clearing | missed intervals, notification delay |
| <a id="sig-durable"></a>Alternative durable adapter | bridge migration → generation fence | Replay a delayed old adapter and confirm only the new writer commits | stale attempts, migration lag |

<a id="gate-observed"></a>
## OBS-v1 · Evidence before refinement

Apply **Working → Observed → Refined → Assured → Secured → Fine-tuned → Extended** to each feature increment, starting with the first functional Worker. Preserve minimum authorization and safe effects from the start. The operation owner can hand off partial work. Hold only the affected slice before refinement until an independent reviewer accepts its evidence. Continue unrelated work, containment, cleanup and repairs. A plan, configuration, CI pass or sampled trace alone earns no runtime credit.

### Acceptance by stage

| Stage | Required work and evidence, cumulative |
| --- | --- |
| PoC | Run a synthetic success, controlled failure and recovery through the real entrypoint or designated fixture. Inspect structured logs, the invocation trace and the role-specific counters or timings. Check redaction on both automatic and application capture. Record the local baseline, query procedure, runtime limits and gaps. |
| Prototype | Reproduce the operation across active boundaries, including retry, denial and duplicate handling where applicable. Verify the expected joins, durable effects and recovery. Require an isolated Cloudflare witness for every serving Worker, including hosts of embedded roles, before exit. Record queries, version, configuration, resource baseline, sampling, cost and missing spans. |
| MVP | Run the approved workload. Verify scoped dashboards, thresholds and alert delivery to the responsible operator, then recovery and clearing. Exercise telemetry loss and readiness pause with heartbeat still visible, restore the dependency and verify admission resumes. Approve retention, access, sampling and spend limits. |
| Production | Agree SLO population, numerator, denominator, window, missing-data treatment and error budget with the owner. Rehearse an incident, sink outage, canary stop and compatible rollback. Verify continuous collection, release comparisons, detection of missing signals, cost controls, retention and disposal. |

**First hosted use takes precedence.** Before the first deployed exercise, configure [Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/) and [Traces](https://developers.cloudflare.com/workers/observability/traces/) explicitly in the effective environment. During that exercise read both back and query [Workers Metrics](https://developers.cloudflare.com/workers/observability/metrics-and-analytics/) for the same script, version where available, environment and UTC interval. If a stage originally used local fixtures only, add a small authorized synthetic deployment after local correctness and before Prototype exit. Reuse the earliest safe bootstrap prerequisites without pulling forward pilot admission, live integrations or load tests. Missing authority or isolation leaves the hosted gate open.

### What to inspect

- **Logs.** Use allowlisted operation, role, environment, release, bounded outcome and reason, duration and a protected opaque correlation reference. Filter first by release and time, then by operation and outcome. Inspect a success and denial or fault and compare to the owning receipt. Scan automatic invocation records, exception fields, spans and exports with synthetic sentinels. Exclude credentials, raw identities, bearer material, URLs, query strings, bodies, private data and unfiltered errors. Disable unsafe capture before exercising the path.
- **Traces.** Start at ingress or the trigger. Inspect the binding, Durable Object, storage or provider call and terminal outcome. Record enqueue, receive, claim, durable commit, retry and acknowledgment separately where used. Link Queue and Workflow attempts by safe operation reference and attempt number across split traces. Verify both ends of shared paths against their own builds. Preserve ordering and duplicate suppression with independent receipts.
- **Metrics.** Report invocation and logical completion counts separately, errors by class, latency distribution in ms, CPU and memory scope, retries, dependency failures, heartbeat freshness, readiness reason and backlog age in seconds when relevant. Group by bounded role, operation and result, never raw IDs. Compare an idle baseline, injected fault and recovery. Missing data is unknown. Exact counts and product audit require durable records independent of sampled telemetry.
- **Local and Wasm.** Use [Local Explorer](https://developers.cloudflare.com/workers/local-development/local-explorer/) where supported, or capture equivalent local spans, structured events and test counters. Mark local CPU and memory proxies explicitly. For Rust/Wasm isolate module load, initialization, invocation, trap, host call and dependency time. Compare cold and warm requests. Record linear memory separately from whole-isolate evidence and state unavailable measurements. Keep existing runtime qualification gates.

### Access, exceptions and cleanup

1. **Before** the test, identify the candidate, scope, task, owner and independent reviewer. Inventory all bindings, telemetry readers, destinations, retention, sampling, cost ceiling, restoration steps and temporary resources. Prefer pinned OpenTofu/Terraform with scoped self-service CLI or dashboard steps. Use an environment-scoped reader distinct from the deployment identity. Demonstrate permitted lookup and denial outside scope. No dependency on Cloudflare Support or tickets.
2. **During** the test, use full trace sampling only for bounded, approved synthetic traffic where safe. Preserve stricter project restrictions and separately approved production rates. Stop on disclosure, scope drift, exceeded limits or uncertain effects. Quarantine and reconcile outstanding work before retrying. Keep the service safe when the sink is unavailable.
3. **After** the test, restore sampling and permissions, drain or fence remaining work, retire temporary resources, verify deletion or record approved retention with a custodian and deadline. Preserve only redacted evidence and reproducible query instructions. Recheck the baseline and revoked access.
4. **Restricted signals** require a security rationale, owner, independently approved substitute, positive and negative tests, linked result and review trigger. Use caller spans, safe counters or an independent probe when capture is prohibited. Never turn on a forbidden signal to satisfy this gate. Unavailable signals without approved substitutes remain open.
5. **Handoff** the tested commit, config identity, actual environment, window, role, operation, three signal verdicts, success, failure, recovery, correlation and redaction results, stage checks, gaps, cleanup and evidence links. Recheck changed code, bindings, runtime, instrumentation and affected callers or consumers. Carry forward unaffected evidence only with a linked review of impact and matching scope. No previous pass automatically qualifies another consumer or environment.
