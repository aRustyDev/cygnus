# Scheduler index predecessor and restore handoff

The current v2 migration and restore protocols cannot safely hand off a
completed Scheduler index predecessor. This is a design and implementation
gap, not an instruction to release a fence or resume a namespace. Keep the
existing fail-closed checks in place.

## Incompatible control states

An indexed action leaves `indexPredecessor: { id, postDigest }` in the
Scheduler bootstrap. Both the Scheduler's `#verifyRestoredHistory` and the
independent `compareRestoreHistory` reject that additional field. The
`a restored index predecessor is not accepted without independent
completion-chain proof` test exercises this rejection.

The earlier index-completion path is bound to a **migration lease**:
`IndexSuccessor.complete` checks the selected successor and retained signed
poststate, then `MigrationLeaseService.completeSchedulerIndex` verifies the
bundle and calls `V2OperationsControl.completeSchedulerIndex`. The latter
requires the exact active migration lease, bound context and evidence, and
claim ID and guard tag. It may append an unfinished completion or reconcile a
pending completion; it is therefore not a read-only restore proof.
`IndexSuccessor.reserve` similarly calls that completion path when advancing
from a predecessor.

The v2 restore coordinator instead calls `acquireRestore` and then
`assertRestore` on Operations. A restore lease has no `kind`; acquisition
rejects an existing migration lease. Both methods also reject controls with
`runningFinishProtocol === 1` or a quarantine seed. Thus the currently
implemented restore lease cannot coexist with the migration lease needed by
the index path, and it cannot be acquired or asserted for those newer control
states. The current control has no migration-to-restore lease transition or
migration-lease release method. The history terminal marker also blocks the
old history authority's normal `current` operation; see
[the history terminal design](v2-history-archive-terminal.md).

The restore coordinator's `authorizeRestoreVerification` relies on its own
held recovery session and Operations restore assertion. It does not turn an
old migration lease into a restore lease. A new flag that merely accepts the
bootstrap field, or calls the potentially mutating completion method during
restore, would leave the link between those control states unproven.

## Evidence available today

- The selected index-successor and poststate records bind the Scheduler object,
  operation and signed poststate. Their use in `reserve` is coupled to the
  active migration lease and does not establish an independent current restore
  lease.
- `verifyFinalIndex` checks a signed guarded poststate and the exact post-clear
  indexed projection. Its result explicitly leaves source currentness,
  quiescence, restore and activation unverified. It does not establish that an
  Operations completion is the current predecessor under a restore lease.
- The Operations retirement-fence and history-terminal observers authenticate
  retained slots under their configured predecessor and key assumptions. They
  explicitly report that the lease is not current and do not prove writer or
  provider drain. The history terminal intentionally makes the old authority
  unavailable; it does not install a successor authority.

These observations can be inputs to a future protocol, but none is a current,
read-only proof that an exact index completion was handed to a restore lease.
The same-account deployer can also change the journal bindings and retention;
separate enforcement is a prerequisite, not a property of these observations.

## Requirements for a future transition

Design an authenticated, one-way transition from the exact completed migration
claim and poststate to the exact restore authority. It must bind the Scheduler
object and namespace, predecessor ID and post-digest, guarded projection and
signed poststate, migration lease and evidence, retained Operations completion
and high-water, restore identity and lease epoch, and the successor authority.
The transition must authenticate the complete relevant retained chain and
recheck the same pinned heads around observation. It must fail on missing,
ambiguous, swapped or stale evidence, an unresolved claim, a competing
successor, a deleted or rolled-back terminal record, and a lost transition
acknowledgement. A restore proof must observe an already completed action; it
must not create or complete one while verifying.

The design also needs independently enforced archive retention, exclusive
writer and deployment controls, complete admission and issuer inventories,
and a provider-side drain or reconciliation protocol. A local lease, terminal
slot or stable read alone does not fence old Workers, restored components,
credentials, alarms, Workflows or requests already dispatched to a provider.
Verification must exercise those boundaries and real restore behavior before
any transition is allowed to authorize a restore, release or activation.
