import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { PitrEvidenceJournal, type PitrCapture } from '../../shared/v2-pitr-evidence';

type GateState = { generation: number; epoch: number; paused: boolean; outstanding: number; drained: boolean };
type Lease = { id: string; generation: number; epoch: number; target: string; selected: string; before: string; state: string };
type Phase = 'preparing' | 'captured' | 'ready' | 'dispatching' | 'claimed' | 'baseline_recorded' | 'scheduling' | 'undo_recorded' | 'verified' | 'release_frozen';
type OperationsState = { epoch: number; maintenance: boolean; outstanding: number };
type OperationsLease = { id: string; epoch: number; revision: number; digest: string; anchorId: string };
type AuthorityState = { revision: number; digest: string; anchorId: string; restoreAuthorized: false };
type FrozenClaim = { rootId: string; claimId: string; operationId: string; target: string; generation: number; epoch: number; restored: string; undo: string; operationsEpoch: number; operationsRevision: number; operationsDigest: string; anchorId: string };
type Restore = { schedulerObjectId?: string; id: string; rootId: string; target: string; selected: string; phase: Phase; before: string | null;
  gateGeneration: number | null; gateEpoch: number | null; operationsEpoch: number | null; operationsRevision: number | null; operationsDigest: string | null; operationsAnchorId: string | null;
  baseline: string | null; undo: string | null; restored: string | null; undoOf: string | null; release: FrozenClaim | null };
interface Env {
  RESTORE: DurableObjectNamespace<RestoreCoordinator>;
  GATE_ADMIN: { pause(): Promise<GateState>; status(): Promise<GateState> };
  GATE_RESTORE: { acquire(input: { id: string; target: string; selected: string; before: string }): Promise<GateState>; lease(input: { id: string }): Promise<Lease | null>; claimRelease(input: FrozenClaim): Promise<{ claimDigest: string }>; claim(input: { id: string }): Promise<{ claim: FrozenClaim; claimDigest: string } | null> };
  OPERATIONS_CONTROL: { pause(): Promise<OperationsState>; status(): Promise<OperationsState>; acquireRestore(input: { id: string; expectedRevision: number; expectedDigest: string }): Promise<OperationsLease>; assertRestore(input: { id: string; epoch: number }): Promise<OperationsLease> };
  OPERATIONS_AUTHORITY: { current(): Promise<AuthorityState> };
  SCHEDULER: { currentBookmark(): Promise<string>; applyRestore(input: { id: string }): Promise<void>; observeRestoreIdentity(input: { id: string }): Promise<string>; verifyRestore(input: { id: string }): Promise<void> };
  // Derived and pinned by an independent deployment topology check.
  EXPECTED_SCHEDULER_OBJECT_ID: string;
  VERIFIER_DIAGNOSTIC: { diagnostic(input:{id:string}):Promise<string> };
  VERIFIER_PUBLIC_KEY: string;
  SCHEDULER_HISTORY: { current():Promise<{revision:number;digest:string;anchorId:string;restoreAuthorized:false}> };
  TARGET_NAMESPACE: string;
  REPLAY_SESSION: {open(input:{rootId:string;operationId:string;target:string}):Promise<void>;check(input:{rootId:string;operationId:string}):Promise<void>;advance(input:{rootId:string;operationId:string;nextOperationId:string}):Promise<void>;freeze(input:{rootId:string;operationId:string;claimId:string}):Promise<void>};
  PITR_EVIDENCE: R2Bucket;
  PITR_EVIDENCE_KEY: string;
}
const uuid = (s: unknown): s is string => typeof s === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s);
const bookmark = (s: unknown): s is string => typeof s === 'string' && /^[A-Za-z0-9-]{1,1024}$/.test(s);

/** Independent control state. Never include this namespace or the gate in Scheduler PITR. */
export class RestoreCoordinator extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const present = ctx.storage.sql.exec<{ name: string; type: string }>("SELECT name, type FROM sqlite_schema WHERE name IN ('v2_restore_ops', 'v2_restore_active')").toArray();
    if (present.length === 0) {
      if (ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != '__cf_kv' LIMIT 1").toArray().length) throw new Error('restore schema incompatible');
      ctx.storage.transactionSync(() => {
        ctx.storage.sql.exec('CREATE TABLE v2_restore_ops (id TEXT PRIMARY KEY, record TEXT NOT NULL)');
        ctx.storage.sql.exec('CREATE TABLE v2_restore_active (id INTEGER PRIMARY KEY CHECK(id = 1), operation_id TEXT NOT NULL)');
      });
    } else if (present.length !== 2 || present.some(row => row.type !== 'table')) throw new Error('restore schema incomplete');
    const expected: Record<string, string> = { v2_restore_ops: 'id:TEXT:0:1,record:TEXT:1:0', v2_restore_active: 'id:INTEGER:0:1,operation_id:TEXT:1:0' };
    for (const table of Object.keys(expected)) {
      const columns = ctx.storage.sql.exec<{ name: string; type: string; notnull: number; pk: number }>(`PRAGMA table_info(${table})`).toArray();
      if (columns.map(column => `${column.name}:${column.type}:${column.notnull}:${column.pk}`).join(',') !== expected[table]) throw new Error('restore schema incompatible');
    }
    this.#active();
  }
  #read(id: string): Restore | null {
    const row = this.ctx.storage.sql.exec<{ record: string }>('SELECT record FROM v2_restore_ops WHERE id = ?', id).toArray()[0];
    if (!row) return null;
    const value = JSON.parse(row.record) as Restore;
    const phases = ['preparing','captured','ready','dispatching','claimed','baseline_recorded','scheduling','undo_recorded','verified','release_frozen'];
    const needsBaseline = ['baseline_recorded','scheduling','undo_recorded','verified','release_frozen'].includes(value?.phase);
    const needsUndo = ['undo_recorded','verified','release_frozen'].includes(value?.phase);
    if (!value || typeof value !== 'object' || !['baseline,before,gateEpoch,gateGeneration,id,operationsAnchorId,operationsDigest,operationsEpoch,operationsRevision,phase,release,restored,rootId,selected,target,undo,undoOf','baseline,before,gateEpoch,gateGeneration,id,operationsAnchorId,operationsDigest,operationsEpoch,operationsRevision,phase,release,restored,rootId,schedulerObjectId,selected,target,undo,undoOf'].includes(Object.keys(value).sort().join(',')) ||
        (value.schedulerObjectId !== undefined && (typeof value.schedulerObjectId !== 'string' || !/^[0-9a-f]{64}$/.test(value.schedulerObjectId))) ||
        !uuid(value.id) || value.id !== id || !uuid(value.rootId) || !/^[0-9a-f]{32}$/.test(value.target) || value.target !== this.env.TARGET_NAMESPACE || !bookmark(value.selected) || !phases.includes(value.phase) ||
        (value.undoOf === null ? value.rootId !== value.id : !uuid(value.undoOf) || value.undoOf === value.id || value.rootId === value.id) ||
        (value.phase === 'preparing' ? value.before !== null || value.gateGeneration !== null || value.gateEpoch !== null || value.operationsEpoch !== null || value.operationsRevision !== null || value.operationsDigest !== null || value.operationsAnchorId !== null :
          !bookmark(value.before) || value.selected >= value.before || !Number.isSafeInteger(value.gateGeneration) || (value.gateGeneration as number) < 0 || !Number.isSafeInteger(value.gateEpoch) || (value.gateEpoch as number) < 0 ||
          !Number.isSafeInteger(value.operationsEpoch) || (value.operationsEpoch as number) < 1 || !Number.isSafeInteger(value.operationsRevision) || (value.operationsRevision as number) < 0 ||
          typeof value.operationsDigest !== 'string' || !/^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(value.operationsDigest) ||
          typeof value.operationsAnchorId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value.operationsAnchorId)) ||
        (needsBaseline ? !bookmark(value.baseline) || !value.before || value.baseline <= value.before : value.baseline !== null) ||
        (needsUndo ? !bookmark(value.undo) || !value.baseline || value.undo < value.baseline : value.undo !== null) ||
        (['verified','release_frozen'].includes(value.phase) ? !bookmark(value.restored) || value.restored === value.before : value.restored !== null) ||
        (value.phase === 'release_frozen' ? !value.release || Object.keys(value.release).sort().join(',') !== 'anchorId,claimId,epoch,generation,operationId,operationsDigest,operationsEpoch,operationsRevision,restored,rootId,target,undo' || value.release.rootId !== value.rootId || value.release.operationId !== value.id || value.release.target !== value.target ||
          value.release.generation !== value.gateGeneration || value.release.epoch !== value.gateEpoch || value.release.restored !== value.restored || value.release.undo !== value.undo || !uuid(value.release.claimId) ||
          value.release.operationsEpoch !== value.operationsEpoch || value.release.operationsRevision !== value.operationsRevision || value.release.operationsDigest !== value.operationsDigest || value.release.anchorId !== value.operationsAnchorId ||
          !Number.isSafeInteger(value.release.operationsEpoch) || value.release.operationsEpoch < 0 || !Number.isSafeInteger(value.release.operationsRevision) || value.release.operationsRevision < 0 ||
          typeof value.release.operationsDigest !== 'string' || !/^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(value.release.operationsDigest) || typeof value.release.anchorId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value.release.anchorId) : value.release !== null)) throw new Error('restore state invalid');
    return value;
  }
  #active(): Restore | null {
    const rows = this.ctx.storage.sql.exec<{ operation_id: string }>('SELECT operation_id FROM v2_restore_active').toArray();
    if (rows.length > 1) throw new Error('restore state invalid');
    const row = rows[0];
    if (!row) {
      if (this.ctx.storage.sql.exec('SELECT id FROM v2_restore_ops LIMIT 1').toArray().length) throw new Error('restore active state missing');
      return null;
    }
    const operation = this.#read(row.operation_id);
    if (!operation) throw new Error('restore state invalid');
    return operation;
  }
  #cas(before: Restore, after: Restore): void {
    this.ctx.storage.transactionSync(() => {
      if (JSON.stringify(this.#active()) !== JSON.stringify(before)) throw new Error('conflict: restore state changed');
      this.ctx.storage.sql.exec('UPDATE v2_restore_ops SET record = ? WHERE id = ?', JSON.stringify(after), before.id);
    });
  }
  #journal():PitrEvidenceJournal { return new PitrEvidenceJournal(this.env.PITR_EVIDENCE,this.env.PITR_EVIDENCE_KEY); }
  #capture(state:Restore):PitrCapture {
    if(state.before===null || state.gateGeneration===null || state.gateEpoch===null || state.operationsEpoch===null || state.operationsRevision===null || state.operationsDigest===null || state.operationsAnchorId===null) throw new Error('restore evidence unavailable');
    return {rootId:state.rootId,operationId:state.id,target:state.target,gateGeneration:state.gateGeneration,gateEpoch:state.gateEpoch,selected:state.selected,before:state.before,operationsEpoch:state.operationsEpoch,operationsRevision:state.operationsRevision,operationsDigest:state.operationsDigest,operationsAnchorId:state.operationsAnchorId};
  }
  // There is no independently authenticated verifier receipt yet. This is
  // intentionally not a configuration flag: old SQLite or PITR state cannot
  // make an unverified bookmark authoritative.
  #independentVerificationPresent(_state:Restore):boolean { return false; }
  // No new PITR can be dispatched until a separately bound verifier exists.
  #independentVerifierAvailable():boolean { return false; }
  // Legacy nested dispatch cannot fit a safe invocation graph.
  #legacyNestedDispatchAllowed():boolean { return false; }
  async #held(state: Restore): Promise<void> {
    if (state.before === null || state.gateGeneration === null || state.gateEpoch === null || state.operationsEpoch === null || state.operationsRevision === null || state.operationsDigest === null || state.operationsAnchorId === null) throw new Error('restore fence unavailable');
    const root = this.#read(state.rootId);
    if (!root || root.rootId !== root.id || root.undoOf !== null || root.target !== state.target || root.gateGeneration !== state.gateGeneration || root.gateEpoch !== state.gateEpoch ||
        root.operationsEpoch !== state.operationsEpoch || root.operationsRevision !== state.operationsRevision || root.operationsDigest !== state.operationsDigest || root.operationsAnchorId !== state.operationsAnchorId || !root.before) throw new Error('restore root unavailable');
    const [gate, lease, ops, authority] = await Promise.all([this.env.GATE_ADMIN.status(), this.env.GATE_RESTORE.lease({ id: state.rootId }),
      this.env.OPERATIONS_CONTROL.assertRestore({ id: state.rootId, epoch: state.operationsEpoch }), this.env.OPERATIONS_AUTHORITY.current()]);
    if (!gate || !gate.drained || !gate.paused || gate.outstanding !== 0 || gate.generation !== state.gateGeneration || gate.epoch !== state.gateEpoch ||
        !lease || lease.id !== state.rootId || lease.state !== 'held' || lease.target !== root.target || lease.selected !== root.selected || lease.before !== root.before ||
        lease.generation !== gate.generation || lease.epoch !== gate.epoch || !ops || ops.id !== state.rootId || ops.epoch !== state.operationsEpoch ||
        ops.revision !== state.operationsRevision || ops.digest !== state.operationsDigest || ops.anchorId !== state.operationsAnchorId ||
        !authority || authority.revision !== state.operationsRevision || authority.digest !== state.operationsDigest || authority.anchorId !== state.operationsAnchorId || authority.restoreAuthorized !== false) throw new Error('restore fence changed');
  }

  /** Persist intent before pausing. Retrying preparation never dispatches PITR. */
  async prepare(input: { id: string; bookmark: string; target: string }): Promise<void> {
    input=structuredClone(input);
    if (!input || !uuid(input.id) || !bookmark(input.bookmark) || !/^[0-9a-f]{32}$/.test(input.target) || input.target !== this.env.TARGET_NAMESPACE) throw new Error('invalid restore request');
    this.ctx.storage.transactionSync(() => {
      const active = this.#active();
      if (active) {
        if (active.id !== input.id || active.undoOf !== null || active.target !== input.target || active.selected !== input.bookmark) throw new Error('conflict: restore already exists');
        return;
      }
      if (this.#read(input.id)) throw new Error('conflict: restore id already used');
      // Do not pause a live service for a restore that cannot be verified.
      if (!this.#independentVerifierAvailable()) throw new Error('conflict: independent restore verifier unavailable');
      const state: Restore = { id: input.id, rootId: input.id, target: input.target, selected: input.bookmark, phase: 'preparing', before: null,
        gateGeneration: null, gateEpoch: null, operationsEpoch: null, operationsRevision: null, operationsDigest: null, operationsAnchorId: null,
        baseline: null, undo: null, restored: null, undoOf: null, release: null };
      this.ctx.storage.sql.exec('INSERT INTO v2_restore_ops VALUES (?, ?)', input.id, JSON.stringify(state));
      this.ctx.storage.sql.exec('INSERT INTO v2_restore_active VALUES (1, ?)', input.id);
    });
    let state = this.#active()!;
    if (state.phase === 'preparing') {
      if (!this.#independentVerifierAvailable()) throw new Error('conflict: independent restore verifier unavailable');
      const gate = await this.env.GATE_ADMIN.pause();
      if (!gate || !gate.paused || !gate.drained || gate.outstanding !== 0 || !Number.isSafeInteger(gate.generation) || !Number.isSafeInteger(gate.epoch)) throw new Error('restore gate not drained');
      const ops = await this.env.OPERATIONS_CONTROL.pause();
      if (!ops || !ops.maintenance || ops.outstanding !== 0 || !Number.isSafeInteger(ops.epoch) || ops.epoch < 1) throw new Error('restore Operations not drained');
      const authority = await this.env.OPERATIONS_AUTHORITY.current();
      if (!authority || !Number.isSafeInteger(authority.revision) || authority.revision < 0 || typeof authority.digest !== 'string' ||
          !/^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(authority.digest) || typeof authority.anchorId !== 'string' ||
          !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(authority.anchorId) || authority.restoreAuthorized !== false) throw new Error('restore authority unavailable');
      const before = await this.env.SCHEDULER.currentBookmark();
      const [after, opsAfter, authorityAfter] = await Promise.all([this.env.GATE_ADMIN.status(), this.env.OPERATIONS_CONTROL.status(), this.env.OPERATIONS_AUTHORITY.current()]);
      if (!bookmark(before) || input.bookmark >= before || !after?.drained || after.generation !== gate.generation || after.epoch !== gate.epoch ||
          !opsAfter?.maintenance || opsAfter.outstanding !== 0 || opsAfter.epoch !== ops.epoch || !authorityAfter || authorityAfter.restoreAuthorized !== false ||
          authorityAfter.revision !== authority.revision || authorityAfter.digest !== authority.digest || authorityAfter.anchorId !== authority.anchorId) throw new Error('restore source or gate changed');
      this.#cas(state, { ...state, phase: 'captured', before, gateGeneration: gate.generation, gateEpoch: gate.epoch,
        operationsEpoch: ops.epoch, operationsRevision: authority.revision, operationsDigest: authority.digest, operationsAnchorId: authority.anchorId });
      state = this.#active()!;
    }
    if (state.phase === 'captured') {
      if (!this.#independentVerifierAvailable()) throw new Error('conflict: independent restore verifier unavailable');
      const ops = await this.env.OPERATIONS_CONTROL.acquireRestore({ id: state.rootId, expectedRevision: state.operationsRevision!, expectedDigest: state.operationsDigest! });
      if (!ops || ops.id !== state.rootId || ops.epoch !== state.operationsEpoch || ops.revision !== state.operationsRevision || ops.digest !== state.operationsDigest || ops.anchorId !== state.operationsAnchorId) throw new Error('restore Operations fence changed');
      await this.env.GATE_RESTORE.acquire({ id: state.rootId, target: state.target, selected: state.selected, before: state.before! });
      await this.#held(state);
      if (await this.env.SCHEDULER.currentBookmark() !== state.before) throw new Error('restore source changed');
      await this.#held(state);
      await this.#journal().recordCapture(this.#capture(state));
      await this.#held(state);
      this.#cas(state, { ...state, phase: 'ready' });
      state = this.#active()!;
    }
    if (state.phase !== 'ready') throw new Error('restore preparation unavailable');
    await this.#held(state);
    await this.#journal().assertCapture(this.#capture(state));
    await this.#held(state);
    if(JSON.stringify(this.#active())!==JSON.stringify(state)) throw new Error('restore state changed');
  }

  /** Arm a single restore in one request. This stage does not call Scheduler PITR. */
  async stageDispatch(input: {id:string}):Promise<{armed:true;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);
    const state = this.#active();
    if (!input || !uuid(input.id) || !state || state.id !== input.id || state.phase !== 'ready') throw new Error('restore dispatch unavailable');
    if (!this.#independentVerifierAvailable()) throw new Error('conflict: independent restore verifier unavailable');
    await this.#held(state);
    if (await this.env.SCHEDULER.currentBookmark() !== state.before) throw new Error('restore source changed');
    await this.#held(state);
    // An independent session guard owns PITR, undo and replay for this root.
    // Unknown acknowledgements remain fenced; a failed attempt is not retried.
    if(state.undoOf===null) await this.env.REPLAY_SESSION.open({rootId:state.rootId,operationId:state.id,target:state.target});
    else await this.env.REPLAY_SESSION.check({rootId:state.rootId,operationId:state.id});
    await this.#held(state);
    // An independent one-shot record fences a stale coordinator after rollback.
    // A lost acknowledgement never permits a new PITR dispatch.
    await this.#journal().armDispatch(this.#capture(state));
    await this.#held(state);
    this.#cas(state, { ...state, phase: 'dispatching' });
    return {armed:true,restoreAuthorized:false,activationAuthorized:false};
  }
  /** Legacy monolithic dispatch remains unconditionally closed. */
  async dispatch(input:{id:string}):Promise<{scheduled:boolean;outcome:'unknown'}> {
    input=structuredClone(input);const state=this.#active();
    if(!input||!uuid(input.id)||!state||state.id!==input.id||state.phase!=='ready')throw new Error('restore dispatch unavailable');
    if(!this.#independentVerifierAvailable()) throw new Error('conflict: independent restore verifier unavailable');
    if(!this.#legacyNestedDispatchAllowed()) throw new Error('conflict: staged restore dispatch required');
    await this.stageDispatch(input);
    try { await this.env.SCHEDULER.applyRestore({id:input.id}); } catch { /* synthetic legacy exercise only */ }
    const after=this.#active();if(!after||after.id!==input.id||!['undo_recorded','verified'].includes(after.phase)) throw new Error('restore outcome unknown; gate remains fenced');
    return {scheduled:true,outcome:'unknown'};
  }

  // Called only by the private Scheduler recovery binding.
  async consumeRestore(input: { id: string; schedulerObjectId: string }): Promise<{ bookmark: string }> {
    input=structuredClone(input);
    const state = this.#active();
    if (!input || !state || state.id !== input.id || state.phase !== 'dispatching') throw new Error('restore permit unavailable');
    if (!this.#independentVerifierAvailable()) throw new Error('conflict: independent restore verifier unavailable');
    const schedulerObjectId=input.schedulerObjectId;this.#assertSchedulerIdentity(schedulerObjectId);
    if(state.schedulerObjectId !== undefined && state.schedulerObjectId !== schedulerObjectId) throw new Error('conflict: restore scheduler identity changed');
    await this.#held(state);
    this.#assertSchedulerIdentity(schedulerObjectId);
    await this.#journal().consumePermit(this.#capture(state));
    await this.#held(state);
    this.#assertSchedulerIdentity(schedulerObjectId);
    this.#cas(state, { ...state, phase: 'claimed', schedulerObjectId });
    return { bookmark: state.selected };
  }
  async recordRestoreBaseline(input: { id: string; bookmark: string }): Promise<void> {
    input=structuredClone(input);
    const state = this.#active();
    if (!input || !state || state.id !== input.id || state.phase !== 'claimed' || !bookmark(input.bookmark) || !state.before || input.bookmark <= state.before) throw new Error('restore baseline unavailable');
    await this.#held(state);
    await this.#journal().recordDispatch(this.#capture(state),input.bookmark);
    await this.#held(state);
    this.#cas(state, { ...state, phase: 'baseline_recorded', baseline: input.bookmark });
  }
  /** Legacy callback is not evidence of an actual staged PITR call. */
  async recordRestoreUndo(input: { id: string; bookmark: string }): Promise<void> {
    if(!this.#legacyNestedDispatchAllowed()) throw new Error('conflict: legacy restore undo unavailable');
    input=structuredClone(input);
    const state = this.#active();
    if (!input || !state || state.id !== input.id || state.phase !== 'baseline_recorded' || !bookmark(input.bookmark) || !state.baseline || input.bookmark < state.baseline) throw new Error('restore undo unavailable');
    await this.#held(state);
    await this.#journal().recordUndo(this.#capture(state),state.baseline,input.bookmark);
    await this.#held(state);
    this.#cas(state, { ...state, phase: 'undo_recorded', undo: input.bookmark });
  }
  #assertSchedulerIdentity(actual:string):void {
    if(typeof actual!=='string'||!/^[0-9a-f]{64}$/.test(actual)||actual!==this.env.EXPECTED_SCHEDULER_OBJECT_ID) throw new Error('conflict: restore scheduler identity differs');
  }
  /** Issue a second one-shot permit after the Scheduler marker and baseline are durable. */
  async consumeScheduling(input:{id:string;schedulerObjectId:string}):Promise<{bookmark:string;baseline:string}> {
    input=structuredClone(input);const state=this.#active();
    if(!input||!state||state.id!==input.id||state.phase!=='baseline_recorded'||!state.baseline) throw new Error('restore scheduling permit unavailable');
    if(!this.#independentVerifierAvailable()) throw new Error('conflict: independent restore verifier unavailable');
    const schedulerObjectId=input.schedulerObjectId;this.#assertSchedulerIdentity(schedulerObjectId);
    if(state.schedulerObjectId!==schedulerObjectId) throw new Error('conflict: restore scheduler identity changed');
    await this.#held(state);this.#assertSchedulerIdentity(schedulerObjectId);await this.#journal().consumeScheduling(this.#capture(state),state.baseline);await this.#held(state);this.#assertSchedulerIdentity(schedulerObjectId);
    this.#cas(state,{...state,phase:'scheduling'});return {bookmark:state.selected,baseline:state.baseline};
  }
  /** Accept only an undo response for the exact independently consumed schedule. */
  async recordScheduledUndo(input:{id:string;bookmark:string}):Promise<void> {
    input=structuredClone(input);const state=this.#active();
    if(!input||!state||state.id!==input.id||state.phase!=='scheduling'||!state.baseline||!bookmark(input.bookmark)||input.bookmark<state.baseline) throw new Error('restore scheduled undo unavailable');
    await this.#held(state);await this.#journal().assertScheduling(this.#capture(state),state.baseline);
    await this.#journal().recordUndo(this.#capture(state),state.baseline,input.bookmark);await this.#held(state);
    this.#cas(state,{...state,phase:'undo_recorded',undo:input.bookmark});
  }
  /** Recover the recorded baseline only; no new PITR is dispatched or authorized. */
  async reconcileRestoreBaseline(input:{id:string}):Promise<void> {
    input=structuredClone(input);
    const state=this.#active();
    if(!input || !state || state.id!==input.id || state.phase!=='claimed') throw new Error('restore baseline reconciliation unavailable');
    await this.#held(state);
    const evidence=await this.#journal().readDispatch(this.#capture(state));
    await this.#held(state);
    this.#cas(state,{...state,phase:'baseline_recorded',baseline:evidence.baseline});
  }
  /** Reconcile only the exact archived response; never repeat PITR. */
  async reconcileRestoreUndo(input:{id:string}):Promise<void> {
    input=structuredClone(input);
    const state=this.#active();
    if(!input || !state || state.id!==input.id || !state.baseline || (state.phase!=='scheduling' && !(this.#legacyNestedDispatchAllowed() && state.phase==='baseline_recorded'))) throw new Error('restore undo reconciliation unavailable');
    await this.#held(state);
    if(state.phase==='scheduling') await this.#journal().assertScheduling(this.#capture(state),state.baseline);
    const evidence=await this.#journal().readUndo(this.#capture(state),state.baseline);
    await this.#held(state);
    this.#cas(state,{...state,phase:'undo_recorded',undo:evidence.undo});
  }
  async authorizeRestoreVerification(input: { id: string }): Promise<void> {
    input=structuredClone(input);
    const state = this.#active();
    if (!input || !state || state.id !== input.id || !['undo_recorded', 'verified'].includes(state.phase)) throw new Error('restore verification unavailable');
    if(state.phase==='verified' && !this.#independentVerificationPresent(state)) throw new Error('conflict: independent restore verification receipt required');
    await this.#held(state);
    await this.#journal().assertUndo(this.#capture(state),state.baseline!,state.undo!);
    await this.#held(state);
    if (JSON.stringify(this.#active()) !== JSON.stringify(state)) throw new Error('restore state changed');
  }
  /** Journal-verified operation context for a separate read-only verifier. */
  async verifierCapture(input:{id:string}):Promise<PitrCapture & {baseline:string;undo:string;undoOf:string|null;schedulerObjectId:string;verifierPublicKey:string;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);
    const state=this.#active();
    if(!input || !uuid(input.id) || !state || state.id!==input.id || state.phase!=='undo_recorded' || !state.baseline || !state.undo) throw new Error('restore verification capture unavailable');
    const schedulerObjectId=this.env.EXPECTED_SCHEDULER_OBJECT_ID;
    if(typeof schedulerObjectId!=='string' || !/^[0-9a-f]{64}$/.test(schedulerObjectId)) throw new Error('conflict: expected Scheduler identity unavailable');
    const verifierPublicKey=this.env.VERIFIER_PUBLIC_KEY;
    if(typeof verifierPublicKey!=='string'||verifierPublicKey.length>2048||!/^[A-Za-z0-9+/]+={0,2}$/.test(verifierPublicKey))throw new Error('conflict: verifier key unavailable');
    try{const raw=atob(verifierPublicKey);if(btoa(raw)!==verifierPublicKey)throw Error();await crypto.subtle.importKey('spki',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);}catch{throw new Error('conflict: verifier key unavailable');}
    const capture=this.#capture(state);
    await this.#held(state);
    await this.#journal().assertUndo(capture,state.baseline,state.undo);
    await this.#held(state);
    await this.#journal().assertUndo(capture,state.baseline,state.undo);
    await this.#held(state);
    if(JSON.stringify(this.#active())!==JSON.stringify(state) || this.env.EXPECTED_SCHEDULER_OBJECT_ID!==schedulerObjectId || this.env.VERIFIER_PUBLIC_KEY!==verifierPublicKey) throw new Error('restore state changed');
    return {...capture,baseline:state.baseline,undo:state.undo,undoOf:state.undoOf,schedulerObjectId,verifierPublicKey,restoreAuthorized:false,activationAuthorized:false};
  }
  /** Scoped replay fence. One checked snapshot only; this never authorizes gate release. */
  async replayCapture(input:{id:string}):Promise<PitrCapture & {baseline:string;undo:string;undoOf:string|null;schedulerObjectId:string;verifierPublicKey:string;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);const state=this.#active();
    if(!input || !uuid(input.id) || !state || state.id!==input.id || state.phase!=='undo_recorded' || !state.baseline || !state.undo) throw new Error('restore replay capture unavailable');
    const schedulerObjectId=this.env.EXPECTED_SCHEDULER_OBJECT_ID,verifierPublicKey=this.env.VERIFIER_PUBLIC_KEY;
    if(typeof schedulerObjectId!=='string'||!/^[0-9a-f]{64}$/.test(schedulerObjectId)||typeof verifierPublicKey!=='string'||verifierPublicKey.length>2048||!/^[A-Za-z0-9+/]+={0,2}$/.test(verifierPublicKey))throw new Error('restore replay capture unavailable');
    const capture=this.#capture(state);
    await this.#journal().assertUndo(capture,state.baseline,state.undo);
    await this.#held(state);
    if(JSON.stringify(this.#active())!==JSON.stringify(state)||this.env.EXPECTED_SCHEDULER_OBJECT_ID!==schedulerObjectId||this.env.VERIFIER_PUBLIC_KEY!==verifierPublicKey)throw new Error('restore replay state changed');
    return {...capture,baseline:state.baseline,undo:state.undo,undoOf:state.undoOf,schedulerObjectId,verifierPublicKey,restoreAuthorized:false,activationAuthorized:false};
  }
  async assertReplayCapture(input:{id:string;capture:unknown}):Promise<void>{
    input=structuredClone(input);if(!input || JSON.stringify(await this.replayCapture({id:input.id}))!==JSON.stringify(input.capture))throw new Error('restore replay capture changed');
  }
  /** Read a verifier diagnostic for this exact held operation. Never authorizes release. */
  async businessDiagnostic(input:{id:string}):Promise<{diagnostic:string;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);
    const diagnostic=await this.env.VERIFIER_DIAGNOSTIC.diagnostic(input);
    if(typeof diagnostic!=='string' || new TextEncoder().encode(diagnostic).length>16384) throw new Error('conflict: verifier diagnostic unavailable');
    let fields:unknown;try{fields=JSON.parse(diagnostic);}catch{throw new Error('conflict: verifier diagnostic invalid');}
    if(!Array.isArray(fields)||fields.length!==5||JSON.stringify(fields)!==diagnostic||fields[0]!=='cygnus.restore-verifier.business-diagnostic.v1'||typeof fields[2]!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(fields[2])||!fields[3]||typeof fields[3]!=='object'||Object.keys(fields[3]).sort().join(',')!=='anchorId,digest,restoreAuthorized,revision'||fields[3].restoreAuthorized!==false||!Number.isSafeInteger(fields[3].revision)||fields[3].revision<1||typeof fields[3].anchorId!=='string'||typeof fields[3].digest!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(fields[3].digest)||typeof fields[4]!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(fields[4])) throw new Error('conflict: verifier diagnostic invalid');
    const encoded=this.env.VERIFIER_PUBLIC_KEY;if(typeof encoded!=='string'||encoded.length>2048||!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded))throw new Error('conflict: verifier key unavailable');
    let raw:string;try{raw=atob(encoded);}catch{throw new Error('conflict: verifier key unavailable');}if(btoa(raw)!==encoded)throw new Error('conflict: verifier key unavailable');
    let valid=false;try{const key=await crypto.subtle.importKey('spki',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const tag=Uint8Array.from(fields[4].slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));valid=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,tag,new TextEncoder().encode(JSON.stringify(fields.slice(0,4))));}catch{throw new Error('conflict: verifier key unavailable');}
    if(!valid)throw new Error('conflict: verifier diagnostic authentication failed');
    if(JSON.stringify(await this.env.SCHEDULER_HISTORY.current())!==JSON.stringify(fields[3]))throw new Error('conflict: verifier history changed');
    if(JSON.stringify(await this.verifierCapture(input))!==JSON.stringify(fields[1]))throw new Error('conflict: verifier capture changed');
    return {diagnostic,restoreAuthorized:false,activationAuthorized:false};
  }
  async recordRestoreVerified(_input: { id: string; bookmark: string }): Promise<void> {
    // A Scheduler-provided bookmark is not independent proof that PITR crossed
    // its marker or that the authenticated history check actually ran. Until a
    // separately scoped verifier issues an exact, pinned receipt, no caller may
    // advance this state to verified or make undo dispatch available.
    throw new Error('conflict: independent restore verification receipt required');
  }
  async verify(input: { id: string }): Promise<void> {
    input=structuredClone(input);
    const state = this.#active();
    if (!input || !state || state.id !== input.id || !['undo_recorded', 'verified'].includes(state.phase)) throw new Error('restore verification unavailable');
    if(state.phase==='verified' && !this.#independentVerificationPresent(state)) throw new Error('conflict: independent restore verification receipt required');
    await this.#held(state);
    const expected = this.env.EXPECTED_SCHEDULER_OBJECT_ID;
    if (typeof expected !== 'string' || !/^[0-9a-f]{64}$/.test(expected)) throw new Error('conflict: expected Scheduler identity unavailable');
    const observed = await this.env.SCHEDULER.observeRestoreIdentity(input);
    await this.#held(state);
    if (JSON.stringify(this.#active()) !== JSON.stringify(state) || observed !== expected) throw new Error('conflict: restore Scheduler identity differs');
    await this.env.SCHEDULER.verifyRestore(input);
    const after = this.#active();
    if (!after || after.id !== input.id || after.phase !== 'verified') throw new Error('restore verification incomplete');
    await this.#held(after);
  }

  /** Undo uses the exact independently recorded bookmark and retains the root lease. */
  async prepareUndo(input: { id: string; undoOf: string }): Promise<void> {
    input=structuredClone(input);
    if (!input || !uuid(input.id) || !uuid(input.undoOf) || input.id === input.undoOf) throw new Error('invalid restore undo');
    const prior = this.#active();
    if (!prior || prior.id !== input.undoOf || prior.phase !== 'verified' || !prior.undo) throw new Error('restore undo unavailable');
    if(!this.#independentVerificationPresent(prior)) throw new Error('conflict: independent restore verification receipt required');
    await this.#held(prior);
    await this.#journal().assertUndo(this.#capture(prior),prior.baseline!,prior.undo);
    const before = await this.env.SCHEDULER.currentBookmark();
    if (!bookmark(before) || prior.undo >= before) throw new Error('restore undo bookmark unavailable');
    await this.#held(prior);
    // Advance the independently retained operation first. A lost reply leaves
    // undo unavailable until the exact session transition is reconciled.
    await this.env.REPLAY_SESSION.advance({rootId:prior.rootId,operationId:prior.id,nextOperationId:input.id});
    await this.#held(prior);
    const next:Restore={...prior,id:input.id,selected:prior.undo,before,phase:'ready',baseline:null,undo:null,restored:null,undoOf:prior.id,release:null};
    await this.#journal().recordSuccessor(this.#capture(prior),prior.baseline!,prior.undo,this.#capture(next));
    await this.#held(prior);
    await this.#journal().recordCapture(this.#capture(next));
    await this.#held(prior);
    this.ctx.storage.transactionSync(() => {
      if (JSON.stringify(this.#active()) !== JSON.stringify(prior) || this.#read(input.id)) throw new Error('conflict: restore state changed');
      const state = next;
      this.ctx.storage.sql.exec('INSERT INTO v2_restore_ops VALUES (?, ?)', state.id, JSON.stringify(state));
      this.ctx.storage.sql.exec('UPDATE v2_restore_active SET operation_id = ? WHERE id = 1', state.id);
    });
  }

  // Not exported by RestoreAdmin until the independent Operations lease and
  // signer services are wired. Once frozen, no further restore/undo dispatch is
  // possible. A failed gate claim stays frozen and may only retry the same data.
  async #freezeRelease(input: { id: string; claimId: string }): Promise<{ claimDigest: string }> {
    input=structuredClone(input);
    if (!input || !uuid(input.id) || !uuid(input.claimId)) throw new Error('invalid restore release claim');
    let state = this.#active();
    if (!state || state.id !== input.id || !['verified', 'release_frozen'].includes(state.phase)) throw new Error('restore release unavailable');
    if(!this.#independentVerificationPresent(state)) throw new Error('conflict: independent restore verification receipt required');
    const observe = async (current: Restore): Promise<OperationsLease> => {
      await this.#held(current);
      if (await this.env.SCHEDULER.currentBookmark() !== current.restored) throw new Error('restore Scheduler changed');
      const ops = await this.env.OPERATIONS_CONTROL.assertRestore({ id: current.rootId, epoch: current.operationsEpoch! });
      if (!ops || ops.id !== current.rootId || !Number.isSafeInteger(ops.epoch) || ops.epoch < 1 ||
          !Number.isSafeInteger(ops.revision) || ops.revision < 0 || typeof ops.digest !== 'string' || !/^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(ops.digest) ||
          typeof ops.anchorId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(ops.anchorId)) throw new Error('restore Operations fence unavailable');
      await this.#held(current);
      if (await this.env.SCHEDULER.currentBookmark() !== current.restored) throw new Error('restore Scheduler changed');
      const after = await this.env.OPERATIONS_CONTROL.assertRestore({ id: current.rootId, epoch: current.operationsEpoch! });
      if (!after || after.id !== ops.id || after.epoch !== ops.epoch || after.revision !== ops.revision || after.digest !== ops.digest || after.anchorId !== ops.anchorId) throw new Error('restore Operations fence changed');
      return ops;
    };
    if (state.phase === 'verified') {
      const ops = await observe(state);
      const release: FrozenClaim = { rootId: state.rootId, claimId: input.claimId, operationId: state.id, target: state.target,
        generation: state.gateGeneration!, epoch: state.gateEpoch!, restored: state.restored!, undo: state.undo!,
        operationsEpoch: ops.epoch, operationsRevision: ops.revision, operationsDigest: ops.digest, anchorId: ops.anchorId };
      await this.env.REPLAY_SESSION.freeze({rootId:state.rootId,operationId:state.id,claimId:input.claimId});
      await this.#held(state);
      this.#cas(state, { ...state, phase: 'release_frozen', release });
      state = this.#active()!;
    }
    if (state.phase !== 'release_frozen' || !state.release || state.release.claimId !== input.claimId) throw new Error('restore release claim differs');
    const ops = await observe(state);
    if (ops.epoch !== state.release.operationsEpoch || ops.revision !== state.release.operationsRevision || ops.digest !== state.release.operationsDigest || ops.anchorId !== state.release.anchorId) throw new Error('restore Operations fence changed');
    const result = await this.env.GATE_RESTORE.claimRelease(state.release);
    if (!result || typeof result.claimDigest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(result.claimDigest)) throw new Error('restore release claim unavailable');
    const after = await observe(state);
    if (after.epoch !== ops.epoch || after.revision !== ops.revision || after.digest !== ops.digest || after.anchorId !== ops.anchorId || JSON.stringify(this.#active()) !== JSON.stringify(state)) throw new Error('restore state changed');
    return result;
  }
  /** Read-only frozen facts. This cannot create a claim or authorize release. */
  async frozenEvidence(input: { id: string }): Promise<{ rootId: string; operationId: string; target: string; selected: string; before: string; restored: string; undo: string; claim: FrozenClaim; claimDigest: string; activationAuthorized: false }> {
    input=structuredClone(input);
    if (!input || !uuid(input.id)) throw new Error('invalid restore id');
    const state = this.#active();
    if (!state || state.id !== input.id || state.phase !== 'release_frozen' || !state.release || !state.restored || !state.undo) throw new Error('restore frozen evidence unavailable');
    if(!this.#independentVerificationPresent(state)) throw new Error('conflict: independent restore verification receipt required');
    const root = this.#read(state.rootId);
    if (!root || !root.before) throw new Error('restore root unavailable');
    await this.#held(state);
    if (await this.env.SCHEDULER.currentBookmark() !== state.restored) throw new Error('restore Scheduler changed');
    const claim = await this.env.GATE_RESTORE.claim({ id: state.rootId });
    if (!claim || JSON.stringify(claim.claim) !== JSON.stringify(state.release) || !/^sha256:[0-9a-f]{64}$/.test(claim.claimDigest)) throw new Error('restore gate claim unavailable');
    await this.#held(state);
    if (await this.env.SCHEDULER.currentBookmark() !== state.restored || JSON.stringify(this.#active()) !== JSON.stringify(state)) throw new Error('restore state changed');
    return { rootId: state.rootId, operationId: state.id, target: state.target, selected: root.selected, before: root.before, restored: state.restored, undo: state.undo, claim: state.release, claimDigest: claim.claimDigest, activationAuthorized: false };
  }
  status(input: { id: string }): { id: string; phase: Phase; verificationTrusted:boolean; undoAvailable: boolean; maintenanceRequired: true; restoreAuthorized: false; activationAuthorized: false } | null {
    if (!input || !uuid(input.id)) throw new Error('invalid restore id');
    const state = this.#read(input.id);
    const active = this.#active();
    return state ? { id: state.id, phase: state.phase, verificationTrusted:(state.phase==='verified' || state.phase==='release_frozen') && this.#independentVerificationPresent(state), undoAvailable: active?.id === state.id && state.phase === 'verified' && !!state.undo && this.#independentVerificationPresent(state),
      maintenanceRequired: true, restoreAuthorized: false, activationAuthorized: false } : null;
  }
}

/** Operator-only service; no method activates or releases the gate. */
export class RestoreAdmin extends WorkerEntrypoint<Env> {
  #state() { return this.env.RESTORE.getByName('restore'); }
  prepare(input: { id: string; bookmark: string; target: string }) { return this.#state().prepare(input); }
  dispatch(input: { id: string }) { return this.#state().dispatch(input); }
  stageDispatch(input:{id:string}) { return this.#state().stageDispatch(input); }
  verify(input: { id: string }) { return this.#state().verify(input); }
  reconcileBaseline(input: {id:string}) { return this.#state().reconcileRestoreBaseline(input); }
  reconcileUndo(input: {id:string}) { return this.#state().reconcileRestoreUndo(input); }
  prepareUndo(input: { id: string; undoOf: string }) { return this.#state().prepareUndo(input); }
  status(input: { id: string }) { return this.#state().status(input); }
  businessDiagnostic(input:{id:string}) { return this.#state().businessDiagnostic(input); }
}

/** Only the v2 Scheduler recovery entrypoint should bind this capability. */
export class SchedulerRestoreControl extends WorkerEntrypoint<Env> {
  #state() { return this.env.RESTORE.getByName('restore'); }
  consumeRestore(input: { id: string; schedulerObjectId: string }) { return this.#state().consumeRestore(input); }
  consumeScheduling(input:{id:string;schedulerObjectId:string}) {return this.#state().consumeScheduling(input);}
  recordScheduledUndo(input:{id:string;bookmark:string}) {return this.#state().recordScheduledUndo(input);}
  recordRestoreBaseline(input: { id: string; bookmark: string }) { return this.#state().recordRestoreBaseline(input); }
  recordRestoreUndo(input: { id: string; bookmark: string }) { return this.#state().recordRestoreUndo(input); }
  authorizeRestoreVerification(input: { id: string }) { return this.#state().authorizeRestoreVerification(input); }
  recordRestoreVerified(input: { id: string; bookmark: string }) { return this.#state().recordRestoreVerified(input); }
}
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };

/** Read-only signer binding, never carries restore or release authority. */
export class RestoreEvidence extends WorkerEntrypoint<Env> {
  #state() { return this.env.RESTORE.getByName('restore'); }
  frozen(input: { id: string }) { return this.#state().frozenEvidence(input); }
}

/** Private replay-only held-lease assertions. No PITR, resume, or release authority. */
export class SchedulerReplayControl extends WorkerEntrypoint<Env> {
  #state() {return this.env.RESTORE.getByName('restore');}
  capture(input:{id:string}) {return this.#state().replayCapture(input);}
  assert(input:{id:string;capture:unknown}) {return this.#state().assertReplayCapture(input);}
}

/** Separate verifier binding: capture inspection only, no recovery authority. */
export class RestoreVerifierCapture extends WorkerEntrypoint<Env> {
  #state() { return this.env.RESTORE.getByName('restore'); }
  capture(input:{id:string}) { return this.#state().verifierCapture(input); }
}
