import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2HistoryAuthority, type AuthorityControl } from '../../shared/v2-history-authority';
import { authorityConfig, type AuthorityEnvironment } from '../../shared/v2-authority-config';

interface Env extends AuthorityEnvironment {
  AUTHORITY: DurableObjectNamespace<AuthorityState>; CONTROL: AuthorityControl; HISTORY_ARCHIVE: R2Bucket;
  RETIREMENT_ENABLED: string; RETIREMENT_GATE: { assert(input: RetirementLease): Promise<unknown> };
}
type Admission = { id: string; epoch: number; kind: string; capability: string };
type RetirementLease = { id: string; epoch: number; capability: string; contextDigest: string };
export class AuthorityState extends DurableObject<Env> {
  #authority: V2HistoryAuthority;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#authority = new V2HistoryAuthority(ctx.storage, env.HISTORY_ARCHIVE, authorityConfig(env), env.CONTROL);
  }
  bootstrap(input: { anchor: string; receipt: string }) { return this.#authority.bootstrap(input); }
  recordSchedulerDelta(input: { revision: number; delta: string; admission: Admission }) { return this.#authority.recordSchedulerDelta(input); }
  reconcileSchedulerDelta(input: { revision:number; delta:string; previousDigest:string; admission:Admission }) { return this.#authority.reconcileSchedulerDelta(input); }
  verifyAuditSnapshot(input:{admission:Admission;outbox:Array<{id:string;event:string}>;identities:Array<{id:string;event:string}>}) {return this.#authority.verifyAuditSnapshot(input);}
  assertPendingAudit(input:{admission:Admission;id:string;event:string;expectedRevision:number;expectedDigest:string}) {return this.#authority.assertPendingAudit(input);}
  current() { return this.#authority.current(); }
  observeRetiredHead(input: RetirementLease) { if (this.env.RETIREMENT_ENABLED !== 'true') throw new Error('history retirement disabled'); return this.#authority.observeRetiredHead(input); }
  sealRetiredHead(input: RetirementLease, expectedHead:{revision:number;digest:string;anchorId:string}) { if (this.env.RETIREMENT_ENABLED !== 'true') throw new Error('history retirement disabled'); return this.#authority.sealRetiredHead(input, expectedHead); }
}
/** Private Scheduler binding; cannot bootstrap or bypass the control admission. */
export class V2HistoryRecorder extends WorkerEntrypoint<Env> {
  #state() { return this.env.AUTHORITY.getByName('authority'); }
  recordSchedulerDelta(input: { revision: number; delta: string; admission: Admission }) { return this.#state().recordSchedulerDelta(input); }
  reconcileSchedulerDelta(input: { revision:number; delta:string; previousDigest:string; admission:Admission }) { return this.#state().reconcileSchedulerDelta(input); }
  verifyAuditSnapshot(input:{admission:Admission;outbox:Array<{id:string;event:string}>;identities:Array<{id:string;event:string}>}) {return this.#state().verifyAuditSnapshot(input);}
  current() { return this.#state().current(); }
}
/** Read-only capability for an audit writer; it cannot record Scheduler history. */
export class V2AuditPendingProof extends WorkerEntrypoint<Env> {
  assertPendingAudit(input:{admission:Admission;id:string;event:string;expectedRevision:number;expectedDigest:string}) {return this.env.AUTHORITY.getByName('authority').assertPendingAudit(input);}
}
/** Isolated bootstrap capability; this is not migration activation. */
export class V2HistoryAuthorityAdmin extends WorkerEntrypoint<Env> {
  bootstrap(input: { anchor: string; receipt: string }) { return this.env.AUTHORITY.getByName('authority').bootstrap(input); }
  current() { return this.env.AUTHORITY.getByName('authority').current(); }
}
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };

/** Read-only observer; it cannot record or bootstrap history. */
export class V2HistoryReader extends WorkerEntrypoint<Env> {
  current() { return this.env.AUTHORITY.getByName('authority').current(); }
}

/** Private, irreversible archive fence; never authorizes cutover or restore. */
export class V2HistoryRetirement extends WorkerEntrypoint<Env> {
  async seal(input: RetirementLease) {
    if (this.env.RETIREMENT_ENABLED !== 'true') throw new Error('history retirement disabled');
    input=structuredClone(input);const state=this.env.AUTHORITY.getByName('authority');
    const retained=await state.observeRetiredHead(input);if(retained)return retained;
    const head=await state.current();await this.env.RETIREMENT_GATE.assert(input);
    return state.sealRetiredHead(input,{revision:head.revision,digest:head.digest,anchorId:head.anchorId});
  }
}
