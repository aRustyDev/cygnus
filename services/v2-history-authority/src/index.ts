import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2HistoryAuthority, type AuthorityControl } from '../../shared/v2-history-authority';
import { authorityConfig, type AuthorityEnvironment } from '../../shared/v2-authority-config';

interface Env extends AuthorityEnvironment {
  AUTHORITY: DurableObjectNamespace<AuthorityState>; CONTROL: AuthorityControl; HISTORY_ARCHIVE: R2Bucket;
}
type Admission = { id: string; epoch: number; kind: string; capability: string };
export class AuthorityState extends DurableObject<Env> {
  #authority: V2HistoryAuthority;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#authority = new V2HistoryAuthority(ctx.storage, env.HISTORY_ARCHIVE, authorityConfig(env), env.CONTROL);
  }
  bootstrap(input: { anchor: string; receipt: string }) { return this.#authority.bootstrap(input); }
  recordSchedulerDelta(input: { revision: number; delta: string; admission: Admission }) { return this.#authority.recordSchedulerDelta(input); }
  reconcileSchedulerDelta(input: { revision:number; delta:string; previousDigest:string; admission:Admission }) { return this.#authority.reconcileSchedulerDelta(input); }
  current() { return this.#authority.current(); }
}
/** Private Scheduler binding; cannot bootstrap or bypass the control admission. */
export class V2HistoryRecorder extends WorkerEntrypoint<Env> {
  #state() { return this.env.AUTHORITY.getByName('authority'); }
  recordSchedulerDelta(input: { revision: number; delta: string; admission: Admission }) { return this.#state().recordSchedulerDelta(input); }
  reconcileSchedulerDelta(input: { revision:number; delta:string; previousDigest:string; admission:Admission }) { return this.#state().reconcileSchedulerDelta(input); }
  current() { return this.#state().current(); }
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
