import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { SchedulerHighWaterWitness } from '../../shared/scheduler-highwater-witness';
import { authorityConfig, type AuthorityEnvironment } from '../../shared/v2-authority-config';
import type { MigrationSource } from '../../shared/scheduler-history-migration';

interface Env extends AuthorityEnvironment {
  WITNESS: DurableObjectNamespace<WitnessState>; SOURCE: MigrationSource; SOURCE_ARCHIVE: R2Bucket; WITNESS_ARCHIVE: R2Bucket; ANCHOR_PRIVATE_KEY: string;
}

export class WitnessState extends DurableObject<Env> {
  #witness: SchedulerHighWaterWitness;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#witness = new SchedulerHighWaterWitness(ctx.storage, env.SOURCE, env.SOURCE_ARCHIVE, env.WITNESS_ARCHIVE,
      { ...authorityConfig(env), anchorPrivateKey: env.ANCHOR_PRIVATE_KEY });
  }
  begin() { return this.#witness.begin(); }
  scanNext() { return this.#witness.scanNext(); }
  verifyNext() { return this.#witness.verifyNext(); }
  issue() { return this.#witness.issue(); }
  currentAnchor() { return this.#witness.currentAnchor(); }
}

/** Bind only to the migration operator, not to consumers or the signer. */
export class HighWaterWitnessAdmin extends WorkerEntrypoint<Env> {
  #state() { return this.env.WITNESS.getByName('witness'); }
  begin() { return this.#state().begin(); }
  scanNext() { return this.#state().scanNext(); }
  verifyNext() { return this.#state().verifyNext(); }
  issue() { return this.#state().issue(); }
}
/** Receipt signer can read an existing anchor, but cannot start or issue one. */
export class HighWaterWitnessAnchor extends WorkerEntrypoint<Env> {
  currentAnchor() { return this.env.WITNESS.getByName('witness').currentAnchor(); }
}
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
