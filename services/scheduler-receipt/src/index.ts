import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { SchedulerCompletionSigner, type CompletionWitness } from '../../shared/scheduler-completion-signer';
import { authorityConfig, type AuthorityEnvironment } from '../../shared/v2-authority-config';
import type { MigrationSource } from '../../shared/scheduler-history-migration';

interface Env extends AuthorityEnvironment {
  SIGNER: DurableObjectNamespace<ReceiptState>; SOURCE: MigrationSource; WITNESS: CompletionWitness;
  DESTINATION: R2Bucket; RECEIPT_ARCHIVE: R2Bucket; RECEIPT_PRIVATE_KEY: string;
}
export class ReceiptState extends DurableObject<Env> {
  #signer: SchedulerCompletionSigner;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#signer = new SchedulerCompletionSigner(ctx.storage, env.SOURCE, env.WITNESS, env.DESTINATION, env.RECEIPT_ARCHIVE,
      { ...authorityConfig(env), receiptPrivateKey: env.RECEIPT_PRIVATE_KEY });
  }
  begin() { return this.#signer.begin(); }
  verifyNext() { return this.#signer.verifyNext(); }
  issue() { return this.#signer.issue(); }
}
/** Receipt key and destination archive are unavailable to the anchor Worker. */
export class CompletionSignerAdmin extends WorkerEntrypoint<Env> {
  #state() { return this.env.SIGNER.getByName('signer'); }
  begin() { return this.#state().begin(); }
  verifyNext() { return this.#state().verifyNext(); }
  issue() { return this.#state().issue(); }
}
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
