import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2VaultAuthority, type VaultAdmission } from '../../shared/v2-vault-authority';
type Env = { VAULT_HISTORY: DurableObjectNamespace<VaultHistory>; ARCHIVE: R2Bucket; NAMESPACE: string; HISTORY_KEY: string; RECEIPT_PROOF_PUBLIC_KEY: string; VAULT_PROOF: { assertEpoch(input: VaultAdmission): Promise<void>; assertReconcile(input: VaultAdmission): Promise<void> }; ISSUER_PROOF: { assertEpoch(input: VaultAdmission): Promise<void>; assertReconcile(input: VaultAdmission): Promise<void> } };
/** Place in a separately administered DO namespace and independently retained R2 bucket. */
export class VaultHistory extends DurableObject<Env> {
  #authority: V2VaultAuthority;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#authority = new V2VaultAuthority(ctx.storage, env.ARCHIVE, { assertEpoch: input => input.kind === 'vault-v2-mutation' ? env.VAULT_PROOF.assertEpoch(input) : input.kind === 'issuer-v2-dispatch' ? env.ISSUER_PROOF.assertEpoch(input) : Promise.reject(new Error('invalid authority admission')), assertReconcile: input => input.kind === 'vault-v2-mutation' ? env.VAULT_PROOF.assertReconcile(input) : input.kind === 'issuer-v2-dispatch' ? env.ISSUER_PROOF.assertReconcile(input) : Promise.reject(new Error('invalid authority admission')) }, env.NAMESPACE, env.HISTORY_KEY, env.RECEIPT_PROOF_PUBLIC_KEY);
  }
  current() { return this.#authority.current(); }
  assertRecoveryReady(input: {admission:VaultAdmission;proof:string}) { return this.#authority.assertRecoveryReady(input); }
  bootstrap(input: { stateDigest:string; admission:VaultAdmission }) { return this.#authority.bootstrap(input); }
  record(input: { revision:number; previousDigest:string; stateDigest:string; admission:VaultAdmission }) { return this.#authority.record(input); }
  recordReconcile(input: {revision:number;previousDigest:string;stateDigest:string;admission:VaultAdmission;proof:string}) { return this.#authority.recordReconcile(input); }
}
/** Bind only to the Vault implementation, never its clients or issuer. */
export class VaultHistoryWriter extends WorkerEntrypoint<Env> {
  #state() { return this.env.VAULT_HISTORY.getByName('default'); }
  current() { return this.#state().current(); }
  assertRecoveryReady(input: {admission:VaultAdmission;proof:string}) { return this.#state().assertRecoveryReady(input); }
  bootstrap(input: { stateDigest:string; admission:VaultAdmission }) { return this.#state().bootstrap(input); }
  record(input: { revision:number; previousDigest:string; stateDigest:string; admission:VaultAdmission }) { return this.#state().record(input); }
  recordReconcile(input: {revision:number;previousDigest:string;stateDigest:string;admission:VaultAdmission;proof:string}) { return this.#state().recordReconcile(input); }
}

/** Read-only observer; it cannot record, bootstrap or reconcile history. */
export class VaultHistoryReader extends WorkerEntrypoint<Env> {
  current() { return this.env.VAULT_HISTORY.getByName('default').current(); }
}
