import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2VaultAuthority, type VaultAdmission } from '../../shared/v2-vault-authority';
import type { MigrationInput, BoundMigrationProof } from '../../shared/v2-migration-target';
type Env = { VAULT_HISTORY: DurableObjectNamespace<VaultHistory>; ARCHIVE: R2Bucket; NAMESPACE: string; HISTORY_KEY: string; RECEIPT_PROOF_PUBLIC_KEY: string; MIGRATION_PROOF?:BoundMigrationProof; VAULT_PROOF: { assertEpoch(input: VaultAdmission): Promise<void>; assertReconcile(input: VaultAdmission): Promise<void> }; ISSUER_PROOF: { assertEpoch(input: VaultAdmission): Promise<void>; assertReconcile(input: VaultAdmission): Promise<void> } };
/** Place in a separately administered DO namespace and independently retained R2 bucket. */
export class VaultHistory extends DurableObject<Env> {
  #authority: V2VaultAuthority;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#authority = new V2VaultAuthority(ctx.storage, env.ARCHIVE, { assertEpoch: input => input.kind === 'vault-v2-mutation' ? env.VAULT_PROOF.assertEpoch(input) : input.kind === 'issuer-v2-dispatch' ? env.ISSUER_PROOF.assertEpoch(input) : Promise.reject(new Error('invalid authority admission')), assertReconcile: input => input.kind === 'vault-v2-mutation' ? env.VAULT_PROOF.assertReconcile(input) : input.kind === 'issuer-v2-dispatch' ? env.ISSUER_PROOF.assertReconcile(input) : Promise.reject(new Error('invalid authority admission')) }, env.NAMESPACE, env.HISTORY_KEY, env.RECEIPT_PROOF_PUBLIC_KEY,env.MIGRATION_PROOF);
  }
  current() { return this.#authority.current(); }
  assertEmptyReady(input:{proof:string}) { return this.#authority.assertEmptyReady(input); }
  assertRecoveryReady(input: {admission:VaultAdmission;proof:string}) { return this.#authority.assertRecoveryReady(input); }
  bootstrap(input: { stateDigest:string; admission:VaultAdmission;proof:string }) { return this.#authority.bootstrap(input); }
  bootstrapReconcile(input: {stateDigest:string;admission:VaultAdmission;proof:string}) { return this.#authority.bootstrapReconcile(input); }
  assertMigrationReady(input:MigrationInput & {proof:string;stateDigest:string|null}) { return this.#authority.assertMigrationReady(input); }
  bootstrapMigration(input:MigrationInput & {stateDigest:string;proof:string}) { return this.#authority.bootstrapMigration(input); }
  record(input: { revision:number; previousDigest:string; stateDigest:string; admission:VaultAdmission }) { return this.#authority.record(input); }
  recordReconcile(input: {revision:number;previousDigest:string;stateDigest:string;admission:VaultAdmission;proof:string}) { return this.#authority.recordReconcile(input); }
}
/** Bind only to the Vault implementation, never its clients or issuer. */
export class VaultHistoryWriter extends WorkerEntrypoint<Env> {
  #state() { return this.env.VAULT_HISTORY.getByName('default'); }
  current() { return this.#state().current(); }
  assertEmptyReady(input:{proof:string}) { return this.#state().assertEmptyReady(input); }
  assertRecoveryReady(input: {admission:VaultAdmission;proof:string}) { return this.#state().assertRecoveryReady(input); }
  bootstrap(input: { stateDigest:string; admission:VaultAdmission;proof:string }) { return this.#state().bootstrap(input); }
  bootstrapReconcile(input: {stateDigest:string;admission:VaultAdmission;proof:string}) { return this.#state().bootstrapReconcile(input); }
  assertMigrationReady(input:MigrationInput & {proof:string;stateDigest:string|null}) { return this.#state().assertMigrationReady(input); }
  bootstrapMigration(input:MigrationInput & {stateDigest:string;proof:string}) { return this.#state().bootstrapMigration(input); }
  record(input: { revision:number; previousDigest:string; stateDigest:string; admission:VaultAdmission }) { return this.#state().record(input); }
  recordReconcile(input: {revision:number;previousDigest:string;stateDigest:string;admission:VaultAdmission;proof:string}) { return this.#state().recordReconcile(input); }
}

/** Read-only observer; it cannot record, bootstrap or reconcile history. */
export class VaultHistoryReader extends WorkerEntrypoint<Env> {
  current() { return this.env.VAULT_HISTORY.getByName('default').current(); }
}
