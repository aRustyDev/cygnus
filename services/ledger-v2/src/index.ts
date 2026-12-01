import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { V2Ledger, type Admission } from './ledger';
import { V2LedgerAuthority } from './history-authority';
import { targetIdentity, type BoundMigrationProof, type MigrationInput } from '../../shared/v2-migration-target';

type Gate = {assertEpoch(input:Admission):Promise<void>;assertReconcile(input:Admission):Promise<void>};
type HistoryEnv = {
  LEDGER_HISTORY:DurableObjectNamespace<LedgerHistoryV2>; NAMESPACE:string; PROOF_PUBLIC_KEY:string;
  HISTORY_KEY:string; HISTORY_ARCHIVE:R2Bucket; GATE:Gate; MIGRATION_PROOF:BoundMigrationProof;
};
type LedgerEnv = {
  LEDGER:DurableObjectNamespace<LedgerStateV2>; LEDGER_HISTORY:DurableObjectNamespace<LedgerHistoryV2>;
  NAMESPACE:string; STATE_KEY:string; PROOF_PRIVATE_KEY:string; ARCHIVE:R2Bucket; GATE:Gate; MIGRATION_PROOF:BoundMigrationProof;
};

/** Independently deployed, separately administered history and archive. */
export class LedgerHistoryV2 extends DurableObject<HistoryEnv> {
  #authority:V2LedgerAuthority;
  constructor(ctx:DurableObjectState,env:HistoryEnv) {
    super(ctx,env);
    this.#authority=new V2LedgerAuthority(ctx.storage,env.HISTORY_ARCHIVE,env.GATE,env.NAMESPACE,env.HISTORY_KEY,env.PROOF_PUBLIC_KEY,env.MIGRATION_PROOF);
  }
  current(){return this.#authority.current();}
  assertBootstrapReady(input:{admission:Admission;proof:string}){return this.#authority.assertBootstrapReady(input);}
  assertMigrationReady(input:MigrationInput & {proof:string;stateDigest:string|null}){return this.#authority.assertMigrationReady(input);}
  bootstrapMigration(input:MigrationInput & {stateDigest:string;proof:string}){return this.#authority.bootstrapMigration(input);}
  bootstrap(input:{stateDigest:string;admission:Admission}){return this.#authority.bootstrap(input);}
  bootstrapReconcile(input:{stateDigest:string;admission:Admission;proof:string}){return this.#authority.bootstrapReconcile(input);}
  record(input:{revision:number;previousDigest:string;stateDigest:string;admission:Admission}){return this.#authority.record(input);}
  recordReconcile(input:{revision:number;previousDigest:string;stateDigest:string;admission:Admission;proof:string}){return this.#authority.recordReconcile(input);}
}
/** Expose only to the isolated target ledger binding. */
export class LedgerHistoryWriterV2 extends WorkerEntrypoint<HistoryEnv> {
  #state(){return this.env.LEDGER_HISTORY.getByName('default');}
  current(){return this.#state().current();}
  assertBootstrapReady(input:{admission:Admission;proof:string}){return this.#state().assertBootstrapReady(input);}
  assertMigrationReady(input:MigrationInput & {proof:string;stateDigest:string|null}){return this.#state().assertMigrationReady(input);}
  bootstrapMigration(input:MigrationInput & {stateDigest:string;proof:string}){return this.#state().bootstrapMigration(input);}
  bootstrap(input:{stateDigest:string;admission:Admission}){return this.#state().bootstrap(input);}
  bootstrapReconcile(input:{stateDigest:string;admission:Admission;proof:string}){return this.#state().bootstrapReconcile(input);}
  record(input:{revision:number;previousDigest:string;stateDigest:string;admission:Admission}){return this.#state().record(input);}
  recordReconcile(input:{revision:number;previousDigest:string;stateDigest:string;admission:Admission;proof:string}){return this.#state().recordReconcile(input);}
}
/** Only migration is exposed here; this prototype does not enable live ledger operations. */
export class LedgerStateV2 extends DurableObject<LedgerEnv> {
  #ledger:V2Ledger;
  constructor(ctx:DurableObjectState,env:LedgerEnv){
    super(ctx,env);
    this.#ledger=new V2Ledger(ctx.storage,env.GATE,env.LEDGER_HISTORY.getByName('default'),env.ARCHIVE,env.NAMESPACE,env.STATE_KEY,env.PROOF_PRIVATE_KEY,{proof:env.MIGRATION_PROOF,actualTargetIdentity:()=>targetIdentity('ledger',ctx.id.toString())});
  }
  bootstrapMigration(input:MigrationInput){return this.#ledger.bootstrapMigration(input);}
}
export class LedgerIdentityV2 extends WorkerEntrypoint<LedgerEnv> {
  targetIdentity(){return targetIdentity('ledger',this.env.LEDGER.idFromName('default').toString());}
}
export class LedgerMigrationTargetV2 extends WorkerEntrypoint<LedgerEnv> {
  bootstrapMigration(input:MigrationInput){return this.env.LEDGER.getByName('default').bootstrapMigration(input);}
}
