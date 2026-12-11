import { WorkerEntrypoint } from 'cloudflare:workers';
import { migrationBundleDigest, type MigrationInput, type BoundMigrationProof } from '../../shared/v2-migration-target';
import { verifyGenesisObservation, type GenesisObservation } from '../../shared/v2-migration-observation';

type Head={revision:number;digest:string;stateDigest:string};
interface Env {
  MIGRATION_PROOF:BoundMigrationProof; LEDGER_PUBLIC_KEY:string; VAULT_PUBLIC_KEY:string;
  LEDGER_IDENTITY:{targetIdentity():Promise<string>}; VAULT_IDENTITY:{targetIdentity():Promise<string>};
  LEDGER_TARGET:{observeMigrationGenesis(input:MigrationInput & {nonce:string}):Promise<GenesisObservation>};
  VAULT_TARGET:{observeMigrationGenesis(input:MigrationInput & {nonce:string}):Promise<GenesisObservation>};
  LEDGER_HISTORY:{current():Promise<Head>}; VAULT_HISTORY:{current():Promise<Head>};
}
function fail():never {throw new Error('v2 cross-target observation unavailable');}
/** Read-only. No release, activation, revocation or provider-state authorization. */
export class V2CrossTargetObservation extends WorkerEntrypoint<Env> {
  async observe(input:MigrationInput & {nonce:string}):Promise<{ledger:GenesisObservation;vault:GenesisObservation;sourceLeaseObserved:true;topologyVerified:false;revocationVerified:false;activationAuthorized:false}> {
    if(!input || !input.lease || !input.bundle || typeof input.nonce!=='string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.nonce)) fail();
    const bound={lease:input.lease,bundle:input.bundle}, names=input.bundle.fields?.names;
    if(!names) fail();
    await this.env.MIGRATION_PROOF.assertBound(bound);
    await Promise.all([
      this.env.MIGRATION_PROOF.assertTargetKey({...bound,kind:'ledger',publicKey:this.env.LEDGER_PUBLIC_KEY}),
      this.env.MIGRATION_PROOF.assertTargetKey({...bound,kind:'vault',publicKey:this.env.VAULT_PUBLIC_KEY}),
    ]);
    const [ledgerIdentity,vaultIdentity,ledger,vault,ledgerHead,vaultHead,bundleDigest]=await Promise.all([
      this.env.LEDGER_IDENTITY.targetIdentity(),this.env.VAULT_IDENTITY.targetIdentity(),
      this.env.LEDGER_TARGET.observeMigrationGenesis(input),this.env.VAULT_TARGET.observeMigrationGenesis(input),
      this.env.LEDGER_HISTORY.current(),this.env.VAULT_HISTORY.current(),migrationBundleDigest(input.bundle),
    ]);
    const matches=(obs:GenesisObservation,kind:'ledger'|'vault',identity:string,head:Head)=>!!obs && obs.kind===kind && obs.namespace===identity && obs.bundleDigest===bundleDigest && obs.leaseId===input.lease.id && obs.leaseEpoch===input.lease.epoch && obs.nonce===input.nonce && obs.revision===0 && !!head && head.revision===0 && obs.digest===head.digest && obs.stateDigest===head.stateDigest;
    if(ledgerIdentity!==names.targetLedgerNamespace || vaultIdentity!==names.targetVaultNamespace || !matches(ledger,'ledger',ledgerIdentity,ledgerHead) || !matches(vault,'vault',vaultIdentity,vaultHead) || !await verifyGenesisObservation(this.env.LEDGER_PUBLIC_KEY,ledger) || !await verifyGenesisObservation(this.env.VAULT_PUBLIC_KEY,vault)) fail();
    await this.env.MIGRATION_PROOF.assertBound(bound);
    const [ledgerAfter,vaultAfter,ledgerIdentityAfter,vaultIdentityAfter]=await Promise.all([this.env.LEDGER_HISTORY.current(),this.env.VAULT_HISTORY.current(),this.env.LEDGER_IDENTITY.targetIdentity(),this.env.VAULT_IDENTITY.targetIdentity()]);
    if(JSON.stringify(ledgerAfter)!==JSON.stringify(ledgerHead) || JSON.stringify(vaultAfter)!==JSON.stringify(vaultHead) || ledgerIdentityAfter!==ledgerIdentity || vaultIdentityAfter!==vaultIdentity) fail();
    await this.env.MIGRATION_PROOF.assertBound(bound);
    return {ledger,vault,sourceLeaseObserved:true,topologyVerified:false,revocationVerified:false,activationAuthorized:false};
  }
}
export default {fetch():Response{return new Response('Not Found',{status:404});}};
