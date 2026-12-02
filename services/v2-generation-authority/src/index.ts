import {WorkerEntrypoint} from 'cloudflare:workers';
import {GenerationAuthority,type Verifier,type StageProof,type StageObservation,type AbortProof,type SealInput,type GuardedSealInput,type Target,type CompletionReceipt} from './journal';
interface Env {GENERATION_RETIREMENT_OBSERVATION_ENABLED:string;GENERATION_CLAIM_ENABLED:string;GENERATION_COMPLETION_ENABLED:string;GENERATION_CANCEL_ENABLED:string;GENERATION_ADMIN_ENABLED:string;GENERATION_SEAL_ENABLED:string;GENERATION_ID:string;GENERATION_SOURCE_ROOT:string;GENERATION_JOURNAL_KEY:string;GENERATION_SEAL_PRIVATE_KEY:string;GENERATION_ARCHIVE:R2Bucket;GENERATION_VERIFIER:Verifier}
function authority(env:Env){return new GenerationAuthority(env.GENERATION_ARCHIVE,env.GENERATION_VERIFIER,env.GENERATION_ID,env.GENERATION_SOURCE_ROOT,env.GENERATION_JOURNAL_KEY,env.GENERATION_SEAL_PRIVATE_KEY);}
/** Only the generation-bound bridge may bind this entrypoint. */
export class GenerationClaim extends WorkerEntrypoint<Env>{claim(input:StageProof){if(this.env.GENERATION_CLAIM_ENABLED!=='true')throw Error('generation claim disabled');return authority(this.env).claim(input);}}
/** Only the dedicated bridge may record its authenticated provider readback. */
export class GenerationCompletion extends WorkerEntrypoint<Env>{complete(input:StageObservation){if(this.env.GENERATION_COMPLETION_ENABLED!=='true')throw Error('generation completion disabled');return authority(this.env).complete(input);}}
/** One-use cancellation competes with claim on the retained journal. */
export class GenerationCancel extends WorkerEntrypoint<Env>{cancel(input:AbortProof){if(this.env.GENERATION_CANCEL_ENABLED!=='true')throw Error('generation cancel disabled');return authority(this.env).cancel(input);}}
/** The pause coordinator alone may bind this entrypoint. */
/** Proof-only check for a current retained completion; not a publication grant. */
export class GenerationCompletionProof extends WorkerEntrypoint<Env>{assertCompletion(input:CompletionReceipt){if(this.env.GENERATION_COMPLETION_ENABLED!=='true')throw Error('generation completion disabled');return authority(this.env).assertCompletion(input);}}
export class GenerationSeal extends WorkerEntrypoint<Env>{seal(input:SealInput){if(this.env.GENERATION_SEAL_ENABLED!=='true')throw Error('generation seal disabled');return authority(this.env).seal(input);}sealGuarded(input:GuardedSealInput){if(this.env.GENERATION_SEAL_ENABLED!=='true')throw Error('generation seal disabled');return authority(this.env).sealGuarded(input);}sealGuardedCompletedClaims(input:GuardedSealInput){if(this.env.GENERATION_SEAL_ENABLED!=='true')throw Error('generation seal disabled');return authority(this.env).sealGuardedCompletedClaims(input);}}
/** Recovery-only positive seal observation. Never authorizes a running Vault. */
export class GenerationVaultRetirement extends WorkerEntrypoint<Env>{observe(input:{authorityId:string;sourceRoot:string;generation:number;vaultObjectId:string;controlId:string;targetNamespace:string}){if(this.env.GENERATION_RETIREMENT_OBSERVATION_ENABLED!=='true')throw Error('generation retirement observation disabled');return authority(this.env).observeVaultRetirement(input);}}
/** Private setup and handoff. Verifier remains unimplemented and unavailable. */
export class GenerationAdmin extends WorkerEntrypoint<Env>{activate(input:{target:Target;evidence:string;pauseEvidence:string|null;quarantinedOperationIds:string[];quarantinedPaths:string[]}){if(this.env.GENERATION_ADMIN_ENABLED!=='true')throw Error('generation activation disabled');return authority(this.env).activate(input);}status(){return authority(this.env).status();}}
export default {fetch(){return new Response(null,{status:404});}};
