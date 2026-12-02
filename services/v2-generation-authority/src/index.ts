import {WorkerEntrypoint} from 'cloudflare:workers';
import {GenerationAuthority,type Verifier,type StageProof,type SealInput,type Target} from './journal';
interface Env {GENERATION_CLAIM_ENABLED:string;GENERATION_ADMIN_ENABLED:string;GENERATION_SEAL_ENABLED:string;GENERATION_ID:string;GENERATION_SOURCE_ROOT:string;GENERATION_JOURNAL_KEY:string;GENERATION_SEAL_PRIVATE_KEY:string;GENERATION_ARCHIVE:R2Bucket;GENERATION_VERIFIER:Verifier}
function authority(env:Env){return new GenerationAuthority(env.GENERATION_ARCHIVE,env.GENERATION_VERIFIER,env.GENERATION_ID,env.GENERATION_SOURCE_ROOT,env.GENERATION_JOURNAL_KEY,env.GENERATION_SEAL_PRIVATE_KEY);}
/** Only the generation-bound bridge may bind this entrypoint. */
export class GenerationClaim extends WorkerEntrypoint<Env>{claim(input:StageProof){if(this.env.GENERATION_CLAIM_ENABLED!=='true')throw Error('generation claim disabled');return authority(this.env).claim(input);}}
/** The pause coordinator alone may bind this entrypoint. */
export class GenerationSeal extends WorkerEntrypoint<Env>{seal(input:SealInput){if(this.env.GENERATION_SEAL_ENABLED!=='true')throw Error('generation seal disabled');return authority(this.env).seal(input);}}
/** Private setup and handoff. Verifier remains unimplemented and unavailable. */
export class GenerationAdmin extends WorkerEntrypoint<Env>{activate(input:{target:Target;evidence:string;pauseEvidence:string|null;quarantinedOperationIds:string[];quarantinedPaths:string[]}){if(this.env.GENERATION_ADMIN_ENABLED!=='true')throw Error('generation activation disabled');return authority(this.env).activate(input);}status(){return authority(this.env).status();}}
export default {fetch(){return new Response(null,{status:404});}};
