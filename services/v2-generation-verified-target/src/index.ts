import {WorkerEntrypoint} from 'cloudflare:workers';
import {RetainedPauseClosure,type Candidate} from './closure';
interface Env{GENERATION_VERIFIER_ENABLED:string;SOURCE_CLOSURE_ENABLED:string;CONTROL_JOURNAL:R2Bucket;GENERATION_JOURNAL:R2Bucket;GENERATION_KEY:string;CONTROL_ID:string;TARGET_NAMESPACE:string;PAUSE_SEQUENCE:string;PAUSE_HEAD:string;CONTROL_KEY:string;CLOSURE_KEY:string;AUTHORITY_ID:string;SOURCE_ROOT:string;SCHEDULER_TRIGGER_PUBLIC_KEY:string;SCHEDULER_OBJECT_ID:string;REQUIRE_COMPLETED_CLAIMS_SEAL:string}
function closure(e:Env){if(e.GENERATION_VERIFIER_ENABLED!=='true'||!/^[1-9][0-9]*$/.test(e.PAUSE_SEQUENCE)||(e.REQUIRE_COMPLETED_CLAIMS_SEAL!==undefined&&!['true','false'].includes(e.REQUIRE_COMPLETED_CLAIMS_SEAL)))throw Error('retained generation verification disabled');return new RetainedPauseClosure(e.CONTROL_JOURNAL,e.GENERATION_JOURNAL,{generationKey:e.GENERATION_KEY,controlId:e.CONTROL_ID,targetNamespace:e.TARGET_NAMESPACE,pauseSequence:Number(e.PAUSE_SEQUENCE),pauseHead:e.PAUSE_HEAD,controlKey:e.CONTROL_KEY,fenceKey:e.CLOSURE_KEY,authorityId:e.AUTHORITY_ID,sourceRoot:e.SOURCE_ROOT,schedulerTriggerPublicKey:e.SCHEDULER_TRIGGER_PUBLIC_KEY||undefined,schedulerObjectId:e.SCHEDULER_OBJECT_ID||undefined,requireCompletedClaimsSeal:e.REQUIRE_COMPLETED_CLAIMS_SEAL==='true'});}
/** Only the retirement operator may bind this irreversible operation. */
export class GenerationSourceClosure extends WorkerEntrypoint<Env>{close(x:Candidate){if(this.env.SOURCE_CLOSURE_ENABLED!=='true')throw Error('source closure disabled');return closure(this.env).close(x);}observe(x:Candidate){return closure(this.env).observe(x);}}
/** Read-only historical closure proof; it cannot occupy the source slot. */
export class GenerationSourceClosureReader extends WorkerEntrypoint<Env>{observe(x:Candidate){return closure(this.env).observe(x);}}
/** Activation remains closed; the source witness is only historical evidence. */
export class VerifiedTarget extends WorkerEntrypoint<Env>{assertTarget(x:Candidate){return closure(this.env).assertTarget(x);}}
export default {fetch(){return new Response(null,{status:404});}};
