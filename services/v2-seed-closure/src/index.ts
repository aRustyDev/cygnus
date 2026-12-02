import {WorkerEntrypoint} from 'cloudflare:workers';
import {SeedClosure} from './closure';
import type {Lease} from '../../v2-successor-choice/src/choice';
interface Env{ENABLED:string;MULTI_SEED_ENABLED:string;TARGET_NAMESPACE:string;CONTROL_ID:string;FENCE_ID:string;CLOSURE_KEY:string;JOURNAL:R2Bucket;OPERATIONS:ConstructorParameters<typeof SeedClosure>[1]['operations'];SEED:ConstructorParameters<typeof SeedClosure>[1]['seed'];RETIRED:ConstructorParameters<typeof SeedClosure>[1]['retired']}
function closure(e:Env){if(e.ENABLED!=='true'||(e.MULTI_SEED_ENABLED!==undefined&&!['true','false'].includes(e.MULTI_SEED_ENABLED)))throw Error('conflict: seed closure disabled');return new SeedClosure(e.JOURNAL,{operations:e.OPERATIONS,seed:e.SEED,retired:e.RETIRED},{targetNamespace:e.TARGET_NAMESPACE,controlId:e.CONTROL_ID,fenceId:e.FENCE_ID,key:e.CLOSURE_KEY,multi:e.MULTI_SEED_ENABLED==='true'});}
export class SeedClosureEvidence extends WorkerEntrypoint<Env>{record(x:Lease){return closure(this.env).record(x);}observeContext(x:Lease){return closure(this.env).observeContext(x);}}
export default {fetch(){return new Response('Not Found',{status:404});}};
