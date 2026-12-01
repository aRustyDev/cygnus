import {WorkerEntrypoint} from 'cloudflare:workers';
import {JournalClosure,type Lease,type ClosureProofs} from './closure';
interface Env{ENABLED:string;CONTROL_ID:string;TARGET_NAMESPACE:string;FENCE_ID:string;HISTORY_MIGRATION_ID:string;CLOSURE_KEY:string;JOURNAL:R2Bucket;OPERATIONS:ClosureProofs['operations'];HISTORY:ClosureProofs['history']}
function closure(e:Env){if(e.ENABLED!=='true')throw Error('conflict: journal closure disabled');return new JournalClosure(e.JOURNAL,{operations:e.OPERATIONS,history:e.HISTORY},{controlId:e.CONTROL_ID,targetNamespace:e.TARGET_NAMESPACE,fenceId:e.FENCE_ID,historyMigrationId:e.HISTORY_MIGRATION_ID,key:e.CLOSURE_KEY});}
/** Separate, private evidence-only binding. */
export class JournalClosureEvidence extends WorkerEntrypoint<Env>{record(x:Lease){return closure(this.env).record(x);}observe(x:Lease){return closure(this.env).observe(x);}observeContext(x:Lease){return closure(this.env).observeContext(x);}}
export default {fetch(){return new Response('Not Found',{status:404});}};
