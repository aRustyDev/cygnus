import {WorkerEntrypoint} from 'cloudflare:workers';
import {observeMultiRetiredCheckpoint} from './retired-multi';
import type {Lease} from './choice';

interface Env{MULTI_ENABLED:string;SOURCE_NAMESPACE:string;SOURCE_CONTROL_ID:string;RETIRED_SCHEDULER_ID:string;GENESIS_KEY:string;CONTROL_KEY:string;CHECKPOINT_PUBLIC_KEY:string;GENESIS_ARCHIVE:R2Bucket;CONTROL_JOURNAL:R2Bucket;SEED:{current():Promise<{format:string;digest:string;anchorId:string;identity:unknown;activationAuthorized:false}>}}
/** Private, read-only historical evidence; no activation permission. */
export class MultiRetiredCheckpointArchiveProof extends WorkerEntrypoint<Env>{
 observe(x:Lease){const e=this.env;if(e.MULTI_ENABLED!=='true'||e.GENESIS_KEY===e.CONTROL_KEY)throw Error('conflict: multi retired checkpoint proof disabled');return observeMultiRetiredCheckpoint(e.GENESIS_ARCHIVE,e.CONTROL_JOURNAL,e.SEED,{targetNamespace:e.SOURCE_NAMESPACE,controlId:e.SOURCE_CONTROL_ID,schedulerId:e.RETIRED_SCHEDULER_ID,genesisKey:e.GENESIS_KEY,controlKey:e.CONTROL_KEY,checkpointPublicKey:e.CHECKPOINT_PUBLIC_KEY},structuredClone(x));}
}
export default {fetch(){return new Response('Not Found',{status:404});}};
