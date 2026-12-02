import {WorkerEntrypoint} from 'cloudflare:workers';import {RetiredMultiFullReplay,type Lease} from './replay';
interface Env{ENABLED:string;TARGET_NAMESPACE:string;SOURCE_NAMESPACE:string;OBJECT_ID:string;EXPORT_ID:string;IMPORT_KEY:string;REPLAY_KEY:string;ENCRYPTION_KEY:string;CHECKPOINT_PUBLIC_KEY:string;TARGET_JOURNAL:R2Bucket;PROGRESS:R2Bucket;SOURCE:any;CHOICE:any}
function service(e:Env){if(e.ENABLED!=='true')throw Error('retired full replay disabled');return new RetiredMultiFullReplay(e.TARGET_JOURNAL,e.PROGRESS,{source:e.SOURCE,choice:e.CHOICE},{targetNamespace:e.TARGET_NAMESPACE,sourceNamespace:e.SOURCE_NAMESPACE,objectId:e.OBJECT_ID,exportId:e.EXPORT_ID,importKey:e.IMPORT_KEY,replayKey:e.REPLAY_KEY,encryptionKey:e.ENCRYPTION_KEY,checkpointPublicKey:e.CHECKPOINT_PUBLIC_KEY});}
/** Private evidence-only API; it never activates or releases anything. */
export class RetiredMultiFullReplayEvidence extends WorkerEntrypoint<Env>{begin(x:Lease){return service(this.env).begin(x);}next(x:{revision:number;lease:Lease}){return service(this.env).next(x);}finish(x:Lease){return service(this.env).finish(x);}}
/** Read-only historical report; this binding cannot advance a replay. */
export class RetiredMultiFullReplayObservation extends WorkerEntrypoint<Env>{observeReport(x:Lease){return service(this.env).observeReport(x);}}
export default {fetch(){return new Response('Not Found',{status:404});}};
