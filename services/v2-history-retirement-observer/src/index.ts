import {WorkerEntrypoint} from 'cloudflare:workers';import {HistoryRetirementObserver,type Lease} from './observer';
interface Env{ENABLED:string;SOURCE_NAMESPACE:string;TARGET_NAMESPACE:string;MIGRATION_ID:string;SEQUENCE:string;HISTORY_KEY:string;HISTORY_ARCHIVE:R2Bucket}
/** Read-only RPC, independently bound to the terminal archive slot. */
export class HistoryRetirementProof extends WorkerEntrypoint<Env>{observe(input:Lease){const e=this.env;if(e.ENABLED!=='true'||!/^[1-9][0-9]*$/.test(e.SEQUENCE))throw Error('history observer disabled');return new HistoryRetirementObserver(e.HISTORY_ARCHIVE,{sourceNamespace:e.SOURCE_NAMESPACE,targetNamespace:e.TARGET_NAMESPACE,migrationId:e.MIGRATION_ID,sequence:Number(e.SEQUENCE),historyKey:e.HISTORY_KEY}).observe(input);}}
export default {fetch(){return new Response('Not Found',{status:404});}};
