import {WorkerEntrypoint} from 'cloudflare:workers';
import {VaultHistoryTerminal} from './terminal';
interface Env {ENABLED:string;ARCHIVE:R2Bucket;NAMESPACE:string;REVISION:string;DIGEST:string;STATE_DIGEST:string;FENCE_ID:string;HISTORY_KEY:string;TERMINAL_KEY:string}
function terminal(env:Env){if(env.ENABLED!=='true'||!/^(0|[1-9][0-9]*)$/.test(env.REVISION))throw Error('Vault history terminal disabled');return new VaultHistoryTerminal(env.ARCHIVE,{namespace:env.NAMESPACE,revision:Number(env.REVISION),digest:env.DIGEST,stateDigest:env.STATE_DIGEST,fenceId:env.FENCE_ID,historyKey:env.HISTORY_KEY,terminalKey:env.TERMINAL_KEY});}
/** Destructive: bind only to a separately authorized retirement operator. */
export class VaultHistoryRetirement extends WorkerEntrypoint<Env>{fence(){return terminal(this.env).fence();}observe(){return terminal(this.env).observe();}}
export default {fetch(){return new Response('Not Found',{status:404});}};
