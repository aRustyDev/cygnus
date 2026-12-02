import {WorkerEntrypoint} from 'cloudflare:workers';
import {VaultHistoryTerminal,type RetirementLease} from './terminal';
interface Env {ENABLED:string;ARCHIVE:R2Bucket;NAMESPACE:string;REVISION:string;DIGEST:string;STATE_DIGEST:string;FENCE_ID:string;HISTORY_KEY:string;TERMINAL_KEY:string;RETIREMENT_GATE:{assert(input:RetirementLease):Promise<{id:string;epoch:number}>}}
function terminal(env:Env){if(env.ENABLED!=='true'||!/^(0|[1-9][0-9]*)$/.test(env.REVISION))throw Error('Vault history terminal disabled');return new VaultHistoryTerminal(env.ARCHIVE,{namespace:env.NAMESPACE,revision:Number(env.REVISION),digest:env.DIGEST,stateDigest:env.STATE_DIGEST,fenceId:env.FENCE_ID,historyKey:env.HISTORY_KEY,terminalKey:env.TERMINAL_KEY});}
/** Irreversible; a historical marker does not authorize restore or activation. */
export class VaultHistoryRetirement extends WorkerEntrypoint<Env>{
 async fence(input:RetirementLease){const x=structuredClone(input),t=terminal(this.env),prior=await t.observeOptional(x);if(prior)return prior;let result:{id:string;epoch:number};try{result=await this.env.RETIREMENT_GATE.assert(structuredClone(x));}catch{throw Error('Vault history retirement lease unavailable');}if(!result||Object.keys(result).sort().join(',')!=='epoch,id'||result.id!==x.id||result.epoch!==x.epoch)throw Error('Vault history retirement lease unavailable');return t.fence(x);}
 observe(input:RetirementLease){return terminal(this.env).observe(structuredClone(input));}
}
export default {fetch(){return new Response('Not Found',{status:404});}};
