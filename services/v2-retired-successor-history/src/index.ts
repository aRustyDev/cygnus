import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {RetiredSuccessorRoot,type Config} from './root';
import type {Lease} from '../../v2-successor-choice/src/choice';
interface Env{ENABLED:string;SOURCE_NAMESPACE:string;SOURCE_CONTROL_ID:string;SOURCE_GENERATION:string;ACCOUNT_ID:string;HISTORY_TARGET:string;ROOT_KEY:string;JOURNAL:R2Bucket;HISTORY:DurableObjectNamespace<RetiredSuccessorHistory>;REPLAY:ConstructorParameters<typeof RetiredSuccessorRoot>[1]}
export class RetiredSuccessorHistory extends DurableObject<Env>{
 private root(){const e=this.env;if(e.ENABLED!=='true'||!/^[1-9][0-9]*$/.test(e.SOURCE_GENERATION)||this.ctx.id.toString()!==e.HISTORY.idFromName('authority').toString())throw Error('conflict: retired successor history disabled');let historyTarget:Config['historyTarget'];try{historyTarget=JSON.parse(e.HISTORY_TARGET) as Config['historyTarget'];}catch{throw Error('conflict: successor history target unavailable');}return new RetiredSuccessorRoot(e.JOURNAL,e.REPLAY,{sourceNamespace:e.SOURCE_NAMESPACE,sourceControlId:e.SOURCE_CONTROL_ID,sourceGeneration:Number(e.SOURCE_GENERATION),accountId:e.ACCOUNT_ID,historyTarget,key:e.ROOT_KEY},this.ctx.id.toString());}
 record(x:Lease){return this.root().record(x);}
 current(x:Lease){return this.root().current(x);}
}
export class RetiredSuccessorHistoryAdmin extends WorkerEntrypoint<Env>{record(x:Lease){return this.env.HISTORY.getByName('authority').record(x);}current(x:Lease){return this.env.HISTORY.getByName('authority').current(x);}}
export default {fetch(){return new Response('Not Found',{status:404});}};
