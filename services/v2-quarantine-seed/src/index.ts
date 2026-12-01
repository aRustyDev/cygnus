import {WorkerEntrypoint} from 'cloudflare:workers';import {QuarantineSeed,type Witness} from './seed';
interface Env{ENABLED:string;CONTROL_ID:string;TARGET_NAMESPACE:string;SOURCE_NAMESPACE:string;RETIREMENT_ID:string;ANCHOR_ID:string;SEED_KEY:string;JOURNAL:R2Bucket;WITNESS:Witness}
function seed(e:Env){if(e.ENABLED!=='true')throw Error('quarantine seed disabled');return new QuarantineSeed(e.JOURNAL,e.WITNESS,{controlId:e.CONTROL_ID,targetNamespace:e.TARGET_NAMESPACE,sourceNamespace:e.SOURCE_NAMESPACE,retirementId:e.RETIREMENT_ID,anchorId:e.ANCHOR_ID,key:e.SEED_KEY});}
export class QuarantineSeedAdmin extends WorkerEntrypoint<Env>{initialize(){return seed(this.env).initialize();}}
export class QuarantineSeedReader extends WorkerEntrypoint<Env>{current(){return seed(this.env).current();}}
export default {fetch(){return new Response('Not Found',{status:404});}};
