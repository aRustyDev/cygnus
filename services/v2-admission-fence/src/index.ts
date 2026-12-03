import {WorkerEntrypoint} from 'cloudflare:workers';
import {AdmissionFence} from './journal';
interface Env {ENABLED:string;JOURNAL:R2Bucket;NAMESPACE:string;KEY:string;MAX_EVENTS:string}
function journal(env:Env){if(env.ENABLED!=='true'||!/^[1-9][0-9]*$/.test(env.MAX_EVENTS))throw new Error('conflict: admission fence disabled');return new AdmissionFence(env.JOURNAL,{namespace:env.NAMESPACE,key:env.KEY,maxEvents:Number(env.MAX_EVENTS)});}
type Request={id:string;operation:string;epoch:number;details:string;capability:string};
/** Restrict admission to the one future ingress and claim to its mandatory sink. */
export class AdmissionIngress extends WorkerEntrypoint<Env>{admit(x:Request){return journal(this.env).admit(x);}}
export class AdmissionSink extends WorkerEntrypoint<Env>{claim(x:Request){return journal(this.env).claim(x);}}
/** Restrict this private irreversible control to the independently managed operator. */
export class AdmissionAdmin extends WorkerEntrypoint<Env>{bootstrap(){return journal(this.env).bootstrap();}seal(){return journal(this.env).seal();}status(){return journal(this.env).status();}}
export default {fetch(){return new Response('Not Found',{status:404});}};
