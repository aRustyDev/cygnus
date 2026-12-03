import {WorkerEntrypoint} from 'cloudflare:workers';
import {ControlRetirementFence} from './fence';

interface Env {ENABLED:string;MULTI_CHECKPOINT:string;CHECKPOINT_PUBLIC_KEY:string;CONTROL_JOURNAL:R2Bucket;CONTROL_ID:string;TARGET_NAMESPACE:string;PREDECESSOR_SEQ:string;PREDECESSOR_HEAD:string;FENCE_ID:string;CONTROL_KEY:string;FENCE_KEY:string;ADMISSION_KEY:string}
function fence(env:Env):ControlRetirementFence {
  if(env.ENABLED!=='true'||!/^[1-9][0-9]*$/.test(env.PREDECESSOR_SEQ)||(env.MULTI_CHECKPOINT!==undefined&&!['true','false'].includes(env.MULTI_CHECKPOINT)))throw new Error('conflict: Operations retirement fence disabled');
  return new ControlRetirementFence(env.CONTROL_JOURNAL,{controlId:env.CONTROL_ID,targetNamespace:env.TARGET_NAMESPACE,predecessorSeq:Number(env.PREDECESSOR_SEQ),predecessorHead:env.PREDECESSOR_HEAD,fenceId:env.FENCE_ID,controlKey:env.CONTROL_KEY,fenceKey:env.FENCE_KEY,multiCheckpoint:env.MULTI_CHECKPOINT==='true',checkpointPublicKey:env.CHECKPOINT_PUBLIC_KEY});
}
/** Restrict this destructive, irreversible entrypoint to a retirement operator. */
export class OperationsRetirementFence extends WorkerEntrypoint<Env>{
  fence(){return fence(this.env).fence();}
  observe(){return fence(this.env).observe();}
}
export default {fetch(){return new Response('Not Found',{status:404});}};

/** Read-only proof: the admission key is sensitive and must be independently protected. */
export class OperationsRetirementProof extends WorkerEntrypoint<Env>{
  observe(input:{id:string;epoch:number;capability:string;contextDigest:string}){return fence(this.env).observeBound(input,this.env.ADMISSION_KEY);}
}
