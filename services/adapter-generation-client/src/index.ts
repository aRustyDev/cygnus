import { WorkerEntrypoint } from 'cloudflare:workers';
import type { GenerationPasswordBridge } from '../../adapter/src/index';

type Admission={id:string;kind:'vault-v2-mutation';epoch:number;capability:string};
type StageInput={admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>};
type StageProof={authorityId:string;generation:number;bridgeObjectId:string;vaultObjectId:string;vaultId:string;operationId:string;path:string;version:number;commitment:string;admission:{id:string;kind:'vault-v2-mutation';epoch:number};signature:string};
type Env={GENERATION_CLIENT_ENABLED:string; SIGNER:{signStage(input:StageInput):Promise<StageProof>}; BRIDGE:DurableObjectNamespace<GenerationPasswordBridge>};
const enc=new TextEncoder();
const keys=(value:unknown,expected:string[]):boolean => !!value && typeof value==='object' && !Array.isArray(value) && Object.keys(value).sort().join(',')===[...expected].sort().join(',');
function denied():never { throw new Error('generation stage unavailable or requires reconciliation'); }
function inputSnapshot(value:StageInput):StageInput {
  let text:string;try {text=JSON.stringify(value);}catch{return denied();}
  if(typeof text!=='string' || enc.encode(text).byteLength>1_048_576) return denied();
  const input=JSON.parse(text) as StageInput;
  if(!keys(input,['admission','operationId','path','version','data']) || !keys(input.admission,['id','kind','epoch','capability']) ||
     typeof input.admission.id!=='string' || !input.admission.id || input.admission.id.length>512 || input.admission.kind!=='vault-v2-mutation' ||
     !Number.isSafeInteger(input.admission.epoch) || input.admission.epoch<1 || typeof input.admission.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.admission.capability) ||
     typeof input.operationId!=='string' || !/^[A-Za-z0-9-]{1,128}$/.test(input.operationId) || typeof input.path!=='string' || !input.path || input.path.length>512 ||
     !Number.isSafeInteger(input.version) || input.version<1 || !input.data || typeof input.data!=='object' || Array.isArray(input.data)) return denied();
  return input;
}
function matches(input:StageInput,proof:StageProof):boolean {
  return keys(proof,['authorityId','generation','bridgeObjectId','vaultObjectId','vaultId','operationId','path','version','commitment','admission','signature']) &&
    keys(proof.admission,['id','kind','epoch']) && proof.admission.id===input.admission.id && proof.admission.kind===input.admission.kind && proof.admission.epoch===input.admission.epoch &&
    proof.operationId===input.operationId && proof.path===input.path && proof.version===input.version &&
    typeof proof.authorityId==='string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(proof.authorityId) && Number.isSafeInteger(proof.generation) && proof.generation>0 &&
    typeof proof.bridgeObjectId==='string' && /^[0-9a-f]{64}$/.test(proof.bridgeObjectId) && typeof proof.vaultObjectId==='string' && /^[0-9a-f]{64}$/.test(proof.vaultObjectId) &&
    typeof proof.vaultId==='string' && /^[a-z0-9]{26}$/.test(proof.vaultId) && typeof proof.commitment==='string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(proof.commitment) &&
    typeof proof.signature==='string' && /^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(proof.signature);
}
async function itemId(response:Response):Promise<string> {
  if(!response.ok || !response.body) return denied();
  const reader=response.body.getReader();let bytes=0;const chunks:Uint8Array[]=[];
  try {for(;;){const x=await reader.read();if(x.done)break;bytes+=x.value.byteLength;if(bytes>4096){await reader.cancel();return denied();}chunks.push(x.value);}}finally{reader.releaseLock();}
  const data=new Uint8Array(bytes);let at=0;for(const part of chunks){data.set(part,at);at+=part.byteLength;}
  let parsed:unknown;try{parsed=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data));}catch{return denied();}
  if(!keys(parsed,['itemId']))return denied();const value=(parsed as {itemId:unknown}).itemId;
  if(typeof value!=='string'||!value||value.length>512)return denied();return value;
}
/** Private capability only: no retry after calling the one-use bridge. */
export class GenerationStageClient extends WorkerEntrypoint<Env> {
  async stage(source:StageInput):Promise<{itemId:string}> {
    if(this.env.GENERATION_CLIENT_ENABLED!=='true') return denied();
    try {
      const input=inputSnapshot(source);
      // Only the signature and frozen payload go to the bridge; never forward
      // the admission capability. Data lives only in this request's memory.
      const proof=await this.env.SIGNER.signStage(structuredClone(input));
      if(!matches(input,proof)) return denied();
      const response=await this.env.BRIDGE.getByName('vault').fetch('http://container/stage-generation',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({proof,data:input.data})});
      return {itemId:await itemId(response)};
    } catch {return denied();}
  }
}
export default {fetch():Response{return new Response('Not Found',{status:404});}};
