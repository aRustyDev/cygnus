import { WorkerEntrypoint } from 'cloudflare:workers';
import type { GenerationPasswordBridge } from '../../adapter/src/index';

type Admission={id:string;kind:'vault-v2-mutation';epoch:number;capability:string};
type StageInput={admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>};
type StageProof={authorityId:string;generation:number;bridgeObjectId:string;vaultObjectId:string;vaultId:string;operationId:string;path:string;version:number;commitment:string;admission:{id:string;kind:'vault-v2-mutation';epoch:number};signature:string};
type Completion={authorityId:string;sourceRoot:string;generation:number;bridgeObjectId:string;vaultObjectId:string;vaultId:string;operationId:string;path:string;version:number;itemId:string;commitment:string;admission:{id:string;kind:'vault-v2-mutation';epoch:number};sequence:number;head:string;signature:string;publicationAuthorized:false};
type Env={GENERATION_CLIENT_ENABLED:string; GENERATION_CLIENT_COMPLETION_ENABLED:string; GENERATION_SOURCE_ROOT:string; GENERATION_AUTHORITY_PUBLIC_KEY:string; SIGNER:{signStage(input:StageInput):Promise<StageProof>}; BRIDGE:DurableObjectNamespace<GenerationPasswordBridge>};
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
async function completionVerifier(text:string):Promise<CryptoKey> {try{if(typeof text!=='string'||!text||text.length>2048||btoa(atob(text))!==text)return denied();return await crypto.subtle.importKey('spki',Uint8Array.from(atob(text),x=>x.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);}catch{return denied();}}
async function completed(response:Response,proof:StageProof,env:Env,key:CryptoKey):Promise<{itemId:string;completion:Completion}> {
  if(!response.ok || !response.body) return denied();
  const reader=response.body.getReader();let size=0;const chunks:Uint8Array[]=[];try{for(;;){const part=await reader.read();if(part.done)break;size+=part.value.byteLength;if(size>8192){await reader.cancel();return denied();}chunks.push(part.value);}}finally{reader.releaseLock();}
  const data=new Uint8Array(size);let offset=0;for(const part of chunks){data.set(part,offset);offset+=part.byteLength;}let obj:unknown;try{obj=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data));}catch{return denied();}
  if(!keys(obj,['itemId','completion']))return denied();const {itemId,completion}=obj as {itemId:unknown;completion:Completion};
  if(typeof itemId!=='string'||!itemId||itemId.length>512||!keys(completion,['authorityId','sourceRoot','generation','bridgeObjectId','vaultObjectId','vaultId','operationId','path','version','itemId','commitment','admission','sequence','head','signature','publicationAuthorized'])||completion.publicationAuthorized!==false||completion.authorityId!==proof.authorityId||completion.sourceRoot!==env.GENERATION_SOURCE_ROOT||!/^sha256:[0-9a-f]{64}$/.test(completion.sourceRoot)||completion.generation!==proof.generation||completion.bridgeObjectId!==proof.bridgeObjectId||completion.vaultObjectId!==proof.vaultObjectId||completion.vaultId!==proof.vaultId||!keys(completion.admission,['id','kind','epoch'])||completion.admission.id!==proof.admission.id||completion.admission.kind!==proof.admission.kind||completion.admission.epoch!==proof.admission.epoch||completion.operationId!==proof.operationId||completion.path!==proof.path||completion.version!==proof.version||completion.itemId!==itemId||completion.commitment!==proof.commitment||!Number.isSafeInteger(completion.sequence)||completion.sequence<1||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(completion.head)||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(completion.signature))return denied();
  try{const signature=Uint8Array.from(completion.signature.slice(18).match(/../g)!,x=>parseInt(x,16)),fields=['cygnus.generation.stage-completion.v1',completion.authorityId,completion.sourceRoot,completion.generation,completion.bridgeObjectId,completion.vaultObjectId,completion.vaultId,completion.operationId,completion.path,completion.version,completion.itemId,completion.commitment,completion.admission.id,completion.admission.kind,completion.admission.epoch,completion.sequence,completion.head];if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,enc.encode(JSON.stringify(fields))))return denied();}catch{return denied();}
  return {itemId,completion};
}
/** Private capability only: no retry after calling the one-use bridge. */
export class GenerationStageClient extends WorkerEntrypoint<Env> {
  /** Separate capability: returns an authenticated, explicitly non-authorizing receipt. */
  async stageCompleted(source:StageInput):Promise<{itemId:string;completion:Completion}> {
    if(this.env.GENERATION_CLIENT_ENABLED!=='true'||this.env.GENERATION_CLIENT_COMPLETION_ENABLED!=='true'||!/^sha256:[0-9a-f]{64}$/.test(this.env.GENERATION_SOURCE_ROOT)||!this.env.GENERATION_AUTHORITY_PUBLIC_KEY)return denied();
    try{const key=await completionVerifier(this.env.GENERATION_AUTHORITY_PUBLIC_KEY),input=inputSnapshot(source),proof=await this.env.SIGNER.signStage(structuredClone(input));if(!matches(input,proof))return denied();
      const response=await this.env.BRIDGE.getByName('vault').fetch('http://container/stage-generation-completed',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({proof,data:input.data})});return await completed(response,proof,this.env,key);
    }catch{return denied();}
  }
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
