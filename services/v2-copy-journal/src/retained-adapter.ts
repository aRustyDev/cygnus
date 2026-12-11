/** Private integration only. A retained event is not a dispatch grant, and no
 * production source-closure, item attestation or completion witness exists. */
type Identity={captureCommitment:string;sourceNamespace:string;sourceVaultId:string;operationId:string;path:string;version:number;sourceItemId:string;sourceDigest:string;receiptOperationId:string|null;receiptDigest:string|null;copyOperationId:string;targetNamespace:string;targetVaultId:string};
type Reduced={operationId:string;copyOperationId:string;path:string;version:number;captureCommitment:string;sourceVaultId:string;targetVaultId:string};
type Authority={record(kind:'claim'|'dispatch'|'complete',identity:Reduced,mappingCommitment?:string|null):Promise<{sequence:number;head:string;dispatchAuthorized:false;activationAuthorized:false}>};
const tag=/^hmac-sha256:v2:[0-9a-f]{64}$/;
function fail():never{throw Error('retained copy adapter unavailable or quarantined');}
export class RetainedCopyAdapter {
 constructor(private authority:Authority,private copyKey:string,private sourceNamespace:string,private targetNamespace:string) {
  if(!/^[A-Za-z0-9+/]{43}=$/.test(copyKey)||btoa(atob(copyKey))!==copyKey||!/^sha256:[0-9a-f]{64}$/.test(sourceNamespace)||!/^sha256:[0-9a-f]{64}$/.test(targetNamespace)||sourceNamespace===targetNamespace)fail();
 }
 async #reduced(source:Identity):Promise<Reduced>{
  const i=structuredClone(source);
  if(!i||Object.keys(i).sort().join(',')!=='captureCommitment,copyOperationId,operationId,path,receiptDigest,receiptOperationId,sourceDigest,sourceItemId,sourceNamespace,sourceVaultId,targetNamespace,targetVaultId,version'||i.sourceNamespace!==this.sourceNamespace||i.targetNamespace!==this.targetNamespace)fail();
  const fields=['cygnus.migration.copy-id.v1',i.captureCommitment,i.sourceNamespace,i.sourceVaultId,i.operationId,i.path,i.version,i.sourceItemId,i.sourceDigest,i.receiptOperationId,i.receiptDigest,i.targetNamespace,i.targetVaultId];
  const k=await crypto.subtle.importKey('raw',Uint8Array.from(atob(this.copyKey),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const signature=new Uint8Array(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(JSON.stringify(fields))));
  if(i.copyOperationId!=='m-'+Array.from(signature,b=>b.toString(16).padStart(2,'0')).join(''))fail();
  return {operationId:i.operationId,copyOperationId:i.copyOperationId,path:i.path,version:i.version,captureCommitment:i.captureCommitment,sourceVaultId:i.sourceVaultId,targetVaultId:i.targetVaultId};
 }
 async #record(kind:'claim'|'dispatch',i:Identity):Promise<void>{
  const result=await this.authority.record(kind,await this.#reduced(i));
  if(!result||!Number.isSafeInteger(result.sequence)||result.sequence<1||!tag.test(result.head)||result.dispatchAuthorized!==false||result.activationAuthorized!==false)fail();
 }
 async claim(i:Identity):Promise<{claimed:true;identity:Identity}>{i=structuredClone(i);await this.#record('claim',i);return {claimed:true,identity:i};}
 async beginDispatch(i:Identity):Promise<{dispatchAuthorized:false;identity:Identity}>{i=structuredClone(i);await this.#record('dispatch',i);return {dispatchAuthorized:false,identity:i};}
 async assertKnownItem(_input:{identity:Identity;itemId:string}):Promise<never>{return fail();}
 async complete(_input:{identity:Identity;mapping:unknown}):Promise<never>{return fail();}
}
