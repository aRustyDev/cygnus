import { validateSchedulerDelta } from './scheduler-history-v2';
const enc=new TextEncoder();
const uuid=(x:unknown):x is string=>typeof x==='string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x);
const tag=(x:unknown):x is string=>typeof x==='string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(x);
export type ReplayCapture={rootId:string;operationId:string;target:string;gateGeneration:number;gateEpoch:number;selected:string;before:string;operationsEpoch:number;operationsRevision:number;operationsDigest:string;operationsAnchorId:string;baseline:string;undo:string;undoOf:string|null;schedulerObjectId:string;verifierPublicKey:string;restoreAuthorized:false;activationAuthorized:false};
export type ReplayHead={revision:number;digest:string;anchorId:string;restoreAuthorized:false};
export type ReplayEvent={revision:number;delta:string;digest:string;previousDigest:string};
export type ReplayReceipt={capture:ReplayCapture;commitment:string;expectedRevision:number;previousDigest:string;head:ReplayHead;next:ReplayEvent;serialized:string;digest:string};
function fail():never{throw Error('conflict: replay receipt invalid');}
export async function verifyReplayReceipt(serialized:string,encodedKey:string):Promise<ReplayReceipt>{
 if(typeof serialized!=='string'||!serialized||enc.encode(serialized).length>1048576 || typeof encodedKey!=='string'||encodedKey.length>2048||!/^[A-Za-z0-9+/]+={0,2}$/.test(encodedKey))fail();
 let fields:unknown;try{fields=JSON.parse(serialized);}catch{return fail();}
 if(!Array.isArray(fields)||fields.length!==8||JSON.stringify(fields)!==serialized||fields[0]!=='cygnus.restore-replay.receipt.v1'||typeof fields[7]!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(fields[7]))fail();
 const [_,capture,commitment,expectedRevision,previousDigest,head,next,signature]=fields as [string,ReplayCapture,string,number,string,ReplayHead,ReplayEvent,string];
 if(!capture||Object.keys(capture).sort().join(',')!=='activationAuthorized,baseline,before,gateEpoch,gateGeneration,operationId,operationsAnchorId,operationsDigest,operationsEpoch,operationsRevision,restoreAuthorized,rootId,schedulerObjectId,selected,target,undo,undoOf,verifierPublicKey'||!uuid(capture.rootId)||!uuid(capture.operationId)||!/^([0-9a-f]{32})$/.test(capture.target)||!/^([0-9a-f]{64})$/.test(capture.schedulerObjectId)||capture.restoreAuthorized!==false||capture.activationAuthorized!==false||capture.verifierPublicKey!==encodedKey||!tag(commitment)||!Number.isSafeInteger(expectedRevision)||expectedRevision<1||!tag(previousDigest)||!head||Object.keys(head).sort().join(',')!=='anchorId,digest,restoreAuthorized,revision'||!Number.isSafeInteger(head.revision)||head.revision<=expectedRevision||!tag(head.digest)||typeof head.anchorId!=='string'||head.restoreAuthorized!==false||!next||Object.keys(next).sort().join(',')!=='delta,digest,previousDigest,revision'||next.revision!==expectedRevision+1||next.previousDigest!==previousDigest||!tag(next.digest))fail();
 validateSchedulerDelta(next.delta,next.revision);
 if((JSON.parse(next.delta) as {format:string}).format!=='cygnus-scheduler-delta-v3')fail();
 let raw:string;try{raw=atob(encodedKey);}catch{return fail();}if(btoa(raw)!==encodedKey)fail();
 let valid=false;try{const key=await crypto.subtle.importKey('spki',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const sig=Uint8Array.from(signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,v=>parseInt(v,16));valid=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,sig,enc.encode(JSON.stringify(fields.slice(0,7))));}catch{return fail();}if(!valid)fail();
 const digest='sha256:'+Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(serialized))),v=>v.toString(16).padStart(2,'0')).join('');
 return {capture,commitment,expectedRevision,previousDigest,head,next,serialized,digest};
}
