import {verifyIndexPostProof} from './scheduler-index-proof';
import {verifyMigrationEvidence,type ExpectedMigrationEvidence} from './scheduler-history-receipt';

const encoder=new TextEncoder(),tag=/^hmac-sha256:v2:[0-9a-f]{64}$/,uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
function fail():never{throw new Error('conflict: final index evidence unavailable');}
function keyBytes(value:string):Uint8Array<ArrayBuffer>{if(typeof value!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(value))fail();const raw=atob(value);if(raw.length!==32||btoa(raw)!==value)fail();return Uint8Array.from(raw,c=>c.charCodeAt(0));}
async function matches(secret:string,expected:string,fields:unknown[]):Promise<boolean>{if(!tag.test(expected))return false;const key=await crypto.subtle.importKey('raw',keyBytes(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);return crypto.subtle.verify('HMAC',key,Uint8Array.from(expected.slice(15).match(/../g)!,x=>parseInt(x,16)),encoder.encode(JSON.stringify(fields)));}
function body(value:string):unknown[]{if(typeof value!=='string'||encoder.encode(value).length>2*1024*1024)fail();let parsed:unknown;try{parsed=JSON.parse(value);}catch{return fail();}if(!Array.isArray(parsed)||parsed.length!==8||JSON.stringify(parsed)!==value||parsed[0]!=='cygnus.scheduler.index-observation.v1'||!parsed[3]||typeof parsed[3]!=='object'||Array.isArray(parsed[3])||![4,5,6,7].every(i=>Array.isArray(parsed[i])))fail();return parsed;}

/** Verify exact post-clear indexed state against the independently signed and
 * retained guarded poststate. This is historical evidence: callers must hold
 * an independent current control fence and must not infer source quiescence. */
export async function verifyFinalIndex(input:{objectId:string;predecessorId:string;postDigest:string;postProof:string;capturedBody:string;finalBody:string;finalCommitment:string;observationKey:string;contextKey:string;postPublicKey:string;sourceOperationsIdentity:string;expected:ExpectedMigrationEvidence}):Promise<{indexVerified:true;predecessor:{id:string;postDigest:string};finalCommitment:string;currentSourceVerified:false;quiescenceVerified:false;restoreAuthorized:false;activationAuthorized:false}>{
 input=structuredClone(input);
 if(!input||!/^[0-9a-f]{64}$/.test(input.objectId)||!uuid.test(input.predecessorId)||!tag.test(input.postDigest)||!tag.test(input.finalCommitment)||!/^sha256:[0-9a-f]{64}$/.test(input.sourceOperationsIdentity)||!input.expected||new Set([input.observationKey,input.contextKey,input.expected.historyKey]).size!==3||[input.expected.anchorPublicKey,input.expected.receiptPublicKey].includes(input.postPublicKey))fail();
 keyBytes(input.observationKey);keyBytes(input.contextKey);
 const proof=await verifyIndexPostProof(input.postProof,input.postPublicKey,input.objectId,input.predecessorId);
 if(!proof||!await matches(input.contextKey,input.postDigest,['cygnus.v2-migration.index-poststate.v1',input.postProof])||!await matches(input.observationKey,proof.postCommitment,['cygnus.scheduler.index-observation.commitment.v1',input.capturedBody])||!await matches(input.observationKey,input.finalCommitment,['cygnus.scheduler.index-observation.commitment.v1',input.finalBody]))fail();
 const captured=body(input.capturedBody),final=body(input.finalBody),bootstrap=captured[3] as Record<string,any>,guard=bootstrap.historyGuard;
 if(captured[1]!==input.objectId||captured[2]!==input.predecessorId||!guard||guard.id!==input.predecessorId||bootstrap.indexClosure!==undefined||bootstrap.phase!=='imported'||typeof bootstrap.anchor!=='string'||typeof bootstrap.receipt!=='string')fail();
 const verified=await verifyMigrationEvidence(bootstrap.anchor,bootstrap.receipt,input.expected);
 if(verified.sourceOperationsIdentity!==input.sourceOperationsIdentity||JSON.stringify(bootstrap.evidence)!==JSON.stringify(verified)||bootstrap.revision!==verified.end||bootstrap.previous!==verified.finalCommitment)fail();
 const expectedBootstrap={...bootstrap};delete expectedBootstrap.historyGuard;expectedBootstrap.indexPredecessor={id:input.predecessorId,postDigest:input.postDigest};
 if(JSON.stringify(final)!==JSON.stringify([captured[0],captured[1],captured[2],expectedBootstrap,...captured.slice(4)]))fail();
 const imports=final[5] as Array<{id:number;state:string}>,lookup=final[7] as Array<{id:number;state:string}>;
 if(imports.length!==1||imports[0].id!==1||typeof imports[0].state!=='string'||lookup.length>1)fail();
 let index:any;try{index=JSON.parse(imports[0].state);}catch{return fail();}
 if(!index||JSON.stringify(index)!==imports[0].state||JSON.stringify(index.config)!==JSON.stringify(verified)||index.phase!=='indexed'||index.revision!==verified.end||index.pending!==verified.finalCommitment||index.jobCount!==0||index.cursor!==0)fail();
 if(lookup.length){let value:any;try{value=JSON.parse(lookup[0].state);}catch{return fail();}if(lookup[0].id!==1||!value||JSON.stringify(value)!==lookup[0].state||value.phase!=='complete'||JSON.stringify(value.config)!==JSON.stringify(verified))fail();}
 return {indexVerified:true,predecessor:{id:input.predecessorId,postDigest:input.postDigest},finalCommitment:input.finalCommitment,currentSourceVerified:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false};
}
