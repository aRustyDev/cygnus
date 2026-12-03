const encoder=new TextEncoder();
const tag=(value:unknown):value is string=>typeof value==='string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(value);
const signature=/^ecdsa-p256-sha256:[0-9a-f]{128}$/;
const prefix=Uint8Array.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004'.match(/../g)!,x=>parseInt(x,16));
/** Verify a captured poststate; this does not prove current source or quiescence. */
export async function verifyIndexPostProof(body:string,publicKey:string,objectId:string,id:string):Promise<{postCommitment:string}|null>{
 try{
  if(typeof body!=='string'||encoder.encode(body).length>16384||typeof publicKey!=='string'||typeof objectId!=='string'||!/^[0-9a-f]{64}$/.test(objectId)||typeof id!=='string')return null;
  const proof=JSON.parse(body);if(!Array.isArray(proof)||proof.length!==13||JSON.stringify(proof)!==body||proof[0]!=='cygnus.index-poststate.evidence.v1'||proof[1]!==objectId||proof[2]!==id||typeof proof[3]!=='string'||!/^[0-9a-f]{64}$/.test(proof[3])||!tag(proof[4])||!tag(proof[5])||!tag(proof[6])||proof[7]!==true||proof[8]!==false||proof[9]!==false||proof[10]!==false||proof[11]!==false||typeof proof[12]!=='string'||!signature.test(proof[12]))return null;
  const raw=atob(publicKey);if(raw.length!==91||btoa(raw)!==publicKey)return null;const bytes=Uint8Array.from(raw,c=>c.charCodeAt(0));if(!prefix.every((b,i)=>bytes[i]===b))return null;
  const key=await crypto.subtle.importKey('spki',bytes,{name:'ECDSA',namedCurve:'P-256'},true,['verify']),canonical=new Uint8Array(await crypto.subtle.exportKey('spki',key));if(canonical.length!==bytes.length||!canonical.every((b,i)=>b===bytes[i]))return null;
  const sig=Uint8Array.from(proof[12].slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
  if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,sig,encoder.encode(JSON.stringify(proof.slice(0,-1)))))return null;
  return {postCommitment:proof[5]};
 }catch{return null;}
}
