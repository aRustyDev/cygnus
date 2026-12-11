/** Narrow observation only: no authority to activate or release a gate. */
export type GenesisObservation={kind:'ledger'|'vault';namespace:string;bundleDigest:string;leaseId:string;leaseEpoch:number;revision:0;digest:string;stateDigest:string;nonce:string;signature:string};
const identity=/^sha256:[0-9a-f]{64}$/, tag=/^hmac-sha256:v2:[0-9a-f]{64}$/, id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, sig=/^ecdsa-p256-sha256:[0-9a-f]{128}$/;
export function genesisObservationFields(value:Omit<GenesisObservation,'signature'>):unknown[] {
  return ['cygnus.v2-migration.genesis-observation.v1',value.kind,value.namespace,value.bundleDigest,value.leaseId,value.leaseEpoch,value.revision,value.digest,value.stateDigest,value.nonce];
}
export async function verifyGenesisObservation(publicKey:string,value:GenesisObservation):Promise<boolean> {
  try {
    if(!value || Object.keys(value).sort().join(',')!=='bundleDigest,digest,kind,leaseEpoch,leaseId,namespace,nonce,revision,signature,stateDigest' || !['ledger','vault'].includes(value.kind) || typeof value.namespace!=='string' || !identity.test(value.namespace) || typeof value.bundleDigest!=='string' || !identity.test(value.bundleDigest) || typeof value.leaseId!=='string' || !id.test(value.leaseId) || !Number.isSafeInteger(value.leaseEpoch) || value.leaseEpoch<1 || value.revision!==0 || typeof value.digest!=='string' || !tag.test(value.digest) || typeof value.stateDigest!=='string' || !tag.test(value.stateDigest) || typeof value.nonce!=='string' || !id.test(value.nonce) || typeof value.signature!=='string' || !sig.test(value.signature) || typeof publicKey!=='string') return false;
    const raw=atob(publicKey);if(raw.length!==91 || btoa(raw)!==publicKey) return false;
    const bytes=Uint8Array.from(raw,c=>c.charCodeAt(0)), prefix=Uint8Array.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004'.match(/../g)!,x=>parseInt(x,16));
    if(!prefix.every((x,i)=>bytes[i]===x)) return false;
    const key=await crypto.subtle.importKey('spki',bytes,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
    const canonical=new Uint8Array(await crypto.subtle.exportKey('spki',key)); if(canonical.length!==bytes.length || !canonical.every((x,i)=>x===bytes[i])) return false;
    const {signature,...unsigned}=value, signatureBytes=Uint8Array.from(signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
    return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signatureBytes,new TextEncoder().encode(JSON.stringify(genesisObservationFields(unsigned))));
  } catch {return false;}
}
