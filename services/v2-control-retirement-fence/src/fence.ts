/**
 * Irreversibly occupies one Operations event slot. This is a retirement
 * primitive, not evidence that the prior process or its external requests
 * stopped. Callers must independently pin the predecessor and protect the
 * archive against deletion, overwrites, restore and unauthorised writers.
 */
export interface ControlArchive {
  get(key: string): Promise<{size:number;text():Promise<string>} | null>;
  put(key: string, body: string, options: {onlyIf:Headers}): Promise<unknown>;
}
export interface FenceConfig {controlId:string;targetNamespace:string;predecessorSeq:number;predecessorHead:string;controlKey:string;fenceKey:string;fenceId:string}
const enc = new TextEncoder();
const ident = (x:unknown):x is string => typeof x === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x);
const tag = (x:unknown):x is string => typeof x === 'string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(x);
const domains = new Set(['cygnus.v2-operations.control-event.v2','cygnus.v2-operations.control-event.v3','cygnus.v2-operations.control-event.v4','cygnus.v2-operations.control-event.v5','cygnus.v2-operations.control-event.v6-raw-quarantine','cygnus.v2-operations.control-event.v7-retired-checkpoint','cygnus.v2-operations.control-event.v8-quarantine-seed']);
function fail():never { throw new Error('conflict: Operations retirement fence unavailable'); }
function keyBytes(secret:string):Uint8Array<ArrayBuffer> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) fail();
  let raw:string; try { raw=atob(secret); } catch { return fail(); }
  if(raw.length!==32 || btoa(raw)!==secret) fail();
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function mac(secret:string, fields:unknown[]):Promise<string> {
  const key=await crypto.subtle.importKey('raw',keyBytes(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),v=>v.toString(16).padStart(2,'0')).join('');
}
async function verifyMac(secret:string,fields:unknown[],value:string):Promise<boolean> {
  if(!tag(value))return false;const k=await crypto.subtle.importKey('raw',keyBytes(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  const bytes=Uint8Array.from(value.slice('hmac-sha256:v2:'.length).match(/../g)!,v=>parseInt(v,16));
  return crypto.subtle.verify('HMAC',k,bytes,enc.encode(JSON.stringify(fields)));
}
export class ControlRetirementFence {
  constructor(private readonly archive:ControlArchive,private readonly config:FenceConfig) {
    if(!ident(config.controlId)||!/^sha256:[0-9a-f]{64}$/.test(config.targetNamespace)||!Number.isSafeInteger(config.predecessorSeq)||config.predecessorSeq<1||config.predecessorSeq>Number.MAX_SAFE_INTEGER-2||!tag(config.predecessorHead)||!ident(config.fenceId))fail();
    const a=keyBytes(config.controlKey),b=keyBytes(config.fenceKey);if(a.every((v,i)=>v===b[i]))fail();
  }
  private path(seq:number):string {return `v2-control/${this.config.controlId}/${String(seq).padStart(16,'0')}.json`;}
  private async read(seq:number):Promise<string|null> {
    const item=await this.archive.get(this.path(seq));if(!item)return null;
    if(!Number.isSafeInteger(item.size)||item.size<1||item.size>32768)fail();
    const body=await item.text();if(enc.encode(body).length!==item.size)fail();return body;
  }
  private async predecessor():Promise<string> {
    const body=await this.read(this.config.predecessorSeq);if(!body)fail();
    let fields:unknown;try{fields=JSON.parse(body);}catch{return fail();}
    if(!Array.isArray(fields)||fields.length!==9||JSON.stringify(fields)!==body||!domains.has(fields[0])||fields[1]!==this.config.controlId||fields[2]!==this.config.targetNamespace||fields[3]!==this.config.predecessorSeq||fields[8]!==this.config.predecessorHead||await mac(this.config.controlKey,fields.slice(0,8))!==fields[8])fail();
    const summary=fields[7];if(!Array.isArray(summary)||summary.length<6||!Number.isSafeInteger(summary[0])||summary[0]<1||summary[1]!==true||summary[2]!==0||!Number.isSafeInteger(summary[3])||summary[3]<0||!tag(summary[5]))fail();
    const lease=summary[4];if(!lease||typeof lease!=='object'||Array.isArray(lease)||lease.kind!=='migration'||!ident(lease.id)||lease.epoch!==summary[0]||!Number.isSafeInteger(lease.revision)||lease.revision<1||!tag(lease.digest)||!ident(lease.anchorId)||!tag(lease.contextDigest)||!tag(lease.migrationVerifier))fail();
    if(fields[0]==='cygnus.v2-operations.control-event.v8-quarantine-seed'){
      const pin=summary.at(-1);if(!pin||typeof pin!=='object'||Array.isArray(pin)||Object.keys(pin).sort().join(',')!=='anchorId,digest,identity,kind'||pin.kind!=='quarantine-seed-v1'||!tag(pin.digest)||!ident(pin.anchorId)||!pin.identity||typeof pin.identity!=='object'||Array.isArray(pin.identity)||Object.keys(pin.identity).sort().join(',')!=='commitment,count,inventory,retirementId,sourceNamespace,targetNamespace'||!/^sha256:[0-9a-f]{64}$/.test(pin.identity.sourceNamespace)||pin.identity.targetNamespace!==this.config.targetNamespace||typeof pin.identity.retirementId!=='string'||!/^[0-9a-f-]{36}$/i.test(pin.identity.retirementId)||!tag(pin.identity.commitment)||!tag(pin.identity.inventory)||!Number.isSafeInteger(pin.identity.count)||pin.identity.count<1||pin.identity.count>100||lease.revision!==1||lease.digest!==pin.digest||lease.anchorId!==pin.anchorId)fail();
    }
    return body;
  }
  private async marker():Promise<string> {
    const c=this.config,fields=['cygnus.v2-operations.retirement-fence.v1',c.controlId,c.targetNamespace,c.predecessorSeq,c.predecessorHead,c.fenceId,false,false,false];
    return JSON.stringify([...fields,await mac(c.fenceKey,fields)]);
  }
  /** An exact retry observes the same immutable fence; a competing write fails. */
  async fence():Promise<{fenced:true;quiescenceProven:false;restoreAuthorized:false;activationAuthorized:false}> {
    const seq=this.config.predecessorSeq,previous=await this.predecessor(),marker=await this.marker();
    if(await this.read(seq+2))fail();
    try {await this.archive.put(this.path(seq+1),marker,{onlyIf:new Headers({'If-None-Match':'*'})});} catch {/* unknown response; exact retained bytes are required */}
    if(await this.read(seq+1)!==marker||await this.read(seq+2)||await this.predecessor()!==previous)fail();
    return {fenced:true,quiescenceProven:false,restoreAuthorized:false,activationAuthorized:false};
  }
  /** Exact positive observation, capability-bound to the retained predecessor. */
  async observeBound(input:{id:string;epoch:number;capability:string;contextDigest:string}, admissionKey:string):Promise<{controlId:string;targetNamespace:string;predecessorSeq:number;predecessorHead:string;fenceId:string;slotKey:string;leaseId:string;leaseEpoch:number;contextDigest:string;historyRevision:number;historyDigest:string;historyAnchorId:string;marker:string;leaseCurrent:false;quiescenceProven:false;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);
    if(!input || !ident(input.id) || !Number.isSafeInteger(input.epoch) || input.epoch<1 || typeof input.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.capability) || !tag(input.contextDigest))fail();
    const prior=await this.predecessor(), fields=JSON.parse(prior), lease=fields[7][4], c=this.config;
    const admission=keyBytes(admissionKey),control=keyBytes(c.controlKey),fence=keyBytes(c.fenceKey);if(admission.every((v,i)=>v===control[i])||admission.every((v,i)=>v===fence[i]))fail();
    if(lease.id!==input.id || lease.epoch!==input.epoch || lease.contextDigest!==input.contextDigest ||
       !await verifyMac(admissionKey,['cygnus.v2-operations.migration-lease.v1',c.controlId,c.targetNamespace,input.id,input.epoch,input.capability,input.contextDigest],lease.migrationVerifier))fail();
    const marker=await this.marker();
    if(await this.read(c.predecessorSeq+1)!==marker || await this.read(c.predecessorSeq+2) || await this.predecessor()!==prior)fail();
    const parsed=JSON.parse(marker);
    return {controlId:c.controlId,targetNamespace:c.targetNamespace,predecessorSeq:c.predecessorSeq,predecessorHead:c.predecessorHead,fenceId:c.fenceId,slotKey:this.path(c.predecessorSeq+1),leaseId:lease.id,leaseEpoch:lease.epoch,contextDigest:lease.contextDigest,historyRevision:lease.revision,historyDigest:lease.digest,historyAnchorId:lease.anchorId,marker:parsed.at(-1),leaseCurrent:false,quiescenceProven:false,restoreAuthorized:false,activationAuthorized:false};
  }
  async observe():Promise<{fenced:true;quiescenceProven:false;restoreAuthorized:false;activationAuthorized:false}> {
    const seq=this.config.predecessorSeq,previous=await this.predecessor();
    if(await this.read(seq+1)!==await this.marker()||await this.read(seq+2)||await this.predecessor()!==previous)fail();
    return {fenced:true,quiescenceProven:false,restoreAuthorized:false,activationAuthorized:false};
  }
}
