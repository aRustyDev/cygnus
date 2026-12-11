interface Archive {
  get(key:string):Promise<{size:number;text():Promise<string>}|null>;
  head(key:string):Promise<unknown>;
  put(key:string,body:string,options:{onlyIf:Headers}):Promise<unknown>;
}
export type RetirementLease={id:string;epoch:number;capability:string;contextDigest:string};
export type TerminalConfig={namespace:string;revision:number;digest:string;stateDigest:string;fenceId:string;historyKey:string;terminalKey:string};
const tag=/^hmac-sha256:v2:[0-9a-f]{64}$/;
const enc=new TextEncoder();
function fail():never { throw Error('v2 Vault history terminal unavailable'); }

/** Occupies only the configured successor slot. This is not an activation or drain proof. */
export class VaultHistoryTerminal {
  private readonly c:TerminalConfig;
  constructor(private readonly archive:Archive,config:TerminalConfig){
    this.c=structuredClone(config);const c=this.c;
    const key=(s:string)=>/^[A-Za-z0-9+/]{43}=$/.test(s)&&btoa(atob(s))===s&&atob(s).length===32;
    if(!/^sha256:[0-9a-f]{64}$/.test(c.namespace)||!Number.isSafeInteger(c.revision)||c.revision<0||c.revision>Number.MAX_SAFE_INTEGER-2||!tag.test(c.digest)||!tag.test(c.stateDigest)||!/^[A-Za-z0-9-]{1,128}$/.test(c.fenceId)||!key(c.historyKey)||!key(c.terminalKey)||c.historyKey===c.terminalKey)fail();
  }
  private path(n:number){return `v2-vault-history/${this.c.namespace}/${String(n).padStart(16,'0')}.json`;}
  private async mac(key:string,fields:unknown[]){const k=await crypto.subtle.importKey('raw',Uint8Array.from(atob(key),x=>x.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',k,enc.encode(JSON.stringify(fields)))),x=>x.toString(16).padStart(2,'0')).join('');}
  private async read(path:string):Promise<string|null>{const o=await this.archive.get(path);if(!o)return null;if(o.size>8192)fail();const s=await o.text();if(enc.encode(s).byteLength!==o.size)fail();return s;}
  private async predecessor():Promise<string>{
    const c=this.c,s=await this.read(this.path(c.revision));if(s===null)fail();let f:unknown;
    try{f=JSON.parse(s);}catch{return fail();}
    if(!Array.isArray(f)||f.length!==7||JSON.stringify(f)!==s||f[0]!=='cygnus.v2-vault-history.v1'||f[1]!==c.namespace||f[2]!==c.revision||(c.revision===0?f[3]!==null:typeof f[3]!=='string'||!tag.test(f[3]))||f[4]!==c.stateDigest||f[6]!==c.digest||await this.mac(c.historyKey,f.slice(0,6))!==c.digest)fail();
    return s;
  }
  private lease(input:RetirementLease):RetirementLease {const x=structuredClone(input);if(!x||typeof x!=='object'||Array.isArray(x)||Object.keys(x).sort().join(',')!=='capability,contextDigest,epoch,id'||typeof x.id!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x.id)||!Number.isSafeInteger(x.epoch)||x.epoch<1||typeof x.capability!=='string'||!/^cap:v1:[0-9a-f]{64}$/.test(x.capability)||typeof x.contextDigest!=='string'||!tag.test(x.contextDigest))fail();return x;}
  private async marker(input:RetirementLease):Promise<string>{const c=this.c,x=this.lease(input),leaseCommitment=await this.mac(c.terminalKey,['cygnus.v2-vault-history-terminal.lease.v1',c.namespace,c.revision,c.digest,c.stateDigest,c.fenceId,x.id,x.epoch,x.capability,x.contextDigest]),f=['cygnus.v2-vault-history-terminal.v2',c.namespace,c.revision,c.digest,c.stateDigest,c.fenceId,leaseCommitment];return JSON.stringify([...f,await this.mac(c.terminalKey,f)]);}
  private result(){return {fenced:true as const,scope:'vault-history-next-slot' as const,leaseCurrent:false as const,sourceCurrentVerified:false as const,quiescenceVerified:false as const,restoreAuthorized:false as const,activationAuthorized:false as const};}
  async observe(input:RetirementLease){const result=await this.observeOptional(input);if(!result)fail();return result;}
  async observeOptional(input:RetirementLease){const x=this.lease(input),c=this.c,p=await this.predecessor(),m=await this.marker(x),actual=await this.read(this.path(c.revision+1));if(await this.archive.head(this.path(c.revision+2))||await this.predecessor()!==p)fail();if(actual===null)return null;if(actual!==m)fail();return this.result();}
  async fence(input:RetirementLease){
    const x=this.lease(input),c=this.c,p=await this.predecessor(),m=await this.marker(x);
    if(await this.archive.head(this.path(c.revision+2)))fail();
    // A lost acknowledgement can be reconciled only by an exact retained marker.
    try{await this.archive.put(this.path(c.revision+1),m,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* exact readback below decides */}
    if(await this.read(this.path(c.revision+1))!==m||await this.archive.head(this.path(c.revision+2))||await this.predecessor()!==p)fail();
    return this.result();
  }
}
