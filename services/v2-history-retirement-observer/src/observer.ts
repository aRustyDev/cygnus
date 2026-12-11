export interface Archive {get(k:string):Promise<{size:number;text():Promise<string>}|null>}
export interface Config {sourceNamespace:string;targetNamespace:string;migrationId:string;sequence:number;historyKey:string}
export interface Lease {id:string;epoch:number;capability:string;contextDigest:string}
const enc=new TextEncoder(),tag=(x:unknown):x is string=>typeof x==='string'&&/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x),ident=(x:unknown):x is string=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x),namespace=(x:unknown)=>typeof x==='string'&&/^sha256:[0-9a-f]{64}$/.test(x);
const domain='cygnus.scheduler-history.authority-event.v1';
function fail():never{throw Error('conflict: history terminal observation unavailable');}
function keyBytes(secret:string):Uint8Array<ArrayBuffer>{if(typeof secret!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(secret))fail();let raw:string;try{raw=atob(secret);}catch{return fail();}if(raw.length!==32||btoa(raw)!==secret)fail();return Uint8Array.from(raw,c=>c.charCodeAt(0));}
async function verify(secret:string,fields:unknown[],signature:unknown):Promise<boolean>{if(!tag(signature))return false;const key=await crypto.subtle.importKey('raw',keyBytes(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);return crypto.subtle.verify('HMAC',key,Uint8Array.from(signature.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16)),enc.encode(JSON.stringify(fields)));}
export class HistoryRetirementObserver{
 constructor(private archive:Archive,private c:Config){if(!namespace(c.sourceNamespace)||!namespace(c.targetNamespace)||c.sourceNamespace===c.targetNamespace||!ident(c.migrationId)||!Number.isSafeInteger(c.sequence)||c.sequence<1||c.sequence>=Number.MAX_SAFE_INTEGER)fail();keyBytes(c.historyKey);}
 private path(n:number){return `v2-history-authority/${this.c.targetNamespace}/${this.c.migrationId}/${String(n).padStart(16,'0')}.json`;}
 private async read(n:number){const item=await this.archive.get(this.path(n));if(!item)return null;if(!Number.isSafeInteger(item.size)||item.size<1||item.size>512*1024+4096)fail();const body=await item.text();if(enc.encode(body).length!==item.size)fail();return body;}
 async observe(input:Lease){
  input=structuredClone(input);if(!input||!ident(input.id)||!Number.isSafeInteger(input.epoch)||input.epoch<1||typeof input.capability!=='string'||!/^cap:v1:[0-9a-f]{64}$/.test(input.capability)||!tag(input.contextDigest))fail();
  const c=this.c,marker=await this.read(c.sequence),previous=await this.read(c.sequence-1);if(!marker||!previous||await this.read(c.sequence+1))fail();let a:unknown,p:unknown;try{a=JSON.parse(marker);p=JSON.parse(previous);}catch{return fail();}
  if(!Array.isArray(a)||a.length!==15||JSON.stringify(a)!==marker||a[0]!==domain||a[1]!=='retired-seal'||a[2]!==c.sourceNamespace||a[3]!==c.targetNamespace||a[4]!==c.migrationId||!ident(a[5])||!Number.isSafeInteger(a[6])||a[6]<1||!tag(a[7])||!Number.isSafeInteger(a[8])||a[8]<a[6]||a[8]-a[6]+1!==c.sequence||!tag(a[9])||a[10]!==input.id||a[11]!==input.epoch||a[12]!==input.contextDigest||!await verify(c.historyKey,[domain,'retired-capability',c.targetNamespace,c.migrationId,input.id,input.epoch,input.capability,input.contextDigest],a[13])||!await verify(c.historyKey,a.slice(0,14),a[14]))fail();
  if(!Array.isArray(p)||JSON.stringify(p)!==previous)fail();
  if(c.sequence===1){if(p.length!==9||p[0]!==domain||p[1]!=='genesis'||p[2]!==a[2]||p[3]!==a[3]||p[4]!==a[4]||p[5]!==a[5]||p[6]!==a[6]||p[7]!==a[7]||p[8]!==a[9])fail();}
  else if(p.length!==11||p[0]!==domain||p[1]!==a[2]||p[2]!==a[3]||p[3]!==a[4]||p[4]!==a[5]||p[5]!==a[6]||p[6]!==a[7]||p[7]!==a[8]||!tag(p[8])||typeof p[9]!=='string'||p[10]!==a[9]||!await verify(c.historyKey,p.slice(0,10),p[10]))fail();
  if(await this.read(c.sequence)!==marker||await this.read(c.sequence-1)!==previous||await this.read(c.sequence+1))fail();
  return {revision:a[8] as number,digest:a[9] as string,anchorId:a[5] as string,targetNamespace:c.targetNamespace,seal:a[14] as string,slotKey:this.path(c.sequence),scope:'scheduler-history-next-slot' as const,bootstrapVerified:false as const,historyComplete:false as const,leaseCurrent:false as const,quiescenceVerified:false as const,restoreAuthorized:false as const,activationAuthorized:false as const};
 }
}
