/** Create-only event slots serialize admission against sealing. This prototype
 * never invokes an external provider, completes an admission, or activates a
 * successor. Retention and exclusive access must be enforced independently. */
export interface Archive {get(key:string):Promise<{size:number;text():Promise<string>}|null>;put(key:string,body:string,options:{onlyIf:Headers}):Promise<unknown>;list(options:{prefix:string;limit:number}):Promise<{objects:Array<{key:string}>;truncated:boolean}>}
export interface Config {namespace:string;key:string;maxEvents:number}
type Row={id:string;kind:string;epoch:number;details:string;verifier:string;state:'admitted'|'claimed'};
type State={seq:number;head:string;epoch:number;sealed:boolean;rows:Row[]};
type Action={kind:'genesis';maxEvents:number}|{kind:'admit';id:string;operation:string;epoch:number;details:string;verifier:string}|{kind:'claim';id:string;operation:string;epoch:number;details:string;verifier:string}|{kind:'seal';epoch:number};
const encoder=new TextEncoder(),tag=/^hmac-sha256:v2:[0-9a-f]{64}$/,ident=(x:unknown):x is string=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x),cap=(x:unknown):x is string=>typeof x==='string'&&/^cap:v1:[0-9a-f]{64}$/.test(x);
function fail():never{throw new Error('conflict: admission fence unavailable');}
function bytes(secret:string):Uint8Array<ArrayBuffer>{if(typeof secret!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(secret))fail();let raw:string;try{raw=atob(secret);}catch{return fail();}if(raw.length!==32||btoa(raw)!==secret)fail();return Uint8Array.from(raw,c=>c.charCodeAt(0));}
async function mac(secret:string,fields:unknown[]):Promise<string>{const key=await crypto.subtle.importKey('raw',bytes(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(fields)))),v=>v.toString(16).padStart(2,'0')).join('');}
export class AdmissionFence {
  private readonly cfg:Config;
  constructor(private readonly archive:Archive,cfg:Config){this.cfg=structuredClone(cfg);if(!ident(cfg.namespace)||!Number.isSafeInteger(cfg.maxEvents)||cfg.maxEvents<2||cfg.maxEvents>32)fail();bytes(cfg.key);}
  private path(n:number):string{return `v2-admission-fence/${this.cfg.namespace}/${String(n).padStart(8,'0')}.json`;}
  private async object(n:number):Promise<string|null>{const x=await this.archive.get(this.path(n));if(!x)return null;if(!Number.isSafeInteger(x.size)||x.size<1||x.size>4096)fail();const body=await x.text();if(encoder.encode(body).length!==x.size)fail();return body;}
  private async body(seq:number,previous:string|null,action:Action):Promise<string>{const fields=['cygnus.v2-admission-fence.event.v1',this.cfg.namespace,seq,previous,action];return JSON.stringify([...fields,await mac(this.cfg.key,fields)]);}
  private apply(state:State|null,seq:number,head:string,action:Action):State{
    if(!state){if(seq!==0||action?.kind!=='genesis'||Object.keys(action).sort().join(',')!=='kind,maxEvents'||action.maxEvents!==this.cfg.maxEvents)fail();return {seq,head,epoch:1,sealed:false,rows:[]};}
    if(state.sealed||seq!==state.seq+1||!action||typeof action!=='object')fail();const next={...state,seq,head,rows:state.rows.map(x=>({...x}))};
    if(action.kind==='seal'){if(Object.keys(action).sort().join(',')!=='epoch,kind'||action.epoch!==state.epoch||!Number.isSafeInteger(state.epoch+1))fail();next.epoch++;next.sealed=true;return next;}
    if((action.kind!=='admit'&&action.kind!=='claim')||Object.keys(action).sort().join(',')!=='details,epoch,id,kind,operation,verifier'||!ident(action.id)||!ident(action.operation)||action.epoch!==state.epoch||!tag.test(action.details)||!tag.test(action.verifier))fail();
    const row=next.rows.find(x=>x.id===action.id);
    if(action.kind==='admit'){if(row)fail();next.rows.push({id:action.id,kind:action.operation,epoch:action.epoch,details:action.details,verifier:action.verifier,state:'admitted'});}
    else{if(!row||row.state!=='admitted'||row.kind!==action.operation||row.epoch!==action.epoch||row.details!==action.details||row.verifier!==action.verifier)fail();row.state='claimed';}
    return next;
  }
  private async read():Promise<State>{let state:State|null=null;
    for(let n=0;n<=this.cfg.maxEvents;n++){const body=await this.object(n);if(body===null){if(!state)fail();const prefix=`v2-admission-fence/${this.cfg.namespace}/`,list=await this.archive.list({prefix,limit:this.cfg.maxEvents+1});if(!list||list.truncated||list.objects.length!==n||list.objects.some((object,index)=>object.key!==this.path(index)))fail();return state;}if(n===this.cfg.maxEvents)fail();let v:unknown;try{v=JSON.parse(body);}catch{return fail();}
      if(!Array.isArray(v)||v.length!==6||JSON.stringify(v)!==body||v[0]!=='cygnus.v2-admission-fence.event.v1'||v[1]!==this.cfg.namespace||v[2]!==n||v[3]!==state?.head&&!(state===null&&v[3]===null)||typeof v[5]!=='string'||!tag.test(v[5])||await mac(this.cfg.key,v.slice(0,5))!==v[5])fail();
      state=this.apply(state,n,v[5],v[4] as Action);
    }return fail();
  }
  private async put(n:number,body:string):Promise<boolean>{try{return !!await this.archive.put(this.path(n),body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{return false;}}
  /** Setup is private and requires an independently immutable archive. */
  async bootstrap():Promise<void>{const prefix=`v2-admission-fence/${this.cfg.namespace}/`,list=await this.archive.list({prefix,limit:1});if(!list||list.truncated||list.objects.length)fail();const body=await this.body(0,null,{kind:'genesis',maxEvents:this.cfg.maxEvents});if(!await this.put(0,body))fail();if(await this.object(0)!==body||await this.object(1))fail();}
  private async append(state:State,action:Action):Promise<void>{if(state.seq+1>=this.cfg.maxEvents||(action.kind!=='seal'&&state.seq+1>=this.cfg.maxEvents-1))fail();const body=await this.body(state.seq+1,state.head,action);if(!await this.put(state.seq+1,body))fail();if(await this.object(state.seq+1)!==body)fail();}
  private async verifier(input:{id:string;operation:string;epoch:number;details:string;capability:string}):Promise<string>{if(!input||!ident(input.id)||!ident(input.operation)||!Number.isSafeInteger(input.epoch)||input.epoch<1||typeof input.details!=='string'||!tag.test(input.details)||!cap(input.capability))fail();return mac(this.cfg.key,['cygnus.v2-admission-fence.capability.v1',this.cfg.namespace,input.id,input.operation,input.epoch,input.details,input.capability]);}
  /** An admission preserves an operation; it never authorizes external work. */
  async admit(source:{id:string;operation:string;epoch:number;details:string;capability:string}):Promise<{admitted:true;dispatchAuthorized:false}>{const input=structuredClone(source),v=await this.verifier(input),state=await this.read();if(state.sealed||state.epoch!==input.epoch||state.rows.some(r=>r.id===input.id))fail();await this.append(state,{kind:'admit',id:input.id,operation:input.operation,epoch:input.epoch,details:input.details,verifier:v});return {admitted:true,dispatchAuthorized:false};}
  /** One-shot claim for a future mandatory sink. Never invoke a provider here. */
  async claim(source:{id:string;operation:string;epoch:number;details:string;capability:string}):Promise<{claimed:true;dispatchAuthorized:false}>{const input=structuredClone(source),v=await this.verifier(input),state=await this.read(),row=state.rows.find(r=>r.id===input.id);if(state.sealed||state.epoch!==input.epoch||!row||row.kind!==input.operation||row.epoch!==input.epoch||row.details!==input.details||row.verifier!==v||row.state!=='admitted')fail();await this.append(state,{kind:'claim',id:input.id,operation:input.operation,epoch:input.epoch,details:input.details,verifier:v});return {claimed:true,dispatchAuthorized:false};}
  async seal():Promise<{sealed:true;outstanding:number;quiescenceProven:false;activationAuthorized:false}>{const state=await this.read();if(!state.sealed){await this.append(state,{kind:'seal',epoch:state.epoch});return {sealed:true,outstanding:state.rows.length,quiescenceProven:false,activationAuthorized:false};}return {sealed:true,outstanding:state.rows.length,quiescenceProven:false,activationAuthorized:false};}
  async status():Promise<{epoch:number;sealed:boolean;admissions:Array<{id:string;operation:string;epoch:number;state:'admitted'|'claimed'}>;quiescenceProven:false;activationAuthorized:false}>{const state=await this.read();return {epoch:state.epoch,sealed:state.sealed,admissions:state.rows.map(r=>({id:r.id,operation:r.kind,epoch:r.epoch,state:r.state})),quiescenceProven:false,activationAuthorized:false};}
}
